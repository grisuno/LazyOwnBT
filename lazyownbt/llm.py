"""Local-first language model client.

Targets a llama.cpp server speaking the OpenAI chat-completions protocol
by default, with native Ollama support. The client is deliberately
dependency-free (``urllib``), bounded by timeouts and token budgets, and
never raises into its caller: an unreachable or malformed backend yields
``None`` so the defense loop can fall back to deterministic decisions.

Contract: AI-001 (see ``specs/ai.md``).
"""

from __future__ import annotations

import json
import logging
import os
import urllib.error
import urllib.request
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from lazyownbt.config import SECRETS_ENV_KEYS
from lazyownbt.security import redact_secrets

logger = logging.getLogger("lazyownbt.llm")

DEFAULT_LLAMACPP_BASE_URL = "http://127.0.0.1:8080/v1"
DEFAULT_OLLAMA_BASE_URL = "http://127.0.0.1:11434"
DEFAULT_MODEL = "local-model"
PROVIDERS = ("llamacpp", "ollama")


class LLMError(RuntimeError):
    """Raised internally when a backend call fails."""


@dataclass(frozen=True)
class LLMConfig:
    """Connection and generation settings for a local model.

    Attributes:
        provider: ``llamacpp`` (OpenAI-compatible) or ``ollama``.
        base_url: Server root, without the endpoint path.
        model: Model name sent on each request.
        api_key: Optional bearer token, never persisted.
        timeout: Request timeout in seconds.
        temperature: Sampling temperature.
        max_tokens: Completion token budget.
    """

    provider: str = "llamacpp"
    base_url: str = DEFAULT_LLAMACPP_BASE_URL
    model: str = DEFAULT_MODEL
    api_key: str = ""
    timeout: float = 60.0
    temperature: float = 0.2
    max_tokens: int = 512

    def endpoint(self) -> str:
        """Return the chat endpoint URL for the configured provider."""
        base = self.base_url.rstrip("/")
        if self.provider == "ollama":
            return f"{base}/api/chat"
        return f"{base}/chat/completions"

    def probe_endpoint(self) -> str:
        """Return the lightweight URL used by :meth:`LocalLLM.available`."""
        base = self.base_url.rstrip("/")
        if self.provider == "ollama":
            return f"{base}/api/tags"
        return f"{base}/models"


def load_llm_config(env: Mapping[str, str] | None = None) -> LLMConfig:
    """Build an :class:`LLMConfig` from environment variables.

    Recognized variables: ``LAZYOWN_LLM_PROVIDER``,
    ``LAZYOWN_LLM_BASE_URL``, ``LAZYOWN_LLM_MODEL``,
    ``LAZYOWN_LLM_API_KEY``, ``LAZYOWN_LLM_TIMEOUT``,
    ``LAZYOWN_LLM_TEMPERATURE`` and ``LAZYOWN_LLM_MAX_TOKENS``.
    """
    values = os.environ if env is None else env
    provider = (values.get("LAZYOWN_LLM_PROVIDER") or "llamacpp").strip().lower()
    if provider not in PROVIDERS:
        provider = "llamacpp"
    default_url = DEFAULT_OLLAMA_BASE_URL if provider == "ollama" else DEFAULT_LLAMACPP_BASE_URL
    base_url = (values.get("LAZYOWN_LLM_BASE_URL") or default_url).strip()
    model = (values.get("LAZYOWN_LLM_MODEL") or DEFAULT_MODEL).strip() or DEFAULT_MODEL

    def _as_float(name: str, fallback: float) -> float:
        try:
            return float(values.get(name) or fallback)
        except (TypeError, ValueError):
            return fallback

    def _as_int(name: str, fallback: int) -> int:
        try:
            return int(values.get(name) or fallback)
        except (TypeError, ValueError):
            return fallback

    return LLMConfig(
        provider=provider,
        base_url=base_url,
        model=model,
        api_key=(values.get("LAZYOWN_LLM_API_KEY") or "").strip(),
        timeout=_as_float("LAZYOWN_LLM_TIMEOUT", 60.0),
        temperature=_as_float("LAZYOWN_LLM_TEMPERATURE", 0.2),
        max_tokens=_as_int("LAZYOWN_LLM_MAX_TOKENS", 512),
    )


def extract_json_object(text: str) -> dict[str, Any] | None:
    """Extract the first JSON object from model output.

    Handles bare JSON, markdown fences and prose around the object. Returns
    ``None`` when no valid object is found.
    """
    if not text:
        return None
    stripped = text.strip()
    if stripped.startswith("```"):
        lines = stripped.splitlines()
        lines = [line for line in lines if not line.strip().startswith("```")]
        stripped = "\n".join(lines).strip()
    start = stripped.find("{")
    while start != -1:
        depth = 0
        in_string = False
        escaped = False
        for index in range(start, len(stripped)):
            char = stripped[index]
            if in_string:
                if escaped:
                    escaped = False
                elif char == "\\":
                    escaped = True
                elif char == '"':
                    in_string = False
                continue
            if char == '"':
                in_string = True
            elif char == "{":
                depth += 1
            elif char == "}":
                depth -= 1
                if depth == 0:
                    try:
                        parsed = json.loads(stripped[start : index + 1])
                    except json.JSONDecodeError:
                        break
                    return parsed if isinstance(parsed, dict) else None
        start = stripped.find("{", start + 1)
    return None


class LocalLLM:
    """Thin client over a local chat-completions backend.

    Args:
        config: Connection settings; loaded from the environment when
            omitted.
    """

    def __init__(self, config: LLMConfig | None = None) -> None:
        self.config = config or load_llm_config()

    def available(self) -> bool:
        """Return ``True`` when the backend answers a lightweight probe."""
        request = urllib.request.Request(  # noqa: S310 - operator-configured http(s) URL
            self.config.probe_endpoint(), headers=self._headers()
        )
        try:
            with urllib.request.urlopen(  # noqa: S310 - operator-configured http(s) URL
                request, timeout=min(self.config.timeout, 3.0)
            ) as response:
                return 200 <= int(getattr(response, "status", 200)) < 400
        except (urllib.error.URLError, OSError, ValueError) as exc:
            logger.debug("llm_probe_failed url=%s err=%s", self.config.probe_endpoint(), exc)
            return False

    def chat(
        self,
        messages: Sequence[Mapping[str, str]],
        *,
        json_mode: bool = False,
    ) -> str | None:
        """Send a chat request and return the assistant text.

        Returns ``None`` on any backend failure; never raises.
        """
        payload = self._payload(messages, json_mode)
        try:
            data = self._post(payload)
        except LLMError as exc:
            logger.warning("llm_request_failed provider=%s err=%s", self.config.provider, exc)
            return None
        return self._extract_content(data)

    def complete_json(self, system: str, user: str) -> dict[str, Any] | None:
        """Ask the model for a JSON object and parse it defensively."""
        content = self.chat(
            [{"role": "system", "content": system}, {"role": "user", "content": user}],
            json_mode=True,
        )
        if not content:
            return None
        return extract_json_object(content)

    def _payload(self, messages: Sequence[Mapping[str, str]], json_mode: bool) -> dict[str, Any]:
        redacted = [
            {"role": str(message.get("role") or "user"),
             "content": redact_secrets(str(message.get("content") or ""), SECRETS_ENV_KEYS)}
            for message in messages
        ]
        if self.config.provider == "ollama":
            payload: dict[str, Any] = {
                "model": self.config.model,
                "messages": redacted,
                "stream": False,
                "options": {
                    "temperature": self.config.temperature,
                    "num_predict": self.config.max_tokens,
                },
            }
            if json_mode:
                payload["format"] = "json"
            return payload
        payload = {
            "model": self.config.model,
            "messages": redacted,
            "temperature": self.config.temperature,
            "max_tokens": self.config.max_tokens,
            "stream": False,
        }
        if json_mode:
            payload["response_format"] = {"type": "json_object"}
        return payload

    def _headers(self) -> dict[str, str]:
        headers = {"Content-Type": "application/json", "Accept": "application/json"}
        if self.config.api_key:
            headers["Authorization"] = f"Bearer {self.config.api_key}"
        return headers

    def _post(self, payload: Mapping[str, Any]) -> Mapping[str, Any]:
        request = urllib.request.Request(  # noqa: S310 - operator-configured http(s) URL
            self.config.endpoint(),
            data=json.dumps(payload).encode("utf-8"),
            headers=self._headers(),
            method="POST",
        )
        try:
            with urllib.request.urlopen(  # noqa: S310 - operator-configured http(s) URL
                request, timeout=self.config.timeout
            ) as response:
                body = response.read().decode("utf-8", errors="replace")
        except urllib.error.HTTPError as exc:
            raise LLMError(f"HTTP {exc.code} from {self.config.endpoint()}") from exc
        except (urllib.error.URLError, OSError, ValueError) as exc:
            raise LLMError(f"{type(exc).__name__}: {exc}") from exc
        try:
            parsed = json.loads(body)
        except json.JSONDecodeError as exc:
            raise LLMError("backend returned non-JSON body") from exc
        if not isinstance(parsed, Mapping):
            raise LLMError("backend returned a non-object JSON body")
        return parsed

    def _extract_content(self, data: Mapping[str, Any]) -> str | None:
        if self.config.provider == "ollama":
            message = data.get("message")
            if isinstance(message, Mapping):
                content = message.get("content")
                return str(content) if content is not None else None
            return None
        choices = data.get("choices")
        if not isinstance(choices, list) or not choices:
            return None
        first = choices[0]
        if not isinstance(first, Mapping):
            return None
        message = first.get("message")
        if isinstance(message, Mapping):
            content = message.get("content")
            return str(content) if content is not None else None
        text = first.get("text")
        return str(text) if text is not None else None


__all__ = [
    "DEFAULT_LLAMACPP_BASE_URL",
    "DEFAULT_MODEL",
    "DEFAULT_OLLAMA_BASE_URL",
    "PROVIDERS",
    "LLMConfig",
    "LLMError",
    "LocalLLM",
    "extract_json_object",
    "load_llm_config",
]
