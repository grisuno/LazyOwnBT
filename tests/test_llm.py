"""TDD for AI-001 - local language model client."""

from __future__ import annotations

import json
import urllib.error

import pytest

from lazyownbt.llm import (
    DEFAULT_LLAMACPP_BASE_URL,
    DEFAULT_OLLAMA_BASE_URL,
    LLMConfig,
    LLMError,
    LocalLLM,
    extract_json_object,
    load_llm_config,
)


def test_default_config_targets_llamacpp(monkeypatch: pytest.MonkeyPatch):
    for key in (
        "LAZYOWN_LLM_PROVIDER",
        "LAZYOWN_LLM_BASE_URL",
        "LAZYOWN_LLM_MODEL",
        "LAZYOWN_LLM_TIMEOUT",
        "LAZYOWN_LLM_MAX_TOKENS",
    ):
        monkeypatch.delenv(key, raising=False)
    config = load_llm_config()
    assert config.provider == "llamacpp"
    assert config.base_url == DEFAULT_LLAMACPP_BASE_URL
    assert config.endpoint() == f"{DEFAULT_LLAMACPP_BASE_URL}/chat/completions"
    assert config.probe_endpoint() == f"{DEFAULT_LLAMACPP_BASE_URL}/models"


def test_ollama_config_from_env(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("LAZYOWN_LLM_PROVIDER", "ollama")
    monkeypatch.setenv("LAZYOWN_LLM_MODEL", "qwen2.5:7b")
    monkeypatch.setenv("LAZYOWN_LLM_TIMEOUT", "12.5")
    monkeypatch.setenv("LAZYOWN_LLM_MAX_TOKENS", "256")
    config = load_llm_config()
    assert config.provider == "ollama"
    assert config.base_url == DEFAULT_OLLAMA_BASE_URL
    assert config.endpoint() == f"{DEFAULT_OLLAMA_BASE_URL}/api/chat"
    assert config.model == "qwen2.5:7b"
    assert config.timeout == 12.5
    assert config.max_tokens == 256


def test_unknown_provider_falls_back_to_llamacpp(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("LAZYOWN_LLM_PROVIDER", "carrier-pigeon")
    assert load_llm_config().provider == "llamacpp"


def test_ollama_payload_shape(monkeypatch: pytest.MonkeyPatch):
    llm = LocalLLM(LLMConfig(provider="ollama", base_url=DEFAULT_OLLAMA_BASE_URL, model="m"))
    captured: dict = {}

    def fake_post(payload):
        captured.update(payload)
        return {"message": {"content": "hola"}}

    monkeypatch.setattr(llm, "_post", fake_post)
    assert llm.chat([{"role": "user", "content": "hi"}]) == "hola"
    assert captured["stream"] is False
    assert captured["model"] == "m"
    assert "format" not in captured


def test_ollama_json_mode_sets_format(monkeypatch: pytest.MonkeyPatch):
    llm = LocalLLM(LLMConfig(provider="ollama", base_url=DEFAULT_OLLAMA_BASE_URL, model="m"))
    captured: dict = {}
    monkeypatch.setattr(llm, "_post", lambda payload: captured.update(payload) or {"message": {"content": "{}"}})
    llm.chat([{"role": "user", "content": "hi"}], json_mode=True)
    assert captured["format"] == "json"


def test_chat_returns_none_when_backend_fails(monkeypatch: pytest.MonkeyPatch):
    llm = LocalLLM(LLMConfig())

    def boom(_payload):
        raise LLMError("connection refused")

    monkeypatch.setattr(llm, "_post", boom)
    assert llm.chat([{"role": "user", "content": "hi"}]) is None


def test_available_false_when_probe_fails(monkeypatch: pytest.MonkeyPatch):
    llm = LocalLLM(LLMConfig())

    def boom(*_args, **_kwargs):
        raise urllib.error.URLError("refused")

    monkeypatch.setattr("urllib.request.urlopen", boom)
    assert llm.available() is False


def test_openai_content_extraction(monkeypatch: pytest.MonkeyPatch):
    llm = LocalLLM(LLMConfig())
    monkeypatch.setattr(
        llm,
        "_post",
        lambda payload: {"choices": [{"message": {"content": "answer"}}]},
    )
    assert llm.chat([{"role": "user", "content": "hi"}]) == "answer"


def test_complete_json_extracts_object_from_fence(monkeypatch: pytest.MonkeyPatch):
    llm = LocalLLM(LLMConfig())
    monkeypatch.setattr(
        llm,
        "_post",
        lambda payload: {"choices": [{"message": {"content": "```json\n{\"decisions\": []}\n```"}}]},
    )
    assert llm.complete_json("system", "user") == {"decisions": []}


def test_complete_json_returns_none_for_garbage(monkeypatch: pytest.MonkeyPatch):
    llm = LocalLLM(LLMConfig())
    monkeypatch.setattr(
        llm,
        "_post",
        lambda payload: {"choices": [{"message": {"content": "not json at all"}}]},
    )
    assert llm.complete_json("system", "user") is None


def test_secret_values_are_redacted_before_send(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("JWT_SECRET_KEY", "super-secret-value-123")
    llm = LocalLLM(LLMConfig())
    payload = llm._payload(
        [{"role": "user", "content": "JWT_SECRET_KEY=super-secret-value-123 please summarize"}],
        False,
    )
    rendered = json.dumps(payload)
    assert "super-secret-value-123" not in rendered
    assert "[REDACTED]" in rendered


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ('{"a": 1}', {"a": 1}),
        ('prefix {"a": {"b": 2}} suffix', {"a": {"b": 2}}),
        ('{"broken": ', None),
        ("no braces here", None),
        ('{"text": "brace } inside"}', {"text": "brace } inside"}),
    ],
)
def test_extract_json_object(text: str, expected):
    assert extract_json_object(text) == expected
