# AI Contracts

> Status: **active**
> Applies to: `lazyownbt/llm.py`, `lazyownbt/defense_loop.py`, any module
> that sends telemetry to a language model.

---

## AI-001 - Local-first language model access

### AI-001.1 - OpenAI-compatible backend by default
The default backend is a llama.cpp server speaking the OpenAI
chat-completions protocol. Default base URL: `http://127.0.0.1:8080/v1`
(override with `LAZYOWN_LLM_BASE_URL`). The endpoint used is
`POST <base>/chat/completions`.

### AI-001.2 - Ollama supported
With `LAZYOWN_LLM_PROVIDER=ollama` the client talks to the native Ollama
API (`POST <base>/api/chat`, default base `http://127.0.0.1:11434`).

### AI-001.3 - No hardcoded secrets
Local backends need no key. Any key (`LAZYOWN_LLM_API_KEY`) is read from
the environment and never written to source, logs or the ledger.

### AI-001.4 - Graceful degradation
An unreachable, slow or malformed backend returns `None` and logs a
warning. The caller must continue with its deterministic path; a model
failure never aborts a loop, a drill or a web request.

### AI-001.5 - Redaction
Every prompt and completion passes through the same secret redaction
used for logs (`SecretsFilter` semantics) before being persisted.

### AI-001.6 - Validated structured output
When the model drives a decision it must answer JSON that is validated
against a closed schema. Invalid JSON, unknown actions or unknown targets
are discarded and the deterministic fallback applies.

### AI-001.7 - Bounded timeouts
Every request carries a timeout (default 60 s, `LAZYOWN_LLM_TIMEOUT`)
and a token budget (`LAZYOWN_LLM_MAX_TOKENS`, default 512).

## Derived tests

- `tests/test_llm.py::test_default_config_targets_llamacpp`
- `tests/test_llm.py::test_chat_returns_none_when_backend_unreachable`
- `tests/test_llm.py::test_complete_json_extracts_object_from_fence`
- `tests/test_llm.py::test_ollama_payload_shape`
- `tests/test_llm.py::test_secret_values_are_redacted_before_send`
