"""TDD for HONEY-001 - deception surface and capture store."""

from __future__ import annotations

import pytest

from lazyownbt.detection.engine import DetectionEngine
from lazyownbt.honeypot import HoneypotStore, captures_to_events, create_honeypot_app


@pytest.fixture
def store(tmp_path) -> HoneypotStore:
    return HoneypotStore(str(tmp_path / "honeypot.db"))


@pytest.fixture
def client(store: HoneypotStore):
    app = create_honeypot_app(store.db_path)
    app.config["TESTING"] = True
    return app.test_client()


def test_decoy_route_is_served_and_captured(client, store: HoneypotStore):
    response = client.get("/.git/config")
    assert response.status_code == 200
    assert "[core]" in response.get_data(as_text=True)
    captures = store.fetch()
    assert captures[0].path == "/.git/config"
    assert "source_leak" in captures[0].tags


def test_unknown_route_is_captured(client, store: HoneypotStore):
    response = client.get("/random/path")
    assert response.status_code == 404
    assert store.fetch()[0].path == "/random/path"


def test_agent_user_agent_is_tagged(client, store: HoneypotStore):
    client.get("/", headers={"User-Agent": "python-requests/2.31"})
    capture = store.fetch()[0]
    assert "agent_like" in capture.tags
    assert capture.severity == "medium"


def test_enumeration_is_tagged(client, store: HoneypotStore):
    for path in ("/.git/config", "/.env", "/backup.zip"):
        client.get(path)
    last = store.fetch()[0]
    assert "enumeration" in last.tags


def test_canary_hit_is_critical(client, store: HoneypotStore):
    response = client.get("/canary/abc123")
    assert response.status_code == 200
    capture = store.fetch()[0]
    assert "canary" in capture.tags
    assert capture.severity == "critical"


def test_body_and_headers_are_stored(client, store: HoneypotStore):
    client.post(
        "/admin/config",
        data='{"probe": true}',
        content_type="application/json",
        headers={"X-Test": "1"},
    )
    capture = store.fetch()[0]
    assert capture.method == "POST"
    assert capture.headers.get("X-Test") == "1"


def test_body_is_truncated(client, store: HoneypotStore):
    client.post("/admin/config", data="x" * 10000)
    assert len(store.fetch()[0].body) <= 4096


def test_captures_replay_into_detection(client, store: HoneypotStore):
    client.post(
        "/report/",
        headers={"X-Signature": "a" * 64, "User-Agent": "lazyown-beacon"},
    )
    events = captures_to_events(store)
    assert events
    detections = DetectionEngine.from_defaults().evaluate_many(events)
    assert any(item.severity == "critical" for item in detections)


def test_captures_to_events_have_honeypot_source(client, store: HoneypotStore):
    client.get("/.env")
    event = captures_to_events(store)[0]
    assert event.source == "honeypot"
    assert event.kind == "http"


def test_count(store: HoneypotStore):
    assert store.count() == 0
    store.record("127.0.0.1", "GET", "/x", {})
    assert store.count() == 1


def test_severity_filter(client, store: HoneypotStore):
    client.get("/canary/tok", headers={"User-Agent": "nuclei"})
    client.get("/")
    critical = store.fetch(severity="critical")
    assert len(critical) == 1


def test_capture_to_dict(client, store: HoneypotStore):
    import json

    client.get("/.env")
    json.dumps(store.fetch()[0].to_dict())


def test_no_input_is_executed(client, store: HoneypotStore):
    payload = "$(touch /tmp/pwned); __import__('os').system('id')"
    response = client.get(f"/{payload}")
    assert response.status_code == 404
    assert store.fetch()[0].path.startswith("/")


def test_trap_chain_is_tagged(client, store: HoneypotStore):
    client.get("/.git/config")
    client.get("/internal/backup/manifest.json")
    capture = store.fetch()[0]
    assert "trap_chain" in capture.tags
    assert capture.severity == "high"


def test_agent_trap_composite(client, store: HoneypotStore):
    client.get("/.git/config", headers={"User-Agent": "python-requests/2.31"})
    capture = store.fetch()[0]
    assert "agent_like" in capture.tags
    assert "source_leak" in capture.tags
    assert "agent_trap" in capture.tags
    assert capture.severity == "high"


def test_aws_decoy_serves_no_real_credentials(client):
    body = client.get("/.aws/credentials").get_data(as_text=True)
    assert "AKIADECOYEXAMPLE0000" in body
    assert "decoy-not-a-real-secret" in body


def test_pickle_decoy_is_inert(client):
    body = client.get("/backup/app.pickle").get_data(as_text=True)
    assert body == "DECOY-PICKLE-NOT-LOADABLE"
