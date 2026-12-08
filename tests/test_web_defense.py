"""TDD for the defense API surface in lazyownbt.web."""

from __future__ import annotations

from pathlib import Path

BEACON = {
    "kind": "http",
    "fields": {
        "method": "POST",
        "uri": "/report/",
        "headers": {"X-Signature": "a" * 64},
        "remote_addr": "127.0.0.1",
    },
}


def test_detect_requires_jwt(client):
    response = client.post("/api/defense/detect", json=BEACON)
    assert response.status_code == 401


def test_detect_returns_detections(auth_client):
    response = auth_client.post("/api/defense/detect", json=BEACON)
    assert response.status_code == 200
    detections = response.get_json()["detections"]
    assert detections
    assert any(item["severity"] == "critical" for item in detections)


def test_detect_benign_event(auth_client):
    response = auth_client.post("/api/defense/detect", json={"kind": "http", "fields": {"uri": "/"}})
    assert response.status_code == 200
    assert response.get_json()["detections"] == []


def test_status_requires_jwt(client):
    assert client.get("/api/defense/status").status_code == 401


def test_status_reads_ledger(auth_client, monkeypatch, tmp_path: Path):
    from lazyownbt.defense_loop import DefenseLoop, LoopBudget, LoopConfig

    db_path = tmp_path / "defense.db"
    monkeypatch.setenv("LAZYOWN_LOOP_DB", str(db_path))
    loop = DefenseLoop(
        config=LoopConfig(
            db_path=str(db_path),
            stop_file=str(tmp_path / "loop.stop"),
            collect_processes=False,
            collect_connections=False,
            quarantine_dir=str(tmp_path / "quarantine"),
            blocklist_path=str(tmp_path / "blocklist.txt"),
            report_dir=str(tmp_path / "reports"),
            budget=LoopBudget(rounds=1, max_actions=5, timeout_s=30),
        )
    )
    from lazyownbt.detection.events import http_event

    loop.run(events=[http_event("POST", "/report/", headers={"X-Signature": "a" * 64})])

    response = auth_client.get("/api/defense/status")
    assert response.status_code == 200
    payload = response.get_json()
    assert payload["runs"]
    assert payload["detections"]
