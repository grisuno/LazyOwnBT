"""TDD for LOOP-001.4/5/8 - response actions and safety gates."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import time
from pathlib import Path

import pytest

from lazyownbt.audit import AuditLog
from lazyownbt.response import (
    Responder,
    ResponseAction,
    ResponsePolicy,
    summarize_results,
)


@pytest.fixture
def policy(tmp_path: Path) -> ResponsePolicy:
    return ResponsePolicy(
        enabled=True,
        allow_kill=True,
        allow_block=True,
        allow_quarantine=True,
        quarantine_dir=str(tmp_path / "quarantine"),
        blocklist_path=str(tmp_path / "blocklist.txt"),
        report_dir=str(tmp_path / "reports"),
    )


@pytest.fixture
def responder(policy: ResponsePolicy, tmp_path: Path) -> Responder:
    return Responder(policy=policy, audit=AuditLog(str(tmp_path / "audit.db")))


def test_unknown_action_rejected():
    with pytest.raises(ValueError):
        ResponseAction(kind="rm-rf")


def test_dry_run_by_default(tmp_path: Path):
    target = tmp_path / "suspicious.bin"
    target.write_text("x", encoding="utf-8")
    responder = Responder(policy=ResponsePolicy(quarantine_dir=str(tmp_path / "q")))
    outcome = responder.execute(ResponseAction(kind="quarantine", target=str(target)))
    assert outcome.status == "dry_run"
    assert target.exists()


def test_quarantine_moves_file(responder: Responder, policy: ResponsePolicy, tmp_path: Path):
    target = tmp_path / "dropper.sh"
    target.write_text("#!/bin/sh\n", encoding="utf-8")
    outcome = responder.execute(ResponseAction(kind="quarantine", target=str(target)))
    assert outcome.status == "executed"
    assert outcome.verified is True
    assert not target.exists()
    assert list(Path(policy.quarantine_dir).iterdir())


def test_quarantine_refuses_symlink(responder: Responder, tmp_path: Path):
    real = tmp_path / "real.txt"
    real.write_text("x", encoding="utf-8")
    link = tmp_path / "link.txt"
    link.symlink_to(real)
    outcome = responder.execute(ResponseAction(kind="quarantine", target=str(link)))
    assert outcome.status == "skipped"
    assert real.exists()


def test_quarantine_refuses_protected_prefix(responder: Responder, tmp_path: Path, monkeypatch):
    import lazyownbt.response as response_module

    monkeypatch.setattr(response_module, "PROTECTED_PATH_PREFIXES", (str(tmp_path),))
    target = tmp_path / "system.conf"
    target.write_text("x", encoding="utf-8")
    outcome = responder.execute(ResponseAction(kind="quarantine", target=str(target)))
    assert outcome.status == "skipped"
    assert target.exists()


def test_quarantine_missing_file(responder: Responder, tmp_path: Path):
    outcome = responder.execute(ResponseAction(kind="quarantine", target=str(tmp_path / "nope")))
    assert outcome.status == "skipped"


def test_kill_refuses_protected_pids(responder: Responder):
    for pid in (1, os.getpid(), os.getppid()):
        outcome = responder.execute(ResponseAction(kind="kill", target=str(pid)))
        assert outcome.status == "skipped"


def test_kill_child_process(responder: Responder):
    child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])
    try:
        outcome = responder.execute(ResponseAction(kind="kill", target=str(child.pid)))
        assert outcome.status == "executed"
        assert outcome.verified is True
        assert child.poll() is not None
    finally:
        if child.poll() is None:
            child.kill()
        child.wait()


def test_kill_not_allowed_without_flag(tmp_path: Path):
    responder = Responder(policy=ResponsePolicy(enabled=True, allow_kill=False))
    child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])
    try:
        outcome = responder.execute(ResponseAction(kind="kill", target=str(child.pid)))
        assert outcome.status == "skipped"
        assert child.poll() is None
    finally:
        child.kill()
        child.wait()


def test_block_writes_blocklist(responder: Responder, policy: ResponsePolicy):
    outcome = responder.execute(ResponseAction(kind="block", target="203.0.113.7"))
    assert outcome.status == "executed"
    assert outcome.verified is True
    assert "203.0.113.7" in Path(policy.blocklist_path).read_text(encoding="utf-8")


def test_block_deduplicates(responder: Responder, policy: ResponsePolicy):
    responder.execute(ResponseAction(kind="block", target="203.0.113.7"))
    responder.execute(ResponseAction(kind="block", target="203.0.113.7"))
    lines = [
        line for line in Path(policy.blocklist_path).read_text(encoding="utf-8").splitlines() if line
    ]
    assert len(lines) == 1


def test_block_invalid_ip(responder: Responder):
    outcome = responder.execute(ResponseAction(kind="block", target="not-an-ip"))
    assert outcome.status == "failed"


def test_alert_is_always_recorded(policy: ResponsePolicy, tmp_path: Path):
    responder = Responder(policy=ResponsePolicy(enabled=False, report_dir=str(tmp_path / "r")))
    outcome = responder.execute(ResponseAction(kind="alert", target="rule-1", severity="high"))
    assert outcome.status == "executed"
    records = (tmp_path / "r" / "defense_alerts.jsonl").read_text(encoding="utf-8").splitlines()
    assert json.loads(records[0])["severity"] == "high"


def test_ignore_is_skipped(responder: Responder):
    outcome = responder.execute(ResponseAction(kind="ignore", target="rule-1"))
    assert outcome.status == "skipped"


def test_snapshot_writes_report(responder: Responder, policy: ResponsePolicy):
    outcome = responder.execute(ResponseAction(kind="snapshot", reason="triage"))
    assert outcome.status == "executed"
    assert list(Path(policy.report_dir).glob("snapshot_*.json"))


def test_actions_are_audited(responder: Responder, tmp_path: Path):
    responder.execute(ResponseAction(kind="alert", target="rule-2"))
    records = AuditLog(str(tmp_path / "audit.db")).fetch(limit=10)
    assert any(record.action == "response:alert" for record in records)


def test_summarize_results():
    action = ResponseAction(kind="alert")
    from lazyownbt.response import ResponseResult

    results = [
        ResponseResult(action=action, status="executed"),
        ResponseResult(action=action, status="executed"),
        ResponseResult(action=action, status="skipped"),
    ]
    assert summarize_results(results) == {"executed": 2, "skipped": 1}


def test_no_side_effect_when_disabled(tmp_path: Path):
    policy = ResponsePolicy(enabled=False, allow_block=True, blocklist_path=str(tmp_path / "b.txt"))
    outcome = Responder(policy=policy).execute(ResponseAction(kind="block", target="203.0.113.7"))
    assert outcome.status == "dry_run"
    assert not (tmp_path / "b.txt").exists()
    time.sleep(0)
