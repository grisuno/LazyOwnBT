"""TDD for LOOP-001 - autonomous defensive loop."""

from __future__ import annotations

from pathlib import Path

from lazyownbt.audit import AuditLog
from lazyownbt.defense_loop import (
    PHASES,
    DefenseLoop,
    LoopBudget,
    LoopConfig,
    LoopLedger,
)
from lazyownbt.detection.engine import Detection
from lazyownbt.detection.events import (
    Event,
    file_event,
    http_event,
    network_event,
    process_event,
)
from lazyownbt.response import Responder, ResponsePolicy


class FakeLLM:
    """Deterministic stand-in for the local model client."""

    def __init__(self, payload):
        self.payload = payload
        self.calls = 0

    def complete_json(self, system: str, user: str):
        self.calls += 1
        return self.payload


def _config(tmp_path: Path, **overrides) -> LoopConfig:
    defaults = dict(
        target="127.0.0.1",
        db_path=str(tmp_path / "loop.db"),
        stop_file=str(tmp_path / "loop.stop"),
        collect_processes=False,
        collect_connections=False,
        quarantine_dir=str(tmp_path / "quarantine"),
        blocklist_path=str(tmp_path / "blocklist.txt"),
        report_dir=str(tmp_path / "reports"),
        budget=LoopBudget(rounds=3, max_actions=20, timeout_s=60.0),
    )
    defaults.update(overrides)
    return LoopConfig(**defaults)


def _beacon() -> Event:
    return http_event(
        "POST",
        "/report/",
        headers={"X-Signature": "f" * 64},
        remote_addr="127.0.0.1",
    )


def _loop(tmp_path: Path, **overrides) -> DefenseLoop:
    return DefenseLoop(config=_config(tmp_path, **overrides))


def test_phases_contract():
    assert PHASES == ("collect", "detect", "triage", "decide", "respond", "verify", "record")


def test_dry_run_by_default(tmp_path: Path):
    report = _loop(tmp_path).run(events=[_beacon()])
    assert report.detections
    assert report.actions
    assert all(outcome.status == "dry_run" for outcome in report.actions)
    assert report.rounds_run == 1


def test_every_phase_runs_in_order(tmp_path: Path):
    report = _loop(tmp_path).run(events=[_beacon()])
    phases = [record.phase for record in report.phases]
    assert phases == list(PHASES)


def test_round_budget_stops_after_n(tmp_path: Path):
    events = [http_event("GET", "/"), http_event("GET", "/other")]
    report = _loop(tmp_path, budget=LoopBudget(rounds=1, max_actions=20, timeout_s=60)).run(
        events=events
    )
    assert report.rounds_run == 1
    assert report.reason == "budget"


def test_timeout_budget(tmp_path: Path):
    report = _loop(tmp_path, budget=LoopBudget(rounds=3, max_actions=20, timeout_s=0.0)).run(
        events=[_beacon()]
    )
    assert report.rounds_run == 0
    assert report.reason == "timeout"


def test_kill_switch_file(tmp_path: Path):
    (tmp_path / "loop.stop").write_text("stop", encoding="utf-8")
    report = _loop(tmp_path).run(events=[_beacon()])
    assert report.rounds_run == 0
    assert report.reason == "kill_switch"


def test_stop_method(tmp_path: Path):
    loop = _loop(tmp_path)
    loop.stop()
    report = loop.run(events=[_beacon()])
    assert report.reason == "kill_switch"


def test_severity_threshold_stops(tmp_path: Path):
    report = _loop(tmp_path, stop_on_severity="high").run(events=[_beacon()])
    assert report.reason == "severity_threshold"
    assert report.highest_severity == "critical"


def test_ledger_persists_run_detections_and_actions(tmp_path: Path):
    loop = _loop(tmp_path)
    report = loop.run(events=[_beacon()])
    ledger = LoopLedger(str(tmp_path / "loop.db"))
    runs = ledger.fetch_runs()
    assert any(run["run_id"] == report.run_id for run in runs)
    assert ledger.fetch_detections(run_id=report.run_id)
    assert ledger.fetch_actions(run_id=report.run_id)


def test_action_budget_is_respected(tmp_path: Path):
    report = _loop(
        tmp_path,
        budget=LoopBudget(rounds=1, max_actions=1, timeout_s=60),
    ).run(events=[_beacon()])
    assert len(report.actions) == 1


def test_armed_quarantine_and_kill(tmp_path: Path):
    loop = _loop(tmp_path, dry_run=False)
    loop.responder = Responder(
        policy=ResponsePolicy(
            enabled=True,
            allow_kill=True,
            allow_block=True,
            quarantine_dir=str(tmp_path / "q"),
            blocklist_path=str(tmp_path / "blocklist.txt"),
            report_dir=str(tmp_path / "reports"),
        ),
        audit=AuditLog(str(tmp_path / "audit.db")),
    )
    dropped = tmp_path / "tmp" / ".lazyown_beacon"
    dropped.parent.mkdir(parents=True)
    dropped.write_text("beacon", encoding="utf-8")
    report = loop.run(events=[file_event(str(dropped))])
    quarantine = [outcome for outcome in report.actions if outcome.action.kind == "quarantine"]
    assert quarantine and quarantine[0].status == "executed"
    assert not dropped.exists()


def test_deduplicates_identical_detection_across_rounds(tmp_path: Path):
    loop = _loop(tmp_path)
    event = _beacon()
    first = loop.run_round([event], 1, run_id="r")
    second = loop.run_round([event], 2, run_id="r")
    assert first.actions
    assert second.detections
    assert second.actions == []


def test_default_action_mapping(tmp_path: Path):
    loop = _loop(tmp_path)
    event = file_event("/tmp/.lazyown_beacon")
    high_file = Detection("r", "t", "ioc", "high", 0.8, (), event)
    medium = Detection("r", "t", "ioc", "medium", 0.5, (), event)
    low = Detection("r", "t", "ioc", "low", 0.3, (), event)
    assert loop._default_action(high_file).kind == "quarantine"
    assert loop._default_action(medium).kind == "alert"
    assert loop._default_action(low).kind == "ignore"

    process_high = Detection("r", "t", "ioc", "high", 0.8, (), process_event("x", pid=123))
    assert loop._default_action(process_high).kind == "kill"
    assert loop._default_action(process_high).target == "123"

    network_high = Detection("r", "t", "ioc", "high", 0.8, (), network_event("10.1.2.3", 4444))
    assert loop._default_action(network_high).kind == "block"
    assert loop._default_action(network_high).target == "10.1.2.3"


def test_llm_override_is_applied(tmp_path: Path):
    fake = FakeLLM(
        {
            "decisions": [
                {"rule_id": "lazyown.file.beacon", "action": "snapshot", "target": "/tmp/.lazyown_beacon"}
            ]
        }
    )
    loop = DefenseLoop(config=_config(tmp_path, use_llm=True), llm=fake)
    report = loop.run(events=[file_event("/tmp/.lazyown_beacon")])
    assert any(outcome.action.kind == "snapshot" for outcome in report.actions)
    assert fake.calls >= 1


def test_llm_invalid_action_falls_back(tmp_path: Path):
    fake = FakeLLM({"decisions": [{"action": "launch-nuke", "target": "/tmp/.lazyown_beacon"}]})
    loop = DefenseLoop(config=_config(tmp_path, use_llm=True), llm=fake)
    report = loop.run(events=[file_event("/tmp/.lazyown_beacon")])
    assert report.actions
    assert all(outcome.action.kind != "launch-nuke" for outcome in report.actions)
    assert any(outcome.action.kind == "quarantine" for outcome in report.actions)


def test_llm_target_must_be_a_candidate(tmp_path: Path):
    fake = FakeLLM({"decisions": [{"action": "kill", "target": "1"}]})
    loop = DefenseLoop(config=_config(tmp_path, use_llm=True), llm=fake)
    report = loop.run(events=[file_event("/tmp/.lazyown_beacon")])
    assert all(outcome.action.kind != "kill" for outcome in report.actions)


def test_report_serialization(tmp_path: Path):
    import json

    report = _loop(tmp_path).run(events=[_beacon()])
    json.dumps(report.to_dict())
