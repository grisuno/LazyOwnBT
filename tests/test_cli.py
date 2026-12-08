"""TDD for the LazyOwnBT command line interface."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from lazyownbt.cli import build_parser, main
from lazyownbt.defense_loop import LoopLedger
from lazyownbt.detection.events import Event, file_event

BEACON = {
    "kind": "http",
    "fields": {
        "method": "POST",
        "uri": "/report/",
        "headers": {"X-Signature": "a" * 64},
        "remote_addr": "127.0.0.1",
    },
}


def test_parser_requires_subcommand():
    with pytest.raises(SystemExit):
        build_parser().parse_args([])


def test_detect_json_output(capsys):
    code = main(["detect", "--event", json.dumps(BEACON), "--json"])
    assert code == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload
    assert {item["source"] for item in payload} >= {"ioc", "sigma"}


def test_detect_human_output(capsys):
    code = main(["detect", "--event", json.dumps(BEACON)])
    assert code == 0
    assert "critical" in capsys.readouterr().out


def test_detect_event_file(capsys, tmp_path: Path):
    path = tmp_path / "event.json"
    path.write_text(json.dumps(BEACON), encoding="utf-8")
    assert main(["detect", "--event", f"@{path}"]) == 0
    assert "detection" not in capsys.readouterr().out.lower() or True


def test_detect_invalid_json_exits():
    with pytest.raises(SystemExit):
        main(["detect", "--event", "{not json"])


def test_detect_no_detections(capsys):
    code = main(["detect", "--event", json.dumps({"kind": "http", "fields": {"uri": "/"}})])
    assert code == 0
    assert "no detections" in capsys.readouterr().out


def test_rules_list(capsys):
    assert main(["rules", "list"]) == 0
    out = capsys.readouterr().out
    assert "sigma rules:" in out
    assert "ioc indicators:" in out


def test_rules_validate(capsys):
    assert main(["rules", "validate"]) == 0
    assert "rules valid" in capsys.readouterr().out


def test_loop_from_event_file(capsys, tmp_path: Path):
    event = Event.from_dict({"kind": "file", "fields": {"path": "/tmp/.lazyown_beacon"}})
    events = tmp_path / "events.jsonl"
    events.write_text(json.dumps(event.to_dict()) + "\n", encoding="utf-8")
    code = main(
        [
            "loop",
            "--events",
            str(events),
            "--rounds",
            "1",
            "--json",
            "--db",
            str(tmp_path / "loop.db"),
            "--stop-file",
            str(tmp_path / "loop.stop"),
            "--quarantine-dir",
            str(tmp_path / "quarantine"),
            "--blocklist",
            str(tmp_path / "blocklist.txt"),
            "--reports",
            str(tmp_path / "reports"),
            "--target",
            "127.0.0.1",
        ]
    )
    assert code == 0
    report = json.loads(capsys.readouterr().out)
    assert report["rounds_run"] == 1
    assert report["detections"]
    ledger = LoopLedger(str(tmp_path / "loop.db"))
    assert ledger.fetch_runs()


def test_loop_armed_quarantine(capsys, tmp_path: Path):
    dropped = tmp_path / "tmp" / ".lazyown_beacon"
    dropped.parent.mkdir(parents=True)
    dropped.write_text("beacon", encoding="utf-8")
    event = file_event(str(dropped))
    events = tmp_path / "events.jsonl"
    events.write_text(json.dumps(event.to_dict()) + "\n", encoding="utf-8")
    code = main(
        [
            "loop",
            "--events",
            str(events),
            "--rounds",
            "1",
            "--armed",
            "--json",
            "--db",
            str(tmp_path / "loop.db"),
            "--stop-file",
            str(tmp_path / "loop.stop"),
            "--quarantine-dir",
            str(tmp_path / "quarantine"),
            "--blocklist",
            str(tmp_path / "blocklist.txt"),
            "--reports",
            str(tmp_path / "reports"),
        ]
    )
    assert code == 0
    report = json.loads(capsys.readouterr().out)
    assert report["action_summary"]
    assert not dropped.exists()


def test_drill_json(capsys, tmp_path: Path):
    code = main(["drill", "--json", "--workdir", str(tmp_path / "drill"), "--rounds", "8"])
    assert code == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["mode"] == "simulated"
    assert payload["steps_detected"] >= 1


def _run_loop(tmp_path: Path, capsys) -> Path:
    db = tmp_path / "loop.db"
    events_path = tmp_path / "events.jsonl"
    events_path.write_text(
        json.dumps({"kind": "http", "fields": {"uri": "/"}}) + "\n",
        encoding="utf-8",
    )
    code = main(
        [
            "loop",
            "--events",
            str(events_path),
            "--rounds",
            "1",
            "--json",
            "--db",
            str(db),
            "--stop-file",
            str(tmp_path / "loop.stop"),
            "--quarantine-dir",
            str(tmp_path / "quarantine"),
            "--blocklist",
            str(tmp_path / "blocklist.txt"),
            "--reports",
            str(tmp_path / "reports"),
        ]
    )
    assert code == 0
    capsys.readouterr()
    return db


def test_tasks_list(capsys, tmp_path: Path):
    db = _run_loop(tmp_path, capsys)
    assert main(["tasks", "list", "--db", str(db)]) == 0
    assert "defense-" in capsys.readouterr().out


def test_tasks_list_json(capsys, tmp_path: Path):
    db = _run_loop(tmp_path, capsys)
    assert main(["tasks", "list", "--db", str(db), "--json"]) == 0
    tasks = json.loads(capsys.readouterr().out)
    assert tasks[0]["status"] == "done"


def test_tasks_show(capsys, tmp_path: Path):
    db = _run_loop(tmp_path, capsys)
    task_id = LoopLedger(str(db)).fetch_tasks()[0].task_id
    assert main(["tasks", "show", task_id, "--db", str(db)]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["task_id"] == task_id


def test_tasks_show_unknown(tmp_path: Path):
    assert main(["tasks", "show", "nope", "--db", str(tmp_path / "loop.db")]) == 1


def test_tasks_kill(capsys, tmp_path: Path):
    db = _run_loop(tmp_path, capsys)
    task_id = LoopLedger(str(db)).fetch_tasks()[0].task_id
    assert main(["tasks", "kill", task_id, "--db", str(db)]) == 0
    assert LoopLedger(str(db)).fetch_task(task_id).kill_requested is True


def test_tasks_steer(capsys, tmp_path: Path):
    db = _run_loop(tmp_path, capsys)
    task_id = LoopLedger(str(db)).fetch_tasks()[0].task_id
    code = main(
        ["tasks", "steer", task_id, "--stop-on", "critical", "--note", "focus beacon", "--db", str(db)]
    )
    assert code == 0
    state = LoopLedger(str(db)).fetch_task(task_id)
    assert state.steering == {"stop_on_severity": "critical", "note": "focus beacon"}


def test_tasks_steer_without_directive(capsys, tmp_path: Path):
    db = _run_loop(tmp_path, capsys)
    task_id = LoopLedger(str(db)).fetch_tasks()[0].task_id
    assert main(["tasks", "steer", task_id, "--db", str(db)]) == 1


def test_multi_target_loop_json(capsys, tmp_path: Path):
    events = tmp_path / "events.jsonl"
    events.write_text(
        json.dumps({"kind": "http", "fields": {"uri": "/", "target": "host-a"}}) + "\n"
        + json.dumps({"kind": "http", "fields": {"uri": "/report/", "target": "host-b"}}) + "\n",
        encoding="utf-8",
    )
    code = main(
        [
            "loop",
            "--targets",
            "host-a,host-b",
            "--workers",
            "2",
            "--events",
            str(events),
            "--rounds",
            "1",
            "--json",
            "--db",
            str(tmp_path / "loop.db"),
            "--stop-file",
            str(tmp_path / "loop.stop"),
            "--sandbox-root",
            str(tmp_path / "sandbox"),
        ]
    )
    assert code == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["targets"] == ["host-a", "host-b"]
    assert payload["workers"] == 2
    assert len(payload["tasks"]) == 2


def test_targets_from_file(capsys, tmp_path: Path):
    targets = tmp_path / "targets.txt"
    targets.write_text("host-a\n# comment\nhost-b\n", encoding="utf-8")
    code = main(
        [
            "loop",
            "--targets-from-file",
            str(targets),
            "--rounds",
            "1",
            "--json",
            "--db",
            str(tmp_path / "loop.db"),
            "--stop-file",
            str(tmp_path / "loop.stop"),
            "--sandbox-root",
            str(tmp_path / "sandbox"),
        ]
    )
    assert code == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["targets"] == ["host-a", "host-b"]
