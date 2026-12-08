"""TDD for LOOP-001 - workers, sandbox, steering, per-task kill, multi-target."""

from __future__ import annotations

import threading
import time
from pathlib import Path

from lazyownbt.defense_loop import (
    DefenseLoop,
    LoopBudget,
    LoopConfig,
    LoopLedger,
    Sandbox,
)
from lazyownbt.detection.events import http_event


def _config(tmp_path: Path, **overrides) -> LoopConfig:
    defaults = dict(
        target="127.0.0.1",
        db_path=str(tmp_path / "loop.db"),
        stop_file=str(tmp_path / "loop.stop"),
        collect_processes=False,
        collect_connections=False,
        sandbox_root=str(tmp_path / "sandbox"),
        budget=LoopBudget(rounds=2, max_actions=20, timeout_s=60.0),
    )
    defaults.update(overrides)
    return LoopConfig(**defaults)


def _loop(tmp_path: Path, **overrides) -> DefenseLoop:
    return DefenseLoop(config=_config(tmp_path, **overrides))


def test_multi_target_runs_one_task_per_target(tmp_path: Path):
    loop = _loop(tmp_path, workers=2)
    report = loop.run_multi(
        targets=["host-a", "host-b"],
        events_by_target={
            "host-a": [http_event("GET", "/")],
            "host-b": [http_event("POST", "/report/")],
        },
        rounds=1,
    )
    assert report.targets == ["host-a", "host-b"]
    assert report.workers == 2
    assert len(report.tasks) == 2
    assert {task.target for task in report.tasks} == {"host-a", "host-b"}
    assert len({task.run_id for task in report.tasks}) == 2
    assert report.detections >= 1
    assert len(loop.list_tasks()) == 2


def test_workers_run_tasks_concurrently(tmp_path: Path):
    loop = _loop(tmp_path, workers=2)
    barrier = threading.Barrier(2, timeout=5)

    def rendezvous():
        barrier.wait()
        yield http_event("GET", "/")

    started = time.monotonic()
    report = loop.run_multi(
        targets=["host-a", "host-b"],
        events_by_target={"host-a": rendezvous(), "host-b": rendezvous()},
        rounds=1,
    )
    elapsed = time.monotonic() - started
    assert len(report.tasks) == 2
    assert elapsed < 3.0


def test_worker_count_is_capped_by_targets(tmp_path: Path):
    loop = _loop(tmp_path, workers=8)
    report = loop.run_multi(targets=["a", "b", "c"], rounds=1)
    assert report.workers == 3


def test_sandbox_layout_and_containment(tmp_path: Path):
    sandbox = Sandbox.create(tmp_path / "sandbox", "task/with:weird id")
    assert sandbox.quarantine_dir.is_dir()
    assert sandbox.report_dir.is_dir()
    assert sandbox.trace_path.parent.is_dir()
    assert sandbox.contains(sandbox.quarantine_dir / "x.bin")
    assert not sandbox.contains(tmp_path / "outside")


def test_sandbox_isolates_response_artifacts(tmp_path: Path):
    loop = _loop(tmp_path, dry_run=False)
    dropped = tmp_path / "tmp" / ".lazyown_beacon"
    dropped.parent.mkdir(parents=True)
    dropped.write_text("beacon", encoding="utf-8")
    report = loop.run(events=[http_event("GET", "/"), _file_event(dropped)], rounds=1)
    assert not dropped.exists()
    sandbox = Sandbox.create(tmp_path / "sandbox", report.run_id)
    quarantined = list(sandbox.quarantine_dir.iterdir())
    assert quarantined
    assert sandbox.trace_path.exists()


def _file_event(path: Path):
    from lazyownbt.detection.events import file_event

    return file_event(str(path))


def test_steering_changes_stop_threshold(tmp_path: Path):
    loop = _loop(tmp_path, stop_on_severity="high")
    task_id = loop.new_task_id("127.0.0.1")
    loop.registry.start_task(task_id, "127.0.0.1", 2)
    loop.steer_task(task_id, {"stop_on_severity": "critical"})
    report = loop.run_task(task_id, "127.0.0.1", [http_event("GET", "/stage/beacon")], rounds=2)
    assert report.reason == "budget"
    assert report.rounds_run == 2


def test_without_steering_same_event_stops(tmp_path: Path):
    loop = _loop(tmp_path, stop_on_severity="high")
    report = loop.run(events=[http_event("GET", "/stage/beacon")], rounds=2)
    assert report.reason == "severity_threshold"
    assert report.rounds_run == 1


def test_kill_task_stops_run(tmp_path: Path):
    loop = _loop(tmp_path)
    task_id = loop.new_task_id("127.0.0.1")
    loop.registry.start_task(task_id, "127.0.0.1", 3)
    assert loop.kill_task(task_id) is True
    report = loop.run_task(task_id, "127.0.0.1", [http_event("GET", "/")], rounds=3)
    assert report.reason == "task_killed"
    assert report.rounds_run == 0
    assert report.status == "killed"
    assert loop.registry.get(task_id).status == "killed"


def test_kill_unknown_task_returns_false(tmp_path: Path):
    assert _loop(tmp_path).kill_task("does-not-exist") is False


def test_pause_and_resume_steering(tmp_path: Path):
    loop = _loop(tmp_path)
    task_id = loop.new_task_id("127.0.0.1")
    control = loop.registry.start_task(task_id, "127.0.0.1", 1)
    loop.steer_task(task_id, {"paused": True})
    assert control.wait_until_ready(time.monotonic() + 0.2) is False
    loop.steer_task(task_id, {"paused": False})
    assert control.wait_until_ready(time.monotonic() + 1.0) is True


def test_steering_merges_keys(tmp_path: Path):
    loop = _loop(tmp_path)
    task_id = loop.new_task_id("127.0.0.1")
    loop.registry.start_task(task_id, "127.0.0.1", 1)
    loop.steer_task(task_id, {"note": "focus beacon"})
    merged = loop.steer_task(task_id, {"stop_on_severity": "critical"})
    assert merged == {"note": "focus beacon", "stop_on_severity": "critical"}


def test_task_state_tracks_progress(tmp_path: Path):
    loop = _loop(tmp_path)
    report = loop.run(events=[http_event("POST", "/report/")], rounds=1)
    state = loop.registry.get(report.run_id)
    assert state is not None
    assert state.status == "done"
    assert state.rounds_done == 1
    assert state.detections >= 1


def test_run_multi_defaults_sandbox_under_db(tmp_path: Path):
    loop = _loop(tmp_path, sandbox_root="")
    loop.run_multi(targets=["a"], rounds=1)
    assert loop.config.sandbox_root
    assert Path(loop.config.sandbox_root).is_dir()


def test_ledger_lists_tasks(tmp_path: Path):
    loop = _loop(tmp_path)
    loop.run(events=[http_event("GET", "/")], rounds=1)
    rows = LoopLedger(str(tmp_path / "loop.db")).fetch_tasks()
    assert len(rows) == 1
