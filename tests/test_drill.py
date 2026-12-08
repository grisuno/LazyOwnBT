"""TDD for DRILL-001 - red/blue drill harness."""

from __future__ import annotations

import json
import shlex
import sys
from pathlib import Path

import pytest

from lazyownbt.drill import DrillConfig, DrillRunner


def _runner(tmp_path: Path, **overrides) -> DrillRunner:
    defaults = dict(workdir=str(tmp_path / "drill"), rounds=8)
    defaults.update(overrides)
    return DrillRunner(DrillConfig(**defaults))


def test_simulated_drill_detects_and_stops(tmp_path: Path):
    report = _runner(tmp_path).run()
    assert report.mode == "simulated"
    assert report.stopped is True
    assert report.steps_executed >= 1
    assert report.steps_detected == report.steps_executed
    assert report.detection_rate == 1.0
    assert report.prevented_steps > 0
    assert report.first_detection_round >= 1
    assert report.residual_artifacts == []


def test_simulated_drill_neutralizes_artifacts(tmp_path: Path):
    report = _runner(tmp_path, stop_red_on_detection=False).run()
    assert report.steps_executed == report.steps_total
    assert report.steps_stopped >= 2
    assert report.residual_artifacts == []
    kinds = {outcome.action.kind for outcome in report.actions}
    assert {"quarantine", "kill"} <= kinds


def test_external_red_command_is_detected_and_terminated(tmp_path: Path):
    script = (
        "import json, time\n"
        "print(json.dumps({'kind': 'http', 'fields': {'method': 'POST', 'uri': '/report/', "
        "'headers': {'X-Signature': 'a' * 64}, 'remote_addr': '127.0.0.1'}}), flush=True)\n"
        "time.sleep(30)\n"
    )
    red_cmd = f"{shlex.quote(sys.executable)} -c {shlex.quote(script)}"
    report = _runner(
        tmp_path,
        red_cmd=red_cmd,
        rounds=6,
        timeout_s=15.0,
        round_interval_s=0.05,
    ).run()
    assert report.mode == "external"
    assert report.stopped is True
    assert report.steps_detected >= 1


def test_external_red_command_is_killed_even_without_stop(tmp_path: Path):
    red_cmd = f"{shlex.quote(sys.executable)} -c {shlex.quote('import time; time.sleep(30)')}"
    report = _runner(
        tmp_path,
        red_cmd=red_cmd,
        rounds=1,
        timeout_s=5.0,
        round_interval_s=0.01,
        stop_red_on_detection=False,
    ).run()
    assert report.mode == "external"
    assert report.stopped is False


def test_remote_target_requires_explicit_flag(tmp_path: Path):
    with pytest.raises(ValueError):
        _runner(tmp_path, target="10.10.10.10").run()


def test_remote_target_allowed_with_flag(tmp_path: Path):
    report = _runner(tmp_path, target="10.10.10.10", allow_remote=True, rounds=1).run()
    assert report.target == "10.10.10.10"


def test_dry_run_detects_but_does_not_neutralize(tmp_path: Path):
    report = _runner(tmp_path, dry_run=True, stop_red_on_detection=False).run()
    assert report.steps_detected == report.steps_executed
    assert report.steps_stopped == 0
    assert all(outcome.status in {"dry_run", "skipped", "executed"} for outcome in report.actions)


def test_report_serialization(tmp_path: Path):
    report = _runner(tmp_path).run()
    payload = report.to_dict()
    json.dumps(payload)
    assert 0.0 <= payload["detection_rate"] <= 1.0
    assert 0.0 <= payload["stop_rate"] <= 1.0
