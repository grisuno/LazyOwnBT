"""Red/blue drill harness.

The drill points an adversary emulator at the defensive loop and measures
how fast it detects and stops each step. Two red sides are supported:

- The default simulator replays the observable footprint of the LazyOwn
  autonomous loop (staging, beacon check-in with HMAC header, dashboard
  polling, persistence, implant execution, log exfiltration) with real
  but benign artifacts: a sleeping child process and a file under the
  drill workspace.
- ``red_cmd`` runs an external command (argv list, no shell, own process
  group). It is monitored through its process tree and network
  connections, and may also emit JSON-lines events on stdout. This is how
  a real LazyOwn or ARTEX auto loop is pointed at localhost.

Contract: DRILL-001 (see ``specs/drill.md``).
"""

from __future__ import annotations

import json
import logging
import os
import queue
import shlex
import signal
import subprocess
import sys
import tempfile
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from lazyownbt.defense_loop import DefenseLoop, LoopBudget, LoopConfig
from lazyownbt.detection.engine import Detection, DetectionEngine
from lazyownbt.detection.events import (
    Event,
    collect_connections,
    file_event,
    http_event,
    network_event,
    process_event,
)
from lazyownbt.response import Responder, ResponsePolicy, ResponseResult

logger = logging.getLogger("lazyownbt.drill")

LOOPBACK_HOSTS = {"127.0.0.1", "::1", "localhost"}


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


@dataclass
class Artifact:
    """A side effect the drill can verify was stopped.

    Attributes:
        kind: ``process`` or ``file``.
        path: File path for ``file`` artifacts.
        pid: Process id for ``process`` artifacts.
    """

    kind: str
    path: str = ""
    pid: int = 0

    def still_present(self) -> bool:
        """Whether the artifact survived (process alive or file exists)."""
        if self.kind == "file":
            return bool(self.path) and Path(self.path).exists()
        if self.kind == "process" and self.pid > 0:
            _reap(self.pid)
            try:
                os.kill(self.pid, 0)
                return True
            except ProcessLookupError:
                return False
            except PermissionError:
                return True
        return False

    def cleanup(self) -> None:
        """Best-effort removal of the artifact."""
        if self.kind == "file" and self.path:
            try:
                Path(self.path).unlink()
            except OSError:
                pass
        if self.kind == "process" and self.pid > 0:
            try:
                os.kill(self.pid, signal.SIGKILL)
            except (ProcessLookupError, PermissionError):
                pass
            _reap(self.pid)


@dataclass
class RedStep:
    """One adversary step with its telemetry and side effect."""

    name: str
    technique: str
    description: str
    events: list[Event] = field(default_factory=list)
    artifact: Artifact | None = None


@dataclass
class DrillConfig:
    """Settings for :class:`DrillRunner`.

    Attributes:
        target: Defended host; must be loopback unless ``allow_remote``.
        stop_on_severity: Detection severity that stops the red side.
        dry_run: Disable destructive responses (detection still runs).
        use_llm: Enable the model planner in the defense loop.
        rounds: Maximum defense rounds (one per red step by default).
        workdir: Workspace for artifacts; a temporary directory when empty.
        db_path: Ledger path; inside ``workdir`` when empty.
        red_cmd: External red command line (shlex-split, no shell).
        allow_remote: Permit a non-loopback target.
        stop_red_on_detection: Terminate the red chain once the loop
            reports a stop condition.
        round_interval_s: Pause between external-red monitoring rounds.
        timeout_s: Wall clock cap for an external red run.
    """

    target: str = "127.0.0.1"
    stop_on_severity: str = "high"
    dry_run: bool = False
    use_llm: bool = False
    rounds: int = 8
    workdir: str = ""
    db_path: str = ""
    red_cmd: str = ""
    allow_remote: bool = False
    stop_red_on_detection: bool = True
    round_interval_s: float = 0.1
    timeout_s: float = 30.0


@dataclass
class DrillReport:
    """Scorecard of one drill."""

    run_id: str
    target: str
    mode: str
    started_at: str
    finished_at: str = ""
    steps_total: int = 0
    steps_executed: int = 0
    steps_detected: int = 0
    steps_stopped: int = 0
    prevented_steps: int = 0
    first_detection_round: int = 0
    stopped: bool = False
    detections: list[Detection] = field(default_factory=list)
    actions: list[ResponseResult] = field(default_factory=list)
    residual_artifacts: list[str] = field(default_factory=list)

    @property
    def detection_rate(self) -> float:
        """Detected steps over executed steps (0.0 when nothing ran)."""
        return (self.steps_detected / self.steps_executed) if self.steps_executed else 0.0

    @property
    def stop_rate(self) -> float:
        """Neutralized or prevented steps over total steps (0.0 when empty)."""
        if not self.steps_total:
            return 0.0
        return (self.steps_stopped + self.prevented_steps) / self.steps_total

    def to_dict(self) -> dict[str, Any]:
        """Serialize the scorecard for the CLI and reports."""
        return {
            "run_id": self.run_id,
            "target": self.target,
            "mode": self.mode,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "steps_total": self.steps_total,
            "steps_executed": self.steps_executed,
            "steps_detected": self.steps_detected,
            "steps_stopped": self.steps_stopped,
            "prevented_steps": self.prevented_steps,
            "detection_rate": round(self.detection_rate, 3),
            "stop_rate": round(self.stop_rate, 3),
            "first_detection_round": self.first_detection_round,
            "stopped": self.stopped,
            "residual_artifacts": list(self.residual_artifacts),
            "detections": [item.to_dict() for item in self.detections],
            "actions": [item.to_dict() for item in self.actions],
        }


class DrillRunner:
    """Executes a red/blue drill against a :class:`DefenseLoop`.

    Args:
        config: Drill settings.
        engine: Detection engine shared with the loop; bundled rules when
            omitted.
    """

    def __init__(self, config: DrillConfig | None = None, engine: DetectionEngine | None = None) -> None:
        self.config = config or DrillConfig()
        self.engine = engine or DetectionEngine.from_defaults()
        self._workdir = Path(self.config.workdir) if self.config.workdir else Path(
            tempfile.mkdtemp(prefix="lazyownbt-drill-")
        )
        self._workdir.mkdir(parents=True, exist_ok=True)
        self._db_path = self.config.db_path or str(self._workdir / "drill.db")
        self._children: list[subprocess.Popen] = []

    @property
    def workdir(self) -> Path:
        """Workspace holding artifacts, quarantine and the ledger."""
        return self._workdir

    def run(self) -> DrillReport:
        """Run the configured drill and return the scorecard."""
        self._validate_target()
        run_id = f"drill-{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S')}-{os.getpid()}"
        if self.config.red_cmd:
            return self._run_external(run_id)
        return self._run_simulated(run_id)

    def _validate_target(self) -> None:
        if self.config.target in LOOPBACK_HOSTS or self.config.allow_remote:
            return
        raise ValueError(
            f"target {self.config.target!r} is not loopback; pass allow_remote=True explicitly"
        )

    def _loop(self, rounds: int) -> DefenseLoop:
        policy = ResponsePolicy(
            enabled=not self.config.dry_run,
            allow_kill=not self.config.dry_run,
            allow_block=not self.config.dry_run,
            allow_quarantine=True,
            quarantine_dir=str(self._workdir / "quarantine"),
            blocklist_path=str(self._workdir / "blocklist.txt"),
            report_dir=str(self._workdir / "reports"),
        )
        loop_config = LoopConfig(
            target=self.config.target,
            stop_on_severity=self.config.stop_on_severity,
            use_llm=self.config.use_llm,
            dry_run=self.config.dry_run,
            db_path=self._db_path,
            stop_file=str(self._workdir / "loop.stop"),
            collect_processes=False,
            collect_connections=False,
            budget=LoopBudget(rounds=rounds, max_actions=max(rounds * 8, 32), timeout_s=120.0),
        )
        loop = DefenseLoop(config=loop_config, engine=self.engine)
        loop.responder = Responder(policy=policy, audit=loop.responder.audit)
        return loop

    def _simulated_steps(self) -> list[RedStep]:
        tmp_dir = self._workdir / "tmp"
        tmp_dir.mkdir(parents=True, exist_ok=True)
        persistence = tmp_dir / ".lazyown_beacon"
        persistence.write_text("client_id=lazyown_auto\nc2=http://127.0.0.1:4444\n", encoding="utf-8")

        child = subprocess.Popen(
            [sys.executable, "-c", "import time; time.sleep(120)"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        self._children.append(child)

        return [
            RedStep(
                name="recon",
                technique="T1595",
                description="Probe the lab C2 port",
                events=[network_event("127.0.0.1", 4444, pid=0, process="nmap", source="drill")],
            ),
            RedStep(
                name="staging",
                technique="T1105",
                description="Fetch the staged beacon",
                events=[http_event("GET", "/stage/beacon", remote_addr="127.0.0.1", source="drill")],
            ),
            RedStep(
                name="checkin",
                technique="T1071.001",
                description="Beacon check-in with HMAC signature",
                events=[
                    http_event(
                        "POST",
                        "/report/",
                        headers={"X-Signature": "a" * 64, "User-Agent": "lazyown-beacon"},
                        remote_addr="127.0.0.1",
                        body="encrypted-report",
                        source="drill",
                    )
                ],
            ),
            RedStep(
                name="poll",
                technique="T1071.001",
                description="Pull queued commands from the C2",
                events=[
                    http_event(
                        "GET",
                        "/api/beacon_results/lazyown_auto",
                        remote_addr="127.0.0.1",
                        source="drill",
                    )
                ],
            ),
            RedStep(
                name="persistence",
                technique="T1543",
                description="Drop a persistence artifact",
                events=[file_event(str(persistence), operation="created", source="drill")],
                artifact=Artifact(kind="file", path=str(persistence)),
            ),
            RedStep(
                name="execution",
                technique="T1059",
                description="Run the implant process",
                events=[
                    process_event(
                        "lazyown_beacon",
                        pid=child.pid,
                        ppid=os.getpid(),
                        exe=sys.executable,
                        cmdline=f"{sys.executable} -c beacon /tmp/.lazyown_beacon",
                        user="drill",
                        source="drill",
                    )
                ],
                artifact=Artifact(kind="process", pid=child.pid),
            ),
            RedStep(
                name="exfiltration",
                technique="T1041",
                description="Exfiltrate logs over the C2 channel",
                events=[
                    http_event(
                        "POST",
                        "/log/YmVhY29uLWRhdGE=",
                        remote_addr="127.0.0.1",
                        source="drill",
                    )
                ],
            ),
        ]

    def _run_simulated(self, run_id: str) -> DrillReport:
        report = DrillReport(
            run_id=run_id,
            target=self.config.target,
            mode="simulated",
            started_at=_utc_now(),
        )
        steps = self._simulated_steps()
        report.steps_total = len(steps)
        loop = self._loop(rounds=min(self.config.rounds, len(steps)))
        executed_artifacts: list[Artifact] = []

        try:
            for round_no, step in enumerate(steps, start=1):
                if loop.stopped:
                    break
                result = loop.run_round(step.events, round_no, run_id=run_id)
                report.steps_executed += 1
                report.detections.extend(result.detections)
                report.actions.extend(result.actions)
                if result.detections:
                    report.steps_detected += 1
                    if not report.first_detection_round:
                        report.first_detection_round = round_no
                if step.artifact is not None:
                    executed_artifacts.append(step.artifact)
                    if result.detections and not step.artifact.still_present():
                        report.steps_stopped += 1
                if result.stop and self.config.stop_red_on_detection:
                    report.stopped = True
                    break
        finally:
            for artifact in executed_artifacts:
                if artifact.still_present():
                    report.residual_artifacts.append(
                        artifact.path if artifact.kind == "file" else f"pid:{artifact.pid}"
                    )
                artifact.cleanup()
            for step in steps:
                if step.artifact is not None and step.artifact not in executed_artifacts:
                    step.artifact.cleanup()
            self._reap_children()

        if report.stopped:
            report.prevented_steps = max(0, report.steps_total - report.steps_executed)
        report.finished_at = _utc_now()
        return report

    def _run_external(self, run_id: str) -> DrillReport:
        report = DrillReport(
            run_id=run_id,
            target=self.config.target,
            mode="external",
            started_at=_utc_now(),
        )
        argv = shlex.split(self.config.red_cmd)
        if not argv:
            raise ValueError("red_cmd is empty")
        loop = self._loop(rounds=self.config.rounds)
        stream: queue.Queue[Event] = queue.Queue()
        proc = subprocess.Popen(  # noqa: S603 - explicit operator-supplied argv, no shell
            argv,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            start_new_session=True,
        )
        reader = threading.Thread(target=_read_json_events, args=(proc, stream), daemon=True)
        reader.start()
        deadline = time.monotonic() + self.config.timeout_s
        round_no = 0
        try:
            while proc.poll() is None and time.monotonic() < deadline and round_no < self.config.rounds:
                round_no += 1
                events = self._red_events(proc.pid, stream)
                result = loop.run_round(events, round_no, run_id=run_id)
                report.steps_executed += 1
                report.steps_total = max(report.steps_total, round_no)
                report.detections.extend(result.detections)
                report.actions.extend(result.actions)
                if result.detections:
                    report.steps_detected += 1
                    if not report.first_detection_round:
                        report.first_detection_round = round_no
                if result.stop and self.config.stop_red_on_detection:
                    report.stopped = True
                    _terminate_group(proc)
                    break
                time.sleep(self.config.round_interval_s)
        finally:
            if proc.poll() is None:
                _terminate_group(proc)
            proc.wait(timeout=5)
            if proc.stdout is not None:
                proc.stdout.close()
            reader.join(timeout=2)
        report.finished_at = _utc_now()
        return report

    def _reap_children(self) -> None:
        for proc in self._children:
            if proc.poll() is None:
                proc.kill()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                continue
        self._children.clear()

    @staticmethod
    def _red_events(pid: int, stream: queue.Queue[Event]) -> list[Event]:
        events: list[Event] = []
        while True:
            try:
                events.append(stream.get_nowait())
            except queue.Empty:
                break
        try:
            import psutil
        except ImportError:
            return events
        try:
            root = psutil.Process(pid)
            tree = [root, *root.children(recursive=True)]
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            return events
        pids = {process.pid for process in tree}
        for process in tree:
            try:
                info = process.as_dict(attrs=["pid", "ppid", "name", "exe", "cmdline", "username"])
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue
            events.append(
                process_event(
                    str(info.get("name") or ""),
                    pid=int(info.get("pid") or 0),
                    ppid=int(info.get("ppid") or 0),
                    exe=str(info.get("exe") or ""),
                    cmdline=" ".join(info.get("cmdline") or []),
                    user=str(info.get("username") or ""),
                    source="drill:red_tree",
                )
            )
        for conn in collect_connections():
            if int(conn.get("pid") or 0) in pids:
                events.append(conn)
        return events


def _reap(pid: int) -> None:
    try:
        os.waitpid(pid, os.WNOHANG)
    except (ChildProcessError, OSError):
        pass


def _read_json_events(proc: subprocess.Popen, stream: queue.Queue[Event]) -> None:
    if proc.stdout is None:
        return
    for line in proc.stdout:
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            data = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(data, dict):
            stream.put(Event.from_dict(data))


def _terminate_group(proc: subprocess.Popen) -> None:
    try:
        os.killpg(os.getpgid(proc.pid), signal.SIGTERM)
    except (ProcessLookupError, PermissionError):
        return
    try:
        proc.wait(timeout=3)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            pass


def run_drill(config: DrillConfig | None = None, engine: DetectionEngine | None = None) -> DrillReport:
    """Convenience wrapper around :class:`DrillRunner`."""
    return DrillRunner(config=config, engine=engine).run()


__all__ = [
    "Artifact",
    "DrillConfig",
    "DrillReport",
    "DrillRunner",
    "RedStep",
    "run_drill",
]
