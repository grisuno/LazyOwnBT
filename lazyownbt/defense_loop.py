"""Autonomous defensive loop.

The loop mirrors the offensive auto loop's structure - bounded rounds, a
phase pipeline, workers, per-task steering and kill, a sandbox, a ledger
and a kill switch - but every phase is defensive: telemetry is collected,
detections are triaged, a response is chosen, executed under policy and
verified. A language model can take part in triage and planning, but only
inside a closed action schema and with a deterministic fallback.

Phases per round: ``collect -> detect -> triage -> decide -> respond ->
verify -> record``.

Contract: LOOP-001 (see ``specs/defense_loop.md``).
"""

from __future__ import annotations

import itertools
import json
import logging
import os
import re
import sqlite3
import threading
import time
from collections.abc import Iterable, Iterator, Mapping
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from lazyownbt.audit import AuditLog
from lazyownbt.detection.engine import SEVERITY_ORDER, Detection, DetectionEngine
from lazyownbt.detection.events import Event, collect_connections, collect_processes
from lazyownbt.llm import LocalLLM
from lazyownbt.response import (
    Responder,
    ResponseAction,
    ResponsePolicy,
    ResponseResult,
    summarize_results,
)

logger = logging.getLogger("lazyownbt.defense_loop")

PHASES = ("collect", "detect", "triage", "decide", "respond", "verify", "record")

PLANNER_ACTIONS = ("alert", "quarantine", "kill", "block", "snapshot", "ignore")

TASK_STATUSES = ("queued", "running", "paused", "killed", "done", "failed")

TASK_COLUMNS = frozenset(
    {"status", "rounds_done", "detections", "actions", "steering", "kill_requested", "error", "updated_at"}
)

PLANNER_SYSTEM_PROMPT = (
    "You are the planner of a defensive security loop. You receive detections "
    "produced by Sigma, YARA and IOC rules over normalized events. For each "
    "detection choose exactly one action from: alert, quarantine, kill, block, "
    "snapshot, ignore. Never invent targets: copy the target from the detection. "
    'Answer with strict JSON: {"decisions": [{"rule_id": "...", "action": '
    '"alert|quarantine|kill|block|snapshot|ignore", "target": "...", "reason": "..."}]}'
)

_SAFE_NAME = re.compile(r"[^A-Za-z0-9_.-]+")


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


@dataclass
class LoopBudget:
    """Hard limits for one loop run.

    Attributes:
        rounds: Maximum number of rounds.
        max_actions: Maximum number of response actions across the run.
        timeout_s: Wall-clock budget in seconds.
    """

    rounds: int = 3
    max_actions: int = 10
    timeout_s: float = 120.0


@dataclass
class LoopConfig:
    """Settings for :class:`DefenseLoop`.

    Attributes:
        target: Host or asset the loop defends (context for the planner).
        targets: Additional targets for :meth:`DefenseLoop.run_multi`.
        workers: Concurrent task workers used by ``run_multi``.
        sandbox_root: When set, every task runs inside its own workspace
            under this directory (quarantine, blocklist, reports, trace).
        stop_on_severity: Severity that ends the run once responded to.
        use_llm: Enable the optional model planner.
        dry_run: When ``True`` the responder never executes destructive
            actions.
        db_path: SQLite path for the ledger and the audit log.
        rules_dir: Rule directory; ``None`` uses the bundled rules.
        stop_file: Kill-switch file checked between phases.
        collect_processes: Snapshot processes when no events are supplied.
        collect_connections: Snapshot connections when no events are supplied.
        max_events_per_round: Cap applied to the collected batch.
        quarantine_dir: Destination for quarantined files.
        blocklist_path: File that upstream firewalls consume.
        report_dir: Directory for alerts and snapshots.
        budget: Round/action/time budget.
    """

    target: str = "localhost"
    targets: tuple[str, ...] = ()
    workers: int = 1
    sandbox_root: str = ""
    stop_on_severity: str = "high"
    use_llm: bool = False
    dry_run: bool = True
    db_path: str = "./defense_loop.db"
    rules_dir: str | None = None
    stop_file: str = field(
        default_factory=lambda: str(Path.home() / ".lazyownbt" / "loop.stop")
    )
    collect_processes: bool = True
    collect_connections: bool = True
    max_events_per_round: int = 500
    quarantine_dir: str = "./quarantine"
    blocklist_path: str = "./blocklist.txt"
    report_dir: str = "./reports"
    budget: LoopBudget = field(default_factory=LoopBudget)


@dataclass(frozen=True)
class PhaseRecord:
    """Timing and outcome of one phase execution."""

    round_no: int
    phase: str
    status: str
    detail: str
    duration_ms: int


@dataclass
class RoundResult:
    """Everything one round produced."""

    round_no: int
    detections: list[Detection] = field(default_factory=list)
    actions: list[ResponseResult] = field(default_factory=list)
    phases: list[PhaseRecord] = field(default_factory=list)
    triage: Mapping[str, Any] = field(default_factory=dict)
    events_seen: int = 0
    stop: bool = False
    stop_reason: str = ""

    @property
    def highest_severity(self) -> str:
        """Most severe detection severity in the round (``info`` if none)."""
        if not self.detections:
            return "info"
        return max(self.detections, key=lambda item: item.severity_rank).severity


@dataclass
class LoopReport:
    """Aggregate result of a loop run."""

    run_id: str
    target: str
    started_at: str
    finished_at: str = ""
    rounds_run: int = 0
    reason: str = "budget"
    detections: list[Detection] = field(default_factory=list)
    actions: list[ResponseResult] = field(default_factory=list)
    phases: list[PhaseRecord] = field(default_factory=list)
    events_seen: int = 0
    status: str = "done"

    @property
    def highest_severity(self) -> str:
        """Most severe detection across the run."""
        if not self.detections:
            return "info"
        return max(self.detections, key=lambda item: item.severity_rank).severity

    @property
    def action_summary(self) -> Mapping[str, int]:
        """Count of response results by status."""
        return summarize_results(self.actions)

    def to_dict(self) -> dict[str, Any]:
        """Serialize the report (phases are kept out of the payload)."""
        return {
            "run_id": self.run_id,
            "target": self.target,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "rounds_run": self.rounds_run,
            "reason": self.reason,
            "status": self.status,
            "events_seen": self.events_seen,
            "highest_severity": self.highest_severity,
            "detections": [item.to_dict() for item in self.detections],
            "actions": [item.to_dict() for item in self.actions],
            "action_summary": dict(self.action_summary),
        }


@dataclass
class MultiTargetReport:
    """Aggregate result of a multi-target run."""

    targets: list[str] = field(default_factory=list)
    workers: int = 1
    started_at: str = ""
    finished_at: str = ""
    tasks: list[LoopReport] = field(default_factory=list)

    @property
    def detections(self) -> int:
        """Total detections across tasks."""
        return sum(len(task.detections) for task in self.tasks)

    @property
    def actions(self) -> int:
        """Total response actions across tasks."""
        return sum(len(task.actions) for task in self.tasks)

    def to_dict(self) -> dict[str, Any]:
        """Serialize the aggregate report."""
        return {
            "targets": list(self.targets),
            "workers": self.workers,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "detections": self.detections,
            "actions": self.actions,
            "tasks": [task.to_dict() for task in self.tasks],
        }


@dataclass
class TaskState:
    """Persisted state of one defensive task.

    A task id equals the loop run id, so ledger rows, detections and
    actions from one task can be joined directly.
    """

    task_id: str
    target: str
    status: str = "queued"
    rounds_budget: int = 0
    rounds_done: int = 0
    detections: int = 0
    actions: int = 0
    steering: dict[str, Any] = field(default_factory=dict)
    kill_requested: bool = False
    created_at: str = field(default_factory=_utc_now)
    updated_at: str = field(default_factory=_utc_now)
    error: str = ""

    def to_dict(self) -> dict[str, Any]:
        """Serialize the task state."""
        return asdict(self)


@dataclass(frozen=True)
class Sandbox:
    """Per-task workspace isolating every response artifact.

    Layout::

        <root>/<task_id>/
            quarantine/
            reports/
            trace/loop.jsonl
            blocklist.txt
    """

    root: Path
    task_id: str

    @classmethod
    def create(cls, base: str | Path, task_id: str) -> Sandbox:
        """Create (or reuse) the workspace for ``task_id``."""
        safe = _SAFE_NAME.sub("_", task_id).strip("._") or "task"
        root = Path(base).expanduser() / safe
        for sub in ("quarantine", "reports", "trace"):
            (root / sub).mkdir(parents=True, exist_ok=True)
        return cls(root=root, task_id=task_id)

    @property
    def quarantine_dir(self) -> Path:
        """Quarantine destination."""
        return self.root / "quarantine"

    @property
    def report_dir(self) -> Path:
        """Alerts and snapshots destination."""
        return self.root / "reports"

    @property
    def blocklist_path(self) -> Path:
        """Blocklist consumed by upstream firewalls."""
        return self.root / "blocklist.txt"

    @property
    def trace_path(self) -> Path:
        """JSON-lines trace of every round."""
        return self.root / "trace" / "loop.jsonl"

    def contains(self, path: str | Path) -> bool:
        """Whether ``path`` resolves inside the sandbox root."""
        try:
            resolved = Path(path).resolve()
            root = self.root.resolve()
        except OSError:
            return False
        return resolved == root or root in resolved.parents

    def write_trace(self, record: Mapping[str, Any]) -> None:
        """Append one round record to the JSON-lines trace."""
        with self.trace_path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(dict(record), default=str, sort_keys=True) + "\n")


class LoopLedger:
    """SQLite persistence for tasks, runs, rounds, detections and actions."""

    _lock = threading.Lock()

    def __init__(self, db_path: str) -> None:
        self.db_path = db_path
        Path(db_path).parent.mkdir(parents=True, exist_ok=True)
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_db(self) -> None:
        with self._lock, self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS loop_tasks (
                    task_id TEXT PRIMARY KEY,
                    target TEXT NOT NULL,
                    status TEXT NOT NULL,
                    rounds_budget INTEGER NOT NULL DEFAULT 0,
                    rounds_done INTEGER NOT NULL DEFAULT 0,
                    detections INTEGER NOT NULL DEFAULT 0,
                    actions INTEGER NOT NULL DEFAULT 0,
                    steering TEXT NOT NULL DEFAULT '{}',
                    kill_requested INTEGER NOT NULL DEFAULT 0,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    error TEXT
                );
                CREATE TABLE IF NOT EXISTS loop_runs (
                    run_id TEXT PRIMARY KEY,
                    target TEXT NOT NULL,
                    started_at TEXT NOT NULL,
                    finished_at TEXT,
                    rounds_run INTEGER NOT NULL DEFAULT 0,
                    reason TEXT,
                    config TEXT,
                    summary TEXT
                );
                CREATE TABLE IF NOT EXISTS loop_rounds (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    run_id TEXT NOT NULL,
                    round_no INTEGER NOT NULL,
                    phase TEXT NOT NULL,
                    status TEXT NOT NULL,
                    detail TEXT,
                    duration_ms INTEGER NOT NULL,
                    timestamp TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS loop_detections (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    run_id TEXT NOT NULL,
                    round_no INTEGER NOT NULL,
                    rule_id TEXT NOT NULL,
                    source TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    score REAL NOT NULL,
                    title TEXT,
                    mitre TEXT,
                    event TEXT,
                    timestamp TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS loop_actions (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    run_id TEXT NOT NULL,
                    round_no INTEGER NOT NULL,
                    kind TEXT NOT NULL,
                    target TEXT,
                    status TEXT NOT NULL,
                    detail TEXT,
                    verified INTEGER NOT NULL,
                    reason TEXT,
                    timestamp TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_loop_detections_run
                    ON loop_detections(run_id, round_no);
                CREATE INDEX IF NOT EXISTS idx_loop_actions_run
                    ON loop_actions(run_id, round_no);
                """
            )

    def start_run(self, run_id: str, target: str, config: Mapping[str, Any]) -> None:
        """Insert a new run row."""
        with self._lock, self._connect() as conn:
            conn.execute(
                "INSERT OR REPLACE INTO loop_runs (run_id, target, started_at, config) "
                "VALUES (?, ?, ?, ?)",
                (run_id, target, _utc_now(), json.dumps(dict(config), default=str)),
            )

    def record_phase(self, run_id: str, record: PhaseRecord) -> None:
        """Persist one phase record."""
        with self._lock, self._connect() as conn:
            conn.execute(
                "INSERT INTO loop_rounds (run_id, round_no, phase, status, detail, duration_ms, timestamp) "
                "VALUES (?, ?, ?, ?, ?, ?, ?)",
                (
                    run_id,
                    record.round_no,
                    record.phase,
                    record.status,
                    record.detail,
                    record.duration_ms,
                    _utc_now(),
                ),
            )

    def record_detection(self, run_id: str, round_no: int, detection: Detection) -> None:
        """Persist one detection."""
        with self._lock, self._connect() as conn:
            conn.execute(
                "INSERT INTO loop_detections "
                "(run_id, round_no, rule_id, source, severity, score, title, mitre, event, timestamp) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    run_id,
                    round_no,
                    detection.rule_id,
                    detection.source,
                    detection.severity,
                    detection.score,
                    detection.title,
                    json.dumps(list(detection.mitre)),
                    json.dumps(detection.event.to_dict(), default=str),
                    _utc_now(),
                ),
            )

    def record_action(self, run_id: str, round_no: int, result: ResponseResult) -> None:
        """Persist one response result."""
        with self._lock, self._connect() as conn:
            conn.execute(
                "INSERT INTO loop_actions "
                "(run_id, round_no, kind, target, status, detail, verified, reason, timestamp) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    run_id,
                    round_no,
                    result.action.kind,
                    result.action.target,
                    result.status,
                    result.detail,
                    int(result.verified),
                    result.action.reason,
                    _utc_now(),
                ),
            )

    def finish_run(self, run_id: str, rounds_run: int, reason: str, summary: Mapping[str, Any]) -> None:
        """Close a run row."""
        with self._lock, self._connect() as conn:
            conn.execute(
                "UPDATE loop_runs SET finished_at = ?, rounds_run = ?, reason = ?, summary = ? "
                "WHERE run_id = ?",
                (_utc_now(), rounds_run, reason, json.dumps(dict(summary), default=str), run_id),
            )

    def upsert_task(self, task: TaskState) -> None:
        """Insert a task or refresh its status and budget."""
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO loop_tasks
                    (task_id, target, status, rounds_budget, rounds_done, detections,
                     actions, steering, kill_requested, created_at, updated_at, error)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(task_id) DO UPDATE SET
                    status = excluded.status,
                    rounds_budget = excluded.rounds_budget,
                    updated_at = excluded.updated_at
                """,
                (
                    task.task_id,
                    task.target,
                    task.status,
                    task.rounds_budget,
                    task.rounds_done,
                    task.detections,
                    task.actions,
                    json.dumps(task.steering, sort_keys=True, default=str),
                    int(task.kill_requested),
                    task.created_at,
                    task.updated_at,
                    task.error,
                ),
            )

    def fetch_task(self, task_id: str) -> TaskState | None:
        """Return one task state or ``None``."""
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM loop_tasks WHERE task_id = ?", (task_id,)).fetchone()
        return _task_from_row(row) if row is not None else None

    def fetch_tasks(self, limit: int = 50) -> list[TaskState]:
        """Return the most recent task states."""
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM loop_tasks ORDER BY created_at DESC LIMIT ?", (limit,)
            ).fetchall()
        return [_task_from_row(row) for row in rows]

    def update_task(self, task_id: str, **fields: Any) -> None:
        """Update whitelisted task columns."""
        clean = {key: value for key, value in fields.items() if key in TASK_COLUMNS}
        if not clean:
            return
        clean["updated_at"] = _utc_now()
        assignments = ", ".join(f"{key} = ?" for key in clean)
        with self._lock, self._connect() as conn:
            conn.execute(
                f"UPDATE loop_tasks SET {assignments} WHERE task_id = ?",  # noqa: S608 - keys are whitelisted
                (*clean.values(), task_id),
            )

    def request_kill(self, task_id: str) -> bool:
        """Mark a task for termination. Returns ``False`` for unknown tasks."""
        with self._lock, self._connect() as conn:
            cursor = conn.execute(
                "UPDATE loop_tasks SET kill_requested = 1, updated_at = ? WHERE task_id = ?",
                (_utc_now(), task_id),
            )
            return cursor.rowcount > 0

    def merge_steering(self, task_id: str, directive: Mapping[str, Any]) -> dict[str, Any]:
        """Merge a steering directive into the persisted task state."""
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT steering FROM loop_tasks WHERE task_id = ?", (task_id,)
            ).fetchone()
            if row is None:
                return {}
            merged = {**json.loads(row["steering"] or "{}"), **dict(directive)}
            conn.execute(
                "UPDATE loop_tasks SET steering = ?, updated_at = ? WHERE task_id = ?",
                (json.dumps(merged, sort_keys=True, default=str), _utc_now(), task_id),
            )
        return merged

    def fetch_runs(self, limit: int = 20) -> list[dict[str, Any]]:
        """Return the most recent runs."""
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM loop_runs ORDER BY started_at DESC LIMIT ?", (limit,)
            ).fetchall()
        return [dict(row) for row in rows]

    def fetch_detections(self, run_id: str | None = None, limit: int = 100) -> list[dict[str, Any]]:
        """Return detections, optionally filtered by run."""
        query = "SELECT * FROM loop_detections"
        params: tuple[Any, ...] = ()
        if run_id:
            query += " WHERE run_id = ?"
            params = (run_id,)
        query += " ORDER BY id DESC LIMIT ?"
        with self._connect() as conn:
            rows = conn.execute(query, (*params, limit)).fetchall()
        return [dict(row) for row in rows]

    def fetch_actions(self, run_id: str | None = None, limit: int = 100) -> list[dict[str, Any]]:
        """Return actions, optionally filtered by run."""
        query = "SELECT * FROM loop_actions"
        params: tuple[Any, ...] = ()
        if run_id:
            query += " WHERE run_id = ?"
            params = (run_id,)
        query += " ORDER BY id DESC LIMIT ?"
        with self._connect() as conn:
            rows = conn.execute(query, (*params, limit)).fetchall()
        return [dict(row) for row in rows]


def _task_from_row(row: sqlite3.Row) -> TaskState:
    return TaskState(
        task_id=row["task_id"],
        target=row["target"],
        status=row["status"],
        rounds_budget=row["rounds_budget"],
        rounds_done=row["rounds_done"],
        detections=row["detections"],
        actions=row["actions"],
        steering=json.loads(row["steering"] or "{}"),
        kill_requested=bool(row["kill_requested"]),
        created_at=row["created_at"],
        updated_at=row["updated_at"],
        error=row["error"] or "",
    )


class TaskControl:
    """Live control handle for one running task.

    Steering and kill requests are persisted in the ledger so they can be
    issued from another process (``lazyownbt tasks ...``) and are merged
    into this handle between rounds.
    """

    def __init__(self, registry: TaskRegistry, task_id: str) -> None:
        self._registry = registry
        self.task_id = task_id
        self._kill = threading.Event()
        self._lock = threading.Lock()
        self.steering: dict[str, Any] = {}

    @property
    def killed(self) -> bool:
        """Whether a kill was requested."""
        return self._kill.is_set()

    @property
    def paused(self) -> bool:
        """Whether the task is paused through steering."""
        return bool(self.steering.get("paused"))

    def sync(self) -> bool:
        """Refresh kill and steering from the ledger. Returns killed."""
        state = self._registry.ledger.fetch_task(self.task_id)
        if state is not None:
            with self._lock:
                if state.kill_requested:
                    self._kill.set()
                self.steering = dict(state.steering)
        return self.killed

    def wait_until_ready(self, deadline: float) -> bool:
        """Block while paused. Returns ``False`` on kill or timeout."""
        while self.paused:
            if self.killed or time.monotonic() >= deadline:
                return False
            time.sleep(0.05)
            self.sync()
        return not self.killed

    def kill(self) -> bool:
        """Request termination of this task."""
        self._kill.set()
        return self._registry.ledger.request_kill(self.task_id)

    def steer(self, directive: Mapping[str, Any]) -> dict[str, Any]:
        """Merge a directive (``paused``, ``stop_on_severity``, ``note``)."""
        merged = self._registry.ledger.merge_steering(self.task_id, directive)
        with self._lock:
            self.steering = dict(merged)
        return merged


class TaskRegistry:
    """Thread-safe task registry backed by the loop ledger."""

    def __init__(self, ledger: LoopLedger) -> None:
        self.ledger = ledger
        self._controls: dict[str, TaskControl] = {}
        self._lock = threading.Lock()

    def control(self, task_id: str) -> TaskControl:
        """Return (creating if needed) the live control handle."""
        with self._lock:
            control = self._controls.get(task_id)
            if control is None:
                control = TaskControl(self, task_id)
                self._controls[task_id] = control
            return control

    def start_task(self, task_id: str, target: str, rounds: int) -> TaskControl:
        """Persist a new running task and return its control handle."""
        control = self.control(task_id)
        self.ledger.upsert_task(
            TaskState(task_id=task_id, target=target, status="running", rounds_budget=rounds)
        )
        return control

    def finish_task(self, task_id: str, status: str, error: str = "") -> None:
        """Mark a task as finished."""
        self.ledger.update_task(task_id, status=status, error=error)

    def get(self, task_id: str) -> TaskState | None:
        """Return the persisted state of one task."""
        return self.ledger.fetch_task(task_id)

    def list_tasks(self, limit: int = 50) -> list[TaskState]:
        """Return the most recent tasks."""
        return self.ledger.fetch_tasks(limit=limit)

    def kill(self, task_id: str) -> bool:
        """Request a task kill (works across processes through the ledger)."""
        self.control(task_id).kill()
        return self.ledger.request_kill(task_id)

    def steer(self, task_id: str, directive: Mapping[str, Any]) -> dict[str, Any]:
        """Apply a steering directive to a task."""
        return self.control(task_id).steer(directive)


class DefenseLoop:
    """Runs defensive rounds over events or live telemetry.

    Args:
        config: Loop settings.
        engine: Detection engine; built from the bundled rules when omitted.
        llm: Optional planner client (used only when ``config.use_llm``).
        responder: Response executor; built from the config when omitted.
        ledger: Persistence layer; built from the config when omitted.
    """

    def __init__(
        self,
        config: LoopConfig | None = None,
        engine: DetectionEngine | None = None,
        llm: LocalLLM | None = None,
        responder: Responder | None = None,
        ledger: LoopLedger | None = None,
    ) -> None:
        self.config = config or LoopConfig()
        self.engine = engine or DetectionEngine.from_defaults(self.config.rules_dir)
        self.llm = llm if llm is not None else (LocalLLM() if self.config.use_llm else None)
        self.policy = ResponsePolicy(
            enabled=not self.config.dry_run,
            allow_kill=not self.config.dry_run,
            allow_block=not self.config.dry_run,
            allow_quarantine=True,
            quarantine_dir=self.config.quarantine_dir,
            blocklist_path=self.config.blocklist_path,
            report_dir=self.config.report_dir,
        )
        self.responder = responder or Responder(
            policy=self.policy,
            audit=AuditLog(self.config.db_path),
        )
        self.ledger = ledger or LoopLedger(self.config.db_path)
        self.registry = TaskRegistry(self.ledger)
        self._stop = threading.Event()
        self._seen: set[tuple[str, str, str]] = set()
        self._actions_by_run: dict[str, int] = {}
        self._budget_lock = threading.Lock()
        self._task_counter = itertools.count(1)
        self._counter_lock = threading.Lock()

    def stop(self) -> None:
        """Request the loop to stop after the current phase."""
        self._stop.set()

    @property
    def stopped(self) -> bool:
        """Whether a stop was requested or the kill-switch file exists."""
        return self._stop.is_set() or Path(self.config.stop_file).exists()

    def new_task_id(self, target: str) -> str:
        """Generate a unique task id for a target."""
        with self._counter_lock:
            counter = next(self._task_counter)
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S")
        safe = _SAFE_NAME.sub("_", target) or "target"
        return f"defense-{stamp}-{os.getpid()}-{counter}-{safe}"

    def run(
        self,
        events: Iterable[Event] | None = None,
        rounds: int | None = None,
        target: str | None = None,
    ) -> LoopReport:
        """Run one task for the configured (or given) target."""
        chosen = target or self.config.target
        return self.run_task(self.new_task_id(chosen), chosen, events, rounds)

    def run_task(
        self,
        task_id: str,
        target: str,
        events: Iterable[Event] | None = None,
        rounds: int | None = None,
    ) -> LoopReport:
        """Run a bounded task with steering, kill and optional sandbox.

        Args:
            task_id: Unique id (also the run id in the ledger).
            target: Target defended by this task.
            events: Optional event source; live snapshots when omitted.
            rounds: Override for the configured round budget.
        """
        total_rounds = rounds if rounds is not None else self.config.budget.rounds
        control = self.registry.start_task(task_id, target, total_rounds)
        sandbox = (
            Sandbox.create(self.config.sandbox_root, task_id) if self.config.sandbox_root else None
        )
        responder = self._responder_for(sandbox) if sandbox is not None else self.responder

        report = LoopReport(run_id=task_id, target=target, started_at=_utc_now())
        self.ledger.start_run(task_id, target, asdict(self.config))
        source: Iterator[Event] | None = iter(events) if events is not None else None
        deadline = time.monotonic() + self.config.budget.timeout_s
        reason = "budget"
        try:
            for round_no in range(1, total_rounds + 1):
                control.sync()
                if control.killed:
                    reason = "task_killed"
                    break
                if self.stopped:
                    reason = "kill_switch"
                    break
                if time.monotonic() >= deadline:
                    reason = "timeout"
                    break
                if not control.wait_until_ready(deadline):
                    reason = "task_killed" if control.killed else "timeout"
                    break
                batch = self._collect(source)
                result = self.run_round(
                    batch,
                    round_no,
                    run_id=task_id,
                    responder=responder,
                    steering=control.steering,
                )
                report.rounds_run = round_no
                report.detections.extend(result.detections)
                report.actions.extend(result.actions)
                report.phases.extend(result.phases)
                report.events_seen += result.events_seen
                self.registry.ledger.update_task(
                    task_id,
                    rounds_done=round_no,
                    detections=len(report.detections),
                    actions=len(report.actions),
                    status="paused" if control.paused else "running",
                )
                if sandbox is not None:
                    sandbox.write_trace(
                        {
                            "round": round_no,
                            "events": result.events_seen,
                            "detections": [item.rule_id for item in result.detections],
                            "actions": [item.to_dict() for item in result.actions],
                            "steering": dict(control.steering),
                        }
                    )
                if result.stop:
                    reason = result.stop_reason
                    break
        except Exception as exc:
            report.status = "failed"
            self.registry.finish_task(task_id, "failed", error=str(exc))
            logger.exception("task_failed task=%s", task_id)
            raise
        finally:
            if report.status != "failed":
                status = "killed" if reason == "task_killed" else "done"
                report.status = status
                self.registry.finish_task(task_id, status)
            report.reason = reason
            report.finished_at = _utc_now()
            self.ledger.finish_run(task_id, report.rounds_run, reason, report.to_dict())
        return report

    def run_multi(
        self,
        targets: Iterable[str] | None = None,
        events_by_target: Mapping[str, Iterable[Event]] | None = None,
        rounds: int | None = None,
    ) -> MultiTargetReport:
        """Run one task per target with up to ``config.workers`` workers.

        Args:
            targets: Targets to defend; defaults to ``config.targets`` or
                ``config.target``.
            events_by_target: Optional event source per target.
            rounds: Override for the configured round budget.
        """
        chosen = list(targets or self.config.targets or (self.config.target,))
        workers = max(1, min(self.config.workers, len(chosen)))
        report = MultiTargetReport(targets=chosen, workers=workers, started_at=_utc_now())
        if not self.config.sandbox_root:
            self.config.sandbox_root = str(Path(self.config.db_path).parent / "sandbox")
        jobs = [
            (self.new_task_id(target), target, (events_by_target or {}).get(target))
            for target in chosen
        ]
        if workers == 1:
            results = [self.run_task(task_id, target, events, rounds) for task_id, target, events in jobs]
        else:
            with ThreadPoolExecutor(max_workers=workers) as pool:
                futures = [
                    pool.submit(self.run_task, task_id, target, events, rounds)
                    for task_id, target, events in jobs
                ]
                results = [future.result() for future in futures]
        report.tasks = results
        report.finished_at = _utc_now()
        return report

    def kill_task(self, task_id: str) -> bool:
        """Request termination of one task."""
        return self.registry.kill(task_id)

    def steer_task(self, task_id: str, directive: Mapping[str, Any]) -> dict[str, Any]:
        """Apply a steering directive to one task."""
        return self.registry.steer(task_id, directive)

    def list_tasks(self, limit: int = 50) -> list[TaskState]:
        """Return the most recent tasks from the ledger."""
        return self.registry.list_tasks(limit)

    def run_round(
        self,
        events: Iterable[Event],
        round_no: int,
        run_id: str = "adhoc",
        responder: Responder | None = None,
        steering: Mapping[str, Any] | None = None,
    ) -> RoundResult:
        """Execute one full phase pipeline over a batch of events."""
        responder = responder or self.responder
        steering = dict(steering or {})
        result = RoundResult(round_no=round_no)
        batch = list(events)[: self.config.max_events_per_round]
        result.events_seen = len(batch)

        self._phase(result, "collect", "ok", f"{len(batch)} event(s)", run_id)
        if self.stopped:
            result.stop, result.stop_reason = True, "kill_switch"
            return self._finish_round(result, run_id)

        started = time.monotonic()
        detections = self.engine.evaluate_many(batch)
        detect_ms = int((time.monotonic() - started) * 1000)
        result.detections = detections
        for detection in detections:
            self.ledger.record_detection(run_id, round_no, detection)
        self._phase(
            result,
            "detect",
            "ok",
            f"{len(detections)} detection(s) from {len(batch)} event(s)",
            run_id,
            duration_ms=detect_ms,
        )

        started = time.monotonic()
        triage = self._triage(detections, steering)
        triage_ms = int((time.monotonic() - started) * 1000)
        result.triage = triage
        self._phase(
            result,
            "triage",
            "ok",
            str(triage.get("summary", "")),
            run_id,
            duration_ms=triage_ms,
        )

        started = time.monotonic()
        planned = self._decide(detections, run_id, steering)
        decide_ms = int((time.monotonic() - started) * 1000)
        self._phase(
            result,
            "decide",
            "ok",
            f"{len(planned)} action(s) planned",
            run_id,
            duration_ms=decide_ms,
        )

        started = time.monotonic()
        executed: list[ResponseResult] = []
        for action in planned:
            with self._budget_lock:
                used = self._actions_by_run.get(run_id, 0)
                if used >= self.config.budget.max_actions:
                    break
                self._actions_by_run[run_id] = used + 1
            outcome = responder.execute(action)
            executed.append(outcome)
            self.ledger.record_action(run_id, round_no, outcome)
        respond_ms = int((time.monotonic() - started) * 1000)
        result.actions = executed
        self._phase(
            result,
            "respond",
            "ok",
            json.dumps(dict(summarize_results(executed)), sort_keys=True),
            run_id,
            duration_ms=respond_ms,
        )

        verified = sum(1 for outcome in executed if outcome.verified)
        self._phase(result, "verify", "ok", f"{verified} verified", run_id)

        stop_severity = str(steering.get("stop_on_severity") or self.config.stop_on_severity)
        threshold = SEVERITY_ORDER.get(stop_severity, SEVERITY_ORDER["high"])
        responded = any(outcome.status in {"executed", "dry_run"} for outcome in executed)
        if detections and max(item.severity_rank for item in detections) >= threshold and responded:
            result.stop, result.stop_reason = True, "severity_threshold"

        self._phase(result, "record", "ok", f"run={run_id}", run_id)
        return self._finish_round(result, run_id)

    def _responder_for(self, sandbox: Sandbox) -> Responder:
        policy = ResponsePolicy(
            enabled=not self.config.dry_run,
            allow_kill=not self.config.dry_run,
            allow_block=not self.config.dry_run,
            allow_quarantine=True,
            quarantine_dir=str(sandbox.quarantine_dir),
            blocklist_path=str(sandbox.blocklist_path),
            report_dir=str(sandbox.report_dir),
        )
        return Responder(policy=policy, audit=self.responder.audit)

    def _finish_round(self, result: RoundResult, run_id: str) -> RoundResult:
        for record in result.phases:
            self.ledger.record_phase(run_id, record)
        return result

    def _phase(
        self,
        result: RoundResult,
        phase: str,
        status: str,
        detail: str,
        run_id: str,
        duration_ms: int = 0,
    ) -> None:
        result.phases.append(
            PhaseRecord(
                round_no=result.round_no,
                phase=phase,
                status=status,
                detail=detail[:500],
                duration_ms=duration_ms,
            )
        )
        logger.debug("loop_phase run=%s round=%d phase=%s status=%s", run_id, result.round_no, phase, status)

    def _collect(self, source: Iterator[Event] | None) -> list[Event]:
        if source is not None:
            batch: list[Event] = []
            for event in source:
                batch.append(event)
                if len(batch) >= self.config.max_events_per_round:
                    break
            return batch
        collected: list[Event] = []
        if self.config.collect_processes:
            collected.extend(collect_processes())
        if self.config.collect_connections:
            collected.extend(collect_connections())
        return collected[: self.config.max_events_per_round]

    def _triage(self, detections: list[Detection], steering: Mapping[str, Any] | None = None) -> dict[str, Any]:
        by_severity: dict[str, int] = {}
        for detection in detections:
            by_severity[detection.severity] = by_severity.get(detection.severity, 0) + 1
        highest = self.engine.highest(detections)
        summary = (
            f"highest={highest.severity} {highest.rule_id}"
            if highest is not None
            else "no detections"
        )
        triage: dict[str, Any] = {
            "by_severity": by_severity,
            "highest": highest.to_dict() if highest is not None else None,
            "summary": summary,
        }
        note = str((steering or {}).get("note") or "")
        if note:
            triage["operator_note"] = note
        if self.config.use_llm and self.llm is not None and detections:
            prompt_context = {
                "operator_note": note,
                "detections": [item.to_dict() for item in detections[:20]],
            }
            answer = self.llm.complete_json(
                "You are a SOC triage assistant. Given detections, answer strict JSON "
                '{"summary": "<one line>", "priority": "low|medium|high"}.',
                json.dumps(prompt_context, default=str)[:12000],
            )
            if isinstance(answer, dict) and answer.get("summary"):
                triage["llm_summary"] = str(answer["summary"])[:500]
                triage["llm_priority"] = str(answer.get("priority") or "")
        return triage

    def _decide(
        self,
        detections: list[Detection],
        run_id: str,
        steering: Mapping[str, Any] | None = None,
    ) -> list[ResponseAction]:
        planned: list[ResponseAction] = []
        for detection in detections:
            key = (run_id, detection.rule_id, detection.event.fingerprint())
            if key in self._seen:
                continue
            self._seen.add(key)
            action = self._default_action(detection)
            override = self._llm_override(detection, steering or {})
            if override is not None:
                action = override
            planned.append(action)
        return planned

    def _llm_override(
        self, detection: Detection, steering: Mapping[str, Any]
    ) -> ResponseAction | None:
        if not self.config.use_llm or self.llm is None:
            return None
        decision = self.llm.complete_json(
            PLANNER_SYSTEM_PROMPT,
            json.dumps(
                {
                    "target": self.config.target,
                    "operator_note": str(steering.get("note") or ""),
                    "detection": detection.to_dict(),
                    "candidate_targets": self._candidate_targets(detection),
                },
                default=str,
            )[:12000],
        )
        if not isinstance(decision, dict):
            return None
        decisions = decision.get("decisions")
        if not isinstance(decisions, list) or not decisions:
            return None
        first = decisions[0]
        if not isinstance(first, dict):
            return None
        kind = str(first.get("action") or "")
        target = str(first.get("target") or "")
        if kind not in PLANNER_ACTIONS:
            return None
        if target and target not in self._candidate_targets(detection):
            return None
        return ResponseAction(
            kind=kind,
            target=target,
            reason=str(first.get("reason") or detection.title)[:300],
            severity=detection.severity,
            detection_id=detection.rule_id,
        )

    @staticmethod
    def _candidate_targets(detection: Detection) -> list[str]:
        event = detection.event
        candidates = [
            str(event.get("path") or ""),
            str(event.get("pid") or ""),
            str(event.get("remote_addr") or ""),
            detection.rule_id,
        ]
        return [candidate for candidate in candidates if candidate]

    def _default_action(self, detection: Detection) -> ResponseAction:
        event = detection.event
        rank = detection.severity_rank
        common = {
            "severity": detection.severity,
            "detection_id": detection.rule_id,
            "reason": f"{detection.source}:{detection.rule_id} on {event.kind} event",
        }
        if rank >= SEVERITY_ORDER["high"]:
            if event.kind == "file" and event.get("path"):
                return ResponseAction(kind="quarantine", target=str(event.get("path")), **common)
            if event.kind == "process" and event.get("pid"):
                return ResponseAction(kind="kill", target=str(event.get("pid")), **common)
            if event.kind in {"network", "http"} and event.get("remote_addr"):
                return ResponseAction(kind="block", target=str(event.get("remote_addr")), **common)
            return ResponseAction(kind="alert", target=detection.rule_id, **common)
        if rank >= SEVERITY_ORDER["medium"]:
            return ResponseAction(kind="alert", target=detection.rule_id, **common)
        return ResponseAction(kind="ignore", target=detection.rule_id, **common)


__all__ = [
    "PHASES",
    "PLANNER_ACTIONS",
    "PLANNER_SYSTEM_PROMPT",
    "TASK_STATUSES",
    "DefenseLoop",
    "LoopBudget",
    "LoopConfig",
    "LoopLedger",
    "LoopReport",
    "MultiTargetReport",
    "PhaseRecord",
    "RoundResult",
    "Sandbox",
    "TaskControl",
    "TaskRegistry",
    "TaskState",
]
