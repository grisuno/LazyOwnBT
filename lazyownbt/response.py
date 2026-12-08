"""Response actions executed by the defense loop.

Every action is validated, optionally executed and always reported as an
immutable :class:`ResponseResult`. Execution is gated twice: the global
``ResponsePolicy.enabled`` switch (dry-run by default) and a per-action
flag for destructive operations. Kill and quarantine refuse to touch
system PIDs, the current process or system directories.

Contract: LOOP-001.4, LOOP-001.5, LOOP-001.8 (see ``specs/defense_loop.md``).
"""

from __future__ import annotations

import ipaddress
import json
import logging
import os
import shutil
import signal
import time
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from lazyownbt.audit import AuditLog

logger = logging.getLogger("lazyownbt.response")

RESPONSE_ACTIONS = ("alert", "quarantine", "kill", "block", "snapshot", "ignore")

PROTECTED_PIDS = frozenset({0, 1})

PROTECTED_PATH_PREFIXES = (
    "/bin",
    "/boot",
    "/dev",
    "/etc",
    "/lib",
    "/lib64",
    "/proc",
    "/sbin",
    "/sys",
    "/usr",
)


def _utc_stamp() -> str:
    return datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%f")


@dataclass(frozen=True)
class ResponseAction:
    """One requested response.

    Attributes:
        kind: One of :data:`RESPONSE_ACTIONS`.
        target: File path, PID, IP address or empty for global actions.
        reason: Why the action was selected (detection context).
        severity: Severity inherited from the triggering detection.
        detection_id: Rule id that motivated the action.
    """

    kind: str
    target: str = ""
    reason: str = ""
    severity: str = "medium"
    detection_id: str = ""

    def __post_init__(self) -> None:
        if self.kind not in RESPONSE_ACTIONS:
            raise ValueError(f"unknown response action: {self.kind!r}")

    def to_dict(self) -> dict[str, Any]:
        """Serialize the action for the ledger and reports."""
        return {
            "kind": self.kind,
            "target": self.target,
            "reason": self.reason,
            "severity": self.severity,
            "detection_id": self.detection_id,
        }


@dataclass
class ResponsePolicy:
    """Safety gates for response execution.

    Attributes:
        enabled: Master switch. When ``False`` every action is a dry run.
        allow_kill: Permit signaling processes.
        allow_block: Permit writing addresses to the blocklist.
        allow_quarantine: Permit moving files into quarantine.
        quarantine_dir: Destination directory for quarantined files.
        blocklist_path: File that upstream firewalls consume.
        report_dir: Directory for alerts and snapshots.
        kill_signal: Signal used by the ``kill`` action.
    """

    enabled: bool = False
    allow_kill: bool = False
    allow_block: bool = False
    allow_quarantine: bool = True
    quarantine_dir: str = "./quarantine"
    blocklist_path: str = "./blocklist.txt"
    report_dir: str = "./reports"
    kill_signal: int = int(signal.SIGTERM)

    def to_dict(self) -> dict[str, Any]:
        """Serialize the policy for the ledger."""
        return {
            "enabled": self.enabled,
            "allow_kill": self.allow_kill,
            "allow_block": self.allow_block,
            "allow_quarantine": self.allow_quarantine,
            "quarantine_dir": self.quarantine_dir,
            "blocklist_path": self.blocklist_path,
            "report_dir": self.report_dir,
            "kill_signal": self.kill_signal,
        }


@dataclass(frozen=True)
class ResponseResult:
    """Outcome of one response action.

    Attributes:
        action: The requested action.
        status: ``executed``, ``dry_run``, ``skipped`` or ``failed``.
        detail: Human readable explanation.
        verified: Whether the post-condition was observed to hold.
    """

    action: ResponseAction
    status: str
    detail: str = ""
    verified: bool = False

    @property
    def ok(self) -> bool:
        """Whether the action ran (or would run) without error."""
        return self.status in {"executed", "dry_run"}

    def to_dict(self) -> dict[str, Any]:
        """Serialize the result for the ledger and reports."""
        return {
            "action": self.action.to_dict(),
            "status": self.status,
            "detail": self.detail,
            "verified": self.verified,
        }


class Responder:
    """Executes :class:`ResponseAction` objects under a :class:`ResponsePolicy`.

    Args:
        policy: Safety gates; defaults to a disabled (dry-run) policy.
        audit: Optional audit log; when present every action is tracked.
        user: Identity recorded in the audit log.
    """

    def __init__(
        self,
        policy: ResponsePolicy | None = None,
        audit: AuditLog | None = None,
        user: str = "defense_loop",
    ) -> None:
        self.policy = policy or ResponsePolicy()
        self.audit = audit
        self.user = user

    def execute(self, action: ResponseAction) -> ResponseResult:
        """Validate, gate and (maybe) execute one action."""
        if self.audit is not None:
            with self.audit.track(
                action=f"response:{action.kind}",
                user=self.user,
                params={"target": action.target, "reason": action.reason},
            ):
                return self._dispatch(action)
        return self._dispatch(action)

    def _dispatch(self, action: ResponseAction) -> ResponseResult:
        if action.kind == "alert":
            return self._alert(action)
        if action.kind == "ignore":
            return ResponseResult(action=action, status="skipped", detail="ignored by policy")
        if not self.policy.enabled:
            return ResponseResult(
                action=action,
                status="dry_run",
                detail="response policy disabled (dry run)",
            )
        handlers = {
            "quarantine": self._quarantine,
            "kill": self._kill,
            "block": self._block,
            "snapshot": self._snapshot,
        }
        try:
            return handlers[action.kind](action)
        except (OSError, ValueError, ProcessLookupError, PermissionError) as exc:
            logger.warning("response_failed kind=%s target=%s err=%s", action.kind, action.target, exc)
            return ResponseResult(action=action, status="failed", detail=str(exc))

    def _alert(self, action: ResponseAction) -> ResponseResult:
        report_dir = Path(self.policy.report_dir)
        report_dir.mkdir(parents=True, exist_ok=True)
        record = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "severity": action.severity,
            "detection_id": action.detection_id,
            "reason": action.reason,
            "target": action.target,
        }
        with (report_dir / "defense_alerts.jsonl").open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(record, sort_keys=True) + "\n")
        return ResponseResult(action=action, status="executed", detail="alert recorded", verified=True)

    def _quarantine(self, action: ResponseAction) -> ResponseResult:
        if not self.policy.allow_quarantine:
            return ResponseResult(action=action, status="skipped", detail="quarantine not allowed")
        source = Path(action.target)
        if source.is_symlink() or not source.is_file():
            return ResponseResult(action=action, status="skipped", detail="not a regular file")
        resolved = str(source.resolve())
        if resolved.startswith(PROTECTED_PATH_PREFIXES):
            return ResponseResult(action=action, status="skipped", detail="protected system path")
        destination_dir = Path(self.policy.quarantine_dir)
        destination_dir.mkdir(parents=True, exist_ok=True)
        destination = destination_dir / f"{_utc_stamp()}_{source.name}"
        shutil.move(str(source), str(destination))
        verified = destination.exists() and not source.exists()
        return ResponseResult(
            action=action,
            status="executed",
            detail=f"moved to {destination}",
            verified=verified,
        )

    def _kill(self, action: ResponseAction) -> ResponseResult:
        if not self.policy.allow_kill:
            return ResponseResult(action=action, status="skipped", detail="kill not allowed")
        try:
            pid = int(action.target)
        except (TypeError, ValueError):
            return ResponseResult(action=action, status="failed", detail="target is not a PID")
        if pid in PROTECTED_PIDS or pid == os.getpid() or pid == os.getppid():
            return ResponseResult(action=action, status="skipped", detail="protected PID")
        os.kill(pid, self.policy.kill_signal)
        verified = False
        for _ in range(20):
            try:
                os.waitpid(pid, os.WNOHANG)
            except (ChildProcessError, OSError):
                pass
            try:
                os.kill(pid, 0)
            except ProcessLookupError:
                verified = True
                break
            except PermissionError:
                break
            time.sleep(0.05)
        return ResponseResult(
            action=action,
            status="executed",
            detail=f"signal {self.policy.kill_signal} sent to PID {pid}",
            verified=verified,
        )

    def _block(self, action: ResponseAction) -> ResponseResult:
        if not self.policy.allow_block:
            return ResponseResult(action=action, status="skipped", detail="block not allowed")
        try:
            address = ipaddress.ip_address(action.target)
        except ValueError:
            return ResponseResult(action=action, status="failed", detail="target is not an IP address")
        path = Path(self.policy.blocklist_path)
        path.parent.mkdir(parents=True, exist_ok=True)
        existing = path.read_text(encoding="utf-8").splitlines() if path.exists() else []
        entry = f"{address} # {datetime.now(timezone.utc).isoformat()} {action.reason}".strip()
        if not any(line.split()[0] == str(address) for line in existing if line.strip()):
            with path.open("a", encoding="utf-8") as handle:
                handle.write(entry + "\n")
        verified = any(
            line.split()[0] == str(address) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()
        )
        return ResponseResult(
            action=action,
            status="executed",
            detail=f"{address} written to {path}",
            verified=verified,
        )

    def _snapshot(self, action: ResponseAction) -> ResponseResult:
        from lazyownbt.detection.events import collect_connections, collect_processes

        report_dir = Path(self.policy.report_dir)
        report_dir.mkdir(parents=True, exist_ok=True)
        payload = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "reason": action.reason,
            "processes": [event.to_dict() for event in collect_processes()],
            "connections": [event.to_dict() for event in collect_connections()],
        }
        destination = report_dir / f"snapshot_{_utc_stamp()}.json"
        destination.write_text(json.dumps(payload, indent=2, sort_keys=True), encoding="utf-8")
        return ResponseResult(
            action=action,
            status="executed",
            detail=f"snapshot written to {destination}",
            verified=destination.exists(),
        )


def summarize_results(results: list[ResponseResult]) -> Mapping[str, int]:
    """Count results by status (``executed``, ``dry_run`` ...)."""
    summary: dict[str, int] = {}
    for result in results:
        summary[result.status] = summary.get(result.status, 0) + 1
    return summary


__all__ = [
    "PROTECTED_PIDS",
    "RESPONSE_ACTIONS",
    "Responder",
    "ResponseAction",
    "ResponsePolicy",
    "ResponseResult",
    "summarize_results",
]
