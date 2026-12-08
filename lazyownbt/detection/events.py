"""Normalized security events consumed by every detection engine.

An event is a small immutable record: a ``kind`` (``http``, ``process``,
``network``, ``file``, ``auth`` or ``log``), a timestamp, a source and a
flat mapping of fields. Field lookup understands the Elastic Common
Schema subset already used by the LazyOwn detection kit (``c-uri``,
``cs-method`` ...) and exposes HTTP headers as ``header:<name>``
pseudo-fields, so Sigma rules written for a webserver log source match
without translation.

Contract: DET-001 (see ``specs/detection.md``).
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Iterable, Iterator, Mapping
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

EVENT_KINDS = ("http", "process", "network", "file", "auth", "log")

FIELD_ALIASES: Mapping[str, str] = {
    "cs-method": "method",
    "c-method": "method",
    "http.method": "method",
    "c-uri": "uri",
    "cs-uri": "uri",
    "http.uri": "uri",
    "url": "uri",
    "c-useragent": "user_agent",
    "cs-user-agent": "user_agent",
    "http.user_agent": "user_agent",
    "src_ip": "remote_addr",
    "source.ip": "remote_addr",
    "dst_port": "remote_port",
    "destination.port": "remote_port",
    "image": "exe",
    "process.command_line": "cmdline",
    "process.name": "name",
    "file.path": "path",
    "CommandLine": "cmdline",
    "Image": "exe",
    "ParentProcessId": "ppid",
    "TargetFilename": "path",
    "DestinationPort": "remote_port",
    "DestinationIp": "remote_addr",
    "SourceIp": "remote_addr",
}

TIMESTAMP_FIELDS = ("timestamp", "@timestamp", "time", "ts")


def utc_now() -> str:
    """Return the current UTC time as an ISO-8601 string."""
    return datetime.now(timezone.utc).isoformat()


def _coerce_timestamp(value: Any) -> str:
    if value is None:
        return utc_now()
    if isinstance(value, (int, float)):
        try:
            return datetime.fromtimestamp(float(value), tz=timezone.utc).isoformat()
        except (OverflowError, OSError, ValueError):
            return utc_now()
    text = str(value).strip()
    return text or utc_now()


@dataclass(frozen=True)
class Event:
    """An immutable, normalized telemetry record.

    Attributes:
        kind: One of :data:`EVENT_KINDS`.
        fields: Flat field mapping (values are scalars, lists or the
            ``headers`` mapping for HTTP events).
        timestamp: ISO-8601 timestamp; defaults to the current UTC time.
        source: Free-form producer name (collector, file, honeypot ...).
        raw: Original payload when available (used by YARA scans).
    """

    kind: str
    fields: Mapping[str, Any] = field(default_factory=dict)
    timestamp: str = ""
    source: str = ""
    raw: str = ""

    def __post_init__(self) -> None:
        if self.kind not in EVENT_KINDS:
            raise ValueError(f"unknown event kind: {self.kind!r}")
        if not self.timestamp:
            object.__setattr__(self, "timestamp", utc_now())

    def get(self, key: str, default: Any = None) -> Any:
        """Look a field up, honoring ECS aliases and header pseudo-fields."""
        if key.startswith("header:"):
            return self._header(key.split(":", 1)[1], default)
        if key in self.fields:
            return self.fields[key]
        alias = FIELD_ALIASES.get(key)
        if alias is not None and alias in self.fields:
            return self.fields[alias]
        if key.lower().startswith("cs-"):
            header = self._header(key[3:], None)
            if header is not None:
                return header
        return default

    def _header(self, name: str, default: Any = None) -> Any:
        headers = self.fields.get("headers") or {}
        if not isinstance(headers, Mapping):
            return default
        lowered = {str(key).lower(): value for key, value in headers.items()}
        return lowered.get(name.lower(), default)

    def text(self) -> str:
        """Return a searchable representation for content-based scans."""
        if self.raw:
            return self.raw
        try:
            return json.dumps(dict(self.fields), sort_keys=True, default=str)
        except (TypeError, ValueError):
            return str(self.fields)

    def fingerprint(self) -> str:
        """Stable digest of the event identity, used for deduplication."""
        payload = json.dumps(
            {"kind": self.kind, "timestamp": self.timestamp, "fields": dict(self.fields)},
            sort_keys=True,
            default=str,
        )
        return hashlib.sha256(payload.encode("utf-8")).hexdigest()[:32]

    def to_dict(self) -> dict[str, Any]:
        """Serialize the event to a JSON-compatible mapping."""
        return {
            "kind": self.kind,
            "fields": dict(self.fields),
            "timestamp": self.timestamp,
            "source": self.source,
            "raw": self.raw,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> Event:
        """Build an event from a mapping, accepting common field spellings."""
        fields = data.get("fields")
        if not isinstance(fields, Mapping):
            fields = {
                key: value
                for key, value in data.items()
                if key not in {"kind", "timestamp", "source", "raw", "fields", "type"}
            }
        kind = str(data.get("kind") or data.get("type") or "log").lower()
        if kind not in EVENT_KINDS:
            kind = "log"
        timestamp = ""
        for candidate in TIMESTAMP_FIELDS:
            if data.get(candidate):
                timestamp = _coerce_timestamp(data[candidate])
                break
        raw = data.get("raw")
        if raw is None and isinstance(data.get("message"), str):
            raw = data["message"]
        return cls(
            kind=kind,
            fields=dict(fields),
            timestamp=timestamp,
            source=str(data.get("source") or ""),
            raw=str(raw) if raw is not None else "",
        )


def iter_jsonl(path: str | Path) -> Iterator[Event]:
    """Yield events from a JSON-lines file, skipping blank or bad lines."""
    with Path(path).open("r", encoding="utf-8") as handle:
        for line in handle:
            line = line.strip()
            if not line:
                continue
            try:
                data = json.loads(line)
            except json.JSONDecodeError:
                continue
            if isinstance(data, Mapping):
                yield Event.from_dict(data)


def load_events(path: str | Path) -> list[Event]:
    """Load a JSON-lines event file into a list."""
    return list(iter_jsonl(path))


def http_event(
    method: str,
    uri: str,
    *,
    headers: Mapping[str, str] | None = None,
    remote_addr: str = "",
    body: str = "",
    status: int = 200,
    source: str = "",
    timestamp: str = "",
) -> Event:
    """Convenience constructor for an HTTP request event."""
    fields: dict[str, Any] = {
        "method": method.upper(),
        "uri": uri,
        "status": status,
        "headers": dict(headers or {}),
    }
    if remote_addr:
        fields["remote_addr"] = remote_addr
    if body:
        fields["body"] = body
    return Event(kind="http", fields=fields, source=source, timestamp=timestamp, raw=f"{method} {uri}")


def process_event(
    name: str,
    *,
    pid: int = 0,
    ppid: int = 0,
    exe: str = "",
    cmdline: str = "",
    user: str = "",
    source: str = "",
) -> Event:
    """Convenience constructor for a process event."""
    return Event(
        kind="process",
        fields={
            "name": name,
            "pid": pid,
            "ppid": ppid,
            "exe": exe,
            "cmdline": cmdline,
            "user": user,
        },
        source=source,
    )


def network_event(
    remote_addr: str,
    remote_port: int,
    *,
    local_port: int = 0,
    status: str = "ESTABLISHED",
    pid: int = 0,
    process: str = "",
    source: str = "",
) -> Event:
    """Convenience constructor for a network connection event."""
    return Event(
        kind="network",
        fields={
            "remote_addr": remote_addr,
            "remote_port": remote_port,
            "local_port": local_port,
            "status": status,
            "pid": pid,
            "process": process,
        },
        source=source,
    )


def file_event(
    path: str,
    *,
    operation: str = "modified",
    size: int = 0,
    digest: str = "",
    source: str = "",
) -> Event:
    """Convenience constructor for a file integrity event."""
    return Event(
        kind="file",
        fields={"path": path, "operation": operation, "size": size, "hash": digest},
        source=source,
        raw=path,
    )


def collect_processes(user: str = "defense_loop") -> list[Event]:
    """Snapshot running processes as events (requires ``psutil``)."""
    try:
        import psutil
    except ImportError:
        return []
    events: list[Event] = []
    for proc in psutil.process_iter(["pid", "ppid", "name", "exe", "cmdline", "username"]):
        try:
            info = proc.info
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue
        cmdline = " ".join(info.get("cmdline") or [])
        events.append(
            process_event(
                info.get("name") or "",
                pid=int(info.get("pid") or 0),
                ppid=int(info.get("ppid") or 0),
                exe=info.get("exe") or "",
                cmdline=cmdline,
                user=info.get("username") or "",
                source=f"psutil:{user}",
            )
        )
    return events


def collect_connections() -> list[Event]:
    """Snapshot established connections as events (requires ``psutil``)."""
    try:
        import psutil
    except ImportError:
        return []
    events: list[Event] = []
    for conn in psutil.net_connections(kind="inet"):
        if not conn.raddr:
            continue
        process = ""
        if conn.pid:
            try:
                process = psutil.Process(conn.pid).name()
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                process = ""
        events.append(
            network_event(
                conn.raddr.ip,
                int(conn.raddr.port),
                local_port=int(conn.laddr.port) if conn.laddr else 0,
                status=conn.status or "",
                pid=conn.pid or 0,
                process=process,
                source="psutil:connections",
            )
        )
    return events


def merge_events(*groups: Iterable[Event]) -> list[Event]:
    """Concatenate event groups preserving order."""
    merged: list[Event] = []
    for group in groups:
        merged.extend(group)
    return merged


__all__ = [
    "EVENT_KINDS",
    "Event",
    "collect_connections",
    "collect_processes",
    "file_event",
    "http_event",
    "iter_jsonl",
    "load_events",
    "merge_events",
    "network_event",
    "process_event",
    "utc_now",
]
