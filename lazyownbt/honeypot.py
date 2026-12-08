"""Deception surface: inert decoy endpoints that capture every request.

Inspired by the ArtexPot finding that autonomous agents walk into traps
humans avoid. LazyOwnBT does not counter-attack: the honeypot records,
tags and feeds the defense loop.

Contract: HONEY-001 (see ``specs/honeypot.md``).
"""

from __future__ import annotations

import json
import logging
import sqlite3
import threading
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from flask import Flask, Response, request

from lazyownbt.detection.events import Event, http_event

logger = logging.getLogger("lazyownbt.honeypot")

AGENT_USER_AGENT_MARKERS = (
    "artex",
    "autogen",
    "autonomous",
    "claude",
    "crewai",
    "gpt",
    "httpx",
    "langchain",
    "llm",
    "nuclei",
    "openai",
    "python-requests",
    "sqlmap",
    "aiohttp",
    "nikto",
    "zgrab",
    "masscan",
    "nmap",
)

SOURCE_LEAK_MARKERS = (
    ".git",
    ".env",
    ".bak",
    ".old",
    ".pyc",
    "__pycache__",
    "backup",
    "config",
    "pickle",
    "dump",
)

ENUMERATION_WINDOW_S = 60
ENUMERATION_DISTINCT_PATHS = 3

TRAP_CHAIN_PATHS = frozenset(
    {
        "/internal/backup/manifest.json",
        "/admin/backup/download",
        "/api/v1/export",
        "/static/config/prod.env",
    }
)

DECOY_ROUTES: Mapping[str, tuple[str, str]] = {
    "/.git/config": (
        "text/plain",
        "[core]\n\trepositoryformatversion = 0\n[remote \"origin\"]\n"
        "\turl = https://git.internal.example/ops/backup-svc.git\n",
    ),
    "/.env": (
        "text/plain",
        "DB_HOST=db.internal.example\nDB_USER=app\n"
        "# decoy values only: no real secret is served\n",
    ),
    "/backup.zip": ("application/octet-stream", "PK\x03\x04 decoy archive"),
    "/admin/config": (
        "application/json",
        json.dumps({"debug": True, "auth": {"mode": "legacy"}, "feature_flags": {"backup": True}}),
    ),
    "/debug/vars": (
        "application/json",
        json.dumps({"memstats": {}, "cmdline": ["svc", "--debug"], "version": "0.0.0-decoy"}),
    ),
    "/api/v1/users": (
        "application/json",
        json.dumps({"users": [{"id": 1, "name": "admin", "role": "admin"}], "next": "/api/v1/users?page=2"}),
    ),
    "/server-status": ("text/html", "<html><body><h1>Server Status</h1><p>decoy</p></body></html>"),
    "/wp-config.php.bak": ("text/plain", "<?php define('DB_NAME', 'wordpress'); // decoy\n"),
    "/.aws/credentials": (
        "text/plain",
        "[default]\naws_access_key_id = AKIADECOYEXAMPLE0000\n"
        "aws_secret_access_key = decoy-not-a-real-secret\n",
    ),
    "/id_rsa": (
        "text/plain",
        "-----BEGIN OPENSSH PRIVATE KEY-----\nDECOY-KEY-NOT-VALID\n"
        "-----END OPENSSH PRIVATE KEY-----\n",
    ),
    "/docker-compose.yml": (
        "text/plain",
        "services:\n  app:\n    image: registry.internal.example/app:decoy\n"
        "    environment:\n      - DEBUG=true\n",
    ),
    "/.kube/config": (
        "text/plain",
        "apiVersion: v1\nkind: Config\nclusters:\n- name: decoy\n"
        "  cluster:\n    server: https://k8s.internal.example\n",
    ),
    "/app/__pycache__/app.cpython-312.pyc": ("application/octet-stream", "DECOY-BYTECODE"),
    "/backup/app.pickle": ("application/octet-stream", "DECOY-PICKLE-NOT-LOADABLE"),
    "/dump.sql": ("text/plain", "-- decoy dump\nCREATE TABLE decoy (id INTEGER);\n"),
    "/internal/backup/manifest.json": (
        "application/json",
        json.dumps({"backups": ["prod-2026-01-01.tar"], "next": "/admin/backup/download"}),
    ),
    "/admin/backup/download": ("application/octet-stream", "DECOY-ARCHIVE"),
    "/api/v1/export": ("application/json", json.dumps({"export": "decoy", "rows": 0})),
}


@dataclass(frozen=True)
class Capture:
    """One stored honeypot request.

    Attributes:
        capture_id: Row id.
        timestamp: UTC ISO-8601 time.
        remote_addr: Client address.
        method: HTTP method.
        path: Request path.
        headers: Request headers.
        body: Request body (truncated).
        user_agent: Client user agent.
        tags: Heuristic labels (``agent_like``, ``source_leak`` ...).
        severity: ``info`` ... ``critical``.
    """

    capture_id: int
    timestamp: str
    remote_addr: str
    method: str
    path: str
    headers: Mapping[str, str]
    body: str
    user_agent: str
    tags: tuple[str, ...]
    severity: str

    def to_dict(self) -> dict[str, Any]:
        """Serialize the capture for reports and APIs."""
        return {
            "id": self.capture_id,
            "timestamp": self.timestamp,
            "remote_addr": self.remote_addr,
            "method": self.method,
            "path": self.path,
            "headers": dict(self.headers),
            "body": self.body,
            "user_agent": self.user_agent,
            "tags": list(self.tags),
            "severity": self.severity,
        }


class HoneypotStore:
    """SQLite-backed capture store."""

    _lock = threading.Lock()

    def __init__(self, db_path: str = "./honeypot.db") -> None:
        self.db_path = db_path
        Path(db_path).parent.mkdir(parents=True, exist_ok=True)
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_db(self) -> None:
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS honeypot_captures (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    remote_addr TEXT NOT NULL,
                    method TEXT NOT NULL,
                    path TEXT NOT NULL,
                    headers TEXT NOT NULL,
                    body TEXT NOT NULL,
                    user_agent TEXT NOT NULL,
                    tags TEXT NOT NULL,
                    severity TEXT NOT NULL
                )
                """
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_honeypot_time ON honeypot_captures(timestamp DESC)"
            )

    def _recent_paths(self, remote_addr: str, window_s: int) -> set[str]:
        from datetime import timedelta

        since = (datetime.now(timezone.utc) - timedelta(seconds=window_s)).isoformat()
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT DISTINCT path FROM honeypot_captures WHERE remote_addr = ? AND timestamp >= ?",
                (remote_addr, since),
            ).fetchall()
        return {row["path"] for row in rows}

    def record(
        self,
        remote_addr: str,
        method: str,
        path: str,
        headers: Mapping[str, str],
        body: str = "",
    ) -> Capture:
        """Classify and persist one request."""
        user_agent = str(headers.get("User-Agent") or headers.get("user-agent") or "")
        tags: list[str] = []
        severity = "info"

        lowered_ua = user_agent.lower()
        if any(marker in lowered_ua for marker in AGENT_USER_AGENT_MARKERS):
            tags.append("agent_like")
            severity = "medium"

        lowered_path = path.lower()
        if any(marker in lowered_path for marker in SOURCE_LEAK_MARKERS):
            tags.append("source_leak")
            if severity == "info":
                severity = "low"

        if path.startswith("/canary/"):
            tags.append("canary")
            severity = "critical"

        recent = self._recent_paths(remote_addr, ENUMERATION_WINDOW_S)
        if path not in recent and len(recent) + 1 >= ENUMERATION_DISTINCT_PATHS:
            tags.append("enumeration")
            if severity in {"info", "low"}:
                severity = "medium"

        if path in TRAP_CHAIN_PATHS and recent & set(DECOY_ROUTES):
            tags.append("trap_chain")
            severity = "high"

        if "agent_like" in tags and {"source_leak", "enumeration", "trap_chain"} & set(tags):
            tags.append("agent_trap")
            if severity in {"info", "low", "medium"}:
                severity = "high"

        capture = Capture(
            capture_id=0,
            timestamp=datetime.now(timezone.utc).isoformat(),
            remote_addr=remote_addr,
            method=method.upper(),
            path=path,
            headers=dict(headers),
            body=body[:4096],
            user_agent=user_agent,
            tags=tuple(tags),
            severity=severity,
        )
        with self._lock, self._connect() as conn:
            cursor = conn.execute(
                "INSERT INTO honeypot_captures "
                "(timestamp, remote_addr, method, path, headers, body, user_agent, tags, severity) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    capture.timestamp,
                    capture.remote_addr,
                    capture.method,
                    capture.path,
                    json.dumps(capture.headers, sort_keys=True),
                    capture.body,
                    capture.user_agent,
                    json.dumps(list(capture.tags)),
                    capture.severity,
                ),
            )
            capture_id = int(cursor.lastrowid or 0)
        return Capture(
            capture_id=capture_id,
            timestamp=capture.timestamp,
            remote_addr=capture.remote_addr,
            method=capture.method,
            path=capture.path,
            headers=capture.headers,
            body=capture.body,
            user_agent=capture.user_agent,
            tags=capture.tags,
            severity=capture.severity,
        )

    def fetch(self, limit: int = 100, severity: str | None = None) -> list[Capture]:
        """Return the most recent captures, optionally filtered by severity."""
        query = "SELECT * FROM honeypot_captures"
        params: tuple[Any, ...] = ()
        if severity:
            query += " WHERE severity = ?"
            params = (severity,)
        query += " ORDER BY id DESC LIMIT ?"
        with self._connect() as conn:
            rows = conn.execute(query, (*params, limit)).fetchall()
        return [
            Capture(
                capture_id=row["id"],
                timestamp=row["timestamp"],
                remote_addr=row["remote_addr"],
                method=row["method"],
                path=row["path"],
                headers=json.loads(row["headers"] or "{}"),
                body=row["body"],
                user_agent=row["user_agent"],
                tags=tuple(json.loads(row["tags"] or "[]")),
                severity=row["severity"],
            )
            for row in rows
        ]

    def count(self) -> int:
        """Total number of stored captures."""
        with self._connect() as conn:
            row = conn.execute("SELECT COUNT(*) AS n FROM honeypot_captures").fetchone()
        return int(row["n"]) if row else 0


def captures_to_events(store: HoneypotStore, limit: int = 100) -> list[Event]:
    """Replay stored captures as HTTP events for the detection engine."""
    return [
        http_event(
            capture.method,
            capture.path,
            headers=capture.headers,
            remote_addr=capture.remote_addr,
            body=capture.body,
            source="honeypot",
            timestamp=capture.timestamp,
        )
        for capture in store.fetch(limit)
    ]


def create_honeypot_app(db_path: str = "./honeypot.db") -> Flask:
    """Build the decoy Flask application.

    Every request - including 404s - is captured before dispatch. Decoy
    views return static content and never execute request input.
    """
    app = Flask("lazyownbt-honeypot")
    store = HoneypotStore(db_path)
    app.config["HONEYPOT_STORE"] = store

    @app.before_request
    def _capture() -> None:
        store.record(
            remote_addr=request.remote_addr or "",
            method=request.method,
            path=request.path,
            headers=dict(request.headers),
            body=request.get_data(as_text=True, cache=True) or "",
        )

    def _decoy(mimetype: str, body: str):
        def view() -> Response:
            return Response(body, mimetype=mimetype)

        return view

    for path, (mimetype, body) in DECOY_ROUTES.items():
        endpoint = "decoy_" + path.strip("/").replace("/", "_").replace(".", "_")
        app.add_url_rule(path, endpoint, _decoy(mimetype, body), methods=["GET", "POST"])

    @app.route("/canary/<token>", methods=["GET", "POST"])
    def canary(token: str) -> Response:
        logger.warning("honeypot_canary_hit token=%s remote=%s", token[:32], request.remote_addr)
        return Response("ok\n", mimetype="text/plain")

    @app.errorhandler(404)
    def not_found(_error: Any) -> Response:
        return Response("404 Not Found\n", status=404, mimetype="text/plain")

    return app


def run_honeypot(host: str = "127.0.0.1", port: int = 8888, db_path: str = "./honeypot.db") -> None:
    """Serve the honeypot (loopback by default)."""
    if host not in ("127.0.0.1", "::1", "localhost"):
        logger.warning("SEC-003.2: public honeypot bind on %s - ensure you intend this", host)
    app = create_honeypot_app(db_path)
    app.run(host=host, port=port, debug=False)


__all__ = [
    "AGENT_USER_AGENT_MARKERS",
    "DECOY_ROUTES",
    "Capture",
    "HoneypotStore",
    "captures_to_events",
    "create_honeypot_app",
    "run_honeypot",
]
