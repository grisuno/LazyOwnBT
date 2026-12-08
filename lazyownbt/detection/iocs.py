"""Declarative indicator-of-compromise catalog.

The catalog encodes the LazyOwn beacon wire surface (the same routes,
headers and defaults documented by the offensive repository's detection
kit) plus generic C2 and reverse-shell behaviour. Indicators are plain
data records, matched against normalized events by a small operator set:
``equals``, ``contains``, ``startswith``, ``endswith``, ``regex`` and
``in`` (comma-separated membership).

Contract: DET-001.3 (see ``specs/detection.md``).
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from functools import lru_cache

from lazyownbt.detection.events import Event

OPERATORS = ("equals", "contains", "startswith", "endswith", "regex", "in")


@dataclass(frozen=True)
class IOC:
    """One declarative indicator.

    Attributes:
        ioc_id: Stable identifier (``vendor.area.signal``).
        description: What the indicator means and why it matters.
        kind: Event kind the indicator applies to.
        field: Event field (supports ``header:<name>`` pseudo-fields).
        operator: One of :data:`OPERATORS`.
        pattern: Literal, regex or comma-separated membership list.
        severity: ``info``, ``low``, ``medium``, ``high`` or ``critical``.
        score: Numeric confidence in ``[0, 1]``.
        mitre: ATT&CK technique identifiers.
    """

    ioc_id: str
    description: str
    kind: str
    field: str
    operator: str
    pattern: str
    severity: str = "medium"
    score: float = 0.5
    mitre: tuple[str, ...] = ()

    def to_dict(self) -> dict:
        """Serialize the indicator for reports and APIs."""
        return {
            "ioc_id": self.ioc_id,
            "description": self.description,
            "kind": self.kind,
            "field": self.field,
            "operator": self.operator,
            "pattern": self.pattern,
            "severity": self.severity,
            "score": self.score,
            "mitre": list(self.mitre),
        }


LAZYOWN_IOCS: tuple[IOC, ...] = (
    IOC(
        ioc_id="lazyown.beacon.checkin",
        description="Beacon check-in: POST /report/ (or malleable <prefix>/report/).",
        kind="http",
        field="uri",
        operator="endswith",
        pattern="/report/",
        severity="high",
        score=0.9,
        mitre=("T1071.001",),
    ),
    IOC(
        ioc_id="lazyown.beacon.hmac",
        description="Beacon wire signature: 64-hex X-Signature HMAC header.",
        kind="http",
        field="header:x-signature",
        operator="regex",
        pattern=r"^[a-fA-F0-9]{64}$",
        severity="critical",
        score=0.95,
        mitre=("T1071.001",),
    ),
    IOC(
        ioc_id="lazyown.beacon.stage",
        description="Staged beacon delivery: GET /stage/beacon.",
        kind="http",
        field="uri",
        operator="endswith",
        pattern="/stage/beacon",
        severity="high",
        score=0.85,
        mitre=("T1105",),
    ),
    IOC(
        ioc_id="lazyown.beacon.exfil",
        description="Log exfiltration channel: /log/<base64 payload>.",
        kind="http",
        field="uri",
        operator="regex",
        pattern=r"^/log/[A-Za-z0-9+/=_-]{8,}",
        severity="high",
        score=0.85,
        mitre=("T1041",),
    ),
    IOC(
        ioc_id="lazyown.beacon.results",
        description="Beacon result pull: /api/beacon_results/<client_id>.",
        kind="http",
        field="uri",
        operator="startswith",
        pattern="/api/beacon_results/",
        severity="medium",
        score=0.6,
        mitre=("T1071.001",),
    ),
    IOC(
        ioc_id="lazyown.beacon.menu",
        description="Beacon command menu: /api/beacon_menu/<client_id>.",
        kind="http",
        field="uri",
        operator="startswith",
        pattern="/api/beacon_menu/",
        severity="medium",
        score=0.6,
        mitre=("T1071.001",),
    ),
    IOC(
        ioc_id="lazyown.c2.data_poll",
        description="C2 dashboard polling: GET /api/data.",
        kind="http",
        field="uri",
        operator="equals",
        pattern="/api/data",
        severity="medium",
        score=0.5,
        mitre=("T1071.001",),
    ),
    IOC(
        ioc_id="lazyown.c2.gettasks",
        description="C2 task queue: GET /gettasks.",
        kind="http",
        field="uri",
        operator="equals",
        pattern="/gettasks",
        severity="medium",
        score=0.5,
        mitre=("T1071.001",),
    ),
    IOC(
        ioc_id="lazyown.net.default_port",
        description="Default LazyOwn C2 listener port (payload.json c2_port).",
        kind="network",
        field="remote_port",
        operator="in",
        pattern="4444",
        severity="medium",
        score=0.5,
        mitre=("T1571",),
    ),
    IOC(
        ioc_id="lazyown.proc.implant_name",
        description="Process named like a LazyOwn beacon or agent.",
        kind="process",
        field="name",
        operator="regex",
        pattern=r"(?i)^(lazyown|lazyc2|lazyagent|lazybot|beacon)",
        severity="medium",
        score=0.55,
        mitre=("T1036",),
    ),
    IOC(
        ioc_id="lazyown.proc.tmp_implant",
        description="LazyOwn/beacon process executing from a world-writable directory.",
        kind="process",
        field="cmdline",
        operator="regex",
        pattern=r"(?i)(lazyown|beacon).*(/tmp/|/var/tmp/|/dev/shm/)",
        severity="high",
        score=0.8,
        mitre=("T1036", "T1059"),
    ),
    IOC(
        ioc_id="lazyown.file.persistence",
        description="Persistence artifact named after LazyOwn (cron, unit, desktop).",
        kind="file",
        field="path",
        operator="regex",
        pattern=r"(?i)(\.lazyown|lazyown.*\.(service|timer|cron|desktop))",
        severity="medium",
        score=0.6,
        mitre=("T1543", "T1053"),
    ),
    IOC(
        ioc_id="lazyown.file.beacon",
        description="Beacon or implant dropped in a world-writable directory.",
        kind="file",
        field="path",
        operator="regex",
        pattern=r"(?i)(/tmp/|/var/tmp/|/dev/shm/).*(beacon|implant|payload)",
        severity="high",
        score=0.75,
        mitre=("T1105",),
    ),
    IOC(
        ioc_id="lazyown.http.default_ua",
        description="Default malleable user agent shipped in payload.json (weak).",
        kind="http",
        field="header:user-agent",
        operator="contains",
        pattern="Chrome/58.0.3029.110",
        severity="low",
        score=0.25,
        mitre=("T1071.001",),
    ),
)

GENERIC_IOCS: tuple[IOC, ...] = (
    IOC(
        ioc_id="generic.proc.reverse_shell",
        description="Classic reverse shell one-liner (bash /dev/tcp, nc -e, socat exec).",
        kind="process",
        field="cmdline",
        operator="regex",
        pattern=r"(?i)(bash\s+-i\s+>&\s*/dev/tcp/|nc\s+.*\s-e\s+|ncat\s+.*\s-e\s+|socat\s+.*exec)",
        severity="critical",
        score=0.9,
        mitre=("T1059.004",),
    ),
    IOC(
        ioc_id="generic.proc.tmp_exec",
        description="Process image executed from a world-writable directory.",
        kind="process",
        field="exe",
        operator="regex",
        pattern=r"^/(tmp|var/tmp|dev/shm)/",
        severity="medium",
        score=0.5,
        mitre=("T1059",),
    ),
    IOC(
        ioc_id="generic.net.c2_ports",
        description="Outbound connection to a port commonly used by C2 frameworks.",
        kind="network",
        field="remote_port",
        operator="in",
        pattern="4444,5555,6666,7777,8888,9001,1337,31337",
        severity="low",
        score=0.3,
        mitre=("T1571",),
    ),
    IOC(
        ioc_id="artex.ui.port",
        description="ARTEX operator UI / API port.",
        kind="network",
        field="remote_port",
        operator="in",
        pattern="8787",
        severity="medium",
        score=0.4,
        mitre=("T1213",),
    ),
    IOC(
        ioc_id="artex.proc",
        description="ARTEX autonomous pentest engine process.",
        kind="process",
        field="cmdline",
        operator="contains",
        pattern="artex",
        severity="low",
        score=0.3,
        mitre=("T1595",),
    ),
    IOC(
        ioc_id="generic.http.scanner_ua",
        description="Common scanner or scripted client user agent (context signal).",
        kind="http",
        field="header:user-agent",
        operator="regex",
        pattern=r"(?i)(nmap|nikto|sqlmap|masscan|zgrab|nuclei|python-requests|curl/)",
        severity="low",
        score=0.2,
        mitre=("T1595",),
    ),
)


def default_iocs() -> tuple[IOC, ...]:
    """Return the full catalog (LazyOwn plus generic indicators)."""
    return LAZYOWN_IOCS + GENERIC_IOCS


@lru_cache(maxsize=256)
def _compiled(pattern: str) -> re.Pattern[str]:
    return re.compile(pattern)


def matches(ioc: IOC, event: Event) -> bool:
    """Return ``True`` when ``event`` satisfies ``ioc``."""
    if ioc.kind != event.kind:
        return False
    value = event.get(ioc.field)
    if value is None:
        return False
    text = str(value)
    if ioc.operator == "equals":
        return text == ioc.pattern
    if ioc.operator == "contains":
        return ioc.pattern in text
    if ioc.operator == "startswith":
        return text.startswith(ioc.pattern)
    if ioc.operator == "endswith":
        return text.endswith(ioc.pattern)
    if ioc.operator == "in":
        return text in {part.strip() for part in ioc.pattern.split(",") if part.strip()}
    if ioc.operator == "regex":
        return _compiled(ioc.pattern).search(text) is not None
    raise ValueError(f"unknown IOC operator: {ioc.operator!r}")


def match_event(event: Event, iocs: Iterable[IOC] | None = None) -> list[IOC]:
    """Return every catalog indicator matched by ``event``."""
    catalog: Sequence[IOC] = tuple(iocs) if iocs is not None else default_iocs()
    return [ioc for ioc in catalog if matches(ioc, event)]


def catalog_index(iocs: Iterable[IOC] | None = None) -> Mapping[str, IOC]:
    """Index the catalog by ``ioc_id``."""
    catalog = iocs if iocs is not None else default_iocs()
    return {ioc.ioc_id: ioc for ioc in catalog}


__all__ = [
    "GENERIC_IOCS",
    "IOC",
    "LAZYOWN_IOCS",
    "OPERATORS",
    "catalog_index",
    "default_iocs",
    "match_event",
    "matches",
]
