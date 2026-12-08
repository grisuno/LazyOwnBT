"""Detection engine: Sigma, YARA and IOC evaluation over events.

The engine is the single entry point used by the defense loop, the drill
harness and the CLI. It returns immutable :class:`Detection` records and
never raises for a malformed rule or an unavailable optional backend.

Contract: DET-001 (see ``specs/detection.md``).
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from typing import Any

from lazyownbt.detection.events import Event
from lazyownbt.detection.iocs import IOC, default_iocs, match_event
from lazyownbt.detection.ruleset import load_rule_set
from lazyownbt.detection.sigma import SigmaRule
from lazyownbt.detection.yara_engine import YaraEngine

SEVERITY_ORDER: Mapping[str, int] = {
    "info": 0,
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}

LEVEL_SEVERITY: Mapping[str, str] = {
    "informational": "info",
    "info": "info",
    "low": "low",
    "medium": "medium",
    "high": "high",
    "critical": "critical",
}

SEVERITY_SCORE: Mapping[str, float] = {
    "info": 0.1,
    "low": 0.3,
    "medium": 0.55,
    "high": 0.8,
    "critical": 0.95,
}


@dataclass(frozen=True)
class Detection:
    """One rule hit.

    Attributes:
        rule_id: Sigma id, YARA rule name or IOC id.
        title: Human readable description.
        source: ``sigma``, ``yara`` or ``ioc``.
        severity: Normalized severity.
        score: Numeric confidence in ``[0, 1]``.
        mitre: ATT&CK technique identifiers.
        event: Triggering event.
        details: Extra structured context (tags, namespace, meta ...).
    """

    rule_id: str
    title: str
    source: str
    severity: str
    score: float
    mitre: tuple[str, ...]
    event: Event
    details: Mapping[str, Any] = field(default_factory=dict)

    @property
    def severity_rank(self) -> int:
        """Numeric rank of the severity (higher is more severe)."""
        return SEVERITY_ORDER.get(self.severity, 0)

    def to_dict(self) -> dict[str, Any]:
        """Serialize the detection for reports and APIs."""
        return {
            "rule_id": self.rule_id,
            "title": self.title,
            "source": self.source,
            "severity": self.severity,
            "score": self.score,
            "mitre": list(self.mitre),
            "event": self.event.to_dict(),
            "details": dict(self.details),
        }


def _mitre_from_tags(tags: Iterable[str]) -> tuple[str, ...]:
    techniques: list[str] = []
    for tag in tags:
        lowered = str(tag).lower()
        if not lowered.startswith("attack."):
            continue
        technique = lowered.split(".", 1)[1].upper()
        if technique.startswith("T") and any(char.isdigit() for char in technique):
            if technique not in techniques:
                techniques.append(technique)
    return tuple(techniques)


class DetectionEngine:
    """Evaluates events against Sigma rules, IOC catalog and YARA rules.

    Args:
        sigma_rules: Parsed Sigma rules.
        yara: Optional YARA engine.
        iocs: IOC catalog; defaults to the bundled one.
    """

    def __init__(
        self,
        sigma_rules: Iterable[SigmaRule] = (),
        yara: YaraEngine | None = None,
        iocs: Iterable[IOC] | None = None,
    ) -> None:
        self._sigma = list(sigma_rules)
        self._yara = yara
        self._iocs = tuple(iocs) if iocs is not None else default_iocs()
        self.errors: list[str] = []

    @classmethod
    def from_defaults(cls, rules_dir: str | None = None) -> DetectionEngine:
        """Build an engine from the bundled rule set."""
        ruleset = load_rule_set(rules_dir)
        engine = cls(sigma_rules=ruleset.sigma, yara=ruleset.yara)
        engine.errors.extend(ruleset.errors)
        return engine

    @property
    def sigma_rule_count(self) -> int:
        """Number of loaded Sigma rules."""
        return len(self._sigma)

    @property
    def ioc_count(self) -> int:
        """Number of catalog indicators."""
        return len(self._iocs)

    def evaluate(self, event: Event) -> list[Detection]:
        """Evaluate one event and return its detections (deduplicated)."""
        detections: list[Detection] = []

        for rule in self._sigma:
            try:
                matched = rule.matches(event)
            except (ValueError, KeyError, TypeError) as exc:
                self.errors.append(f"{rule.rule_id}: {exc}")
                continue
            if not matched:
                continue
            severity = LEVEL_SEVERITY.get(rule.level, "medium")
            detections.append(
                Detection(
                    rule_id=rule.rule_id,
                    title=rule.title,
                    source="sigma",
                    severity=severity,
                    score=SEVERITY_SCORE[severity],
                    mitre=_mitre_from_tags(rule.tags),
                    event=event,
                    details={"tags": list(rule.tags), "level": rule.level},
                )
            )

        for ioc in match_event(event, self._iocs):
            detections.append(
                Detection(
                    rule_id=ioc.ioc_id,
                    title=ioc.description,
                    source="ioc",
                    severity=ioc.severity,
                    score=ioc.score,
                    mitre=ioc.mitre,
                    event=event,
                    details={"field": ioc.field, "operator": ioc.operator, "pattern": ioc.pattern},
                )
            )

        if self._yara is not None and self._yara.available:
            for match in self._yara.match_text(event.text()):
                severity = str(match.meta.get("severity") or "medium").lower()
                if severity not in SEVERITY_ORDER:
                    severity = "medium"
                detections.append(
                    Detection(
                        rule_id=match.rule,
                        title=str(match.meta.get("description") or match.rule),
                        source="yara",
                        severity=severity,
                        score=SEVERITY_SCORE[severity],
                        mitre=_mitre_from_tags(match.tags),
                        event=event,
                        details={"namespace": match.namespace, "meta": dict(match.meta)},
                    )
                )

        return _deduplicate(detections)

    def evaluate_many(self, events: Iterable[Event]) -> list[Detection]:
        """Evaluate a stream of events, preserving event order."""
        collected: list[Detection] = []
        for event in events:
            collected.extend(self.evaluate(event))
        return collected

    @staticmethod
    def highest(detections: Iterable[Detection]) -> Detection | None:
        """Return the most severe detection, breaking ties by score then id."""
        best: Detection | None = None
        for detection in detections:
            if best is None:
                best = detection
                continue
            key = (detection.severity_rank, detection.score)
            best_key = (best.severity_rank, best.score)
            if key > best_key or (key == best_key and detection.rule_id < best.rule_id):
                best = detection
        return best


def _deduplicate(detections: list[Detection]) -> list[Detection]:
    seen: set[tuple[str, str]] = set()
    unique: list[Detection] = []
    for detection in detections:
        key = (detection.rule_id, detection.event.fingerprint())
        if key in seen:
            continue
        seen.add(key)
        unique.append(detection)
    unique.sort(key=lambda item: (-item.severity_rank, -item.score, item.rule_id))
    return unique


__all__ = [
    "LEVEL_SEVERITY",
    "SEVERITY_ORDER",
    "SEVERITY_SCORE",
    "Detection",
    "DetectionEngine",
]
