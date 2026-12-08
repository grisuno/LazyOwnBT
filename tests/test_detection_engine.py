"""TDD for DET-001.2/4/5 - detection engine over Sigma, IOC and YARA."""

from __future__ import annotations

from lazyownbt.detection.engine import (
    SEVERITY_ORDER,
    Detection,
    DetectionEngine,
)
from lazyownbt.detection.events import file_event, http_event, process_event
from lazyownbt.detection.sigma import SigmaRule
from lazyownbt.detection.yara_engine import YaraEngine


def _rule(rule_id: str = "r1", level: str = "high") -> SigmaRule:
    return SigmaRule.from_dict(
        {
            "title": f"rule {rule_id}",
            "id": rule_id,
            "level": level,
            "tags": ["attack.t1071.001", "attack.command_and_control"],
            "logsource": {"category": "webserver"},
            "detection": {"selection": {"c-uri|endswith": "/report/"}, "condition": "selection"},
        }
    )


class TestBundledRules:
    def test_defaults_load_without_errors(self):
        engine = DetectionEngine.from_defaults()
        assert engine.errors == []
        assert engine.sigma_rule_count >= 9
        assert engine.ioc_count >= 18

    def test_beacon_event_triggers_sigma_and_ioc(self):
        engine = DetectionEngine.from_defaults()
        event = http_event("POST", "/report/", headers={"X-Signature": "c" * 64})
        detections = engine.evaluate(event)
        sources = {item.source for item in detections}
        assert {"sigma", "ioc"} <= sources
        assert any(item.severity == "critical" for item in detections)

    def test_mitre_only_contains_techniques(self):
        engine = DetectionEngine.from_defaults()
        detections = engine.evaluate(http_event("POST", "/report/"))
        techniques = {tech for item in detections for tech in item.mitre}
        assert techniques
        assert all(tech.startswith("T") for tech in techniques)
        assert "COMMAND_AND_CONTROL" not in techniques


class TestEngineBehaviour:
    def test_deduplicates_same_rule_and_event(self):
        engine = DetectionEngine(sigma_rules=[_rule(), _rule()])
        detections = engine.evaluate(http_event("POST", "/report/"))
        assert len([item for item in detections if item.source == "sigma"]) == 1

    def test_highest_picks_most_severe(self):
        engine = DetectionEngine.from_defaults()
        detections = engine.evaluate(
            http_event("POST", "/report/", headers={"X-Signature": "d" * 64})
        )
        highest = engine.highest(detections)
        assert highest is not None
        assert highest.severity == "critical"

    def test_highest_empty(self):
        assert DetectionEngine.highest([]) is None

    def test_severity_rank_ordering(self):
        event = http_event("GET", "/")
        low = Detection("a", "a", "ioc", "low", 0.3, (), event)
        critical = Detection("b", "b", "ioc", "critical", 0.9, (), event)
        assert critical.severity_rank > low.severity_rank
        assert SEVERITY_ORDER["critical"] > SEVERITY_ORDER["info"]

    def test_deterministic_output(self):
        engine = DetectionEngine.from_defaults()
        event = http_event("POST", "/report/", headers={"X-Signature": "e" * 64})
        first = [item.rule_id for item in engine.evaluate(event)]
        second = [item.rule_id for item in engine.evaluate(event)]
        assert first == second

    def test_evaluate_many_preserves_event_order(self):
        engine = DetectionEngine(sigma_rules=[_rule()])
        events = [
            http_event("GET", "/x"),
            http_event("POST", "/report/"),
            http_event("GET", "/y"),
        ]
        detections = engine.evaluate_many(events)
        assert detections
        assert all(item.event.fields["uri"] == "/report/" for item in detections)

    def test_to_dict_is_serializable(self):
        import json

        engine = DetectionEngine.from_defaults()
        payload = [item.to_dict() for item in engine.evaluate(process_event("x", pid=1))]
        json.dumps(payload)

    def test_yara_unavailable_is_transparent(self, monkeypatch):
        yara = YaraEngine()
        monkeypatch.setattr(yara, "_yara", None)
        engine = DetectionEngine(sigma_rules=[], yara=yara, iocs=[])
        assert engine.evaluate(file_event("/tmp/x")) == []
