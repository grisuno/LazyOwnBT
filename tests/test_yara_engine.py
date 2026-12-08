"""TDD for DET-001.2 - optional YARA engine."""

from __future__ import annotations

from pathlib import Path

import pytest

pytest.importorskip("yara", reason="yara-python is an optional dependency")

from lazyownbt.detection.yara_engine import YaraEngine

RULE = """
rule Beacon_Test
{
    meta:
        description = "test beacon"
        severity = "high"
    strings:
        $a = "/report/" ascii
        $b = "X-Signature" ascii
    condition:
        $a and $b
}
"""


def test_available_when_installed():
    assert YaraEngine().available is True


def test_match_inline_rule():
    engine = YaraEngine(sources={"default": RULE})
    matches = engine.match_text("POST /report/ with X-Signature header")
    assert [match.rule for match in matches] == ["Beacon_Test"]
    assert matches[0].meta["severity"] == "high"


def test_no_match():
    engine = YaraEngine(sources={"default": RULE})
    assert engine.match_text("GET /index.html") == []


def test_invalid_rule_reports_error_and_returns_empty():
    engine = YaraEngine(sources={"default": "rule broken {"})
    assert engine.match_text("anything") == []
    assert engine.errors


def test_match_file(tmp_path: Path):
    artifact = tmp_path / "sample.txt"
    artifact.write_text("POST /report/ X-Signature", encoding="utf-8")
    engine = YaraEngine(sources={"default": RULE})
    matches = engine.match_file(artifact)
    assert [match.rule for match in matches] == ["Beacon_Test"]


def test_match_missing_file_is_safe(tmp_path: Path):
    engine = YaraEngine(sources={"default": RULE})
    assert engine.match_file(tmp_path / "does-not-exist") == []


def test_add_directory(tmp_path: Path):
    (tmp_path / "r.yar").write_text(RULE, encoding="utf-8")
    engine = YaraEngine()
    engine.add_directory(tmp_path)
    assert [match.rule for match in engine.match_text("/report/ X-Signature")] == ["Beacon_Test"]


def test_empty_engine_returns_nothing():
    engine = YaraEngine()
    assert engine.match_text("/report/") == []
