"""TDD for DET-001.1 - minimal Sigma matcher."""

from __future__ import annotations

from pathlib import Path

import pytest
import yaml

from lazyownbt.detection.events import http_event, process_event
from lazyownbt.detection.sigma import (
    ConditionError,
    SigmaRule,
    evaluate_condition,
    field_matches,
    load_sigma_rules,
    selection_matches,
)


@pytest.fixture
def web_event():
    return http_event(
        "POST",
        "/report/",
        headers={"X-Signature": "a" * 64, "User-Agent": "curl/8"},
        remote_addr="10.0.0.5",
    )


def _rule(detection: dict, logsource: dict | None = None) -> SigmaRule:
    return SigmaRule.from_dict(
        {
            "title": "test rule",
            "id": "test-rule",
            "level": "high",
            "tags": ["attack.t1071.001", "attack.command_and_control"],
            "logsource": logsource or {"category": "webserver"},
            "detection": detection,
        }
    )


class TestFieldModifiers:
    def test_endswith(self, web_event):
        assert field_matches(web_event, "c-uri|endswith", "/report/")

    def test_startswith(self, web_event):
        assert field_matches(web_event, "c-uri|startswith", "/rep")

    def test_contains(self, web_event):
        assert field_matches(web_event, "c-uri|contains", "repo")

    def test_regex(self, web_event):
        assert field_matches(web_event, "c-uri|re", r"^/rep[a-z]+/$")

    def test_nocase(self, web_event):
        assert field_matches(web_event, "method|nocase", "post")

    def test_all_with_list(self, web_event):
        assert field_matches(web_event, "c-uri|contains|all", ["/report", "/"])
        assert not field_matches(web_event, "c-uri|contains|all", ["/report", "/missing"])

    def test_list_is_or_by_default(self, web_event):
        assert field_matches(web_event, "c-uri", ["/nope", "/report/"])

    def test_exists(self, web_event):
        assert field_matches(web_event, "header:x-signature|exists", True)
        assert not field_matches(web_event, "header:authorization|exists", True)

    def test_wildcard(self, web_event):
        assert field_matches(web_event, "c-uri", "/rep*")

    def test_numeric_comparison(self):
        event = http_event("GET", "/x", status=500)
        assert field_matches(event, "status|gte", 500)
        assert field_matches(event, "status|gt", 499)
        assert not field_matches(event, "status|lt", 500)

    def test_header_alias_cs_signature(self, web_event):
        assert field_matches(web_event, "cs-X-Signature|re", "[a-f0-9]{64}")

    def test_missing_field(self, web_event):
        assert not field_matches(web_event, "c-uri|endswith", None)


class TestSelections:
    def test_mapping_is_and(self, web_event):
        selection = {"cs-method": "POST", "c-uri|endswith": "/report/"}
        assert selection_matches(web_event, selection)
        assert not selection_matches(web_event, {"cs-method": "GET", "c-uri|endswith": "/report/"})

    def test_list_of_mappings_is_or(self, web_event):
        selection = [{"c-uri": "/nope"}, {"c-uri": "/report/"}]
        assert selection_matches(web_event, selection)


class TestConditions:
    def _results(self) -> dict[str, bool]:
        return {"selection_a": True, "selection_b": False, "filter_c": True}

    def test_boolean_expression(self):
        names = list(self._results())
        assert evaluate_condition("selection_a and not selection_b", names, self._results())
        assert not evaluate_condition("selection_a and selection_b", names, self._results())
        assert evaluate_condition("selection_b or selection_a", names, self._results())

    def test_parentheses(self):
        names = list(self._results())
        assert not evaluate_condition("selection_b and (selection_a or filter_c)", names, self._results())
        assert evaluate_condition("(selection_b or selection_a) and filter_c", names, self._results())

    def test_quantifiers(self):
        names = list(self._results())
        assert evaluate_condition("1 of selection_*", names, self._results())
        assert not evaluate_condition("all of selection_*", names, self._results())
        assert evaluate_condition("any of them", names, self._results())
        assert not evaluate_condition("all of them", names, self._results())

    def test_condition_list_is_or(self):
        names = list(self._results())
        assert evaluate_condition(["selection_b", "selection_a"], names, self._results())

    def test_malformed_condition_raises(self):
        with pytest.raises(ConditionError):
            evaluate_condition("selection_a and", ["selection_a"], {"selection_a": True})
        with pytest.raises(ConditionError):
            evaluate_condition("(selection_a", ["selection_a"], {"selection_a": True})


class TestRuleMatching:
    def test_rule_matches(self, web_event):
        rule = _rule(
            {
                "selection_method": {"cs-method": "POST"},
                "selection_uri": {"c-uri|endswith": "/report/"},
                "condition": "selection_method and selection_uri",
            }
        )
        assert rule.matches(web_event)

    def test_logsource_filters_event_kind(self, web_event):
        rule = _rule({"selection": {"c-uri": "/report/"}, "condition": "selection"},
                     logsource={"category": "process_creation"})
        assert not rule.matches(web_event)

    def test_tags_do_not_change_matching(self, web_event):
        rule = _rule({"selection": {"c-uri": "/report/"}, "condition": "selection"})
        assert rule.tags == ("attack.t1071.001", "attack.command_and_control")


class TestLoading:
    def test_load_valid_and_invalid_files(self, tmp_path: Path):
        good = {
            "title": "good",
            "id": "good-1",
            "logsource": {"category": "webserver"},
            "detection": {"selection": {"c-uri": "/x"}, "condition": "selection"},
        }
        (tmp_path / "good.yml").write_text(yaml.safe_dump(good), encoding="utf-8")
        (tmp_path / "bad.yml").write_text("title: broken\n", encoding="utf-8")
        (tmp_path / "broken.yml").write_text("::: not yaml [", encoding="utf-8")
        rules, errors = load_sigma_rules([tmp_path])
        assert [rule.rule_id for rule in rules] == ["good-1"]
        assert len(errors) == 2

    def test_missing_condition_is_an_error(self):
        with pytest.raises(ValueError):
            SigmaRule.from_dict({"title": "x", "detection": {"selection": {"a": "b"}}})

    def test_invalid_level_defaults_to_medium(self):
        rule = SigmaRule.from_dict(
            {
                "title": "x",
                "level": "super-critical",
                "detection": {"selection": {"a": "b"}, "condition": "selection"},
            }
        )
        assert rule.level == "medium"

    def test_process_event_alias_image(self):
        event = process_event("bash", exe="/tmp/x", cmdline="bash -i")
        assert field_matches(event, "Image", "/tmp/x")
        assert field_matches(event, "CommandLine|contains", "bash")
