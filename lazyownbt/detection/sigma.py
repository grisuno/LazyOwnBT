"""Minimal, dependency-free Sigma rule matcher.

The engine supports the subset of Sigma used by the LazyOwn detection kit
and by the rules shipped in :mod:`lazyownbt.rules`: selections are
mappings of ``field|modifier`` to scalar or list values, and conditions
combine selection names with ``and``, ``or``, ``not``, parentheses,
``N of <pattern>``, ``any of <pattern>`` and ``all of <pattern>``
(including the ``them`` scope).

Rule content is treated strictly as data. Conditions are parsed with a
small recursive-descent parser; nothing from a rule file is ever passed
to :func:`eval` or :func:`exec`.

Contract: DET-001.1 (see ``specs/detection.md``).
"""

from __future__ import annotations

import fnmatch
import ipaddress
import re
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from lazyownbt.detection.events import Event

LEVELS = ("informational", "low", "medium", "high", "critical")

LOGSOURCE_KIND = {
    "webserver": "http",
    "process_creation": "process",
    "network_connection": "network",
    "file_event": "file",
    "file_change": "file",
    "authentication": "auth",
    "auth": "auth",
}

_TOKEN_RE = re.compile(r"\(|\)|[^\s()]+")
_CONDITION_OPERATORS = {"and", "or", "not", "of", "them", "any", "all"}


class ConditionError(ValueError):
    """Raised when a Sigma condition cannot be parsed."""


@dataclass(frozen=True)
class SigmaRule:
    """A parsed Sigma rule ready to be matched against events.

    Attributes:
        rule_id: Stable identifier from the rule file.
        title: Human readable name.
        level: Sigma level (see :data:`LEVELS`).
        tags: ATT&CK and other tags.
        logsource: Original logsource mapping.
        detection: Selection mappings plus condition.
        raw: Full parsed document.
    """

    rule_id: str
    title: str
    level: str
    tags: tuple[str, ...]
    logsource: Mapping[str, Any]
    detection: Mapping[str, Any]
    raw: Mapping[str, Any]

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> SigmaRule:
        """Parse one Sigma document.

        Raises:
            ValueError: When required keys are missing or malformed.
        """
        detection = data.get("detection")
        if not isinstance(detection, Mapping) or "condition" not in detection:
            raise ValueError("sigma rule without detection.condition")
        selections = {
            str(key): value
            for key, value in detection.items()
            if key not in {"condition", "timeframe"}
        }
        if not selections:
            raise ValueError("sigma rule without selections")
        title = str(data.get("title") or "")
        level = str(data.get("level") or "medium").lower()
        if level not in LEVELS:
            level = "medium"
        tags = data.get("tags") or []
        return cls(
            rule_id=str(data.get("id") or f"sigma-{title.lower().replace(' ', '-')[:48]}"),
            title=title or "untitled sigma rule",
            level=level,
            tags=tuple(str(tag) for tag in tags),
            logsource=dict(data.get("logsource") or {}),
            detection=dict(detection),
            raw=dict(data),
        )

    def selections(self) -> Mapping[str, Any]:
        """Return the selection mappings (everything except condition)."""
        return {
            key: value
            for key, value in self.detection.items()
            if key not in {"condition", "timeframe"}
        }

    def matches(self, event: Event) -> bool:
        """Return ``True`` when the event satisfies logsource and condition."""
        if not _logsource_matches(event, self.logsource):
            return False
        selections = self.selections()
        results = {
            name: selection_matches(event, selection)
            for name, selection in selections.items()
        }
        return evaluate_condition(self.detection["condition"], list(selections), results)


def load_sigma_rules(paths: Iterable[str | Path]) -> tuple[list[SigmaRule], list[str]]:
    """Load Sigma rules from files or directories.

    Returns:
        A tuple ``(rules, errors)``. Invalid documents are reported in
        ``errors`` and do not abort the load (DET-001.6).
    """
    rules: list[SigmaRule] = []
    errors: list[str] = []
    for entry in paths:
        path = Path(entry)
        candidates = sorted(path.rglob("*.yml")) + sorted(path.rglob("*.yaml")) if path.is_dir() else [path]
        for file_path in candidates:
            try:
                data = yaml.safe_load(file_path.read_text(encoding="utf-8"))
            except (OSError, yaml.YAMLError) as exc:
                errors.append(f"{file_path}: {exc}")
                continue
            documents = data if isinstance(data, list) else [data]
            for document in documents:
                if not isinstance(document, Mapping):
                    errors.append(f"{file_path}: not a sigma mapping")
                    continue
                try:
                    rules.append(SigmaRule.from_dict(document))
                except ValueError as exc:
                    errors.append(f"{file_path}: {exc}")
    return rules, errors


def _logsource_matches(event: Event, logsource: Mapping[str, Any]) -> bool:
    category = str(logsource.get("category") or logsource.get("service") or "").lower()
    expected_kind = LOGSOURCE_KIND.get(category)
    if expected_kind is None:
        return True
    return event.kind == expected_kind


def selection_matches(event: Event, selection: Any) -> bool:
    """Match one selection value (mapping, or list of mappings) to an event."""
    if isinstance(selection, Mapping):
        return all(
            field_matches(event, str(field_expr), expected)
            for field_expr, expected in selection.items()
        )
    if isinstance(selection, (list, tuple)):
        if all(isinstance(item, Mapping) for item in selection):
            return any(selection_matches(event, item) for item in selection)
        return False
    return False


def field_matches(event: Event, field_expr: str, expected: Any) -> bool:
    """Match a single ``field|modifier`` expression against an event field."""
    parts = field_expr.split("|")
    name = parts[0].strip()
    modifiers = {part.strip().lower() for part in parts[1:] if part.strip()}
    value = event.get(name)

    if "exists" in modifiers:
        return (value is not None) is bool(expected)
    if value is None:
        return False

    values = value if isinstance(value, (list, tuple, set)) else [value]
    expected_values = expected if isinstance(expected, (list, tuple)) else [expected]
    per_expected = [
        any(_single_match(item, wanted, modifiers) for item in values)
        for wanted in expected_values
    ]
    if "all" in modifiers:
        return bool(per_expected) and all(per_expected)
    return any(per_expected)


def _numeric(value: Any) -> float | None:
    if isinstance(value, bool):
        return None
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def _single_match(value: Any, expected: Any, modifiers: set[str]) -> bool:
    ignore_case = "nocase" in modifiers
    text = str(value)
    wanted = str(expected)

    if "re" in modifiers:
        flags = re.IGNORECASE if ignore_case else 0
        try:
            return re.search(wanted, text, flags) is not None
        except re.error:
            return False

    if "cidr" in modifiers:
        try:
            return ipaddress.ip_address(text) in ipaddress.ip_network(wanted, strict=False)
        except ValueError:
            return False

    if "contains" in modifiers:
        return (wanted.lower() in text.lower()) if ignore_case else (wanted in text)
    if "startswith" in modifiers:
        return text.lower().startswith(wanted.lower()) if ignore_case else text.startswith(wanted)
    if "endswith" in modifiers:
        return text.lower().endswith(wanted.lower()) if ignore_case else text.endswith(wanted)

    for modifier, operator in (("gt", lambda a, b: a > b), ("gte", lambda a, b: a >= b),
                               ("lt", lambda a, b: a < b), ("lte", lambda a, b: a <= b)):
        if modifier in modifiers:
            left, right = _numeric(value), _numeric(expected)
            return left is not None and right is not None and operator(left, right)

    if "*" in wanted or "?" in wanted:
        haystack = text.lower() if ignore_case else text
        needle = wanted.lower() if ignore_case else wanted
        return fnmatch.fnmatchcase(haystack, needle)

    if ignore_case:
        return text.lower() == wanted.lower()
    numeric_left, numeric_right = _numeric(value), _numeric(expected)
    if numeric_left is not None and numeric_right is not None:
        return numeric_left == numeric_right
    return text == wanted


def evaluate_condition(
    condition: str | Sequence[str],
    selection_names: Sequence[str],
    results: Mapping[str, bool],
) -> bool:
    """Evaluate a Sigma condition against selection results.

    Args:
        condition: Condition string or list of alternative strings.
        selection_names: Names of the available selections.
        results: Boolean result per selection name.

    Raises:
        ConditionError: When the condition is malformed.
    """
    if isinstance(condition, (list, tuple)):
        return any(evaluate_condition(item, selection_names, results) for item in condition)
    tokens = _TOKEN_RE.findall(str(condition))
    if not tokens:
        raise ConditionError("empty sigma condition")
    expanded, extra = _expand_quantifiers(tokens, list(selection_names), results)
    values = dict(results)
    values.update(extra)
    parser = _ConditionParser(expanded, values)
    return parser.evaluate()


def _expand_quantifiers(
    tokens: list[str], selection_names: list[str], results: Mapping[str, bool]
) -> tuple[list[str], dict[str, bool]]:
    out: list[str] = []
    extra: dict[str, bool] = {}
    index = 0
    while index < len(tokens):
        token = tokens[index]
        is_quantifier = token.isdigit() or token.lower() in {"all", "any"}
        if is_quantifier and index + 2 < len(tokens) and tokens[index + 1].lower() == "of":
            scope = tokens[index + 2]
            if scope.lower() == "them":
                names = list(selection_names)
            elif "*" in scope or "?" in scope:
                names = [name for name in selection_names if fnmatch.fnmatchcase(name, scope)]
            else:
                names = [scope] if scope in selection_names else []
            flags = [bool(results.get(name)) for name in names]
            if token.lower() == "all":
                value = bool(flags) and all(flags)
            elif token.lower() == "any":
                value = any(flags)
            else:
                value = sum(flags) >= int(token)
            synthetic = f"__quantifier_{len(extra)}"
            extra[synthetic] = value
            out.append(synthetic)
            index += 3
            continue
        out.append(token)
        index += 1
    return out, extra


class _ConditionParser:
    """Recursive-descent parser for the Sigma condition grammar."""

    def __init__(self, tokens: list[str], values: Mapping[str, bool]) -> None:
        self._tokens = tokens
        self._values = values
        self._pos = 0

    def evaluate(self) -> bool:
        node = self._or()
        if self._pos != len(self._tokens):
            raise ConditionError(f"unexpected token: {self._tokens[self._pos]!r}")
        return self._eval(node)

    def _peek(self) -> str | None:
        return self._tokens[self._pos] if self._pos < len(self._tokens) else None

    def _next(self) -> str:
        token = self._peek()
        if token is None:
            raise ConditionError("unexpected end of condition")
        self._pos += 1
        return token

    def _accept(self, word: str) -> bool:
        token = self._peek()
        if token is not None and token.lower() == word:
            self._pos += 1
            return True
        return False

    def _or(self) -> tuple:
        node = self._and()
        while self._accept("or"):
            node = ("or", node, self._and())
        return node

    def _and(self) -> tuple:
        node = self._not()
        while self._accept("and"):
            node = ("and", node, self._not())
        return node

    def _not(self) -> tuple:
        if self._accept("not"):
            return ("not", self._not())
        return self._primary()

    def _primary(self) -> tuple:
        if self._accept("("):
            node = self._or()
            if not self._accept(")"):
                raise ConditionError("missing closing parenthesis")
            return node
        token = self._next()
        if token.lower() in _CONDITION_OPERATORS or token in {")"}:
            raise ConditionError(f"unexpected token: {token!r}")
        return ("selection", token)

    def _eval(self, node: tuple) -> bool:
        tag = node[0]
        if tag == "or":
            return self._eval(node[1]) or self._eval(node[2])
        if tag == "and":
            return self._eval(node[1]) and self._eval(node[2])
        if tag == "not":
            return not self._eval(node[1])
        return bool(self._values.get(node[1], False))


__all__ = [
    "LEVELS",
    "ConditionError",
    "SigmaRule",
    "evaluate_condition",
    "field_matches",
    "load_sigma_rules",
    "selection_matches",
]
