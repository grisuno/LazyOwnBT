"""Optional YARA engine.

``yara-python`` is an optional dependency: when it is not installed the
engine reports ``available == False`` and every scan returns an empty
list. Detections elsewhere (Sigma, IOC catalog) keep working unchanged.

The module is imported dynamically so the core package has no hard
dependency on the native extension.
"""

from __future__ import annotations

import importlib
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


@dataclass(frozen=True)
class YaraMatch:
    """One YARA rule match.

    Attributes:
        rule: Rule name.
        namespace: Namespace the rule was compiled in.
        tags: Rule tags.
        meta: Rule metadata mapping.
    """

    rule: str
    namespace: str = "default"
    tags: tuple[str, ...] = ()
    meta: Mapping[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        """Serialize the match for reports and APIs."""
        return {
            "rule": self.rule,
            "namespace": self.namespace,
            "tags": list(self.tags),
            "meta": dict(self.meta),
        }


def _load_yara() -> Any:
    try:
        return importlib.import_module("yara")
    except ImportError:
        return None


class YaraEngine:
    """Compiles and runs YARA rules, degrading gracefully when unavailable.

    Args:
        sources: Mapping of namespace to rule source.
        filepaths: Additional rule files or directories.
    """

    def __init__(
        self,
        sources: Mapping[str, str] | None = None,
        filepaths: Iterable[str | Path] = (),
    ) -> None:
        self._yara = _load_yara()
        self._sources: dict[str, str] = dict(sources or {})
        self._filepaths: list[str] = [str(path) for path in filepaths]
        self._rules: Any = None
        self.errors: list[str] = []

    @property
    def available(self) -> bool:
        """Whether ``yara-python`` can be imported in this environment."""
        return self._yara is not None

    def add_source(self, source: str, namespace: str = "default") -> None:
        """Register rule source text under a namespace."""
        self._sources[namespace] = source
        self._rules = None

    def add_file(self, path: str | Path) -> None:
        """Register a rule file (compiled lazily)."""
        self._filepaths.append(str(path))
        self._rules = None

    def add_directory(self, directory: str | Path, patterns: tuple[str, ...] = ("*.yar", "*.yara")) -> None:
        """Register every matching rule file under ``directory``."""
        root = Path(directory)
        for pattern in patterns:
            for candidate in sorted(root.rglob(pattern)):
                self._filepaths.append(str(candidate))
        self._rules = None

    def compile(self) -> list[str]:
        """Compile registered rules.

        Returns:
            The accumulated error list (empty on success). Never raises;
            a bad rule file is reported and the engine keeps whatever it
            already compiled.
        """
        self.errors = []
        if not self.available:
            return self.errors
        sources = self._materialize_sources()
        if not sources:
            return self.errors
        try:
            self._rules = self._yara.compile(sources=sources)
        except self._yara.SyntaxError as exc:
            self._rules = None
            self.errors.append(str(exc))
        except (OSError, ValueError) as exc:
            self._rules = None
            self.errors.append(str(exc))
        return self.errors

    def _materialize_sources(self) -> dict[str, str]:
        sources = dict(self._sources)
        for index, filepath in enumerate(self._filepaths):
            path = Path(filepath)
            if not path.is_file():
                continue
            namespace = path.stem
            if namespace in sources:
                namespace = f"{namespace}_{index}"
            try:
                sources[namespace] = path.read_text(encoding="utf-8", errors="ignore")
            except OSError as exc:
                self.errors.append(f"{filepath}: {exc}")
        return sources

    def _ensure_compiled(self) -> Any:
        if self._rules is None:
            self.compile()
        return self._rules

    def match_text(self, data: str | bytes) -> list[YaraMatch]:
        """Scan in-memory data and return the matching rules."""
        rules = self._ensure_compiled()
        if rules is None:
            return []
        payload = data.encode("utf-8", errors="ignore") if isinstance(data, str) else data
        return [self._convert(match) for match in rules.match(data=payload)]

    def match_file(self, path: str | Path) -> list[YaraMatch]:
        """Scan a file on disk and return the matching rules."""
        rules = self._ensure_compiled()
        if rules is None:
            return []
        try:
            matches = rules.match(filepath=str(path))
        except (OSError, self._yara.Error):
            return []
        return [self._convert(match) for match in matches]

    @staticmethod
    def _convert(match: Any) -> YaraMatch:
        return YaraMatch(
            rule=str(match.rule),
            namespace=str(getattr(match, "namespace", "default")),
            tags=tuple(str(tag) for tag in getattr(match, "tags", ())),
            meta=dict(getattr(match, "meta", {}) or {}),
        )


__all__ = ["YaraEngine", "YaraMatch"]
