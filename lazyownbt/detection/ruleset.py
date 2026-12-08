"""Loading of the bundled Sigma and YARA rule set.

Rules ship as data files under ``lazyownbt/rules/``:

- ``sigma/*.yml`` - log-source rules (webserver, process_creation ...).
- ``yara/*.yar`` - content rules for beacon and C2 artifacts.

A missing directory is not an error; a malformed rule is collected in
``errors`` and skipped (DET-001.6).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

from lazyownbt.detection.sigma import SigmaRule, load_sigma_rules
from lazyownbt.detection.yara_engine import YaraEngine


def default_rules_dir() -> Path:
    """Return the packaged rules directory."""
    return Path(__file__).resolve().parent.parent / "rules"


@dataclass
class RuleSet:
    """Loaded rules plus non-fatal load errors."""

    sigma: list[SigmaRule] = field(default_factory=list)
    yara: YaraEngine = field(default_factory=YaraEngine)
    errors: list[str] = field(default_factory=list)


def load_rule_set(rules_dir: str | Path | None = None) -> RuleSet:
    """Load Sigma and YARA rules from ``rules_dir`` (default: bundled)."""
    root = Path(rules_dir) if rules_dir else default_rules_dir()
    sigma_dir = root / "sigma"
    yara_dir = root / "yara"

    sigma: list[SigmaRule] = []
    errors: list[str] = []
    if sigma_dir.is_dir():
        sigma, errors = load_sigma_rules([sigma_dir])

    yara = YaraEngine()
    if yara_dir.is_dir():
        yara.add_directory(yara_dir)

    return RuleSet(sigma=sigma, yara=yara, errors=errors)


__all__ = ["RuleSet", "default_rules_dir", "load_rule_set"]
