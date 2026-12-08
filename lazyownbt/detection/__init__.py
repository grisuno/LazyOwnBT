"""Detection package: events, rule engines and the IOC catalog.

Public surface:

- :class:`~lazyownbt.detection.events.Event` and collectors.
- :class:`~lazyownbt.detection.engine.DetectionEngine` /
  :class:`~lazyownbt.detection.engine.Detection`.
- :class:`~lazyownbt.detection.sigma.SigmaRule` and the minimal matcher.
- :class:`~lazyownbt.detection.yara_engine.YaraEngine` (optional backend).
- :func:`~lazyownbt.detection.iocs.match_event` over the bundled catalog.

Contract: DET-001 (see ``specs/detection.md``).
"""

from lazyownbt.detection.engine import Detection, DetectionEngine
from lazyownbt.detection.events import Event, file_event, http_event, network_event, process_event
from lazyownbt.detection.iocs import IOC, default_iocs, match_event
from lazyownbt.detection.sigma import SigmaRule, load_sigma_rules
from lazyownbt.detection.yara_engine import YaraEngine, YaraMatch

__all__ = [
    "IOC",
    "Detection",
    "DetectionEngine",
    "Event",
    "SigmaRule",
    "YaraEngine",
    "YaraMatch",
    "default_iocs",
    "file_event",
    "http_event",
    "load_sigma_rules",
    "match_event",
    "network_event",
    "process_event",
]
