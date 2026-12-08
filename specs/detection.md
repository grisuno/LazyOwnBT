# Detection Contracts

> Status: **active**
> Applies to: `lazyownbt/detection/`, `lazyownbt/rules/`.

---

## DET-001 - Rule engines

### DET-001.1 - Sigma subset
The Sigma matcher supports selections expressed as mappings of
`field|modifier` to scalar or list values, with the modifiers
`contains`, `startswith`, `endswith`, `re`, `all`, `nocase`, `exists`,
`gt`, `gte`, `lt` and `lte`. Conditions support `and`, `or`, `not`,
parentheses, `N of <pattern>`, `any of <pattern>` and `all of <pattern>`
(including `them`). Rule content is data: it is never evaluated as code.

### DET-001.2 - YARA is optional
When `yara-python` is not installed the YARA engine reports
`available == False`, returns no matches and never raises. Sigma and IOC
detection keep working.

### DET-001.3 - IOC catalog
The IOC catalog covers the LazyOwn beacon wire surface and generic C2
behaviour: `POST /report/` (including malleable prefixes), the
`X-Signature` HMAC header, `GET /stage/beacon`, `/log/<data>` exfil,
dashboard endpoints (`/api/data`, `/gettasks`, `/api/beacon_results/`,
`/api/beacon_menu/`), the default C2 port 4444, persistence names and
execution from world-writable directories. The catalog is declarative
data (`IOC` records), not code.

### DET-001.4 - Detection record
Every detection carries: rule id, title, source (`sigma`, `yara`, `ioc`),
severity, numeric score, MITRE ATT&CK tags and the triggering event.

### DET-001.5 - Determinism
For the same events and the same rule set the engine returns the same
ordered detections. No wall-clock or randomness is involved in matching.

### DET-001.6 - Rule loading is fault tolerant
Rules live under `lazyownbt/rules/` (`sigma/*.yml`, `yara/*.yar`). An
unparseable rule is skipped and reported in the load errors; loading
never raises for a single bad file.

## Derived tests

- `tests/test_sigma_engine.py`
- `tests/test_detection_engine.py`
- `tests/test_iocs.py`
- `tests/test_yara_engine.py`
