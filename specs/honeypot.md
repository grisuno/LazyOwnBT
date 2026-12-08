# Deception Surface Contract

> Status: **active**
> Applies to: `lazyownbt/honeypot.py`.

---

## HONEY-001 - Honeypot capture (ArtexPot-inspired, detection only)

### HONEY-001.1 - Loopback by default
The honeypot binds `127.0.0.1` unless a different host is explicitly
passed. A public bind logs a warning (SEC-003.2 semantics).

### HONEY-001.2 - Capture everything
Every request is persisted: timestamp, remote address, method, path,
headers, body and user agent, in SQLite (`honeypot_captures`).

### HONEY-001.3 - Inert decoys
Decoy responses are static. The honeypot never executes request input,
never shells out and never hands out real credentials. Canary endpoints
only contain tokens generated for the capture database.

### HONEY-001.4 - Agent heuristics
Captures are tagged `agent_like` when the client looks like an autonomous
agent: known agent/scanner user agents, rapid multi-path enumeration from
one address, or requests for source/backup artifacts (`.git`, `.env`,
pickles, bytecode). This adopts the ArtexPot lesson (agents walk into
traps that humans skip) for detection, not for counter-attack.

### HONEY-001.5 - Feed the defense loop
Captured requests can be replayed as `http` events into the detection
engine and the defense loop.

### HONEY-001.6 - Canary hits are critical
A request to `/canary/<token>` is stored as a `critical` capture and is
never answered with anything that identifies the token as a canary.

### HONEY-001.7 - Trap chain and agent fingerprint
Decoys reference second-stage paths (`trap_chain`). A request to a
second-stage path after a decoy was fetched is tagged `trap_chain` and
raised to `high`. When an `agent_like` client also triggers
`source_leak`, `enumeration` or `trap_chain`, the capture is tagged
`agent_trap` and raised to at least `high`. This is the ArtexPot lesson
applied to detection: agents follow artifacts that humans ignore, and
following them is itself the signal.

## Derived tests

- `tests/test_honeypot.py`
