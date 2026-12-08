# Defense Loop Contract

> Status: **active**
> Applies to: `lazyownbt/defense_loop.py`, `lazyownbt/response.py`.

---

## LOOP-001 - Autonomous defensive loop

### LOOP-001.1 - Phases
Each round runs the same ordered phases:
`collect -> detect -> triage -> decide -> respond -> verify -> record`.
A phase may produce nothing, but it always runs and is always recorded.

### LOOP-001.2 - Budget
The loop is bounded by an explicit budget: maximum rounds, maximum
response actions and a wall-clock timeout. When any budget is exhausted
the loop stops cleanly and reports why.

### LOOP-001.3 - Kill switch
`stop()` or the presence of the stop file (default
`~/.lazyownbt/loop.stop`) halts the loop after the current phase. The
stop file is checked between phases and between rounds.

### LOOP-001.4 - Dry-run by default
`ResponsePolicy.enabled` defaults to `False`: actions are computed and
recorded but not executed. Destructive actions (`kill`, `block`,
`quarantine`) additionally require their own flag
(`allow_kill`, `allow_block`, `allow_quarantine`).

### LOOP-001.5 - Audited and persisted
Every executed action goes through `AuditLog.track` (SEC-002.5) and is
also written to the loop ledger (SQLite tables `loop_runs`,
`loop_rounds`, `loop_detections`, `loop_actions`).

### LOOP-001.6 - LLM planner is optional and constrained
When enabled, the planner receives the detections and may only choose an
action from the closed set (`alert`, `quarantine`, `kill`, `block`,
`snapshot`, `ignore`) applied to a target that appears in the
detections. Anything else is rejected and the deterministic policy is
used.

### LOOP-001.7 - Deduplication
A detection with the same rule id and event fingerprint triggers at
most one response action per run.

### LOOP-001.8 - Verification
After responding, the loop records whether the action changed the
observed state (`verified`, `unverified`, `skipped`) instead of assuming
success.

### LOOP-001.9 - Workers and multi-target
`run_multi` starts one task per target with up to `workers` concurrent
workers (capped by the number of targets). Every task is independent:
its own run id, deduplication set, action budget and stop reason. The
ledger is the shared, lock-protected state.

### LOOP-001.10 - Per-task sandbox
When a sandbox root is configured, every task gets an isolated
workspace `<root>/<task_id>/` holding its quarantine, blocklist, reports
and JSON-lines round trace. Response artifacts of one task never leak
into another task's workspace. `run_multi` derives a default sandbox
root from the ledger directory when none is configured.

### LOOP-001.11 - Steering
Operators steer a task through the ledger (`steer_task` or
`lazyownbt tasks steer`). Supported directives: `paused` (boolean),
`stop_on_severity` (overrides the run threshold for that task) and
`note` (free text forwarded to triage and the model planner). Steering
is merged, persisted and applied between rounds; it never executes
commands.

### LOOP-001.12 - Per-task kill
`kill_task` (or `lazyownbt tasks kill`) marks the task in the ledger and
signals the live control handle. A task observes the request between
rounds, stops with reason `task_killed` and is recorded with status
`killed`. Killing one task does not affect other workers.

## Derived tests

- `tests/test_defense_loop.py`
- `tests/test_response.py`
