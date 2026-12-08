# Red/Blue Drill Contract

> Status: **active**
> Applies to: `lazyownbt/drill.py`.

---

## DRILL-001 - Adversary emulation against the defense loop

### DRILL-001.1 - Deterministic red side by default
The default red side replays the observable footprint of the LazyOwn
autonomous loop against loopback: staging, beacon check-in with an HMAC
header, dashboard polling, command execution, persistence and log
exfiltration. It is deterministic and safe: the "implant" is a benign
child process and the "C2" is a local simulation.

### DRILL-001.2 - External red command
`--red-cmd` accepts a command line that is split with `shlex` and
executed as an argv list without a shell, in its own process group. This
is how a real LazyOwn (or ARTEX) auto loop is pointed at localhost.

### DRILL-001.3 - Blue side is the real defense loop
The drill runs `DefenseLoop` with an armed `ResponsePolicy` against the
events produced by the red side, so detections, actions and verification
are the production code paths.

### DRILL-001.4 - Stop condition
The red side is terminated (process group) once a detection reaches
`stop_on_severity` and the response phase reports the action as
executed or verified. A drill never leaves the simulated implant
running.

### DRILL-001.5 - Scorecard
The result reports: steps executed, steps detected, steps stopped, time
to first detection (in rounds), detections by severity and residual
artifacts (files left on disk, processes still alive).

### DRILL-001.6 - Lab-only defaults
The default target is loopback. Running an external red command
requires the explicit `--red-cmd` flag. The drill refuses to run without
a target or against a non-loopback address unless `--allow-remote` is
given.

## Derived tests

- `tests/test_drill.py`
