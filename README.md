# LazyOwnBT

![image](https://github.com/user-attachments/assets/45898b81-52fd-4785-afe3-bd1bdfa51fec)

LazyOwnBT is the defensive counterpart of the [LazyOwn](https://github.com/grisuno/LazyOwn)
red team framework: a Blue Team platform for threat detection, log analysis,
process and network monitoring, file integrity verification, system hardening,
incident response and reporting on Linux hosts.

It is aimed at security teams, SOC analysts and practitioners who want to
automate monitoring and protection while keeping every action auditable and
bounded by explicit policy.

## Highlights

- **Log and event analysis** over `/var/log/auth.log`, `/var/log/syslog` and
  any JSON-lines event source.
- **Process and network monitoring** with suspicious-name, suspicious-port and
  baseline-deviation heuristics.
- **File integrity monitoring** for critical files with hash baselines.
- **System hardening audit** for SSH, firewall, kernel settings and user
  accounts.
- **Incident response** with dry-run-by-default actions: alert, quarantine,
  kill, block and snapshot.
- **Local-first AI**: llama.cpp (OpenAI-compatible) or Ollama for triage and
  planning, with graceful degradation when the model is unavailable.
- **Detection stack**: a minimal Sigma engine, optional YARA, and a declarative
  IOC catalog that covers the LazyOwn beacon wire surface.
- **Autonomous defensive loop**: bounded rounds, concurrent workers,
  multi-target tasks, per-task steering and kill, sandboxed artifacts, SQLite
  ledger and verified responses.
- **Red/blue drill harness**: replay the LazyOwn auto loop footprint against
  loopback, or point a real red command at it, and measure detection and stop.
- **Deception surface**: inert decoy endpoints that capture and tag agent-like
  behavior (ArtexPot-inspired, detection only).

## Architecture

```text
LazyOwnBT/
├── specs/                      Contracts (SDD): SEC, CFG, OPS, AI, DET, LOOP, DRILL, HONEY
├── lazyownbt/                  Main package
│   ├── config.py               Settings, secret validation (SEC-001)
│   ├── security.py             Secrets redaction, bcrypt verification
│   ├── actions.py              Closed action registry (SEC-002)
│   ├── handlers.py             Pure action handlers
│   ├── audit.py                SQLite audit log (SEC-002.5)
│   ├── web.py                  Flask factory and defense API
│   ├── llm.py                  llama.cpp / Ollama client (AI-001)
│   ├── detection/              Events, Sigma, YARA, IOC catalog, engine
│   ├── rules/                  Bundled Sigma and YARA rules
│   ├── response.py             Policy-gated response actions
│   ├── defense_loop.py         Autonomous defensive loop (LOOP-001)
│   ├── drill.py                Red/blue drill harness (DRILL-001)
│   ├── honeypot.py             Deception surface (HONEY-001)
│   └── cli.py                  `lazyownbt` command line interface
├── tests/                      TDD and BDD suites
├── main.py                     Web dashboard entry point
├── app.py                      Legacy monolithic CLI (being modularized)
└── skills/lazyownbt_mcp.py      MCP server (35 Blue Team tools)
```

## Installation

The core package only needs `python-dotenv`. Install the extras you use:

```bash
pip install -e .                    # core
pip install -e ".[cli]"             # CLI (cmd2, psutil, tabulate)
pip install -e ".[web]"             # Flask dashboard
pip install -e ".[ai]"              # TF-IDF + scikit-learn detection
pip install -e ".[rag]"             # ChromaDB + LangChain RAG
pip install -e ".[fim]"             # File integrity monitor
pip install -e ".[detection]"       # YARA engine (yara-python)
pip install -e ".[utils]"           # rich, PyYAML, lupa, requests
pip install -e ".[dev]"             # tests, ruff, mypy
```

Python 3.10+ is required.

## Quick start

Start the dashboard (loopback bind by default):

```bash
lazyownbt serve --host 127.0.0.1 --port 5000
# or
python3 main.py
```

Inspect and validate the detection rules:

```bash
lazyownbt rules list
lazyownbt rules validate
```

Evaluate one event:

```bash
lazyownbt detect --event '{"kind":"http","fields":{"method":"POST","uri":"/report/","headers":{"X-Signature":"'$(printf 'a%.0s' {1..64})'"}}}'
```

Run the defensive loop in dry-run mode (all decisions recorded, nothing
executed):

```bash
lazyownbt loop --rounds 3 --stop-on high
```

Arm it explicitly when you want destructive responses:

```bash
lazyownbt loop --rounds 3 --armed --db ./defense_loop.db
```

Run several targets concurrently, each in its own sandbox:

```bash
lazyownbt loop --targets host-a,host-b --workers 2 --sandbox-root ./sandbox
lazyownbt loop --targets-from-file targets.txt --workers 4 --rounds 5
```

Inspect and control running tasks from another terminal (the loop polls the
ledger between rounds):

```bash
lazyownbt tasks list
lazyownbt tasks show <task_id>
lazyownbt tasks steer <task_id> --stop-on critical --note "focus beacon"
lazyownbt tasks steer <task_id> --pause
lazyownbt tasks steer <task_id> --resume
lazyownbt tasks kill <task_id>
```

Run the red/blue drill with the simulated LazyOwn auto loop:

```bash
lazyownbt drill --json
```

Point a real red auto loop at loopback and let the blue loop detect and stop
it (the command is split with `shlex` and executed without a shell, in its own
process group):

```bash
lazyownbt drill --red-cmd "/path/to/lazyown-run auto_loop --target 127.0.0.1 --rounds 2" --rounds 8
```

Serve the honeypot:

```bash
lazyownbt honeypot --host 127.0.0.1 --port 8888
```

The legacy interactive shell (`python3 app.py`) exposes the same capabilities
as commands:

```text
(Cmd) auto_loop --rounds 2                # defensive loop (dry run)
(Cmd) auto_loop --targets host-a,host-b --workers 2
(Cmd) tasks list                         # task ledger
(Cmd) tasks steer <task_id> --stop-on critical
(Cmd) tasks kill <task_id>
(Cmd) drill --json                       # red/blue drill
(Cmd) detect {"kind": "http", "fields": {"method": "POST", "uri": "/report/"}}
(Cmd) honeypot serve|captures|replay
```

## Local AI

LazyOwnBT talks to a local model; nothing is sent to a cloud provider by
default.

- **llama.cpp** (default): an OpenAI-compatible server at
  `http://127.0.0.1:8080/v1`.
- **Ollama**: set `LAZYOWN_LLM_PROVIDER=ollama` to use
  `http://127.0.0.1:11434/api/chat`.

| Variable | Default | Meaning |
|----------|---------|---------|
| `LAZYOWN_LLM_PROVIDER` | `llamacpp` | `llamacpp` or `ollama` |
| `LAZYOWN_LLM_BASE_URL` | provider default | Server root |
| `LAZYOWN_LLM_MODEL` | `local-model` | Model name |
| `LAZYOWN_LLM_API_KEY` | unset | Optional bearer token |
| `LAZYOWN_LLM_TIMEOUT` | `60` | Request timeout (seconds) |
| `LAZYOWN_LLM_MAX_TOKENS` | `512` | Completion budget |

When the backend is down, every AI feature returns `None`, logs a warning and
the loop falls back to deterministic rules. Model output that drives decisions
must be JSON validated against a closed action schema.

## Detection rules

Rules are data files, never code:

- `lazyownbt/rules/sigma/*.yml` - Sigma subset with `contains`, `startswith`,
  `endswith`, `re`, `all`, `nocase`, `exists`, numeric comparisons, and
  conditions with `and`, `or`, `not`, parentheses and quantifiers
  (`1 of selection_*`, `all of them`).
- `lazyownbt/rules/yara/*.yar` - content rules for beacon and C2 artifacts,
  used only when `yara-python` is installed.
- IOC catalog in `lazyownbt/detection/iocs.py` - LazyOwn `POST /report/`,
  `X-Signature`, `/stage/beacon`, `/log/<data>`, dashboard endpoints, port
  4444, persistence names, world-writable execution, plus generic reverse
  shells and C2 ports.

The bundled LazyOwn rules reuse the same Sigma ids as the offensive
repository's `detection_kit`, so detections correlate across both projects.

## Defensive loop

Each round runs seven phases:

```text
collect -> detect -> triage -> decide -> respond -> verify -> record
```

- **Budget**: maximum rounds, response actions and wall-clock time.
- **Workers and multi-target**: one task per target, up to `workers`
  concurrent tasks; each task has its own run id, deduplication set, action
  budget and stop reason.
- **Sandbox**: when a sandbox root is set, each task owns
  `<root>/<task_id>/` with its quarantine, blocklist, reports and round trace;
  artifacts never cross tasks.
- **Steering**: `paused`, `stop_on_severity` and an operator `note` are merged
  into the task between rounds, from the same process or from the CLI.
- **Kill switch**: `DefenseLoop.stop()` or the stop file
  (`~/.lazyownbt/loop.stop` by default) halts the loop between phases;
  `kill_task` stops one task without touching the other workers.
- **Dry run by default**: `ResponsePolicy` must be enabled, and each
  destructive action (kill, block, quarantine) has its own flag.
- **Ledger**: SQLite tables `loop_runs`, `loop_rounds`, `loop_detections` and
  `loop_actions`; every response is also written to the audit log.
- **Verification**: the loop records whether the action actually changed the
  observed state instead of assuming success.
- **Model planner (optional)**: may only pick from `alert`, `quarantine`,
  `kill`, `block`, `snapshot` or `ignore`, for a target present in the
  detection; anything else falls back to the deterministic policy.

## Red/blue drill

The drill exercises the production defense loop against an adversary:

- The default red side replays the LazyOwn autonomous loop footprint: port
  probe, beacon staging, HMAC check-in, result polling, persistence artifact,
  implant process and log exfiltration. Artifacts are a benign sleeping child
  process and a file inside the drill workspace.
- `--red-cmd` runs an external command instead, monitoring its process tree,
  network connections and any JSON-lines events it prints on stdout.

The scorecard reports executed, detected, neutralized and prevented steps,
first detection round, detection rate and stop rate. The red side is always
terminated and its artifacts cleaned up.

## Honeypot

The deception surface serves inert decoys (`/.git/config`, `/.env`,
`/backup.zip`, `/admin/config`, `/debug/vars`, `/.aws/credentials`, `/id_rsa`,
`/docker-compose.yml`, `/.kube/config`, a fake pyc and pickle, `/dump.sql`,
`/server-status`, `/wp-config.php.bak`) and captures every request, including
404s, into SQLite. Captures are tagged `agent_like`, `source_leak`,
`enumeration`, `trap_chain`, `agent_trap` or `canary` and can be replayed into
the detection engine. Decoys reference second-stage paths, so an agent that
follows the chain identifies itself. The honeypot never executes input and
never serves real credentials.

## Web API

| Route | Method | Auth | Purpose |
|-------|--------|------|---------|
| `/healthz` | GET | no | Liveness |
| `/login` | POST | no | JWT for the admin user |
| `/commands` | POST | JWT | Closed action registry |
| `/api/audit` | GET | JWT | Audit records |
| `/api/defense/detect` | POST | JWT | Evaluate one event |
| `/api/defense/status` | GET | JWT | Ledger runs, detections, actions |

## MCP tools

`skills/lazyownbt_mcp.py` exposes 35 Blue Team tools: execution
(`run_command`, `discover_commands`, `command_help`), configuration, threat
scanning (`proc_scan`, `net_scan`, `net_conns`, `net_baseline`, `memory_scan`),
FIM, logs, hardening, incident response (`block_ip`, `quarantine_file`,
`kill_process`), AI/ML, RAG/LLM, reports, database/alerts, pattern management
and hunting (`redteam_hunt`, `sysinfo`). Copy `skills/mcp_config.json` into your
MCP client configuration.

## Environment

See `.env.example` for the full list. Key variables:

| Variable | Required | Default | Contract |
|----------|----------|---------|----------|
| `FLASK_ENV` | no | `production` | SEC-001, SEC-003 |
| `JWT_SECRET_KEY` | yes in prod | ephemeral in dev | SEC-001.2, SEC-001.3 |
| `ADMIN_PASSWORD` / `ADMIN_PASSWORD_HASH` | yes in prod | `admin` in dev | SEC-001.4 |
| `LAZYOWN_BIND` | no | `127.0.0.1` | SEC-003.2 |
| `LAZYOWN_PORT` | no | `5000` | - |
| `LAZYOWN_DB_PATH` | no | `./lazyown.db` | - |
| `LAZYOWN_COMMAND_TIMEOUT` | no | `30` | SEC-002.4 |
| `LAZYOWN_LOOP_DB` | no | `./defense_loop.db` | LOOP-001.5 |

## Development

The repository follows SDD + TDD + BDD:

```bash
python3 -m pytest tests/ -v
python3 -m pytest tests/ --cov=lazyownbt --cov-report=term-missing
ruff check lazyownbt/ tests/
mypy lazyownbt/
```

Specs live in `specs/` and are the source of truth; tests are derived from
them. See `CLAUDE.md` for the full engineering contract.

## Author

Gris Uno - [@grisuno](https://github.com/grisuno)

Official repository: https://github.com/grisuno/LazyOwnBT

## Contributing

Contributions are welcome. Fork the repository, create a branch
(`git checkout -b feature/amazing-feature`), commit your changes, push the
branch and open a pull request describing the change. Keep the test suite,
`ruff` and `mypy` green.

![Python](https://img.shields.io/badge/python-3670A0?style=for-the-badge&logo=python&logoColor=ffdd54) ![Shell Script](https://img.shields.io/badge/shell_script-%23121011.svg?style=for-the-badge&logo=gnu-bash&logoColor=white) ![Flask](https://img.shields.io/badge/flask-%23000.svg?style=for-the-badge&logo=flask&logoColor=white) [![License: GPL v3](https://img.shields.io/badge/License-GPLv3-blue.svg)](https://www.gnu.org/licenses/gpl-3.0)

[![ko-fi](https://ko-fi.com/img/githubbutton_sm.svg)](https://ko-fi.com/Y8Y2Z73AV)
[![Ask DeepWiki](https://deepwiki.com/badge.svg)](https://deepwiki.com/grisuno/LazyOwnBT)

<!-- readmenator-kb-link -->
## Knowledge Base

This project has been analyzed by [ReadMenator](https://github.com/grisuno/ReadMenator),
a zero-token polyglot static analysis tool. Regenerate with
`pip install readmenator && readmenator . --rebuild`. Analysis outputs:

- **[KNOWLEDGE_BASE.md](./KNOWLEDGE_BASE.md)** -- Full architecture reference with all
  classes, functions, imports, dependency graphs, UML class diagrams, security
  audit findings, community analysis, taint paths, hotspots, cycles, and more.
- **[readmenator-agent/](./readmenator-agent/)** -- Agent-friendly, grep-optimized index.
  - `INDEX.md` -- Quick reference: what each file does
  - `SYMBOLS.md` -- Every symbol with file:line
  - `ARCHITECTURE.md` -- Internal dependency pairs + external imports
  - `API.md` -- Public function contracts
  - `GOTCHAS.md` -- Change warnings (blast radius, cycles, hotspots)
  - `SECURITY.md` -- Findings by severity with fix hints
  - `MEMORY.md` -- Rules, workflow, style, deliverables, session log
  - `MANIFEST.json` -- Freshness (git_commit + source_fingerprint) + read order
  - `KB_<subsystem>.md` -- Per-subsystem context
  - `recipes/*.md` -- Grounded task guides (add-function, fix-cycle, ...)
- **[readmenator-wiki/](./readmenator-wiki/)** -- Navigable wiki (start here for the big picture).
  - `index.md` -- Entry point: overview, reading order, god nodes, connections
  - `community_*.md` -- One synthesis page per code community
  - `connections.json` -- Typed bridges between communities
  - `queries.md` -- Suggested questions + answer log
  - `REPORT.md` -- Honest audit: coverage, confidence, limits
- **[readmenator-graphrag/](./readmenator-graphrag/)** -- Zero-token GraphRAG index.
  - `index.json` + `REPORTS.md` -- Query with `readmenator . ask "<question>"`
- **[readmenator-apidocs/](./readmenator-apidocs/)** -- API reference (Sphinx/Doxygen style).
  - `index.md` + `modules/*.md` -- Signatures, parameters, returns, raises, examples, call graphs
  - `architecture.md` -- Tiered architecture + execution flows (control flow, call tree, sequence)
  - `classes.md`, `genindex.md`, `COVERAGE.md` -- Hierarchy, A-Z index, doc coverage + warnings
  - `index.html` + `api/` -- Offline searchable browser and machine-readable model (`api/index.json`, `api/modules/*.jsonl` one entity per line)
- **[readmenator-maps/](./readmenator-maps/)** -- Interactive gallery (`index.html`).
  - 5 system maps: architecture, workflow, sequence, dataflow, lifecycle
  - `graph-force.html` -- Force-graph explorer (2D/3D, reach, paths, lenses)
  - `graph-bundle.html` -- Edge bundle explorer (circle + sphere)
  - `components.html` -- Component diagrams
- **[docs/](./docs/)** -- Static site (GitHub Pages ready).
  - Gallery copy + `llms.txt` (agent entry point) + `md/` docs + video
- **[readmenator-diagrams/](./readmenator-diagrams/)** -- Component diagrams.
  - `analysis.json` + `graph LR` markdown + per-component pages + `index.html`
- **[readmenator-rules/](./readmenator-rules/)** -- Suggested Semgrep rules (`*.yml`),
  `yara_rules.yar` (YARA-lite) + `exclusions.yaml` (false-positive blocklist)
- **[readmenator.mp4](./readmenator.mp4)** -- Cinematic synthwave overview video
- **[.cursorrules](./.cursorrules)** -- Generated AI assistant rules
- **[readmenator_audit.sarif](./readmenator_audit.sarif)** -- SARIF v2.1.0 audit (when security scan is on)

Cache (`.readmenator_cache/`), packaged agent skills (`.claude/skills/`), and the
GitHub wiki mirror are also produced on `run`/`--rebuild`.

AI agents: Read `readmenator-wiki/index.md` first for the big picture, then `readmenator-agent/INDEX.md` for grep-friendly lookup.
Developers: Read `KNOWLEDGE_BASE.md` for full architecture reference, open `readmenator-maps/index.html` for the visual gallery.
<!-- /readmenator-kb-link -->

<!-- deploynator-footer -->

---

Deployed with [deploynator](https://github.com/grisuno/deploynator)

<!-- /deploynator-footer -->
