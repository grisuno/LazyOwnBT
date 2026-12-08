"""Command line interface for LazyOwnBT.

Subcommands:

- ``loop``: run the autonomous defensive loop over live telemetry or a
  JSON-lines event file.
- ``detect``: evaluate events against the rule set once.
- ``drill``: run the red/blue drill (simulated LazyOwn auto loop or an
  external red command).
- ``rules``: list or validate the bundled rules.
- ``honeypot``: serve the decoy capture surface.
- ``serve``: start the web dashboard.

Example::

    lazyownbt drill --json
    lazyownbt loop --rounds 2 --armed --llm
    lazyownbt drill --red-cmd "./red-loop --target 127.0.0.1"
"""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from lazyownbt.defense_loop import DefenseLoop, LoopBudget, LoopConfig, LoopLedger
from lazyownbt.detection.engine import DetectionEngine
from lazyownbt.detection.events import Event, load_events
from lazyownbt.drill import DrillConfig, DrillRunner
from lazyownbt.llm import load_llm_config


def _parse_event(value: str) -> Event:
    if value.startswith("@"):
        value = Path(value[1:]).read_text(encoding="utf-8")
    elif Path(value).is_file():
        value = Path(value).read_text(encoding="utf-8")
    try:
        data = json.loads(value)
    except json.JSONDecodeError as exc:
        raise SystemExit(f"invalid event JSON: {exc}") from exc
    if not isinstance(data, dict):
        raise SystemExit("event JSON must be an object")
    return Event.from_dict(data)


def _parse_targets(args: argparse.Namespace) -> list[str]:
    targets: list[str] = []
    if getattr(args, "targets", ""):
        targets.extend(item.strip() for item in args.targets.split(",") if item.strip())
    targets_file = getattr(args, "targets_from_file", "")
    if targets_file:
        for line in Path(targets_file).read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if line and not line.startswith("#"):
                targets.append(line)
    seen: set[str] = set()
    unique: list[str] = []
    for target in targets:
        if target not in seen:
            seen.add(target)
            unique.append(target)
    return unique


def _events_by_target(path: str, targets: list[str]) -> dict[str, list[Event]]:
    groups: dict[str, list[Event]] = {target: [] for target in targets}
    for event in load_events(path):
        target = str(event.fields.get("target") or "")
        groups[target if target in groups else targets[0]].append(event)
    return groups


def _print_report(report) -> None:
    print(f"run: {report.run_id}")
    print(f"rounds: {report.rounds_run}  events: {report.events_seen}  reason: {report.reason}")
    print(f"detections: {len(report.detections)}  highest: {report.highest_severity}")
    for detection in report.detections:
        print(f"  [{detection.severity:>8}] {detection.rule_id} ({detection.source}) - {detection.title}")
    print(f"actions: {dict(report.action_summary)}")
    for outcome in report.actions:
        print(f"  {outcome.action.kind:<10} {outcome.action.target:<32} {outcome.status:<8} {outcome.detail}")


def _cmd_loop(args: argparse.Namespace) -> int:
    config = LoopConfig(
        target=args.target,
        workers=args.workers,
        sandbox_root=args.sandbox_root,
        stop_on_severity=args.stop_on,
        use_llm=args.llm,
        dry_run=not args.armed,
        db_path=args.db,
        rules_dir=args.rules,
        stop_file=args.stop_file,
        quarantine_dir=args.quarantine_dir,
        blocklist_path=args.blocklist,
        report_dir=args.reports,
        budget=LoopBudget(rounds=args.rounds, max_actions=args.max_actions, timeout_s=args.timeout),
    )
    loop = DefenseLoop(config=config)
    targets = _parse_targets(args)
    if targets:
        events_by_target = _events_by_target(args.events, targets) if args.events else None
        multi = loop.run_multi(targets=targets, events_by_target=events_by_target, rounds=args.rounds)
        if args.json:
            print(json.dumps(multi.to_dict(), indent=2))
            return 0
        print(f"targets: {len(multi.targets)}  workers: {multi.workers}")
        for outcome in multi.tasks:
            print(f"[{outcome.target}] detections={len(outcome.detections)} "
                  f"actions={len(outcome.actions)} reason={outcome.reason} status={outcome.status}")
        return 0
    events = load_events(args.events) if args.events else None
    report = loop.run(events=events)
    if args.json:
        print(json.dumps(report.to_dict(), indent=2))
        return 0
    _print_report(report)
    return 0


def _cmd_tasks(args: argparse.Namespace) -> int:
    ledger = LoopLedger(args.db)
    if args.action == "list":
        tasks = ledger.fetch_tasks(limit=args.limit)
        if args.json:
            print(json.dumps([task.to_dict() for task in tasks], indent=2))
            return 0
        if not tasks:
            print("no tasks")
            return 0
        for task in tasks:
            flags = " KILL" if task.kill_requested else ""
            print(f"{task.task_id}  [{task.status}{flags}]  target={task.target}  "
                  f"rounds={task.rounds_done}/{task.rounds_budget}  "
                  f"detections={task.detections}  actions={task.actions}")
        return 0
    state = ledger.fetch_task(args.task_id)
    if state is None:
        print(f"unknown task: {args.task_id}", file=sys.stderr)
        return 1
    if args.action == "show":
        print(json.dumps(state.to_dict(), indent=2))
        return 0
    if args.action == "kill":
        ledger.request_kill(args.task_id)
        print(f"kill requested for {args.task_id}")
        return 0
    if args.action == "steer":
        directive: dict[str, Any] = {}
        if args.stop_on:
            directive["stop_on_severity"] = args.stop_on
        if args.note:
            directive["note"] = args.note
        if args.pause:
            directive["paused"] = True
        if args.resume:
            directive["paused"] = False
        if not directive:
            print("nothing to steer: use --stop-on, --note, --pause or --resume", file=sys.stderr)
            return 1
        merged = ledger.merge_steering(args.task_id, directive)
        print(json.dumps(merged, indent=2, sort_keys=True))
        return 0
    return 1


def _cmd_detect(args: argparse.Namespace) -> int:
    engine = DetectionEngine.from_defaults(args.rules)
    if args.file:
        events = load_events(args.file)
    else:
        events = [_parse_event(args.event)]
    detections = engine.evaluate_many(events)
    if args.json:
        print(json.dumps([item.to_dict() for item in detections], indent=2))
        return 0
    if not detections:
        print("no detections")
        return 0
    for detection in detections:
        print(f"[{detection.severity:>8}] {detection.rule_id} ({detection.source}) - {detection.title}")
    return 0


def _cmd_drill(args: argparse.Namespace) -> int:
    config = DrillConfig(
        target=args.target,
        stop_on_severity=args.stop_on,
        dry_run=args.dry_run,
        use_llm=args.llm,
        rounds=args.rounds,
        workdir=args.workdir,
        db_path=args.db,
        red_cmd=args.red_cmd,
        allow_remote=args.allow_remote,
        stop_red_on_detection=not args.no_stop,
        timeout_s=args.timeout,
    )
    report = DrillRunner(config=config).run()
    if args.json:
        print(json.dumps(report.to_dict(), indent=2))
        return 0
    print(f"drill: {report.run_id} ({report.mode})")
    print(f"steps: {report.steps_executed}/{report.steps_total} executed")
    print(f"detected: {report.steps_detected}  neutralized: {report.steps_stopped}  "
          f"prevented: {report.prevented_steps}  stopped: {report.stopped}")
    print(f"first detection round: {report.first_detection_round}")
    print(f"detection rate: {report.detection_rate:.0%}  stop rate: {report.stop_rate:.0%}")
    for detection in report.detections:
        print(f"  [{detection.severity:>8}] {detection.rule_id} - {detection.title}")
    for artifact in report.residual_artifacts:
        print(f"  residual: {artifact}")
    return 0


def _cmd_rules(args: argparse.Namespace) -> int:
    engine = DetectionEngine.from_defaults(args.rules)
    if args.action == "validate":
        if engine.errors:
            for error in engine.errors:
                print(f"error: {error}", file=sys.stderr)
            return 1
        print("rules valid")
        return 0
    print(f"sigma rules: {engine.sigma_rule_count}")
    print(f"ioc indicators: {engine.ioc_count}")
    yara = engine._yara
    if yara is not None:
        print(f"yara available: {yara.available}")
    for error in engine.errors:
        print(f"warning: {error}", file=sys.stderr)
    return 0


def _cmd_honeypot(args: argparse.Namespace) -> int:
    from lazyownbt.honeypot import run_honeypot

    run_honeypot(host=args.host, port=args.port, db_path=args.db)
    return 0


def _cmd_serve(args: argparse.Namespace) -> int:
    import os

    from lazyownbt.config import load_settings
    from lazyownbt.web import _default_flask_env_if_unset, create_app

    os.environ.setdefault("LAZYOWN_BIND", args.host)
    os.environ.setdefault("LAZYOWN_PORT", str(args.port))
    _default_flask_env_if_unset()
    settings = load_settings()
    if args.debug and not settings.is_development:
        raise SystemExit("SEC-003.1: --debug is only allowed with FLASK_ENV=development")
    app = create_app(settings=settings, debug=args.debug)
    app.run(
        host=args.host,
        port=args.port,
        debug=args.debug,
        ssl_context="adhoc" if settings.is_production else None,
    )
    return 0


def build_parser() -> argparse.ArgumentParser:
    """Build the argument parser with all subcommands."""
    parser = argparse.ArgumentParser(prog="lazyownbt", description="LazyOwnBT defensive framework")
    sub = parser.add_subparsers(dest="command", required=True)

    loop = sub.add_parser("loop", help="run the autonomous defensive loop")
    loop.add_argument("--target", default="localhost")
    loop.add_argument("--targets", default="", help="comma-separated targets for multi-target mode")
    loop.add_argument("--targets-from-file", default="", help="one target per line")
    loop.add_argument("--workers", type=int, default=1)
    loop.add_argument("--sandbox-root", default="")
    loop.add_argument("--events", help="JSON-lines event file (default: live collection)")
    loop.add_argument("--rounds", type=int, default=3)
    loop.add_argument("--max-actions", type=int, default=10)
    loop.add_argument("--timeout", type=float, default=120.0)
    loop.add_argument("--stop-on", default="high", choices=["medium", "high", "critical"])
    loop.add_argument("--armed", action="store_true", help="execute destructive responses")
    loop.add_argument("--llm", action="store_true", help="enable the local model planner")
    loop.add_argument("--db", default="./defense_loop.db")
    loop.add_argument("--rules", default=None)
    loop.add_argument("--stop-file", default=None)
    loop.add_argument("--quarantine-dir", default="./quarantine")
    loop.add_argument("--blocklist", default="./blocklist.txt")
    loop.add_argument("--reports", default="./reports")
    loop.add_argument("--json", action="store_true")
    loop.set_defaults(func=_cmd_loop)

    detect = sub.add_parser("detect", help="evaluate events once")
    source = detect.add_mutually_exclusive_group(required=True)
    source.add_argument("--event", help="event JSON string, @file or file path")
    source.add_argument("--file", help="JSON-lines event file")
    detect.add_argument("--rules", default=None)
    detect.add_argument("--json", action="store_true")
    detect.set_defaults(func=_cmd_detect)

    drill = sub.add_parser("drill", help="red/blue drill against the defense loop")
    drill.add_argument("--target", default="127.0.0.1")
    drill.add_argument("--red-cmd", default="", help="external red command (argv, no shell)")
    drill.add_argument("--rounds", type=int, default=8)
    drill.add_argument("--timeout", type=float, default=30.0)
    drill.add_argument("--stop-on", default="high", choices=["medium", "high", "critical"])
    drill.add_argument("--dry-run", action="store_true")
    drill.add_argument("--llm", action="store_true")
    drill.add_argument("--workdir", default="")
    drill.add_argument("--db", default="")
    drill.add_argument("--allow-remote", action="store_true")
    drill.add_argument("--no-stop", action="store_true", help="keep the red chain running after detection")
    drill.add_argument("--json", action="store_true")
    drill.set_defaults(func=_cmd_drill)

    rules = sub.add_parser("rules", help="list or validate rules")
    rules.add_argument("action", choices=["list", "validate"], nargs="?", default="list")
    rules.add_argument("--rules", default=None)
    rules.set_defaults(func=_cmd_rules)

    tasks = sub.add_parser("tasks", help="inspect or control defensive tasks")
    tasks.add_argument("action", choices=["list", "show", "kill", "steer"])
    tasks.add_argument("task_id", nargs="?", default="")
    tasks.add_argument("--db", default="./defense_loop.db")
    tasks.add_argument("--limit", type=int, default=20)
    tasks.add_argument("--stop-on", choices=["medium", "high", "critical"], default="")
    tasks.add_argument("--note", default="")
    tasks.add_argument("--pause", action="store_true")
    tasks.add_argument("--resume", action="store_true")
    tasks.add_argument("--json", action="store_true")
    tasks.set_defaults(func=_cmd_tasks)

    honeypot = sub.add_parser("honeypot", help="serve the decoy capture surface")
    honeypot.add_argument("--host", default="127.0.0.1")
    honeypot.add_argument("--port", type=int, default=8888)
    honeypot.add_argument("--db", default="./honeypot.db")
    honeypot.set_defaults(func=_cmd_honeypot)

    serve = sub.add_parser("serve", help="start the web dashboard")
    serve.add_argument("--host", default="127.0.0.1")
    serve.add_argument("--port", type=int, default=5000)
    serve.add_argument("--debug", action="store_true")
    serve.set_defaults(func=_cmd_serve)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entry point. Returns the process exit code."""
    parser = build_parser()
    args = parser.parse_args(argv)
    if getattr(args, "stop_file", None) is None and getattr(args, "func", None) is _cmd_loop:
        from pathlib import Path as _Path

        args.stop_file = str(_Path.home() / ".lazyownbt" / "loop.stop")
    if getattr(args, "llm", False):
        config = load_llm_config()
        print(
            f"[llm] provider={config.provider} model={config.model} base_url={config.base_url}",
            file=sys.stderr,
        )
    return int(args.func(args) or 0)


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
