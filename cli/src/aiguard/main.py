"""Command-line interface entrypoint for `aiguard`."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from aiguard import __version__
from aiguard.adapters.dispatcher import handle_hook
from aiguard.cli_help import render_help, render_stack_list
from aiguard.policy import load_effective_policy
from aiguard.runners.engine import run_tier0, run_tier1, run_tier2
from aiguard.scaffolder import run_doctor, scaffold_project
from aiguard.telemetry.formatter import render_check_result
from aiguard.telemetry.logger import log_telemetry_event
from aiguard.telemetry.report import generate_markdown_report


def _parse_csv(raw: str | None) -> list[str]:
    if not raw:
        return []
    return [part.strip() for part in raw.split(",") if part.strip()]


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="aiguard",
        description="Universal AI Agent Quality & Security Framework CLI (run `aiguard help` for guided usage)",
    )
    parser.add_argument("--version", action="version", version=f"aiguard {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    # help
    p_help = sub.add_parser("help", help="Show guided help for commands, stacks, or custom-stack authoring")
    p_help.add_argument("topic", nargs="?", default=None, help="Optional command name, stack name, or `custom-stack`")
    p_help.add_argument("--path", default=".", help="Project root directory (to include project-local custom stacks)")

    # list (alias: stacks)
    p_list = sub.add_parser(
        "list",
        aliases=["stacks"],
        help="List active/detected stacks for a project and all available stacks in the hub",
    )
    p_list.add_argument("--path", default=".", help="Target project directory (default: .)")
    p_list.add_argument("--active-only", action="store_true", help="Show only stacks active or detected for the project")
    p_list.add_argument("--json", action="store_true", dest="as_json", help="Emit machine-readable JSON")

    # doctor
    p_doc = sub.add_parser("doctor", help="Check hub location and required/optional tools for active stacks")
    p_doc.add_argument("--path", default=".", help="Target project directory (default: .)")
    p_doc.add_argument("--profiles", default="", help="Comma-separated stacks to check instead of project defaults")
    p_doc.add_argument("--all", action="store_true", dest="check_all", help="Check tools for all registered stacks")

    # init
    p_init = sub.add_parser("init", help="Attach AIGuard policy, agent hooks, lefthook, and CI to a project")
    p_init.add_argument("--path", default=".", help="Target project directory (default: .)")
    p_init.add_argument("--profiles", default="", help="Comma-separated stack profiles (e.g. python,python-gis,rust)")
    p_init.add_argument(
        "--agents",
        default="antigravity,codex,claude-code",
        help="Comma-separated agent adapters (antigravity,codex,claude-code)",
    )
    p_init.add_argument("--strictness", choices=["baseline", "strict"], default="baseline")

    # sync
    p_sync = sub.add_parser("sync", help="Sync agent hooks and lefthook templates without overwriting AGENT_POLICY.yaml")
    p_sync.add_argument("--path", default=".", help="Target project directory (default: .)")
    p_sync.add_argument(
        "--agents",
        default="antigravity,codex,claude-code",
        help="Comma-separated agent adapters to refresh",
    )

    # check
    p_check = sub.add_parser("check", help="Run deterministic quality, security, and architecture checks")
    p_check.add_argument("--tier", type=int, choices=[0, 1, 2], default=1, help="Check tier: 0 (fast), 1 (turn/commit), 2 (CI)")
    p_check.add_argument("--path", default=".", help="Project root directory")
    p_check.add_argument("--files", nargs="*", default=[], help="Specific file(s) to check for Tier 0")
    p_check.add_argument("--base-ref", default=None, help="Git base ref for CI diff comparison (e.g. origin/main)")
    p_check.add_argument("--format", choices=["agent", "json", "sarif"], default="agent")
    p_check.add_argument("--output", default=None, help="Optional file path to write report output")

    # hook
    p_hook = sub.add_parser("hook", help="Execute lifecycle hook adapter (reads JSON from stdin, writes JSON to stdout)")
    p_hook.add_argument("--agent", required=True, choices=["antigravity", "codex", "claude-code"])
    p_hook.add_argument(
        "--event",
        required=True,
        choices=["pre-tool", "post-tool", "post-invocation", "stop"],
    )
    p_hook.add_argument("--cwd", default=".", help="Fallback working directory if omitted in stdin payload")

    # report
    p_rep = sub.add_parser("report", help="Generate Markdown observability report from .aiguard/telemetry.jsonl")
    p_rep.add_argument("--path", default=".", help="Project root directory")
    p_rep.add_argument("--output", default=None, help="Optional Markdown file path to save report")

    return parser


def cli_main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "help":
        print(render_help(args.topic, Path(args.path).resolve()))
        return 0

    if args.command in ("list", "stacks"):
        root = Path(args.path).resolve()
        print(render_stack_list(root, active_only=args.active_only, as_json=args.as_json))
        return 0

    if args.command == "doctor":
        root = Path(args.path).resolve()
        profiles = _parse_csv(args.profiles) or None
        code, text = run_doctor(root, profiles=profiles, check_all=args.check_all)
        print(text)
        return code

    if args.command == "init":
        root = Path(args.path).resolve()
        profiles = _parse_csv(args.profiles) or None
        agents = _parse_csv(args.agents)
        print(scaffold_project(root, profiles=profiles, agents=agents, strictness=args.strictness, sync_only=False))
        return 0

    if args.command == "sync":
        root = Path(args.path).resolve()
        agents = _parse_csv(args.agents)
        print(scaffold_project(root, profiles=None, agents=agents, sync_only=True))
        return 0

    if args.command == "hook":
        raw_stdin = sys.stdin.read()
        code, stdout_json = handle_hook(args.agent, args.event, raw_stdin, Path(args.cwd).resolve())
        print(stdout_json)
        return code

    if args.command == "check":
        root = Path(args.path).resolve()
        policy = load_effective_policy(root)
        if args.tier == 0:
            targets = [Path(f) if Path(f).is_absolute() else (root / f) for f in args.files]
            result = run_tier0(root, policy, targets)
        elif args.tier == 1:
            result = run_tier1(root, policy, base_ref=args.base_ref)
        else:
            result = run_tier2(root, policy, base_ref=args.base_ref)

        log_telemetry_event(
            root,
            policy,
            agent="cli",
            event="check",
            decision="pass" if result.passed else "fail",
            tier=result.tier,
            duration_ms=result.duration_ms,
            findings=result.findings,
        )

        rendered = render_check_result(result, fmt=args.format, redact=policy.redact_secrets)
        if args.output:
            out_path = Path(args.output)
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_text(rendered + "\n", encoding="utf-8")
        else:
            print(rendered)
        return 0 if result.passed else 1

    if args.command == "report":
        root = Path(args.path).resolve()
        policy = load_effective_policy(root)
        md = generate_markdown_report(root / policy.telemetry_path)
        if args.output:
            out_path = Path(args.output)
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_text(md, encoding="utf-8")
        else:
            print(md)
        return 0

    return 0


if __name__ == "__main__":
    raise SystemExit(cli_main())
