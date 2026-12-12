"""Interactive CLI help (`aiguard help`) and stack inventory (`aiguard list`)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from aiguard import __version__
from aiguard.hub import resolve_hub_dir
from aiguard.policy import load_effective_policy
from aiguard.runners.base import StackRunner, ToolSpec
from aiguard.runners.common import find_executable
from aiguard.runners.registry import detect_stacks_for_project, discover_all_runners

_COMMAND_HELP: dict[str, str] = {
    "list": """Command: aiguard list (alias: aiguard stacks)
Show active/detected stacks for the current project and all available stacks in the hub.

Usage:
  aiguard list [--path .] [--active-only] [--json]

Examples:
  aiguard list                     # Inspect current project + all available stacks
  aiguard list --path ../my-app    # Inspect another repository
  aiguard list --active-only       # Show only stacks active/detected for this project
  aiguard list --json              # Machine-readable JSON inventory""",
    "init": """Command: aiguard init
Attach AGENT_POLICY.yaml, thin agent hook adapters, lefthook.yml, and CI workflow to a project.

Usage:
  aiguard init [--path .] [--profiles p1,p2] [--agents antigravity,codex,claude-code] [--strictness baseline|strict]

Examples:
  aiguard init                                                   # Auto-detect project stacks
  aiguard init --profiles python,python-gis                      # Python + GIS project
  aiguard init --profiles rust,docker-shell --strictness strict  # Strict Rust project
  aiguard init --profiles web --agents antigravity,claude-code   # Webdev project
  aiguard init --profiles ai-harness,sql-db,iac-devops,docs-i18n # Cross-cutting profiles""",
    "sync": """Command: aiguard sync
Refresh agent hooks and lefthook.yml from the hub without overwriting AGENT_POLICY.yaml.

Usage:
  aiguard sync [--path .] [--agents antigravity,codex,claude-code]""",
    "check": """Command: aiguard check
Run deterministic quality, security, and architecture checks for Tier 0, 1, or 2.

Usage:
  aiguard check --tier 0|1|2 [--path .] [--files ...] [--base-ref origin/main] [--format agent|json|sarif] [--output FILE]

Examples:
  aiguard check --tier 0 --files src/app.py
  aiguard check --tier 1
  aiguard check --tier 2 --format sarif --output .aiguard/results.sarif""",
    "doctor": """Command: aiguard doctor
Verify hub path and local installation/versions of core tools + stack-specific tools.

Usage:
  aiguard doctor [--path .] [--profiles python,rust] [--all]""",
    "hook": """Command: aiguard hook
Lifecycle hook adapter called by Antigravity, Codex CLI, or Claude Code (stdin/stdout JSON).

Usage:
  aiguard hook --agent antigravity|codex|claude-code --event pre-tool|post-tool|post-invocation|stop""",
    "report": """Command: aiguard report
Generate a Markdown KPI report from .aiguard/telemetry.jsonl (first-pass rate, top rules, tampering).

Usage:
  aiguard report [--path .] [--output report.md]""",
    "custom-stack": """Adding a Custom Language / Stack to AIGuard

Option 1 — Zero-code Declarative YAML Profile (recommended for quick rollout):
  Create `<project>/.aiguard/profiles/<name>.yaml` (project-local)
  or `<hub>/policies/profiles/<name>.yaml` (shared across all projects):

    name: go
    display_name: "Go"
    description: "Go formatting, vet, and unit tests"
    languages: ["Go"]
    file_extensions: [".go"]
    marker_files: ["go.mod"]
    tools:
      - name: go
        version_cmd: ["go", "version"]
        purpose: "Go toolchain"
        required: true
    custom_checks:
      tier0:
        - id: "GO-FMT"
          tool: "gofmt"
          cmd: ["gofmt", "-l", "{files}"]
          expect_empty_stdout: true
          severity: "WARNING"
          fix_hint: "Run `gofmt -w .`"
      tier1:
        - id: "GO-VET"
          tool: "go"
          cmd: ["go", "vet", "./..."]
          severity: "ERROR"
        - id: "GO-TEST"
          tool: "go"
          cmd: ["go", "test", "./..."]
          severity: "ERROR"

  Then enable it with:
    aiguard init --profiles go
    aiguard list

Option 2 — Native Python Stack Plugin (for rich JSON/AST parsing):
  1. Subclass `StackRunner` in `cli/src/aiguard/runners/stacks/<name>_stack.py`
  2. Register it in `get_builtin_runners()` inside `cli/src/aiguard/runners/registry.py`
  3. Add its YAML profile in `policies/profiles/<name>.yaml` and unit tests in `cli/tests/`""",
}


def _tool_available(spec: ToolSpec) -> bool:
    return find_executable([spec.name, *spec.aliases]) is not None


def _stack_to_dict(
    runner: StackRunner,
    *,
    is_active: bool,
    is_detected: bool,
) -> dict[str, Any]:
    meta = runner.metadata
    tools_info = [
        {
            "name": t.name,
            "installed": _tool_available(t),
            "required": t.required,
            "purpose": t.purpose,
        }
        for t in meta.tools
    ]
    return {
        "name": meta.name,
        "display_name": meta.display_name,
        "type": "custom" if meta.is_custom else "built-in",
        "active": is_active,
        "detected": is_detected,
        "languages": list(meta.languages),
        "marker_files": list(meta.marker_files),
        "description": meta.description,
        "tiers": {
            "tier0": meta.tier0_summary,
            "tier1": meta.tier1_summary,
            "tier2": meta.tier2_summary,
        },
        "tools": tools_info,
    }


def render_stack_list(
    project_root: Path,
    *,
    active_only: bool = False,
    as_json: bool = False,
) -> str:
    """Render project stack status and full hub stack catalog."""
    hub = resolve_hub_dir()
    registry = discover_all_runners(project_root=project_root, hub_dir=hub)
    has_policy_file = (project_root / "AGENT_POLICY.yaml").is_file()
    policy = load_effective_policy(project_root, hub_dir=hub)
    detected = set(detect_stacks_for_project(project_root, hub_dir=hub))
    active = set(policy.profiles)

    if as_json:
        items = [
            _stack_to_dict(
                runner,
                is_active=(name in active),
                is_detected=(name in detected),
            )
            for name, runner in registry.items()
            if not active_only or name in active or name in detected
        ]
        payload = {
            "project_root": str(project_root),
            "policy_source": "AGENT_POLICY.yaml" if has_policy_file else "auto-detected",
            "active_profiles": policy.profiles,
            "detected_profiles": sorted(detected),
            "stacks": items,
        }
        return json.dumps(payload, indent=2)

    source_label = "AGENT_POLICY.yaml (configured)" if has_policy_file else "auto-detected (no AGENT_POLICY.yaml yet)"
    lines = [
        f"AIGuard v{__version__} — Stack Inventory",
        f"Project: {project_root}",
        f"Source:  {source_label}",
        "",
        "Active / Detected Stacks for this project:",
    ]

    shown_active = False
    for name in policy.profiles:
        shown_active = True
        runner = registry.get(name)
        if not runner:
            lines.append(f"  [WARN] {name:<16} (profile not registered in hub or .aiguard/profiles)")
            continue
        meta = runner.metadata
        installed_cnt = sum(1 for t in meta.tools if _tool_available(t))
        tag = "ACTIVE" if has_policy_file else "DETECT"
        kind = "custom" if meta.is_custom else "built-in"
        lines.append(
            f"  [{tag}] {meta.name:<15} {meta.display_name:<26} ({kind}, tools {installed_cnt}/{len(meta.tools)} ready)"
        )

    extra_detected = sorted(detected - active)
    if has_policy_file and extra_detected:
        lines.append("")
        lines.append("Detected in repo but NOT enabled in AGENT_POLICY.yaml:")
        for name in extra_detected:
            meta = registry[name].metadata
            lines.append(f"  [HINT] {meta.name:<15} {meta.display_name} — add to `framework.profiles`")

    if not shown_active:
        lines.append("  (none detected)")

    if not active_only:
        lines.extend(
            [
                "",
                "All Available Stacks (hub + project custom):",
                f"  {'STACK':<16} {'TYPE':<9} {'LANGUAGES':<26} DESCRIPTION",
                f"  {'-' * 16} {'-' * 9} {'-' * 26} {'-' * 40}",
            ]
        )
        for name, runner in registry.items():
            meta = runner.metadata
            kind = "custom" if meta.is_custom else "built-in"
            langs = ", ".join(meta.languages)[:25] or "-"
            marker = "*" if name in active else " "
            lines.append(f" {marker}{meta.name:<16} {kind:<9} {langs:<26} {meta.description}")
        lines.extend(
            [
                "",
                "Legend: * = active for current project",
                "Tips:",
                "  aiguard help <stack>        Inspect tools and Tier 0/1/2 checks for a stack (e.g. `aiguard help rust`)",
                "  aiguard help custom-stack   Learn how to add your own language/stack via YAML or Python plugin",
                "  aiguard doctor              Check tool installation status for active stacks",
            ]
        )

    return "\n".join(lines)


def render_help(topic: str | None, project_root: Path) -> str:
    """Render structured top-level help, command help, or stack-specific help."""
    registry = discover_all_runners(project_root=project_root)

    if not topic:
        stack_names = ", ".join(registry.keys())
        return f"""aiguard v{__version__} — Universal AI Agent Quality & Security Framework

Core Commands:
  aiguard list [--path .] [--active-only] [--json]   Inspect active/detected and available stacks
  aiguard help [command | stack | custom-stack]      Show detailed help for a command or stack
  aiguard doctor [--profiles ...] [--all]            Check installed tools & hub health
  aiguard init [--profiles ...] [--agents ...]       Attach policy, hooks, lefthook & CI to a repo
  aiguard sync [--agents ...]                        Refresh hooks/templates without clobbering policy
  aiguard check --tier 0|1|2 [--format agent|sarif]  Run deterministic checks locally or in CI
  aiguard hook --agent <name> --event <event>        Lifecycle hook entrypoint for AI coding agents
  aiguard report [--output report.md]                Generate KPI report from agent telemetry

Available Stacks ({len(registry)}):
  {stack_names}

Quick Workflows:
  1. Check project stacks:    aiguard list
  2. Inspect stack details:   aiguard help python-gis   (or: rust, web, ai-harness, sql-db, iac-devops, docs-i18n)
  3. Verify local tools:      aiguard doctor
  4. Attach to a project:     aiguard init --profiles python,python-gis
  5. Add a custom language:   aiguard help custom-stack
"""

    norm = topic.strip().lower()
    if norm in _COMMAND_HELP:
        return _COMMAND_HELP[norm]

    if norm in registry:
        meta = registry[norm].metadata
        kind = f"custom YAML ({meta.source_path})" if meta.is_custom else "built-in plugin"
        lines = [
            f"Stack: {meta.name} — {meta.display_name} [{kind}]",
            f"Description: {meta.description}",
            f"Languages:   {', '.join(meta.languages) or '-'}",
            f"Markers:     {', '.join(meta.marker_files) or '-'}",
            "",
            "Check Pipeline:",
            f"  Tier 0 (post-edit, <500ms):      {meta.tier0_summary or '-'}",
            f"  Tier 1 (stop / pre-commit):      {meta.tier1_summary or '-'}",
            f"  Tier 2 (pre-push / CI gate):     {meta.tier2_summary or '-'}",
            "",
            "Tools:",
        ]
        if meta.tools:
            for t in meta.tools:
                status = "[OK]  " if _tool_available(t) else ("[MISS]" if t.required else "[OPT] ")
                lines.append(f"  {status} {t.name:<15} — {t.purpose}")
        else:
            lines.append("  (uses built-in aiguard AST/policy checks)")
        lines.extend(
            [
                "",
                "Enable in a project:",
                f"  aiguard init --profiles {meta.name}",
            ]
        )
        return "\n".join(lines)

    available_topics = sorted([*_COMMAND_HELP.keys(), *registry.keys()])
    return f"Unknown help topic '{topic}'.\nAvailable topics: {', '.join(available_topics)}"
