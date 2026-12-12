"""Project scaffolding (`init`, `sync`) and local tool diagnostics (`doctor`)."""

from __future__ import annotations

import json
from pathlib import Path

from aiguard import __version__
from aiguard.hub import resolve_hub_dir
from aiguard.policy import detect_project_profiles, load_effective_policy
from aiguard.runners.base import ToolSpec
from aiguard.runners.common import find_executable, run_cmd
from aiguard.runners.registry import discover_all_runners

_CORE_TOOLS: list[ToolSpec] = [
    ToolSpec("git", ("git", "--version"), "Core VCS & diff ratchet", required=True),
    ToolSpec("lefthook", ("lefthook", "version"), "Cross-platform Git hooks"),
    ToolSpec("gitleaks", ("gitleaks", "version"), "Tier 2 secrets scanner"),
    ToolSpec("semgrep", ("semgrep", "--version"), "Tier 2 SAST & custom domain rules"),
    ToolSpec("trivy", ("trivy", "--version"), "Tier 2 SCA / Docker / IaC scanner"),
    ToolSpec("uv", ("uv", "--version"), "Fast Python toolchain & package manager"),
]


def _check_tool_line(spec: ToolSpec, cwd: Path) -> tuple[bool, str]:
    found = find_executable([spec.name, *spec.aliases])
    if found:
        cmd = [found, *spec.version_cmd[1:]] if Path(found).stem.lower() == spec.name.lower() else list(spec.version_cmd)
        out = run_cmd(cmd, cwd=cwd, timeout_sec=5.0)
        raw = (out.stdout or out.stderr).strip()
        ver = raw.splitlines()[0][:32] if raw else "installed"
        return True, f"  [OK]   {spec.name:<15} {ver:<32} — {spec.purpose}"
    tag = "[MISS]" if spec.required else "[OPT] "
    return (not spec.required), f"  {tag} {spec.name:<15} {'not installed':<32} — {spec.purpose}"


def run_doctor(
    cwd: Path,
    *,
    profiles: list[str] | None = None,
    check_all: bool = False,
) -> tuple[int, str]:
    hub = resolve_hub_dir()
    registry = discover_all_runners(project_root=cwd, hub_dir=hub)
    if check_all:
        selected_profiles = list(registry.keys())
    elif profiles:
        selected_profiles = profiles
    else:
        selected_profiles = load_effective_policy(cwd, hub_dir=hub).profiles

    lines = [
        f"aiguard v{__version__}",
        f"Hub directory:   {hub} ({'OK' if (hub / 'policies').is_dir() else 'MISSING'})",
        f"Checked stacks:  {', '.join(selected_profiles)}",
        "",
        "Core governance & security tools:",
    ]
    missing_required = 0
    seen_tools: set[str] = set()

    for spec in _CORE_TOOLS:
        seen_tools.add(spec.name)
        ok, line = _check_tool_line(spec, cwd)
        if not ok:
            missing_required += 1
        lines.append(line)

    for prof in selected_profiles:
        runner = registry.get(prof)
        if not runner or not runner.metadata.tools:
            continue
        lines.append("")
        lines.append(f"Stack '{runner.metadata.name}' ({runner.metadata.display_name}):")
        for spec in runner.metadata.tools:
            if spec.name in seen_tools:
                continue
            seen_tools.add(spec.name)
            ok, line = _check_tool_line(spec, cwd)
            if not ok:
                missing_required += 1
            lines.append(line)

    return (1 if missing_required else 0), "\n".join(lines)


def _write_if_allowed(path: Path, content: str, *, overwrite: bool) -> str:
    if path.exists() and not overwrite:
        return f"  [KEEP] {path}"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    return f"  [SYNC] {path}"


def _render_policy_yaml(profiles: list[str], strictness: str) -> str:
    prof_list = ", ".join(f'"{p}"' for p in profiles)
    return f"""version: 2
framework:
  hub_version: "v{__version__}"
  profiles: [{prof_list}]
  strictness: "{strictness}"

agent:
  max_repair_attempts: 4
  escalate_on_limit: true
  max_diff_lines_warning: 600

anti_tampering:
  protected_paths:
    - "AGENT_POLICY.yaml"
    - ".agents/hooks.json"
    - ".codex/hooks.json"
    - ".claude/settings.json"
    - "lefthook.yml"
    - ".github/workflows/**"
  forbid_new_suppressions: true
  forbid_test_deletion: true
  require_dependency_approval: true

security:
  secrets_scan: required
  sast_scan: required
  sca_scan: required
  unsafe_commands: deny

telemetry:
  enabled: true
  output_path: ".aiguard/telemetry.jsonl"
  redact_secrets: true

exceptions:
  - rule_id: "RUFF-S101"
    path: "tests/**"
    owner: "maintainer"
    reason: "pytest assertions are expected inside test files"
    expires_at: null
"""


def _antigravity_hooks_json() -> str:
    data = {
        "aiguard": {
            "PreToolUse": [
                {
                    "matcher": "run_command|edit_file|write_file",
                    "hooks": [
                        {
                            "type": "command",
                            "command": "aiguard hook --agent antigravity --event pre-tool",
                            "timeout": 10,
                        }
                    ],
                }
            ],
            "PostToolUse": [
                {
                    "matcher": "edit_file|write_file",
                    "hooks": [
                        {
                            "type": "command",
                            "command": "aiguard hook --agent antigravity --event post-tool",
                            "timeout": 10,
                        }
                    ],
                }
            ],
            "PostInvocation": [
                {
                    "type": "command",
                    "command": "aiguard hook --agent antigravity --event post-invocation",
                    "timeout": 10,
                }
            ],
            "Stop": [
                {
                    "type": "command",
                    "command": "aiguard hook --agent antigravity --event stop",
                    "timeout": 45,
                }
            ],
        }
    }
    return json.dumps(data, indent=2) + "\n"


def _codex_hooks_json() -> str:
    data = {
        "hooks": {
            "PreToolUse": [
                {
                    "matcher": "Bash|apply_patch",
                    "hooks": [
                        {
                            "type": "command",
                            "command": "aiguard hook --agent codex --event pre-tool",
                        }
                    ],
                }
            ],
            "PostToolUse": [
                {
                    "matcher": "apply_patch",
                    "hooks": [
                        {
                            "type": "command",
                            "command": "aiguard hook --agent codex --event post-tool",
                        }
                    ],
                }
            ],
            "Stop": [
                {
                    "hooks": [
                        {
                            "type": "command",
                            "command": "aiguard hook --agent codex --event stop",
                        }
                    ]
                }
            ],
        }
    }
    return json.dumps(data, indent=2) + "\n"


def _claude_settings_json() -> str:
    data = {
        "hooks": {
            "PreToolUse": [
                {
                    "matcher": "Bash|Edit|Write",
                    "hooks": [
                        {
                            "type": "command",
                            "command": "aiguard hook --agent claude-code --event pre-tool",
                        }
                    ],
                }
            ],
            "PostToolUse": [
                {
                    "matcher": "Edit|Write",
                    "hooks": [
                        {
                            "type": "command",
                            "command": "aiguard hook --agent claude-code --event post-tool",
                        }
                    ],
                }
            ],
            "Stop": [
                {
                    "hooks": [
                        {
                            "type": "command",
                            "command": "aiguard hook --agent claude-code --event stop",
                        }
                    ]
                }
            ],
        }
    }
    return json.dumps(data, indent=2) + "\n"


def _lefthook_yml() -> str:
    return """# Managed by aiguard — cross-platform Git hooks (Windows, WSL, Linux)
pre-commit:
  commands:
    aiguard-tier1:
      run: aiguard check --tier 1 --format agent

pre-push:
  commands:
    aiguard-tier2:
      run: aiguard check --tier 2 --format agent
"""


def _github_workflow_yml() -> str:
    return """name: AIGuard Quality & Security Gate

on:
  pull_request:
  push:
    branches: [main, master]

permissions:
  contents: read
  security-events: write

jobs:
  aiguard-gate:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
        with:
          fetch-depth: 0

      - uses: actions/setup-python@v5
        with:
          python-version: "3.14"

      - name: Install AIGuard & core tools
        run: |
          python -m pip install --upgrade pip
          pip install ruff pytest pyyaml basedpyright
          # Public hub repo (replace <ORG> with your GitHub org/user):
          # pip install "git+https://github.com/<ORG>/agent-quality-framework.git#subdirectory=cli"
          # Private fork alternative (requires AIGUARD_HUB_TOKEN secret):
          # pip install "git+https://${{ secrets.AIGUARD_HUB_TOKEN }}@github.com/<ORG>/agent-quality-framework.git#subdirectory=cli"

      - name: Run AIGuard Tier 2 Gate (SARIF)
        run: |
          mkdir -p .aiguard
          aiguard check --tier 2 --base-ref origin/${{ github.base_ref || 'main' }} --format sarif --output .aiguard/results.sarif

      - name: Upload SARIF to GitHub Code Scanning
        if: always()
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: .aiguard/results.sarif
"""


def scaffold_project(
    project_root: Path,
    *,
    profiles: list[str] | None,
    agents: list[str],
    strictness: str = "baseline",
    sync_only: bool = False,
) -> str:
    """Create or sync AIGuard governance files inside a target repository."""
    if sync_only and (project_root / "AGENT_POLICY.yaml").is_file():
        eff = load_effective_policy(project_root)
        active_profiles = profiles or eff.profiles
    else:
        active_profiles = profiles or detect_project_profiles(project_root)

    logs = [f"AIGuard {'sync' if sync_only else 'init'} in {project_root} (profiles={active_profiles}, agents={agents}):"]

    # Never overwrite existing AGENT_POLICY.yaml on sync
    logs.append(
        _write_if_allowed(
            project_root / "AGENT_POLICY.yaml",
            _render_policy_yaml(active_profiles, strictness),
            overwrite=False,
        )
    )

    if "antigravity" in agents:
        logs.append(
            _write_if_allowed(
                project_root / ".agents" / "hooks.json",
                _antigravity_hooks_json(),
                overwrite=True,
            )
        )
    if "codex" in agents:
        logs.append(
            _write_if_allowed(
                project_root / ".codex" / "hooks.json",
                _codex_hooks_json(),
                overwrite=True,
            )
        )
    if "claude-code" in agents:
        logs.append(
            _write_if_allowed(
                project_root / ".claude" / "settings.json",
                _claude_settings_json(),
                overwrite=True,
            )
        )

    logs.append(_write_if_allowed(project_root / "lefthook.yml", _lefthook_yml(), overwrite=True))
    logs.append(
        _write_if_allowed(
            project_root / ".github" / "workflows" / "aiguard.yml",
            _github_workflow_yml(),
            overwrite=not sync_only,
        )
    )
    return "\n".join(logs)
