"""Cross-cutting Windows PowerShell, WSL/Linux Bash, and Docker stack runner."""

from __future__ import annotations

from pathlib import Path

from aiguard.models import EffectivePolicy, Finding, Severity
from aiguard.runners.base import RunnerOutput, StackMetadata, StackRunner, ToolSpec
from aiguard.runners.common import find_executable, run_cmd


class DockerShellStackRunner(StackRunner):
    metadata = StackMetadata(
        name="docker-shell",
        display_name="Docker, PowerShell & Bash",
        description="ShellCheck for Bash/WSL scripts, PSScriptAnalyzer for PowerShell, and Hadolint for Dockerfiles",
        languages=("PowerShell", "Bash", "Dockerfile"),
        file_extensions=(".ps1", ".psm1", ".sh", ".bash"),
        marker_files=("Dockerfile", "Dockerfile.*", "docker-compose.yml", "compose.yml", "*.ps1", "*.sh"),
        tools=(
            ToolSpec("shellcheck", ("shellcheck", "--version"), "Bash/sh static analyzer (Tier 0/1)"),
            ToolSpec("hadolint", ("hadolint", "--version"), "Dockerfile linter (Tier 1/2)"),
            ToolSpec("pwsh", ("pwsh", "--version"), "PowerShell / PSScriptAnalyzer host (Tier 0)", aliases=("powershell",)),
        ),
        tier0_summary="shellcheck (.sh), PSScriptAnalyzer (.ps1)",
        tier1_summary="hadolint (Dockerfile), shellcheck",
        tier2_summary="hadolint + Trivy config/image scan",
    )

    def run_tier0(
        self,
        project_root: Path,
        policy: EffectivePolicy,
        target_files: list[Path],
    ) -> RunnerOutput:
        out = RunnerOutput()
        timeout_sec = max(1.5, policy.tier0_timeout_ms / 1000.0 + 2.0)

        sh_files = [f for f in target_files if f.is_file() and f.suffix in {".sh", ".bash"}]
        if sh_files:
            if find_executable(["shellcheck"]):
                res = run_cmd(
                    ["shellcheck", "-f", "gcc", *[str(f) for f in sh_files]],
                    cwd=project_root,
                    timeout_sec=timeout_sec,
                )
                out.executed.append("shellcheck")
                if res.returncode != 0:
                    out.findings.append(
                        Finding(
                            rule_id="SH-SHELLCHECK-001",
                            severity=Severity.ERROR,
                            file=sh_files[0].name,
                            line=1,
                            message=f"ShellCheck issues: {res.stdout.strip()[:350]}",
                            fix_hint="Quote variables and resolve ShellCheck warnings (SC2086/SC2046).",
                            tool="shellcheck",
                        )
                    )
            else:
                out.skipped.append("shellcheck (not installed)")

        ps_files = [f for f in target_files if f.is_file() and f.suffix.lower() in {".ps1", ".psm1"}]
        if ps_files:
            ps_bin = find_executable(["pwsh", "powershell"])
            if ps_bin:
                cmd = [
                    ps_bin,
                    "-NoProfile",
                    "-Command",
                    f"if (Get-Module -ListAvailable PSScriptAnalyzer) {{ Invoke-ScriptAnalyzer -Path '{ps_files[0]}' -Severity Error,Warning | Format-Table -AutoSize }} else {{ exit 42 }}",
                ]
                res = run_cmd(cmd, cwd=project_root, timeout_sec=max(5.0, timeout_sec))
                if res.returncode == 42:
                    out.skipped.append("psscriptanalyzer (module not installed)")
                else:
                    out.executed.append("psscriptanalyzer")
                    if res.stdout.strip():
                        out.findings.append(
                            Finding(
                                rule_id="PS-ANALYZER-001",
                                severity=Severity.WARNING,
                                file=ps_files[0].name,
                                line=1,
                                message=f"PSScriptAnalyzer findings: {res.stdout.strip()[:350]}",
                                fix_hint="Resolve PSScriptAnalyzer warnings (avoid plaintext passwords / Invoke-Expression).",
                                tool="PSScriptAnalyzer",
                                blocking=False,
                            )
                        )
            else:
                out.skipped.append("psscriptanalyzer (PowerShell not installed)")

        return out

    def run_tier1(
        self,
        project_root: Path,
        policy: EffectivePolicy,
        changed_files: list[Path],
    ) -> RunnerOutput:
        out = RunnerOutput()
        dockerfiles = [
            f
            for f in (changed_files or list(project_root.glob("Dockerfile*")))
            if f.is_file() and f.name.startswith("Dockerfile")
        ]
        if dockerfiles:
            if find_executable(["hadolint"]):
                res = run_cmd(
                    ["hadolint", *[str(f) for f in dockerfiles]],
                    cwd=project_root,
                    timeout_sec=float(policy.tier1_timeout_sec),
                )
                out.executed.append("hadolint")
                if res.returncode != 0:
                    out.findings.append(
                        Finding(
                            rule_id="DOCKER-HADOLINT-001",
                            severity=Severity.ERROR,
                            file=dockerfiles[0].name,
                            line=1,
                            message=f"Hadolint issues: {(res.stdout or res.stderr).strip()[:350]}",
                            fix_hint="Pin base image tags, run as non-root user, and fix Hadolint findings.",
                            tool="hadolint",
                        )
                    )
            else:
                out.skipped.append("hadolint (not installed)")
        return out
