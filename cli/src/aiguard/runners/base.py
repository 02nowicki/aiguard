"""Base plugin interfaces for extensible language/stack runners."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from aiguard.models import EffectivePolicy, Finding, Severity
from aiguard.runners.common import run_cmd


@dataclass(frozen=True, slots=True)
class ToolSpec:
    name: str
    version_cmd: tuple[str, ...]
    purpose: str
    required: bool = False
    aliases: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class StackMetadata:
    name: str
    display_name: str
    description: str
    languages: tuple[str, ...] = ()
    file_extensions: tuple[str, ...] = ()
    marker_files: tuple[str, ...] = ()
    tools: tuple[ToolSpec, ...] = ()
    tier0_summary: str = ""
    tier1_summary: str = ""
    tier2_summary: str = ""
    is_custom: bool = False
    source_path: str = ""


@dataclass(slots=True)
class RunnerOutput:
    findings: list[Finding] = field(default_factory=list)
    executed: list[str] = field(default_factory=list)
    skipped: list[str] = field(default_factory=list)

    def extend(self, other: RunnerOutput) -> None:
        self.findings.extend(other.findings)
        self.executed.extend(other.executed)
        self.skipped.extend(other.skipped)


class StackRunner:
    """Abstract base class for built-in and declarative stack runners."""

    metadata: StackMetadata

    def detect(self, project_root: Path) -> bool:
        """Return True if this stack's marker files exist in project_root."""
        for marker in self.metadata.marker_files:
            if "*" in marker:
                if any(project_root.glob(marker)):
                    return True
            elif (project_root / marker).exists():
                return True
        return False

    def run_tier0(
        self,
        project_root: Path,
        policy: EffectivePolicy,
        target_files: list[Path],
    ) -> RunnerOutput:
        return RunnerOutput()

    def run_tier1(
        self,
        project_root: Path,
        policy: EffectivePolicy,
        changed_files: list[Path],
    ) -> RunnerOutput:
        return RunnerOutput()

    def run_tier2(
        self,
        project_root: Path,
        policy: EffectivePolicy,
        changed_files: list[Path],
    ) -> RunnerOutput:
        return RunnerOutput()


class DeclarativeStackRunner(StackRunner):
    """Runs user-defined custom checks declared in a profile YAML (`custom_checks`)."""

    def __init__(self, metadata: StackMetadata, custom_checks: dict[str, list[dict[str, Any]]]) -> None:
        self.metadata = metadata
        self._custom_checks = custom_checks

    def _run_declarative(
        self,
        tier_key: str,
        project_root: Path,
        files: list[Path],
        timeout_sec: float,
    ) -> RunnerOutput:
        out = RunnerOutput()
        checks = self._custom_checks.get(tier_key, [])
        if not checks:
            return out

        exts = set(self.metadata.file_extensions)
        matched_files = [str(f) for f in files if not exts or f.suffix.lower() in exts]

        for chk in checks:
            if not isinstance(chk, dict):
                continue
            rule_id = str(chk.get("id", f"CUSTOM-{self.metadata.name.upper()}"))
            raw_cmd = chk.get("cmd", [])
            if not isinstance(raw_cmd, list) or not raw_cmd:
                continue

            # Expand {files} placeholder if used
            cmd: list[str] = []
            needs_files = False
            for part in raw_cmd:
                part_str = str(part)
                if part_str == "{files}":
                    needs_files = True
                    cmd.extend(matched_files)
                else:
                    cmd.append(part_str)

            if needs_files and not matched_files:
                continue

            tool_label = str(chk.get("tool") or cmd[0])
            res = run_cmd(cmd, cwd=project_root, timeout_sec=timeout_sec)
            if not res.available:
                out.skipped.append(f"{rule_id} ({cmd[0]} not installed)")
                continue

            out.executed.append(rule_id)
            expect_empty = bool(chk.get("expect_empty_stdout", False))
            failed = res.returncode != 0 or (expect_empty and bool(res.stdout.strip()))
            if failed:
                raw_sev = str(chk.get("severity", "ERROR")).upper()
                try:
                    sev = Severity(raw_sev)
                except ValueError:
                    sev = Severity.ERROR
                snippet = (res.stdout or res.stderr).strip()[:300]
                out.findings.append(
                    Finding(
                        rule_id=rule_id,
                        severity=sev,
                        file="",
                        line=0,
                        message=str(chk.get("message") or f"{tool_label} check failed: {snippet}"),
                        fix_hint=str(chk.get("fix_hint") or f"Run `{' '.join(cmd)}` locally and resolve errors."),
                        tool=tool_label,
                    )
                )
        return out

    def run_tier0(
        self,
        project_root: Path,
        policy: EffectivePolicy,
        target_files: list[Path],
    ) -> RunnerOutput:
        timeout = max(1.0, policy.tier0_timeout_ms / 1000.0 + 2.0)
        return self._run_declarative("tier0", project_root, target_files, timeout)

    def run_tier1(
        self,
        project_root: Path,
        policy: EffectivePolicy,
        changed_files: list[Path],
    ) -> RunnerOutput:
        return self._run_declarative("tier1", project_root, changed_files, float(policy.tier1_timeout_sec))

    def run_tier2(
        self,
        project_root: Path,
        policy: EffectivePolicy,
        changed_files: list[Path],
    ) -> RunnerOutput:
        return self._run_declarative("tier2", project_root, changed_files, 180.0)
