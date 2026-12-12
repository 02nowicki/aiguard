"""Tier 0 / Tier 1 / Tier 2 execution engine delegating to registered stack plugins + core security guards."""

from __future__ import annotations

import json
import time
from pathlib import Path

from aiguard.guards.dependency_guard import analyze_dependency_diff
from aiguard.guards.ratchet_guard import analyze_unified_diff
from aiguard.guards.secret_redactor import scan_file_for_secrets
from aiguard.hub import resolve_hub_dir
from aiguard.models import CheckResult, EffectivePolicy, Finding, Severity
from aiguard.policy import is_exception_active
from aiguard.runners.common import get_changed_files, get_git_diff, run_cmd
from aiguard.runners.registry import discover_all_runners


def _parse_semgrep_json(stdout: str, policy: EffectivePolicy) -> list[Finding]:
    findings: list[Finding] = []
    if not stdout.strip():
        return findings
    try:
        data = json.loads(stdout)
    except json.JSONDecodeError:
        return findings
    for item in data.get("results", []):
        check_id = str(item.get("check_id", "SEMGREP")).split(".")[-1]
        rule_id = f"SEMGREP-{check_id}"
        rel = str(item.get("path", "")).replace("\\", "/")
        if is_exception_active(policy, rule_id, rel):
            continue
        extra = item.get("extra", {})
        raw_sev = str(extra.get("severity", "ERROR")).upper()
        sev = Severity.ERROR if raw_sev in {"ERROR", "CRITICAL", "HIGH"} else Severity.WARNING
        line = int(item.get("start", {}).get("line", 0))
        findings.append(
            Finding(
                rule_id=rule_id,
                severity=sev,
                file=rel,
                line=line,
                message=str(extra.get("message", "Semgrep security/quality finding")),
                fix_hint="Address the flagged pattern according to the rule guidance.",
                tool="semgrep",
            )
        )
    return findings


def run_tier0(
    project_root: Path,
    policy: EffectivePolicy,
    target_files: list[Path],
) -> CheckResult:
    """Tier 0 (<500ms budget): fast file secret scan + active stack plugin Tier-0 checks."""
    started = time.perf_counter()
    result = CheckResult(tier=0, max_attempts=policy.max_repair_attempts)
    result.findings.extend(policy.policy_warnings)

    existing = [f for f in target_files if f.is_file()]
    if not existing:
        result.duration_ms = int((time.perf_counter() - started) * 1000)
        return result

    if "file_secrets" in policy.tier0_checks:
        result.executed_checks.append("file_secrets")
        for fpath in existing:
            result.findings.extend(scan_file_for_secrets(fpath, project_root))

    registry = discover_all_runners(project_root=project_root)
    for profile_name in policy.profiles:
        runner = registry.get(profile_name)
        if not runner:
            continue
        r_out = runner.run_tier0(project_root, policy, existing)
        result.findings.extend(r_out.findings)
        result.executed_checks.extend(r_out.executed)
        result.skipped_checks.extend(r_out.skipped)

    result.duration_ms = int((time.perf_counter() - started) * 1000)
    return result


def run_tier1(
    project_root: Path,
    policy: EffectivePolicy,
    base_ref: str | None = None,
) -> CheckResult:
    """Tier 1 (Stop / pre-commit): ratchet, dependency guard, changed-file secrets + stack Tier-1 checks."""
    started = time.perf_counter()
    result = CheckResult(tier=1, max_attempts=policy.max_repair_attempts)
    result.findings.extend(policy.policy_warnings)

    diff_text = get_git_diff(project_root, base_ref=base_ref)
    changed_files = get_changed_files(project_root, base_ref=base_ref)

    if "ratchet_guard" in policy.tier1_checks:
        result.executed_checks.append("ratchet_guard")
        result.findings.extend(analyze_unified_diff(diff_text, policy))

    if "dependency_guard" in policy.tier1_checks:
        result.executed_checks.append("dependency_guard")
        result.findings.extend(analyze_dependency_diff(diff_text, policy))

    if changed_files:
        result.executed_checks.append("changed_files_secrets")
        for fpath in changed_files:
            result.findings.extend(scan_file_for_secrets(fpath, project_root))

    registry = discover_all_runners(project_root=project_root)
    for profile_name in policy.profiles:
        runner = registry.get(profile_name)
        if not runner:
            continue
        r_out = runner.run_tier1(project_root, policy, changed_files)
        result.findings.extend(r_out.findings)
        result.executed_checks.extend(r_out.executed)
        result.skipped_checks.extend(r_out.skipped)

    result.duration_ms = int((time.perf_counter() - started) * 1000)
    return result


def run_tier2(
    project_root: Path,
    policy: EffectivePolicy,
    base_ref: str | None = None,
) -> CheckResult:
    """Tier 2 (CI / Release Gate): Tier 1 + stack Tier-2 checks + Gitleaks + Semgrep + Trivy."""
    started = time.perf_counter()
    result = run_tier1(project_root, policy, base_ref=base_ref)
    result.tier = 2
    hub = resolve_hub_dir()
    changed_files = get_changed_files(project_root, base_ref=base_ref)

    registry = discover_all_runners(project_root=project_root)
    for profile_name in policy.profiles:
        runner = registry.get(profile_name)
        if not runner:
            continue
        r_out = runner.run_tier2(project_root, policy, changed_files)
        result.findings.extend(r_out.findings)
        result.executed_checks.extend(r_out.executed)
        result.skipped_checks.extend(r_out.skipped)

    # Core cross-stack Security Gate: Gitleaks, Semgrep, Trivy
    if "gitleaks" in policy.tier2_checks:
        gitleaks_cfg = hub / "rulesets" / "gitleaks" / "gitleaks.toml"
        cmd = ["gitleaks", "detect", "--source", ".", "--no-git", "--exit-code", "1"]
        if gitleaks_cfg.is_file():
            cmd.extend(["--config", str(gitleaks_cfg)])
        out = run_cmd(cmd, cwd=project_root, timeout_sec=120.0)
        if out.available:
            result.executed_checks.append("gitleaks")
            if out.returncode != 0:
                result.findings.append(
                    Finding(
                        rule_id="SEC-GITLEAKS-001",
                        severity=Severity.BLOCKER,
                        file="",
                        line=0,
                        message="Gitleaks detected potential secrets in repository",
                        fix_hint="Remove exposed secrets, rotate credentials immediately, and re-run gitleaks.",
                        tool="gitleaks",
                    )
                )
        else:
            result.skipped_checks.append("gitleaks (not installed)")

    if "semgrep" in policy.tier2_checks:
        configs: list[str] = []
        common_rules = hub / "rulesets" / "semgrep" / "security-common.yaml"
        if common_rules.is_file():
            configs.extend(["--config", str(common_rules)])
        if "python-gis" in policy.profiles:
            gis_rules = hub / "rulesets" / "semgrep" / "gis-invariants.yaml"
            if gis_rules.is_file():
                configs.extend(["--config", str(gis_rules)])
        if configs:
            out = run_cmd(["semgrep", "scan", "--json", *configs, "."], cwd=project_root, timeout_sec=180.0)
            if out.available:
                result.executed_checks.append("semgrep")
                result.findings.extend(_parse_semgrep_json(out.stdout, policy))
            else:
                result.skipped_checks.append("semgrep (not installed)")

    if "trivy" in policy.tier2_checks:
        out = run_cmd(
            ["trivy", "fs", "--severity", "HIGH,CRITICAL", "--exit-code", "1", "."],
            cwd=project_root,
            timeout_sec=180.0,
        )
        if out.available:
            result.executed_checks.append("trivy")
            if out.returncode != 0:
                result.findings.append(
                    Finding(
                        rule_id="SEC-TRIVY-001",
                        severity=Severity.ERROR,
                        file="",
                        line=0,
                        message="Trivy found HIGH or CRITICAL vulnerabilities in dependencies or configuration",
                        fix_hint="Run `trivy fs .` locally to inspect and upgrade affected dependencies.",
                        tool="trivy",
                    )
                )
        else:
            result.skipped_checks.append("trivy (not installed)")

    result.duration_ms = int((time.perf_counter() - started) * 1000)
    return result
