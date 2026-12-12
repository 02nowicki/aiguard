"""3-layer policy loader: Global Non-Negotiable -> Stack Profiles -> Project AGENT_POLICY.yaml."""

from __future__ import annotations

import datetime as dt
from fnmatch import fnmatch
from pathlib import Path
from typing import Any

from aiguard.hub import load_yaml_file, resolve_hub_dir
from aiguard.models import EffectivePolicy, Finding, PolicyException, Severity


def _dedup_list(items: list[str]) -> list[str]:
    seen: set[str] = set()
    result: list[str] = []
    for item in items:
        if item not in seen:
            seen.add(item)
            result.append(item)
    return result


def _as_str_list(value: Any) -> list[str]:
    if isinstance(value, list):
        return [str(v) for v in value]
    return []


def load_effective_policy(
    project_root: Path,
    hub_dir: Path | None = None,
    today: dt.date | None = None,
) -> EffectivePolicy:
    """Load and merge all 3 policy layers while enforcing global non-negotiable rules."""
    hub = hub_dir or resolve_hub_dir()
    current_date = today or dt.date.today()

    global_cfg = load_yaml_file(hub / "policies" / "global.non_negotiable.yaml")
    project_cfg = load_yaml_file(project_root / "AGENT_POLICY.yaml")

    policy = EffectivePolicy()
    warnings: list[Finding] = []

    # 1. Global non-negotiable baseline
    g_agent = global_cfg.get("agent", {})
    g_anti = global_cfg.get("anti_tampering", {})
    g_sec = global_cfg.get("security", {})
    g_tel = global_cfg.get("telemetry", {})

    policy.max_repair_attempts = int(g_agent.get("max_repair_attempts", 4))
    policy.escalate_on_limit = bool(g_agent.get("escalate_on_limit", True))
    policy.max_diff_lines_warning = int(g_agent.get("max_diff_lines_warning", 600))
    policy.protected_paths = _as_str_list(g_anti.get("protected_paths", []))
    policy.forbid_new_suppressions = bool(g_anti.get("forbid_new_suppressions", True))
    policy.forbid_test_deletion = bool(g_anti.get("forbid_test_deletion", True))
    policy.require_dependency_approval = bool(g_anti.get("require_dependency_approval", True))
    policy.secrets_scan = str(g_sec.get("secrets_scan", "required"))
    policy.sast_scan = str(g_sec.get("sast_scan", "required"))
    policy.sca_scan = str(g_sec.get("sca_scan", "required"))
    policy.unsafe_commands = str(g_sec.get("unsafe_commands", "deny"))
    policy.telemetry_enabled = bool(g_tel.get("enabled", True))
    policy.telemetry_path = str(g_tel.get("output_path", ".aiguard/telemetry.jsonl"))
    policy.redact_secrets = bool(g_tel.get("redact_secrets", True))

    # 2. Profiles selected by project (fallback to auto-detect or python)
    p_fw = project_cfg.get("framework", {})
    if p_fw.get("hub_version"):
        policy.hub_version = str(p_fw["hub_version"])
    if p_fw.get("strictness"):
        policy.strictness = str(p_fw["strictness"])

    profiles = _as_str_list(p_fw.get("profiles", []))
    if not profiles:
        profiles = detect_project_profiles(project_root)
    policy.profiles = profiles

    tier0: list[str] = ["file_secrets"]
    tier1: list[str] = ["ratchet_guard", "dependency_guard"]
    tier2: list[str] = ["gitleaks", "semgrep", "trivy", "ratchet_guard"]

    for profile_name in profiles:
        profile_path = hub / "policies" / "profiles" / f"{profile_name}.yaml"
        if not profile_path.is_file():
            project_custom = project_root / ".aiguard" / "profiles" / f"{profile_name}.yaml"
            if project_custom.is_file():
                profile_path = project_custom
        prof_cfg = load_yaml_file(profile_path)
        if not prof_cfg:
            warnings.append(
                Finding(
                    rule_id="POL-PROF-001",
                    severity=Severity.WARNING,
                    file="AGENT_POLICY.yaml",
                    message=f"Profile '{profile_name}' not found in hub ({profile_path})",
                    fix_hint="Run `aiguard sync` or check available profiles in hub/policies/profiles/",
                )
            )
            continue
        p_tiers = prof_cfg.get("tiers", {})
        tier0.extend(_as_str_list(p_tiers.get("tier0_post_edit", [])))
        tier1.extend(_as_str_list(p_tiers.get("tier1_stop_and_commit", [])))
        tier2.extend(_as_str_list(p_tiers.get("tier2_ci", [])))
        policy.protected_paths.extend(_as_str_list(prof_cfg.get("protected_paths", [])))

    # 3. Project overrides (can only tighten non-negotiable settings, never weaken)
    p_agent = project_cfg.get("agent", {})
    if "max_repair_attempts" in p_agent:
        requested = int(p_agent["max_repair_attempts"])
        policy.max_repair_attempts = min(requested, policy.max_repair_attempts)
    if "max_diff_lines_warning" in p_agent:
        policy.max_diff_lines_warning = int(p_agent["max_diff_lines_warning"])

    p_anti = project_cfg.get("anti_tampering", {})
    policy.protected_paths.extend(_as_str_list(p_anti.get("protected_paths", [])))

    # Enforce non-negotiable guards if project tried to weaken them
    for field_name, rule_id in (
        ("forbid_new_suppressions", "POL-NONNEG-001"),
        ("forbid_test_deletion", "POL-NONNEG-002"),
    ):
        if p_anti.get(field_name) is False and getattr(policy, field_name) is True:
            warnings.append(
                Finding(
                    rule_id=rule_id,
                    severity=Severity.ERROR,
                    file="AGENT_POLICY.yaml",
                    message=f"Project attempted to disable global non-negotiable rule '{field_name}'",
                    fix_hint=f"Remove `{field_name}: false` from AGENT_POLICY.yaml; use audited exceptions instead.",
                )
            )

    p_sec = project_cfg.get("security", {})
    if p_sec.get("secrets_scan") in ("off", "disabled", False) or p_sec.get("unsafe_commands") in (
        "allow",
        "off",
        False,
    ):
        warnings.append(
            Finding(
                rule_id="POL-NONNEG-003",
                severity=Severity.BLOCKER,
                file="AGENT_POLICY.yaml",
                message="Project attempted to disable global security controls (secrets_scan / unsafe_commands)",
                fix_hint="Restore required security controls in AGENT_POLICY.yaml.",
            )
        )

    p_tiers = project_cfg.get("tiers", {})
    if isinstance(p_tiers.get("tier0_post_edit"), dict):
        t0 = p_tiers["tier0_post_edit"]
        if "timeout_ms" in t0:
            policy.tier0_timeout_ms = int(t0["timeout_ms"])
        tier0.extend(_as_str_list(t0.get("extra_checks", [])))
    if isinstance(p_tiers.get("tier1_stop_and_commit"), dict):
        t1 = p_tiers["tier1_stop_and_commit"]
        if "timeout_sec" in t1:
            policy.tier1_timeout_sec = int(t1["timeout_sec"])
        tier1.extend(_as_str_list(t1.get("extra_checks", [])))
    if isinstance(p_tiers.get("tier2_ci"), dict):
        tier2.extend(_as_str_list(p_tiers["tier2_ci"].get("extra_checks", [])))

    p_tel = project_cfg.get("telemetry", {})
    if "output_path" in p_tel:
        policy.telemetry_path = str(p_tel["output_path"])

    # 4. Audited & expiring exceptions
    raw_exceptions = project_cfg.get("exceptions", [])
    if isinstance(raw_exceptions, list):
        for idx, item in enumerate(raw_exceptions):
            if not isinstance(item, dict):
                continue
            rule_id = str(item.get("rule_id", "")).strip()
            path_glob = str(item.get("path", "*")).strip()
            owner = str(item.get("owner", "")).strip()
            reason = str(item.get("reason", "")).strip()
            expires_raw = item.get("expires_at")
            expires_str = str(expires_raw).strip() if expires_raw is not None else None

            if not rule_id or not owner or not reason:
                warnings.append(
                    Finding(
                        rule_id="POL-EXC-001",
                        severity=Severity.ERROR,
                        file="AGENT_POLICY.yaml",
                        message=f"Exception #{idx + 1} missing required fields (rule_id, owner, reason)",
                        fix_hint="Every exception must declare rule_id, path, owner, and reason.",
                    )
                )
                continue

            if expires_str:
                try:
                    exp_date = dt.date.fromisoformat(expires_str)
                except ValueError:
                    warnings.append(
                        Finding(
                            rule_id="POL-EXC-002",
                            severity=Severity.ERROR,
                            file="AGENT_POLICY.yaml",
                            message=f"Exception '{rule_id}' has invalid ISO date expires_at='{expires_str}'",
                            fix_hint="Use YYYY-MM-DD format for expires_at.",
                        )
                    )
                    continue
                if exp_date < current_date:
                    warnings.append(
                        Finding(
                            rule_id="POL-EXC-003",
                            severity=Severity.ERROR,
                            file="AGENT_POLICY.yaml",
                            message=f"Exception '{rule_id}' for '{path_glob}' expired on {expires_str} (owner: {owner})",
                            fix_hint="Fix the underlying technical debt or renew the exception via human review.",
                        )
                    )
                    continue

            policy.exceptions.append(
                PolicyException(
                    rule_id=rule_id,
                    path=path_glob,
                    owner=owner,
                    reason=reason,
                    expires_at=expires_str,
                )
            )

    policy.protected_paths = _dedup_list(policy.protected_paths)
    policy.tier0_checks = _dedup_list(tier0)
    policy.tier1_checks = _dedup_list(tier1)
    policy.tier2_checks = _dedup_list(tier2)
    policy.policy_warnings = warnings
    return policy


def _normalize_rel_path(path_str: str) -> str:
    norm = path_str.replace("\\", "/")
    while norm.startswith("./"):
        norm = norm[2:]
    return norm.lstrip("/")


def is_exception_active(policy: EffectivePolicy, rule_id: str, rel_path: str) -> bool:
    """Return True if an active, non-expired policy exception covers (rule_id, rel_path)."""
    norm_path = _normalize_rel_path(rel_path)
    for exc in policy.exceptions:
        exc_pattern = _normalize_rel_path(exc.path)
        if exc.rule_id in (rule_id, "*") and fnmatch(norm_path, exc_pattern):
            return True
    return False


def detect_project_profiles(project_root: Path) -> list[str]:
    """Auto-detect stack profiles via registered stack detectors (built-in + custom YAML)."""
    from aiguard.runners.registry import detect_stacks_for_project

    return detect_stacks_for_project(project_root)
