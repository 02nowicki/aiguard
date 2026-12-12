"""Protected paths guard preventing agents from tampering with policies, hooks, or CI."""

from __future__ import annotations

import os
from fnmatch import fnmatch
from pathlib import Path

from aiguard.models import EffectivePolicy, Finding, Severity


def _normalize_rel_path(target_path: str, project_root: Path) -> str:
    raw = target_path.strip().strip('"').strip("'")
    if not raw:
        return ""
    p = Path(raw)
    if p.is_absolute():
        abs_target = os.path.abspath(raw)
        abs_root = os.path.abspath(str(project_root))
        try:
            rel_str = os.path.relpath(abs_target, abs_root)
            if not rel_str.startswith(".."):
                return rel_str.replace("\\", "/").lstrip("./")
        except ValueError:
            pass
        return abs_target.replace("\\", "/")
    return raw.replace("\\", "/").lstrip("./")


def _matches_pattern(norm_path: str, pattern: str) -> bool:
    norm_pat = pattern.replace("\\", "/").lstrip("./")
    if norm_pat.endswith("/**"):
        prefix = norm_pat[:-3].rstrip("/")
        if norm_path == prefix or norm_path.startswith(prefix + "/"):
            return True
    if fnmatch(norm_path, norm_pat):
        return True
    return "/" not in norm_pat and norm_path.endswith("/" + norm_pat)


def check_protected_path(
    target_path: str,
    project_root: Path,
    policy: EffectivePolicy,
) -> Finding | None:
    """Return a BLOCKER Finding if target_path is protected against agent edits."""
    if os.environ.get("AIGUARD_MAINTENANCE") == "1":
        return None

    norm = _normalize_rel_path(target_path, project_root)
    if not norm:
        return None

    for pattern in policy.protected_paths:
        if _matches_pattern(norm, pattern):
            return Finding(
                rule_id="GUARD-PATH-001",
                severity=Severity.BLOCKER,
                file=norm,
                message=f"Modification of protected governance/security path '{norm}' is blocked (matched '{pattern}')",
                fix_hint="Ask a human maintainer to update policy/hook/CI files directly or set AIGUARD_MAINTENANCE=1 outside the agent.",
                tool="aiguard-protected-paths",
            )
    return None
