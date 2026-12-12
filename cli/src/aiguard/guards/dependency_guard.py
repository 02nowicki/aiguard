"""Dependency / Anti-Slopsquatting Guard: flags newly introduced packages in manifests."""

from __future__ import annotations

import re
from pathlib import Path

from aiguard.models import EffectivePolicy, Finding, Severity
from aiguard.policy import is_exception_active

_MANIFEST_NAMES = {
    "pyproject.toml",
    "requirements.txt",
    "requirements-dev.txt",
    "cargo.toml",
    "package.json",
    "build.gradle",
    "build.gradle.kts",
    "libs.versions.toml",
}

_DEP_LINE_PATTERNS: list[re.Pattern[str]] = [
    # Python pyproject / requirements: "package>=1.0" or package==1.0
    re.compile(r"""^\s*["']?([A-Za-z0-9][A-Za-z0-9._-]{1,60})(?:\[[^\]]+\])?\s*(?:>=|==|~=|!=|<|>|\^)"""),
    # package.json: "pkg": "^1.2.3"
    re.compile(r"""^\s*"(@?[a-z0-9][a-z0-9._/-]{1,80})"\s*:\s*"[\^~>=<\d]"""),
    # Cargo.toml: serde = "1.0" or serde = { version = ... }
    re.compile(r"""^\s*([a-z0-9][a-z0-9_-]{1,60})\s*=\s*(?:"\d|\{\s*version)"""),
    # Gradle: implementation("group:artifact:version")
    re.compile(r"""(?:implementation|api|testImplementation|ksp)\s*\(\s*["']([^"']+:[^"']+)["']"""),
]


def analyze_dependency_diff(diff_text: str, policy: EffectivePolicy) -> list[Finding]:
    """Flag newly added third-party dependencies in manifest diffs."""
    if not policy.require_dependency_approval or not diff_text.strip():
        return []

    findings: list[Finding] = []
    current_file = ""

    for raw_line in diff_text.splitlines():
        if raw_line.startswith("+++ b/"):
            current_file = raw_line[6:].strip()
            continue
        if not raw_line.startswith("+") or raw_line.startswith("+++"):
            continue
        if not current_file or Path(current_file).name.lower() not in _MANIFEST_NAMES:
            continue

        added = raw_line[1:]
        for pattern in _DEP_LINE_PATTERNS:
            match = pattern.search(added)
            if match:
                pkg = match.group(1)
                if pkg.lower() in {"version", "requires-python", "python"}:
                    continue
                if not is_exception_active(policy, "GUARD-DEP-002", current_file):
                    findings.append(
                        Finding(
                            rule_id="GUARD-DEP-002",
                            severity=Severity.WARNING,
                            file=current_file,
                            line=0,
                            message=f"New dependency '{pkg}' added to {current_file} (verify provenance / anti-slopsquatting)",
                            fix_hint="Confirm package authenticity, license, and necessity before merging.",
                            tool="aiguard-dependency-guard",
                            blocking=False,
                        )
                    )
                break

    return findings
