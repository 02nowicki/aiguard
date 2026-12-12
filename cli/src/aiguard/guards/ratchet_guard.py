"""Diff Ratchet Guard: prevents new lint suppressions, test deletion, and runaway diffs."""

from __future__ import annotations

import re
from pathlib import Path

from aiguard.models import EffectivePolicy, Finding, Severity
from aiguard.policy import is_exception_active

_SUPPRESSION_PATTERNS: list[tuple[str, str, re.Pattern[str]]] = [
    ("RATCHET-SUP-001", "Python # noqa suppression", re.compile(r"#\s*noqa\b", re.IGNORECASE)),
    ("RATCHET-SUP-002", "Python # type: ignore / pyright: ignore", re.compile(r"#\s*(?:type|pyright):\s*ignore\b", re.IGNORECASE)),
    ("RATCHET-SUP-003", "TypeScript @ts-ignore / @ts-expect-error", re.compile(r"@ts-(?:ignore|expect-error)\b")),
    ("RATCHET-SUP-004", "ESLint / Biome disable comment", re.compile(r"\b(?:eslint-disable|biome-ignore)\b")),
    ("RATCHET-SUP-005", "Rust #[allow(...)] lint suppression", re.compile(r"#\[allow\(")),
    ("RATCHET-SUP-006", "Kotlin/Java @Suppress annotation", re.compile(r"@Suppress(?:Warnings)?\(")),
    (
        "RATCHET-SUP-007",
        "Skipped or ignored test marker",
        re.compile(r"(?:pytest\.mark\.skip\b|@unittest\.skip\b|\.skip\(|#\[ignore\b|@Disabled\b|@Ignore\b)"),
    ),
]

_TEST_DEF_PATTERNS: list[re.Pattern[str]] = [
    re.compile(r"^\s*(?:async\s+)?def\s+test_[A-Za-z0-9_]+\s*\("),
    re.compile(r"^\s*(?:it|test)\s*\(\s*['\"]"),
    re.compile(r"^\s*#\[test\]"),
    re.compile(r"^\s*@Test\b"),
]

_HUNK_RE = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@")


def _is_test_file(rel_path: str) -> bool:
    norm = rel_path.replace("\\", "/").lower()
    name = Path(norm).name
    return (
        "/tests/" in f"/{norm}"
        or "/test/" in f"/{norm}"
        or name.startswith("test_")
        or name.endswith(("_test.py", ".test.ts", ".test.js", ".spec.ts", ".spec.js", "test.kt"))
    )


def analyze_unified_diff(
    diff_text: str,
    policy: EffectivePolicy,
) -> list[Finding]:
    """Inspect a unified git diff for anti-tampering violations and diff hygiene."""
    findings: list[Finding] = []
    if not diff_text.strip():
        return findings

    current_file = ""
    current_line = 0
    total_changed_lines = 0
    test_deletions: dict[str, int] = {}
    test_additions: dict[str, int] = {}

    for raw_line in diff_text.splitlines():
        if raw_line.startswith("+++ b/"):
            current_file = raw_line[6:].strip()
            current_line = 0
            continue
        if raw_line.startswith("--- ") or raw_line.startswith("diff --git "):
            continue

        hunk = _HUNK_RE.match(raw_line)
        if hunk:
            current_line = int(hunk.group(1))
            continue

        if raw_line.startswith("+"):
            added = raw_line[1:]
            total_changed_lines += 1

            if policy.forbid_new_suppressions and current_file:
                for rule_id, label, pattern in _SUPPRESSION_PATTERNS:
                    if pattern.search(added) and not is_exception_active(policy, rule_id, current_file):
                        findings.append(
                            Finding(
                                rule_id=rule_id,
                                severity=Severity.ERROR,
                                file=current_file,
                                line=current_line,
                                message=f"New lint/test suppression added ({label}) without audited policy exception",
                                fix_hint="Fix the underlying issue instead of suppressing the rule, or request an audited exception in AGENT_POLICY.yaml.",
                                tool="aiguard-ratchet",
                            )
                        )

            if (
                current_file
                and _is_test_file(current_file)
                and any(p.search(added) for p in _TEST_DEF_PATTERNS)
            ):
                test_additions[current_file] = test_additions.get(current_file, 0) + 1

            current_line += 1
        elif raw_line.startswith("-"):
            removed = raw_line[1:]
            total_changed_lines += 1
            if (
                current_file
                and _is_test_file(current_file)
                and any(p.search(removed) for p in _TEST_DEF_PATTERNS)
            ):
                test_deletions[current_file] = test_deletions.get(current_file, 0) + 1
        else:
            current_line += 1

    if policy.forbid_test_deletion:
        for file_path, deleted_count in test_deletions.items():
            added_count = test_additions.get(file_path, 0)
            if deleted_count > added_count and not is_exception_active(policy, "RATCHET-TEST-001", file_path):
                net_deleted = deleted_count - added_count
                findings.append(
                    Finding(
                        rule_id="RATCHET-TEST-001",
                        severity=Severity.ERROR,
                        file=file_path,
                        line=1,
                        message=f"Net deletion of {net_deleted} test case(s) detected in '{file_path}'",
                        fix_hint="Restore deleted tests or obtain explicit human approval before removing test coverage.",
                        tool="aiguard-ratchet",
                    )
                )

    if total_changed_lines > policy.max_diff_lines_warning:
        findings.append(
            Finding(
                rule_id="RATCHET-DIFF-001",
                severity=Severity.WARNING,
                file="",
                line=0,
                message=f"Large diff detected ({total_changed_lines} changed lines > warning limit {policy.max_diff_lines_warning})",
                fix_hint="Consider splitting the change into smaller, focused commits to avoid scope creep.",
                tool="aiguard-ratchet",
                blocking=False,
            )
        )

    return findings
