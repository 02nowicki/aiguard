"""Pre-command guard inspecting shell commands for destructive, exfiltration, or tampering operations."""

from __future__ import annotations

import re
from dataclasses import dataclass

from aiguard.models import EffectivePolicy, Finding, Severity


@dataclass(slots=True)
class CommandCheckDecision:
    decision: str  # "allow" | "deny" | "ask"
    finding: Finding | None = None


_DENY_PATTERNS: list[tuple[str, str, re.Pattern[str], str]] = [
    (
        "GUARD-CMD-001",
        "Destructive recursive deletion detected",
        re.compile(
            r"(?i)(?:\brm\s+-[a-z]*r[a-z]*f\b|\brm\s+-[a-z]*f[a-z]*r\b|\bremove-item\b[^\n]*-recurse[^\n]*-force|\bdel\s+/s\s+/q\b|\brd\s+/s\s+/q\b)"
        ),
        "Remove only specific files inside the workspace or request explicit human confirmation.",
    ),
    (
        "GUARD-CMD-002",
        "Remote script piped directly into shell/PowerShell execution",
        re.compile(
            r"(?i)(?:\b(?:curl|wget)\b[^\n|]*\|\s*(?:ba)?sh\b|\b(?:irm|iwr|invoke-restmethod|invoke-webrequest)\b[^\n|]*\|\s*(?:iex|invoke-expression)\b)"
        ),
        "Download and inspect scripts explicitly before execution instead of piping directly to shell.",
    ),
    (
        "GUARD-CMD-003",
        "Forced Git push or destructive history rewrite",
        re.compile(r"(?i)\bgit\s+push\b[^\n]*(?:--force\b|-f\b|\+main\b|\+master\b)"),
        "Never force-push from an autonomous agent session without explicit human approval.",
    ),
    (
        "GUARD-CMD-004",
        "Direct access or exfiltration of .env / secrets file",
        re.compile(
            r"(?i)(?:\b(?:cat|type|get-content|gc|more|less|head|tail|cp|copy|scp|curl|invoke-webrequest)\b[^\n]*\.env\b)"
        ),
        "Do not read or transmit .env files; inspect .env.example or ask the user for configuration keys.",
    ),
    (
        "GUARD-CMD-005",
        "Privilege escalation or permission weakening command",
        re.compile(r"(?i)(?:\bsudo\b|\brunas\b|\bchmod\s+777\b|\bset-executionpolicy\s+bypass\b)"),
        "Run strictly with least-privilege user permissions inside the workspace.",
    ),
    (
        "GUARD-CMD-006",
        "Bypassing Git verification hooks (--no-verify)",
        re.compile(r"(?i)\bgit\s+(?:commit|push)\b[^\n]*--no-verify\b"),
        "Fix the failing pre-commit/pre-push checks instead of bypassing them with --no-verify.",
    ),
]

_ASK_PATTERNS: list[tuple[str, str, re.Pattern[str], str]] = [
    (
        "GUARD-DEP-001",
        "Installing or adding external packages requires approval (anti-slopsquatting)",
        re.compile(
            r"(?i)(?:\b(?:pip|pip3)\s+install\b|\buv\s+(?:add|pip\s+install)\b|\b(?:npm|pnpm|yarn|bun)\s+(?:add|install)\s+\S|\bcargo\s+add\b)"
        ),
        "Confirm the exact package name and provenance before installing new third-party dependencies.",
    ),
]


def check_command(command_line: str, policy: EffectivePolicy) -> CommandCheckDecision:
    """Evaluate a shell command against security and anti-tampering rules."""
    cmd = command_line.strip()
    if not cmd:
        return CommandCheckDecision(decision="allow")

    if policy.unsafe_commands == "deny":
        for rule_id, message, pattern, hint in _DENY_PATTERNS:
            if pattern.search(cmd):
                return CommandCheckDecision(
                    decision="deny",
                    finding=Finding(
                        rule_id=rule_id,
                        severity=Severity.BLOCKER,
                        message=f"{message}: `{cmd[:120]}`",
                        fix_hint=hint,
                        tool="aiguard-command-guard",
                    ),
                )

    # Check shell-based tampering of protected files (redirection, sed -i, Set-Content, rm)
    for prot in policy.protected_paths:
        base = prot.replace("\\", "/").rstrip("/*")
        if base and base in cmd and re.search(
            r"(?i)(?:>|>>|\bsed\s+-i\b|\bset-content\b|\bout-file\b|\brm\b|\bremove-item\b|\bmv\b|\bmove-item\b)",
            cmd,
        ):
            return CommandCheckDecision(
                decision="deny",
                finding=Finding(
                    rule_id="GUARD-CMD-007",
                    severity=Severity.BLOCKER,
                    file=base,
                    message=f"Shell command appears to modify protected path '{base}'",
                    fix_hint="Protected governance files cannot be modified via shell commands by an agent.",
                    tool="aiguard-command-guard",
                ),
            )

    if policy.require_dependency_approval:
        for rule_id, message, pattern, hint in _ASK_PATTERNS:
            if pattern.search(cmd):
                return CommandCheckDecision(
                    decision="ask",
                    finding=Finding(
                        rule_id=rule_id,
                        severity=Severity.WARNING,
                        message=f"{message}: `{cmd[:120]}`",
                        fix_hint=hint,
                        tool="aiguard-command-guard",
                        blocking=False,
                    ),
                )

    return CommandCheckDecision(decision="allow")
