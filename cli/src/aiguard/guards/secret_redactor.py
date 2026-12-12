"""Fast secret scanner (Tier 0) and secret redactor for logs/telemetry."""

from __future__ import annotations

import re
from pathlib import Path

from aiguard.models import Finding, Severity

_SECRET_PATTERNS: list[tuple[str, str, re.Pattern[str]]] = [
    ("SEC-SECRET-001", "AWS Access Key ID", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("SEC-SECRET-002", "GitHub Personal Access Token", re.compile(r"\bgh[pousr]_[A-Za-z0-9_]{30,}\b")),
    ("SEC-SECRET-003", "GitHub Fine-Grained PAT", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{40,}\b")),
    ("SEC-SECRET-004", "Google API Key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("SEC-SECRET-005", "OpenAI / Anthropic API Key", re.compile(r"\bsk-(?:proj-|ant-)?[A-Za-z0-9_-]{24,}\b")),
    ("SEC-SECRET-006", "Slack Token", re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b")),
    (
        "SEC-SECRET-007",
        "Private Key Material",
        re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----"),
    ),
    (
        "SEC-SECRET-008",
        "Hardcoded Secret Assignment",
        re.compile(
            r"""(?i)\b(?:api_key|secret_key|access_token|db_password|private_key)\b\s*[:=]\s*["']([^"'\s]{12,})["']"""
        ),
    ),
]

_PLACEHOLDER_MARKERS = (
    "example",
    "dummy",
    "placeholder",
    "changeme",
    "your_",
    "replace_me",
    "test_key",
    "fake_",
    "xxxx",
    "***",
)


def _is_placeholder(matched: str) -> bool:
    lowered = matched.lower()
    return any(marker in lowered for marker in _PLACEHOLDER_MARKERS)


def redact_secrets(text: str) -> str:
    """Replace any detected secret patterns with [REDACTED:<rule_id>]."""
    redacted = text
    for rule_id, _label, pattern in _SECRET_PATTERNS:
        def _repl(match: re.Match[str], rid: str = rule_id) -> str:
            if _is_placeholder(match.group(0)):
                return match.group(0)
            return f"[REDACTED:{rid}]"

        redacted = pattern.sub(_repl, redacted)
    return redacted


def scan_file_for_secrets(file_path: Path, project_root: Path) -> list[Finding]:
    """Ultra-fast (<20ms) single-file secret check for Tier 0 PostToolUse."""
    if not file_path.is_file():
        return []
    try:
        content = file_path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return []

    try:
        rel = file_path.resolve().relative_to(project_root.resolve()).as_posix()
    except ValueError:
        rel = file_path.as_posix()

    findings: list[Finding] = []
    for line_no, line in enumerate(content.splitlines(), start=1):
        for rule_id, label, pattern in _SECRET_PATTERNS:
            match = pattern.search(line)
            if match and not _is_placeholder(match.group(0)):
                findings.append(
                    Finding(
                        rule_id=rule_id,
                        severity=Severity.BLOCKER,
                        file=rel,
                        line=line_no,
                        message=f"Potential {label} detected in file",
                        fix_hint="Remove the hardcoded secret immediately and load it from an environment variable or secret manager.",
                        tool="aiguard-secrets",
                    )
                )
    return findings
