"""Core data models for aiguard findings, policies, and check results."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any


class Severity(StrEnum):
    BLOCKER = "BLOCKER"
    ERROR = "ERROR"
    WARNING = "WARNING"
    INFO = "INFO"

    @property
    def rank(self) -> int:
        order = {
            Severity.BLOCKER: 0,
            Severity.ERROR: 1,
            Severity.WARNING: 2,
            Severity.INFO: 3,
        }
        return order[self]

    @property
    def is_blocking(self) -> bool:
        return self in (Severity.BLOCKER, Severity.ERROR)

    def to_sarif_level(self) -> str:
        if self in (Severity.BLOCKER, Severity.ERROR):
            return "error"
        if self == Severity.WARNING:
            return "warning"
        return "note"


@dataclass(slots=True)
class Finding:
    rule_id: str
    severity: Severity
    message: str
    file: str = ""
    line: int = 0
    fix_hint: str = ""
    tool: str = "aiguard"
    blocking: bool | None = None

    def __post_init__(self) -> None:
        if self.blocking is None:
            self.blocking = self.severity.is_blocking

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "severity": self.severity.value,
            "file": self.file,
            "line": self.line,
            "message": self.message,
            "fix_hint": self.fix_hint,
            "tool": self.tool,
            "blocking": bool(self.blocking),
        }


@dataclass(slots=True)
class PolicyException:
    rule_id: str
    path: str
    owner: str
    reason: str
    expires_at: str | None = None


@dataclass(slots=True)
class EffectivePolicy:
    hub_version: str = "v0.1.0"
    profiles: list[str] = field(default_factory=lambda: ["python"])
    strictness: str = "baseline"
    max_repair_attempts: int = 4
    escalate_on_limit: bool = True
    max_diff_lines_warning: int = 600
    protected_paths: list[str] = field(default_factory=list)
    forbid_new_suppressions: bool = True
    forbid_test_deletion: bool = True
    require_dependency_approval: bool = True
    secrets_scan: str = "required"
    sast_scan: str = "required"
    sca_scan: str = "required"
    unsafe_commands: str = "deny"
    tier0_timeout_ms: int = 500
    tier0_checks: list[str] = field(default_factory=list)
    tier1_timeout_sec: int = 30
    tier1_checks: list[str] = field(default_factory=list)
    tier2_checks: list[str] = field(default_factory=list)
    telemetry_enabled: bool = True
    telemetry_path: str = ".aiguard/telemetry.jsonl"
    redact_secrets: bool = True
    exceptions: list[PolicyException] = field(default_factory=list)
    policy_warnings: list[Finding] = field(default_factory=list)


@dataclass(slots=True)
class CheckResult:
    tier: int
    findings: list[Finding] = field(default_factory=list)
    executed_checks: list[str] = field(default_factory=list)
    skipped_checks: list[str] = field(default_factory=list)
    duration_ms: int = 0
    attempt: int = 0
    max_attempts: int = 4
    escalate: bool = False

    @property
    def blocking_findings(self) -> list[Finding]:
        return [f for f in self.findings if f.blocking]

    @property
    def passed(self) -> bool:
        return len(self.blocking_findings) == 0

    def sorted_findings(self) -> list[Finding]:
        return sorted(self.findings, key=lambda f: (f.severity.rank, f.file, f.line, f.rule_id))
