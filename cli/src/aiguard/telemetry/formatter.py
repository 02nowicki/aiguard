"""Output formatters: compact agent feedback, full JSON, and SARIF 2.1.0."""

from __future__ import annotations

import json
from typing import Any

from aiguard import __version__
from aiguard.guards.secret_redactor import redact_secrets
from aiguard.models import CheckResult

MAX_AGENT_FINDINGS = 10


def format_agent_payload(result: CheckResult, redact: bool = True) -> dict[str, Any]:
    """Build compact, token-efficient feedback payload for coding agents."""
    ordered = result.sorted_findings()
    top = ordered[:MAX_AGENT_FINDINGS]
    truncated = max(0, len(ordered) - len(top))

    items = []
    for f in top:
        msg = redact_secrets(f.message) if redact else f.message
        hint = redact_secrets(f.fix_hint) if redact else f.fix_hint
        items.append(
            {
                "rule_id": f.rule_id,
                "severity": f.severity.value,
                "file": f.file,
                "line": f.line,
                "message": msg,
                "fix_hint": hint,
            }
        )

    status = "PASS" if result.passed else ("ESCALATE_TO_HUMAN" if result.escalate else "FAIL")
    payload: dict[str, Any] = {
        "status": status,
        "tier": result.tier,
        "blocking": not result.passed,
        "duration_ms": result.duration_ms,
        "truncated_count": truncated,
        "findings": items,
    }
    if result.attempt > 0:
        payload["attempt"] = f"{result.attempt}/{result.max_attempts}"
    if result.escalate:
        payload["escalation_note"] = (
            "Repair attempt limit exceeded. Stop automatic retries and present diagnostics to the human."
        )
    return payload


def format_sarif(result: CheckResult, redact: bool = True) -> dict[str, Any]:
    """Render findings as valid SARIF 2.1.0 JSON for CI / GitHub Code Scanning."""
    rules_map: dict[str, dict[str, Any]] = {}
    sarif_results: list[dict[str, Any]] = []

    for f in result.sorted_findings():
        if f.rule_id not in rules_map:
            rules_map[f.rule_id] = {
                "id": f.rule_id,
                "shortDescription": {"text": f.rule_id},
                "defaultConfiguration": {"level": f.severity.to_sarif_level()},
            }
        msg = redact_secrets(f.message) if redact else f.message
        loc: dict[str, Any] = {
            "physicalLocation": {
                "artifactLocation": {"uri": f.file or "AGENT_POLICY.yaml"},
                "region": {"startLine": max(1, f.line)},
            }
        }
        sarif_results.append(
            {
                "ruleId": f.rule_id,
                "level": f.severity.to_sarif_level(),
                "message": {"text": msg},
                "locations": [loc],
            }
        )

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "aiguard",
                        "version": __version__,
                        "rules": list(rules_map.values()),
                    }
                },
                "results": sarif_results,
            }
        ],
    }


def render_check_result(result: CheckResult, fmt: str, redact: bool = True) -> str:
    if fmt == "sarif":
        return json.dumps(format_sarif(result, redact=redact), indent=2)
    if fmt == "json":
        full = {
            "status": "PASS" if result.passed else "FAIL",
            "tier": result.tier,
            "duration_ms": result.duration_ms,
            "executed_checks": result.executed_checks,
            "skipped_checks": result.skipped_checks,
            "findings": [f.to_dict() for f in result.sorted_findings()],
        }
        text = json.dumps(full, indent=2)
        return redact_secrets(text) if redact else text
    # default: compact agent format
    return json.dumps(format_agent_payload(result, redact=redact), indent=2)
