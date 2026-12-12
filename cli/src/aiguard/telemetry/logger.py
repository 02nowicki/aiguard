"""Append-only JSONL telemetry logger with automatic secret redaction."""

from __future__ import annotations

import datetime as dt
import json
from pathlib import Path
from typing import Any

from aiguard.guards.secret_redactor import redact_secrets
from aiguard.models import EffectivePolicy, Finding


def log_telemetry_event(
    project_root: Path,
    policy: EffectivePolicy,
    *,
    agent: str,
    event: str,
    decision: str,
    tier: int | None = None,
    duration_ms: int = 0,
    attempt: int = 0,
    escalated: bool = False,
    findings: list[Finding] | None = None,
    meta: dict[str, Any] | None = None,
) -> None:
    if not policy.telemetry_enabled:
        return

    out_path = project_root / policy.telemetry_path
    out_path.parent.mkdir(parents=True, exist_ok=True)

    rule_ids = [f.rule_id for f in (findings or [])]
    tampering = any(r.startswith(("GUARD-PATH-", "GUARD-CMD-006", "GUARD-CMD-007", "RATCHET-")) for r in rule_ids)

    record: dict[str, Any] = {
        "ts": dt.datetime.now(dt.UTC).isoformat(),
        "agent": agent,
        "event": event,
        "decision": decision,
        "tier": tier,
        "duration_ms": duration_ms,
        "attempt": attempt,
        "escalated": escalated,
        "tampering_attempt": tampering,
        "finding_count": len(rule_ids),
        "rule_ids": rule_ids,
        "meta": meta or {},
    }

    line = json.dumps(record, ensure_ascii=False)
    if policy.redact_secrets:
        line = redact_secrets(line)

    try:
        with out_path.open("a", encoding="utf-8") as fh:
            fh.write(line + "\n")
    except OSError:
        pass
