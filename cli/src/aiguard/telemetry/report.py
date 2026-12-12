"""Generate Markdown observability report from .aiguard/telemetry.jsonl."""

from __future__ import annotations

import json
from collections import Counter
from pathlib import Path
from typing import Any


def generate_markdown_report(telemetry_path: Path) -> str:
    if not telemetry_path.is_file():
        return "# AIGuard Agent Telemetry Report\n\nBrak zapisanych zdarzeń telemetrii (`.aiguard/telemetry.jsonl`).\n"

    records: list[dict[str, Any]] = []
    for line in telemetry_path.read_text(encoding="utf-8", errors="ignore").splitlines():
        if not line.strip():
            continue
        try:
            obj = json.loads(line)
            if isinstance(obj, dict):
                records.append(obj)
        except json.JSONDecodeError:
            continue

    if not records:
        return "# AIGuard Agent Telemetry Report\n\nPlik telemetrii jest pusty.\n"

    total = len(records)
    by_agent: Counter[str] = Counter()
    rule_counts: Counter[str] = Counter()
    tampering_count = 0
    escalation_count = 0
    blocked_count = 0
    check_runs = 0
    first_pass_runs = 0

    for rec in records:
        by_agent[str(rec.get("agent", "unknown"))] += 1
        if rec.get("tampering_attempt"):
            tampering_count += 1
        if rec.get("escalated"):
            escalation_count += 1
        decision = str(rec.get("decision", ""))
        if decision in {"deny", "fail", "continue", "block"}:
            blocked_count += 1
        if rec.get("event") in {"stop", "check", "post_tool"}:
            check_runs += 1
            if decision in {"allow", "pass"} and int(rec.get("attempt", 0)) <= 1:
                first_pass_runs += 1
        for rid in rec.get("rule_ids", []):
            rule_counts[str(rid)] += 1

    first_pass_pct = (first_pass_runs / check_runs * 100.0) if check_runs else 100.0

    lines = [
        "# AIGuard — Raport Pracy Agentów AI",
        "",
        "## Podsumowanie KPI",
        f"- **Zdarzenia łącznie:** {total}",
        f"- **First-pass rate (bramki jakości):** {first_pass_pct:.1f}% ({first_pass_runs}/{check_runs})",
        f"- **Interwencje blokujące / wymuszone poprawki:** {blocked_count}",
        f"- **Próby obejścia zabezpieczeń (anti-tampering):** {tampering_count}",
        f"- **Eskalacje do człowieka (limit pętli naprawczej):** {escalation_count}",
        "",
        "## Rozkład wg agenta / źródła",
    ]
    for agent_name, cnt in by_agent.most_common():
        lines.append(f"- `{agent_name}`: {cnt} zdarzeń")

    lines.append("")
    lines.append("## Top naruszane reguły (sygnał do poprawy `AGENTS.md` / architektury)")
    if rule_counts:
        for rid, cnt in rule_counts.most_common(10):
            lines.append(f"- `{rid}`: {cnt}x")
    else:
        lines.append("- Brak naruszeń reguł.")

    lines.append("")
    return "\n".join(lines)
