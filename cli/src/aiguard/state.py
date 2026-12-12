"""Deterministic loop guard and inter-hook state persisted in .aiguard/state.json."""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from aiguard.models import Finding


@dataclass(slots=True)
class LoopStatus:
    attempt: int
    max_attempts: int
    escalate: bool


class LoopStateStore:
    """Persists repair attempt counts and cached Tier-0 findings outside LLM context."""

    def __init__(self, project_root: Path) -> None:
        self.state_path = project_root / ".aiguard" / "state.json"

    def _read(self) -> dict[str, Any]:
        if not self.state_path.is_file():
            return {"sessions": {}}
        try:
            data = json.loads(self.state_path.read_text(encoding="utf-8"))
            if isinstance(data, dict) and isinstance(data.get("sessions"), dict):
                return data
        except (OSError, json.JSONDecodeError):
            pass
        return {"sessions": {}}

    def _write(self, data: dict[str, Any]) -> None:
        self.state_path.parent.mkdir(parents=True, exist_ok=True)
        self.state_path.write_text(json.dumps(data, indent=2), encoding="utf-8")

    @staticmethod
    def _signature(findings: list[Finding]) -> str:
        keys = sorted(f"{f.rule_id}:{f.file}:{f.line}" for f in findings if f.blocking)
        return hashlib.sha256("|".join(keys).encode("utf-8")).hexdigest()[:16]

    def record_failure(
        self,
        session_id: str,
        findings: list[Finding],
        max_attempts: int,
    ) -> LoopStatus:
        data = self._read()
        sessions: dict[str, Any] = data["sessions"]
        entry = sessions.get(session_id, {"attempts": 0, "last_sig": "", "pending_tier0": []})
        sig = self._signature(findings)
        entry["attempts"] = int(entry.get("attempts", 0)) + 1
        entry["last_sig"] = sig
        sessions[session_id] = entry
        self._write(data)
        attempts = entry["attempts"]
        return LoopStatus(
            attempt=attempts,
            max_attempts=max_attempts,
            escalate=attempts > max_attempts,
        )

    def reset_session(self, session_id: str) -> None:
        data = self._read()
        sessions: dict[str, Any] = data["sessions"]
        if session_id in sessions:
            sessions[session_id]["attempts"] = 0
            sessions[session_id]["last_sig"] = ""
            sessions[session_id]["pending_tier0"] = []
            self._write(data)

    def cache_tier0_findings(self, session_id: str, findings: list[Finding]) -> None:
        """Cache Tier-0 post-edit findings for agents whose PostToolUse lacks context injection."""
        data = self._read()
        sessions: dict[str, Any] = data["sessions"]
        entry = sessions.get(session_id, {"attempts": 0, "last_sig": "", "pending_tier0": []})
        entry["pending_tier0"] = [f.to_dict() for f in findings]
        sessions[session_id] = entry
        self._write(data)

    def pop_tier0_findings(self, session_id: str) -> list[dict[str, Any]]:
        data = self._read()
        sessions: dict[str, Any] = data["sessions"]
        entry = sessions.get(session_id)
        if not entry:
            return []
        pending = entry.get("pending_tier0", [])
        if pending:
            entry["pending_tier0"] = []
            self._write(data)
        return pending if isinstance(pending, list) else []
