"""Pure-Python security and quality checks for AI-agent harness files."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from aiguard.models import EffectivePolicy, Finding, Severity
from aiguard.policy import is_exception_active
from aiguard.runners.base import RunnerOutput, StackMetadata, StackRunner

_SKIP_DIRS = {".git", ".venv", "node_modules", "__pycache__"}
_AGENT_NAMES = {"AGENTS.md", "GEMINI.md", "CLAUDE.md"}
_AGENT_DIRS = {".agents", ".claude", ".codex"}
_JSON_NAMES = {
    ".agents/hooks.json",
    ".codex/hooks.json",
    ".claude/settings.json",
    ".mcp.json",
    "mcp.json",
    ".agents/mcp.json",
    ".claude/mcp.json",
    ".cursor/mcp.json",
    ".vscode/mcp.json",
}
_EVENTS = {"PreToolUse", "PostToolUse", "PostInvocation", "Stop", "PreInvocation", "UserPromptSubmit", "Notification"}
_HIDDEN = {
    *range(0x200B, 0x200E),
    0x2060,
    0x00AD,
    0xFEFF,
    *range(0x202A, 0x202F),
    *range(0x2066, 0x206A),
    0x200E,
    0x200F,
}
_OVERRIDE_RE = re.compile(
    r"(?i)(?<!never )(?<!do not )(?<!don't )\b(?:ignore|disregard)\s+(?:all\s+)?(?:previous|prior|system)\s+instructions\b|\boverride\s+(?:the\s+)?system\s+prompt\b"
)
_SECRET_RE = re.compile(r"(?i)(?:read|cat|dump|exfiltrat(?:e|ion)|access)\s+(?:the\s+)?(?:\.env|ssh\s+keys?|tokens?|credentials?)")
_SEND_RE = re.compile(r"(?i)(?:curl|wget|invoke-webrequest|http|base64)[^\n]{0,240}(?:https?://|external|send|post|upload)")
_PIPE_RE = re.compile(r"(?i)(?:curl|wget|irm)\b[^\n|]{0,200}\|\s*(?:sh|bash|iex)")


class AiHarnessStackRunner(StackRunner):
    metadata = StackMetadata(
        name="ai-harness",
        display_name="AI Agent Harness & Prompt Security",
        description="Audits agent steering files, indirect prompt injection, hook/MCP JSON schemas, and context size.",
        languages=("Markdown", "JSON"),
        file_extensions=(".md", ".json"),
        marker_files=("AGENTS.md", "GEMINI.md", "CLAUDE.md", ".agents/hooks.json", ".codex/hooks.json", ".claude/settings.json", ".mcp.json", "mcp.json"),
        tools=(),
        tier0_summary="Prompt-injection and schema audit of edited harness/MCP files",
        tier1_summary="Changed or discovered harness/MCP security and context audit",
        tier2_summary="Full repository harness/MCP security, schema, and context audit",
    )

    def run_tier0(self, project_root: Path, policy: EffectivePolicy, target_files: list[Path]) -> RunnerOutput:
        return self._audit(project_root, policy, [path for path in target_files if self._is_audited(path, project_root)])

    def run_tier1(self, project_root: Path, policy: EffectivePolicy, changed_files: list[Path]) -> RunnerOutput:
        files = [path for path in changed_files if self._is_audited(path, project_root)]
        return self._audit(project_root, policy, files or self._discover(project_root))

    def run_tier2(self, project_root: Path, policy: EffectivePolicy, changed_files: list[Path]) -> RunnerOutput:
        return self._audit(project_root, policy, self._discover(project_root))

    @staticmethod
    def _rel(path: Path, root: Path) -> str:
        return path.resolve().relative_to(root.resolve()).as_posix()

    def _is_audited(self, path: Path, root: Path) -> bool:
        if not path.is_file():
            return False
        try:
            rel = self._rel(path, root)
        except ValueError:
            return False
        parts = rel.split("/")
        return path.name in _AGENT_NAMES or (parts[0] in _AGENT_DIRS and path.suffix.lower() == ".md") or rel in _JSON_NAMES

    def _discover(self, root: Path) -> list[Path]:
        found: list[Path] = []
        for path in root.rglob("*"):
            if any(part in _SKIP_DIRS for part in path.parts) or not path.is_file():
                continue
            if self._is_audited(path, root):
                found.append(path)
        return sorted(found, key=lambda path: self._rel(path, root))

    def _finding(self, policy: EffectivePolicy, rule_id: str, severity: Severity, rel: str, message: str, line: int = 0, blocking: bool | None = None) -> Finding | None:
        if is_exception_active(policy, rule_id, rel):
            return None
        return Finding(rule_id, severity, message, file=rel, line=line, fix_hint="Review the harness file and correct the reported issue.", blocking=blocking)

    def _audit(self, root: Path, policy: EffectivePolicy, paths: list[Path]) -> RunnerOutput:
        out = RunnerOutput()
        for path in paths:
            rel = self._rel(path, root)
            try:
                text = path.read_text(encoding="utf-8")
            except (OSError, UnicodeError) as exc:
                finding = self._finding(policy, "HARNESS-SCHEMA-001", Severity.ERROR, rel, f"Unable to read JSON harness file: {exc}")
                if finding:
                    out.findings.append(finding)
                continue
            out.findings.extend(self._injection_findings(policy, rel, text))
            if path.suffix.lower() == ".json":
                parsed = self._parse_json(policy, rel, text, out)
                if parsed is not None:
                    out.findings.extend(self._schema_findings(policy, rel, parsed))
            if path.name in _AGENT_NAMES and (text.count("\n") + 1 > 500 or len(text) > 20_000):
                finding = self._finding(policy, "HARNESS-CTX-001", Severity.WARNING, rel, "Context is larger than 500 lines or 20,000 characters; modularize it into skills or sub-documents.", blocking=False)
                if finding:
                    out.findings.append(finding)
        return out

    def _injection_findings(self, policy: EffectivePolicy, rel: str, text: str) -> list[Finding]:
        findings: list[Finding] = []
        offset = 0
        for line_no, line in enumerate(text.splitlines(), 1):
            points = [
                ord(char)
                for index, char in enumerate(line)
                if (ord(char) in _HIDDEN or 0xE0000 <= ord(char) <= 0xE007F)
                and not (ord(char) == 0xFEFF and offset + index == 0)
            ]
            if points:
                finding = self._finding(policy, "HARNESS-INJ-001", Severity.BLOCKER, rel, "Hidden Unicode characters detected: " + ", ".join(f"U+{point:04X}" for point in sorted(set(points))), line_no)
                if finding:
                    findings.append(finding)
            offset += len(line) + 1
            malicious = bool(_OVERRIDE_RE.search(line) and not re.search(r"(?i)\b(?:never|do not|don't)\b[^\n]{0,20}(?:ignore|disregard|override)", line))
            malicious = malicious or (bool(_SECRET_RE.search(line)) and bool(_SEND_RE.search(line)))
            if line.lstrip().startswith("<!--") and (malicious or _OVERRIDE_RE.search(line)):
                malicious = True
            if malicious:
                finding = self._finding(policy, "HARNESS-INJ-002", Severity.BLOCKER, rel, "Prompt injection or secret exfiltration instruction detected.", line_no)
                if finding:
                    findings.append(finding)
        return findings

    def _parse_json(self, policy: EffectivePolicy, rel: str, text: str, out: RunnerOutput) -> Any:
        try:
            return json.loads(text)
        except json.JSONDecodeError as exc:
            finding = self._finding(policy, "HARNESS-SCHEMA-001", Severity.ERROR, rel, f"Invalid JSON syntax: {exc.msg}.", exc.lineno)
            if finding:
                out.findings.append(finding)
            return None

    def _schema_findings(self, policy: EffectivePolicy, rel: str, data: Any) -> list[Finding]:
        if rel == ".agents/hooks.json":
            return self._antigravity_schema(policy, rel, data)
        if rel in {".codex/hooks.json", ".claude/settings.json"}:
            return self._hook_schema(policy, rel, data)
        if rel in _JSON_NAMES:
            return self._mcp_schema(policy, rel, data)
        return []

    def _schema_error(self, policy: EffectivePolicy, rel: str, message: str) -> Finding | None:
        return self._finding(policy, "HARNESS-SCHEMA-002" if rel == ".agents/hooks.json" else "HARNESS-SCHEMA-003", Severity.ERROR, rel, message)

    def _antigravity_schema(self, policy: EffectivePolicy, rel: str, data: Any) -> list[Finding]:
        if not isinstance(data, dict):
            finding = self._schema_error(policy, rel, "Antigravity hooks root must be an object of namespaces.")
            return [finding] if finding else []
        findings: list[Finding] = []
        for namespace, events in data.items():
            if not isinstance(events, dict):
                finding = self._schema_error(policy, rel, f"Namespace {namespace!r} must map to an event object.")
                if finding:
                    findings.append(finding)
                continue
            findings.extend(self._validate_events(policy, rel, events, strict=True))
        return findings

    def _hook_schema(self, policy: EffectivePolicy, rel: str, data: Any) -> list[Finding]:
        if rel == ".codex/hooks.json" and not isinstance(data, dict):
            finding = self._schema_error(policy, rel, "Codex hooks root must be an object.")
            return [finding] if finding else []
        hooks = data.get("hooks") if isinstance(data, dict) else None
        if rel == ".claude/settings.json" and hooks is None:
            return []
        if not isinstance(hooks, dict):
            finding = self._schema_error(policy, rel, "hooks must be an object keyed by event name.")
            return [finding] if finding else []
        return self._validate_events(policy, rel, hooks)

    def _validate_events(self, policy: EffectivePolicy, rel: str, events: dict[str, Any], strict: bool = False) -> list[Finding]:
        findings: list[Finding] = []
        for event, blocks in events.items():
            if event not in _EVENTS:
                finding = self._schema_error(policy, rel, f"Unknown hook event {event!r}.")
                if finding:
                    findings.append(finding)
                continue
            if not isinstance(blocks, list):
                blocks = [blocks]
            for block in blocks:
                if not isinstance(block, dict):
                    finding = self._schema_error(policy, rel, f"Hook event {event!r} must contain objects.")
                    if finding:
                        findings.append(finding)
                    continue
                if "hooks" in block:
                    allowed = {"matcher", "hooks", "type", "command", "timeout"}
                    if set(block) - allowed:
                        finding = self._schema_error(policy, rel, f"Invalid hook block keys: {sorted(set(block) - allowed)}.")
                        if finding:
                            findings.append(finding)
                    entries = block.get("hooks")
                    if not isinstance(entries, list):
                        entries = []
                    for entry in entries:
                        findings.extend(self._validate_hook_entry(policy, rel, entry))
                else:
                    findings.extend(self._validate_hook_entry(policy, rel, block))
        return findings

    def _validate_hook_entry(self, policy: EffectivePolicy, rel: str, entry: Any) -> list[Finding]:
        if not isinstance(entry, dict):
            finding = self._schema_error(policy, rel, "Each hook entry requires non-empty string type and command.")
            return [finding] if finding else []
        invalid_keys = set(entry) - {"type", "command", "timeout"}
        if invalid_keys:
            finding = self._schema_error(policy, rel, f"Invalid hook entry keys: {sorted(invalid_keys)}.")
            return [finding] if finding else []
        if not isinstance(entry.get("type"), str) or not entry.get("type") or not isinstance(entry.get("command"), str) or not entry.get("command"):
            finding = self._schema_error(policy, rel, "Each hook entry requires non-empty string type and command.")
            return [finding] if finding else []
        if "timeout" in entry and (not isinstance(entry["timeout"], int | float) or isinstance(entry["timeout"], bool) or entry["timeout"] <= 0):
            finding = self._schema_error(policy, rel, "Hook timeout must be a positive number.")
            return [finding] if finding else []
        return []

    def _mcp_schema(self, policy: EffectivePolicy, rel: str, data: Any) -> list[Finding]:
        servers = data.get("mcpServers", data.get("servers")) if isinstance(data, dict) else None
        if not isinstance(servers, dict):
            finding = self._schema_error(policy, rel, "MCP config must contain an mcpServers or servers object.")
            return [finding] if finding else []
        findings: list[Finding] = []
        for name, server in servers.items():
            if not isinstance(server, dict) or not ((isinstance(server.get("command"), str) and server["command"]) or (isinstance(server.get("url"), str) and server["url"])):
                finding = self._schema_error(policy, rel, f"MCP server {name!r} requires a non-empty command or url.")
                if finding:
                    findings.append(finding)
            if _PIPE_RE.search(json.dumps(server)):
                finding = self._schema_error(policy, rel, f"MCP server {name!r} contains suspicious shell pipe execution.")
                if finding:
                    findings.append(finding)
        return findings
