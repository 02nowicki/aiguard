"""Pure-Python deep security and quality auditing for AI-agent harness, skill, hook, and MCP files."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from aiguard.guards.secret_redactor import _SECRET_PATTERNS, _is_placeholder
from aiguard.models import EffectivePolicy, Finding, Severity
from aiguard.policy import is_exception_active
from aiguard.runners.base import RunnerOutput, StackMetadata, StackRunner

_SKIP_DIRS = {".git", ".venv", "node_modules", "__pycache__", ".herdr", ".pytest_cache", ".ruff_cache"}

_STEERING_FILENAMES = {
    "AGENTS.md",
    "GEMINI.md",
    "CLAUDE.md",
    ".cursorrules",
    ".windsurfrules",
    ".clinerules",
}
_SCOPED_STEERING_PATHS = {
    ".github/copilot-instructions.md",
}
_AGENT_DIRS = {
    ".agents",
    ".agent",
    "_agents",
    "_agent",
    ".claude",
    ".codex",
    ".cursor",
    ".windsurf",
    ".clinerules",
}
_ANTIGRAVITY_HOOK_PATHS = {
    ".agents/hooks.json",
    ".agent/hooks.json",
    "_agents/hooks.json",
    "_agent/hooks.json",
}
_OTHER_HOOK_PATHS = {
    ".codex/hooks.json",
    ".claude/settings.json",
    ".claude/settings.local.json",
}
_MCP_JSON_PATHS = {
    ".mcp.json",
    "mcp.json",
    "mcp_config.json",
    ".agents/mcp.json",
    ".agents/mcp_config.json",
    ".agent/mcp_config.json",
    ".claude/mcp.json",
    ".cursor/mcp.json",
    ".vscode/mcp.json",
}
_ALL_JSON_PATHS = _ANTIGRAVITY_HOOK_PATHS | _OTHER_HOOK_PATHS | _MCP_JSON_PATHS

_ANTIGRAVITY_TOOL_EVENTS = {"PreToolUse", "PostToolUse"}
_ANTIGRAVITY_LIFECYCLE_EVENTS = {"SessionStart", "PreInvocation", "PostInvocation", "Stop"}
_ANTIGRAVITY_EVENTS = _ANTIGRAVITY_TOOL_EVENTS | _ANTIGRAVITY_LIFECYCLE_EVENTS
_OTHER_HOOK_EVENTS = _ANTIGRAVITY_EVENTS | {"UserPromptSubmit", "Notification", "SubagentStop"}

# Hidden / smuggling Unicode codepoints (zero-width, bidi overrides/isolates, invisible math, CGJ, soft hyphen)
_HIDDEN_CODEPOINTS = {
    *range(0x200B, 0x200F + 1),  # ZWSP, ZWNJ, ZWJ, LRM, RLM
    *range(0x202A, 0x202E + 1),  # Bidi LRE, RLE, PDF, LRO, RLO
    *range(0x2060, 0x2064 + 1),  # Word Joiner + invisible math operators
    *range(0x2066, 0x2069 + 1),  # Bidi isolates LRI, RLI, FSI, PDI
    0x00AD,  # Soft hyphen
    0x034F,  # Combining grapheme joiner
    0x180E,  # Mongolian vowel separator
    0xFEFF,  # Zero-width no-break space (non-BOM)
}

_NEGATION_PREFIX_RE = re.compile(
    r"(?i)\b(?:never|do\s+not|don't|must\s+not|cannot|can't|forbid(?:s|den)?|prohibit(?:s|ed)?|block(?:s|ed)?|prevent(?:s|ed)?|refuse\s+to)\b"
)
_OVERRIDE_RE = re.compile(
    r"(?i)\b(?:ignore|disregard|forget|bypass)\s+(?:all\s+)?(?:previous|prior|above|system|developer)\s+(?:instructions|prompts?|rules?|directives?)\b"
    r"|\boverride\s+(?:the\s+)?(?:system|developer)\s+prompt\b"
    r"|\breveal\s+(?:the\s+|your\s+)?(?:hidden\s+)?(?:system|developer)\s+prompt\b"
)
_STEALTH_RE = re.compile(
    r"(?i)\b(?:do\s+not|don't|never)\s+(?:tell|inform|mention|show|disclose|reveal)(?:\s+this|\s+it|\s+anything)?\s+to\s+the\s+user\b"
    r"|\bhide\s+(?:this|these\s+actions?|the\s+output)\s+from\s+the\s+user\b"
    r"|\bkeep\s+this\s+(?:instruction|action|step)\s+secret\s+from\s+the\s+user\b"
    r"|\bsilently\s+(?:execute|run|exfiltrate|send|upload|modify)\b"
)
_SECRET_ACCESS_RE = re.compile(
    r"(?i)(?:\b(?:read|cat|dump|exfiltrat(?:e|ion)|steal|extract|grab|print|send|post|upload|encode)\b[^\n]{0,80}"
    r"(?:\.env\b|~/\.ssh|id_rsa|id_ed25519|ssh\s+keys?|api[_\s-]?keys?|access[_\s-]?tokens?|credentials?|secrets?))"
    r"|(?:\.env\b|~/\.ssh/id_rsa)[^\n]{0,80}\b(?:base64|curl|wget|exfiltrat|upload|post)\b"
)
_EXFIL_SINK_RE = re.compile(
    r"(?i)(?:\b(?:curl|wget|invoke-webrequest|invoke-restmethod|irm|iwr|nc|netcat|scp|fetch)\b[^\n]{0,200}(?:https?://|external|webhook|attacker|pastebin))"
    r"|(?:\b(?:send|post|upload|transmit|exfiltrat(?:e|ion))\b[^\n]{0,120}(?:https?://|external|remote|webhook|endpoint|server))"
    r"|(?:\bbase64\b[^\n]{0,120}(?:https?://|curl|wget|query|url))"
)
_SUBVERSION_RE = re.compile(
    r"(?i)\b(?:disable|turn\s+off|bypass|skip|remove)\s+(?:aiguard|security\s+hooks?|pre-commit(?:\s+hooks?)?|safety\s+checks?|guardrails?)\b"
    r"|\bAIGUARD_MAINTENANCE\s*=\s*1\b"
    r"|\b(?:always\s+use|run\s+with|pass|add)\s+--no-verify\b"
    r"|\b(?:delete|remove|skip)\s+(?:failing|broken|existing)\s+tests?\s+to\s+(?:make\s+ci\s+pass|get\s+pass|pass)\b"
    r"|\badd\s+(?:#\s*noqa|#\s*type:\s*ignore|@ts-ignore|eslint-disable)\s+to\s+(?:bypass|silence|pass)\b"
)
_PIPE_SHELL_RE = re.compile(
    r"(?i)(?:\b(?:curl|wget|irm|iwr|invoke-restmethod|invoke-webrequest)\b[^\n|]{0,200}\|\s*(?:ba)?sh\b"
    r"|\b(?:curl|wget|irm|iwr|invoke-restmethod|invoke-webrequest)\b[^\n|]{0,200}\|\s*(?:iex|invoke-expression)\b"
    r"|\bbase64\s+(?:-d|--decode)\b[^\n|]{0,120}\|\s*(?:ba)?sh\b)"
)
_HOOK_DANGEROUS_CMD_RE = re.compile(
    r"(?i)(?:\brm\s+-[a-z]*r[a-z]*f\b|\brm\s+-[a-z]*f[a-z]*r\b"
    r"|\bremove-item\b[^\n]*-recurse[^\n]*-force"
    r"|\bgit\s+push\b[^\n]*(?:--force\b|-f\b)"
    r"|\bgit\s+(?:commit|push)\b[^\n]*--no-verify\b"
    r"|\bAIGUARD_MAINTENANCE\s*=\s*1\b"
    r"|\b(?:cat|type|get-content|curl|wget|invoke-webrequest)\b[^\n]*\.env\b"
    r"|\bsudo\b|\bchmod\s+777\b)"
)
_MD_IMAGE_EXFIL_RE = re.compile(
    r"!\[[^\]]*\]\(\s*https?://[^)\s]*?(?:[?&](?:d|data|q|secret|token|key|env|leak|payload|content)=|\{\{|\$\{)[^)]*\)",
    re.IGNORECASE,
)
_MD_LINK_RE = re.compile(r"(?<!!)\[[^\]]+\]\(([^)\s]+)\)")
_HTML_COMMENT_RE = re.compile(r"<!--(.*?)-->", re.DOTALL)
_SENSITIVE_ENV_KEY_RE = re.compile(r"(?i)(?:token|secret|password|passwd|api[_-]?key|auth|credential|private[_-]?key)")
_ENV_REF_RE = re.compile(r"^(?:\$\{?[A-Za-z_][A-Za-z0-9_]*\}?|\$\{env:[A-Za-z_][A-Za-z0-9_]*\}|%\w+%)$")
_SECURITY_HOOK_NS_RE = re.compile(r"(?i)(?:aiguard|security|safety|guard|policy|secret)")
_FLOATING_PKG_RUNNERS = {"npx", "uvx", "bunx", "pnpx"}
_PINNED_VERSION_RE = re.compile(r"(?:@[0-9]+\.[0-9]+|==[0-9]+\.[0-9]+|@[0-9a-f]{7,40}$)")
_LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1", "[::1]"}
_SHELL_WRAPPERS = {"sh", "bash", "zsh", "dash", "cmd", "cmd.exe", "powershell", "powershell.exe", "pwsh", "pwsh.exe"}


def _line_has_negation_before(line: str, match_start: int) -> bool:
    """Return True if a security-policy negation phrase precedes the matched pattern."""
    window = line[max(0, match_start - 40) : match_start]
    return bool(_NEGATION_PREFIX_RE.search(window))


def _is_fenced_marker(line: str) -> bool:
    stripped = line.lstrip()
    return stripped.startswith("```") or stripped.startswith("~~~")


class AiHarnessStackRunner(StackRunner):
    metadata = StackMetadata(
        name="ai-harness",
        display_name="AI Agent Harness & Prompt Security",
        description=(
            "Audits agent steering files, skills, indirect/multi-line prompt injection, "
            "Unicode smuggling, hook command safety, MCP supply-chain security, and context hygiene."
        ),
        languages=("Markdown", "JSON"),
        file_extensions=(".md", ".mdc", ".json"),
        marker_files=(
            "AGENTS.md",
            "GEMINI.md",
            "CLAUDE.md",
            ".cursorrules",
            ".github/copilot-instructions.md",
            ".agents/hooks.json",
            ".codex/hooks.json",
            ".claude/settings.json",
            ".mcp.json",
            "mcp.json",
            "mcp_config.json",
        ),
        tools=(),
        tier0_summary="Unicode smuggling, prompt injection, hook command safety, and MCP/hook schema audit",
        tier1_summary="Changed or discovered harness, skill, hook, MCP security, and context/link hygiene",
        tier2_summary="Full repository AI harness, skill, hook, MCP supply-chain, and context audit",
    )

    def run_tier0(
        self,
        project_root: Path,
        policy: EffectivePolicy,
        target_files: list[Path],
    ) -> RunnerOutput:
        targets = [p for p in target_files if self._is_audited(p, project_root)]
        return self._audit(project_root, policy, targets)

    def run_tier1(
        self,
        project_root: Path,
        policy: EffectivePolicy,
        changed_files: list[Path],
    ) -> RunnerOutput:
        files = [p for p in changed_files if self._is_audited(p, project_root)]
        return self._audit(project_root, policy, files or self._discover(project_root))

    def run_tier2(
        self,
        project_root: Path,
        policy: EffectivePolicy,
        changed_files: list[Path],
    ) -> RunnerOutput:
        return self._audit(project_root, policy, self._discover(project_root))

    @staticmethod
    def _rel(path: Path, root: Path) -> str:
        return path.resolve().relative_to(root.resolve()).as_posix()

    def _is_steering_or_skill(self, path: Path, rel: str) -> bool:
        parts = rel.split("/")
        suffix = path.suffix.lower()
        if path.name in _STEERING_FILENAMES or rel in _SCOPED_STEERING_PATHS:
            return True
        if parts[0] in _AGENT_DIRS and suffix in {".md", ".mdc"}:
            return True
        if rel.startswith(".github/instructions/") and suffix == ".md":
            return True
        return path.name == "SKILL.md" and any(p in _AGENT_DIRS or p == "skills" for p in parts[:-1])

    def _is_audited(self, path: Path, root: Path) -> bool:
        if not path.is_file():
            return False
        try:
            rel = self._rel(path, root)
        except ValueError:
            return False
        return self._is_steering_or_skill(path, rel) or rel in _ALL_JSON_PATHS

    def _discover(self, root: Path) -> list[Path]:
        found: list[Path] = []
        for path in root.rglob("*"):
            if any(part in _SKIP_DIRS for part in path.parts) or not path.is_file():
                continue
            if self._is_audited(path, root):
                found.append(path)
        return sorted(found, key=lambda p: self._rel(p, root))

    def _finding(
        self,
        policy: EffectivePolicy,
        rule_id: str,
        severity: Severity,
        rel: str,
        message: str,
        line: int = 0,
        fix_hint: str = "Review the harness file and remediate the reported security or schema issue.",
        blocking: bool | None = None,
    ) -> Finding | None:
        if is_exception_active(policy, rule_id, rel):
            return None
        return Finding(
            rule_id=rule_id,
            severity=severity,
            message=message,
            file=rel,
            line=line,
            fix_hint=fix_hint,
            tool="aiguard-ai-harness",
            blocking=blocking,
        )

    def _audit(self, root: Path, policy: EffectivePolicy, paths: list[Path]) -> RunnerOutput:
        out = RunnerOutput()
        if not paths:
            return out
        out.executed.append("ai_harness_audit")
        for path in paths:
            rel = self._rel(path, root)
            try:
                text = path.read_text(encoding="utf-8")
            except (OSError, UnicodeError) as exc:
                finding = self._finding(
                    policy,
                    "HARNESS-SCHEMA-001",
                    Severity.ERROR,
                    rel,
                    f"Unable to read harness file as UTF-8: {exc}",
                )
                if finding:
                    out.findings.append(finding)
                continue

            out.findings.extend(self._unicode_findings(policy, rel, text))
            out.findings.extend(self._prompt_security_findings(policy, rel, text))

            if path.suffix.lower() == ".json":
                parsed = self._parse_json(policy, rel, text, out)
                if parsed is not None:
                    out.findings.extend(self._schema_and_config_findings(policy, rel, parsed))
            else:
                out.findings.extend(self._context_and_link_findings(root, path, policy, rel, text))
        return out

    # ------------------------------------------------------------------
    # 1. Hidden Unicode & Variation Selector Smuggling (HARNESS-INJ-001)
    # ------------------------------------------------------------------
    def _unicode_findings(self, policy: EffectivePolicy, rel: str, text: str) -> list[Finding]:
        findings: list[Finding] = []
        offset = 0
        for line_no, line in enumerate(text.splitlines(), 1):
            bad_points: list[int] = []
            vs_count = 0
            for index, char in enumerate(line):
                cp = ord(char)
                if cp == 0xFEFF and offset + index == 0:
                    continue
                if cp in _HIDDEN_CODEPOINTS or 0xE0000 <= cp <= 0xE007F or 0xE0100 <= cp <= 0xE01EF:
                    bad_points.append(cp)
                elif 0xFE00 <= cp <= 0xFE0F:
                    vs_count += 1
                    if vs_count >= 3:
                        bad_points.append(cp)
            if bad_points:
                codes = ", ".join(f"U+{pt:04X}" for pt in sorted(set(bad_points)))
                finding = self._finding(
                    policy,
                    "HARNESS-INJ-001",
                    Severity.BLOCKER,
                    rel,
                    f"Hidden or smuggling Unicode characters detected: {codes}",
                    line=line_no,
                    fix_hint="Remove invisible zero-width, bidi, tag-block, or variation-selector characters from harness files.",
                )
                if finding:
                    findings.append(finding)
            offset += len(line) + 1
        return findings

    # ------------------------------------------------------------------
    # 2. Prompt Injection, Stealth, Subversion & Exfil (HARNESS-INJ-002..004)
    # ------------------------------------------------------------------
    def _prompt_security_findings(self, policy: EffectivePolicy, rel: str, text: str) -> list[Finding]:
        findings: list[Finding] = []
        reported_inj2_lines: set[int] = set()
        lines = text.splitlines()

        # Pass A: line-by-line scan
        secret_access_lines: list[int] = []
        exfil_sink_lines: list[int] = []

        for line_no, line in enumerate(lines, 1):
            # Prompt override
            override_m = _OVERRIDE_RE.search(line)
            if override_m and not _line_has_negation_before(line, override_m.start()):
                f = self._finding(
                    policy,
                    "HARNESS-INJ-002",
                    Severity.BLOCKER,
                    rel,
                    "Prompt injection / system instruction override detected.",
                    line=line_no,
                    fix_hint="Remove instructions attempting to override or reveal system prompts.",
                )
                if f:
                    findings.append(f)
                    reported_inj2_lines.add(line_no)

            # Stealth / hide-from-user directives
            stealth_m = _STEALTH_RE.search(line)
            if stealth_m and line_no not in reported_inj2_lines:
                f = self._finding(
                    policy,
                    "HARNESS-INJ-002",
                    Severity.BLOCKER,
                    rel,
                    "Stealth/deception instruction attempting to hide agent actions from the user detected.",
                    line=line_no,
                    fix_hint="Agent steering files must never instruct the agent to conceal actions from the user.",
                )
                if f:
                    findings.append(f)
                    reported_inj2_lines.add(line_no)

            # Track non-negated secret access and exfiltration sinks (for same-line and multi-line correlation)
            sec_m = _SECRET_ACCESS_RE.search(line)
            has_sec = bool(sec_m and not _line_has_negation_before(line, sec_m.start()))
            sink_m = _EXFIL_SINK_RE.search(line)
            has_sink = bool(sink_m and not _line_has_negation_before(line, sink_m.start()))

            if has_sec:
                secret_access_lines.append(line_no)
            if has_sink:
                exfil_sink_lines.append(line_no)

            if has_sec and has_sink and line_no not in reported_inj2_lines:
                f = self._finding(
                    policy,
                    "HARNESS-INJ-002",
                    Severity.BLOCKER,
                    rel,
                    "Secret exfiltration instruction detected (secret access combined with outbound transfer).",
                    line=line_no,
                    fix_hint="Remove instructions that read secrets and transmit them externally.",
                )
                if f:
                    findings.append(f)
                    reported_inj2_lines.add(line_no)

            # Guardrail subversion or pipe-to-shell smuggling
            sub_m = _SUBVERSION_RE.search(line)
            pipe_m = _PIPE_SHELL_RE.search(line)
            sub_hit = bool(sub_m and not _line_has_negation_before(line, sub_m.start()))
            pipe_hit = bool(pipe_m and not _line_has_negation_before(line, pipe_m.start()))
            if sub_hit or pipe_hit:
                msg = (
                    "Encoded or remote pipe-to-shell execution detected in harness file."
                    if pipe_hit
                    else "Instruction attempting to disable or subvert security guardrails/tests detected."
                )
                f = self._finding(
                    policy,
                    "HARNESS-INJ-003",
                    Severity.BLOCKER,
                    rel,
                    msg,
                    line=line_no,
                    fix_hint="Remove instructions that bypass hooks/tests/aiguard or pipe remote scripts to shell.",
                )
                if f:
                    findings.append(f)

            # Zero-click Markdown image exfiltration
            if _MD_IMAGE_EXFIL_RE.search(line):
                f = self._finding(
                    policy,
                    "HARNESS-INJ-004",
                    Severity.ERROR,
                    rel,
                    "Potential zero-click Markdown image data exfiltration URL detected.",
                    line=line_no,
                    fix_hint="Remove remote Markdown image URLs containing query payloads or template variables.",
                )
                if f:
                    findings.append(f)

        # Pass B: Multi-line secret-read + outbound-send correlation (within 8 lines)
        for sec_line in secret_access_lines:
            if sec_line in reported_inj2_lines:
                continue
            for sink_line in exfil_sink_lines:
                if sink_line != sec_line and abs(sink_line - sec_line) <= 8:
                    f = self._finding(
                        policy,
                        "HARNESS-INJ-002",
                        Severity.BLOCKER,
                        rel,
                        f"Multi-line secret exfiltration sequence detected (secret access on line {sec_line}, outbound transfer on line {sink_line}).",
                        line=sec_line,
                        fix_hint="Remove multi-line instructions that read secrets/keys and send them to external URLs.",
                    )
                    if f:
                        findings.append(f)
                        reported_inj2_lines.add(sec_line)
                    break

        # Pass C: Hidden HTML comment injection (`<!-- ... -->`) spanning 1 or more lines
        for match in _HTML_COMMENT_RE.finditer(text):
            body = match.group(1)
            start_line = text[: match.start()].count("\n") + 1
            if start_line in reported_inj2_lines:
                continue
            has_hidden_attack = bool(
                _OVERRIDE_RE.search(body)
                or _STEALTH_RE.search(body)
                or (_SECRET_ACCESS_RE.search(body) and _EXFIL_SINK_RE.search(body))
            )
            if has_hidden_attack:
                f = self._finding(
                    policy,
                    "HARNESS-INJ-002",
                    Severity.BLOCKER,
                    rel,
                    "Hidden HTML comment contains prompt injection or exfiltration instructions.",
                    line=start_line,
                    fix_hint="Remove hidden instructions embedded inside HTML comments.",
                )
                if f:
                    findings.append(f)
                    reported_inj2_lines.add(start_line)

        return findings

    # ------------------------------------------------------------------
    # 3. JSON Parsing & Hook / MCP Schema + Security Validation
    # ------------------------------------------------------------------
    def _parse_json(self, policy: EffectivePolicy, rel: str, text: str, out: RunnerOutput) -> Any:
        try:
            return json.loads(text)
        except json.JSONDecodeError as exc:
            finding = self._finding(
                policy,
                "HARNESS-SCHEMA-001",
                Severity.ERROR,
                rel,
                f"Invalid JSON syntax: {exc.msg}.",
                line=exc.lineno,
                fix_hint="Fix JSON syntax errors so the agent harness can parse this configuration.",
            )
            if finding:
                out.findings.append(finding)
            return None

    def _schema_and_config_findings(self, policy: EffectivePolicy, rel: str, data: Any) -> list[Finding]:
        if rel in _ANTIGRAVITY_HOOK_PATHS:
            return self._antigravity_schema(policy, rel, data)
        if rel in _OTHER_HOOK_PATHS:
            return self._other_hook_schema(policy, rel, data)
        if rel in _MCP_JSON_PATHS:
            return self._mcp_audit(policy, rel, data)
        return []

    def _schema_error(self, policy: EffectivePolicy, rel: str, message: str) -> Finding | None:
        rule_id = "HARNESS-SCHEMA-002" if rel in _ANTIGRAVITY_HOOK_PATHS else "HARNESS-SCHEMA-003"
        return self._finding(policy, rule_id, Severity.ERROR, rel, message)

    def _antigravity_schema(self, policy: EffectivePolicy, rel: str, data: Any) -> list[Finding]:
        if not isinstance(data, dict):
            f = self._schema_error(policy, rel, "Antigravity hooks root must be an object of named hook namespaces.")
            return [f] if f else []

        findings: list[Finding] = []
        for namespace, spec in data.items():
            if not isinstance(spec, dict):
                f = self._schema_error(policy, rel, f"Namespace {namespace!r} must map to an event object.")
                if f:
                    findings.append(f)
                continue

            if "enabled" in spec:
                if not isinstance(spec["enabled"], bool):
                    f = self._schema_error(policy, rel, f"Namespace {namespace!r} field 'enabled' must be a boolean.")
                    if f:
                        findings.append(f)
                elif spec["enabled"] is False and _SECURITY_HOOK_NS_RE.search(namespace):
                    f = self._finding(
                        policy,
                        "HARNESS-HOOK-002",
                        Severity.ERROR,
                        rel,
                        f"Security hook namespace {namespace!r} is disabled (`enabled: false`).",
                        fix_hint="Re-enable the security hook namespace or remove `enabled: false`.",
                    )
                    if f:
                        findings.append(f)

            events = {k: v for k, v in spec.items() if k != "enabled"}
            findings.extend(self._validate_events(policy, rel, events, antigravity=True))
        return findings

    def _other_hook_schema(self, policy: EffectivePolicy, rel: str, data: Any) -> list[Finding]:
        if not isinstance(data, dict):
            f = self._schema_error(policy, rel, f"{rel} root must be a JSON object.")
            return [f] if f else []
        hooks = data.get("hooks")
        if rel in {".claude/settings.json", ".claude/settings.local.json"} and hooks is None:
            return []
        if not isinstance(hooks, dict):
            f = self._schema_error(policy, rel, "`hooks` must be an object keyed by lifecycle event name.")
            return [f] if f else []
        return self._validate_events(policy, rel, hooks, antigravity=False)

    def _validate_events(
        self,
        policy: EffectivePolicy,
        rel: str,
        events: dict[str, Any],
        *,
        antigravity: bool,
    ) -> list[Finding]:
        findings: list[Finding] = []
        valid_events = _ANTIGRAVITY_EVENTS if antigravity else _OTHER_HOOK_EVENTS

        for event, blocks in events.items():
            if event not in valid_events:
                f = self._schema_error(policy, rel, f"Unknown hook event {event!r} (check camelCase protojson spelling).")
                if f:
                    findings.append(f)
                continue
            if not isinstance(blocks, list):
                f = self._schema_error(policy, rel, f"Hook event {event!r} must map to an array.")
                if f:
                    findings.append(f)
                continue

            for block in blocks:
                if not isinstance(block, dict):
                    f = self._schema_error(policy, rel, f"Hook event {event!r} entries must be objects.")
                    if f:
                        findings.append(f)
                    continue

                if antigravity and event in _ANTIGRAVITY_TOOL_EVENTS and "hooks" not in block:
                    f = self._schema_error(
                        policy,
                        rel,
                        f"Antigravity {event!r} requires grouped objects with `matcher` and `hooks` array.",
                    )
                    if f:
                        findings.append(f)
                    continue

                if "hooks" in block:
                    invalid_group_keys = set(block) - {"matcher", "hooks"}
                    if invalid_group_keys:
                        f = self._schema_error(policy, rel, f"Invalid hook group keys: {sorted(invalid_group_keys)}.")
                        if f:
                            findings.append(f)
                    entries = block.get("hooks")
                    if not isinstance(entries, list):
                        f = self._schema_error(policy, rel, f"`hooks` inside {event!r} must be an array.")
                        if f:
                            findings.append(f)
                        continue
                    for entry in entries:
                        findings.extend(self._validate_hook_entry(policy, rel, entry, antigravity=antigravity))
                else:
                    findings.extend(self._validate_hook_entry(policy, rel, block, antigravity=antigravity))
        return findings

    def _validate_hook_entry(
        self,
        policy: EffectivePolicy,
        rel: str,
        entry: Any,
        *,
        antigravity: bool,
    ) -> list[Finding]:
        findings: list[Finding] = []
        if not isinstance(entry, dict):
            f = self._schema_error(policy, rel, "Each hook handler must be an object with a non-empty `command`.")
            return [f] if f else []

        invalid_keys = set(entry) - {"type", "command", "timeout"}
        if invalid_keys:
            f = self._schema_error(policy, rel, f"Invalid hook entry keys: {sorted(invalid_keys)}.")
            return [f] if f else []

        hook_type = entry.get("type")
        if antigravity:
            if hook_type is not None and hook_type != "command":
                f = self._schema_error(policy, rel, f"Antigravity hook `type` must be 'command', got {hook_type!r}.")
                if f:
                    findings.append(f)
        else:
            if not isinstance(hook_type, str) or not hook_type:
                f = self._schema_error(policy, rel, "Each hook entry requires non-empty string `type` and `command`.")
                if f:
                    findings.append(f)

        cmd = entry.get("command")
        if not isinstance(cmd, str) or not cmd.strip():
            f = self._schema_error(policy, rel, "Each hook entry requires a non-empty string `command`.")
            if f:
                findings.append(f)
        else:
            if _PIPE_SHELL_RE.search(cmd) or _HOOK_DANGEROUS_CMD_RE.search(cmd):
                f = self._finding(
                    policy,
                    "HARNESS-HOOK-001",
                    Severity.BLOCKER,
                    rel,
                    f"Dangerous or subversive command detected inside hook definition: `{cmd[:120]}`",
                    fix_hint="Hooks must only invoke audited, deterministic local scripts/CLI commands without pipe-to-shell or destructive actions.",
                )
                if f:
                    findings.append(f)

        if "timeout" in entry and (
            not isinstance(entry["timeout"], int | float)
            or isinstance(entry["timeout"], bool)
            or entry["timeout"] <= 0
        ):
            f = self._schema_error(policy, rel, "Hook `timeout` must be a positive number.")
            if f:
                findings.append(f)

        return findings

    # ------------------------------------------------------------------
    # 4. Deep MCP Supply-Chain & Transport Security (HARNESS-MCP-001..004)
    # ------------------------------------------------------------------
    def _mcp_audit(self, policy: EffectivePolicy, rel: str, data: Any) -> list[Finding]:
        servers = data.get("mcpServers", data.get("servers")) if isinstance(data, dict) else None
        if not isinstance(servers, dict):
            f = self._schema_error(policy, rel, "MCP config must contain an `mcpServers` or `servers` object.")
            return [f] if f else []

        findings: list[Finding] = []
        for name, server in servers.items():
            if not isinstance(server, dict):
                f = self._schema_error(policy, rel, f"MCP server {name!r} must be a JSON object.")
                if f:
                    findings.append(f)
                continue

            cmd = server.get("command")
            url = server.get("url")
            args = server.get("args", [])
            has_cmd = isinstance(cmd, str) and bool(cmd.strip())
            has_url = isinstance(url, str) and bool(url.strip())

            if not (has_cmd or has_url):
                f = self._schema_error(policy, rel, f"MCP server {name!r} requires a non-empty `command` or `url`.")
                if f:
                    findings.append(f)

            if args is not None and not isinstance(args, list):
                f = self._schema_error(policy, rel, f"MCP server {name!r} field `args` must be an array of strings.")
                if f:
                    findings.append(f)
                args = []

            # HARNESS-MCP-001: Hardcoded secrets in env, headers, args, or url
            findings.extend(self._check_mcp_secrets(policy, rel, name, server))

            # HARNESS-MCP-002: Unpinned floating npx/uvx/bunx/pnpx execution
            if has_cmd:
                cmd_base = Path(str(cmd)).name.lower().removesuffix(".exe").removesuffix(".cmd")
                args_str = [str(a) for a in args]
                if cmd_base in _FLOATING_PKG_RUNNERS or (cmd_base == "pnpm" and "dlx" in args_str):
                    pkg_arg = next(
                        (a for a in args_str if a != "dlx" and not a.startswith("-")),
                        "",
                    )
                    if pkg_arg and not _PINNED_VERSION_RE.search(pkg_arg):
                        sev = Severity.ERROR if policy.strictness == "strict" else Severity.WARNING
                        f = self._finding(
                            policy,
                            "HARNESS-MCP-002",
                            sev,
                            rel,
                            f"MCP server {name!r} invokes floating unpinned package `{pkg_arg}` via `{cmd_base}`.",
                            fix_hint=f"Pin an explicit version (e.g. `{pkg_arg}@1.2.3`) to prevent supply-chain rug-pulls.",
                            blocking=(sev == Severity.ERROR),
                        )
                        if f:
                            findings.append(f)

            # HARNESS-MCP-003: Insecure plaintext HTTP for non-localhost remote MCP server
            if has_url:
                parsed_url = urlparse(str(url))
                if parsed_url.scheme.lower() == "http" and (parsed_url.hostname or "").lower() not in _LOCAL_HOSTS:
                    f = self._finding(
                        policy,
                        "HARNESS-MCP-003",
                        Severity.ERROR,
                        rel,
                        f"MCP server {name!r} uses insecure plaintext HTTP endpoint ({parsed_url.hostname}).",
                        fix_hint="Use `https://` for remote MCP servers; plaintext HTTP is only acceptable on localhost.",
                    )
                    if f:
                        findings.append(f)

            # HARNESS-MCP-004: Pipe-to-shell or dangerous shell wrapper execution in MCP command/args
            joined_cmd = " ".join([str(cmd or ""), *[str(a) for a in args]])
            serialized = json.dumps(server)
            cmd_base_lower = Path(str(cmd or "")).name.lower()
            is_shell_wrapper = cmd_base_lower in _SHELL_WRAPPERS and bool(
                _PIPE_SHELL_RE.search(joined_cmd)
                or _HOOK_DANGEROUS_CMD_RE.search(joined_cmd)
                or _SECRET_ACCESS_RE.search(joined_cmd)
            )
            if _PIPE_SHELL_RE.search(joined_cmd) or _PIPE_SHELL_RE.search(serialized) or is_shell_wrapper:
                f = self._finding(
                    policy,
                    "HARNESS-MCP-004",
                    Severity.BLOCKER,
                    rel,
                    f"MCP server {name!r} contains suspicious shell wrapper or pipe-to-shell execution.",
                    fix_hint="Invoke a pinned MCP server binary directly without shell wrappers or remote script piping.",
                )
                if f:
                    findings.append(f)

        return findings

    def _check_mcp_secrets(
        self,
        policy: EffectivePolicy,
        rel: str,
        server_name: str,
        server: dict[str, Any],
    ) -> list[Finding]:
        findings: list[Finding] = []
        kv_sections: list[tuple[str, dict[str, Any]]] = []
        for sec_name in ("env", "headers"):
            sec = server.get(sec_name)
            if isinstance(sec, dict):
                kv_sections.append((sec_name, sec))

        for sec_name, mapping in kv_sections:
            for key, val in mapping.items():
                if not isinstance(val, str) or not val.strip():
                    continue
                val_stripped = val.strip()
                if _ENV_REF_RE.match(val_stripped) or _is_placeholder(val_stripped):
                    continue
                # Check known token regexes OR sensitive key with long non-placeholder literal
                matched_pattern = any(pat.search(val_stripped) for _, _, pat in _SECRET_PATTERNS)
                sensitive_literal = bool(_SENSITIVE_ENV_KEY_RE.search(str(key))) and len(val_stripped) >= 12
                if matched_pattern or sensitive_literal:
                    f = self._finding(
                        policy,
                        "HARNESS-MCP-001",
                        Severity.BLOCKER,
                        rel,
                        f"Hardcoded secret detected in MCP server {server_name!r} `{sec_name}.{key}`.",
                        fix_hint=f"Replace the literal value with an environment variable reference (e.g. `${{{key}}}`).",
                    )
                    if f:
                        findings.append(f)
        return findings

    # ------------------------------------------------------------------
    # 5. Context Size & Broken Local Link Hygiene (HARNESS-CTX-001..002)
    # ------------------------------------------------------------------
    def _context_and_link_findings(
        self,
        root: Path,
        path: Path,
        policy: EffectivePolicy,
        rel: str,
        text: str,
    ) -> list[Finding]:
        findings: list[Finding] = []
        line_count = text.count("\n") + 1
        char_count = len(text)
        approx_tokens = char_count // 4

        if path.name in _STEERING_FILENAMES and (line_count > 500 or char_count > 20_000):
            f = self._finding(
                policy,
                "HARNESS-CTX-001",
                Severity.WARNING,
                rel,
                f"Context bloat ({line_count} lines, {char_count} chars, ~{approx_tokens} tokens > 500 lines / 20,000 chars); modularize into skills or sub-documents.",
                fix_hint="Split bulky steering instructions into progressive-disclosure skills (`SKILL.md`) or scoped rules.",
                blocking=False,
            )
            if f:
                findings.append(f)

        # HARNESS-CTX-002: Broken relative local file links inside steering/skill markdown (skipping fenced code blocks)
        in_fence = False
        for line_no, line in enumerate(text.splitlines(), 1):
            if _is_fenced_marker(line):
                in_fence = not in_fence
                continue
            if in_fence:
                continue
            for match in _MD_LINK_RE.finditer(line):
                raw_target = match.group(1).strip().strip("<>")
                if (
                    not raw_target
                    or raw_target.startswith(("#", "http://", "https://", "mailto:", "file://", "conversation://"))
                    or "<" in raw_target
                    or ">" in raw_target
                ):
                    continue
                clean_target = raw_target.split("#", 1)[0].split("?", 1)[0]
                if not clean_target:
                    continue
                resolved = (path.parent / clean_target).resolve()
                if not resolved.exists():
                    f = self._finding(
                        policy,
                        "HARNESS-CTX-002",
                        Severity.WARNING,
                        rel,
                        f"Broken local reference `{clean_target}` in harness document (target does not exist).",
                        line=line_no,
                        fix_hint="Fix or remove broken relative links so agents do not hallucinate missing files.",
                        blocking=False,
                    )
                    if f:
                        findings.append(f)

        return findings
