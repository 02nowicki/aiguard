"""Unified hook dispatcher supporting Antigravity, Codex CLI, and Claude Code."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from aiguard.guards.command_guard import check_command
from aiguard.guards.protected_paths import check_protected_path
from aiguard.models import EffectivePolicy, Finding
from aiguard.policy import load_effective_policy
from aiguard.runners.engine import run_tier0, run_tier1
from aiguard.state import LoopStateStore
from aiguard.telemetry.formatter import format_agent_payload
from aiguard.telemetry.logger import log_telemetry_event


def _extract_tool_info(agent: str, payload: dict[str, Any]) -> tuple[str, dict[str, Any]]:
    """Normalize tool name and args across Antigravity, Codex, and Claude Code payloads."""
    if agent == "antigravity":
        tc = payload.get("toolCall") or {}
        return str(tc.get("name", "")), tc.get("args") if isinstance(tc.get("args"), dict) else {}
    # Claude Code / Codex style
    name = str(payload.get("tool_name") or payload.get("toolName") or "")
    args = payload.get("tool_input") or payload.get("toolInput") or payload.get("args") or {}
    return name, args if isinstance(args, dict) else {}


def _extract_command(args: dict[str, Any]) -> str:
    for key in ("CommandLine", "command", "cmd"):
        if key in args and isinstance(args[key], str):
            return args[key]
    return ""


def _extract_target_path(args: dict[str, Any]) -> str:
    for key in ("Path", "path", "file_path", "filePath", "TargetFile", "target_file"):
        if key in args and isinstance(args[key], str):
            return args[key]
    return ""


def _extract_session_id(payload: dict[str, Any]) -> str:
    for key in ("conversationId", "session_id", "sessionId", "thread_id"):
        if payload.get(key):
            return str(payload[key])
    return "default"


def _resolve_project_root(payload: dict[str, Any], fallback_cwd: Path) -> Path:
    if isinstance(payload.get("cwd"), str) and payload["cwd"]:
        return Path(payload["cwd"]).resolve()
    ws = payload.get("workspacePaths")
    if isinstance(ws, list) and ws and isinstance(ws[0], str):
        return Path(ws[0]).resolve()
    return fallback_cwd.resolve()


def _format_pre_tool_response(
    agent: str,
    decision: str,
    reason: str,
) -> tuple[int, dict[str, Any]]:
    """Translate allow/deny/ask to exact agent protocol."""
    if agent == "antigravity":
        # Strict protojson camelCase, exit 0
        if decision == "allow":
            return 0, {"decision": "allow"}
        return 0, {"decision": decision, "reason": reason}

    if agent == "claude-code":
        if decision == "allow":
            return 0, {}
        return 0, {
            "hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "permissionDecision": decision,
                "permissionDecisionReason": reason,
            }
        }

    # codex
    if decision == "deny":
        return 2, {"decision": "deny", "reason": reason}
    if decision == "ask":
        return 0, {"decision": "ask", "reason": reason}
    return 0, {}


def _format_post_tool_response(
    agent: str,
    feedback_text: str,
) -> tuple[int, dict[str, Any]]:
    if not feedback_text:
        return 0, {}
    if agent == "antigravity":
        # Antigravity PostToolUse does NOT accept additionalContext;
        # findings are cached to LoopStateStore and injected on PostInvocation/Stop.
        return 0, {}
    if agent == "claude-code":
        return 0, {
            "hookSpecificOutput": {
                "hookEventName": "PostToolUse",
                "additionalContext": feedback_text,
            }
        }
    # codex
    return 0, {"additionalContext": feedback_text}


def _format_stop_response(
    agent: str,
    should_continue: bool,
    reason: str,
) -> tuple[int, dict[str, Any]]:
    if not should_continue:
        if agent == "antigravity":
            return 0, {"decision": "allow"}
        return 0, {}

    if agent == "antigravity":
        return 0, {"decision": "continue", "reason": reason}
    if agent == "claude-code":
        return 0, {"decision": "block", "reason": reason}
    # codex
    return 0, {"continue": False, "stopReason": reason}


def handle_hook(
    agent: str,
    event: str,
    raw_stdin: str,
    cwd: Path,
) -> tuple[int, str]:
    """Process a lifecycle hook payload from stdin and return (exit_code, stdout_json)."""
    try:
        payload = json.loads(raw_stdin) if raw_stdin.strip() else {}
        if not isinstance(payload, dict):
            payload = {}
    except json.JSONDecodeError:
        payload = {}

    project_root = _resolve_project_root(payload, cwd)
    policy: EffectivePolicy = load_effective_policy(project_root)
    session_id = _extract_session_id(payload)
    state_store = LoopStateStore(project_root)

    if event == "pre-tool":
        tool_name, args = _extract_tool_info(agent, payload)
        findings: list[Finding] = []
        decision = "allow"
        reason = ""

        target_path = _extract_target_path(args)
        if target_path:
            path_finding = check_protected_path(target_path, project_root, policy)
            if path_finding:
                findings.append(path_finding)
                decision = "deny"
                reason = f"[{path_finding.rule_id}] {path_finding.message}. {path_finding.fix_hint}"

        if decision == "allow":
            cmd_line = _extract_command(args)
            if cmd_line:
                cmd_decision = check_command(cmd_line, policy)
                if cmd_decision.decision != "allow" and cmd_decision.finding:
                    findings.append(cmd_decision.finding)
                    decision = cmd_decision.decision
                    reason = f"[{cmd_decision.finding.rule_id}] {cmd_decision.finding.message}. {cmd_decision.finding.fix_hint}"

        log_telemetry_event(
            project_root,
            policy,
            agent=agent,
            event="pre_tool",
            decision=decision,
            tier=0,
            findings=findings,
            meta={"tool": tool_name},
        )
        code, body = _format_pre_tool_response(agent, decision, reason)
        return code, json.dumps(body, ensure_ascii=False)

    if event == "post-tool":
        tool_name, args = _extract_tool_info(agent, payload)
        target_path = _extract_target_path(args)
        targets = (
            [Path(target_path) if Path(target_path).is_absolute() else (project_root / target_path)]
            if target_path
            else []
        )

        result = run_tier0(project_root, policy, targets)
        decision = "allow" if result.passed else "fail"
        log_telemetry_event(
            project_root,
            policy,
            agent=agent,
            event="post_tool",
            decision=decision,
            tier=0,
            duration_ms=result.duration_ms,
            findings=result.findings,
            meta={"tool": tool_name, "file": target_path},
        )

        feedback = ""
        if not result.passed:
            compact = format_agent_payload(result, redact=policy.redact_secrets)
            feedback = "AIGuard Tier 0 detected blocking issues:\n" + json.dumps(compact, ensure_ascii=False)
            if agent == "antigravity":
                state_store.cache_tier0_findings(session_id, result.blocking_findings)

        code, body = _format_post_tool_response(agent, feedback)
        return code, json.dumps(body, ensure_ascii=False)

    if event == "post-invocation" and agent == "antigravity":
        pending = state_store.pop_tier0_findings(session_id)
        if not pending:
            return 0, json.dumps({})
        msg = "AIGuard Tier 0 post-edit findings (fix before finishing):\n" + json.dumps(
            pending[:10], ensure_ascii=False
        )
        return 0, json.dumps(
            {
                "injectSteps": [{"systemMessage": {"systemMessage": msg}}],
                "terminationBehavior": "",
            },
            ensure_ascii=False,
        )

    if event == "stop":
        # Avoid blocking if user canceled or Antigravity already terminated on non-normal reason
        term_reason = str(payload.get("terminationReason", ""))
        if term_reason and term_reason not in {"NO_TOOL_CALL", ""}:
            return 0, json.dumps({"decision": "allow"} if agent == "antigravity" else {})

        result = run_tier1(project_root, policy)
        if result.passed:
            state_store.reset_session(session_id)
            log_telemetry_event(
                project_root,
                policy,
                agent=agent,
                event="stop",
                decision="allow",
                tier=1,
                duration_ms=result.duration_ms,
                findings=result.findings,
            )
            code, body = _format_stop_response(agent, should_continue=False, reason="")
            return code, json.dumps(body, ensure_ascii=False)

        loop_status = state_store.record_failure(session_id, result.blocking_findings, policy.max_repair_attempts)
        result.attempt = loop_status.attempt
        result.max_attempts = loop_status.max_attempts
        result.escalate = loop_status.escalate

        compact = format_agent_payload(result, redact=policy.redact_secrets)
        log_telemetry_event(
            project_root,
            policy,
            agent=agent,
            event="stop",
            decision="escalate" if loop_status.escalate else "continue",
            tier=1,
            duration_ms=result.duration_ms,
            attempt=loop_status.attempt,
            escalated=loop_status.escalate,
            findings=result.findings,
        )

        if loop_status.escalate and policy.escalate_on_limit:
            # Stop forcing automatic loops; let the agent terminate and present diagnostics to human.
            code, body = _format_stop_response(agent, should_continue=False, reason="")
            return code, json.dumps(body, ensure_ascii=False)

        reason = "AIGuard Tier 1 gate failed. Fix the blocking issues before completing:\n" + json.dumps(
            compact, ensure_ascii=False
        )
        code, body = _format_stop_response(agent, should_continue=True, reason=reason)
        return code, json.dumps(body, ensure_ascii=False)

    return 0, json.dumps({})
