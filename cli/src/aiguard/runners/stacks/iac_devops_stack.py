"""IaC, GitHub Actions, and DevOps security stack checks."""

from __future__ import annotations

import json
import re
from fnmatch import fnmatchcase
from pathlib import Path

from aiguard.models import EffectivePolicy, Finding, Severity
from aiguard.policy import is_exception_active
from aiguard.runners.base import RunnerOutput, StackMetadata, StackRunner, ToolSpec
from aiguard.runners.common import find_executable, run_cmd

_YAML_SUFFIXES = {".yml", ".yaml"}
_UNTRUSTED = (
    "github.event.issue.title",
    "github.event.issue.body",
    "github.event.pull_request.title",
    "github.event.pull_request.body",
    "github.event.pull_request.head.ref",
    "github.event.pull_request.head.label",
    "github.event.comment.body",
    "github.event.review.body",
    "github.event.review_comment.body",
    "github.event.discussion.title",
    "github.event.discussion.body",
    "github.event.head_commit.message",
    "github.event.head_commit.author.email",
    "github.event.head_commit.author.name",
    "github.head_ref",
    "github.event.workflow_run.head_branch",
    "github.event.workflow_run.head_commit.message",
)
_EXPRESSION = re.compile(r"\$\{\{\s*([^}]+?)\s*\}\}")
_YAMLLINT = re.compile(r"^(.*):(\d+):(\d+): \[(error|warning)\] (.*)$")
_USES_ACTION_RE = re.compile(r"^\s*(?:-\s*)?uses\s*:\s*['\"]?([A-Za-z0-9_.-]+/[A-Za-z0-9_./-]+)@([^\s#'\"]+)['\"]?")
_MUTABLE_ACTION_REFS = frozenset({"main", "master", "head", "dev", "develop", "latest"})
_PR_TARGET_TRIGGER_RE = re.compile(r"(?m)^(?:\s*on\s*:\s*(?:\[[^\]]*\b)?pull_request_target\b|\s+pull_request_target\s*:|\s*-\s*pull_request_target\b)")
_UNTRUSTED_CHECKOUT_REF_RE = re.compile(
    r"^\s*ref\s*:\s*['\"]?\$\{\{\s*(?:github\.event\.pull_request\.head\.(?:sha|ref)|github\.head_ref)\s*\}\}['\"]?"
)


def _relative(root: Path, path: str | Path) -> str:
    candidate = Path(path)
    if not candidate.is_absolute():
        candidate = root / candidate
    try:
        return candidate.resolve().relative_to(root.resolve()).as_posix()
    except ValueError:
        return candidate.as_posix()


def _is_untrusted(expression: str) -> bool:
    normalized = expression.strip()
    if any(normalized == item or normalized.startswith(item) for item in _UNTRUSTED):
        return True
    return bool(
        re.fullmatch(r"github\.event\.pages\.[^.]+\.page_name", normalized)
        or re.fullmatch(r"github\.event\.commits\.[^.]+\.message", normalized)
        or re.fullmatch(r"github\.event\.commits\.[^.]+\.author\.(?:email|name)", normalized)
    )


def _exception_active(policy: EffectivePolicy, rule_id: str, rel: str) -> bool:
    """Apply the shared exception matcher, preserving leading-dot paths such as .github."""
    if is_exception_active(policy, rule_id, rel):
        return True
    return any(
        exc.rule_id in (rule_id, "*") and fnmatchcase(rel, exc.path)
        for exc in policy.exceptions
    )


def _workflow_files(root: Path) -> list[Path]:
    workflow_dir = root / ".github" / "workflows"
    if not workflow_dir.is_dir():
        return []
    return sorted(path for path in workflow_dir.iterdir() if path.is_file() and path.suffix.lower() in _YAML_SUFFIXES)


class IacDevopsStackRunner(StackRunner):
    metadata = StackMetadata(
        name="iac-devops",
        display_name="IaC, GitHub Actions & DevOps",
        description="GitHub Actions security with actionlint and script-injection guards, yamllint, tflint for Terraform/OpenTofu, and trivy config.",
        languages=("YAML", "HCL/Terraform", "GitHub Actions"),
        file_extensions=(".yml", ".yaml", ".tf", ".tfvars"),
        marker_files=(".github/workflows", "*.tf", ".tflint.hcl", ".yamllint", ".yamllint.yml"),
        tools=(
            ToolSpec("actionlint", ("actionlint", "-version"), "GitHub Actions workflow linter & security checker (Tier 0/1)"),
            ToolSpec("yamllint", ("yamllint", "--version"), "YAML syntax and style linter (Tier 0/1)"),
            ToolSpec("tflint", ("tflint", "--version"), "Terraform / OpenTofu static analyzer (Tier 1/2)"),
            ToolSpec("trivy", ("trivy", "--version"), "IaC misconfiguration scanner via `trivy config` (Tier 2)"),
        ),
        tier0_summary="GHA script-injection guard, actionlint, yamllint",
        tier1_summary="GHA security, actionlint, yamllint, tflint",
        tier2_summary="GHA security, actionlint, yamllint, tflint, trivy config",
    )

    def detect(self, project_root: Path) -> bool:
        if _workflow_files(project_root):
            return True
        if any((project_root / name).exists() for name in (".tflint.hcl", ".yamllint", ".yamllint.yml")):
            return True
        for directory in (project_root, project_root / "infra", project_root / "terraform"):
            if directory.is_dir() and any(path.is_file() and path.suffix == ".tf" for path in directory.iterdir()):
                return True
        return False

    def _guard_workflows(self, root: Path, policy: EffectivePolicy, files: list[Path]) -> RunnerOutput:
        out = RunnerOutput()
        if files:
            out.executed.append("iac_gha_guard")
        fix_hint = "Pass untrusted event fields through an env: variable and quote \"$ENV_VAR\" in shell scripts instead of interpolating ${{ ... }} directly inside run:."
        for workflow in files:
            if workflow.suffix.lower() not in _YAML_SUFFIXES or not workflow.is_file():
                continue
            rel = _relative(root, workflow)
            raw_text = workflow.read_text(encoding="utf-8")
            lines = raw_text.splitlines()
            uses_pr_target = bool(_PR_TARGET_TRIGGER_RE.search(raw_text))
            for index, line in enumerate(lines):
                run_match = re.match(r"^(\s*)(?:-\s*)?run\s*:\s?(.*)$", line)
                if run_match:
                    run_indent = len(run_match.group(1))
                    command_lines = [run_match.group(2)]
                    if not run_match.group(2).strip() or run_match.group(2).strip() in {"|", ">", "|-", ">-", "|+", ">+"}:
                        command_lines = []
                        for following in lines[index + 1 :]:
                            if following.strip() and len(following) - len(following.lstrip()) <= run_indent:
                                break
                            command_lines.append(following)
                    for offset, command in enumerate(command_lines):
                        for match in _EXPRESSION.finditer(command):
                            if _is_untrusted(match.group(1)) and not _exception_active(policy, "IAC-GHA-001", rel):
                                out.findings.append(
                                    Finding(
                                        rule_id="IAC-GHA-001",
                                        severity=Severity.BLOCKER,
                                        file=rel,
                                        line=index + offset + 1,
                                        message=f"Untrusted GitHub event field interpolated in a run command: {match.group(1).strip()}",
                                        fix_hint=fix_hint,
                                        tool="aiguard",
                                    )
                                )
                if re.match(r"^\s*permissions\s*:\s*write-all\s*$", line, re.IGNORECASE) and not _exception_active(policy, "IAC-GHA-002", rel):
                    out.findings.append(Finding(rule_id="IAC-GHA-002", severity=Severity.WARNING, blocking=False, file=rel, line=index + 1, message="Workflow grants write-all permissions.", fix_hint="Declare only the minimum required GitHub token permissions.", tool="aiguard"))

                uses_match = _USES_ACTION_RE.match(line)
                if uses_match and uses_match.group(2).lower() in _MUTABLE_ACTION_REFS and not _exception_active(policy, "IAC-GHA-003", rel):
                    action_ref = f"{uses_match.group(1)}@{uses_match.group(2)}"
                    out.findings.append(
                        Finding(
                            rule_id="IAC-GHA-003",
                            severity=Severity.ERROR,
                            file=rel,
                            line=index + 1,
                            message=f"GitHub Action pinned to mutable branch/tag '{action_ref}'.",
                            fix_hint="Pin third-party actions to a version tag (e.g. `@v7`) or immutable commit SHA.",
                            tool="aiguard",
                        )
                    )

                if uses_pr_target and _UNTRUSTED_CHECKOUT_REF_RE.match(line) and not _exception_active(policy, "IAC-GHA-004", rel):
                    out.findings.append(
                        Finding(
                            rule_id="IAC-GHA-004",
                            severity=Severity.BLOCKER,
                            file=rel,
                            line=index + 1,
                            message="Dangerous `pull_request_target` workflow checks out untrusted PR head code (pwn-request risk).",
                            fix_hint="Use `pull_request` instead of `pull_request_target`, or avoid checking out untrusted PR head code with privileged tokens.",
                            tool="aiguard",
                        )
                    )
        return out

    def _run_actionlint(self, root: Path, policy: EffectivePolicy, files: list[Path], out: RunnerOutput, timeout: float) -> None:
        if not files:
            return
        if not find_executable(["actionlint"]):
            out.skipped.append("actionlint (not installed)")
            return
        result = run_cmd(["actionlint", "-format", "{{json .}}", *[str(f) for f in files]], cwd=root, timeout_sec=timeout)
        out.executed.append("actionlint")
        if result.returncode == 0:
            return
        try:
            issues = json.loads(result.stdout)
        except json.JSONDecodeError:
            issues = []
        if isinstance(issues, list):
            for issue in issues:
                if not isinstance(issue, dict):
                    continue
                rel = _relative(root, str(issue.get("filepath", "")))
                if not _exception_active(policy, "IAC-ACTIONLINT-001", rel):
                    out.findings.append(Finding(rule_id="IAC-ACTIONLINT-001", severity=Severity.ERROR, file=rel, line=int(issue.get("line", 0)), message=f"{issue.get('kind', 'actionlint')}: {issue.get('message', 'workflow issue')}", fix_hint="Fix the actionlint workflow finding.", tool="actionlint"))
        elif not all(_exception_active(policy, "IAC-ACTIONLINT-001", _relative(root, f)) for f in files):
            out.findings.append(Finding(rule_id="IAC-ACTIONLINT-001", severity=Severity.ERROR, file=_relative(root, files[0]), line=0, message=f"actionlint failed: {(result.stdout or result.stderr).strip()[:350]}", fix_hint="Fix actionlint errors in the workflow.", tool="actionlint"))

    def _run_yamllint(self, root: Path, policy: EffectivePolicy, files: list[Path], out: RunnerOutput, timeout: float) -> None:
        if not files:
            return
        if not find_executable(["yamllint"]):
            out.skipped.append("yamllint (not installed)")
            return
        result = run_cmd(["yamllint", "-f", "parsable", *[str(f) for f in files]], cwd=root, timeout_sec=timeout)
        out.executed.append("yamllint")
        for line in (result.stdout or result.stderr).splitlines():
            match = _YAMLLINT.match(line)
            if not match:
                continue
            rel = _relative(root, match.group(1))
            if _exception_active(policy, "IAC-YAMLLINT-001", rel):
                continue
            warning = match.group(4) == "warning"
            out.findings.append(Finding(rule_id="IAC-YAMLLINT-001", severity=Severity.WARNING if warning else Severity.ERROR, blocking=False if warning else None, file=rel, line=int(match.group(2)), message=match.group(5), fix_hint="Fix the yamllint finding.", tool="yamllint"))

    def _run_tflint(self, root: Path, policy: EffectivePolicy, changed: list[Path], out: RunnerOutput, timeout: float) -> None:
        directories = {f.parent for f in changed if f.suffix == ".tf" and f.is_file()}
        if not directories:
            directories = {f.parent for f in root.rglob("*.tf") if all(part not in {".terraform", ".git", ".venv"} for part in f.parts)}
        if not directories:
            return
        if not find_executable(["tflint"]):
            out.skipped.append("tflint (not installed)")
            return
        for directory in sorted(directories):
            result = run_cmd(["tflint", "--format", "json"], cwd=directory, timeout_sec=timeout)
            out.executed.append("tflint")
            try:
                issues = json.loads(result.stdout).get("issues", [])
            except (json.JSONDecodeError, AttributeError):
                issues = []
            for issue in issues if isinstance(issues, list) else []:
                if not isinstance(issue, dict):
                    continue
                rel = _relative(root, directory / str(issue.get("range", {}).get("filename", "")))
                if _exception_active(policy, "IAC-TFLINT-001", rel):
                    continue
                warning = str(issue.get("severity", "error")).lower() in {"warning", "notice"}
                out.findings.append(Finding(rule_id="IAC-TFLINT-001", severity=Severity.WARNING if warning else Severity.ERROR, blocking=False if warning else None, file=rel, line=int(issue.get("range", {}).get("start", {}).get("line", 0)), message=str(issue.get("message", "tflint issue")), fix_hint="Fix the tflint finding.", tool="tflint"))

    def _run_trivy(self, root: Path, policy: EffectivePolicy, out: RunnerOutput, timeout: float) -> None:
        if not find_executable(["trivy"]):
            out.skipped.append("trivy (not installed)")
            return
        result = run_cmd(["trivy", "config", "--format", "json", "--severity", "HIGH,CRITICAL", "--exit-code", "1", "."], cwd=root, timeout_sec=timeout)
        out.executed.append("trivy")
        try:
            results = json.loads(result.stdout).get("Results", [])
        except (json.JSONDecodeError, AttributeError):
            results = []
        if isinstance(results, list):
            for item in results:
                target = str(item.get("Target", ""))
                for misconfig in item.get("Misconfigurations", []):
                    rel = _relative(root, target)
                    if _exception_active(policy, "IAC-TRIVY-001", rel):
                        continue
                    metadata = misconfig.get("CauseMetadata", {})
                    line = int(metadata.get("StartLine", 0))
                    out.findings.append(Finding(rule_id="IAC-TRIVY-001", severity=Severity.ERROR, file=rel, line=line, message=f"{misconfig.get('ID', 'Trivy')}: {misconfig.get('Title', 'IaC misconfiguration')} (Target: {target})", fix_hint=str(misconfig.get("Resolution", "Fix the Trivy misconfiguration.")), tool="trivy"))
        elif result.returncode != 0:
            out.findings.append(Finding(rule_id="IAC-TRIVY-001", severity=Severity.ERROR, file="", message=f"trivy config failed: {(result.stdout or result.stderr).strip()[:350]}", fix_hint="Run `trivy config .` and resolve the high/critical findings.", tool="trivy"))

    def run_tier0(self, project_root: Path, policy: EffectivePolicy, target_files: list[Path]) -> RunnerOutput:
        yaml_files = [f for f in target_files if f.is_file() and f.suffix.lower() in _YAML_SUFFIXES]
        workflow_files = [f for f in yaml_files if ".github" in f.parts and "workflows" in f.parts]
        out = self._guard_workflows(project_root, policy, workflow_files)
        timeout = max(1.5, policy.tier0_timeout_ms / 1000 + 2)
        self._run_actionlint(project_root, policy, workflow_files, out, timeout)
        self._run_yamllint(project_root, policy, yaml_files, out, timeout)
        return out

    def _changed_or_all(self, root: Path, changed: list[Path], suffixes: set[str]) -> list[Path]:
        selected = [f for f in changed if f.is_file() and f.suffix.lower() in suffixes]
        return selected or [f for f in root.rglob("*") if f.is_file() and f.suffix.lower() in suffixes and all(part not in {".git", ".venv", ".terraform"} for part in f.parts)]

    def run_tier1(self, project_root: Path, policy: EffectivePolicy, changed_files: list[Path]) -> RunnerOutput:
        out = self._guard_workflows(project_root, policy, _workflow_files(project_root))
        timeout = float(policy.tier1_timeout_sec)
        yaml_files = self._changed_or_all(project_root, changed_files, _YAML_SUFFIXES)
        self._run_actionlint(project_root, policy, [f for f in yaml_files if ".github" in f.parts and "workflows" in f.parts], out, timeout)
        self._run_yamllint(project_root, policy, yaml_files, out, timeout)
        self._run_tflint(project_root, policy, changed_files, out, timeout)
        return out

    def run_tier2(self, project_root: Path, policy: EffectivePolicy, changed_files: list[Path]) -> RunnerOutput:
        out = self.run_tier1(project_root, policy, changed_files)
        self._run_trivy(project_root, policy, out, 180.0)
        return out
