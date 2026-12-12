"""Python Core stack runner (Ruff, basedpyright/pyright, pytest, import-linter, vulture)."""

from __future__ import annotations

import json
from pathlib import Path

from aiguard.models import EffectivePolicy, Finding, Severity
from aiguard.policy import is_exception_active
from aiguard.runners.base import RunnerOutput, StackMetadata, StackRunner, ToolSpec
from aiguard.runners.common import find_executable, run_cmd


def _parse_ruff_json(stdout: str, project_root: Path, policy: EffectivePolicy) -> list[Finding]:
    findings: list[Finding] = []
    if not stdout.strip():
        return findings
    try:
        items = json.loads(stdout)
    except json.JSONDecodeError:
        return findings
    if not isinstance(items, list):
        return findings

    for item in items:
        code = str(item.get("code") or "RUFF")
        rule_id = f"RUFF-{code}"
        raw_file = str(item.get("filename", ""))
        try:
            rel = Path(raw_file).resolve().relative_to(project_root.resolve()).as_posix()
        except (ValueError, OSError):
            rel = raw_file.replace("\\", "/")
        if is_exception_active(policy, rule_id, rel):
            continue
        loc = item.get("location") or {}
        line = int(loc.get("row", 0))
        fix_msg = ""
        if isinstance(item.get("fix"), dict):
            fix_msg = str(item["fix"].get("message", ""))
        findings.append(
            Finding(
                rule_id=rule_id,
                severity=Severity.ERROR,
                file=rel,
                line=line,
                message=str(item.get("message", "Ruff violation")),
                fix_hint=fix_msg or "Run `ruff check --fix` or resolve the lint violation.",
                tool="ruff",
            )
        )
    return findings


def _parse_pyright_json(stdout: str, project_root: Path, policy: EffectivePolicy) -> list[Finding]:
    findings: list[Finding] = []
    if not stdout.strip():
        return findings
    try:
        data = json.loads(stdout)
    except json.JSONDecodeError:
        return findings
    diags = data.get("generalDiagnostics", []) if isinstance(data, dict) else []
    for diag in diags:
        sev_str = str(diag.get("severity", "error")).lower()
        sev = Severity.ERROR if sev_str == "error" else Severity.WARNING
        rule_name = str(diag.get("rule") or "typeCheck")
        rule_id = f"PYRIGHT-{rule_name}"
        raw_file = str(diag.get("file", ""))
        try:
            rel = Path(raw_file).resolve().relative_to(project_root.resolve()).as_posix()
        except (ValueError, OSError):
            rel = raw_file.replace("\\", "/")
        if is_exception_active(policy, rule_id, rel):
            continue
        rng = diag.get("range", {}).get("start", {})
        line = int(rng.get("line", 0)) + 1
        findings.append(
            Finding(
                rule_id=rule_id,
                severity=sev,
                file=rel,
                line=line,
                message=str(diag.get("message", "Type error")),
                fix_hint="Fix the type mismatch or add accurate type annotations.",
                tool="pyright",
            )
        )
    return findings


class PythonStackRunner(StackRunner):
    metadata = StackMetadata(
        name="python",
        display_name="Python Core",
        description="Static analysis, formatting, typing, unit tests, dead code, and module boundaries",
        languages=("Python",),
        file_extensions=(".py", ".pyi"),
        marker_files=("pyproject.toml", "requirements.txt", "setup.py", "Pipfile"),
        tools=(
            ToolSpec("ruff", ("ruff", "--version"), "Fast lint & formatting (Tier 0/1)", required=True),
            ToolSpec("pytest", ("pytest", "--version"), "Unit & integration tests (Tier 1/2)", required=True),
            ToolSpec(
                "basedpyright",
                ("basedpyright", "--version"),
                "Static type checker (Tier 1/2)",
                aliases=("pyright",),
            ),
            ToolSpec("lint-imports", ("lint-imports", "--version"), "Module layer boundaries (Tier 1/2)"),
            ToolSpec("vulture", ("vulture", "--version"), "Dead code detection (Tier 2)"),
        ),
        tier0_summary="ruff check, ruff format --check",
        tier1_summary="ruff, basedpyright/pyright, pytest, import-linter",
        tier2_summary="full ruff, pyright, pytest, import-linter, vulture",
    )

    def run_tier0(
        self,
        project_root: Path,
        policy: EffectivePolicy,
        target_files: list[Path],
    ) -> RunnerOutput:
        out = RunnerOutput()
        py_files = [f for f in target_files if f.is_file() and f.suffix == ".py"]
        if not py_files:
            return out
        timeout_sec = max(1.0, policy.tier0_timeout_ms / 1000.0 + 2.0)

        if "ruff_fast" in policy.tier0_checks:
            res = run_cmd(
                ["ruff", "check", "--output-format", "json", *[str(f) for f in py_files]],
                cwd=project_root,
                timeout_sec=timeout_sec,
            )
            if res.available:
                out.executed.append("ruff_fast")
                out.findings.extend(_parse_ruff_json(res.stdout, project_root, policy))
            else:
                out.skipped.append("ruff_fast (ruff not installed)")

        if "ruff_format" in policy.tier0_checks:
            res = run_cmd(
                ["ruff", "format", "--check", *[str(f) for f in py_files]],
                cwd=project_root,
                timeout_sec=timeout_sec,
            )
            if res.available:
                out.executed.append("ruff_format")
                if res.returncode != 0:
                    for fpath in py_files:
                        try:
                            rel = fpath.resolve().relative_to(project_root.resolve()).as_posix()
                        except ValueError:
                            rel = fpath.as_posix()
                        out.findings.append(
                            Finding(
                                rule_id="RUFF-FORMAT",
                                severity=Severity.WARNING,
                                file=rel,
                                line=1,
                                message="File is not formatted according to Ruff formatter",
                                fix_hint=f"Run `ruff format {rel}`.",
                                tool="ruff-format",
                                blocking=False,
                            )
                        )
            else:
                out.skipped.append("ruff_format (ruff not installed)")

        return out

    def run_tier1(
        self,
        project_root: Path,
        policy: EffectivePolicy,
        changed_files: list[Path],
    ) -> RunnerOutput:
        out = RunnerOutput()
        timeout_sec = float(policy.tier1_timeout_sec)

        if "ruff" in policy.tier1_checks or "ruff_fast" in policy.tier0_checks:
            py_targets = [str(f) for f in changed_files if f.suffix == ".py"] or ["."]
            res = run_cmd(
                ["ruff", "check", "--output-format", "json", *py_targets],
                cwd=project_root,
                timeout_sec=timeout_sec,
            )
            if res.available:
                out.executed.append("ruff")
                out.findings.extend(_parse_ruff_json(res.stdout, project_root, policy))
            else:
                out.skipped.append("ruff (not installed)")

        if "type_check" in policy.tier1_checks:
            tc_bin = find_executable(["basedpyright", "pyright"])
            if tc_bin:
                res = run_cmd([tc_bin, "--outputjson"], cwd=project_root, timeout_sec=timeout_sec)
                out.executed.append("type_check")
                out.findings.extend(_parse_pyright_json(res.stdout, project_root, policy))
            else:
                out.skipped.append("type_check (basedpyright/pyright not installed)")

        if "affected_unit_tests" in policy.tier1_checks and (
            (project_root / "tests").is_dir() or list(project_root.glob("test_*.py"))
        ):
            res = run_cmd(["pytest", "-q", "--tb=short"], cwd=project_root, timeout_sec=timeout_sec)
            if res.available:
                out.executed.append("pytest")
                if res.returncode != 0:
                    tail = "\n".join(res.stdout.splitlines()[-15:])
                    out.findings.append(
                        Finding(
                            rule_id="TEST-PYTEST-001",
                            severity=Severity.ERROR,
                            file="tests",
                            line=0,
                            message=f"pytest failed (exit {res.returncode}): {tail[:400]}",
                            fix_hint="Run `pytest -vv` to inspect and fix failing tests.",
                            tool="pytest",
                        )
                    )
            else:
                out.skipped.append("pytest (not installed)")

        if "architecture" in policy.tier1_checks:
            if find_executable(["lint-imports"]):
                res = run_cmd(["lint-imports"], cwd=project_root, timeout_sec=timeout_sec)
                out.executed.append("import-linter")
                if res.returncode != 0:
                    out.findings.append(
                        Finding(
                            rule_id="ARCH-IMPORT-001",
                            severity=Severity.ERROR,
                            file="",
                            line=0,
                            message=f"Architecture boundary violation detected by import-linter: {res.stdout[:300]}",
                            fix_hint="Respect module layer boundaries declared in your import-linter contract.",
                            tool="import-linter",
                        )
                    )
            else:
                out.skipped.append("architecture (import-linter not installed)")

        return out

    def run_tier2(
        self,
        project_root: Path,
        policy: EffectivePolicy,
        changed_files: list[Path],
    ) -> RunnerOutput:
        out = RunnerOutput()
        if find_executable(["vulture"]):
            res = run_cmd(["vulture", ".", "--min-confidence", "80"], cwd=project_root, timeout_sec=60.0)
            out.executed.append("vulture")
            if res.returncode != 0 and res.stdout.strip():
                out.findings.append(
                    Finding(
                        rule_id="PY-DEADCODE-001",
                        severity=Severity.WARNING,
                        file="",
                        line=0,
                        message=f"Potential dead code detected by vulture: {res.stdout.strip()[:300]}",
                        fix_hint="Remove unused functions/variables left behind by refactoring.",
                        tool="vulture",
                        blocking=False,
                    )
                )
        else:
            out.skipped.append("vulture (not installed)")
        return out
