from __future__ import annotations

import json
from pathlib import Path

import pytest

from aiguard.models import EffectivePolicy, PolicyException, Severity
from aiguard.runners.common import CmdOutput
from aiguard.runners.stacks.iac_devops_stack import IacDevopsStackRunner


def _policy(*exceptions: PolicyException) -> EffectivePolicy:
    return EffectivePolicy(exceptions=list(exceptions))


def _workflow(root: Path, text: str, name: str = "ci.yml") -> Path:
    path = root / ".github" / "workflows" / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


def test_metadata_and_detection(tmp_path: Path) -> None:
    runner = IacDevopsStackRunner()
    assert runner.metadata.name == "iac-devops"
    assert runner.metadata.languages == ("YAML", "HCL/Terraform", "GitHub Actions")
    assert not runner.detect(tmp_path)

    _workflow(tmp_path, "name: CI\non: push\njobs: {}\n")
    assert runner.detect(tmp_path)

    terraform = tmp_path / "terraform"
    terraform.mkdir()
    (terraform / "main.tf").write_text("resource \"x\" \"y\" {}\n", encoding="utf-8")
    assert runner.detect(terraform.parent)


def test_script_injection_guard_and_safe_env(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr("aiguard.runners.stacks.iac_devops_stack.find_executable", lambda names: None)
    workflow = _workflow(
        tmp_path,
        """name: CI
on: pull_request
jobs:
  test:
    runs-on: ubuntu-latest
    env:
      TITLE: ${{ github.event.pull_request.title }}
    steps:
      - run: echo "${{ github.event.pull_request.title }}"
      - run: echo "${{ github.sha }}" "${{ github.base_ref }}"
      - run: echo "${{ github.event.pages.foo.url }}"
      - run: |
          printf '%s\\n' "$TITLE"
          echo "${{ github.event.comment.body }}"
      - run: echo "${{ github.event.issue.body }}"
    permissions: write-all
""",
    )
    findings = IacDevopsStackRunner().run_tier0(tmp_path, _policy(), [workflow]).findings
    injection = [f for f in findings if f.rule_id == "IAC-GHA-001"]
    assert len(injection) == 3
    assert all(f.severity == Severity.BLOCKER for f in injection)
    assert all("env" in f.fix_hint for f in injection)
    assert any(f.rule_id == "IAC-GHA-002" and not f.blocking for f in findings)


def test_guard_exception_and_non_workflow_yaml(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr("aiguard.runners.stacks.iac_devops_stack.find_executable", lambda names: None)
    workflow = _workflow(tmp_path, 'jobs:\n  x:\n    steps:\n      - run: echo "${{ github.head_ref }}"\n')
    policy = _policy(PolicyException("IAC-GHA-001", ".github/workflows/ci.yml", "test", "safe"))
    result = IacDevopsStackRunner().run_tier0(tmp_path, policy, [workflow])
    assert not result.findings


def test_actionlint_and_yamllint_parsers(monkeypatch, tmp_path: Path) -> None:
    workflow = _workflow(tmp_path, "jobs: {}\n")
    yaml_file = tmp_path / "config.yaml"
    yaml_file.write_text("bad: [\n", encoding="utf-8")
    calls: list[list[str]] = []

    def fake_find(names: list[str]) -> str:
        return names[0]

    def fake_run(args: list[str], cwd: Path, timeout_sec: float = 30.0) -> CmdOutput:
        calls.append(args)
        if args[0] == "actionlint":
            data = [{"filepath": str(workflow), "line": 4, "message": "bad action", "kind": "syntax"}]
            return CmdOutput(True, 1, json.dumps(data), "")
        return CmdOutput(True, 1, f"{yaml_file}:2:4: [warning] style issue\n", "")

    monkeypatch.setattr("aiguard.runners.stacks.iac_devops_stack.find_executable", fake_find)
    monkeypatch.setattr("aiguard.runners.stacks.iac_devops_stack.run_cmd", fake_run)
    result = IacDevopsStackRunner().run_tier0(tmp_path, _policy(), [workflow, yaml_file])
    assert {f.rule_id for f in result.findings} == {"IAC-ACTIONLINT-001", "IAC-YAMLLINT-001"}
    assert any(f.severity == Severity.WARNING and not f.blocking for f in result.findings)
    assert calls[0][:2] == ["actionlint", "-format"]


def test_tflint_and_trivy_json_parsers(monkeypatch, tmp_path: Path) -> None:
    tf_dir = tmp_path / "infra"
    tf_dir.mkdir()
    tf_file = tf_dir / "main.tf"
    tf_file.write_text("resource \"x\" \"y\" {}\n", encoding="utf-8")
    calls: list[list[str]] = []

    monkeypatch.setattr("aiguard.runners.stacks.iac_devops_stack.find_executable", lambda names: names[0])

    def fake_run(args: list[str], cwd: Path, timeout_sec: float = 30.0) -> CmdOutput:
        calls.append(args)
        if args[0] == "tflint":
            return CmdOutput(True, 1, json.dumps({"issues": [{"rule": "x", "message": "bad", "severity": "warning", "range": {"filename": "main.tf", "start": {"line": 2}}}]}), "")
        return CmdOutput(True, 1, json.dumps({"Results": [{"Target": "main.tf", "Misconfigurations": [{"ID": "AVD-X", "Title": "bad config", "Resolution": "fix it", "CauseMetadata": {"StartLine": 3}}]}]}), "")

    monkeypatch.setattr("aiguard.runners.stacks.iac_devops_stack.run_cmd", fake_run)
    result = IacDevopsStackRunner().run_tier2(tmp_path, _policy(), [tf_file])
    assert {f.rule_id for f in result.findings} == {"IAC-TFLINT-001", "IAC-TRIVY-001"}
    assert any(f.severity == Severity.WARNING for f in result.findings)
    assert any(f.fix_hint == "fix it" for f in result.findings)
    assert any(call[0] == "trivy" and "config" in call for call in calls)


def test_missing_tools_are_skipped(tmp_path: Path, monkeypatch) -> None:
    workflow = _workflow(tmp_path, "jobs: {}\n")
    monkeypatch.setattr("aiguard.runners.stacks.iac_devops_stack.find_executable", lambda names: None)
    result = IacDevopsStackRunner().run_tier2(tmp_path, _policy(), [workflow])
    assert not result.findings
    assert any("actionlint" in item for item in result.skipped)
    assert any("trivy" in item for item in result.skipped)


def test_mutable_action_refs_and_pwn_request_detection(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr("aiguard.runners.stacks.iac_devops_stack.find_executable", lambda names: None)
    bad_wf = _workflow(
        tmp_path,
        """name: Unsafe PR Target
on:
  pull_request_target:
    types: [opened]
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
        with:
          ref: ${{ github.event.pull_request.head.sha }}
      - uses: some-org/risky-action@main
""",
        name="unsafe.yml",
    )
    safe_wf = _workflow(
        tmp_path,
        """name: Safe PR
on: pull_request
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
        with:
          ref: ${{ github.event.pull_request.head.sha }}
      - uses: actions/setup-python@v5
""",
        name="safe.yml",
    )
    result = IacDevopsStackRunner().run_tier0(tmp_path, _policy(), [bad_wf, safe_wf])
    assert "iac_gha_guard" in result.executed
    bad_ids = {f.rule_id for f in result.findings if f.file.endswith("unsafe.yml")}
    assert "IAC-GHA-003" in bad_ids
    assert "IAC-GHA-004" in bad_ids
    assert not any(f.file.endswith("/safe.yml") for f in result.findings)


