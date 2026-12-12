"""Tests for extensible stack plugin registry, custom YAML stacks, `list`, `help`, and `doctor`."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

from aiguard.cli_help import render_help, render_stack_list
from aiguard.main import cli_main
from aiguard.models import EffectivePolicy, PolicyException
from aiguard.policy import is_exception_active, load_effective_policy
from aiguard.runners.engine import run_tier1
from aiguard.runners.registry import detect_stacks_for_project, discover_all_runners
from aiguard.runners.stacks import docs_i18n_stack, iac_devops_stack, sql_db_stack
from aiguard.runners.stacks.iac_devops_stack import IacDevopsStackRunner
from aiguard.scaffolder import run_doctor


def test_builtin_stacks_registered() -> None:
    registry = discover_all_runners()
    expected = {
        "python",
        "python-gis",
        "rust",
        "web",
        "kotlin-android",
        "docker-shell",
        "ai-harness",
        "sql-db",
        "iac-devops",
        "docs-i18n",
    }
    assert expected.issubset(set(registry.keys()))


def test_auto_detection_across_languages(tmp_path: Path) -> None:
    rust_dir = tmp_path / "rust_app"
    rust_dir.mkdir()
    (rust_dir / "Cargo.toml").write_text('[package]\nname = "demo"\n', encoding="utf-8")
    assert "rust" in detect_stacks_for_project(rust_dir)

    web_dir = tmp_path / "web_app"
    web_dir.mkdir()
    (web_dir / "package.json").write_text('{"name": "demo"}\n', encoding="utf-8")
    (web_dir / "Dockerfile").write_text("FROM node:22-alpine\n", encoding="utf-8")
    detected_web = detect_stacks_for_project(web_dir)
    assert "web" in detected_web
    assert "docker-shell" in detected_web

    android_dir = tmp_path / "android_app"
    android_dir.mkdir()
    (android_dir / "build.gradle.kts").write_text("plugins {}\n", encoding="utf-8")
    assert "kotlin-android" in detect_stacks_for_project(android_dir)

    gis_dir = tmp_path / "gis_app"
    gis_dir.mkdir()
    (gis_dir / "pyproject.toml").write_text('dependencies = ["geopandas>=1.0"]\n', encoding="utf-8")
    detected_gis = detect_stacks_for_project(gis_dir)
    assert "python" in detected_gis
    assert "python-gis" in detected_gis


def test_custom_declarative_yaml_stack_discovery_and_execution(tmp_path: Path) -> None:
    custom_dir = tmp_path / ".aiguard" / "profiles"
    custom_dir.mkdir(parents=True)
    py_exe = sys.executable.replace("\\", "/")
    (custom_dir / "demo-lang.yaml").write_text(
        f"""name: demo-lang
display_name: "Demo Custom Language"
description: "User-defined declarative stack"
languages: ["DemoLang"]
file_extensions: [".demo"]
marker_files: ["demo.mod"]
custom_checks:
  tier1:
    - id: "DEMO-CHECK-001"
      tool: "python"
      cmd: ["{py_exe}", "-c", "import sys; print('bad demo syntax'); sys.exit(1)"]
      severity: "ERROR"
      fix_hint: "Fix the demo syntax issue"
""",
        encoding="utf-8",
    )
    (tmp_path / "demo.mod").write_text("module demo\n", encoding="utf-8")
    (tmp_path / "AGENT_POLICY.yaml").write_text(
        'version: 2\nframework:\n  profiles: ["demo-lang"]\n',
        encoding="utf-8",
    )

    registry = discover_all_runners(project_root=tmp_path)
    assert "demo-lang" in registry
    assert registry["demo-lang"].metadata.is_custom is True
    assert "demo-lang" in detect_stacks_for_project(tmp_path)

    policy = load_effective_policy(tmp_path)
    result = run_tier1(tmp_path, policy)
    assert not result.passed
    assert any(f.rule_id == "DEMO-CHECK-001" for f in result.findings)


def test_list_command_text_and_json_with_unconfigured_hint(tmp_path: Path) -> None:
    (tmp_path / "Cargo.toml").write_text('[package]\nname = "demo"\n', encoding="utf-8")
    (tmp_path / "Dockerfile").write_text("FROM rust:1.83\n", encoding="utf-8")
    (tmp_path / "AGENT_POLICY.yaml").write_text(
        'version: 2\nframework:\n  profiles: ["rust"]\n',
        encoding="utf-8",
    )

    text_out = render_stack_list(tmp_path)
    assert "[ACTIVE] rust" in text_out
    assert "[HINT] docker-shell" in text_out
    assert "kotlin-android" in text_out

    json_out = render_stack_list(tmp_path, as_json=True)
    parsed = json.loads(json_out)
    assert parsed["policy_source"] == "AGENT_POLICY.yaml"
    assert parsed["active_profiles"] == ["rust"]
    assert "docker-shell" in parsed["detected_profiles"]


def test_help_and_doctor_commands(tmp_path: Path) -> None:
    top_help = render_help(None, tmp_path)
    assert "aiguard list" in top_help
    assert "custom-stack" in top_help

    rust_help = render_help("rust", tmp_path)
    assert "cargo clippy" in rust_help
    assert "aiguard init --profiles rust" in rust_help

    custom_help = render_help("custom-stack", tmp_path)
    assert "custom_checks:" in custom_help

    unknown_help = render_help("nonexistent-topic", tmp_path)
    assert "Unknown help topic" in unknown_help

    _code, doc_text = run_doctor(tmp_path, profiles=["rust"])
    assert "Checked stacks:  rust" in doc_text
    assert "Stack 'rust'" in doc_text

    # CLI entrypoint smoke tests for list, stacks alias, and help
    assert cli_main(["list", "--path", str(tmp_path)]) == 0
    assert cli_main(["stacks", "--path", str(tmp_path), "--active-only"]) == 0
    assert cli_main(["help", "web"]) == 0


def test_cross_cutting_profiles_policy_help_doctor_and_repo_smoke(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    new_profiles = ["ai-harness", "sql-db", "iac-devops", "docs-i18n"]
    repo_root = Path(__file__).resolve().parents[2]

    # 1. Policy loader loads all 4 profiles with zero POL-PROF-001 warnings
    (tmp_path / "AGENT_POLICY.yaml").write_text(
        'version: 2\nframework:\n  profiles: ["ai-harness", "sql-db", "iac-devops", "docs-i18n"]\n',
        encoding="utf-8",
    )
    policy = load_effective_policy(tmp_path, hub_dir=repo_root)
    assert policy.profiles == new_profiles
    assert not any(w.rule_id == "POL-PROF-001" for w in policy.policy_warnings)

    # 2. render_help works for all 4 profiles
    for profile in new_profiles:
        help_text = render_help(profile, repo_root)
        assert f"Stack: {profile}" in help_text
        assert f"aiguard init --profiles {profile}" in help_text

    # 3. run_doctor works for all 4 profiles
    code, doc_text = run_doctor(repo_root, profiles=new_profiles)
    assert code == 0
    assert "Checked stacks:  ai-harness, sql-db, iac-devops, docs-i18n" in doc_text
    assert "Stack 'sql-db'" in doc_text
    assert "Stack 'iac-devops'" in doc_text
    assert "Stack 'docs-i18n'" in doc_text

    # 4. Running all 4 new built-in runners against repository root yields zero blocking false positives
    # Isolate from host-installed external binaries (e.g. yamllint/trivy/lychee on CI runners)
    monkeypatch.setattr(sql_db_stack, "find_executable", lambda _cands: None)
    monkeypatch.setattr(iac_devops_stack, "find_executable", lambda _cands: None)
    monkeypatch.setattr(docs_i18n_stack, "find_executable", lambda _cands: None)
    registry = discover_all_runners(project_root=repo_root, hub_dir=repo_root)
    for profile in new_profiles:
        runner = registry[profile]
        profile_policy = EffectivePolicy(profiles=[profile])
        for out in (
            runner.run_tier0(repo_root, profile_policy, []),
            runner.run_tier1(repo_root, profile_policy, []),
            runner.run_tier2(repo_root, profile_policy, []),
        ):
            blocking = [f for f in out.findings if f.blocking]
            assert not blocking, f"Unexpected blocking findings for {profile}: {blocking}"


def test_dotfile_exceptions_and_non_workflow_yaml_tier0(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr(iac_devops_stack, "find_executable", lambda _cands: None)
    # Leading-dot paths must be preserved by is_exception_active
    policy = EffectivePolicy(
        exceptions=[
            PolicyException("HARNESS-SCHEMA-003", ".mcp.json", "sec-team", "custom local MCP"),
            PolicyException("IAC-GHA-001", ".github/workflows/*.yml", "ci-team", "reviewed workflow"),
        ]
    )
    assert is_exception_active(policy, "HARNESS-SCHEMA-003", ".mcp.json") is True
    assert is_exception_active(policy, "HARNESS-SCHEMA-003", "./.mcp.json") is True
    assert is_exception_active(policy, "HARNESS-SCHEMA-003", "mcp.json") is False
    assert is_exception_active(policy, "IAC-GHA-001", ".github/workflows/ci.yml") is True

    # Non-workflow YAML files must not trigger GitHub Actions script-injection guard in Tier 0
    non_workflow = tmp_path / "docker-compose.yml"
    non_workflow.write_text('services:\n  app:\n    run: echo "${{ github.head_ref }}"\n', encoding="utf-8")
    out = IacDevopsStackRunner().run_tier0(tmp_path, EffectivePolicy(), [non_workflow])
    assert not any(f.rule_id == "IAC-GHA-001" for f in out.findings)
