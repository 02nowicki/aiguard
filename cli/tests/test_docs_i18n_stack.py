"""Unit tests for the built-in `docs-i18n` stack runner and policy profile."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from aiguard.models import EffectivePolicy, PolicyException, Severity
from aiguard.policy import load_effective_policy
from aiguard.runners.common import CmdOutput
from aiguard.runners.registry import (
    detect_stacks_for_project,
    discover_all_runners,
    get_builtin_runners,
)
from aiguard.runners.stacks import docs_i18n_stack
from aiguard.runners.stacks.docs_i18n_stack import DocsI18nStackRunner


def test_docs_i18n_registration_metadata_and_profile(tmp_path: Path) -> None:
    builtins = get_builtin_runners()
    assert "docs-i18n" in builtins
    runner = builtins["docs-i18n"]
    assert isinstance(runner, DocsI18nStackRunner)

    meta = runner.metadata
    assert meta.name == "docs-i18n"
    assert meta.display_name == "Docs & Multilingual i18n Parity"
    assert meta.languages == ("Markdown",)
    assert meta.file_extensions == (".md", ".mdx")
    assert "README.pl.md" in meta.marker_files
    assert "README.pt-BR.md" in meta.marker_files
    assert ".markdownlint.json" in meta.marker_files
    assert "lychee.toml" in meta.marker_files

    tool_names = {t.name for t in meta.tools}
    assert tool_names == {"markdownlint-cli2", "lychee"}
    md_tool = next(t for t in meta.tools if t.name == "markdownlint-cli2")
    assert "markdownlint" in md_tool.aliases
    assert meta.tier0_summary
    assert meta.tier1_summary
    assert meta.tier2_summary

    # Profile YAML loads without missing-profile warnings
    (tmp_path / "AGENT_POLICY.yaml").write_text(
        'version: 2\nframework:\n  profiles: ["docs-i18n"]\n',
        encoding="utf-8",
    )
    policy = load_effective_policy(tmp_path)
    assert "docs-i18n" in policy.profiles
    assert not any(w.rule_id == "POL-PROF-001" for w in policy.policy_warnings)
    assert "docs-i18n" in discover_all_runners(project_root=tmp_path)


def test_detect_markers_and_localized_siblings(tmp_path: Path) -> None:
    runner = DocsI18nStackRunner()

    # Empty project -> False
    empty = tmp_path / "empty"
    empty.mkdir()
    assert runner.detect(empty) is False

    # Standalone README.md + CHANGELOG.md -> False
    standalone = tmp_path / "standalone"
    standalone.mkdir()
    (standalone / "README.md").write_text("# Hello\n", encoding="utf-8")
    (standalone / "CHANGELOG.md").write_text("# Changelog\n", encoding="utf-8")
    (standalone / "README.old.md").write_text("# Old\n", encoding="utf-8")
    assert runner.detect(standalone) is False

    # Marker file (.markdownlint.json) -> True
    with_marker = tmp_path / "with_marker"
    with_marker.mkdir()
    (with_marker / ".markdownlint.json").write_text("{}\n", encoding="utf-8")
    assert runner.detect(with_marker) is True
    assert "docs-i18n" in detect_stacks_for_project(with_marker)

    # Marker file (lychee.toml) -> True
    with_lychee = tmp_path / "with_lychee"
    with_lychee.mkdir()
    (with_lychee / "lychee.toml").write_text("offline = true\n", encoding="utf-8")
    assert runner.detect(with_lychee) is True

    # README.md + non-marker localized sibling README.es.md -> True
    readme_es = tmp_path / "readme_es"
    readme_es.mkdir()
    (readme_es / "README.md").write_text("# EN\n", encoding="utf-8")
    (readme_es / "README.es.md").write_text("# ES\n", encoding="utf-8")
    assert runner.detect(readme_es) is True

    # Single docs/<stem>.en.md without sibling -> False
    single_doc = tmp_path / "single_doc"
    (single_doc / "docs").mkdir(parents=True)
    (single_doc / "docs" / "FRAMEWORK_v2.1.0.en.md").write_text("# EN\n", encoding="utf-8")
    assert runner.detect(single_doc) is False

    # docs/ localized sibling pair -> True
    paired_docs = tmp_path / "paired_docs"
    (paired_docs / "docs").mkdir(parents=True)
    (paired_docs / "docs" / "FRAMEWORK_v2.1.0.en.md").write_text("# EN\n", encoding="utf-8")
    (paired_docs / "docs" / "FRAMEWORK_v2.1.0.pl.md").write_text("# PL\n", encoding="utf-8")
    assert runner.detect(paired_docs) is True

    # Nested docs/guides/ localized sibling pair -> True
    nested_docs = tmp_path / "nested_docs"
    (nested_docs / "docs" / "guides").mkdir(parents=True)
    (nested_docs / "docs" / "guides" / "intro.en.md").write_text("# EN\n", encoding="utf-8")
    (nested_docs / "docs" / "guides" / "intro.pt-BR.md").write_text("# PT\n", encoding="utf-8")
    assert runner.detect(nested_docs) is True


def test_parity_guard_readme_family_partial_and_full_update(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(docs_i18n_stack, "find_executable", lambda _cands: None)
    runner = DocsI18nStackRunner()

    en = tmp_path / "README.md"
    pl = tmp_path / "README.pl.md"
    pt = tmp_path / "README.pt-BR.md"
    for f in (en, pl, pt):
        f.write_text("# Docs\n", encoding="utf-8")

    # Baseline strictness: changing README.md alone warns about missing PL and PT-BR
    policy = EffectivePolicy(profiles=["docs-i18n"], strictness="baseline")
    out = runner.run_tier1(tmp_path, policy, [en])
    parity = [f for f in out.findings if f.rule_id == "DOCS-I18N-001"]
    assert len(parity) == 1
    assert parity[0].severity == Severity.WARNING
    assert parity[0].blocking is False
    assert parity[0].file == "README.md"
    assert "README.pl.md" in parity[0].message
    assert "README.pt-BR.md" in parity[0].message

    # Changing README.md + README.pl.md -> single deduplicated finding naming only README.pt-BR.md
    out_two = runner.run_tier1(tmp_path, policy, [en, pl])
    parity_two = [f for f in out_two.findings if f.rule_id == "DOCS-I18N-001"]
    assert len(parity_two) == 1
    assert "README.pt-BR.md" in parity_two[0].message
    assert "README.pl.md" not in parity_two[0].fix_hint

    # Changing all three siblings -> zero parity findings
    out_all = runner.run_tier1(tmp_path, policy, [en, pl, pt])
    assert not [f for f in out_all.findings if f.rule_id == "DOCS-I18N-001"]


def test_parity_guard_framework_docs_strictness_and_standalone(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(docs_i18n_stack, "find_executable", lambda _cands: None)
    runner = DocsI18nStackRunner()

    docs_dir = tmp_path / "docs"
    docs_dir.mkdir()
    fw_en = docs_dir / "FRAMEWORK_v2.1.0.en.md"
    fw_pl = docs_dir / "FRAMEWORK_v2.1.0.pl.md"
    fw_pt = docs_dir / "FRAMEWORK_v2.1.0.pt-BR.md"
    changelog = tmp_path / "CHANGELOG.md"
    notes = docs_dir / "NOTES.md"
    for f in (fw_en, fw_pl, fw_pt, changelog, notes):
        f.write_text("# Doc\n", encoding="utf-8")

    # Strictness == "strict" escalates DOCS-I18N-001 to blocking ERROR
    strict_policy = EffectivePolicy(profiles=["docs-i18n"], strictness="strict")
    out = runner.run_tier1(tmp_path, strict_policy, [fw_en, changelog, notes])
    parity = [f for f in out.findings if f.rule_id == "DOCS-I18N-001"]
    assert len(parity) == 1
    assert parity[0].severity == Severity.ERROR
    assert parity[0].blocking is True
    assert parity[0].file == "docs/FRAMEWORK_v2.1.0.en.md"
    assert "docs/FRAMEWORK_v2.1.0.pl.md" in parity[0].message
    assert "docs/FRAMEWORK_v2.1.0.pt-BR.md" in parity[0].message

    # Standalone files alone never trigger DOCS-I18N-001
    out_standalone = runner.run_tier1(tmp_path, strict_policy, [changelog, notes])
    assert not [f for f in out_standalone.findings if f.rule_id == "DOCS-I18N-001"]

    # Updating all three localized framework docs passes cleanly
    out_all = runner.run_tier1(tmp_path, strict_policy, [fw_en, fw_pl, fw_pt])
    assert not [f for f in out_all.findings if f.rule_id == "DOCS-I18N-001"]


def test_parity_guard_respects_policy_exception(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(docs_i18n_stack, "find_executable", lambda _cands: None)
    runner = DocsI18nStackRunner()

    en = tmp_path / "README.md"
    pl = tmp_path / "README.pl.md"
    en.write_text("# EN\n", encoding="utf-8")
    pl.write_text("# PL\n", encoding="utf-8")

    policy = EffectivePolicy(
        profiles=["docs-i18n"],
        strictness="strict",
        exceptions=[
            PolicyException(
                rule_id="DOCS-I18N-001",
                path="README.md",
                owner="docs-team",
                reason="Deferred Polish translation to follow-up PR",
            )
        ],
    )
    out = runner.run_tier1(tmp_path, policy, [en])
    assert not [f for f in out.findings if f.rule_id == "DOCS-I18N-001"]


def test_markdownlint_parsing_strictness_fallback_and_missing(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    runner = DocsI18nStackRunner()
    md_file = tmp_path / "docs" / "guide.md"
    md_file.parent.mkdir(parents=True)
    md_file.write_text("#Title\n", encoding="utf-8")

    # 1. Missing executable skips cleanly
    monkeypatch.setattr(docs_i18n_stack, "find_executable", lambda _cands: None)
    out_skip = runner.run_tier0(tmp_path, EffectivePolicy(profiles=["docs-i18n"]), [md_file])
    assert any("markdownlint" in s for s in out_skip.skipped)
    assert out_skip.findings == []

    # 2. Fallback to `markdownlint` and parse structured diagnostics in baseline vs strict
    captured_cmds: list[list[str]] = []

    def fake_find(cands: list[str]) -> str | None:
        if "markdownlint" in cands:
            return "markdownlint"
        return None

    def fake_run_cmd(args: list[str], cwd: Path, timeout_sec: float = 30.0) -> CmdOutput:
        captured_cmds.append(args)
        stdout = (
            f"{md_file}:1:1 MD018/no-missing-space-atx No space after hash on atx style heading\n"
            "docs/guide.md:3 MD047/single-trailing-newline Files should end with a single newline\n"
        )
        return CmdOutput(available=True, returncode=1, stdout=stdout, stderr="")

    monkeypatch.setattr(docs_i18n_stack, "find_executable", fake_find)
    monkeypatch.setattr(docs_i18n_stack, "run_cmd", fake_run_cmd)

    baseline = EffectivePolicy(profiles=["docs-i18n"], strictness="baseline")
    out_base = runner.run_tier0(tmp_path, baseline, [md_file])
    assert "markdownlint" in out_base.executed
    assert captured_cmds[0][0] == "markdownlint"
    md_findings = [f for f in out_base.findings if f.rule_id == "DOCS-MD-001"]
    assert len(md_findings) == 2
    assert md_findings[0].file == "docs/guide.md"
    assert md_findings[0].line == 1
    assert md_findings[0].severity == Severity.WARNING
    assert md_findings[0].blocking is False
    assert md_findings[1].line == 3

    strict = EffectivePolicy(profiles=["docs-i18n"], strictness="strict")
    out_strict = runner.run_tier0(tmp_path, strict, [md_file])
    strict_findings = [f for f in out_strict.findings if f.rule_id == "DOCS-MD-001"]
    assert len(strict_findings) == 2
    assert all(f.severity == Severity.ERROR and f.blocking is True for f in strict_findings)

    # 3. Active exception suppresses DOCS-MD-001 (even when fallback_file is different)
    other_md = tmp_path / "OTHER.md"
    other_md.write_text("# OK\n", encoding="utf-8")
    exc_policy = EffectivePolicy(
        profiles=["docs-i18n"],
        strictness="strict",
        exceptions=[
            PolicyException(
                rule_id="DOCS-MD-001",
                path="docs/*.md",
                owner="docs-team",
                reason="Legacy imported markdown",
            )
        ],
    )
    out_exc = runner.run_tier0(tmp_path, exc_policy, [other_md, md_file])
    assert not [f for f in out_exc.findings if f.rule_id == "DOCS-MD-001"]

    # 4. Unstructured markdownlint stderr falls back cleanly to a DOCS-MD-001 finding
    monkeypatch.setattr(
        docs_i18n_stack,
        "run_cmd",
        lambda _args, cwd, timeout_sec=30.0: CmdOutput(
            available=True,
            returncode=2,
            stdout="",
            stderr="Configuration file .markdownlint.json is invalid JSON",
        ),
    )
    out_unstructured = runner.run_tier0(tmp_path, baseline, [md_file])
    unstructured = [f for f in out_unstructured.findings if f.rule_id == "DOCS-MD-001"]
    assert len(unstructured) == 1
    assert "invalid JSON" in unstructured[0].message


def test_lychee_tier1_offline_tier2_online_json_and_fallback(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    runner = DocsI18nStackRunner()
    readme = tmp_path / "README.md"
    readme.write_text("[broken](./missing.md)\n", encoding="utf-8")

    # 1. Missing lychee skips with exact expected message
    monkeypatch.setattr(docs_i18n_stack, "find_executable", lambda _cands: None)
    out_missing = runner.run_tier1(tmp_path, EffectivePolicy(profiles=["docs-i18n"]), [readme])
    assert "lychee (not installed)" in out_missing.skipped

    # 2. Tier 1 runs lychee --offline --no-progress --format json and parses fail_map
    seen_cmds: list[list[str]] = []

    def fake_find_lychee(cands: list[str]) -> str | None:
        return "lychee" if "lychee" in cands else None

    lychee_payload: dict[str, Any] = {
        "total": 2,
        "successful": 0,
        "failures": 2,
        "fail_map": {
            str(readme): [
                {
                    "url": "file:///repo/missing.md",
                    "status": {"text": "Cannot find file"},
                },
                {
                    "url": "https://example.invalid/404",
                    "status": {"text": "Network error", "code": 404},
                },
            ]
        },
    }

    def fake_run_lychee(args: list[str], cwd: Path, timeout_sec: float = 30.0) -> CmdOutput:
        seen_cmds.append(args)
        return CmdOutput(available=True, returncode=2, stdout=json.dumps(lychee_payload), stderr="")

    monkeypatch.setattr(docs_i18n_stack, "find_executable", fake_find_lychee)
    monkeypatch.setattr(docs_i18n_stack, "run_cmd", fake_run_lychee)

    policy = EffectivePolicy(profiles=["docs-i18n"])
    out_t1 = runner.run_tier1(tmp_path, policy, [readme])
    assert "--offline" in seen_cmds[0]
    assert "--no-progress" in seen_cmds[0]
    assert "--format" in seen_cmds[0]
    assert "json" in seen_cmds[0]
    link_findings = [f for f in out_t1.findings if f.rule_id == "DOCS-LINK-001"]
    assert len(link_findings) == 2
    assert all(f.severity == Severity.ERROR and f.blocking is True for f in link_findings)
    assert link_findings[0].file == "README.md"
    assert "file:///repo/missing.md" in link_findings[0].message
    assert "Cannot find file" in link_findings[0].message
    assert "404" in link_findings[1].message

    # 3. Tier 2 runs lychee WITHOUT --offline
    seen_cmds.clear()
    out_t2 = runner.run_tier2(tmp_path, policy, [readme])
    assert seen_cmds
    assert "--offline" not in seen_cmds[0]
    assert "--no-progress" in seen_cmds[0]
    assert len([f for f in out_t2.findings if f.rule_id == "DOCS-LINK-001"]) == 2

    # 4. Active exception suppresses DOCS-LINK-001
    exc_policy = EffectivePolicy(
        profiles=["docs-i18n"],
        exceptions=[
            PolicyException(
                rule_id="DOCS-LINK-001",
                path="README.md",
                owner="docs-team",
                reason="External link temporarily down",
            )
        ],
    )
    out_link_exc = runner.run_tier2(tmp_path, exc_policy, [readme])
    assert not [f for f in out_link_exc.findings if f.rule_id == "DOCS-LINK-001"]

    # 5. Non-JSON failure output falls back cleanly to a DOCS-LINK-001 ERROR
    monkeypatch.setattr(
        docs_i18n_stack,
        "run_cmd",
        lambda _args, cwd, timeout_sec=30.0: CmdOutput(
            available=True,
            returncode=2,
            stdout="",
            stderr="lychee: invalid config in lychee.toml",
        ),
    )
    out_fallback = runner.run_tier2(tmp_path, policy, [readme])
    fb_findings = [f for f in out_fallback.findings if f.rule_id == "DOCS-LINK-001"]
    assert len(fb_findings) == 1
    assert fb_findings[0].severity == Severity.ERROR
    assert "invalid config" in fb_findings[0].message
