"""Cross-cutting Documentation Quality, Link Integrity & Multilingual i18n Parity stack runner."""

from __future__ import annotations

import json
import re
from collections import defaultdict
from pathlib import Path
from typing import Any

from aiguard.models import EffectivePolicy, Finding, Severity
from aiguard.policy import is_exception_active
from aiguard.runners.base import RunnerOutput, StackMetadata, StackRunner, ToolSpec
from aiguard.runners.common import find_executable, run_cmd

_MD_EXTS = (".md", ".mdx")
_LOCALE_RE = re.compile(r"^[a-z]{2}(?:-[A-Z]{2})?$")
_SKIP_DIRS = frozenset({".git", ".venv", "venv", "node_modules", "__pycache__", "dist", "build", ".tox"})
_MARKDOWNLINT_LINE_RE = re.compile(
    r"^(?P<file>(?:[A-Za-z]:)?[^:\r\n]+):(?P<line>\d+)(?::\d+)?\s+(?P<msg>.+)$"
)


def _rel_posix(path: Path, project_root: Path) -> str:
    """Return a clean POSIX path relative to project_root when possible."""
    try:
        return path.resolve().relative_to(project_root.resolve()).as_posix()
    except (ValueError, OSError):
        return path.as_posix().replace("\\", "/")


def _filter_markdown_files(files: list[Path]) -> list[Path]:
    return [f for f in files if f.is_file() and f.suffix.lower() in _MD_EXTS]


def _discover_project_markdown_files(project_root: Path) -> list[Path]:
    found: list[Path] = []
    for ext in _MD_EXTS:
        for path in project_root.rglob(f"*{ext}"):
            if not path.is_file():
                continue
            try:
                rel_parts = path.relative_to(project_root).parts
            except ValueError:
                rel_parts = path.parts
            if any(part in _SKIP_DIRS for part in rel_parts):
                continue
            found.append(path)
    return sorted(found, key=lambda p: p.as_posix())


def _split_localized_stem(path: Path) -> tuple[str, str | None]:
    """Split a Markdown filename into (base_stem, locale) when it ends with `.<locale>`."""
    stem = path.stem
    if "." in stem:
        base, maybe_locale = stem.rsplit(".", 1)
        if base and _LOCALE_RE.match(maybe_locale):
            return base, maybe_locale
    return stem, None


def _find_family_siblings(path: Path) -> list[Path]:
    """Find all existing Markdown siblings in the same directory sharing the same base stem."""
    base_stem, _ = _split_localized_stem(path)
    target_ext = path.suffix.lower()
    siblings: list[Path] = []
    if not path.parent.is_dir():
        return siblings
    for cand in path.parent.iterdir():
        if not cand.is_file() or cand.suffix.lower() != target_ext:
            continue
        cand_base, _ = _split_localized_stem(cand)
        if cand_base == base_stem:
            siblings.append(cand)
    return sorted(siblings, key=lambda p: p.name)


def check_translation_parity(
    project_root: Path,
    policy: EffectivePolicy,
    changed_files: list[Path],
) -> list[Finding]:
    """Pure-Python offline check for untouched sibling translations in changed Markdown families."""
    md_changed = _filter_markdown_files(changed_files)
    if not md_changed:
        return []

    families_changed: dict[tuple[Path, str, str], list[Path]] = defaultdict(list)
    for fpath in md_changed:
        base_stem, _ = _split_localized_stem(fpath)
        key = (fpath.parent.resolve(), base_stem, fpath.suffix.lower())
        families_changed[key].append(fpath)

    findings: list[Finding] = []
    strict = policy.strictness == "strict"
    severity = Severity.ERROR if strict else Severity.WARNING

    for key in sorted(families_changed, key=lambda k: (k[0].as_posix(), k[1], k[2])):
        changed_in_family = families_changed[key]
        siblings = _find_family_siblings(changed_in_family[0])
        if len(siblings) < 2 or not any(_split_localized_stem(s)[1] is not None for s in siblings):
            continue

        changed_resolved = {f.resolve() for f in changed_in_family}
        missing = [s for s in siblings if s.resolve() not in changed_resolved]
        if not missing:
            continue

        active_changed = [
            f
            for f in changed_in_family
            if not is_exception_active(policy, "DOCS-I18N-001", _rel_posix(f, project_root))
        ]
        if not active_changed:
            continue

        active_missing = [
            s
            for s in missing
            if not is_exception_active(policy, "DOCS-I18N-001", _rel_posix(s, project_root))
        ]
        if not active_missing:
            continue

        changed_rels = sorted({_rel_posix(f, project_root) for f in active_changed})
        missing_rels = sorted({_rel_posix(s, project_root) for s in active_missing})
        missing_text = ", ".join(missing_rels)
        changed_text = ", ".join(changed_rels)
        findings.append(
            Finding(
                rule_id="DOCS-I18N-001",
                severity=severity,
                file=changed_rels[0],
                line=1,
                message=(
                    f"Translation parity reminder: updated {changed_text} "
                    f"without updating sibling translation(s): {missing_text}"
                ),
                fix_hint=(
                    f"Update sibling translation(s) ({missing_text}) to keep multilingual docs in sync, "
                    "or add an audited DOCS-I18N-001 exception."
                ),
                tool="docs-i18n",
                blocking=strict,
            )
        )

    return findings


def _parse_markdownlint_output(
    raw_output: str,
    project_root: Path,
    policy: EffectivePolicy,
    fallback_file: str,
) -> list[Finding]:
    """Parse markdownlint-cli2 / markdownlint stdout/stderr lines into DOCS-MD-001 findings."""
    findings: list[Finding] = []
    strict = policy.strictness == "strict"
    severity = Severity.ERROR if strict else Severity.WARNING
    matched_any = False

    for raw_line in raw_output.splitlines():
        line_str = raw_line.strip()
        if not line_str:
            continue
        match = _MARKDOWNLINT_LINE_RE.match(line_str)
        if not match:
            continue
        matched_any = True
        raw_file = match.group("file").strip()
        line_num = int(match.group("line"))
        msg = match.group("msg").strip()
        rel = _rel_posix(Path(raw_file), project_root)
        if is_exception_active(policy, "DOCS-MD-001", rel):
            continue
        findings.append(
            Finding(
                rule_id="DOCS-MD-001",
                severity=severity,
                file=rel,
                line=line_num,
                message=msg,
                fix_hint="Fix the Markdown lint diagnostic or run markdownlint-cli2 --fix.",
                tool="markdownlint",
                blocking=strict,
            )
        )

    if (
        not matched_any
        and raw_output.strip()
        and not is_exception_active(policy, "DOCS-MD-001", fallback_file)
    ):
        findings.append(
            Finding(
                rule_id="DOCS-MD-001",
                severity=severity,
                file=fallback_file,
                line=1,
                message=f"markdownlint reported issues: {raw_output.strip()[:350]}",
                fix_hint="Run markdownlint-cli2 locally and resolve Markdown formatting/lint issues.",
                tool="markdownlint",
                blocking=strict,
            )
        )

    return findings


def _format_lychee_status(status_raw: Any) -> str:
    if isinstance(status_raw, dict):
        text = str(status_raw.get("text") or "").strip()
        code = status_raw.get("code")
        if text and code is not None:
            return f"{text} (HTTP {code})"
        if text:
            return text
        if code is not None:
            return f"HTTP {code}"
        return "broken link"
    text = str(status_raw or "").strip()
    return text or "broken link"


def _parse_lychee_json(
    stdout: str,
    stderr: str,
    returncode: int,
    project_root: Path,
    policy: EffectivePolicy,
    fallback_file: str,
) -> list[Finding]:
    """Parse lychee JSON output (`fail_map`), falling back cleanly on non-JSON failures."""
    findings: list[Finding] = []
    parsed: Any = None
    if stdout.strip():
        try:
            parsed = json.loads(stdout)
        except json.JSONDecodeError:
            parsed = None

    if (
        isinstance(parsed, dict)
        and isinstance(parsed.get("fail_map"), dict)
        and (parsed["fail_map"] or returncode == 0)
    ):
        fail_map: dict[str, Any] = parsed["fail_map"]
        for raw_file, entries in sorted(fail_map.items()):
            rel = _rel_posix(Path(raw_file), project_root)
            if is_exception_active(policy, "DOCS-LINK-001", rel):
                continue
            if not isinstance(entries, list):
                continue
            for entry in entries:
                if not isinstance(entry, dict):
                    continue
                url = str(entry.get("url") or "").strip() or "<unknown>"
                reason = _format_lychee_status(entry.get("status"))
                findings.append(
                    Finding(
                        rule_id="DOCS-LINK-001",
                        severity=Severity.ERROR,
                        file=rel,
                        line=0,
                        message=f"Broken link '{url}': {reason}",
                        fix_hint=f"Fix or remove broken link '{url}' in {rel}.",
                        tool="lychee",
                    )
                )
        return findings

    if returncode != 0 and not is_exception_active(policy, "DOCS-LINK-001", fallback_file):
        snippet = (stderr or stdout).strip()[:350] or f"lychee exited with code {returncode}"
        findings.append(
            Finding(
                rule_id="DOCS-LINK-001",
                severity=Severity.ERROR,
                file=fallback_file,
                line=0,
                message=f"lychee link check failed: {snippet}",
                fix_hint="Run `lychee` locally to inspect and fix broken Markdown links.",
                tool="lychee",
            )
        )

    return findings


def _run_markdownlint(
    project_root: Path,
    policy: EffectivePolicy,
    md_files: list[Path],
    timeout_sec: float,
    out: RunnerOutput,
) -> None:
    if not md_files:
        return
    md_bin = find_executable(["markdownlint-cli2", "markdownlint"])
    if not md_bin:
        out.skipped.append("markdownlint (not installed)")
        return
    res = run_cmd([md_bin, *[str(f) for f in md_files]], cwd=project_root, timeout_sec=timeout_sec)
    if not res.available:
        out.skipped.append("markdownlint (not installed)")
        return
    out.executed.append("markdownlint")
    if res.returncode != 0:
        combined = "\n".join(part for part in (res.stdout, res.stderr) if part.strip())
        fallback_file = _rel_posix(md_files[0], project_root)
        out.findings.extend(_parse_markdownlint_output(combined, project_root, policy, fallback_file))


def _run_lychee(
    project_root: Path,
    policy: EffectivePolicy,
    md_files: list[Path],
    *,
    offline: bool,
    timeout_sec: float,
    out: RunnerOutput,
) -> None:
    if not md_files:
        return
    lychee_bin = find_executable(["lychee"])
    if not lychee_bin:
        out.skipped.append("lychee (not installed)")
        return
    cmd = [lychee_bin]
    if offline:
        cmd.append("--offline")
    cmd.extend(["--no-progress", "--format", "json", *[str(f) for f in md_files]])
    res = run_cmd(cmd, cwd=project_root, timeout_sec=timeout_sec)
    if not res.available:
        out.skipped.append("lychee (not installed)")
        return
    out.executed.append("lychee_offline" if offline else "lychee")
    fallback_file = _rel_posix(md_files[0], project_root)
    out.findings.extend(
        _parse_lychee_json(res.stdout, res.stderr, res.returncode, project_root, policy, fallback_file)
    )


class DocsI18nStackRunner(StackRunner):
    metadata = StackMetadata(
        name="docs-i18n",
        display_name="Docs & Multilingual i18n Parity",
        description=(
            "Markdown linting (markdownlint), dead link detection (lychee), "
            "and lightweight translation parity reminders across localized docs"
        ),
        languages=("Markdown",),
        file_extensions=_MD_EXTS,
        marker_files=(
            "README.pl.md",
            "README.pt-BR.md",
            ".markdownlint.json",
            ".markdownlint.yaml",
            ".markdownlint-cli2.jsonc",
            "lychee.toml",
        ),
        tools=(
            ToolSpec(
                "markdownlint-cli2",
                ("markdownlint-cli2", "--version"),
                "Markdown linter (Tier 0/1)",
                aliases=("markdownlint",),
            ),
            ToolSpec(
                "lychee",
                ("lychee", "--version"),
                "Fast broken link checker for Markdown docs (Tier 1/2)",
            ),
        ),
        tier0_summary="markdownlint-cli2 / markdownlint (.md, .mdx)",
        tier1_summary="DOCS-I18N-001 translation parity guard, markdownlint, lychee --offline",
        tier2_summary="markdownlint, lychee full link verification (including external URLs)",
    )

    def detect(self, project_root: Path) -> bool:
        if super().detect(project_root):
            return True

        if (project_root / "README.md").is_file():
            for cand in project_root.glob("README.*.md"):
                if cand.is_file():
                    base, loc = _split_localized_stem(cand)
                    if base == "README" and loc is not None:
                        return True

        docs_dir = project_root / "docs"
        if docs_dir.is_dir():
            families: dict[tuple[Path, str, str], set[str | None]] = defaultdict(set)
            for md_path in docs_dir.rglob("*.md"):
                if not md_path.is_file() or any(part in _SKIP_DIRS for part in md_path.parts):
                    continue
                base, loc = _split_localized_stem(md_path)
                key = (md_path.parent, base, md_path.suffix.lower())
                families[key].add(loc)
                if len(families[key]) >= 2 and any(item is not None for item in families[key]):
                    return True

        return False

    def run_tier0(
        self,
        project_root: Path,
        policy: EffectivePolicy,
        target_files: list[Path],
    ) -> RunnerOutput:
        out = RunnerOutput()
        md_files = _filter_markdown_files(target_files)
        if not md_files:
            return out
        timeout_sec = max(1.0, policy.tier0_timeout_ms / 1000.0 + 2.0)
        _run_markdownlint(project_root, policy, md_files, timeout_sec, out)
        return out

    def run_tier1(
        self,
        project_root: Path,
        policy: EffectivePolicy,
        changed_files: list[Path],
    ) -> RunnerOutput:
        out = RunnerOutput()
        md_files = _filter_markdown_files(changed_files)
        if not md_files:
            return out

        out.executed.append("docs_i18n_parity")
        out.findings.extend(check_translation_parity(project_root, policy, md_files))

        timeout_sec = float(policy.tier1_timeout_sec)
        _run_markdownlint(project_root, policy, md_files, timeout_sec, out)
        _run_lychee(project_root, policy, md_files, offline=True, timeout_sec=timeout_sec, out=out)
        return out

    def run_tier2(
        self,
        project_root: Path,
        policy: EffectivePolicy,
        changed_files: list[Path],
    ) -> RunnerOutput:
        out = RunnerOutput()
        md_files = _filter_markdown_files(changed_files) or _discover_project_markdown_files(project_root)
        if not md_files:
            return out

        _run_markdownlint(project_root, policy, md_files, 60.0, out)
        _run_lychee(project_root, policy, md_files, offline=False, timeout_sec=120.0, out=out)
        return out
