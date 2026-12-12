"""Webdev stack runner (HTML, CSS, JS, TS: Biome/Oxlint, tsc, ESLint, Stylelint, Markuplint, Vitest, knip, Playwright)."""

from __future__ import annotations

from pathlib import Path

from aiguard.models import EffectivePolicy, Finding, Severity
from aiguard.runners.base import RunnerOutput, StackMetadata, StackRunner, ToolSpec
from aiguard.runners.common import find_executable, run_cmd

_WEB_EXTS = (".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".css", ".scss", ".html", ".json")


def _npx_or_local(project_root: Path, bin_name: str) -> list[str] | None:
    """Resolve tool in local node_modules/.bin first, then global PATH."""
    for candidate in (
        project_root / "node_modules" / ".bin" / f"{bin_name}.cmd",
        project_root / "node_modules" / ".bin" / bin_name,
    ):
        if candidate.is_file():
            return [str(candidate)]
    found = find_executable([bin_name])
    if found:
        return [found]
    return None


class WebStackRunner(StackRunner):
    metadata = StackMetadata(
        name="web",
        display_name="Webdev (HTML/CSS/JS/TS)",
        description="Biome/Oxlint, TypeScript strict, ESLint, Stylelint, Markuplint, Vitest, knip, dependency-cruiser, Playwright",
        languages=("TypeScript", "JavaScript", "HTML", "CSS"),
        file_extensions=_WEB_EXTS,
        marker_files=("package.json", "tsconfig.json", "biome.json", "vite.config.*"),
        tools=(
            ToolSpec("node", ("node", "--version"), "JavaScript runtime", required=True),
            ToolSpec("biome", ("biome", "--version"), "Ultra-fast formatter & linter (Tier 0)", aliases=("oxlint",)),
            ToolSpec("tsc", ("tsc", "--version"), "TypeScript strict type checking (Tier 1/2)"),
            ToolSpec("eslint", ("eslint", "--version"), "Type-aware JS/TS linting (Tier 1/2)"),
            ToolSpec("stylelint", ("stylelint", "--version"), "CSS/SCSS linting (Tier 1)"),
            ToolSpec("markuplint", ("markuplint", "--version"), "HTML & baseline a11y lint (Tier 1)", aliases=("htmlhint",)),
            ToolSpec("vitest", ("vitest", "--version"), "Fast unit & component tests (Tier 1/2)"),
            ToolSpec("knip", ("knip", "--version"), "Dead files, exports & deps detector (Tier 1/2)"),
            ToolSpec("playwright", ("playwright", "--version"), "E2E & axe-core accessibility tests (Tier 2)"),
        ),
        tier0_summary="biome check (or oxlint)",
        tier1_summary="tsc --noEmit, eslint, stylelint, markuplint, vitest, knip, dependency-cruiser",
        tier2_summary="playwright E2E + axe-core a11y, full lint/type/tests",
    )

    def run_tier0(
        self,
        project_root: Path,
        policy: EffectivePolicy,
        target_files: list[Path],
    ) -> RunnerOutput:
        out = RunnerOutput()
        web_files = [f for f in target_files if f.is_file() and f.suffix.lower() in _WEB_EXTS]
        if not web_files:
            return out
        timeout_sec = max(1.0, policy.tier0_timeout_ms / 1000.0 + 2.0)

        biome_cmd = _npx_or_local(project_root, "biome")
        if biome_cmd:
            res = run_cmd(
                [*biome_cmd, "check", *[str(f) for f in web_files]],
                cwd=project_root,
                timeout_sec=timeout_sec,
            )
            out.executed.append("biome_fast")
            if res.returncode != 0:
                out.findings.append(
                    Finding(
                        rule_id="WEB-BIOME-001",
                        severity=Severity.ERROR,
                        file=str(web_files[0].name),
                        line=1,
                        message=f"Biome check failed: {(res.stdout or res.stderr).strip()[:350]}",
                        fix_hint="Run `npx biome check --write` or fix the reported lint/format issue.",
                        tool="biome",
                    )
                )
            return out

        oxlint_cmd = _npx_or_local(project_root, "oxlint")
        if oxlint_cmd:
            res = run_cmd(
                [*oxlint_cmd, *[str(f) for f in web_files]],
                cwd=project_root,
                timeout_sec=timeout_sec,
            )
            out.executed.append("oxlint_fast")
            if res.returncode != 0:
                out.findings.append(
                    Finding(
                        rule_id="WEB-OXLINT-001",
                        severity=Severity.ERROR,
                        file=str(web_files[0].name),
                        line=1,
                        message=f"Oxlint failed: {(res.stdout or res.stderr).strip()[:350]}",
                        fix_hint="Resolve the Oxlint diagnostics before continuing.",
                        tool="oxlint",
                    )
                )
        else:
            out.skipped.append("biome_fast (neither biome nor oxlint installed)")
        return out

    def run_tier1(
        self,
        project_root: Path,
        policy: EffectivePolicy,
        changed_files: list[Path],
    ) -> RunnerOutput:
        out = RunnerOutput()
        timeout_sec = float(policy.tier1_timeout_sec)

        # 1. TypeScript type-check
        if (project_root / "tsconfig.json").is_file():
            tsc = _npx_or_local(project_root, "tsc")
            if tsc:
                res = run_cmd([*tsc, "--noEmit"], cwd=project_root, timeout_sec=timeout_sec)
                out.executed.append("tsc")
                if res.returncode != 0:
                    out.findings.append(
                        Finding(
                            rule_id="WEB-TSC-001",
                            severity=Severity.ERROR,
                            file="tsconfig.json",
                            line=0,
                            message=f"TypeScript type check failed: {(res.stdout or res.stderr).strip()[:400]}",
                            fix_hint="Run `npx tsc --noEmit` and resolve all type errors.",
                            tool="tsc",
                        )
                    )
            else:
                out.skipped.append("tsc (not installed)")

        # 2. ESLint
        eslint = _npx_or_local(project_root, "eslint")
        if eslint and any(project_root.glob("eslint.config.*") or project_root.glob(".eslintrc*")):
            targets = [str(f) for f in changed_files if f.suffix.lower() in {".ts", ".tsx", ".js", ".jsx"}] or ["."]
            res = run_cmd([*eslint, *targets], cwd=project_root, timeout_sec=timeout_sec)
            out.executed.append("eslint")
            if res.returncode != 0:
                out.findings.append(
                    Finding(
                        rule_id="WEB-ESLINT-001",
                        severity=Severity.ERROR,
                        file="",
                        line=0,
                        message=f"ESLint reported errors: {(res.stdout or res.stderr).strip()[:400]}",
                        fix_hint="Fix ESLint diagnostics (especially floating promises / strict types).",
                        tool="eslint",
                    )
                )

        # 3. Stylelint (CSS/SCSS)
        css_files = [str(f) for f in changed_files if f.suffix.lower() in {".css", ".scss"}]
        stylelint = _npx_or_local(project_root, "stylelint")
        if stylelint and css_files:
            res = run_cmd([*stylelint, *css_files], cwd=project_root, timeout_sec=timeout_sec)
            out.executed.append("stylelint")
            if res.returncode != 0:
                out.findings.append(
                    Finding(
                        rule_id="WEB-STYLELINT-001",
                        severity=Severity.ERROR,
                        file=css_files[0],
                        line=0,
                        message=f"Stylelint failed: {(res.stdout or res.stderr).strip()[:350]}",
                        fix_hint="Fix CSS/SCSS issues reported by Stylelint.",
                        tool="stylelint",
                    )
                )

        # 4. Markuplint / HTMLHint (HTML)
        html_files = [str(f) for f in changed_files if f.suffix.lower() == ".html"]
        markup_bin = _npx_or_local(project_root, "markuplint") or _npx_or_local(project_root, "htmlhint")
        if markup_bin and html_files:
            res = run_cmd([*markup_bin, *html_files], cwd=project_root, timeout_sec=timeout_sec)
            out.executed.append("markuplint")
            if res.returncode != 0:
                out.findings.append(
                    Finding(
                        rule_id="WEB-HTML-001",
                        severity=Severity.ERROR,
                        file=html_files[0],
                        line=0,
                        message=f"HTML semantics/a11y check failed: {(res.stdout or res.stderr).strip()[:350]}",
                        fix_hint="Fix HTML semantics and accessibility issues (alt attributes, ARIA, heading order).",
                        tool="markuplint",
                    )
                )

        # 5. Vitest
        vitest = _npx_or_local(project_root, "vitest")
        if vitest:
            res = run_cmd([*vitest, "run"], cwd=project_root, timeout_sec=max(45.0, timeout_sec))
            out.executed.append("vitest")
            if res.returncode != 0:
                out.findings.append(
                    Finding(
                        rule_id="WEB-VITEST-001",
                        severity=Severity.ERROR,
                        file="tests",
                        line=0,
                        message=f"Vitest failed: {(res.stdout or res.stderr).strip()[-400:]}",
                        fix_hint="Run `npx vitest run` to inspect and fix failing tests.",
                        tool="vitest",
                    )
                )

        # 6. Knip (dead code / unused exports)
        knip = _npx_or_local(project_root, "knip")
        if knip:
            res = run_cmd([*knip], cwd=project_root, timeout_sec=timeout_sec)
            out.executed.append("knip")
            if res.returncode != 0:
                out.findings.append(
                    Finding(
                        rule_id="WEB-KNIP-001",
                        severity=Severity.WARNING,
                        file="package.json",
                        line=0,
                        message=f"Unused files/exports/dependencies detected by knip: {res.stdout.strip()[:350]}",
                        fix_hint="Clean up unused files, exports, or dependencies reported by `npx knip`.",
                        tool="knip",
                        blocking=False,
                    )
                )

        return out

    def run_tier2(
        self,
        project_root: Path,
        policy: EffectivePolicy,
        changed_files: list[Path],
    ) -> RunnerOutput:
        out = RunnerOutput()
        pw = _npx_or_local(project_root, "playwright")
        if pw and any(project_root.glob("playwright.config.*")):
            res = run_cmd([*pw, "test"], cwd=project_root, timeout_sec=240.0)
            out.executed.append("playwright")
            if res.returncode != 0:
                out.findings.append(
                    Finding(
                        rule_id="WEB-PLAYWRIGHT-001",
                        severity=Severity.ERROR,
                        file="",
                        line=0,
                        message=f"Playwright E2E/a11y tests failed: {(res.stdout or res.stderr).strip()[-400:]}",
                        fix_hint="Run `npx playwright test` locally to debug E2E or axe-core failures.",
                        tool="playwright",
                    )
                )
        else:
            out.skipped.append("playwright (not configured or not installed)")
        return out
