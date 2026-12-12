"""Kotlin + Gradle (Android / Mobile) stack runner (ktlint, detekt, Konsist, Android Lint, Gradle check)."""

from __future__ import annotations

import os
from pathlib import Path

from aiguard.models import EffectivePolicy, Finding, Severity
from aiguard.runners.base import RunnerOutput, StackMetadata, StackRunner, ToolSpec
from aiguard.runners.common import find_executable, run_cmd


def _gradle_cmd(project_root: Path) -> list[str] | None:
    if os.name == "nt" and (project_root / "gradlew.bat").is_file():
        return [str(project_root / "gradlew.bat")]
    if (project_root / "gradlew").is_file():
        return [str(project_root / "gradlew")]
    found = find_executable(["gradle"])
    return [found] if found else None


class KotlinAndroidStackRunner(StackRunner):
    metadata = StackMetadata(
        name="kotlin-android",
        display_name="Kotlin + Gradle (Android)",
        description="ktlint formatting, detekt, Konsist architecture tests, JVM unit tests, Android Lint, and Gradle check",
        languages=("Kotlin", "Gradle KTS"),
        file_extensions=(".kt", ".kts"),
        marker_files=("build.gradle.kts", "build.gradle", "settings.gradle.kts"),
        tools=(
            ToolSpec("java", ("java", "-version"), "JVM runtime for Gradle/Kotlin", required=True),
            ToolSpec("ktlint", ("ktlint", "--version"), "Fast Kotlin formatter/linter (Tier 0)"),
            ToolSpec("detekt", ("detekt", "--version"), "Kotlin static analysis & complexity (Tier 1/2)"),
            ToolSpec("gradle", ("gradle", "--version"), "Build & Android Lint / Konsist runner (or ./gradlew)"),
        ),
        tier0_summary="ktlint on edited .kt/.kts files",
        tier1_summary="detekt, ./gradlew testDebugUnitTest (includes Konsist & JUnit5/MockK)",
        tier2_summary="./gradlew check, ./gradlew lintDebug (Android Lint)",
    )

    def run_tier0(
        self,
        project_root: Path,
        policy: EffectivePolicy,
        target_files: list[Path],
    ) -> RunnerOutput:
        out = RunnerOutput()
        kt_files = [f for f in target_files if f.is_file() and f.suffix in {".kt", ".kts"}]
        if not kt_files:
            return out
        timeout_sec = max(2.0, policy.tier0_timeout_ms / 1000.0 + 3.0)

        if find_executable(["ktlint"]):
            res = run_cmd(["ktlint", *[str(f) for f in kt_files]], cwd=project_root, timeout_sec=timeout_sec)
            out.executed.append("ktlint")
            if res.returncode != 0:
                out.findings.append(
                    Finding(
                        rule_id="KT-KTLINT-001",
                        severity=Severity.WARNING,
                        file=kt_files[0].name,
                        line=1,
                        message=f"ktlint formatting issues: {(res.stdout or res.stderr).strip()[:350]}",
                        fix_hint="Run `ktlint -F` or `./gradlew ktlintFormat`.",
                        tool="ktlint",
                        blocking=False,
                    )
                )
        else:
            out.skipped.append("ktlint (not installed)")
        return out

    def run_tier1(
        self,
        project_root: Path,
        policy: EffectivePolicy,
        changed_files: list[Path],
    ) -> RunnerOutput:
        out = RunnerOutput()
        timeout_sec = max(60.0, float(policy.tier1_timeout_sec))

        if find_executable(["detekt"]):
            args = ["detekt"]
            if (project_root / "detekt.yml").is_file():
                args.extend(["--config", "detekt.yml"])
            res = run_cmd(args, cwd=project_root, timeout_sec=timeout_sec)
            out.executed.append("detekt")
            if res.returncode != 0:
                out.findings.append(
                    Finding(
                        rule_id="KT-DETEKT-001",
                        severity=Severity.ERROR,
                        file="",
                        line=0,
                        message=f"detekt analysis failed: {(res.stdout or res.stderr).strip()[:400]}",
                        fix_hint="Resolve detekt complexity/code-smell issues.",
                        tool="detekt",
                    )
                )
        else:
            out.skipped.append("detekt (standalone CLI not installed; will run via Gradle check if configured)")

        gradle = _gradle_cmd(project_root)
        if gradle:
            res = run_cmd([*gradle, "testDebugUnitTest", "--quiet"], cwd=project_root, timeout_sec=120.0)
            out.executed.append("gradle_unit_tests")
            if res.returncode != 0:
                out.findings.append(
                    Finding(
                        rule_id="KT-TEST-001",
                        severity=Severity.ERROR,
                        file="build.gradle.kts",
                        line=0,
                        message=f"Gradle unit/Konsist tests failed: {(res.stdout or res.stderr).strip()[-400:]}",
                        fix_hint="Run `./gradlew testDebugUnitTest` to inspect failing JUnit/Konsist tests.",
                        tool="gradle",
                    )
                )
        else:
            out.skipped.append("gradle_unit_tests (gradlew/gradle not found)")

        return out

    def run_tier2(
        self,
        project_root: Path,
        policy: EffectivePolicy,
        changed_files: list[Path],
    ) -> RunnerOutput:
        out = RunnerOutput()
        gradle = _gradle_cmd(project_root)
        if not gradle:
            out.skipped.append("gradle_check (gradlew/gradle not found)")
            return out

        res = run_cmd([*gradle, "check", "--quiet"], cwd=project_root, timeout_sec=300.0)
        out.executed.append("gradle_check")
        if res.returncode != 0:
            out.findings.append(
                Finding(
                    rule_id="KT-GRADLE-CHECK-001",
                    severity=Severity.ERROR,
                    file="build.gradle.kts",
                    line=0,
                    message=f"Gradle check (including Android Lint / detekt) failed: {(res.stdout or res.stderr).strip()[-400:]}",
                    fix_hint="Run `./gradlew check` locally and address Lint, detekt, or test errors.",
                    tool="gradle",
                )
            )
        return out
