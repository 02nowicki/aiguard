"""Rust stack runner (rustfmt, clippy, nextest/cargo test, cargo-deny, cargo-audit, cargo-machete)."""

from __future__ import annotations

from pathlib import Path

from aiguard.models import EffectivePolicy, Finding, Severity
from aiguard.runners.base import RunnerOutput, StackMetadata, StackRunner, ToolSpec
from aiguard.runners.common import find_executable, run_cmd


class RustStackRunner(StackRunner):
    metadata = StackMetadata(
        name="rust",
        display_name="Rust",
        description="rustfmt formatting, Clippy strict lints, cargo nextest/test, cargo-deny, and cargo-audit",
        languages=("Rust",),
        file_extensions=(".rs",),
        marker_files=("Cargo.toml",),
        tools=(
            ToolSpec("cargo", ("cargo", "--version"), "Rust build & test toolchain", required=True),
            ToolSpec("rustfmt", ("rustfmt", "--version"), "Fast formatting check (Tier 0)", required=True),
            ToolSpec("cargo-clippy", ("cargo", "clippy", "--version"), "Strict Rust linter (Tier 1/2)"),
            ToolSpec("cargo-nextest", ("cargo", "nextest", "--version"), "Fast test runner (Tier 1/2)"),
            ToolSpec("cargo-deny", ("cargo", "deny", "--version"), "Licenses & advisories policy (Tier 2)"),
            ToolSpec("cargo-audit", ("cargo", "audit", "--version"), "RustSec vulnerability audit (Tier 2)"),
            ToolSpec("cargo-machete", ("cargo-machete", "--version"), "Unused dependency detector (Tier 2)"),
        ),
        tier0_summary="rustfmt --check",
        tier1_summary="cargo clippy --all-targets, cargo nextest (or cargo test)",
        tier2_summary="cargo deny check, cargo audit, cargo-machete",
    )

    def run_tier0(
        self,
        project_root: Path,
        policy: EffectivePolicy,
        target_files: list[Path],
    ) -> RunnerOutput:
        out = RunnerOutput()
        rs_files = [f for f in target_files if f.is_file() and f.suffix == ".rs"]
        if not rs_files:
            return out
        timeout_sec = max(1.0, policy.tier0_timeout_ms / 1000.0 + 2.0)

        res = run_cmd(
            ["rustfmt", "--check", *[str(f) for f in rs_files]],
            cwd=project_root,
            timeout_sec=timeout_sec,
        )
        if res.available:
            out.executed.append("rustfmt")
            if res.returncode != 0:
                for fpath in rs_files:
                    try:
                        rel = fpath.resolve().relative_to(project_root.resolve()).as_posix()
                    except ValueError:
                        rel = fpath.as_posix()
                    out.findings.append(
                        Finding(
                            rule_id="RUST-FMT-001",
                            severity=Severity.WARNING,
                            file=rel,
                            line=1,
                            message="Rust file is not formatted with rustfmt",
                            fix_hint=f"Run `rustfmt {rel}` or `cargo fmt`.",
                            tool="rustfmt",
                            blocking=False,
                        )
                    )
        else:
            out.skipped.append("rustfmt (not installed)")
        return out

    def run_tier1(
        self,
        project_root: Path,
        policy: EffectivePolicy,
        changed_files: list[Path],
    ) -> RunnerOutput:
        out = RunnerOutput()
        if not (project_root / "Cargo.toml").is_file():
            return out
        timeout_sec = max(60.0, float(policy.tier1_timeout_sec))

        # Clippy
        clippy_args = ["cargo", "clippy", "--all-targets", "--quiet"]
        if policy.strictness == "strict":
            clippy_args.extend(["--", "-D", "warnings"])
        res = run_cmd(clippy_args, cwd=project_root, timeout_sec=timeout_sec)
        if res.available:
            out.executed.append("clippy")
            if res.returncode != 0:
                snippet = (res.stderr or res.stdout).strip()[:400]
                out.findings.append(
                    Finding(
                        rule_id="RUST-CLIPPY-001",
                        severity=Severity.ERROR,
                        file="Cargo.toml",
                        line=0,
                        message=f"cargo clippy failed: {snippet}",
                        fix_hint="Run `cargo clippy --all-targets` and resolve all lint errors.",
                        tool="clippy",
                    )
                )
        else:
            out.skipped.append("clippy (cargo not installed)")

        # Tests: prefer cargo-nextest, fallback to cargo test
        test_cmd = (
            ["cargo", "nextest", "run"]
            if find_executable(["cargo-nextest"])
            else ["cargo", "test", "--quiet"]
        )
        res_test = run_cmd(test_cmd, cwd=project_root, timeout_sec=timeout_sec)
        if res_test.available:
            out.executed.append("nextest" if "nextest" in test_cmd else "cargo_test")
            if res_test.returncode != 0:
                snippet = (res_test.stdout or res_test.stderr).strip()[-400:]
                out.findings.append(
                    Finding(
                        rule_id="RUST-TEST-001",
                        severity=Severity.ERROR,
                        file="Cargo.toml",
                        line=0,
                        message=f"Rust tests failed: {snippet}",
                        fix_hint=f"Run `{' '.join(test_cmd)}` locally and fix failing tests.",
                        tool="cargo-test",
                    )
                )
        else:
            out.skipped.append("cargo_test (cargo not installed)")

        return out

    def run_tier2(
        self,
        project_root: Path,
        policy: EffectivePolicy,
        changed_files: list[Path],
    ) -> RunnerOutput:
        out = RunnerOutput()
        if not (project_root / "Cargo.toml").is_file():
            return out

        if find_executable(["cargo-deny"]):
            res = run_cmd(["cargo", "deny", "check"], cwd=project_root, timeout_sec=120.0)
            out.executed.append("cargo_deny")
            if res.returncode != 0:
                out.findings.append(
                    Finding(
                        rule_id="RUST-DENY-001",
                        severity=Severity.ERROR,
                        file="deny.toml",
                        line=0,
                        message=f"cargo-deny policy violation: {(res.stderr or res.stdout).strip()[:350]}",
                        fix_hint="Run `cargo deny check` to resolve license, source, or advisory issues.",
                        tool="cargo-deny",
                    )
                )
        else:
            out.skipped.append("cargo_deny (not installed)")

        if find_executable(["cargo-audit"]):
            res = run_cmd(["cargo", "audit"], cwd=project_root, timeout_sec=120.0)
            out.executed.append("cargo_audit")
            if res.returncode != 0:
                out.findings.append(
                    Finding(
                        rule_id="RUST-AUDIT-001",
                        severity=Severity.ERROR,
                        file="Cargo.lock",
                        line=0,
                        message="cargo-audit detected known RustSec vulnerabilities",
                        fix_hint="Run `cargo audit` and upgrade vulnerable crates.",
                        tool="cargo-audit",
                    )
                )
        else:
            out.skipped.append("cargo_audit (not installed)")

        if find_executable(["cargo-machete"]):
            res = run_cmd(["cargo-machete"], cwd=project_root, timeout_sec=60.0)
            out.executed.append("cargo_machete")
            if res.returncode != 0:
                out.findings.append(
                    Finding(
                        rule_id="RUST-UNUSED-DEP-001",
                        severity=Severity.WARNING,
                        file="Cargo.toml",
                        line=0,
                        message=f"Unused Rust dependencies detected: {res.stdout.strip()[:300]}",
                        fix_hint="Remove unused crates from Cargo.toml.",
                        tool="cargo-machete",
                        blocking=False,
                    )
                )
        else:
            out.skipped.append("cargo_machete (not installed)")

        return out
