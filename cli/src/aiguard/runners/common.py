"""Cross-platform subprocess and Git helpers (Windows PowerShell, WSL, Linux, Docker)."""

from __future__ import annotations

import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path


@dataclass(slots=True)
class CmdOutput:
    available: bool
    returncode: int
    stdout: str
    stderr: str
    timed_out: bool = False


def find_executable(candidates: list[str]) -> str | None:
    for name in candidates:
        found = shutil.which(name)
        if found:
            return found
    return None


def run_cmd(
    args: list[str],
    cwd: Path,
    timeout_sec: float = 30.0,
) -> CmdOutput:
    exe = shutil.which(args[0])
    if exe is None:
        return CmdOutput(available=False, returncode=127, stdout="", stderr=f"{args[0]} not found")
    try:
        proc = subprocess.run(
            [exe, *args[1:]],
            cwd=str(cwd),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout_sec,
            check=False,
        )
        return CmdOutput(
            available=True,
            returncode=proc.returncode,
            stdout=proc.stdout,
            stderr=proc.stderr,
        )
    except subprocess.TimeoutExpired as exc:
        return CmdOutput(
            available=True,
            returncode=124,
            stdout=exc.stdout if isinstance(exc.stdout, str) else "",
            stderr=f"Command timed out after {timeout_sec}s",
            timed_out=True,
        )


def get_git_diff(project_root: Path, base_ref: str | None = None) -> str:
    """Return unified diff for working tree + staged changes (or vs base_ref in CI)."""
    if not (project_root / ".git").exists():
        return ""
    if base_ref:
        out = run_cmd(["git", "diff", "--unified=0", f"{base_ref}...HEAD"], cwd=project_root)
        return out.stdout if out.returncode == 0 else ""

    # Combine HEAD diff (staged + unstaged tracked changes)
    out = run_cmd(["git", "diff", "--unified=0", "HEAD"], cwd=project_root)
    if out.returncode == 0:
        return out.stdout
    # Fallback for initial repo with no HEAD commit yet
    out_cached = run_cmd(["git", "diff", "--unified=0", "--cached"], cwd=project_root)
    return out_cached.stdout if out_cached.returncode == 0 else ""


def get_changed_files(project_root: Path, base_ref: str | None = None) -> list[Path]:
    """Return list of existing changed files relative to project_root."""
    if not (project_root / ".git").exists():
        return []
    args = (
        ["git", "diff", "--name-only", f"{base_ref}...HEAD"]
        if base_ref
        else ["git", "status", "--porcelain"]
    )
    out = run_cmd(args, cwd=project_root)
    if out.returncode != 0:
        return []

    paths: list[Path] = []
    for line in out.stdout.splitlines():
        if not line.strip():
            continue
        raw = line.strip() if base_ref else line[3:].strip()
        if " -> " in raw:
            raw = raw.split(" -> ", 1)[1].strip()
        candidate = (project_root / raw).resolve()
        if candidate.is_file():
            paths.append(candidate)
    return paths
