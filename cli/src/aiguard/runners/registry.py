"""Stack plugin registry combining built-in runners and declarative YAML profiles."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from aiguard.hub import load_yaml_file, resolve_hub_dir
from aiguard.runners.base import DeclarativeStackRunner, StackMetadata, StackRunner, ToolSpec


def _build_declarative_runner(yaml_path: Path, cfg: dict[str, Any]) -> DeclarativeStackRunner:
    name = str(cfg.get("name") or yaml_path.stem)
    tools: list[ToolSpec] = []
    for t in cfg.get("tools", []):
        if isinstance(t, dict) and t.get("name"):
            vcmd = tuple(str(x) for x in t.get("version_cmd", [t["name"], "--version"]))
            tools.append(
                ToolSpec(
                    name=str(t["name"]),
                    version_cmd=vcmd,
                    purpose=str(t.get("purpose", "Custom stack tool")),
                    required=bool(t.get("required", False)),
                )
            )

    custom_checks = cfg.get("custom_checks", {})
    if not isinstance(custom_checks, dict):
        custom_checks = {}

    def _tier_summary(key: str) -> str:
        items = custom_checks.get(key, [])
        if isinstance(items, list) and items:
            return ", ".join(str(i.get("tool") or i.get("id", "?")) for i in items if isinstance(i, dict))
        tiers = cfg.get("tiers", {})
        if isinstance(tiers, dict):
            mapping = {"tier0": "tier0_post_edit", "tier1": "tier1_stop_and_commit", "tier2": "tier2_ci"}
            vals = tiers.get(mapping[key], [])
            if isinstance(vals, list):
                return ", ".join(str(v) for v in vals)
        return "-"

    meta = StackMetadata(
        name=name,
        display_name=str(cfg.get("display_name") or name),
        description=str(cfg.get("description") or "Custom declarative stack profile"),
        languages=tuple(str(x) for x in cfg.get("languages", [])),
        file_extensions=tuple(str(x) for x in cfg.get("file_extensions", [])),
        marker_files=tuple(str(x) for x in cfg.get("marker_files", [])),
        tools=tuple(tools),
        tier0_summary=_tier_summary("tier0"),
        tier1_summary=_tier_summary("tier1"),
        tier2_summary=_tier_summary("tier2"),
        is_custom=True,
        source_path=str(yaml_path),
    )
    return DeclarativeStackRunner(meta, custom_checks)


def get_builtin_runners() -> dict[str, StackRunner]:
    """Return all built-in Python stack runners keyed by profile name."""
    from aiguard.runners.stacks.ai_harness_stack import AiHarnessStackRunner
    from aiguard.runners.stacks.docker_shell_stack import DockerShellStackRunner
    from aiguard.runners.stacks.docs_i18n_stack import DocsI18nStackRunner
    from aiguard.runners.stacks.gis_stack import PythonGisStackRunner
    from aiguard.runners.stacks.iac_devops_stack import IacDevopsStackRunner
    from aiguard.runners.stacks.kotlin_stack import KotlinAndroidStackRunner
    from aiguard.runners.stacks.python_stack import PythonStackRunner
    from aiguard.runners.stacks.rust_stack import RustStackRunner
    from aiguard.runners.stacks.sql_db_stack import SqlDbStackRunner
    from aiguard.runners.stacks.web_stack import WebStackRunner

    runners: list[StackRunner] = [
        PythonStackRunner(),
        PythonGisStackRunner(),
        RustStackRunner(),
        WebStackRunner(),
        KotlinAndroidStackRunner(),
        DockerShellStackRunner(),
        AiHarnessStackRunner(),
        SqlDbStackRunner(),
        IacDevopsStackRunner(),
        DocsI18nStackRunner(),
    ]
    return {r.metadata.name: r for r in runners}


def discover_all_runners(
    project_root: Path | None = None,
    hub_dir: Path | None = None,
) -> dict[str, StackRunner]:
    """Discover built-in runners plus any custom declarative YAML profiles from hub or project."""
    registry = get_builtin_runners()
    hub = hub_dir or resolve_hub_dir()

    profile_dirs = [hub / "policies" / "profiles"]
    if project_root is not None:
        profile_dirs.append(project_root / ".aiguard" / "profiles")

    for pdir in profile_dirs:
        if not pdir.is_dir():
            continue
        for yml in sorted(pdir.glob("*.yaml")):
            cfg = load_yaml_file(yml)
            if not cfg:
                continue
            name = str(cfg.get("name") or yml.stem)
            if name not in registry:
                registry[name] = _build_declarative_runner(yml, cfg)

    return registry


def detect_stacks_for_project(
    project_root: Path,
    hub_dir: Path | None = None,
) -> list[str]:
    """Auto-detect matching stack names using registered stack detectors."""
    registry = discover_all_runners(project_root=project_root, hub_dir=hub_dir)
    detected = [name for name, runner in registry.items() if runner.detect(project_root)]
    return detected or ["python"]
