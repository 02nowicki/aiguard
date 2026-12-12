"""Python + GIS spatial invariants stack runner."""

from __future__ import annotations

from pathlib import Path

from aiguard.models import EffectivePolicy
from aiguard.runners.base import RunnerOutput, StackMetadata, StackRunner, ToolSpec
from aiguard.runners.gis_runner import scan_python_gis_file

_GIS_MARKERS = ("geopandas", "shapely", "rasterio", "pyproj", "postgis", "fiona")


class PythonGisStackRunner(StackRunner):
    metadata = StackMetadata(
        name="python-gis",
        display_name="Python + GIS Spatial",
        description="Spatial CRS invariants, WGS84 buffer/area guards, GeoDataFrame validation, and PostGIS checks",
        languages=("Python", "SQL/PostGIS"),
        file_extensions=(".py", ".sql"),
        marker_files=("pyproject.toml", "requirements.txt"),
        tools=(
            ToolSpec("semgrep", ("semgrep", "--version"), "Custom GIS Semgrep rules (Tier 2)"),
            ToolSpec("sqlfluff", ("sqlfluff", "--version"), "PostGIS SQL linting (optional)"),
        ),
        tier0_summary="GIS AST guard (missing crs=, EPSG:4326 buffer/area)",
        tier1_summary="GIS AST guard across changed/project Python files",
        tier2_summary="GIS AST guard + custom Semgrep GIS ruleset",
    )

    def detect(self, project_root: Path) -> bool:
        for fname in ("pyproject.toml", "requirements.txt"):
            fpath = project_root / fname
            if fpath.is_file():
                text = fpath.read_text(encoding="utf-8", errors="ignore").lower()
                if any(pkg in text for pkg in _GIS_MARKERS):
                    return True
        return False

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
        out.executed.append("gis_static")
        for fpath in py_files:
            out.findings.extend(scan_python_gis_file(fpath, project_root, policy))
        return out

    def run_tier1(
        self,
        project_root: Path,
        policy: EffectivePolicy,
        changed_files: list[Path],
    ) -> RunnerOutput:
        out = RunnerOutput()
        py_files = [f for f in changed_files if f.suffix == ".py"] or list(project_root.rglob("*.py"))
        out.executed.append("gis_static")
        for fpath in py_files:
            if ".venv" in fpath.parts or "__pycache__" in fpath.parts:
                continue
            out.findings.extend(scan_python_gis_file(fpath, project_root, policy))
        return out
