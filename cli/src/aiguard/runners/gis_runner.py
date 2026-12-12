"""Fast Python AST static guard for common AI-generated GIS spatial bugs."""

from __future__ import annotations

import ast
from pathlib import Path

from aiguard.models import EffectivePolicy, Finding, Severity
from aiguard.policy import is_exception_active

_GEOGRAPHIC_CRS_LITERALS = {"4326", "epsg:4326", "wgs84", "crs84", "ogc:crs84"}
_METRIC_SENSITIVE_OPS = {"buffer", "area", "length", "distance"}


def _literal_str(node: ast.AST | None) -> str:
    if isinstance(node, ast.Constant) and isinstance(node.value, str | int):
        return str(node.value).strip().lower()
    return ""


def _is_geographic_crs_arg(node: ast.AST | None) -> bool:
    val = _literal_str(node)
    return any(lit in val for lit in _GEOGRAPHIC_CRS_LITERALS)


def _call_name(call: ast.Call) -> str:
    if isinstance(call.func, ast.Name):
        return call.func.id
    if isinstance(call.func, ast.Attribute):
        return call.func.attr
    return ""


def scan_python_gis_file(
    file_path: Path,
    project_root: Path,
    policy: EffectivePolicy,
) -> list[Finding]:
    """Run fast AST checks for GIS spatial invariants on a single Python file."""
    if file_path.suffix != ".py" or not file_path.is_file():
        return []
    try:
        source = file_path.read_text(encoding="utf-8", errors="ignore")
        tree = ast.parse(source, filename=str(file_path))
    except (OSError, SyntaxError):
        return []

    try:
        rel = file_path.resolve().relative_to(project_root.resolve()).as_posix()
    except ValueError:
        rel = file_path.as_posix()

    findings: list[Finding] = []
    vars_in_4326: set[str] = set()
    has_validation_call = "is_valid" in source or "validate_gdf" in source or "make_valid" in source

    for node in ast.walk(tree):
        # Track variables explicitly assigned with EPSG:4326
        if isinstance(node, ast.Assign) and isinstance(node.value, ast.Call):
            cname = _call_name(node.value)
            is_4326 = False
            if cname in {"GeoDataFrame", "to_crs", "set_crs"}:
                for kw in node.value.keywords:
                    if kw.arg in {"crs", "epsg"} and _is_geographic_crs_arg(kw.value):
                        is_4326 = True
                if node.value.args and _is_geographic_crs_arg(node.value.args[0]):
                    is_4326 = True
            if is_4326:
                for target in node.targets:
                    if isinstance(target, ast.Name):
                        vars_in_4326.add(target.id)

        if not isinstance(node, ast.Call):
            continue

        cname = _call_name(node)

        # GIS-AST-001: GeoDataFrame() created without explicit crs= keyword
        if cname == "GeoDataFrame":
            has_crs_kw = any(kw.arg == "crs" for kw in node.keywords)
            if not has_crs_kw and not is_exception_active(policy, "GIS-AST-001", rel):
                findings.append(
                    Finding(
                        rule_id="GIS-AST-001",
                        severity=Severity.ERROR,
                        file=rel,
                        line=node.lineno,
                        message="GeoDataFrame constructed without explicit `crs=` parameter",
                        fix_hint="Always pass an explicit `crs=` (e.g. `crs='EPSG:2180'` or `crs='EPSG:4326'`) when creating a GeoDataFrame.",
                        tool="aiguard-gis-ast",
                    )
                )

        # GIS-AST-002: buffer()/distance() called on variable known to be in EPSG:4326
        if isinstance(node.func, ast.Attribute) and node.func.attr in _METRIC_SENSITIVE_OPS:
            base = node.func.value
            base_name = ""
            if isinstance(base, ast.Name):
                base_name = base.id
            elif isinstance(base, ast.Attribute) and isinstance(base.value, ast.Name):
                base_name = base.value.id
            if base_name in vars_in_4326 and not is_exception_active(policy, "GIS-AST-002", rel):
                findings.append(
                    Finding(
                        rule_id="GIS-AST-002",
                        severity=Severity.ERROR,
                        file=rel,
                        line=node.lineno,
                        message=f"Metric spatial operation `.{node.func.attr}()` invoked on `{base_name}` which uses geographic CRS (EPSG:4326)",
                        fix_hint="Reproject to an appropriate projected/metric CRS via `.to_crs(...)` before computing buffers, areas, or distances.",
                        tool="aiguard-gis-ast",
                    )
                )

        # GIS-AST-003: to_file() export without geometry/CRS validation in module
        if (
            cname == "to_file"
            and not has_validation_call
            and not is_exception_active(policy, "GIS-AST-003", rel)
        ):
            findings.append(
                Finding(
                    rule_id="GIS-AST-003",
                    severity=Severity.WARNING,
                    file=rel,
                    line=node.lineno,
                    message="Spatial export `.to_file()` called without visible geometry/CRS validation in module",
                    fix_hint="Validate CRS, non-null, non-empty, and `is_valid` geometries before writing spatial outputs.",
                    tool="aiguard-gis-ast",
                    blocking=False,
                )
            )

    # Also check attribute access like gdf.area / gdf.length on EPSG:4326 vars
    for node in ast.walk(tree):
        if isinstance(node, ast.Attribute) and node.attr in {"area", "length"}:
            base_name = ""
            if isinstance(node.value, ast.Name):
                base_name = node.value.id
            elif isinstance(node.value, ast.Attribute) and isinstance(node.value.value, ast.Name):
                base_name = node.value.value.id
            if base_name in vars_in_4326 and not is_exception_active(policy, "GIS-AST-002", rel):
                findings.append(
                    Finding(
                        rule_id="GIS-AST-002",
                        severity=Severity.ERROR,
                        file=rel,
                        line=node.lineno,
                        message=f"Metric spatial property `.{node.attr}` accessed on `{base_name}` which uses geographic CRS (EPSG:4326)",
                        fix_hint="Reproject to a metric CRS via `.to_crs(...)` before measuring area or length.",
                        tool="aiguard-gis-ast",
                    )
                )

    return findings
