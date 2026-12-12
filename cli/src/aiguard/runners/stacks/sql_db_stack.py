"""Cross-cutting SQL, PostgreSQL & PostGIS stack runner (SQLFluff, squawk, GIST & migration guards)."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from aiguard.models import EffectivePolicy, Finding, Severity
from aiguard.policy import is_exception_active
from aiguard.runners.base import RunnerOutput, StackMetadata, StackRunner, ToolSpec
from aiguard.runners.common import find_executable, run_cmd

_IGNORED_DIRS = frozenset(
    {
        ".git",
        ".venv",
        "venv",
        "node_modules",
        "__pycache__",
        "target",
        "build",
        "dist",
        ".mypy_cache",
        ".pytest_cache",
        ".ruff_cache",
    }
)
_SQL_DETECT_SUBDIRS = ("migrations", "sql", "db")

_IDENT_PART = r'(?:"(?:""|[^"])*"|[A-Za-z_][A-Za-z0-9_$]*)'
_TABLE_IDENT = rf"{_IDENT_PART}(?:\s*\.\s*{_IDENT_PART})?"

_COMMENT_OR_STRING_RE = re.compile(
    r"""'(?:''|[^'])*'|"(?:""|[^"])*"|--[^\n]*|/\*[\s\S]*?\*/"""
)
_CREATE_TABLE_RE = re.compile(
    rf"\bCREATE\s+(?:(?:TEMP|TEMPORARY|UNLOGGED)\s+)?TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?(?P<table>{_TABLE_IDENT})\s*\(",
    re.IGNORECASE,
)
_ALTER_TABLE_HEAD_RE = re.compile(
    rf"\bALTER\s+TABLE\s+(?:IF\s+EXISTS\s+)?(?:ONLY\s+)?(?P<table>{_TABLE_IDENT})\s+",
    re.IGNORECASE,
)
_COL_GEO_TYPE_RE = re.compile(
    rf"^\s*(?P<col>{_IDENT_PART})\s+(?:{_IDENT_PART}\s*\.\s*)?(?P<gtype>geometry|geography)\b",
    re.IGNORECASE,
)
_ALTER_ADD_GEO_RE = re.compile(
    rf"^\s*ADD\s+(?:COLUMN\s+)?(?:IF\s+NOT\s+EXISTS\s+)?(?P<col>{_IDENT_PART})\s+(?:{_IDENT_PART}\s*\.\s*)?(?P<gtype>geometry|geography)\b",
    re.IGNORECASE,
)
_ADD_GEOM_COL_RE = re.compile(
    rf"(?:{_IDENT_PART}\s*\.\s*)?\bAddGeometryColumn\s*\(",
    re.IGNORECASE,
)
_CREATE_GIST_INDEX_RE = re.compile(
    rf"\bCREATE\s+(?:UNIQUE\s+)?INDEX\s+(?:CONCURRENTLY\s+)?(?:IF\s+NOT\s+EXISTS\s+)?(?:{_IDENT_PART}\s+)?ON\s+(?:ONLY\s+)?(?P<table>{_TABLE_IDENT})\s+USING\s+(?:GIST|SPGIST)\s*\(",
    re.IGNORECASE,
)
_IDENT_TOKEN_RE = re.compile(_IDENT_PART)
_STRING_LITERAL_RE = re.compile(r"^\s*'((?:''|[^'])*)'\s*$")

_CREATE_INDEX_NO_CONCURRENTLY_RE = re.compile(
    r"\bCREATE\s+(?:UNIQUE\s+)?INDEX\b(?!\s+CONCURRENTLY\b)",
    re.IGNORECASE,
)
_DROP_COLUMN_RE = re.compile(r"^\s*DROP\s+COLUMN\b", re.IGNORECASE)
_ADD_COL_ACTION_RE = re.compile(
    rf"^\s*ADD\s+(?:COLUMN\s+)?(?:IF\s+NOT\s+EXISTS\s+)?(?P<col>{_IDENT_PART})\b",
    re.IGNORECASE,
)
_ALTER_COL_TYPE_RE = re.compile(
    rf"^\s*ALTER\s+(?:COLUMN\s+)?{_IDENT_PART}\s+(?:SET\s+DATA\s+)?TYPE\b",
    re.IGNORECASE,
)
_NOT_NULL_RE = re.compile(r"\bNOT\s+NULL\b", re.IGNORECASE)
_DEFAULT_RE = re.compile(r"\bDEFAULT\b", re.IGNORECASE)

_TABLE_CONSTRAINT_KEYWORDS = frozenset(
    {"CONSTRAINT", "PRIMARY", "UNIQUE", "CHECK", "FOREIGN", "EXCLUDE", "LIKE"}
)


@dataclass(frozen=True, slots=True)
class _GeoColumn:
    schema: str
    table: str
    display_table: str
    column: str
    file: str
    line: int


def _rel_path(file_path: Path, project_root: Path) -> str:
    try:
        return file_path.resolve().relative_to(project_root.resolve()).as_posix()
    except (ValueError, OSError):
        return file_path.as_posix()


def _normalize_tool_path(raw_path: str, project_root: Path) -> str:
    if not raw_path:
        return ""
    candidate = Path(raw_path)
    if candidate.is_absolute():
        return _rel_path(candidate, project_root)
    return raw_path.replace("\\", "/").lstrip("./")


def _extract_statement_until_semicolon(text: str, start_idx: int) -> str:
    """Extract SQL text from start_idx up to the next top-level semicolon, respecting quotes."""
    in_single = False
    in_double = False
    i = start_idx
    n = len(text)
    while i < n:
        ch = text[i]
        if in_single:
            if ch == "'":
                if i + 1 < n and text[i + 1] == "'":
                    i += 2
                    continue
                in_single = False
        elif in_double:
            if ch == '"':
                if i + 1 < n and text[i + 1] == '"':
                    i += 2
                    continue
                in_double = False
        elif ch == "'":
            in_single = True
        elif ch == '"':
            in_double = True
        elif ch == ";":
            return text[start_idx:i]
        i += 1
    return text[start_idx:]


def _is_ignored(path: Path, project_root: Path) -> bool:
    try:
        parts = path.resolve().relative_to(project_root.resolve()).parts
    except (ValueError, OSError):
        parts = path.parts
    return any(part in _IGNORED_DIRS for part in parts)


def _collect_project_sql_files(project_root: Path) -> list[Path]:
    if not project_root.is_dir():
        return []
    found = [
        p
        for p in project_root.rglob("*.sql")
        if p.is_file() and not _is_ignored(p, project_root)
    ]
    return sorted(found, key=lambda p: p.as_posix())


def _strip_sql_comments_preserve_lines(sql: str) -> str:
    """Replace SQL comments (-- and /* ... */) with spaces while preserving line numbers and strings."""

    def _repl(match: re.Match[str]) -> str:
        token = match.group(0)
        if token.startswith("--"):
            return " " * len(token)
        if token.startswith("/*"):
            return "".join("\n" if ch == "\n" else " " for ch in token)
        return token

    return _COMMENT_OR_STRING_RE.sub(_repl, sql)


def _line_at(text: str, offset: int) -> int:
    return text.count("\n", 0, offset) + 1


def _normalize_ident(raw: str) -> str:
    cleaned = raw.strip()
    if len(cleaned) >= 2 and cleaned[0] == '"' and cleaned[-1] == '"':
        cleaned = cleaned[1:-1].replace('""', '"')
    return cleaned.lower()


def _split_table_ident(raw: str) -> tuple[str, str, str]:
    """Return (schema, table, display_table) normalized to lowercase."""
    parts = _IDENT_TOKEN_RE.findall(raw)
    if len(parts) >= 2:
        schema = _normalize_ident(parts[-2])
        table = _normalize_ident(parts[-1])
        return schema, table, f"{schema}.{table}"
    if len(parts) == 1:
        table = _normalize_ident(parts[0])
        return "", table, table
    norm = _normalize_ident(raw)
    return "", norm, norm


def _extract_balanced_parens(text: str, open_paren_idx: int) -> tuple[str, int] | None:
    """Return (inner_text, close_paren_idx) for the balanced parens starting at open_paren_idx."""
    if open_paren_idx >= len(text) or text[open_paren_idx] != "(":
        return None
    depth = 0
    in_single = False
    in_double = False
    i = open_paren_idx
    n = len(text)
    while i < n:
        ch = text[i]
        if in_single:
            if ch == "'":
                if i + 1 < n and text[i + 1] == "'":
                    i += 2
                    continue
                in_single = False
        elif in_double:
            if ch == '"':
                if i + 1 < n and text[i + 1] == '"':
                    i += 2
                    continue
                in_double = False
        elif ch == "'":
            in_single = True
        elif ch == '"':
            in_double = True
        elif ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return text[open_paren_idx + 1 : i], i
        i += 1
    return None


def _split_top_level_commas(text: str) -> list[tuple[str, int]]:
    """Split text on commas at paren depth 0, returning (segment, start_offset) pairs."""
    segments: list[tuple[str, int]] = []
    depth = 0
    in_single = False
    in_double = False
    start = 0
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if in_single:
            if ch == "'":
                if i + 1 < n and text[i + 1] == "'":
                    i += 2
                    continue
                in_single = False
        elif in_double:
            if ch == '"':
                if i + 1 < n and text[i + 1] == '"':
                    i += 2
                    continue
                in_double = False
        elif ch == "'":
            in_single = True
        elif ch == '"':
            in_double = True
        elif ch == "(":
            depth += 1
        elif ch == ")":
            depth = max(0, depth - 1)
        elif ch == "," and depth == 0:
            segments.append((text[start:i], start))
            start = i + 1
        i += 1
    if start < n:
        segments.append((text[start:], start))
    return segments


def _extract_geometry_columns(clean_sql: str, rel_path: str) -> list[_GeoColumn]:
    columns: list[_GeoColumn] = []

    # 1. CREATE TABLE (...)
    for match in _CREATE_TABLE_RE.finditer(clean_sql):
        schema, table, display_table = _split_table_ident(match.group("table"))
        open_idx = match.end() - 1
        extracted = _extract_balanced_parens(clean_sql, open_idx)
        if not extracted:
            continue
        body, _ = extracted
        body_start = open_idx + 1
        for seg, seg_offset in _split_top_level_commas(body):
            stripped = seg.lstrip()
            if not stripped:
                continue
            first_word = stripped.split(None, 1)[0].strip('"').upper()
            if first_word in _TABLE_CONSTRAINT_KEYWORDS:
                continue
            col_match = _COL_GEO_TYPE_RE.match(seg)
            if col_match:
                col_name = _normalize_ident(col_match.group("col"))
                col_offset = body_start + seg_offset + (len(seg) - len(stripped))
                columns.append(
                    _GeoColumn(
                        schema=schema,
                        table=table,
                        display_table=display_table,
                        column=col_name,
                        file=rel_path,
                        line=_line_at(clean_sql, col_offset),
                    )
                )

    # 2. ALTER TABLE ... ADD [COLUMN] ... geometry/geography
    for match in _ALTER_TABLE_HEAD_RE.finditer(clean_sql):
        schema, table, display_table = _split_table_ident(match.group("table"))
        body_start = match.end()
        body = _extract_statement_until_semicolon(clean_sql, body_start)
        for seg, seg_offset in _split_top_level_commas(body):
            add_match = _ALTER_ADD_GEO_RE.match(seg)
            if not add_match:
                continue
            raw_col = add_match.group("col")
            if raw_col.strip('"').upper() in _TABLE_CONSTRAINT_KEYWORDS:
                continue
            col_name = _normalize_ident(raw_col)
            leading_ws = len(seg) - len(seg.lstrip())
            columns.append(
                _GeoColumn(
                    schema=schema,
                    table=table,
                    display_table=display_table,
                    column=col_name,
                    file=rel_path,
                    line=_line_at(clean_sql, body_start + seg_offset + leading_ws),
                )
            )

    # 3. SELECT AddGeometryColumn(...)
    for match in _ADD_GEOM_COL_RE.finditer(clean_sql):
        open_idx = match.end() - 1
        extracted = _extract_balanced_parens(clean_sql, open_idx)
        if not extracted:
            continue
        args_text, _ = extracted
        leading_strings: list[str] = []
        for arg_seg, _ in _split_top_level_commas(args_text):
            lit = _STRING_LITERAL_RE.match(arg_seg)
            if lit:
                leading_strings.append(lit.group(1).replace("''", "'"))
            else:
                break
        if len(leading_strings) == 2:
            schema, table, col = "", leading_strings[0].lower(), leading_strings[1].lower()
        elif len(leading_strings) == 3:
            schema = leading_strings[0].lower()
            table = leading_strings[1].lower()
            col = leading_strings[2].lower()
        elif len(leading_strings) >= 4:
            schema = leading_strings[1].lower()
            table = leading_strings[2].lower()
            col = leading_strings[3].lower()
        else:
            continue
        display_table = f"{schema}.{table}" if schema else table
        columns.append(
            _GeoColumn(
                schema=schema,
                table=table,
                display_table=display_table,
                column=col,
                file=rel_path,
                line=_line_at(clean_sql, match.start()),
            )
        )

    return columns


def _extract_gist_indexes(clean_sql: str) -> set[tuple[str, str, str]]:
    """Return set of (schema, table, column) tuples indexed with GIST or SPGIST."""
    indexed: set[tuple[str, str, str]] = set()
    for match in _CREATE_GIST_INDEX_RE.finditer(clean_sql):
        schema, table, _ = _split_table_ident(match.group("table"))
        open_idx = match.end() - 1
        extracted = _extract_balanced_parens(clean_sql, open_idx)
        if not extracted:
            continue
        expr, _ = extracted
        for tok in _IDENT_TOKEN_RE.findall(expr):
            indexed.add((schema, table, _normalize_ident(tok)))
    return indexed


def _has_gist_index(col: _GeoColumn, gist_indexes: set[tuple[str, str, str]]) -> bool:
    for idx_schema, idx_table, idx_col in gist_indexes:
        if idx_table != col.table or idx_col != col.column:
            continue
        if not idx_schema or not col.schema or idx_schema == col.schema:
            return True
    return False


def analyze_sql_files(
    sql_files: list[Path],
    project_root: Path,
    policy: EffectivePolicy,
    index_context_files: list[Path] | None = None,
) -> list[Finding]:
    """Check PostGIS geometry/geography columns for missing GIST/SPGIST spatial indexes."""
    target_paths = [p for p in sql_files if p.is_file()]
    if not target_paths:
        return []

    context_paths = list(dict.fromkeys([*target_paths, *(index_context_files or [])]))
    gist_indexes: set[tuple[str, str, str]] = set()
    cleaned_by_path: dict[Path, str] = {}

    for fpath in context_paths:
        if not fpath.is_file():
            continue
        try:
            raw = fpath.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        cleaned = _strip_sql_comments_preserve_lines(raw)
        cleaned_by_path[fpath] = cleaned
        gist_indexes.update(_extract_gist_indexes(cleaned))

    findings: list[Finding] = []
    for fpath in target_paths:
        cleaned = cleaned_by_path.get(fpath)
        if cleaned is None:
            continue
        rel = _rel_path(fpath, project_root)
        if is_exception_active(policy, "SQL-GIS-001", rel):
            continue
        for geo_col in _extract_geometry_columns(cleaned, rel):
            if not _has_gist_index(geo_col, gist_indexes):
                findings.append(
                    Finding(
                        rule_id="SQL-GIS-001",
                        severity=Severity.ERROR,
                        file=geo_col.file,
                        line=geo_col.line,
                        message=(
                            f"PostGIS spatial column `{geo_col.display_table}.{geo_col.column}` "
                            "has no GIST/SPGIST spatial index"
                        ),
                        fix_hint=(
                            f"Create a spatial index: CREATE INDEX CONCURRENTLY "
                            f"idx_{geo_col.table}_{geo_col.column}_gist "
                            f"ON {geo_col.display_table} USING GIST ({geo_col.column});"
                        ),
                        tool="aiguard-sql-static",
                    )
                )
    return findings


def scan_sql_migrations(
    file_path: Path,
    project_root: Path,
    policy: EffectivePolicy,
) -> list[Finding]:
    """Built-in PostgreSQL blocking migration guard (`SQL-MIG-001`)."""
    if not file_path.is_file():
        return []
    rel = _rel_path(file_path, project_root)
    if is_exception_active(policy, "SQL-MIG-001", rel):
        return []
    try:
        raw = file_path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return []

    clean_sql = _strip_sql_comments_preserve_lines(raw)
    findings: list[Finding] = []

    # 1. CREATE [UNIQUE] INDEX without CONCURRENTLY
    for match in _CREATE_INDEX_NO_CONCURRENTLY_RE.finditer(clean_sql):
        findings.append(
            Finding(
                rule_id="SQL-MIG-001",
                severity=Severity.ERROR,
                file=rel,
                line=_line_at(clean_sql, match.start()),
                message="Blocking migration: CREATE INDEX without CONCURRENTLY locks writes on the table",
                fix_hint="Use `CREATE INDEX CONCURRENTLY ...` (outside an explicit transaction block).",
                tool="aiguard-sql-static",
            )
        )

    # 2-4. ALTER TABLE blocking operations
    for match in _ALTER_TABLE_HEAD_RE.finditer(clean_sql):
        body_start = match.end()
        body = _extract_statement_until_semicolon(clean_sql, body_start)
        for seg, seg_offset in _split_top_level_commas(body):
            leading_ws = len(seg) - len(seg.lstrip())
            line_no = _line_at(clean_sql, body_start + seg_offset + leading_ws)

            if _DROP_COLUMN_RE.match(seg):
                findings.append(
                    Finding(
                        rule_id="SQL-MIG-001",
                        severity=Severity.ERROR,
                        file=rel,
                        line=line_no,
                        message="Blocking migration: ALTER TABLE ... DROP COLUMN locks the table and can break running queries",
                        fix_hint="Stop reading/writing the column in application code first, then drop in a subsequent expand/contract release.",
                        tool="aiguard-sql-static",
                    )
                )
                continue

            if _ALTER_COL_TYPE_RE.match(seg):
                findings.append(
                    Finding(
                        rule_id="SQL-MIG-001",
                        severity=Severity.ERROR,
                        file=rel,
                        line=line_no,
                        message="Blocking migration: ALTER TABLE ... ALTER COLUMN ... TYPE rewrites the table under ACCESS EXCLUSIVE lock",
                        fix_hint="Use expand/contract: add a new column, backfill in batches, swap reads/writes, then drop the old column.",
                        tool="aiguard-sql-static",
                    )
                )
                continue

            add_match = _ADD_COL_ACTION_RE.match(seg)
            if add_match:
                col_kw = add_match.group("col").strip('"').upper()
                if (
                    col_kw not in _TABLE_CONSTRAINT_KEYWORDS
                    and _NOT_NULL_RE.search(seg)
                    and not _DEFAULT_RE.search(seg)
                ):
                    findings.append(
                        Finding(
                            rule_id="SQL-MIG-001",
                            severity=Severity.ERROR,
                            file=rel,
                            line=line_no,
                            message="Blocking migration: ALTER TABLE ... ADD COLUMN ... NOT NULL without DEFAULT fails on populated tables or locks writes",
                            fix_hint="Add a DEFAULT value, or add the column nullable, backfill, and validate a NOT NULL CHECK constraint.",
                            tool="aiguard-sql-static",
                        )
                    )

    findings.sort(key=lambda f: f.line)
    return findings


def _parse_sqlfluff_json(
    stdout: str,
    project_root: Path,
    policy: EffectivePolicy,
) -> tuple[bool, list[Finding]]:
    """Parse sqlfluff JSON output. Returns (parsed_ok, findings)."""
    if not stdout.strip():
        return True, []
    try:
        data = json.loads(stdout)
    except json.JSONDecodeError:
        return False, []
    if not isinstance(data, list):
        return False, []

    findings: list[Finding] = []
    for file_entry in data:
        if not isinstance(file_entry, dict):
            continue
        raw_path = str(file_entry.get("filepath", ""))
        rel = _normalize_tool_path(raw_path, project_root)
        if is_exception_active(policy, "SQL-FLUFF-001", rel):
            continue
        violations = file_entry.get("violations", [])
        if not isinstance(violations, list):
            continue
        for viol in violations:
            if not isinstance(viol, dict):
                continue
            code = str(viol.get("code") or "SQLFLUFF")
            desc = str(viol.get("description") or "SQLFluff lint violation")
            line = int(viol.get("start_line_no") or viol.get("line_no") or 0)
            is_parse_err = code.upper().startswith("PRS")
            if is_parse_err or policy.strictness == "strict":
                sev = Severity.ERROR
                blocking = True
            else:
                sev = Severity.WARNING
                blocking = False
            findings.append(
                Finding(
                    rule_id="SQL-FLUFF-001",
                    severity=sev,
                    file=rel,
                    line=line,
                    message=f"[{code}] {desc}",
                    fix_hint="Run `sqlfluff fix --dialect postgres` or resolve the SQLFluff violation.",
                    tool="sqlfluff",
                    blocking=blocking,
                )
            )
    return True, findings


def _iter_squawk_items(data: Any) -> list[tuple[str, dict[str, Any]]]:
    """Normalize various squawk JSON shapes (array or object) into (default_file, violation_dict) pairs."""
    items: list[tuple[str, dict[str, Any]]] = []
    if isinstance(data, list):
        for elem in data:
            if not isinstance(elem, dict):
                continue
            nested = elem.get("violations") or elem.get("messages")
            if isinstance(nested, list):
                fname = str(elem.get("file") or elem.get("filename") or "")
                for v in nested:
                    if isinstance(v, dict):
                        items.append((fname, v))
            else:
                items.append(("", elem))
    elif isinstance(data, dict):
        for key in ("violations", "results", "errors", "findings"):
            val = data.get(key)
            if isinstance(val, list):
                for v in val:
                    if isinstance(v, dict):
                        items.append((str(data.get("file") or ""), v))
                return items
        files_val = data.get("files")
        if isinstance(files_val, list):
            for entry in files_val:
                if isinstance(entry, dict):
                    fname = str(entry.get("file") or entry.get("filename") or "")
                    for v in entry.get("violations", []):
                        if isinstance(v, dict):
                            items.append((fname, v))
            return items
        if "message" in data or "rule_name" in data:
            items.append(("", data))
    return items


def _parse_squawk_json(
    stdout: str,
    project_root: Path,
    policy: EffectivePolicy,
) -> tuple[bool, list[Finding]]:
    """Parse squawk JSON output (array or object shapes). Returns (parsed_ok, findings)."""
    if not stdout.strip():
        return True, []
    try:
        data = json.loads(stdout)
    except json.JSONDecodeError:
        return False, []
    if not isinstance(data, list | dict):
        return False, []

    findings: list[Finding] = []
    for default_file, item in _iter_squawk_items(data):
        raw_path = str(item.get("file") or item.get("filename") or default_file or "")
        rel = _normalize_tool_path(raw_path, project_root)
        if is_exception_active(policy, "SQL-SQUAWK-001", rel):
            continue
        rule_name = str(item.get("rule_name") or item.get("rule") or "squawk")
        msg = str(item.get("message") or f"Unsafe PostgreSQL migration ({rule_name})")
        line = int(item.get("line") or item.get("line_no") or 0)
        help_text = str(item.get("help") or "")
        findings.append(
            Finding(
                rule_id="SQL-SQUAWK-001",
                severity=Severity.ERROR,
                file=rel,
                line=line,
                message=f"[{rule_name}] {msg}",
                fix_hint=help_text or "Follow squawk guidance for zero-downtime PostgreSQL migrations.",
                tool="squawk",
            )
        )
    return True, findings


class SqlDbStackRunner(StackRunner):
    metadata = StackMetadata(
        name="sql-db",
        display_name="SQL, PostgreSQL & PostGIS",
        description=(
            "SQLFluff (PostgreSQL/PostGIS linting), squawk (safe PostgreSQL migrations), "
            "and built-in PostGIS GIST spatial index guard"
        ),
        languages=("SQL", "PL/pgSQL", "PostGIS"),
        file_extensions=(".sql",),
        marker_files=("*.sql", ".sqlfluff", "alembic.ini", "migrations", "sql"),
        tools=(
            ToolSpec("sqlfluff", ("sqlfluff", "--version"), "SQL & PostGIS linter (Tier 0/1)"),
            ToolSpec("squawk", ("squawk", "--version"), "PostgreSQL safe migration linter (Tier 1/2)"),
        ),
        tier0_summary="sqlfluff (postgres), built-in PostGIS GIST & blocking migration guard",
        tier1_summary="sqlfluff, squawk (or built-in migration guard), cross-file PostGIS GIST guard",
        tier2_summary="full project sqlfluff, squawk, cross-file PostGIS GIST guard",
    )

    def detect(self, project_root: Path) -> bool:
        if (project_root / ".sqlfluff").is_file() or (project_root / "alembic.ini").is_file():
            return True
        if any(p.is_file() for p in project_root.glob("*.sql")):
            return True
        for sub in _SQL_DETECT_SUBDIRS:
            sub_dir = project_root / sub
            if sub_dir.is_dir():
                for p in sub_dir.rglob("*.sql"):
                    if p.is_file() and not _is_ignored(p, project_root):
                        return True
        return False

    def _run_sqlfluff(
        self,
        sql_files: list[Path],
        project_root: Path,
        policy: EffectivePolicy,
        timeout_sec: float,
        out: RunnerOutput,
    ) -> None:
        if not sql_files:
            return
        if not find_executable(["sqlfluff"]):
            out.skipped.append("sqlfluff (not installed)")
            return
        res = run_cmd(
            ["sqlfluff", "lint", "--dialect", "postgres", "--format", "json", *[str(f) for f in sql_files]],
            cwd=project_root,
            timeout_sec=timeout_sec,
        )
        if not res.available:
            out.skipped.append("sqlfluff (not installed)")
            return
        out.executed.append("sqlfluff")
        parsed_ok, findings = _parse_sqlfluff_json(res.stdout, project_root, policy)
        if parsed_ok:
            out.findings.extend(findings)
        elif res.returncode != 0:
            first_rel = _rel_path(sql_files[0], project_root)
            if not is_exception_active(policy, "SQL-FLUFF-001", first_rel):
                snippet = (res.stderr or res.stdout).strip()[:350]
                out.findings.append(
                    Finding(
                        rule_id="SQL-FLUFF-001",
                        severity=Severity.ERROR,
                        file=first_rel,
                        line=0,
                        message=f"sqlfluff lint failed: {snippet}",
                        fix_hint="Run `sqlfluff lint --dialect postgres` locally and fix SQL syntax or lint errors.",
                        tool="sqlfluff",
                    )
                )

    def _run_squawk_or_fallback(
        self,
        sql_files: list[Path],
        project_root: Path,
        policy: EffectivePolicy,
        timeout_sec: float,
        out: RunnerOutput,
    ) -> None:
        if not sql_files:
            return
        if find_executable(["squawk"]):
            res = run_cmd(
                ["squawk", "--reporter", "json", *[str(f) for f in sql_files]],
                cwd=project_root,
                timeout_sec=timeout_sec,
            )
            if res.available:
                out.executed.append("squawk")
                parsed_ok, findings = _parse_squawk_json(res.stdout, project_root, policy)
                if parsed_ok:
                    out.findings.extend(findings)
                elif res.returncode != 0:
                    first_rel = _rel_path(sql_files[0], project_root)
                    if not is_exception_active(policy, "SQL-SQUAWK-001", first_rel):
                        snippet = (res.stderr or res.stdout).strip()[:350]
                        out.findings.append(
                            Finding(
                                rule_id="SQL-SQUAWK-001",
                                severity=Severity.ERROR,
                                file=first_rel,
                                line=0,
                                message=f"squawk migration check failed: {snippet}",
                                fix_hint="Run `squawk` locally and refactor blocking PostgreSQL migrations.",
                                tool="squawk",
                            )
                        )
                return

        out.skipped.append("squawk (not installed)")
        for fpath in sql_files:
            out.findings.extend(scan_sql_migrations(fpath, project_root, policy))

    def run_tier0(
        self,
        project_root: Path,
        policy: EffectivePolicy,
        target_files: list[Path],
    ) -> RunnerOutput:
        out = RunnerOutput()
        sql_files = [f for f in target_files if f.is_file() and f.suffix.lower() == ".sql"]
        if not sql_files:
            return out

        out.executed.append("sql_static")
        out.findings.extend(analyze_sql_files(sql_files, project_root, policy))
        for fpath in sql_files:
            out.findings.extend(scan_sql_migrations(fpath, project_root, policy))

        timeout_sec = max(1.5, policy.tier0_timeout_ms / 1000.0 + 2.0)
        self._run_sqlfluff(sql_files, project_root, policy, timeout_sec, out)
        return out

    def run_tier1(
        self,
        project_root: Path,
        policy: EffectivePolicy,
        changed_files: list[Path],
    ) -> RunnerOutput:
        out = RunnerOutput()
        all_sql = _collect_project_sql_files(project_root)
        changed_sql = [f for f in changed_files if f.is_file() and f.suffix.lower() == ".sql"]
        target_sql = changed_sql or all_sql
        if not target_sql:
            return out

        out.executed.append("sql_static")
        out.findings.extend(
            analyze_sql_files(target_sql, project_root, policy, index_context_files=all_sql)
        )

        timeout_sec = float(policy.tier1_timeout_sec)
        self._run_sqlfluff(target_sql, project_root, policy, timeout_sec, out)
        self._run_squawk_or_fallback(target_sql, project_root, policy, timeout_sec, out)
        return out

    def run_tier2(
        self,
        project_root: Path,
        policy: EffectivePolicy,
        changed_files: list[Path],
    ) -> RunnerOutput:
        out = RunnerOutput()
        all_sql = _collect_project_sql_files(project_root)
        target_sql = all_sql or [f for f in changed_files if f.is_file() and f.suffix.lower() == ".sql"]
        if not target_sql:
            return out

        out.executed.append("sql_static")
        out.findings.extend(
            analyze_sql_files(target_sql, project_root, policy, index_context_files=target_sql)
        )

        timeout_sec = max(60.0, float(policy.tier1_timeout_sec))
        self._run_sqlfluff(target_sql, project_root, policy, timeout_sec, out)
        self._run_squawk_or_fallback(target_sql, project_root, policy, timeout_sec, out)
        return out
