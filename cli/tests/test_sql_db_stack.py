"""Unit tests for the built-in `sql-db` (SQL, PostgreSQL & PostGIS) stack runner."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from aiguard.models import EffectivePolicy, PolicyException, Severity
from aiguard.policy import load_effective_policy
from aiguard.runners.common import CmdOutput
from aiguard.runners.registry import detect_stacks_for_project, discover_all_runners
from aiguard.runners.stacks import sql_db_stack
from aiguard.runners.stacks.sql_db_stack import (
    SqlDbStackRunner,
    analyze_sql_files,
    scan_sql_migrations,
)


def _policy(strictness: str = "baseline", exceptions: list[PolicyException] | None = None) -> EffectivePolicy:
    return EffectivePolicy(
        profiles=["sql-db"],
        strictness=strictness,
        exceptions=exceptions or [],
    )


def test_sql_db_registered_and_metadata() -> None:
    registry = discover_all_runners()
    assert "sql-db" in registry
    runner = registry["sql-db"]
    assert isinstance(runner, SqlDbStackRunner)
    meta = runner.metadata
    assert meta.name == "sql-db"
    assert meta.display_name == "SQL, PostgreSQL & PostGIS"
    assert ".sql" in meta.file_extensions
    assert "PostGIS" in meta.languages
    tool_names = {t.name for t in meta.tools}
    assert {"sqlfluff", "squawk"} == tool_names
    assert meta.tier0_summary
    assert meta.tier1_summary
    assert meta.tier2_summary


def test_sql_db_policy_profile_loads(tmp_path: Path) -> None:
    (tmp_path / "AGENT_POLICY.yaml").write_text(
        'version: 2\nframework:\n  profiles: ["sql-db"]\n',
        encoding="utf-8",
    )
    policy = load_effective_policy(tmp_path)
    assert not policy.policy_warnings
    assert "sqlfluff" in policy.tier0_checks
    assert "sql_static" in policy.tier0_checks
    assert "squawk" in policy.tier1_checks
    assert "squawk" in policy.tier2_checks


def test_detect_markers_and_no_false_positives(tmp_path: Path) -> None:
    runner = SqlDbStackRunner()

    # Empty project -> False
    empty_dir = tmp_path / "empty"
    empty_dir.mkdir()
    assert runner.detect(empty_dir) is False

    # Empty migrations/ and sql/ dirs -> False
    empty_dirs = tmp_path / "empty_dirs"
    (empty_dirs / "migrations").mkdir(parents=True)
    (empty_dirs / "sql").mkdir(parents=True)
    (empty_dirs / "db").mkdir(parents=True)
    assert runner.detect(empty_dirs) is False

    # SQL file inside .venv or .git -> False
    ignored_dir = tmp_path / "ignored"
    (ignored_dir / ".venv" / "migrations").mkdir(parents=True)
    (ignored_dir / ".venv" / "migrations" / "001.sql").write_text("SELECT 1;\n", encoding="utf-8")
    (ignored_dir / ".git" / "sql").mkdir(parents=True)
    (ignored_dir / ".git" / "sql" / "hook.sql").write_text("SELECT 1;\n", encoding="utf-8")
    assert runner.detect(ignored_dir) is False

    # .sqlfluff marker -> True
    fluff_dir = tmp_path / "fluff"
    fluff_dir.mkdir()
    (fluff_dir / ".sqlfluff").write_text("[sqlfluff]\ndialect = postgres\n", encoding="utf-8")
    assert runner.detect(fluff_dir) is True
    assert "sql-db" in detect_stacks_for_project(fluff_dir)

    # alembic.ini marker -> True
    alembic_dir = tmp_path / "alembic"
    alembic_dir.mkdir()
    (alembic_dir / "alembic.ini").write_text("[alembic]\n", encoding="utf-8")
    assert runner.detect(alembic_dir) is True

    # Root .sql file -> True
    root_sql = tmp_path / "root_sql"
    root_sql.mkdir()
    (root_sql / "schema.sql").write_text("CREATE TABLE t (id int);\n", encoding="utf-8")
    assert runner.detect(root_sql) is True

    # migrations/*.sql -> True
    mig_sql = tmp_path / "mig_sql"
    (mig_sql / "migrations" / "versions").mkdir(parents=True)
    (mig_sql / "migrations" / "versions" / "001_init.sql").write_text("SELECT 1;\n", encoding="utf-8")
    assert runner.detect(mig_sql) is True

    # db/*.sql -> True
    db_sql = tmp_path / "db_sql"
    (db_sql / "db").mkdir(parents=True)
    (db_sql / "db" / "init.sql").write_text("SELECT 1;\n", encoding="utf-8")
    assert runner.detect(db_sql) is True


def test_gist_guard_detects_missing_spatial_indexes(tmp_path: Path) -> None:
    sql_file = tmp_path / "migrations" / "001_spatial.sql"
    sql_file.parent.mkdir(parents=True)
    sql_file.write_text(
        """
-- CREATE TABLE commented_out (geom geometry(Point, 4326));
/*
CREATE TABLE block_commented (
    area geography(Polygon, 4326)
);
*/
CREATE TABLE IF NOT EXISTS public.parcels (
    id BIGSERIAL PRIMARY KEY,
    name TEXT NOT NULL,
    geom geometry(Polygon, 4326)
);

ALTER TABLE public.roads ADD COLUMN IF NOT EXISTS center_line geography(LineString, 4326);

SELECT AddGeometryColumn('public', 'buildings', 'footprint', 4326, 'POLYGON', 2);
""",
        encoding="utf-8",
    )

    findings = analyze_sql_files([sql_file], tmp_path, _policy())
    gis_findings = [f for f in findings if f.rule_id == "SQL-GIS-001"]
    assert len(gis_findings) == 3
    assert all(f.severity == Severity.ERROR for f in gis_findings)
    messages = "\n".join(f.message for f in gis_findings)
    assert "parcels" in messages
    assert "geom" in messages
    assert "roads" in messages
    assert "center_line" in messages
    assert "buildings" in messages
    assert "footprint" in messages
    assert any("CREATE INDEX CONCURRENTLY idx_parcels_geom_gist ON" in f.fix_hint for f in gis_findings)
    assert "commented_out" not in messages
    assert "block_commented" not in messages


def test_gist_guard_satisfied_by_gist_and_spgist_across_files(tmp_path: Path) -> None:
    mig_dir = tmp_path / "migrations"
    mig_dir.mkdir()
    f1 = mig_dir / "001_tables.sql"
    f1.write_text(
        """
CREATE TABLE "public"."parcels" (
    id INT PRIMARY KEY,
    geom geometry(Polygon, 2180)
);
CREATE TABLE points (
    id INT PRIMARY KEY,
    loc geography(Point, 4326)
);
""",
        encoding="utf-8",
    )
    f2 = mig_dir / "002_indexes.sql"
    f2.write_text(
        """
CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_parcels_geom_gist
    ON parcels USING GIST (geom);
CREATE INDEX CONCURRENTLY idx_points_loc_spgist
    ON public."points" USING spgist ("loc");
""",
        encoding="utf-8",
    )

    # Single-file scan on f1 alone flags both missing indexes
    single_findings = analyze_sql_files([f1], tmp_path, _policy())
    assert len([f for f in single_findings if f.rule_id == "SQL-GIS-001"]) == 2

    # A non-GIST (BTREE) index does NOT satisfy SQL-GIS-001
    f_btree = mig_dir / "001b_btree.sql"
    f_btree.write_text("CREATE INDEX CONCURRENTLY idx_parcels_btree ON parcels USING btree (geom);\n", encoding="utf-8")
    btree_findings = analyze_sql_files([f1, f_btree], tmp_path, _policy())
    assert len([f for f in btree_findings if f.rule_id == "SQL-GIS-001"]) == 2

    # Cross-file scan (f1 + f2) satisfies both via GIST and SPGIST
    cross_findings = analyze_sql_files([f1, f2], tmp_path, _policy())
    assert [f for f in cross_findings if f.rule_id == "SQL-GIS-001"] == []


def test_migration_guard_detects_blocking_operations_and_allows_safe_ones(tmp_path: Path) -> None:
    sql_file = tmp_path / "migrations" / "003_unsafe.sql"
    sql_file.parent.mkdir(parents=True)
    sql_file.write_text(
        """
-- Safe index (CONCURRENTLY)
CREATE INDEX CONCURRENTLY idx_users_email ON users (email);

-- Unsafe: missing CONCURRENTLY
CREATE UNIQUE INDEX idx_users_slug ON users (slug);

-- Unsafe: DROP COLUMN
ALTER TABLE users DROP COLUMN legacy_token;

-- Unsafe: ADD COLUMN NOT NULL without DEFAULT
ALTER TABLE users ADD COLUMN tenant_id BIGINT NOT NULL;

-- Safe: ADD COLUMN NOT NULL with DEFAULT
ALTER TABLE users ADD COLUMN is_active BOOLEAN NOT NULL DEFAULT true;

-- Unsafe: ALTER COLUMN TYPE
ALTER TABLE users ALTER COLUMN phone TYPE VARCHAR(64);

-- Safe: ADD CONSTRAINT CHECK (NOT NULL) is not ADD COLUMN
ALTER TABLE users ADD CONSTRAINT chk_name CHECK (name IS NOT NULL);
""",
        encoding="utf-8",
    )

    findings = scan_sql_migrations(sql_file, tmp_path, _policy())
    assert len(findings) == 4
    assert all(f.rule_id == "SQL-MIG-001" for f in findings)
    assert all(f.severity == Severity.ERROR for f in findings)
    joined = "\n".join(f.message.lower() for f in findings)
    assert "concurrently" in joined
    assert "drop column" in joined
    assert "not null" in joined
    assert "type" in joined


def test_exceptions_suppress_sql_gis_and_mig_rules(tmp_path: Path) -> None:
    sql_file = tmp_path / "migrations" / "legacy.sql"
    sql_file.parent.mkdir(parents=True)
    sql_file.write_text(
        """
CREATE TABLE legacy_geo (geom geometry(Point, 4326));
CREATE INDEX idx_legacy ON legacy_geo (id);
""",
        encoding="utf-8",
    )
    policy = _policy(
        exceptions=[
            PolicyException(
                rule_id="SQL-GIS-001",
                path="migrations/legacy.sql",
                owner="dba",
                reason="Legacy table pending archive",
            ),
            PolicyException(
                rule_id="SQL-MIG-001",
                path="migrations/*.sql",
                owner="dba",
                reason="Initial backfill",
            ),
        ]
    )
    assert analyze_sql_files([sql_file], tmp_path, policy) == []
    assert scan_sql_migrations(sql_file, tmp_path, policy) == []


def test_tier0_sqlfluff_json_parsing_and_strictness(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    sql_file = tmp_path / "query.sql"
    sql_file.write_text("select * from users;\n", encoding="utf-8")

    payload = json.dumps(
        [
            {
                "filepath": str(sql_file),
                "violations": [
                    {
                        "start_line_no": 1,
                        "start_line_pos": 1,
                        "code": "CP01",
                        "description": "Keywords must be upper case.",
                    },
                    {
                        "start_line_no": 1,
                        "start_line_pos": 8,
                        "code": "PRS",
                        "description": "Line 1, Position 8: Found unparsable section.",
                    },
                ],
            }
        ]
    )

    monkeypatch.setattr(sql_db_stack, "find_executable", lambda names: "sqlfluff" if "sqlfluff" in names else None)
    monkeypatch.setattr(
        sql_db_stack,
        "run_cmd",
        lambda args, cwd, timeout_sec=30.0: CmdOutput(available=True, returncode=1, stdout=payload, stderr=""),
    )

    runner = SqlDbStackRunner()
    out_baseline = runner.run_tier0(tmp_path, _policy("baseline"), [sql_file])
    assert "sqlfluff" in out_baseline.executed
    fluff_findings = [f for f in out_baseline.findings if f.rule_id == "SQL-FLUFF-001"]
    assert len(fluff_findings) == 2
    by_code = {("PRS" if "PRS" in f.message else "CP01"): f for f in fluff_findings}
    assert by_code["CP01"].severity == Severity.WARNING
    assert by_code["CP01"].blocking is False
    assert by_code["PRS"].severity == Severity.ERROR
    assert by_code["PRS"].blocking is True

    out_strict = runner.run_tier0(tmp_path, _policy("strict"), [sql_file])
    strict_fluff = [f for f in out_strict.findings if f.rule_id == "SQL-FLUFF-001"]
    assert all(f.severity == Severity.ERROR and f.blocking is True for f in strict_fluff)


def test_tier1_squawk_json_and_fallback_when_not_installed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    mig = tmp_path / "migrations" / "001_change.sql"
    mig.parent.mkdir(parents=True)
    mig.write_text("CREATE INDEX idx_t ON t (col);\n", encoding="utf-8")
    runner = SqlDbStackRunner()

    # Case 1: neither sqlfluff nor squawk installed -> skips both, runs built-in SQL-MIG-001 fallback
    monkeypatch.setattr(sql_db_stack, "find_executable", lambda names: None)
    out_missing = runner.run_tier1(tmp_path, _policy(), [mig])
    assert "sqlfluff (not installed)" in out_missing.skipped
    assert "squawk (not installed)" in out_missing.skipped
    assert "sql_static" in out_missing.executed
    assert any(f.rule_id == "SQL-MIG-001" for f in out_missing.findings)

    # Case 2: squawk installed and returns JSON array -> parses SQL-SQUAWK-001 and avoids duplicate SQL-MIG-001
    squawk_array = json.dumps(
        [
            {
                "file": str(mig),
                "line": 1,
                "rule_name": "require-concurrent-index-creation",
                "message": "Creating an index blocks writes.",
                "help": "Use CREATE INDEX CONCURRENTLY.",
            }
        ]
    )
    monkeypatch.setattr(sql_db_stack, "find_executable", lambda names: "squawk" if "squawk" in names else None)
    monkeypatch.setattr(
        sql_db_stack,
        "run_cmd",
        lambda args, cwd, timeout_sec=30.0: CmdOutput(available=True, returncode=1, stdout=squawk_array, stderr=""),
    )
    out_squawk = runner.run_tier1(tmp_path, _policy(), [mig])
    assert "squawk" in out_squawk.executed
    assert any(f.rule_id == "SQL-SQUAWK-001" for f in out_squawk.findings)
    assert not any(f.rule_id == "SQL-MIG-001" for f in out_squawk.findings)

    # Case 3: squawk returns JSON object wrapper shape in Tier 2
    squawk_obj = json.dumps(
        {
            "violations": [
                {
                    "file": "migrations/001_change.sql",
                    "line": 1,
                    "rule_name": "adding-not-nullable-field",
                    "message": "Adding NOT NULL column without default.",
                }
            ]
        }
    )
    monkeypatch.setattr(
        sql_db_stack,
        "run_cmd",
        lambda args, cwd, timeout_sec=30.0: CmdOutput(available=True, returncode=1, stdout=squawk_obj, stderr=""),
    )
    out_tier2 = runner.run_tier2(tmp_path, _policy(), [mig])
    assert "squawk" in out_tier2.executed
    assert any(f.rule_id == "SQL-SQUAWK-001" and f.line == 1 for f in out_tier2.findings)


def test_non_json_fallback_for_sqlfluff_and_squawk(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    sql_file = tmp_path / "broken.sql"
    sql_file.write_text("SELECT 1;\n", encoding="utf-8")
    runner = SqlDbStackRunner()

    monkeypatch.setattr(sql_db_stack, "find_executable", lambda names: names[0])
    monkeypatch.setattr(
        sql_db_stack,
        "run_cmd",
        lambda args, cwd, timeout_sec=30.0: CmdOutput(
            available=True,
            returncode=2,
            stdout="not valid json output",
            stderr="fatal error",
        ),
    )

    out = runner.run_tier1(tmp_path, _policy(), [sql_file])
    rule_ids = {f.rule_id for f in out.findings}
    assert "SQL-FLUFF-001" in rule_ids
    assert "SQL-SQUAWK-001" in rule_ids
