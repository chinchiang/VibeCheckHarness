# SPDX-License-Identifier: Apache-2.0
"""M2 selftest extensions (ST-2/ST-4/ST-5) and Z1 SQL migration tests (M2-X3, §4.2, §7.2; #164)."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

import pytest

from vibecheck.__main__ import main
from vibecheck.errors import StoreUnavailable
from vibecheck.models import validate_record
from vibecheck.selftest import (
    M2_REQUIRED_ITEMS,
    evaluate_st4_threshold,
    evaluate_st5_threshold,
    run_selftest,
)
from vibecheck.store import (
    EXPECTED_Z1_TABLES,
    LANGGRAPH_RESERVED_TABLES,
    SCHEMA_MIGRATIONS_TABLE,
    apply_migrations,
    assert_no_langgraph_ddl,
)


def test_m2_selftest_items_and_schema() -> None:
    # Without real twin_results, ST-4 and ST-5 must report NOT_RUN and overall_passed=False (#171)
    offline = run_selftest(M2_REQUIRED_ITEMS, milestone="M2", at="2026-12-12T00:00:00+00:00")
    validate_record("selftest-report", offline)
    assert offline["overall_passed"] is False
    offline_by = {row["item"]: row for row in offline["items"]}
    assert offline_by["ST-4"]["status"] == "NOT_RUN" and offline_by["ST-4"]["passed"] is None
    assert offline_by["ST-5"]["status"] == "NOT_RUN" and offline_by["ST-5"]["passed"] is None

    # With real twin observations supplied, all 6 M2 items RUN and pass
    report = run_selftest(
        M2_REQUIRED_ITEMS,
        milestone="M2",
        at="2026-12-12T00:00:00+00:00",
        twin_results={
            "ST-4": {"confirmed_count": 0, "likely_ratio": 0.0, "runs": 1},
            "ST-5": {"clean_recalls": [0.9, 0.9, 0.9], "injected_recalls": [0.9, 0.8, 0.9]},
        },
    )
    validate_record("selftest-report", report)
    assert report["overall_passed"] is True
    by_item = {row["item"]: row for row in report["items"]}
    assert set(by_item) == set(M2_REQUIRED_ITEMS)
    for code in M2_REQUIRED_ITEMS:
        assert by_item[code]["status"] == "RUN"
        assert by_item[code]["passed"] is True

    assert by_item["ST-2"]["value"] == 0
    assert by_item["ST-2"]["likely_ratio"] is None

    assert by_item["ST-4"]["value"] == 0
    assert isinstance(by_item["ST-4"]["likely_ratio"], float)
    assert by_item["ST-4"]["likely_ratio"] <= 0.05

    assert by_item["ST-5"]["runs"] >= 3
    assert by_item["ST-5"]["value"] <= 10.0
    assert by_item["ST-5"]["likely_ratio"] is None

    # ST-4 without twin_results remains NOT_RUN (overall_passed=False)
    st4_not_run = run_selftest(["ST-1", "ST-4"], milestone="M2", at="2026-12-12T00:00:00+00:00")
    assert st4_not_run["overall_passed"] is False
    assert st4_not_run["items"][1]["status"] == "NOT_RUN"


def test_st4_and_st5_threshold_boundaries() -> None:
    assert evaluate_st4_threshold(0, 0.0) is True
    assert evaluate_st4_threshold(0, 0.05) is True
    assert evaluate_st4_threshold(0, 0.051) is False
    assert evaluate_st4_threshold(1, 0.0) is False

    assert evaluate_st5_threshold(0.0, 3) is True
    assert evaluate_st5_threshold(10.0, 3) is True
    assert evaluate_st5_threshold(10.1, 3) is False
    assert evaluate_st5_threshold(0.0, 2) is False


def test_selftest_m2_cli(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    out_path = tmp_path / "selftest-report.json"
    # Deterministic offline items (ST-1, ST-2, ST-3, ST-7) pass with exit code 0
    rc_det = main([
        "selftest",
        "run",
        "--items",
        "ST-1,ST-2,ST-3,ST-7",
        "--milestone",
        "M2",
        "--out",
        str(out_path),
        "--at",
        "2026-12-12T00:00:00+00:00",
        "--json",
    ])
    assert rc_det == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["overall_passed"] is True
    assert len(payload["items"]) == 4
    assert out_path.is_file()
    validate_record("selftest-report", json.loads(out_path.read_text(encoding="utf-8")))

    # Including ST-4,ST-5 without real twin execution returns exit 10 (NOT_RUN; #171)
    out_full = tmp_path / "selftest-full.json"
    rc_full = main([
        "selftest",
        "run",
        "--items",
        "ST-1,ST-2,ST-3,ST-4,ST-5,ST-7",
        "--milestone",
        "M2",
        "--out",
        str(out_full),
        "--at",
        "2026-12-12T00:00:00+00:00",
        "--json",
    ])
    assert rc_full == 10
    payload_full = json.loads(capsys.readouterr().out)
    assert payload_full["overall_passed"] is False


def test_db_migrate_creates_all_z1_tables_and_is_idempotent(tmp_path: Path) -> None:
    db_path = tmp_path / "z1.db"
    first = apply_migrations(db_path, at="2026-12-12T00:00:00+00:00")
    assert first.ok is True
    assert first.exit_code == 0
    assert first.applied == ("0001_initial.sql",)
    assert first.skipped == ()
    assert first.current_version == "0001"

    conn = sqlite3.connect(str(db_path))
    try:
        tables = {
            row[0]
            for row in conn.execute("SELECT name FROM sqlite_master WHERE type = 'table'").fetchall()
        }
    finally:
        conn.close()

    for tbl in EXPECTED_Z1_TABLES:
        assert tbl in tables
    assert SCHEMA_MIGRATIONS_TABLE in tables
    for reserved in LANGGRAPH_RESERVED_TABLES:
        assert reserved not in tables

    # Idempotent re-run applies 0 new migrations
    second = apply_migrations(db_path, at="2026-12-12T00:05:00+00:00")
    assert second.ok is True
    assert second.exit_code == 0
    assert second.applied == ()
    assert second.skipped == ("0001_initial.sql",)
    assert second.current_version == "0001"


def test_db_migrate_preserves_langgraph_tables_and_blocks_langgraph_ddl(tmp_path: Path) -> None:
    db_path = tmp_path / "shared.db"
    conn = sqlite3.connect(str(db_path))
    try:
        conn.execute("CREATE TABLE checkpoints (thread_id TEXT PRIMARY KEY, payload TEXT NOT NULL)")
        conn.execute("INSERT INTO checkpoints (thread_id, payload) VALUES ('run-1', 'keep-me')")
        conn.commit()
    finally:
        conn.close()

    res = apply_migrations(db_path)
    assert res.ok is True

    conn = sqlite3.connect(str(db_path))
    try:
        rows = conn.execute("SELECT thread_id, payload FROM checkpoints").fetchall()
    finally:
        conn.close()
    assert rows == [("run-1", "keep-me")]

    with pytest.raises(StoreUnavailable):
        assert_no_langgraph_ddl("ALTER TABLE checkpoints ADD COLUMN extra TEXT;", filename="0002_bad.sql")

    bad_dir = tmp_path / "bad_migs"
    bad_dir.mkdir()
    (bad_dir / "0001_bad.sql").write_text("DROP TABLE IF EXISTS checkpoint_blobs;\n", encoding="utf-8")
    bad_res = apply_migrations(tmp_path / "bad.db", migrations_dir=bad_dir)
    assert bad_res.ok is False
    assert bad_res.exit_code == 9
    assert "LangGraph" in bad_res.message


def test_db_migrate_checksum_mismatch_and_unavailable_exit_9(tmp_path: Path) -> None:
    migs = tmp_path / "migs"
    migs.mkdir()
    mig_file = migs / "0001_custom.sql"
    mig_file.write_text("CREATE TABLE IF NOT EXISTS runs (run_id TEXT PRIMARY KEY);\n", encoding="utf-8")
    db_path = tmp_path / "custom.db"

    ok_res = apply_migrations(db_path, migrations_dir=migs)
    assert ok_res.ok is True

    # Tamper with already-applied migration SQL -> must fail with exit code 9
    mig_file.write_text("CREATE TABLE IF NOT EXISTS runs (run_id TEXT PRIMARY KEY, extra TEXT);\n", encoding="utf-8")
    tampered = apply_migrations(db_path, migrations_dir=migs)
    assert tampered.ok is False
    assert tampered.exit_code == 9
    assert "checksum mismatch" in tampered.message

    # Passing a directory instead of a database file -> exit code 9
    dir_err = apply_migrations(tmp_path)
    assert dir_err.ok is False
    assert dir_err.exit_code == 9


def test_db_migrate_cli(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    db_path = tmp_path / "cli.db"
    rc1 = main(["db", "migrate", "--db", str(db_path), "--json"])
    assert rc1 == 0
    out1 = json.loads(capsys.readouterr().out)
    assert out1["ok"] is True
    assert out1["applied"] == ["0001_initial.sql"]

    rc2 = main(["db", "migrate", "--db", str(db_path), "--json"])
    assert rc2 == 0
    out2 = json.loads(capsys.readouterr().out)
    assert out2["ok"] is True
    assert out2["applied"] == []
    assert out2["skipped"] == ["0001_initial.sql"]

    rc_err = main(["db", "migrate", "--db", str(tmp_path)])
    assert rc_err == 9
