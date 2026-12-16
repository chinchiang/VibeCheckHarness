# SPDX-License-Identifier: Apache-2.0
"""Issue #226 item 4: the port table of docs/08 section 2.4 names files and functions that exist.

The table sent readers to `policy/safety.py`, `policy/timeutil.py`, `cluster/evidence.py` and
`gateway/schema_degrade.py`, none of which exists, and put the adjudication core in `aggregator/rules.py`.
A row is now either a path under src/vibecheck whose file defines the listed names, or says it is not ported yet.
"""

import ast
import pathlib
import re

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[1]
SPEC = ROOT / "docs" / "08-implementation-spec.md"
RUNTIME = ROOT / "src" / "vibecheck"
REFERENCE = ROOT / "tools" / "vchlib"
NOT_PORTED = "尚未移植"
TICKED = re.compile(r"`([^`]+)`")
GONE = ("policy/safety.py", "policy/timeutil.py", "cluster/evidence.py", "gateway/schema_degrade.py")
RENAMED = {"registry.py", "roe_rules.py"}        # rows whose runtime names differ from the reference names and are listed in the cell


def spec() -> str:
    return SPEC.read_text(encoding="utf-8")


def rows() -> list[tuple[str, str]]:
    section = spec().split("### 2.4 參考實作", 1)[1].split("\n## ", 1)[0]
    out = []
    for line in section.splitlines():
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        if line.startswith("| `") and len(cells) == 3:
            out.append((cells[0], cells[1]))
    return out


def defined(path: pathlib.Path) -> set[str]:
    names: set[str] = set()
    for node in ast.parse(path.read_text(encoding="utf-8")).body:
        if isinstance(node, ast.FunctionDef | ast.ClassDef):
            names.add(node.name)
        elif isinstance(node, ast.Assign):
            names.update(t.id for t in node.targets if isinstance(t, ast.Name))
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
            names.add(node.target.id)
    return names


def split(cell: str) -> tuple[list[str], list[str]]:
    """The backticked file paths and the backticked identifiers of a table cell."""
    ticked = TICKED.findall(cell)
    return [t for t in ticked if t.endswith(".py")], [t for t in ticked if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", t)]


ROWS = rows()
PORTED = [r for r in ROWS if not r[1].startswith(NOT_PORTED)]
UNPORTED = [r for r in ROWS if r[1].startswith(NOT_PORTED)]


def test_the_table_has_the_ten_rows_and_two_of_them_are_not_ported():
    assert len(ROWS) == 10
    assert [split(r[0])[0][0] for r in UNPORTED] == ["evidence.py", "llm_schema.py"]


@pytest.mark.parametrize("reference,location", ROWS, ids=[split(r[0])[0][0] for r in ROWS])
def test_every_file_a_row_names_exists(reference, location):
    for name in split(reference)[0]:
        assert (REFERENCE / name).is_file(), name
    for name in split(location)[0]:
        assert (RUNTIME / name).is_file(), name


@pytest.mark.parametrize("reference,location", PORTED, ids=[split(r[0])[0][0] for r in PORTED])
def test_a_ported_row_names_runtime_files_that_define_what_it_lists(reference, location):
    files, own_names = split(location)
    assert files, location
    available = set().union(*(defined(RUNTIME / f) for f in files))
    renamed = files[0].rsplit("/", 1)[-1] in RENAMED
    listed = own_names if renamed else split(reference)[1]
    assert listed
    assert [n for n in listed if n not in available] == []


def test_the_adjudication_row_puts_each_name_in_the_file_that_defines_it():
    reference, location = next(r for r in ROWS if r[0].startswith("`adjudicate.py`"))
    assert split(location)[0] == ["aggregator/adjudicate.py", "aggregator/rules.py"]
    core = defined(RUNTIME / "aggregator" / "adjudicate.py")
    assert {"Inputs", "Outcome", "adjudicate", "independent_sources", "EVIDENCE_ORDER"} <= core
    assert "RULE_VERSION" not in core
    assert "RULE_VERSION" in defined(RUNTIME / "aggregator" / "rules.py")
    assert "`RULE_VERSION` 在 `aggregator/rules.py`" in location


@pytest.mark.parametrize("reference,location", UNPORTED, ids=[split(r[0])[0][0] for r in UNPORTED])
def test_a_row_marked_not_ported_lists_names_the_runtime_really_lacks(reference, location):
    """Once one of them is ported, this fails and the row has to be updated."""
    everything = set().union(*(defined(p) for p in RUNTIME.rglob("*.py") if "_generated" not in p.parts))
    assert [n for n in split(reference)[1] if n in everything] == []
    for name in split(location)[0]:                 # what the row says exists instead does exist
        assert (RUNTIME / name).is_file(), name


def test_the_stand_ins_the_unported_rows_mention_exist():
    assert {"_in_roe_windows", "window_problems"} <= defined(RUNTIME / "policy.py")
    assert "degrade_schema_for_llm" in defined(RUNTIME / "gateway" / "client.py")
    assert "parse_dt" in defined(RUNTIME / "keys" / "registry.py")
    assert "is_datetime" in defined(RUNTIME / "keys" / "formats.py")


@pytest.mark.parametrize("path", GONE)
def test_the_spec_no_longer_names_a_file_that_does_not_exist(path):
    assert not (RUNTIME / path).exists()
    assert path not in spec()


def test_the_scope_proxy_section_names_the_safety_module_where_it_is():
    section = spec().split("### 11.7 Scope Proxy 實作", 1)[1].split("\n### ", 1)[0]
    assert "Scope Proxy 與 `safety.py`（移植自 `vchlib/safety.py`）" in section
    assert (RUNTIME / "safety.py").is_file()


def test_the_timeutil_row_says_how_the_runtime_treats_invalid_windows():
    """`in_window` counts start == end as a whole day; the row says the runtime refuses such a window first."""
    import datetime as dt

    from vchlib import timeutil

    from vibecheck import policy

    at = dt.datetime(2026, 10, 5, 10, 0, tzinfo=dt.UTC)          # a Monday
    whole_day = [{"days": ["mon"], "start": "09:00", "end": "09:00", "tz": "UTC"}]
    assert timeutil.in_any_window(at, whole_day) is True
    assert policy._in_roe_windows(at, whole_day) is False
    assert policy.window_problems(whole_day) == ["windows[0]: start == end (E-ROE-WINDOW)"]
    row = next(r for r in ROWS if r[0].startswith("`timeutil.py`"))[1]
    assert "`window_problems` 先以 `E-ROE-WINDOW` 拒絕無效的時間窗" in row
    assert "在 runtime 走不到" in row
