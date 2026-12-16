# SPDX-License-Identifier: Apache-2.0
"""Issue #226 follow-up: the runtime computes ROE time windows with the port of `tools/vchlib/timeutil.py`, and
`vibecheck roe verify` refuses an invalid window with E-ROE-WINDOW as the reference validator does.

Before, `policy._in_roe_windows` was a separate rewrite with no parity test, and a window whose start equals its end
or whose time zone does not exist was silently treated as absent: the signer saw only "outside the windows".
A malformed HH:MM or an unknown day never reached that code, because the roe schema refuses it first.
"""

import datetime as dt
import pathlib

import pytest
import yaml
from vchlib import timeutil as reference

import vibecheck.policy as policy
from vibecheck import timeutil
from vibecheck.keys import crypto

ROOT = pathlib.Path(__file__).resolve().parents[1]
EXAMPLES = ROOT / "docs" / "examples"
KEYS = ROOT / "tests" / "fixtures" / "TEST_ONLY_private_keys"
AT = "2026-10-05T21:00:00+08:00"          # a Monday evening, inside the example's first window
TPE = dt.timezone(dt.timedelta(hours=8))


def resigned(tmp_path: pathlib.Path, change) -> pathlib.Path:
    doc = yaml.safe_load((EXAMPLES / "roe.yaml").read_text(encoding="utf-8"))
    change(doc)
    doc["signatures"] = [crypto.sign_document(doc, pid, crypto.load_private_pem(KEYS / f"{pid}.TEST_ONLY.pem"))
                         for pid in ("alice", "carol", "dave", "grace")]
    path = tmp_path / "roe.yaml"
    path.write_text(yaml.safe_dump(doc, allow_unicode=True), encoding="utf-8")
    return path


def verify(path: pathlib.Path, *, at: str = AT, check_window: bool = True) -> policy.PolicyResult:
    try:
        return policy.verify_roe(path, engagement_path=EXAMPLES / "engagement.yaml",
                                 registry_path=EXAMPLES / "key-registry.yaml", toolkit_path=EXAMPLES / "toolkit.yaml",
                                 at=at, allow_test_keys=True, check_window=check_window)
    except Exception as error:  # a crash must not read as "the mutation was caught by an assertion"
        pytest.fail(f"verify_roe raised {error!r}")


def second_window(**fields):
    def change(doc):
        doc["validity"]["windows"][1].update(fields)
    return change


def test_roe_verify_passes_the_unchanged_example(tmp_path):
    result = verify(resigned(tmp_path, lambda doc: None))
    assert result.ok and result.exit_code == 0, result.problems


@pytest.mark.parametrize("fields,why", [
    ({"start": "22:00", "end": "22:00"}, "start == end"),
    ({"tz": "Mars/Olympus"}, "unknown time zone"),
])
def test_roe_verify_refuses_an_invalid_window_and_names_it(tmp_path, fields, why):
    """The broken window is the second one; `at` is inside the first, so only the new check can refuse."""
    result = verify(resigned(tmp_path, second_window(**fields)))
    assert not result.ok and result.exit_code == 5
    hits = [p for p in result.problems if "E-ROE-WINDOW" in p]
    assert len(hits) == 1 and "validity.windows[1]" in hits[0] and why in hits[0], result.problems


def test_roe_verify_refuses_an_invalid_window_even_when_the_window_check_is_off(tmp_path):
    result = verify(resigned(tmp_path, second_window(start="22:00", end="22:00")), check_window=False)
    assert not result.ok and result.exit_code == 5
    assert any("E-ROE-WINDOW" in p for p in result.problems)


def test_roe_verify_still_admits_a_window_that_crosses_midnight(tmp_path):
    path = resigned(tmp_path, lambda doc: None)                     # the example's second window is sat 22:00-02:00
    inside = verify(path, at="2026-10-11T01:30:00+08:00")           # Sunday 01:30, still Saturday's window
    assert inside.ok, inside.problems
    outside = verify(path, at="2026-10-11T02:30:00+08:00")
    assert not outside.ok and outside.exit_code == 5
    assert any("OutsideWindow" in p for p in outside.problems)
    assert not any("E-ROE-WINDOW" in p for p in outside.problems)


GOOD = {"days": ["mon", "sat"], "start": "20:00", "end": "23:00", "tz": "Asia/Taipei"}


@pytest.mark.parametrize("window,expected", [
    (GOOD, []),
    (dict(GOOD, start="22:00", end="02:00"), []),
    (dict(GOOD, end="20:00"), ["windows[0]: start == end (E-ROE-WINDOW)"]),
    (dict(GOOD, days=[]), ["windows[0]: bad days (E-ROE-WINDOW)"]),
    (dict(GOOD, days=["mon", "funday"]), ["windows[0]: bad days (E-ROE-WINDOW)"]),
    (dict(GOOD, days="mon"), ["windows[0]: bad days (E-ROE-WINDOW)"]),
    (dict(GOOD, end="20:00", days=[]), ["windows[0]: start == end (E-ROE-WINDOW)", "windows[0]: bad days (E-ROE-WINDOW)"]),
])
def test_window_problems_lists_exactly_what_is_wrong(window, expected):
    assert policy.window_problems([window]) == expected


@pytest.mark.parametrize("window,fragment", [
    (dict(GOOD, tz="Mars/Olympus"), "unknown time zone"),
    (dict(GOOD, tz=None), "unknown time zone"),
    (dict(GOOD, start="9:00"), "not HH:MM"),
    (dict(GOOD, end="24:00"), "not HH:MM"),
    (dict(GOOD, start=None), "not HH:MM"),
    ("mon 20:00-23:00", "not a mapping"),
])
def test_window_problems_reports_an_unreadable_window_once(window, fragment):
    problems = policy.window_problems([GOOD, window])
    assert len(problems) == 1
    assert problems[0].startswith("windows[1]: ") and fragment in problems[0] and problems[0].endswith("(E-ROE-WINDOW)")


def test_window_problems_accepts_no_windows():
    assert policy.window_problems(None) == [] and policy.window_problems([]) == []


WINDOWS = [
    {"days": ["mon", "tue", "wed", "thu", "fri"], "start": "20:00", "end": "23:00", "tz": "Asia/Taipei"},
    {"days": ["sat"], "start": "22:00", "end": "02:00", "tz": "Asia/Taipei"},
    {"days": ["sun"], "start": "09:30", "end": "17:00", "tz": "America/New_York"},
    {"days": ["wed"], "start": "23:59", "end": "00:00", "tz": "UTC"},
]
INSTANTS = [dt.datetime(2026, 10, 5, tzinfo=dt.UTC) + dt.timedelta(minutes=37 * n, seconds=(n % 3) * 29) for n in range(560)]


def test_the_instants_cover_both_answers_and_two_weeks():
    answers = {reference.in_any_window(at, WINDOWS) for at in INSTANTS}
    assert answers == {True, False}
    assert INSTANTS[-1] - INSTANTS[0] > dt.timedelta(days=14)


@pytest.mark.parametrize("window", WINDOWS, ids=lambda w: f"{w['days'][0]}-{w['start']}")
def test_the_runtime_and_the_reference_place_every_instant_alike(window):
    assert policy.window_problems([window]) == []
    for at in INSTANTS:
        assert policy._in_roe_windows(at, [window]) is reference.in_any_window(at, [window]), at.isoformat()
        assert timeutil.in_window(at, window) is reference.in_window(at, window), at.isoformat()


@pytest.mark.parametrize("at,expected", [
    (dt.datetime(2026, 10, 10, 21, 59, 59, tzinfo=TPE), False),     # Saturday, one second before the window opens
    (dt.datetime(2026, 10, 10, 22, 0, 0, tzinfo=TPE), True),
    (dt.datetime(2026, 10, 11, 1, 59, 59, tzinfo=TPE), True),       # Sunday, the window opened on Saturday
    (dt.datetime(2026, 10, 11, 2, 0, 0, tzinfo=TPE), False),
    (dt.datetime(2026, 10, 9, 23, 30, 0, tzinfo=TPE), False),       # Friday 23:30 is not Saturday's window
    (dt.datetime(2026, 10, 12, 1, 0, 0, tzinfo=TPE), False),        # Monday 01:00: Sunday is not a listed day
])
def test_a_window_across_midnight_belongs_to_the_day_it_opens(at, expected):
    assert policy._in_roe_windows(at, [WINDOWS[1]]) is expected


def test_an_invalid_window_is_never_open_and_does_not_hide_a_valid_one():
    at = dt.datetime(2026, 10, 5, 21, 0, tzinfo=TPE)                # Monday 21:00
    whole_day = dict(GOOD, start="09:00", end="09:00")
    assert reference.in_any_window(at, [whole_day]) is True         # what the reference function alone would say
    assert policy._in_roe_windows(at, [whole_day]) is False
    assert policy._in_roe_windows(at, [dict(GOOD, tz="Mars/Olympus")]) is False
    assert policy._in_roe_windows(at, [dict(GOOD, days=["funday"])]) is False
    assert policy._in_roe_windows(at, [whole_day, GOOD]) is True
    assert policy._in_roe_windows(at, []) is False


def test_window_end_is_the_reference_answer():
    at = dt.datetime(2026, 10, 10, 23, 0, tzinfo=TPE)
    assert timeutil.window_end(at, WINDOWS) == reference.window_end(at, WINDOWS)
    assert timeutil.window_end(at, WINDOWS).isoformat() == "2026-10-11T02:00:00+08:00"
