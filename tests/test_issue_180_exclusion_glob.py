# SPDX-License-Identifier: Apache-2.0
"""Issue #180 A: an ROE path exclusion is matched segment by segment with fnmatch (roe.schema.json `exclusions.paths`,
docs/04 section 5 `path_may_match`). The runtime copy compared segments literally, so `/users/*.csv` excluded nothing.

`tools/vchlib/safety.py` is the reference (docs/08 section 2.4); the runtime must answer every case the same way.
Since #226 the runtime has no copy of its own: `resolve_target` calls the port in `vibecheck.safety`, and the parity
cases below go through `resolve_target` itself.
"""

import pytest
from vchlib import safety

from vibecheck.errors import PolicyDenied
from vibecheck.policy import resolve_target
from vibecheck.scope_proxy import B1CrawlRule, ScopeProxy

BASE = "https://app.example.com"


def path_matches_exclusion(path: str, pattern: str) -> bool:
    """Whether the runtime's scope decision refuses `path` because of the ROE path exclusion `pattern`."""
    roe = {"targets": [{"id": "tgt-app", "kind": "http", "base_url": BASE}], "exclusions": {"paths": [pattern]}}
    try:
        resolve_target(roe, BASE + path)
    except PolicyDenied:
        return True
    except Exception as error:  # a crash must not read as "the mutation was caught by an assertion"
        pytest.fail(f"resolve_target raised {error!r} for {path!r} / {pattern!r}")
    return False


def allowed(exclusion: str, path: str) -> bool:
    try:
        return ScopeProxy(B1CrawlRule(target_id="tgt-app", base_url=BASE, excluded_paths=(exclusion,))) \
            .check_b1_request("GET", BASE + path).allowed
    except Exception as error:  # a crash must not read as "the mutation was caught by an assertion"
        pytest.fail(f"check_b1_request raised {error!r} for {exclusion!r} / {path!r}")


@pytest.mark.parametrize("exclusion, path", [
    ("/users/*.csv", "/users/export.csv"),
    ("/api/v*/admin", "/api/v2/admin"),
    ("/files/?", "/files/a"),
    ("/reports/[0-9][0-9][0-9][0-9]", "/reports/2026"),
    ("/users/*.csv", "/Users/Export.CSV"),
    ("/users/*.csv", "/users/%65xport.csv"),
    ("/users/*.csv", "/users;v=1/export.csv"),
    ("/users/*.csv", "/users%5Cexport.csv"),
])
def test_a_wildcard_inside_a_segment_still_excludes_the_request(exclusion, path):
    assert allowed(exclusion, path) is False, f"{path} must be blocked by the exclusion {exclusion}"


@pytest.mark.parametrize("exclusion, path", [
    ("/users/*.csv", "/users/a/b.csv"),      # `*` stays inside its segment
    ("/users/*.csv", "/users/export.json"),
    ("/api/v*/admin", "/api/v2/admin/x"),    # only a final `*` segment opens the tail
    ("/api/v*/admin", "/api/x2/admin"),
    ("/files/?", "/files/ab"),
])
def test_a_wildcard_does_not_reach_past_its_own_segment(exclusion, path):
    assert allowed(exclusion, path) is True, f"{path} is not covered by the exclusion {exclusion}"


PARITY_CASES = [(path, pattern)
                for pattern in ("/admin/billing/*", "/users/*.csv", "/api/v*/admin", "/api/*/users", "/files/?",
                                "/literal/[a-z]", "/a/b", "/*", "/", "", "/Admin/Billing/*", "/a;x=1/b", "/a%2a/b",
                                "/api/v*")       # a last segment that only ends in *: no open tail (not left to the generated cases)
                for path in ("/admin/billing/x", "/admin/billing", "/admin/billing/a/b", "/ADMIN/%62illing/x",
                             "/admin;jsessionid=1/billing/x", "/admin\\billing/x", "/admin%5Cbilling/x",
                             "/users/export.csv", "/users/a/b.csv", "/api/v2/admin", "/api/v12/users", "/api/x/users",
                             "/api/v1/x/users", "/files/a", "/files/ab", "/literal/a", "/literal/[a-z]", "/a/b",
                             "/a/b/c", "/a//b", "/a/./b", "/a/c/../b", "/", "", "/a*/b")]


def test_the_parity_cases_include_matches_and_misses():
    verdicts = {safety.path_may_match(path, pattern) for path, pattern in PARITY_CASES}
    assert verdicts == {True, False} and len(PARITY_CASES) >= 300


@pytest.mark.parametrize("path, pattern", PARITY_CASES)
def test_the_runtime_matches_an_exclusion_as_the_reference_does(path, pattern):
    assert path_matches_exclusion(path, pattern) is safety.path_may_match(path, pattern), \
        f"runtime and vchlib disagree on path {path!r} against exclusion {pattern!r}"


def test_the_runtime_matches_generated_exclusions_as_the_reference_does():
    hypothesis = pytest.importorskip("hypothesis")
    st = hypothesis.strategies
    segment = st.text(alphabet="abAB12.-_", min_size=1, max_size=4).filter(lambda s: s not in (".", ".."))
    glob_segment = st.text(alphabet="ab12.-_*?[]", min_size=1, max_size=5).filter(lambda s: s not in (".", ".."))
    paths = st.lists(segment, max_size=4).map(lambda segs: "/" + "/".join(segs))
    patterns = st.lists(glob_segment, max_size=4).map(lambda segs: "/" + "/".join(segs))

    @hypothesis.settings(max_examples=400, deadline=None)
    @hypothesis.given(paths, patterns)
    def check(path, pattern):
        assert path_matches_exclusion(path, pattern) is safety.path_may_match(path, pattern), \
            f"runtime and vchlib disagree on path {path!r} against exclusion {pattern!r}"

    check()
