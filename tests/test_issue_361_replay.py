"""Issue #361: a job that failed is run again, inside the same `run execute-job` (docs/04 section 4.4).

A FAIL of a deterministic test is evidence once every replay failed again (derive.fail_reproduced); the executor left
`replays: 0`, so the planted flaw of the example app never got past E_inc. A replay is the whole job once more, through a
proxy of its own with its own number of requests; all of them count, or none.
"""
from __future__ import annotations

import copy
import json
from datetime import UTC, datetime, timedelta

import pytest
from test_issue_303_execute_job import out_of, result
from test_issue_310_job_proxy import pytestmark  # noqa: F401 -- the mark skips this file without a proxy
from test_issue_312_ownership import Site
from test_issue_314_http_executor import CASE, FORBIDDEN, JOB_ID, Job, cross_tenant, says, vulnerable
from test_issue_360_b5_adjudicate import ran

from vibecheck.executor import http_program as programs
from vibecheck.executor.http_executor import HttpExecutor
from vibecheck.keys.canonical import content_hash
from vibecheck.runs import execute_job as ex
from vibecheck.scope_proxy import job_proxy

@pytest.fixture
def site():
    site = Site(vulnerable)
    yield site
    site.shutdown()
    site.server_close()


def seen_of(job):
    """What the job left; a job that did not get to its end is a failed test, not an error of it."""
    try:
        return job.executor.run({"job_id": "job-1"}, job.tc, [job.target], job.step, job.permit)
    except Exception as error:  # noqa: BLE001 -- whatever it raised
        pytest.fail(f"the job did not finish: {type(error).__name__}: {error}")


def logs(tmp_path):
    return {"sha256:" + job_proxy.hashlib.sha256(p.read_bytes()).hexdigest() for p in (tmp_path / "logs").iterdir()}


def test_a_fail_is_run_again_and_every_replay_is_counted(tmp_path, site):
    job = Job(tmp_path, site, replays=2)
    assert job.tc["rate_limit"]["max_requests"] == 3              # the three of the job: the replays are not counted in them
    seen = job.run()
    assert (seen.outcome, seen.k, seen.replays, seen.replay_k) == ("FAIL", 1, 2, 2), seen
    assert (seen.request_count, len(site.requests)) == (3, 9)
    assert len(set(seen.replay_logs)) == 2 and {seen.request_log_sha256, *seen.replay_logs} <= logs(tmp_path)
    assert seen.request_log_sha256 not in seen.replay_logs
    assert list(seen.observations[-2:]) == ["replay 1 of 2: FAIL", "replay 2 of 2: FAIL"] and len(seen.observations) == 5
    tr = job.testresult(seen)
    assert (tr["outcome"], tr["replays"], tr["replay_k"], tr["request_count"]) == ("FAIL", 2, 2, 3)
    # the whole of the job each time: its controls too
    assert [p for p, _ in site.requests] == ["/api/invoices/inv-a", "/api/invoices/inv-b", "/api/invoices/inv-b"] * 3


@pytest.mark.parametrize("answer, outcome", [(cross_tenant(FORBIDDEN), "PASS"), (cross_tenant(says("", 302)), "ERROR")])
def test_only_a_fail_is_run_again(tmp_path, site, answer, outcome):
    site.answer = answer
    seen = Job(tmp_path, site, replays=2).run()
    assert (seen.outcome, seen.replays, seen.replay_k, seen.replay_logs, len(site.requests)) == (outcome, 0, 0, (), 3)


@pytest.mark.parametrize("change", [lambda tc: tc["trials"].update(sampling="sampled"), lambda tc: tc["trials"].update(record=["target_model"]),
                                    lambda tc: tc["trials"].update(replay_n=0)], ids=["sampled", "llm", "no_replays"])
def test_a_test_that_is_not_deterministic_or_names_no_replays_is_not_run_again(tmp_path, site, change):
    job = Job(tmp_path, site, replays=2)
    change(job.tc)
    assert not programs.replayed(job.tc) and programs.replayed({**CASE, "trials": {**CASE["trials"], "replay_n": 2}})
    seen = job.run()
    assert (seen.outcome, seen.replays, len(site.requests)) == ("FAIL", 0, 3)


def test_a_replay_that_does_not_fail_is_counted_and_is_not_a_failure(tmp_path, site):
    """The second answer to the test is a refusal: k_r < n_r, which B5 reads as E_inc."""
    answers = [vulnerable, FORBIDDEN, vulnerable]
    site.answer = cross_tenant(lambda handler: answers.pop(0)(handler))
    seen = Job(tmp_path, site, replays=2).run()
    assert (seen.outcome, seen.replays, seen.replay_k, len(seen.replay_logs)) == ("FAIL", 2, 1, 2)
    assert list(seen.observations[-2:]) == ["replay 1 of 2: PASS", "replay 2 of 2: FAIL"]


def test_a_replay_whose_control_did_not_pass_reproduced_nothing(tmp_path, site):
    """The target answers the test as before, and no longer what the control needs: nothing was shown again."""
    site.answer = lambda handler: (FORBIDDEN if len(site.requests) > 3 and handler.headers["X-Tenant"] == "tenant-b" else vulnerable)(handler)
    seen = Job(tmp_path, site, replays=2).run()
    assert (seen.outcome, seen.replays, seen.replay_k) == ("FAIL", 2, 0)
    assert list(seen.observations[-2:]) == ["replay 1 of 2: INVALID", "replay 2 of 2: INVALID"]
    assert len(site.requests) == 3 + 2 * 2                        # the request of the test is not sent after such a control


def test_a_replay_has_its_own_number_of_requests(tmp_path, site, monkeypatch):
    """The proxy of a replay lets out what a replay may send, whatever the job itself may: one request too few here, and
    the proxy refuses the third. No replay counts then."""
    job = Job(tmp_path, site, replays=2)
    assert programs.replay_requests(job.tc) == 3
    job.tc["rate_limit"]["max_requests"] = 5
    assert programs.replay_requests(job.tc) == 3                  # what the testcase says of one, not what the job may send
    del job.tc["rate_limit"]["max_requests_per_trial"]
    assert programs.replay_requests(job.tc) == 5                  # a whole job, when it says nothing (safety.request_budget)
    assert job.problem() is None
    monkeypatch.setattr(programs, "replay_requests", lambda tc: 2)
    seen = seen_of(job)
    assert (seen.outcome, seen.replays, seen.replay_k, seen.replay_logs) == ("FAIL", 0, 0, ())
    assert len(site.requests) == 3 + 2
    assert seen.observations[-1] == "replay 1 of 2 did not get to its end (the Scope Proxy refused a request): no replay is counted"
    assert job.testresult(seen)["replays"] == 0


def test_a_testcase_whose_replay_could_not_be_sent_is_refused_before_the_job(tmp_path, site):
    job = Job(tmp_path, site, replays=2)
    job.tc["rate_limit"]["max_requests_per_trial"] = 2
    assert "a replay sends 3 requests (2 controls, 1 trials) as the job does, rate_limit.max_requests_per_trial is 2" == job.problem()
    job.tc["trials"]["replay_n"] = 0
    assert job.problem() is None                                  # nothing is replayed: nothing to refuse
    job.tc["trials"]["replay_n"], job.tc["rate_limit"]["max_requests_per_trial"] = 2, 3
    assert job.problem() is None


def test_a_request_outside_the_allowlist_is_refused_in_a_replay_too(tmp_path, site):
    """The proxy of a replay has the allowlist of the job."""
    job = Job(tmp_path, site, replays=1)
    opened = []
    real = HttpExecutor._client

    def client(self, proxies, step, job_id, testcase, *rest):
        opened.append(testcase)
        return real(self, proxies, step, job_id, testcase, *rest)
    HttpExecutor._client, before = client, HttpExecutor._client
    try:
        job.run()
    finally:
        HttpExecutor._client = before
    first, replay = [t for t in opened if t.get("testcase_id")]
    assert replay["request_allowlist"] == first["request_allowlist"] == job.tc["request_allowlist"]
    assert {k: v for k, v in replay.items() if k != "rate_limit"} == {k: v for k, v in first.items() if k != "rate_limit"}


def test_the_target_is_put_back_before_each_replay(tmp_path, site):
    at = []
    job = Job(tmp_path, site, replays=2, reset=lambda: at.append(len(site.requests)))
    seen = job.run()
    assert at == [3, 6] and (seen.replays, seen.replay_k) == (2, 2)    # not before the job itself: that is not a replay
    at.clear()
    site.requests.clear()
    site.answer = cross_tenant(FORBIDDEN)
    (tmp_path / "pass").mkdir()
    Job(tmp_path / "pass", site, replays=2, reset=lambda: at.append(len(site.requests))).run()
    assert at == []


def test_a_target_that_cannot_be_put_back_ends_the_job(tmp_path, site):
    def broken():
        raise RuntimeError("the seeds are gone")
    job = Job(tmp_path, site, replays=2, reset=broken)
    assert "the seeds are gone" in str(job.failed()) and len(site.requests) == 3


def test_a_window_that_ends_during_a_replay_leaves_the_fail_and_no_replay(tmp_path, site):
    job = Job(tmp_path, site, replays=2)
    late = datetime.now(UTC) + timedelta(hours=2)
    job.executor._now = lambda: late if len(site.requests) >= 5 else datetime.now(UTC)
    seen = seen_of(job)
    assert (seen.outcome, seen.k, seen.replays, seen.replay_k, seen.replay_logs) == ("FAIL", 1, 0, 0, ())
    assert seen.observations[-1] == "replay 1 of 2 did not get to its end (the testing window ended): no replay is counted"
    assert len(site.requests) == 5
    assert job.testresult(seen)["outcome"] == "FAIL"


def test_nothing_is_put_back_once_the_window_ended(tmp_path, site):
    at = []
    job = Job(tmp_path, site, replays=2, reset=lambda: at.append(len(site.requests)))
    late = datetime.now(UTC) + timedelta(hours=2)
    job.executor._now = lambda: late if len(site.requests) >= 3 else datetime.now(UTC)
    seen = seen_of(job)
    assert at == [] and (seen.outcome, seen.replays, len(site.requests)) == ("FAIL", 0, 3)


def test_a_run_that_is_stopped_during_a_replay_has_no_result(tmp_path, site):
    """The kill switch: nothing the job saw is kept, as before (#311). The permit is asked before every request, and by the
    runtime once more when the executor has answered."""
    job = Job(tmp_path, site, replays=2)
    site.answer = lambda handler: (len(site.requests) == 4 and job.stop_file.write_text("{}"), vulnerable(handler))
    job.failed()
    assert len(site.requests) <= 5


def test_a_stop_condition_during_a_replay_stops_the_run_and_counts_no_replay(tmp_path, site):
    job = Job(tmp_path, site, replays=2, stop={"max_consecutive_5xx": 1})
    site.answer = lambda handler: (says("", 500) if len(site.requests) > 6 else vulnerable)(handler)       # in the second replay
    seen = seen_of(job)
    assert (seen.outcome, seen.k, seen.replays, seen.replay_k, seen.replay_logs) == ("FAIL", 1, 0, 0, ())  # the first is not counted either
    assert seen.stop is not None and (seen.stop["condition"], seen.stop["scope"]) == ("consecutive_5xx", "run")
    assert len(site.requests) == 7 and list(seen.observations[-2:]) == [
        "replay 1 of 2: FAIL", "replay 2 of 2 did not get to its end (a stop condition): no replay is counted"]
    assert job.testresult(seen)["replays"] == 0


@pytest.mark.parametrize("change, said", [
    (dict(outcome="PASS", k=0, fail_oracles=()), "only a FAIL is replayed"),
    (dict(replay_logs=("sha256:" + "0" * 64,)), "the hashes of 1 request logs"),
    (dict(replay_logs=("0" * 64, "1" * 64)), "the hashes of 2 request logs"),
    (dict(replays=1, replay_k=1, replay_logs=("sha256:" + "0" * 64,)), "replays 2 times")])
def test_the_runtime_takes_replays_only_as_they_can_be(tmp_path, site, change, said):
    job = Job(tmp_path, site, replays=2)
    seen = job.run()
    job.testresult(seen)
    with pytest.raises(ValueError, match=said):
        job.testresult(ex.replace(seen, **change))


def test_the_job_end_pins_the_request_log_of_each_replay(tmp_path, monkeypatch, capfd):
    """`run execute-job` on the example app with its flaw: the result has the replays, and the log line that pins it names
    the request logs of the job and of each replay."""
    run, _ = ran(tmp_path, monkeypatch, capfd, "vulnerable")
    tr = result(run, JOB_ID)
    assert (tr["outcome"], tr["replays"], tr["replay_k"], tr["request_count"]) == ("FAIL", 2, 2, 3)
    end = next(e for e in run.writer.events() if e["event_type"] == "sandbox_job_end")
    assert end["payload_refs"][0] == tr["request_log_sha256"] and len(set(end["payload_refs"])) == 3
    assert end["payload"]["result_sha256"] == ex.result_pin_hash(tr) and run.record["jobs"][JOB_ID]["result_ref"] == content_hash(tr)
    assert json.loads(out_of(run, JOB_ID).read_text(encoding="utf-8")) == tr


def test_a_fixed_app_is_not_run_again(tmp_path, monkeypatch, capfd):
    run, _ = ran(tmp_path, monkeypatch, capfd, "fixed")
    tr = result(run, JOB_ID)
    assert (tr["outcome"], tr["replays"], tr["replay_k"], tr["request_count"]) == ("PASS", 0, 0, 3)
    end = next(e for e in run.writer.events() if e["event_type"] == "sandbox_job_end")
    assert end["payload_refs"] == [tr["request_log_sha256"]]


def test_the_examples_say_how_much_a_replay_may_send():
    """Each example testcase lets a replay send what the job sends."""
    from test_audit_log import ROOT
    cases = sorted((ROOT / "examples/invoices-app").glob("testcase*.json"))
    assert len(cases) == 8
    for path in cases:
        tc = json.loads(path.read_text(encoding="utf-8"))
        params = tc["tool_binding"]["params"]
        needed = len(params.get("setup") or []) + len(tc["controls"]) + tc["trials"]["n"]
        assert programs.replayed(tc) and needed <= programs.replay_requests(tc) <= tc["rate_limit"]["max_requests"], path.name
    assert copy.deepcopy(CASE)["trials"]["replay_n"] == 2
