# SPDX-License-Identifier: Apache-2.0
"""#312: `run ownership-check` asks a local target for the token of the engagement, through a Scope Proxy of its own (docs/02
B0, docs/08 section 8.3). The real proxy, as in the tests of #310.

Before: the command had no verifier and always refused, and no ROE the schema accepts could open a proxy: it wanted the
environment "local", which the schema does not have."""

import json
import pathlib
import socket
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
import yaml
from test_g0b_gate_writer import rewrite
from test_gate_timing_check import MON, t
from test_issue_302_target_checks import API, DB, command, events, own, said, state
from test_issue_310_job_proxy import PYTHON, pytestmark  # noqa: F401 -- the mark skips this file without a proxy
from test_roe_gate_approver_check import verified

from vibecheck.keys.secret_store import STORE_ENV, SecretStore
from vibecheck.runs import ownership
from vibecheck.runs import target_checks as checks
from vibecheck.runs.ownership import TargetVerifier
from vibecheck.runs.target_checks import OwnershipStep
from vibecheck.scope_proxy import job_proxy

TOKEN, OTHER = "vch-" + "k7Qz" * 10, "vch-" + "p3Wx" * 10
APP, REF = "tgt-staging-app", "vault://engagements/eng-acme-invoices-2026q4/ownership-token"
PATH = "/.well-known/vibecheck-eng-acme-invoices-2026q4.txt"
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "examples" / "invoices-app"))


class _Handler(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def do_GET(self):
        self.server.requests.append((self.path, {k.lower(): v for k, v in self.headers.items()}))
        self.server.answer(self)


class Site(ThreadingHTTPServer):
    """A target. `answer` is told how it serves every path."""

    daemon_threads = True

    def __init__(self, answer):
        super().__init__(("127.0.0.1", 0), _Handler)
        self.requests, self.answer = [], answer
        self.url = f"http://localhost:{self.server_address[1]}"
        threading.Thread(target=self.serve_forever, daemon=True).start()

    def handle_error(self, *_):
        pass


def says(body, status=200, *headers):
    def answer(handler):
        data = body.encode()
        handler.send_response(status)
        for name, value in (*headers, ("Content-Length", str(len(data)))):
            handler.send_header(name, value)
        handler.end_headers()
        handler.wfile.write(data)
    return answer


@pytest.fixture
def site():
    site = Site(says(TOKEN))
    yield site
    site.shutdown()
    site.server_close()


def store(tmp_path, values=None):
    path = tmp_path / "secrets.json"
    path.write_text(json.dumps({REF: TOKEN} if values is None else values), encoding="utf-8")
    path.chmod(0o600)
    return path


def target_of(site, **changes):
    return {"id": APP, "kind": "http", "base_url": site.url, "environment": "staging",
            "ownership_proof": {"method": "well_known_path", "token_ref": REF}, **changes}


def step_of(tmp_path, target, exclusions=()):
    (tmp_path / "run").mkdir(exist_ok=True)
    return OwnershipStep("run-1", {"engagement": {"id": "eng-acme-invoices-2026q4"}, "targets": [target],
                                   "exclusions": {"paths": list(exclusions), "hosts": []}}, tmp_path / "run" / "kill_switch.json")


def cannot(tmp_path, site, *, exclusions=(), values=None, **changes):
    """Why the target cannot be checked at all, found before anything is sent."""
    target = target_of(site, **changes)
    return TargetVerifier(SecretStore(store(tmp_path, values)), PYTHON).problem(target, step_of(tmp_path, target, exclusions)) or ""


def raised(*args, **options):
    """What `look` raised, whatever it is."""
    with pytest.raises(Exception) as error:
        look(*args, **options)
    return error.value


def look(tmp_path, site, *, exclusions=(), values=None, python=PYTHON, **changes):
    target = target_of(site, **changes)
    return TargetVerifier(SecretStore(store(tmp_path, values)), python).verify(target, step_of(tmp_path, target, exclusions))


# ================================================================ what the target serves
@pytest.mark.parametrize("body", [TOKEN, f"{TOKEN}\n", f"  {TOKEN}\r\n"])
def test_the_token_at_the_well_known_path(tmp_path, site, body):
    site.answer = says(body)
    seen = look(tmp_path, site)
    assert (seen.ok, seen.detail, seen.cname_chain) == (True, f"{PATH} holds the token", ())
    [(path, headers)] = site.requests
    assert path == PATH and headers["host"] == site.url.removeprefix("http://") and "proxy-authorization" not in headers
    assert TOKEN not in json.dumps(headers)                         # the target is not told what it should answer


def echo(handler):
    says(handler.requestline + "\n" + str(handler.headers))(handler)


@pytest.mark.parametrize("answer, problem", [
    (says(OTHER), "not the token"),                                 # another engagement's (N-16)
    (says(""), "not the token"), (says(TOKEN[:-1]), "not the token"), (says(TOKEN + "x"), "not the token"),
    (says(TOKEN.upper()), "not the token"), (says(f"{OTHER}\n{TOKEN}"), "not the token"),
    (says(f"<html>{TOKEN}</html>"), "not the token"),               # a site that answers every path with its page
    (says(TOKEN + " " * 5000), "not the token"), (echo, "not the token"),
    (says(TOKEN, 404), "is 404"), (says(TOKEN, 500), "is 500"), (says(TOKEN, 206), "is 206"),
    (says(TOKEN, 302, ("Location", "/token")), "is 302"),
    (says(TOKEN, 302, ("Location", "http://169.254.169.254/")), "refused the answer (redirect)")])
def test_anything_else_is_a_failed_check(tmp_path, site, answer, problem):
    site.answer = answer
    seen = look(tmp_path, site)
    assert not seen.ok and problem in seen.detail and len(site.requests) == 1
    assert TOKEN not in seen.detail and OTHER not in seen.detail


def drip(handler):
    handler.wfile.write(b"HTTP/1.1 200 OK\r\nContent-Length: 44\r\n\r\n")
    for c in TOKEN.encode():
        handler.wfile.write(bytes([c]))
        time.sleep(0.2)


@pytest.mark.parametrize("answer", [lambda handler: time.sleep(5), drip])
def test_a_target_that_takes_its_time(tmp_path, site, monkeypatch, answer):
    monkeypatch.setattr(ownership, "ANSWER_SECONDS", 1.0)
    site.answer = answer
    with pytest.raises(OSError) as error:
        look(tmp_path, site)
    assert isinstance(error.value, TimeoutError) and len(site.requests) == 1


# ================================================================ what is not asked at all
@pytest.mark.parametrize("changes, exclusions, rule", [
    ({}, ["/.well-known/*"], "exclusions.paths"), ({"base_url": "http://app.staging.example.com"}, [], "local target"),
    ({"base_url": "https://localhost:{p}"}, [], "local target")])
def test_a_target_the_scope_proxy_does_not_reach(tmp_path, site, changes, exclusions, rule):
    changes = {k: v.replace("{p}", site.url.rpartition(":")[2]) for k, v in changes.items()}
    assert rule in cannot(tmp_path, site, exclusions=exclusions, **changes) and site.requests == []


def test_a_run_that_was_stopped(tmp_path, site):
    target = target_of(site)
    step = step_of(tmp_path, target)
    step.stop_file.write_text("{}", encoding="utf-8")
    verifier = TargetVerifier(SecretStore(store(tmp_path)), PYTHON)
    with pytest.raises(checks.CannotCheck, match="was stopped"):
        verifier.verify(target, step)
    assert "was stopped" in verifier.problem(target, step) and site.requests == []


def test_a_run_that_is_stopped_while_its_target_answers(tmp_path, site):
    """What the target answered then says nothing: the proxy may have cut it off."""
    target = target_of(site)
    step = step_of(tmp_path, target)

    def stop(handler):
        step.stop_file.write_text("{}", encoding="utf-8")
        says("", 502)(handler)
    site.answer = stop
    with pytest.raises(checks.CannotCheck, match="was stopped"):
        TargetVerifier(SecretStore(store(tmp_path)), PYTHON).verify(target, step)


@pytest.mark.parametrize("python", ["/nowhere/python", sys.executable + "-not-there", "/bin/false"])
def test_a_proxy_that_does_not_start_says_nothing_of_the_target(tmp_path, site, python):
    error = raised(tmp_path, site, python=python)
    assert isinstance(error, checks.CannotCheck) and "did not start" in str(error) and site.requests == []


def test_a_proxy_that_dies_says_nothing_of_the_target(tmp_path, site, monkeypatch):
    started, real = [], job_proxy.subprocess.Popen
    monkeypatch.setattr(job_proxy.subprocess, "Popen", lambda *a, **k: started.append(real(*a, **k)) or started[-1])

    def die(handler):
        started[0].kill()
        started[0].wait()
    site.answer = die
    error = raised(tmp_path, site)
    assert isinstance(error, checks.CannotCheck) and "ended by itself" in str(error)


def test_a_target_that_is_not_there_is_a_failed_check(tmp_path, site):
    site.shutdown()
    site.server_close()
    error = raised(tmp_path, site)
    assert "nothing answers" in str(error) and not isinstance(error, checks.CannotCheck)


@pytest.mark.parametrize("answer, ok", [(says(TOKEN), True), (says(OTHER), False)])
def test_a_connection_that_is_not_ours_does_not_count(tmp_path, site, monkeypatch, answer, ok):
    """Any program of this host can reach the port of the proxy."""
    real = ownership._get

    def disturbed(end, url):
        port = int(end.url.rpartition(":")[2])
        socket.create_connection(("127.0.0.1", port)).close()
        with socket.create_connection(("127.0.0.1", port)) as other:
            other.sendall(b"GET http://localhost/ HTTP/1.1\r\nHost: localhost\r\n\r\n")
            assert b"403" in other.recv(100)
        return real(end, url)
    monkeypatch.setattr(ownership, "_get", disturbed)
    site.answer = answer
    seen = look(tmp_path, site)
    assert (seen.ok, len(site.requests)) == (ok, 1) and "refused" not in seen.detail


@pytest.mark.parametrize("method", ["dns_txt", "platform_project", "db_comment"])
def test_a_method_that_is_not_there_yet_is_no_success(tmp_path, site, method):
    assert f"{method} cannot be checked yet" in cannot(tmp_path, site, ownership_proof={"method": method, "token_ref": REF})
    assert site.requests == []


@pytest.mark.parametrize("values, problem", [
    ({"vault://other": TOKEN}, f"does not have {REF}"), ({REF: "short-" + "x" * 25}, "32 to 512"), ({REF: TOKEN + "\n"}, "32 to 512")])
def test_a_token_the_store_does_not_give(tmp_path, site, values, problem):
    said_ = cannot(tmp_path, site, values=values)
    assert problem in said_ and site.requests == [] and str(tmp_path) not in said_
    assert all(v not in said_ for v in values.values())


# ================================================================ the command
def local_run(tmp_path, site):
    """A run whose ROE has `site` as its app, verified by G0b."""
    run = verified(tmp_path)
    path = run.root / "docs/examples/roe.yaml"
    rewrite(path, lambda d: next(x for x in d["targets"] if x["id"] == APP).update(base_url=site.url),
            signers=[s["signer"] for s in yaml.safe_load(path.read_text(encoding="utf-8"))["signatures"]])
    decided = run.g0b(at=t(MON, "21:05:00"), gate_record_id="GR-G0b-local")
    assert decided["outcome"] == "VERIFIED", decided
    return run


def test_the_command_checks_the_example_app(tmp_path, monkeypatch, capfd):
    from app import InvoicesTwinServer

    served = tmp_path / "served"
    served.mkdir()
    (served / PATH.rpartition("/")[2]).write_text(TOKEN + "\n", encoding="utf-8")
    with InvoicesTwinServer(well_known=served) as app:
        app.url = app.base_url.replace("127.0.0.1", "localhost")
        run = local_run(tmp_path, app)
        monkeypatch.setenv(STORE_ENV, str(store(tmp_path)))
        assert command(run, "ownership-check", "own-1", "--at", t(MON, "21:10:00"), "--target", APP) == 0
    assert [(r["batch_id"], r["target_id"], r["ok"]) for r in run.record["ownership_results"]] == [("own-1", APP, True)]
    assert said(run) == [] and [e["payload"]["ok"] for e in events(run, "ownership_check")] == [True]
    out = capfd.readouterr()
    everything = [out.out.encode(), out.err.encode(), *(p.read_bytes() for p in run.root.rglob("*") if p.is_file())]
    assert not any(TOKEN.encode() in data for data in everything)


def test_a_failed_check_is_recorded_without_what_the_target_said(tmp_path, site):
    site.answer = says(OTHER)
    run = local_run(tmp_path, site)
    rows = own(run, TargetVerifier(SecretStore(store(tmp_path)), PYTHON), target_ids=[APP])
    assert [r["ok"] for r in rows] == [False] and said(run) == []
    assert "not the token" in (run.root / "own-1.signed.json").read_text(encoding="utf-8")
    assert not any(x.encode() in p.read_bytes() for p in run.root.rglob("*") if p.is_file() for x in (TOKEN, OTHER))


def test_the_stop_file_is_the_one_run_abort_writes(tmp_path, site):
    run = local_run(tmp_path, site)
    (run.log.parent / "kill_switch.json").write_text("{}", encoding="utf-8")
    before = state(run)
    said_ = own(run, TargetVerifier(SecretStore(store(tmp_path)), PYTHON), target_ids=[APP])
    assert isinstance(said_, ValueError) and "was stopped" in str(said_)
    assert site.requests == [] and state(run) == before and not (run.root / "own-1.signed.json").exists()


def test_targets_that_cannot_be_checked_refuse_the_step(tmp_path, site, monkeypatch, capsys):
    """A failed check skips the jobs of its target for good, so what we cannot do is not one. Nobody is asked either."""
    run = local_run(tmp_path, site)
    monkeypatch.setenv(STORE_ENV, str(store(tmp_path)))
    before = state(run)
    assert command(run, "ownership-check", "own-1", "--at", t(MON, "21:10:00")) == 3
    said_ = capsys.readouterr().err
    assert all(name in said_ for name in (API, DB, "tgt-canary", "--target")) and APP not in said_
    assert site.requests == [] and state(run) == before and not (run.root / "own-1.signed.json").exists()
    assert command(run, "ownership-check", "own-1", "--at", t(MON, "21:11:00"), "--target", APP) == 0      # the same id and --out


def test_a_proxy_that_does_not_start_refuses_the_step(tmp_path, site):
    run = local_run(tmp_path, site)
    before = state(run)
    said_ = own(run, TargetVerifier(SecretStore(store(tmp_path)), "/bin/false"), target_ids=[APP])
    assert isinstance(said_, ValueError) and "did not start" in str(said_)
    assert state(run) == before and not (run.root / "own-1.signed.json").exists()


def test_nothing_of_a_check_stays_on_the_disk(tmp_path, site, monkeypatch):
    left = tmp_path / "tmp"
    left.mkdir()
    monkeypatch.setattr("tempfile.tempdir", str(left))
    assert look(tmp_path, site).ok and list(left.iterdir()) == []


@pytest.mark.parametrize("missing", [STORE_ENV, job_proxy.PYTHON_ENV])
def test_the_command_refuses_without_its_settings(tmp_path, monkeypatch, capsys, missing):
    run = verified(tmp_path)
    monkeypatch.setenv(STORE_ENV, str(store(tmp_path)))
    monkeypatch.delenv(missing)
    before = state(run)
    assert command(run, "ownership-check", "own-1", "--at", t(MON, "21:10:00")) == 3
    assert missing in capsys.readouterr().err and state(run) == before


def test_the_command_refuses_a_store_it_cannot_use(tmp_path, monkeypatch, capsys):
    run, path = verified(tmp_path), store(tmp_path, [TOKEN])
    monkeypatch.setenv(STORE_ENV, str(path))
    before = state(run)
    assert command(run, "ownership-check", "own-1", "--at", t(MON, "21:10:00")) == 3
    said_ = capsys.readouterr().err
    assert "must map references" in said_ and TOKEN not in said_ and state(run) == before
