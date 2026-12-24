# SPDX-License-Identifier: Apache-2.0
"""#311: the Scope Proxy asks for the job's lease and for the stop file before every request, and no write follows one
whose outcome is unknown (docs/03 section 5.8; docs/08 section 11.7, SP-07). The real proxy, as in the tests of #310.

Before: a worker that had lost its job, or whose run was aborted, went on sending until the job's time was over."""
import contextlib
import os
import signal
import socket
import sqlite3
import threading
import time

import pytest
from test_issue_310_job_proxy import Lab, pytestmark  # noqa: F401 -- the mark skips this file without a proxy

from vibecheck.errors import ScopeViolation
from vibecheck.executor import DispatchJournal, SendPermit, SendRefused, SqliteJobLedger
from vibecheck.executor.dispatch import NotExecuted

READ, WRITE = "read", "write"
KINDS = pytest.mark.parametrize("kind", [READ, WRITE])


class Egress(Lab):
    def send(self, kind, end=None, **kwargs):
        if kind == READ:
            return self.get("/api/orders/1", end=end, **kwargs)
        body = b'{"text": "x"}'
        return self.raw("POST http://{host}/api/notes HTTP/1.1", "Content-Type: application/json", f"Content-Length: {len(body)}",
                        body=body, end=end, **kwargs)

    def expire(self, job):
        """The lease of the job ends now."""
        SqliteJobLedger(self.ledger._path, lease_seconds=0).renew(self.leases[job])

    def writes(self):
        """What the journal says of every write, in the order they were sent."""
        with contextlib.closing(sqlite3.connect(self.ledger._path)) as db:
            names = [n for (n,) in db.execute("SELECT operation_id FROM dispatch_journal WHERE event = 'intent' ORDER BY seq")]
        journal = DispatchJournal(self.ledger._path)
        return [(name, journal.status(name).state) for name in names]

    def states(self):
        return [state for _, state in self.writes()]


@pytest.fixture
def lab(tmp_path):
    lab = Egress(tmp_path)
    yield lab
    lab.close()


# ================================================================ the lease (SP-07)
@KINDS
def test_a_live_lease_lets_a_request_out(lab, kind):
    assert lab.send(kind) == 200 and len(lab.target.requests) == 1
    assert lab.states() == (["completed"] if kind == WRITE else [])


@KINDS
def test_an_expired_lease(lab, kind):
    end = lab.open("job-2")
    lab.expire("job-2")
    lab.refused(lambda: lab.send(kind, end), "lease", job="job-2")


@KINDS
def test_a_lease_that_another_worker_took_over(lab, kind):
    end = lab.open("job-2")
    lab.expire("job-2")
    lab.ledger.claim("run-1", "job-2", "z3-executor", None)                  # the same name: only the token tells them apart
    lab.refused(lambda: lab.send(kind, end), "lease", job="job-2")


@KINDS
def test_a_job_that_is_finished(lab, kind):
    lab.ledger.complete(lab.leases["job-1"], "sha256:" + "0" * 64)
    lab.refused(lambda: lab.send(kind), "lease")


@KINDS
def test_a_renewed_lease_goes_on(lab, kind):
    lab.leases["job-2"] = lease = SqliteJobLedger(lab.ledger._path, lease_seconds=1).claim("run-1", "job-2", "z3-executor", None)
    lab.ledger.renew(lease)
    end = lab.open("job-2")                                                  # with the lease as it was claimed
    time.sleep(1.1)
    assert lab.send(kind, end) == 200


@KINDS
def test_a_ledger_that_is_gone(lab, kind):
    lab.ledger._path.rename(lab.ledger._path.with_suffix(".away"))
    lab.refused(lambda: lab.send(kind), "ledger")
    assert not lab.ledger._path.exists()                                     # no new and empty one in its place


@KINDS
def test_a_ledger_that_does_not_answer(lab, kind):
    with contextlib.closing(sqlite3.connect(lab.ledger._path, isolation_level=None)) as db:
        db.execute("BEGIN EXCLUSIVE")
        lab.refused(lambda: lab.send(kind), "ledger")
    assert lab.send(kind) == 200                                             # it answers again


# ================================================================ the stop file
@KINDS
def test_a_run_that_is_stopped_while_its_job_runs(lab, kind):
    assert lab.send(kind) == 200
    lab.stop_file.write_text("{}")
    lab.refused(lambda: lab.send(kind), "stopped")
    assert lab.states() == (["completed"] if kind == WRITE else [])          # what was not sent has no intent


@KINDS
def test_a_run_directory_that_cannot_be_read(lab, kind):
    lab.stop_file.parent.rmdir()
    lab.refused(lambda: lab.send(kind), "stopped")


def test_a_run_that_is_stopped_while_the_body_arrives(lab):
    head = (f"POST http://{lab.host}/api/notes HTTP/1.1\r\nHost: {lab.host}\r\nContent-Type: application/json\r\nContent-Length: 2\r\n"
            f"Proxy-Authorization: {lab.end.authorization}\r\n\r\n").encode()

    def late():
        with socket.create_connection(("127.0.0.1", int(lab.end.url.rpartition(":")[2])), 5) as s:
            s.sendall(head)
            time.sleep(0.3)
            lab.stop_file.write_text("{}")
            s.sendall(b"{}")
            lab.answer = s.recv(65536)
        return int(lab.answer.split()[1])
    lab.refused(late, "stopped")


def test_kill_ends_the_proxies_of_the_run_and_opens_no_more(lab):
    lab.open("job-2")
    assert sorted(lab.proxies.kill("run-1")) == ["job-1", "job-2"]
    with pytest.raises(OSError):
        lab.send(READ)
    logs = len(list(lab.log_dir.iterdir()))
    with pytest.raises(SendRefused, match="stopped"):
        lab.open("job-3")
    assert len(list(lab.log_dir.iterdir())) == logs and lab.target.requests == []


# ================================================================ opening
def test_no_proxy_is_started_without_a_permit(lab):
    logs = len(list(lab.log_dir.iterdir()))
    with pytest.raises(ScopeViolation, match="lease is not the one"):
        lab.open("job-2", permit=lab.permit("job-1"))
    live = lab.permit("job-2")
    for permit, rule in ((SendPermit(live.ledger + ".x", live.lease, live.stop_file), "ledger"),
                         (SendPermit(live.ledger, live.lease, str(lab.stop_file.parent / "gone" / "x")), "stopped")):
        with pytest.raises(SendRefused) as refused:
            lab.open("job-2", permit=permit)
        assert refused.value.rule == rule
    assert len(list(lab.log_dir.iterdir())) == logs and not os.path.exists(live.ledger + ".x")
    assert lab.get("/api/orders/1", end=lab.open("job-2")) == 200


# ================================================================ writes
def test_the_intent_of_a_write_is_there_before_the_target_has_it(lab):
    seen = []
    lab.target.arrived = lambda handler: seen.extend(lab.states())
    assert lab.send(WRITE) == 200
    assert seen == ["outcome_unknown"] and lab.states() == ["completed"]


def test_after_a_write_without_an_answer_only_reads_go_on(lab):
    lab.target.arrived = lambda handler: handler.command == "POST"
    assert lab.send(WRITE) == 502 and len(lab.target.requests) == 1
    assert lab.states() == ["outcome_unknown"]
    lab.refused(lambda: lab.send(WRITE), "outcome_unknown")
    assert lab.send(READ) == 200
    lab.target.arrived = lambda handler: False
    DispatchJournal(lab.ledger._path).resolve(lab.writes()[0][0], NotExecuted("somebody"))
    assert lab.send(WRITE) == 200                                            # reconciled: the job may write again


def test_a_client_that_left_does_not_know_the_outcome(lab):
    here, go_on = threading.Event(), threading.Event()
    lab.target.arrived = lambda handler: here.set() or not go_on.wait(5)
    body = b"{}"
    with socket.create_connection(("127.0.0.1", int(lab.end.url.rpartition(":")[2])), 5) as s:
        s.sendall((f"POST http://{lab.host}/api/notes HTTP/1.1\r\nHost: {lab.host}\r\nContent-Type: application/json\r\nContent-Length: 2\r\n"
                   f"Proxy-Authorization: {lab.end.authorization}\r\n\r\n").encode() + body)
        assert here.wait(5)
    time.sleep(0.3)
    lab.refused(lambda: lab.send(WRITE), "outcome_unknown")
    go_on.set()


def test_two_writes_at_once(lab):
    """A race condition is tested like this: the second is sent while the first has no answer."""
    both, got = threading.Barrier(2, timeout=5), []

    def arrived(handler):
        both.wait()
        return False
    lab.target.arrived = arrived
    threads = [threading.Thread(target=lambda: got.append(lab.send(WRITE))) for _ in range(2)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(10)
    assert got == [200, 200] and lab.states() == ["completed", "completed"]


@pytest.mark.parametrize("status", [100, 101, 102, 103])
def test_an_interim_answer_is_not_the_outcome(lab, status):
    def arrived(handler):
        if handler.command == "POST":
            handler.wfile.write(f"HTTP/1.1 {status} X\r\n\r\n".encode())
        return handler.command == "POST"
    lab.target.arrived = arrived
    assert lab.send(WRITE) == 403 and b"protocol" in lab.answer
    assert lab.states() == ["outcome_unknown"]
    lab.refused(lambda: lab.send(WRITE), "outcome_unknown")
    assert lab.send(READ) == 200


@pytest.mark.parametrize("headers", [["Expect: 100-continue"] * 2, ["Expect: 100-continue, 100-continue"], ["Expect: x"]])
def test_an_expectation_the_target_would_answer(lab, headers):
    lab.refused(lambda: lab.post("/api/notes", b"{}", "Content-Length: 2", *headers), "framing")


def test_the_one_expectation_the_proxy_answers_itself(lab):
    assert lab.post("/api/notes", b"{}", "Content-Length: 2", "Expect: 100-Continue") in (100, 200)
    assert b" 200 " in lab.answer and "expect" not in lab.target.requests[0][1] and lab.states() == ["completed"]


@KINDS
@pytest.mark.parametrize("ends", ["stopped", "lease", "nothing"])
def test_a_target_that_lets_the_connection_wait(lab, kind, ends):
    """Its queue is full, so the proxy waits for the connection; the run is stopped, or the lease runs out, before it opens."""
    got = []
    with socket.create_server(("127.0.0.1", 0), backlog=0) as target:
        port = target.getsockname()[1]
        lab.host = f"localhost:{port}"
        end = lab.open("job-2")
        target.accept()[0].close()                                           # opening a job looks whether the target answers
        waiting = [socket.socket() for _ in range(4)]
        for s in waiting:
            s.setblocking(False)
            s.connect_ex(("127.0.0.1", port))
        thread = threading.Thread(target=lambda: got.append(lab.send(kind, end)))
        thread.start()
        time.sleep(0.5)
        assert lab.log("job-2")[-1]["event"] == "sent"                       # it passed every check, and waits
        if ends == "stopped":
            lab.stop_file.write_text("{}")
        if ends == "lease":
            lab.ledger.complete(lab.leases["job-2"], "sha256:" + "0" * 64)
        ours, arrived = {s.getsockname()[1] for s in waiting}, None
        for s in waiting:
            s.close()
        target.settimeout(10)
        while arrived is None:
            connection, (_, source) = target.accept()
            with connection:
                if source not in ours:
                    connection.settimeout(5)
                    arrived = connection.recv(65536)
                    if arrived:
                        connection.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
        thread.join(10)
    if ends == "nothing":
        assert arrived and got == [200]
    else:
        assert arrived == b"" and got == [502]
        assert lab.log("job-2")[-1]["event"] == "no_answer"
        assert lab.states() == (["outcome_unknown"] if kind == WRITE else [])


@pytest.mark.parametrize("taken_over", [True, False])
def test_a_proxy_that_dies_during_a_write_and_the_one_after_it(lab, taken_over):
    """The request fails, reaches the target once and nothing else, and the next proxy of the job sends no write."""
    end = lab.open("job-2")
    process = lab.proxies._jobs["run-1", "job-2"].process

    def dies(handler):
        os.kill(process.pid, signal.SIGKILL)
        process.wait()
        return True
    lab.target.arrived = dies
    assert lab.send(WRITE, end) == "closed"
    process.wait(10)                                                         # until then its port may still take a connection
    lab.target.arrived = lambda handler: False
    with pytest.raises(OSError):
        lab.send(WRITE, end)
    assert len(lab.target.requests) == 1 and lab.outside.connections == 0
    assert lab.proxies.close_job("run-1", "job-2").stopped_early
    if taken_over:
        lab.expire("job-2")
        del lab.leases["job-2"]                                              # the next holder claims the job
    again = lab.open("job-2")
    before = lab.target.connections                                          # opening a job looks whether the target answers
    assert lab.send(WRITE, again) == 403 and b"outcome_unknown" in lab.answer and lab.target.connections == before
    assert lab.send(READ, again) == 200 and len(lab.target.requests) == 2
