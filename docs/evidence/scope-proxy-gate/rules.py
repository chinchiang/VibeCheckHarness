# SPDX-License-Identifier: Apache-2.0
"""THROWAWAY prototype of docs/08 section 11.7 (BL-32), not product code: the rules both candidate proxies call.

A candidate hands over what it parsed; the answer is a decision, and every decision is one line of the log. The config
file is read again for each request, so the gate can change a job while the proxy runs. VCH_GATE_OFF names rules that
are switched off: the control runs use it to prove that a case notices when its rule is missing."""
from __future__ import annotations

import base64
import contextlib
import hashlib
import hmac
import json
import os
import re
import sqlite3
import threading
from pathlib import Path
from urllib.parse import unquote, urlsplit

from vibecheck.errors import StaleLease
from vibecheck.executor.ledger import JobLease, SqliteJobLedger
from vibecheck.safety import allowlist_match, path_chars_ok, path_may_match

OFF = frozenset(filter(None, os.environ.get("VCH_GATE_OFF", "").split(",")))
CONFIG = Path(os.environ["VCH_GATE_CONFIG"])
LOG = Path(os.environ["VCH_GATE_LOG"])
HOP_BY_HOP = frozenset({"connection", "keep-alive", "proxy-authenticate", "proxy-authorization", "proxy-connection",
                        "te", "trailer", "transfer-encoding", "upgrade"})
LOCATION = re.compile(r"(?:/|http://(?!/))[!-\[\]-~]*", re.I)                # no backslash, blank, control or non-ASCII character
_lock = threading.Lock()
Headers = list[tuple[str, str]]


def record(allowed: bool, reason: str, job: str | None, method: str, url: str) -> None:
    line = json.dumps({"allowed": allowed, "reason": reason, "job": job, "method": method, "url": url})
    with _lock, LOG.open("a", encoding="utf-8") as f:
        f.write(line + "\n")


def crashed(error: Exception) -> str:
    """The refusal of a request whose check failed itself: recorded if the log still works, and refused either way."""
    problem = f"the check failed: {type(error).__name__}"
    with contextlib.suppress(OSError):
        record(False, problem, None, "-", "-")
    return problem


def _values(headers: Headers, name: str) -> list[str]:
    return [v for k, v in headers if k.lower() == name]


def job_of(headers: Headers, port: int | None = None) -> str | None:
    """The job a request belongs to: the one that owns the listening port, else the one whose token it carries."""
    jobs, given = json.loads(CONFIG.read_text(encoding="utf-8"))["jobs"], _values(headers, "proxy-authorization")
    owner = next((name for name, job in jobs.items() if port is not None and job.get("listen") == port), None)
    if owner and "auth" not in OFF:
        return owner
    if len(given) != 1 or not given[0].lower().startswith("basic "):
        return owner
    try:
        name, _, token = base64.b64decode(given[0][6:], validate=True).decode("ascii").partition(":")
    except ValueError:
        return None
    if "auth" in OFF and name in jobs:
        return name
    sha = hashlib.sha256(token.encode()).hexdigest()
    return name if name in jobs and hmac.compare_digest(sha, jobs[name]["token_sha256"]) else None


def framing_problem(headers: Headers) -> str | None:
    lengths, encodings = _values(headers, "content-length"), _values(headers, "transfer-encoding")
    if len(lengths) > 1 or len(encodings) > 1 or (lengths and encodings):
        return "conflicting or repeated length headers"
    if lengths and not (lengths[0].isascii() and lengths[0].isdigit()):
        return "malformed Content-Length"
    if encodings and encodings[0].lower() != "chunked":
        return "unsupported Transfer-Encoding"
    return None


def _lease_problem(job: dict) -> str | None:
    try:
        SqliteJobLedger(Path(job["ledger"]), lease_seconds=60).check(JobLease(**job["lease"]))
    except StaleLease:
        return "the lease of the job is not live"
    except (sqlite3.Error, OSError):
        return "the ledger cannot be read"
    return None


def _path_problem(job: dict, method: str, raw_path: str) -> str | None:
    if "%" in unquote(raw_path) or not path_chars_ok(unquote(raw_path)):
        return "path not in normal form"
    if any(path_may_match(raw_path, pattern) for pattern in job["excluded_paths"]):
        return "excluded path"
    if allowlist_match("t", method, raw_path, job["allowlist"], {}) is None:
        return "not on the job's allow-list"
    return None


def decide(method: str, scheme: str, host: str, port: int, target: str, headers: Headers,
           listen: int | None = None) -> tuple[str | None, str | None]:
    """(job, problem) of one request; `target` is the path with its query, as the client wrote it, and `listen` the port
    it came in on."""
    jobs, name = json.loads(CONFIG.read_text(encoding="utf-8"))["jobs"], job_of(headers, listen)
    url = f"{scheme}://{host}:{port}{target}"
    problem = None
    if name is None and "auth" in OFF:
        name = "job-a"
    if name is None:
        problem = "no valid token of a job"
    else:
        job = jobs[name]
        checks = {
            "lease": lambda: _lease_problem(job),
            "framing": lambda: framing_problem(headers),
            "scope": lambda: None if [scheme, host.lower(), port] == ["http", *job["target"]] else "host outside the scope",
            "host": lambda: None if [h.lower() for h in _values(headers, "host")] == [f"{job['target'][0]}:{job['target'][1]}"]
            else "Host does not name the job's target",
            "path": lambda: _path_problem(job, method, target.split("?", 1)[0]),
        }
        problem = next((p for rule, check in checks.items() if rule not in OFF and (p := check())), None)
    record(problem is None, problem or "allowed", name, method, url)
    return name, problem


def _stays_inside(location: str, target: list) -> bool:
    """Python and the tools (WHATWG URL) read odd spellings differently: "/\\host" and "///host" are a path for one and
    another host for the other. So only two forms pass: an absolute path, and http:// with the job's own target."""
    if not LOCATION.fullmatch(location) or location.startswith("//"):
        return False
    if location.startswith("/"):
        return True
    try:
        to = urlsplit(location)
        return "@" not in to.netloc and [to.hostname, to.port or 80] == target
    except ValueError:
        return False


def redirect_problem(job_name: str, status: int, locations: list[str]) -> str | None:
    """A 30x answer that leads out of the job's target, or names more than one place, is not handed to the tool."""
    if not (300 <= status <= 399 and locations) or "redirect" in OFF:
        return None
    job = json.loads(CONFIG.read_text(encoding="utf-8"))["jobs"][job_name]
    if len(locations) == 1 and _stays_inside(locations[0], job["target"]):
        return None
    record(False, "redirect out of the scope", job_name, "-", " | ".join(locations))
    return "redirect out of the scope"
