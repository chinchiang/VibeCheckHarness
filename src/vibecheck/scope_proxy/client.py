# SPDX-License-Identifier: Apache-2.0
"""Requests of our own through the Scope Proxy of a job (docs/08 section 11.7; #312, #314).

The proxy answers a request it refuses with a 403, and with a 502 when the target gave no answer; the target may answer
with either too. Which of them did is read from the request log, where the proxy writes each decision before it answers. Any
program of this host can reach the port of the proxy, so only the lines of our own request count: `sent` is written of a
request with the token of the job alone."""

from __future__ import annotations

import http.client
import json
import time
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from .job_proxy import Endpoint


class NotSent(Exception):
    """The proxy did not let the request out: it says nothing about the target."""


class AnswerRefused(Exception):
    """The target answered, and the proxy kept the answer from us. `rule`: why."""

    def __init__(self, rule: str) -> None:
        super().__init__(f"the Scope Proxy refused the answer ({rule})")
        self.rule = rule


@dataclass(frozen=True)
class Answer:
    status: int
    headers: tuple[tuple[str, str], ...]
    body: bytes                              # at most `limit` + 1 bytes
    seconds: float

    def header(self, name: str) -> str:
        return next((v for k, v in self.headers if k.lower() == name.lower()), "")


def read_entry(target_id: str, path: str) -> dict[str, Any]:
    """The allow-list entry of one GET."""
    return {"target_id": target_id, "method": "GET", "path": path, "step_id": None, "graphql_operation": None, "object_refs": [],
            "server_action": None}


def fetch(end: Endpoint, method: str, url: str, *, seconds: float, limit: int, headers: Iterable[tuple[str, str]] = (),
          body: bytes | None = None) -> Answer:
    """The proxy answers once it has the whole answer of the target, so the time limit is one for all of it. OSError when there
    is none; its text never holds what the target sent."""
    proxy, started = urlsplit(end.url), time.monotonic()
    connection = http.client.HTTPConnection(str(proxy.hostname), proxy.port, timeout=seconds)
    try:
        connection.request(method, url, body, {"Host": urlsplit(url).netloc, "Proxy-Authorization": end.authorization,
                                               "Accept-Encoding": "identity", **dict(headers)})
        answer = connection.getresponse()
        data = answer.read(limit + 1)
        return Answer(answer.status, tuple(answer.getheaders()), data, time.monotonic() - started)
    except TimeoutError:
        raise TimeoutError(f"no answer within {seconds:g} seconds") from None
    except http.client.HTTPException as error:
        raise OSError(f"no answer that can be read ({type(error).__name__})") from None
    finally:
        connection.close()


def _sent(lines: list[dict[str, Any]]) -> str | None:
    """The id of our request, the first that was sent in these lines."""
    return next((line["id"] for line in lines if line["event"] == "sent"), None)


def refusal(lines: list[dict[str, Any]]) -> str | None:
    """The rule by which the proxy refused the answer to our request, or None; NotSent when it did not get out."""
    ours, refused = _sent(lines), [(line["id"], str(line["rule"])) for line in lines if line["event"] == "refused"]
    if ours is None:
        raise NotSent(f"the Scope Proxy did not let the request out ({', '.join(sorted({rule for _, rule in refused})) or 'no reason'})")
    return next((rule for who, rule in refused if who == ours), None)


class JobClient:
    """The requests of one job, one after another. `log`: the request log of its proxy."""

    def __init__(self, end: Endpoint | None, log: Path) -> None:
        self._end, self._log, self._read = end, log, 0

    def _fetch(self, method: str, url: str, *, seconds: float, limit: int, headers: Iterable[tuple[str, str]],
               body: bytes | None) -> Answer:
        """How a request gets to the proxy: here by a connection of our own. OSError when there is no answer."""
        assert self._end is not None
        return fetch(self._end, method, url, seconds=seconds, limit=limit, headers=headers, body=body)

    def _new_lines(self) -> list[dict[str, Any]]:
        with self._log.open("rb") as f:
            f.seek(self._read)
            whole, _, _ = f.read().rpartition(b"\n")
        self._read += len(whole) + 1 if whole else 0
        return [json.loads(line) for line in whole.splitlines()]

    def send(self, method: str, url: str, *, seconds: float, limit: int, headers: Iterable[tuple[str, str]] = (),
             body: bytes | None = None) -> Answer:
        """What the target answered. NotSent, AnswerRefused; OSError when the target gave no answer that can be used."""
        answer: Answer | OSError
        try:
            answer = self._fetch(method, url, seconds=seconds, limit=limit, headers=headers, body=body)
        except OSError as error:
            answer = error
        lines = self._new_lines()
        refused = refusal(lines)
        if refused is not None:
            raise AnswerRefused(refused)
        if isinstance(answer, OSError):
            raise answer
        if (_sent(lines), "no_answer") in {(line["id"], line["event"]) for line in lines if "id" in line}:
            raise OSError("the target gave no answer")
        if len(answer.body) > limit:
            raise OSError(f"the answer is longer than {limit} bytes")
        return answer
