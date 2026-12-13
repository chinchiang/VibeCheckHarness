# SPDX-License-Identifier: Apache-2.0
"""Real stdlib GitHub Issues REST client for B6 Publisher actions (Phase 3B C-3)."""

from __future__ import annotations

import json
import os
import urllib.error
import urllib.request
from dataclasses import asdict, dataclass
from typing import Any

from .b6_report import PublishOpResult


class GitHubPublishError(RuntimeError):
    """Raised when GitHub Issues REST API fails or credentials are missing."""


@dataclass(frozen=True)
class PublishExecutionReport:
    """Outcome of executing `PublishOpResult` actions against GitHub Issues API."""

    executed: bool
    skipped_dry_run: bool
    created_issues: tuple[dict[str, Any], ...] = ()
    commented_issues: tuple[dict[str, Any], ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class GitHubIssueClient:
    """Wheel-safe stdlib GitHub Issues REST v3 client (never auto-closes issues)."""

    def __init__(
        self,
        *,
        token: str | None = None,
        api_base: str = "https://api.github.com",
        timeout_s: float = 30.0,
    ) -> None:
        self._token = (token if token is not None else os.environ.get("GITHUB_TOKEN", "")).strip()
        self._api_base = api_base.rstrip("/")
        self._timeout_s = float(timeout_s)

    def _post_json(self, path: str, payload: dict[str, Any]) -> dict[str, Any]:
        if not self._token:
            raise GitHubPublishError("missing GitHub API token (set GITHUB_TOKEN or pass token=)")
        url = f"{self._api_base}{path}"
        req = urllib.request.Request(
            url,
            data=json.dumps(payload, ensure_ascii=False).encode("utf-8"),
            headers={
                "Accept": "application/vnd.github+json",
                "Authorization": f"Bearer {self._token}",
                "Content-Type": "application/json",
                "X-GitHub-Api-Version": "2022-11-28",
            },
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=self._timeout_s) as resp:
                return dict(json.loads(resp.read().decode("utf-8")))
        except urllib.error.HTTPError as exc:
            detail = exc.read().decode("utf-8", errors="replace")[:300]
            raise GitHubPublishError(f"GitHub API HTTP {exc.code} on {path}: {detail}") from exc
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            raise GitHubPublishError(f"GitHub API network error on {path}: {exc}") from exc

    def create_issue(self, repo: str, *, title: str, body: str, labels: tuple[str, ...] = ()) -> dict[str, Any]:
        payload: dict[str, Any] = {"title": title, "body": body}
        if labels:
            payload["labels"] = list(labels)
        return self._post_json(f"/repos/{repo}/issues", payload)

    def comment_issue(self, repo: str, issue_number: int, *, body: str) -> dict[str, Any]:
        return self._post_json(f"/repos/{repo}/issues/{int(issue_number)}/comments", {"body": body})


def execute_publish_actions(
    publish_result: PublishOpResult,
    *,
    repo: str,
    client: GitHubIssueClient | None = None,
) -> PublishExecutionReport:
    """Execute `publish_report()` actions against GitHub Issues API (respecting ok & dry_run fail-closed)."""
    if not publish_result.ok:
        raise GitHubPublishError(f"cannot execute failed publish_result: {publish_result.message}")
    if publish_result.dry_run:
        return PublishExecutionReport(executed=False, skipped_dry_run=True)

    gh = client if client is not None else GitHubIssueClient()
    created: list[dict[str, Any]] = []
    commented: list[dict[str, Any]] = []
    for act in publish_result.actions:
        if act.action == "create":
            resp = gh.create_issue(repo, title=act.title, body=act.body)
            created.append({"fingerprint": act.fingerprint, "issue_number": resp.get("number"), "url": resp.get("html_url")})
        elif act.action in ("update", "comment_absent"):
            if act.issue_number is None:
                raise GitHubPublishError(f"action {act.action!r} requires issue_number for {act.fingerprint!r}")
            resp = gh.comment_issue(repo, act.issue_number, body=act.body)
            commented.append({"fingerprint": act.fingerprint, "issue_number": act.issue_number, "comment_id": resp.get("id")})
    return PublishExecutionReport(
        executed=True,
        skipped_dry_run=False,
        created_issues=tuple(created),
        commented_issues=tuple(commented),
    )
