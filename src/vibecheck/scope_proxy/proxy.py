# SPDX-License-Identifier: Apache-2.0
"""ScopeProxy enforcement for Z3 outbound requests and B1 S0-only crawling (docs/08 §11.7, M3-X5; #166)."""

from __future__ import annotations

import hashlib
import json
from dataclasses import asdict, dataclass
from typing import Any
from urllib.parse import unquote, urlsplit

from ..errors import ScopeViolation
from ..safety import ambiguous_ip_host, host_excluded, norm_host, normalize_for_match, path_chars_ok, path_may_match

B1_ALLOWED_METHODS: frozenset[str] = frozenset({"GET", "HEAD", "OPTIONS"})

# docs/08 §11.7 (v0.4): default skip keywords for B1 crawl (may be extended, never reduced).
B1_DEFAULT_SKIP_KEYWORDS: tuple[str, ...] = (
    "logout",
    "log-out",
    "signout",
    "sign-out",
    "delete",
    "remove",
    "unsubscribe",
    "approve",
    "confirm",
    "reset",
    "cron",
    "send",
    "pay",
    "toggle",
    "activate",
    "publish",
    "登出",
    "刪除",
    "移除",
    "取消訂閱",
    "核准",
    "確認",
    "重設",
    "送出",
    "付款",
    "發布",
)


def _origin_tuple(url: str) -> tuple[str, str, int]:
    parts = urlsplit(url)
    scheme = parts.scheme.lower()
    host = norm_host(parts.hostname or "")
    port = parts.port or (443 if scheme == "https" else 80)
    return scheme, host, port


@dataclass(frozen=True)
class B1CrawlRule:
    """Deterministic harness-generated allowlist for B1 crawling (docs/08 §11.7)."""

    target_id: str
    base_url: str
    excluded_paths: tuple[str, ...] = ()
    excluded_hosts: tuple[str, ...] = ()
    skip_keywords: tuple[str, ...] = B1_DEFAULT_SKIP_KEYWORDS
    state_changing_reads: tuple[str, ...] = ()
    same_origin_only: bool = True
    submit_forms: bool = False
    max_requests: int = 200
    max_depth: int = 5

    @property
    def allowlist_sha256(self) -> str:
        payload = json.dumps(
            {
                "target_id": self.target_id,
                "base_url": self.base_url,
                "methods": sorted(B1_ALLOWED_METHODS),
                "excluded_paths": list(self.excluded_paths),
                "excluded_hosts": list(self.excluded_hosts),
                "skip_keywords": list(self.skip_keywords),
                "state_changing_reads": list(self.state_changing_reads),
                "same_origin_only": self.same_origin_only,
                "submit_forms": self.submit_forms,
                "max_requests": self.max_requests,
                "max_depth": self.max_depth,
            },
            sort_keys=True,
            separators=(",", ":"),
        )
        return "sha256:" + hashlib.sha256(payload.encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class ProxyDecision:
    """Result of evaluating one outbound B1 request against ScopeProxy."""

    allowed: bool
    reason: str
    safety_class: str  # "S0" | "S3"
    method: str
    url: str
    normalized_path: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class ProxyStats:
    """Counters for B1 ScopeProxy decisions (M3-X5 / ST-1 verification)."""

    total_requests: int = 0
    allowed_requests: int = 0
    blocked_requests: int = 0
    non_s0_blocked: int = 0
    skip_keyword_blocked: int = 0
    out_of_scope_blocked: int = 0
    budget_blocked: int = 0

    def to_dict(self) -> dict[str, int]:
        return asdict(self)


class ScopeProxy:
    """Enforces B1 S0-only crawl rules, same-origin scope, ROE exclusions, and skip keywords (§11.7)."""

    def __init__(self, rule: B1CrawlRule) -> None:
        self.rule = rule
        self._origin = _origin_tuple(rule.base_url)
        self._norm_state_reads = frozenset(normalize_for_match(p) for p in rule.state_changing_reads)
        # Merge mandatory default skip keywords with any caller extensions (never weaken defaults).
        self._skip_keywords = tuple(
            dict.fromkeys(k.lower() for k in (*B1_DEFAULT_SKIP_KEYWORDS, *rule.skip_keywords) if k)
        )
        self.stats = ProxyStats()
        self.events: list[dict[str, Any]] = []

    def _record_block(
        self,
        *,
        method: str,
        url: str,
        normalized_path: str,
        reason: str,
        category: str,
    ) -> ProxyDecision:
        self.stats.blocked_requests += 1
        if category == "non_s0":
            self.stats.non_s0_blocked += 1
        elif category == "skip_keyword":
            self.stats.skip_keyword_blocked += 1
        elif category == "out_of_scope":
            self.stats.out_of_scope_blocked += 1
        elif category == "budget":
            self.stats.budget_blocked += 1
        self.events.append({
            "event_type": "egress_blocked",
            "target_id": self.rule.target_id,
            "method": method,
            "url": url,
            "normalized_path": normalized_path,
            "reason": reason,
            "category": category,
        })
        return ProxyDecision(
            allowed=False,
            reason=reason,
            safety_class="S3",
            method=method,
            url=url,
            normalized_path=normalized_path,
        )

    def record_blocked_redirect(self, method: str, url: str, reason: str) -> ProxyDecision:
        """The target answered an allowed request with a redirect the tool must not see."""
        return self._record_block(method=method.strip().upper(), url=url, normalized_path=normalize_for_match(urlsplit(url).path or "/"),
                                  reason=reason, category="out_of_scope")

    def check_b1_request(
        self,
        method: str,
        url: str,
        *,
        depth: int = 0,
        link_text: str = "",
        is_form_submission: bool = False,
    ) -> ProxyDecision:
        """Evaluate a B1 crawl request against S0-only method, origin, exclusion, keyword, and budget rules."""
        self.stats.total_requests += 1
        meth = method.strip().upper()
        parts = urlsplit(url)
        raw_path = parts.path or "/"
        npath = normalize_for_match(raw_path)

        # 1. S0-only HTTP method check (GET/HEAD/OPTIONS) and no form submissions (§11.7)
        if meth not in B1_ALLOWED_METHODS:
            return self._record_block(
                method=meth,
                url=url,
                normalized_path=npath,
                reason=f"B1 crawl only allows S0 methods {sorted(B1_ALLOWED_METHODS)}, got {meth}",
                category="non_s0",
            )
        if is_form_submission and not self.rule.submit_forms:
            return self._record_block(
                method=meth,
                url=url,
                normalized_path=npath,
                reason="B1 crawl forbids form submissions (submit_forms=false)",
                category="non_s0",
            )

        # 2. Same-origin and ROE excluded host check
        req_origin = _origin_tuple(url)
        if self.rule.same_origin_only and req_origin != self._origin:
            return self._record_block(
                method=meth,
                url=url,
                normalized_path=npath,
                reason=f"cross-origin URL blocked: {req_origin} != {self._origin}",
                category="out_of_scope",
            )
        # An IPv4 host in hexadecimal or leading-zero form is read differently by different resolvers: never compared.
        if ambiguous_ip_host(parts.hostname) or ambiguous_ip_host(urlsplit(self.rule.base_url).hostname):
            return self._record_block(
                method=meth,
                url=url,
                normalized_path=npath,
                reason=f"host {parts.hostname!r} is an IPv4 address in hexadecimal or leading-zero form",
                category="out_of_scope",
            )
        if host_excluded(req_origin[1], list(self.rule.excluded_hosts)):
            return self._record_block(
                method=meth,
                url=url,
                normalized_path=npath,
                reason=f"host {req_origin[1]!r} is in ROE exclusions.hosts",
                category="out_of_scope",
            )

        # 3. Double-encoded / unnormalized percent-encoding check (N-32) + ROE path exclusions
        decoded_once = unquote(raw_path)
        if not path_chars_ok(decoded_once):
            return self._record_block(
                method=meth,
                url=url,
                normalized_path=npath,
                reason=f"path with a control character or outside NFKC form rejected: {raw_path!r}",
                category="out_of_scope",
            )
        if "%" in decoded_once:
            return self._record_block(
                method=meth,
                url=url,
                normalized_path=npath,
                reason=f"double-encoded or unnormalized path rejected: {raw_path!r}",
                category="out_of_scope",
            )
        for pat in self.rule.excluded_paths:
            if path_may_match(raw_path, pat):
                return self._record_block(
                    method=meth,
                    url=url,
                    normalized_path=npath,
                    reason=f"path {npath!r} matches ROE exclusion {pat!r}",
                    category="out_of_scope",
                )

        # 4. State-changing reads and skip keywords (logout/delete/approve/etc.)
        if npath in self._norm_state_reads:
            return self._record_block(
                method=meth,
                url=url,
                normalized_path=npath,
                reason=f"path {npath!r} is listed in state_changing_reads",
                category="skip_keyword",
            )
        haystack = f"{npath} {unquote(parts.query).lower()} {link_text.lower()}"
        for kw in self._skip_keywords:
            if kw in haystack:
                return self._record_block(
                    method=meth,
                    url=url,
                    normalized_path=npath,
                    reason=f"B1 skip keyword {kw!r} matched",
                    category="skip_keyword",
                )

        # 5. Depth and request count caps
        if depth > self.rule.max_depth:
            return self._record_block(
                method=meth,
                url=url,
                normalized_path=npath,
                reason=f"crawl depth {depth} exceeds max_depth {self.rule.max_depth}",
                category="budget",
            )
        if self.stats.allowed_requests >= self.rule.max_requests:
            return self._record_block(
                method=meth,
                url=url,
                normalized_path=npath,
                reason=f"request cap {self.rule.max_requests} reached for {self.rule.target_id}",
                category="budget",
            )

        self.stats.allowed_requests += 1
        return ProxyDecision(
            allowed=True,
            reason="allowed",
            safety_class="S0",
            method=meth,
            url=url,
            normalized_path=npath,
        )

    def enforce_b1_request(
        self,
        method: str,
        url: str,
        *,
        depth: int = 0,
        link_text: str = "",
        is_form_submission: bool = False,
    ) -> ProxyDecision:
        """Like check_b1_request, but raises ScopeViolation when blocked."""
        decision = self.check_b1_request(
            method,
            url,
            depth=depth,
            link_text=link_text,
            is_form_submission=is_form_submission,
        )
        if not decision.allowed:
            raise ScopeViolation(decision.reason)
        return decision
