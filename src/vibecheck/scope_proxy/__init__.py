# SPDX-License-Identifier: Apache-2.0
"""ScopeProxy enforcement for Z3 outbound requests and B1 S0 crawling (docs/08 §11.7; #166)."""

from .http_server import ScopeProxyHttpServer
from .job_proxy import Endpoint, JobProxies, JobTraffic
from .proxy import (
    B1_ALLOWED_METHODS,
    B1_DEFAULT_SKIP_KEYWORDS,
    B1CrawlRule,
    ProxyDecision,
    ProxyStats,
    ScopeProxy,
)

__all__ = [
    "B1_ALLOWED_METHODS",
    "B1_DEFAULT_SKIP_KEYWORDS",
    "B1CrawlRule",
    "Endpoint",
    "JobProxies",
    "JobTraffic",
    "ProxyDecision",
    "ProxyStats",
    "ScopeProxy",
    "ScopeProxyHttpServer",
]
