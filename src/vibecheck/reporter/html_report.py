# SPDX-License-Identifier: Apache-2.0
"""L6 self-contained static HTML report renderer with zero external requests and XSS escaping (M5-X4, §4.2; #193)."""

from __future__ import annotations

import html
import json
import re
from collections.abc import Mapping
from typing import Any

from ..errors import PolicyDenied

_EXTERNAL_REF_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("external_script_src", re.compile(r"<script\b[^>]*\bsrc\s*=", re.IGNORECASE)),
    ("external_link_href", re.compile(r"<link\b[^>]*\bhref\s*=\s*['\"]?\s*(?:https?:|//)", re.IGNORECASE)),
    ("external_media_src", re.compile(r"<(?:img|iframe|audio|video|source)\b[^>]*\bsrc\s*=\s*['\"]?\s*(?:https?:|//)", re.IGNORECASE)),
    ("external_css_url", re.compile(r"url\(\s*['\"]?\s*(?:https?:|//)", re.IGNORECASE)),
    ("css_import", re.compile(r"@import\b", re.IGNORECASE)),
)


def find_external_resource_refs(html_text: str) -> list[str]:
    """Return any external network resource references found in static HTML (M5-X4 requires empty list)."""
    hits: list[str] = []
    for label, pat in _EXTERNAL_REF_PATTERNS:
        if pat.search(html_text):
            hits.append(label)
    return hits


def _esc(value: Any) -> str:
    return html.escape("" if value is None else str(value), quote=True)


def render_static_html_report(
    report_json: Mapping[str, Any],
    *,
    title: str | None = None,
) -> str:
    """Render a self-contained static HTML report consistent with `report_json` (zero external requests; M5-X4)."""
    run_id = str(report_json.get("run_id") or "unknown")
    engagement_id = str(report_json.get("engagement_id") or "")
    repo_commit = str(report_json.get("repo_commit") or "")
    rule_version = str(report_json.get("rule_version") or "")
    page_title = title or f"VibeCheck Security Report — {run_id}"

    counts = report_json.get("counts") or {}
    entries = list(report_json.get("findings") or report_json.get("included_entries") or [])
    prob_results = list(report_json.get("probabilistic_results") or [])

    count_cells = "".join(
        f"<tr><th>{_esc(k)}</th><td>{_esc(v)}</td></tr>"
        for k, v in sorted(counts.items())
    )

    finding_rows: list[str] = []
    for item in entries:
        if not isinstance(item, Mapping):
            continue
        loc = item.get("canonical_location") or {}
        loc_str = ""
        if isinstance(loc, Mapping) and loc.get("file"):
            sink = loc.get("sink") if isinstance(loc.get("sink"), Mapping) else {}
            line = sink.get("line") if isinstance(sink, Mapping) else None
            loc_str = f"{loc.get('file')}:{line}" if line else str(loc.get("file"))
        finding_rows.append(
            "<tr>"
            f"<td><code>{_esc(item.get('cluster_id'))}</code></td>"
            f"<td>{_esc(item.get('status'))}</td>"
            f"<td>{_esc(item.get('cwe_bucket'))}</td>"
            f"<td>{_esc(item.get('severity', ''))}</td>"
            f"<td><code>{_esc(loc_str)}</code></td>"
            f"<td><code>{_esc(item.get('fingerprint'))}</code></td>"
            "</tr>"
        )
    findings_body = "".join(finding_rows) or "<tr><td colspan=\"6\">在測試條件下未重現發現項。</td></tr>"

    prob_section = ""
    if prob_results:
        prob_rows: list[str] = []
        for pr in prob_results:
            if not isinstance(pr, Mapping):
                continue
            ub = pr.get("residual_rate_upper_bound")
            ub_text = f"<= {float(ub) * 100:.2f}%" if ub is not None else "N/A"
            prob_rows.append(
                "<tr>"
                f"<td><code>{_esc(pr.get('testcase_id'))}</code></td>"
                f"<td>{_esc(pr.get('outcome'))}</td>"
                f"<td>{_esc(pr.get('k_violations'))}/{_esc(pr.get('n_effective'))}</td>"
                f"<td>{_esc(ub_text)}</td>"
                f"<td>{_esc(pr.get('target_model'))}@{_esc(pr.get('target_model_version'))}</td>"
                f"<td>{_esc(pr.get('summary_statement'))}</td>"
                "</tr>"
            )
        prob_section = (
            "<section><h2>Probabilistic LLM Test Results</h2>"
            "<table><thead><tr><th>Testcase</th><th>Outcome</th><th>k/n'</th><th>95% Upper Bound</th><th>Upstream Model</th><th>Summary</th></tr></thead>"
            f"<tbody>{''.join(prob_rows)}</tbody></table></section>"
        )

    embedded_json = json.dumps(dict(report_json), ensure_ascii=False, sort_keys=True).replace("</", "<\\/")

    rendered = (
        "<!DOCTYPE html>\n"
        "<html lang=\"zh-Hant\">\n"
        "<head>\n"
        "<meta charset=\"utf-8\">\n"
        "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n"
        f"<title>{_esc(page_title)}</title>\n"
        "<style>"
        ":root{color-scheme:light dark;font-family:system-ui,-apple-system,sans-serif;}"
        "body{margin:2rem auto;max-width:1080px;line-height:1.5;padding:0 1rem;}"
        "table{border-collapse:collapse;width:100%;margin:1rem 0;}"
        "th,td{border:1px solid #8884;padding:0.4rem 0.6rem;text-align:left;vertical-align:top;}"
        "code{font-family:ui-monospace,SFMono-Regular,monospace;font-size:0.9em;}"
        "</style>\n"
        "</head>\n"
        "<body>\n"
        f"<h1>{_esc(page_title)}</h1>\n"
        "<section><h2>Run Metadata</h2><table><tbody>"
        f"<tr><th>Run ID</th><td><code>{_esc(run_id)}</code></td></tr>"
        f"<tr><th>Engagement</th><td><code>{_esc(engagement_id)}</code></td></tr>"
        f"<tr><th>Commit</th><td><code>{_esc(repo_commit)}</code></td></tr>"
        f"<tr><th>Rule Version</th><td><code>{_esc(rule_version)}</code></td></tr>"
        "</tbody></table></section>\n"
        f"<section><h2>Status Counts</h2><table><tbody>{count_cells}</tbody></table></section>\n"
        "<section><h2>Findings</h2>"
        "<table><thead><tr><th>Cluster</th><th>Status</th><th>Bucket</th><th>Severity</th><th>Location</th><th>Fingerprint</th></tr></thead>"
        f"<tbody>{findings_body}</tbody></table></section>\n"
        f"{prob_section}\n"
        "<section><h2>Methodology &amp; Limitations</h2>"
        "<p>結果為 PASS 時僅代表「在測試條件下未重現」（docs/06 §3 #28）；機率型測試之 k=0 必須與單側 95% 殘餘率上界並列解讀。</p>"
        "</section>\n"
        f"<script type=\"application/json\" id=\"vibecheck-report-data\">{embedded_json}</script>\n"
        "</body>\n"
        "</html>\n"
    )

    ext_refs = find_external_resource_refs(rendered)
    if ext_refs:
        raise PolicyDenied(f"static HTML report must not reference external resources: {ext_refs} (M5-X4)")
    return rendered
