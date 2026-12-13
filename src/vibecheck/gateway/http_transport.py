# SPDX-License-Identifier: Apache-2.0
"""Real stdlib HTTP ModelTransport for Gemini, OpenAI-compatible, and Anthropic APIs (Phase 3A C-3 / BL-31)."""

from __future__ import annotations

import json
import os
import re
import urllib.error
import urllib.request
from typing import Any, Protocol

from ..errors import ProviderUnavailable
from .client import TransportResponse


class JobLedgerChecker(Protocol):
    """Minimal protocol for optional pre-dispatch job ledger verification (BL-31)."""

    def check(self, *, job_id: str, action: str) -> bool: ...


def _extract_json_payload(raw: str) -> str:
    """Strip markdown code fences if a provider wrapped JSON output in ```json ... ```."""
    text = raw.strip()
    fence = re.search(r"```(?:json)?\s*(\{.*?\})\s*```", text, re.DOTALL)
    if fence:
        return fence.group(1).strip()
    return text


def _parse_retry_after(headers: Any) -> float | None:
    if headers is None:
        return None
    raw = headers.get("Retry-After")
    if raw is None:
        return None
    try:
        return max(0.0, float(str(raw).strip()))
    except ValueError:
        return None


class HttpModelTransport:
    """Wheel-safe real HTTP ModelTransport (zero third-party HTTP dependencies).

    Dispatches based on `model_spec["family"]` (or explicit `model_spec["provider"]`):
    - `google` / `gemini`: Gemini REST `generateContent` API (`GEMINI_API_KEY`)
    - `anthropic`: Anthropic Messages API (`ANTHROPIC_API_KEY`)
    - `openai` / `self` / `ollama` / default: OpenAI-compatible `/chat/completions` (`OPENAI_API_KEY` or `api_key_env`)
    """

    def __init__(
        self,
        *,
        timeout_s: float = 60.0,
        job_ledger: JobLedgerChecker | None = None,
        job_id: str | None = None,
        opener: Any = None,
    ) -> None:
        self._timeout_s = float(timeout_s)
        self._job_ledger = job_ledger
        self._job_id = job_id
        self._opener = opener if opener is not None else urllib.request.urlopen

    def _resolve_api_key(self, model_spec: dict[str, Any], default_env: str) -> str:
        env_name = str(model_spec.get("api_key_env") or default_env)
        val = os.environ.get(env_name, "").strip()
        if not val and not model_spec.get("allow_unauthenticated", False):
            raise ProviderUnavailable(f"missing API key environment variable {env_name!r}")
        return val

    def send(
        self,
        *,
        model_spec: dict[str, Any],
        messages: list[dict[str, str]],
        output_schema: dict[str, Any],
        params: dict[str, Any],
        cache_key: str,
    ) -> TransportResponse:
        if self._job_ledger is not None:
            jid = self._job_id or cache_key
            if not self._job_ledger.check(job_id=jid, action="llm_call"):
                raise ProviderUnavailable(f"job ledger denied llm_call for job_id={jid!r}")

        provider = str(model_spec.get("provider") or model_spec.get("family") or "openai").lower()
        if provider in ("google", "gemini"):
            req = self._build_gemini_request(model_spec, messages, output_schema, params)
            parser = self._parse_gemini_response
        elif provider == "anthropic":
            req = self._build_anthropic_request(model_spec, messages, output_schema, params)
            parser = self._parse_anthropic_response
        else:
            req = self._build_openai_request(model_spec, messages, output_schema, params)
            parser = self._parse_openai_response

        try:
            with self._opener(req, timeout=self._timeout_s) as resp:
                raw_body = resp.read().decode("utf-8")
                status_code = int(getattr(resp, "status", 200))
        except urllib.error.HTTPError as exc:
            code = int(exc.code)
            if code == 429:
                return TransportResponse(
                    content="",
                    status_code=429,
                    retry_after_s=_parse_retry_after(exc.headers),
                )
            if 500 <= code < 600:
                return TransportResponse(content="", status_code=code)
            detail = ""
            try:
                detail = exc.read().decode("utf-8", errors="replace")[:300]
            except Exception:
                pass
            raise ProviderUnavailable(f"HTTP {code} from {provider}: {detail}") from exc
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            raise ProviderUnavailable(f"network error calling {provider}: {exc}") from exc

        data = json.loads(raw_body)
        content, in_tok, out_tok = parser(data)
        return TransportResponse(
            content=_extract_json_payload(content),
            input_tokens=in_tok,
            output_tokens=out_tok,
            cost_usd=float(model_spec.get("estimated_cost_usd", 0.0)),
            status_code=status_code,
        )

    def _build_gemini_request(
        self,
        model_spec: dict[str, Any],
        messages: list[dict[str, str]],
        output_schema: dict[str, Any],
        params: dict[str, Any],
    ) -> urllib.request.Request:
        api_key = self._resolve_api_key(model_spec, "GEMINI_API_KEY")
        model_id = str(model_spec.get("model_id") or model_spec.get("litellm", "gemini-2.5-flash").split("/")[-1])
        base = str(model_spec.get("api_base") or "https://generativelanguage.googleapis.com").rstrip("/")
        url = f"{base}/v1beta/models/{model_id}:generateContent?key={api_key}"

        sys_parts = [m["content"] for m in messages if m.get("role") == "system"]
        user_contents = [
            {"role": "user" if m.get("role") != "assistant" else "model", "parts": [{"text": m["content"]}]}
            for m in messages
            if m.get("role") != "system"
        ]
        schema_note = "\n\nRequired JSON Schema:\n" + json.dumps(output_schema, ensure_ascii=False)
        body: dict[str, Any] = {
            "contents": user_contents or [{"role": "user", "parts": [{"text": "{}"}]}],
            "generationConfig": {
                "temperature": float(params.get("temperature", 0.1)),
                "responseMimeType": "application/json",
            },
        }
        sys_text = ("\n".join(sys_parts) + schema_note).strip()
        if sys_text:
            body["systemInstruction"] = {"parts": [{"text": sys_text}]}
        return urllib.request.Request(
            url,
            data=json.dumps(body).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )

    def _parse_gemini_response(self, data: dict[str, Any]) -> tuple[str, int, int]:
        candidates = data.get("candidates") or []
        if not candidates:
            raise ProviderUnavailable("Gemini returned no candidates")
        parts = (candidates[0].get("content") or {}).get("parts") or []
        text = "".join(str(p.get("text", "")) for p in parts)
        usage = data.get("usageMetadata") or {}
        return text, int(usage.get("promptTokenCount", 0)), int(usage.get("candidatesTokenCount", 0))

    def _build_anthropic_request(
        self,
        model_spec: dict[str, Any],
        messages: list[dict[str, str]],
        output_schema: dict[str, Any],
        params: dict[str, Any],
    ) -> urllib.request.Request:
        api_key = self._resolve_api_key(model_spec, "ANTHROPIC_API_KEY")
        model_id = str(model_spec.get("model_id") or model_spec.get("litellm", "claude-sonnet-4-5").split("/")[-1])
        base = str(model_spec.get("api_base") or "https://api.anthropic.com").rstrip("/")
        url = f"{base}/v1/messages"

        sys_parts = [m["content"] for m in messages if m.get("role") == "system"]
        chat_msgs = [
            {"role": m.get("role", "user"), "content": m["content"]}
            for m in messages
            if m.get("role") != "system"
        ]
        sys_text = ("\n".join(sys_parts) + "\n\nReturn ONLY JSON matching:\n" + json.dumps(output_schema)).strip()
        body: dict[str, Any] = {
            "model": model_id,
            "max_tokens": int(params.get("max_tokens", 2048)),
            "temperature": float(params.get("temperature", 0.1)),
            "system": sys_text,
            "messages": chat_msgs or [{"role": "user", "content": "{}"}],
        }
        return urllib.request.Request(
            url,
            data=json.dumps(body).encode("utf-8"),
            headers={
                "Content-Type": "application/json",
                "x-api-key": api_key,
                "anthropic-version": "2023-06-01",
            },
            method="POST",
        )

    def _parse_anthropic_response(self, data: dict[str, Any]) -> tuple[str, int, int]:
        blocks = data.get("content") or []
        text = "".join(str(b.get("text", "")) for b in blocks if isinstance(b, dict))
        usage = data.get("usage") or {}
        return text, int(usage.get("input_tokens", 0)), int(usage.get("output_tokens", 0))

    def _build_openai_request(
        self,
        model_spec: dict[str, Any],
        messages: list[dict[str, str]],
        output_schema: dict[str, Any],
        params: dict[str, Any],
    ) -> urllib.request.Request:
        api_key = self._resolve_api_key(model_spec, "OPENAI_API_KEY")
        model_id = str(model_spec.get("model_id") or model_spec.get("litellm", "gpt-4o-mini").split("/")[-1])
        base = str(model_spec.get("api_base") or "https://api.openai.com/v1").rstrip("/")
        url = f"{base}/chat/completions"

        schema_msg = {
            "role": "system",
            "content": "Return ONLY a valid JSON object conforming to:\n" + json.dumps(output_schema, ensure_ascii=False),
        }
        body: dict[str, Any] = {
            "model": model_id,
            "temperature": float(params.get("temperature", 0.1)),
            "response_format": {"type": "json_object"},
            "messages": [schema_msg, *messages],
        }
        if "max_tokens" in params:
            body["max_tokens"] = int(params["max_tokens"])
        headers = {"Content-Type": "application/json"}
        if api_key:
            headers["Authorization"] = f"Bearer {api_key}"
        return urllib.request.Request(
            url,
            data=json.dumps(body).encode("utf-8"),
            headers=headers,
            method="POST",
        )

    def _parse_openai_response(self, data: dict[str, Any]) -> tuple[str, int, int]:
        choices = data.get("choices") or []
        if not choices:
            raise ProviderUnavailable("OpenAI-compatible endpoint returned no choices")
        msg = choices[0].get("message") or {}
        text = str(msg.get("content") or "")
        usage = data.get("usage") or {}
        return text, int(usage.get("prompt_tokens", 0)), int(usage.get("completion_tokens", 0))
