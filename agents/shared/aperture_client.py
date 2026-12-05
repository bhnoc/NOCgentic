"""aperture_client.py: text completion through Aperture, the tailnet LLM gateway.

Aperture holds the real provider credentials, so this app needs NO LLM API key: the host
joins the tailnet and calls the gateway by name. The model is a variable (APERTURE_MODEL,
default a Sol) and can be ANY model Aperture serves, because Aperture speaks a different
wire format per model family and this module picks the format from the model name:

    gpt-*                              POST /v1/chat/completions
    global.anthropic.*, global.xai.*   POST /bedrock/model/{id}/converse
    gemini-*                           POST /v1/projects/.../models/{id}:generateContent

Newer models reject parameters older ones accept (Sol: no temperature other than the
default, no reasoning_effort=none; Claude 5: no temperature; some Gemini: no thinking
budget of 0). Rather than keep a table that goes stale, the first 400 that names an
optional parameter drops it, and the drop is remembered per model so it costs one extra
call per process, not one per query.

Spans: the LangChain instrumentor only sees LangChain calls, so this module stamps its own
OpenInference LLM span (same attributes) and the Manifold / S3 trace archive keep seeing
every model call.

Env:
    APERTURE_BASE_URL          default https://ai.taileb6e.ts.net  (a trailing /v1 is tolerated)
    APERTURE_MODEL             default gpt-6-luna
    APERTURE_REASONING_EFFORT  auto (default) | none | low | medium | high | xhigh
                               auto = none for *luna* (the default model), low otherwise
    APERTURE_TIMEOUT           seconds per attempt, default 120
"""

from __future__ import annotations

import asyncio
import logging
import os
import time
from dataclasses import dataclass, field
from typing import Any

import httpx

logger = logging.getLogger(__name__)

DEFAULT_MODEL = "gpt-6-luna"

_RETRYABLE = (429, 500, 502, 503, 504)
_BACKOFF_S = (1.5, 4.0, 9.0)
_PRICE_TTL_S = 3600

# Optional request fields a model may reject, with the substring its 400 names.
_DROPPABLE = ("temperature", "reasoning_effort", "thinkingConfig", "thinkingBudget", "thinkingLevel")

# Claude 5 / Fable reject any sampling temperature outright.
_NO_TEMPERATURE_PREFIXES = (
    "global.anthropic.claude-haiku-5", "global.anthropic.claude-sonnet-5",
    "global.anthropic.claude-opus-5", "global.anthropic.claude-fable",
)

_VERTEX_PATH = (
    "/v1/projects/_aperture_auto_vertex_project_id_/locations/"
    "_aperture_auto_vertex_region_/publishers/google/models/{model}:generateContent"
)

# $ per 1M tokens (input, output). Used only until /v1/models has been read once.
_FALLBACK_PRICES: dict[str, tuple[float, float]] = {
    "gpt-6-luna": (0.10, 0.50),
    "gpt-6.1-terra": (1.0, 5.0),
    "gpt-6-sol": (2.0, 10.0),
    "gpt-6.1-sol": (2.0, 10.0),
    "gpt-6-luna": (2.0, 10.0),
    "global.anthropic.claude-haiku-5-5": (0.10, 0.50),
    "global.anthropic.claude-sonnet-5-5": (2.0, 10.0),
    "global.anthropic.claude-opus-5-5": (4.0, 20.0),
    "gemini-3.8-flash": (0.75, 3.75),
    "global.xai.grok-4.7": (2.0, 6.0),
}


class ApertureError(RuntimeError):
    """A model call failed. `status` is the HTTP status when there was one."""

    def __init__(self, message: str, status: int | None = None):
        super().__init__(message)
        self.status = status


@dataclass
class ApertureResult:
    text: str
    model: str
    family: str                    # openai | bedrock | vertex
    tokens_in: int = 0
    tokens_out: int = 0
    thinking_tokens: int = 0
    finish_reason: str = "stop"
    latency_s: float = 0.0
    raw: dict = field(default_factory=dict, repr=False)


# ---------------------------------------------------------------------------
# Config (read at call time so a changed env is honoured without a re-import)
# ---------------------------------------------------------------------------

def base_url() -> str:
    url = os.getenv("APERTURE_BASE_URL", "https://ai.taileb6e.ts.net").strip().rstrip("/")
    return url[:-3] if url.endswith("/v1") else url


def default_model() -> str:
    return os.getenv("APERTURE_MODEL", "").strip() or DEFAULT_MODEL


def family_of(model: str) -> str:
    m = (model or "").lower()
    if m.startswith("gemini"):
        return "vertex"
    if m.startswith(("global.", "us.", "eu.", "anthropic.")):
        return "bedrock"
    return "openai"


def _effort_for(model: str) -> str | None:
    """reasoning_effort for the OpenAI-format family, or None to omit it."""
    raw = os.getenv("APERTURE_REASONING_EFFORT", "auto").strip().lower()
    if raw in ("", "auto"):
        return "none" if "luna" in model.lower() else "low"
    return raw


def _provider_for_span(family: str) -> str:
    return {"openai": "openai", "bedrock": "aws", "vertex": "google"}.get(family, family)


# ---------------------------------------------------------------------------
# Prices (best effort; cost metrics only, never on the answer path)
# ---------------------------------------------------------------------------

_prices: dict[str, tuple[float, float]] = {}
_prices_at = 0.0

# Tests swap this for an httpx.MockTransport.
_transport: httpx.AsyncBaseTransport | None = None


def cached_price(model: str) -> tuple[float, float] | None:
    """(input, output) $ per 1M tokens from the last /v1/models read, else the fallback."""
    return _prices.get(model) or _FALLBACK_PRICES.get(model)


async def _refresh_prices(client: httpx.AsyncClient) -> None:
    global _prices, _prices_at
    if _prices and time.time() - _prices_at < _PRICE_TTL_S:
        return
    try:
        r = await client.get(f"{base_url()}/v1/models", timeout=10)
        r.raise_for_status()
        table: dict[str, tuple[float, float]] = {}
        for m in r.json().get("data", []):
            p = m.get("pricing") or {}
            if "input" in p and "output" in p:
                table[m["id"]] = (float(p["input"]) * 1e6, float(p["output"]) * 1e6)
        if table:
            _prices, _prices_at = table, time.time()
    except Exception as exc:  # noqa: BLE001 - pricing must never break an answer
        logger.warning("aperture: price fetch failed (%s)", str(exc)[:120])
        _prices_at = time.time() - _PRICE_TTL_S + 120  # retry in ~2 minutes, not every call


# ---------------------------------------------------------------------------
# Wire formats
# ---------------------------------------------------------------------------

# model -> optional parameters the gateway has told us it rejects
_dropped: dict[str, set[str]] = {}


def _build_openai(model, system, user, max_tokens, temperature, thinking_budget, drop):
    msgs = ([{"role": "system", "content": system}] if system else []) + \
           [{"role": "user", "content": user}]
    body: dict[str, Any] = {"model": model, "messages": msgs, "max_completion_tokens": max_tokens}
    effort = _effort_for(model)
    if effort and "reasoning_effort" not in drop:
        body["reasoning_effort"] = effort
    # Sampling temperature and reasoning are mutually exclusive on these models: with
    # reasoning on, only the default is accepted, so do not send one.
    if temperature is not None and "temperature" not in drop and effort in (None, "none"):
        body["temperature"] = temperature
    return "/v1/chat/completions", body


def _parse_openai(d: dict) -> tuple[str, int, int, int, str]:
    ch = (d.get("choices") or [{}])[0]
    u = d.get("usage") or {}
    cached = int((u.get("prompt_tokens_details") or {}).get("cached_tokens") or 0)
    reasoning = int((u.get("completion_tokens_details") or {}).get("reasoning_tokens") or 0)
    return ((ch.get("message") or {}).get("content") or "",
            int(u.get("prompt_tokens") or 0) - cached,
            int(u.get("completion_tokens") or 0), reasoning, ch.get("finish_reason") or "")


def _build_bedrock(model, system, user, max_tokens, temperature, thinking_budget, drop):
    body: dict[str, Any] = {"messages": [{"role": "user", "content": [{"text": user}]}],
                            "inferenceConfig": {"maxTokens": max_tokens}}
    if system:
        body["system"] = [{"text": system}]
    if (temperature is not None and "temperature" not in drop
            and not model.startswith(_NO_TEMPERATURE_PREFIXES)):
        body["inferenceConfig"]["temperature"] = temperature
    return f"/bedrock/model/{model}/converse", body


def _parse_bedrock(d: dict) -> tuple[str, int, int, int, str]:
    blocks = ((d.get("output") or {}).get("message") or {}).get("content") or []
    # Reasoning models put a reasoningContent block first; only `text` blocks are the answer.
    text = "".join(b["text"] for b in blocks if isinstance(b, dict) and "text" in b)
    u = d.get("usage") or {}
    return (text, int(u.get("inputTokens") or 0), int(u.get("outputTokens") or 0), 0,
            d.get("stopReason") or "")


def _build_vertex(model, system, user, max_tokens, temperature, thinking_budget, drop):
    body: dict[str, Any] = {"contents": [{"role": "user", "parts": [{"text": user}]}],
                            "generationConfig": {"maxOutputTokens": max_tokens}}
    if system:
        body["systemInstruction"] = {"parts": [{"text": system}]}
    if temperature is not None and "temperature" not in drop:
        body["generationConfig"]["temperature"] = temperature
    if thinking_budget is not None and "thinkingConfig" not in drop:
        # The lite Gemini line rejects a budget of 0; -1 (dynamic) is the closest it allows.
        if thinking_budget == 0 and "lite" in model:
            thinking_budget = -1
        body["generationConfig"]["thinkingConfig"] = {"thinkingBudget": thinking_budget}
    return _VERTEX_PATH.format(model=model), body


def _parse_vertex(d: dict) -> tuple[str, int, int, int, str]:
    cand = (d.get("candidates") or [{}])[0]
    parts = (cand.get("content") or {}).get("parts") or []
    text = "".join(p["text"] for p in parts if "text" in p and not p.get("thought"))
    u = d.get("usageMetadata") or {}
    cached = int(u.get("cachedContentTokenCount") or 0)
    thought = int(u.get("thoughtsTokenCount") or 0)
    return (text, int(u.get("promptTokenCount") or 0) - cached,
            int(u.get("candidatesTokenCount") or 0) + thought, thought,
            str(cand.get("finishReason") or "").lower())


_FAMILIES = {
    "openai": (_build_openai, _parse_openai),
    "bedrock": (_build_bedrock, _parse_bedrock),
    "vertex": (_build_vertex, _parse_vertex),
}


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

async def complete(
    system_prompt: str,
    user_content: str,
    *,
    model: str | None = None,
    max_tokens: int = 1024,
    temperature: float | None = None,
    thinking_budget: int | None = None,
    retries: int = 3,
) -> ApertureResult:
    """One completion. Raises ApertureError after retries; never returns a made-up answer."""
    model = model or default_model()
    family = family_of(model)
    build, parse = _FAMILIES[family]
    timeout = float(os.getenv("APERTURE_TIMEOUT", "120"))
    drop = _dropped.setdefault(model, set())

    from telemetry import get_tracer
    with get_tracer().start_as_current_span("aperture.completion") as span:
        span.set_attribute("openinference.span.kind", "LLM")
        span.set_attribute("llm.model_name", model)
        span.set_attribute("llm.provider", _provider_for_span(family))
        span.set_attribute("llm.system", "aperture")
        span.set_attribute("llm.gateway", "aperture")
        span.set_attribute("llm.invocation_parameters",
                           f'{{"max_tokens": {max_tokens}, "temperature": {temperature}}}')
        span.set_attribute("input.value", (system_prompt or "")[:2000] + "\n\n" + (user_content or "")[:2000])

        t0 = time.monotonic()
        last: ApertureError | None = None
        async with httpx.AsyncClient(transport=_transport, timeout=timeout) as client:
            await _refresh_prices(client)
            for attempt in range(retries + len(_DROPPABLE) + 1):
                path, body = build(model, system_prompt, user_content, max_tokens,
                                   temperature, thinking_budget, drop)
                try:
                    r = await client.post(f"{base_url()}{path}", json=body,
                                          headers={"authorization": "Bearer aperture"})
                except (httpx.TimeoutException, httpx.TransportError) as exc:
                    last = ApertureError(f"network: {type(exc).__name__}: {exc}", None)
                    if attempt >= retries:
                        raise last from None
                    await asyncio.sleep(_BACKOFF_S[min(attempt, len(_BACKOFF_S) - 1)])
                    continue
                if r.status_code < 400:
                    data = r.json()
                    break
                text = r.text[:600]
                last = ApertureError(f"HTTP {r.status_code}: {text}", r.status_code)
                if r.status_code == 400:
                    hit = next((p for p in _DROPPABLE if p in text and p not in drop), None)
                    if hit:
                        # thinkingBudget / thinkingLevel live inside thinkingConfig.
                        drop.add("thinkingConfig" if hit.startswith("thinking") else hit)
                        logger.info("aperture: %s rejects %s; dropping it for this model", model, hit)
                        continue
                if r.status_code in _RETRYABLE and attempt < retries:
                    await asyncio.sleep(_BACKOFF_S[min(attempt, len(_BACKOFF_S) - 1)])
                    continue
                raise last
            else:  # pragma: no cover - the loop always breaks or raises
                raise last or ApertureError("no attempt made")

        text, tin, tout, thinking, finish = parse(data)
        latency = time.monotonic() - t0
        span.set_attribute("output.value", text[:4000])
        span.set_attribute("llm.token_count.prompt", tin)
        span.set_attribute("llm.token_count.completion", tout)
        span.set_attribute("llm.token_count.total", tin + tout)
        return ApertureResult(text=text, model=model, family=family, tokens_in=tin,
                              tokens_out=tout, thinking_tokens=thinking,
                              finish_reason=finish or "stop", latency_s=latency, raw=data)


def reset_state() -> None:
    """Forget learned per-model parameter drops and cached prices (tests)."""
    global _prices, _prices_at
    _dropped.clear()
    _prices, _prices_at = {}, 0.0
