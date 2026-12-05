"""Aperture client: wire formats, parameter learning, retries, provider wiring.

No network: every call goes through an httpx.MockTransport, so these tests pin what we
SEND to the gateway and how we READ it back, which is where an Aperture switch breaks.
The request shapes below were each verified against the live gateway on 2026-12-03:

  * Sol rejects `max_tokens` (wants `max_completion_tokens`), any temperature but the
    default, and reasoning_effort=none.
  * Claude 5 (Bedrock Converse) rejects temperature.
  * The lite Gemini line rejects thinkingBudget=0.
"""

from __future__ import annotations

import json

import httpx
import pytest

import aperture_client as ac
import llm_client


@pytest.fixture(autouse=True)
def _fresh(monkeypatch):
    ac.reset_state()
    monkeypatch.setenv("APERTURE_BASE_URL", "https://aperture.test")
    monkeypatch.delenv("APERTURE_MODEL", raising=False)
    monkeypatch.delenv("APERTURE_REASONING_EFFORT", raising=False)
    monkeypatch.setattr(ac, "_BACKOFF_S", (0, 0, 0))
    yield
    ac._transport = None
    ac.reset_state()


def _install(handler):
    seen: list[httpx.Request] = []

    def wrapped(req: httpx.Request) -> httpx.Response:
        if req.url.path == "/v1/models":
            return httpx.Response(200, json={"data": [
                {"id": "gpt-6.2-sol", "pricing": {"input": "0.000002", "output": "0.00001"}}]})
        seen.append(req)
        return handler(req)

    ac._transport = httpx.MockTransport(wrapped)
    return seen


def _ok_openai(text="ok"):
    return httpx.Response(200, json={
        "choices": [{"message": {"content": text}, "finish_reason": "stop"}],
        "usage": {"prompt_tokens": 10, "completion_tokens": 4,
                  "completion_tokens_details": {"reasoning_tokens": 2}}})


# ---------------------------------------------------------------------------
# Model variable + family routing
# ---------------------------------------------------------------------------

def test_default_model_is_luna_the_cheapest():
    assert ac.default_model() == "gpt-6-luna"
    assert "luna" in ac.DEFAULT_MODEL


def test_model_is_a_variable(monkeypatch):
    monkeypatch.setenv("APERTURE_MODEL", "global.anthropic.claude-sonnet-5-5")
    assert ac.default_model() == "global.anthropic.claude-sonnet-5-5"


@pytest.mark.parametrize("model,family", [
    ("gpt-6.2-sol", "openai"), ("gpt-6-luna", "openai"),
    ("global.anthropic.claude-opus-5-5", "bedrock"), ("global.xai.grok-4.7", "bedrock"),
    ("gemini-3.8-flash", "vertex"),
])
def test_family_is_chosen_from_the_model_name(model, family):
    assert ac.family_of(model) == family


def test_base_url_tolerates_a_trailing_v1(monkeypatch):
    monkeypatch.setenv("APERTURE_BASE_URL", "https://x.test/v1/")
    assert ac.base_url() == "https://x.test"


# ---------------------------------------------------------------------------
# What we send
# ---------------------------------------------------------------------------

async def test_sol_request_uses_max_completion_tokens_and_no_temperature(monkeypatch):
    monkeypatch.setenv("APERTURE_MODEL", "gpt-6.2-sol")
    seen = _install(lambda r: _ok_openai("hi"))
    res = await ac.complete("sys", "user", max_tokens=300, temperature=0.1)
    body = json.loads(seen[0].content)
    assert seen[0].url.path == "/v1/chat/completions"
    assert body["model"] == "gpt-6.2-sol"
    assert body["max_completion_tokens"] == 300 and "max_tokens" not in body
    # Reasoning is on for Sol, and Sol takes only the default temperature then.
    assert body["reasoning_effort"] == "low" and "temperature" not in body
    assert body["messages"][0] == {"role": "system", "content": "sys"}
    assert res.text == "hi" and res.tokens_in == 10 and res.thinking_tokens == 2


async def test_luna_runs_with_reasoning_off_and_may_set_temperature(monkeypatch):
    seen = _install(lambda r: _ok_openai())
    await ac.complete("", "u", temperature=0.2)
    body = json.loads(seen[0].content)
    assert body["reasoning_effort"] == "none" and body["temperature"] == 0.2
    assert all(m["role"] != "system" for m in body["messages"])


async def test_bedrock_request_shape_and_text_blocks_only(monkeypatch):
    monkeypatch.setenv("APERTURE_MODEL", "global.anthropic.claude-sonnet-5-5")
    seen = _install(lambda r: httpx.Response(200, json={
        "output": {"message": {"content": [
            {"reasoningContent": {"x": 1}}, {"text": "answer"}]}},
        "usage": {"inputTokens": 7, "outputTokens": 3}, "stopReason": "end_turn"}))
    res = await ac.complete("sys", "u", max_tokens=99, temperature=0.1)
    body = json.loads(seen[0].content)
    assert seen[0].url.path == "/bedrock/model/global.anthropic.claude-sonnet-5-5/converse"
    assert body["inferenceConfig"] == {"maxTokens": 99}      # Claude 5: no temperature
    assert body["system"] == [{"text": "sys"}]
    assert res.text == "answer" and res.tokens_out == 3 and res.family == "bedrock"


async def test_vertex_lite_never_sends_a_zero_thinking_budget(monkeypatch):
    monkeypatch.setenv("APERTURE_MODEL", "gemini-3.5-flash-lite")
    seen = _install(lambda r: httpx.Response(200, json={
        "candidates": [{"content": {"parts": [{"text": "t", "thought": True}, {"text": "A"}]},
                        "finishReason": "STOP"}],
        "usageMetadata": {"promptTokenCount": 5, "candidatesTokenCount": 2, "thoughtsTokenCount": 3}}))
    res = await ac.complete("s", "u", thinking_budget=0)
    body = json.loads(seen[0].content)
    assert body["generationConfig"]["thinkingConfig"] == {"thinkingBudget": -1}
    assert res.text == "A" and res.tokens_out == 5          # thinking is billed as output


# ---------------------------------------------------------------------------
# Learning what a model rejects
# ---------------------------------------------------------------------------

async def test_a_rejected_parameter_is_dropped_once_then_remembered(monkeypatch):
    monkeypatch.setenv("APERTURE_MODEL", "gpt-6-luna")
    calls = {"n": 0}

    def handler(req):
        body = json.loads(req.content)
        calls["n"] += 1
        if "temperature" in body:
            return httpx.Response(400, text="Unsupported value: 'temperature' does not support 0.2")
        return _ok_openai()

    _install(handler)
    await ac.complete("", "u", temperature=0.2)
    assert calls["n"] == 2                      # one rejection, one success
    await ac.complete("", "u", temperature=0.2)
    assert calls["n"] == 3                      # remembered: no second rejection


async def test_other_400s_are_not_retried():
    _install(lambda r: httpx.Response(400, text="bad prompt"))
    with pytest.raises(ac.ApertureError) as ei:
        await ac.complete("", "u")
    assert ei.value.status == 400


async def test_transient_errors_retry_then_succeed():
    state = {"n": 0}

    def handler(req):
        state["n"] += 1
        return httpx.Response(503, text="busy") if state["n"] < 3 else _ok_openai("done")

    _install(handler)
    assert (await ac.complete("", "u")).text == "done" and state["n"] == 3


async def test_gives_up_after_the_retry_budget():
    _install(lambda r: httpx.Response(502, text="down"))
    with pytest.raises(ac.ApertureError) as ei:
        await ac.complete("", "u", retries=1)
    assert ei.value.status == 502


# ---------------------------------------------------------------------------
# llm_client wiring
# ---------------------------------------------------------------------------

async def test_llm_complete_defaults_to_aperture_and_needs_no_key(monkeypatch):
    monkeypatch.setattr(llm_client, "LLM_PROVIDER", "aperture")
    monkeypatch.setattr(llm_client, "GEMINI_API_KEY", "")
    monkeypatch.setattr(llm_client, "OPENROUTER_API_KEY", "")
    _install(lambda r: _ok_openai("from sol"))
    out = await llm_client.llm_complete("s", "u", max_tokens=50, temperature=0.1)
    assert out == "from sol"
    m = llm_client.get_last_llm_metrics()
    assert m["provider"] == "aperture" and m["model"] == "gpt-6-luna"
    assert m["input_tokens"] == 10 and m["output_tokens"] == 4


async def test_an_explicit_provider_still_overrides(monkeypatch):
    monkeypatch.setattr(llm_client, "LLM_PROVIDER", "aperture")
    monkeypatch.setattr(llm_client, "GEMINI_API_KEY", "")
    monkeypatch.setattr(llm_client, "OPENROUTER_API_KEY", "")
    with pytest.raises(RuntimeError):            # gemini with no key and no fallback
        await llm_client.llm_complete("s", "u", provider="gemini")


def test_a_per_call_model_beats_the_variable(monkeypatch):
    monkeypatch.setenv("APERTURE_MODEL", "gpt-6.2-sol")
    assert llm_client.resolve_lane("cloud", "prose")[1] == "gpt-6.2-sol"
    monkeypatch.delenv("APERTURE_MODEL")
    assert llm_client.resolve_lane("cloud", "prose")[1] == "gpt-6-luna"


def test_cloud_lane_reports_the_aperture_model(monkeypatch):
    monkeypatch.setattr(llm_client, "LLM_PROVIDER", "aperture")
    monkeypatch.setenv("APERTURE_MODEL", "global.xai.grok-4.7")
    assert llm_client.cloud_model() == "global.xai.grok-4.7"
    assert llm_client.lane_mode_state()["cloud_model"] == "global.xai.grok-4.7"


def test_cost_uses_the_gateway_price_table():
    ac._prices = {"gpt-6.2-sol": (2.0, 10.0)}
    assert llm_client._estimate_cost_usd("gpt-6.2-sol", 1_000_000, 1_000_000) == pytest.approx(12.0)
