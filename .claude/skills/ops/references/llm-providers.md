# LLM providers: hybrid AQLight + Gemini

## Contents

- [AQLight local model + HYBRID provider (2026-07-30)](#aqlight-local-model--hybrid-provider-2026-07-30)
- [Changing the Gemini model](#changing-the-gemini-model)
- [The `thinkingBudget=0` trap](#the-thinkingbudget0-trap)
- [Where the model is pinned](#where-the-model-is-pinned)
- [Testing an LLM change locally](#testing-an-llm-change-locally)

## AQLight local model + HYBRID provider (2026-07-30)

The box runs **hybrid** by default: `LLM_PROVIDER=gemini` + `SQLGEN_PROVIDER=local` in
`.env.s3`. Only athena-hunter's NL→SQL generation uses the local AQLight model; classify,
synthesis and triage stay on Gemini. Eval: hybrid = 98.8% accuracy / 0.589 rel — full Gemini
accuracy with no AQLight hallucinations. Full detail: `docs/llm/AQLight-integration.md`.

- **AQLight is a systemd service:** `aqlight.service` (enabled, `Restart=always`, binds
  0.0.0.0:8080). `sudo systemctl status|restart aqlight`; health
  `curl -sf http://127.0.0.1:8080/health`.
- **NO fallback:** with `SQLGEN_PROVIDER=local`, if AQLight is down athena-hunter SQL
  generation **errors** — the local provider does not fall back to cloud. If athena-hunter
  fails on *every* query, check `systemctl status aqlight` FIRST. To fall back, unset
  `SQLGEN_PROVIDER` in `.env.s3` and recreate athena-hunter.
- **Bind gotcha:** llama-server must bind `0.0.0.0` (not 127.0.0.1) or the containers can't
  reach it via `host.docker.internal`. The systemd unit already does this.

## Changing the Gemini model

As of 2026-07-22 the model is **`gemini-3.5-flash-lite`**, migrated from the retired
`gemini-3.1-flash-lite-preview`. **Verify a model exists before using it** — don't trust
memory:

```bash
KEY=<gemini key from .env.s3 / container env>
curl -s "https://generativelanguage.googleapis.com/v1beta/models?key=$KEY" \
  | python3 -c "import sys,json;[print(m['name'].split('/')[-1]) for m in json.load(sys.stdin)['models'] if 'flash-lite' in m['name']]"
```

## The `thinkingBudget=0` trap

`gemini-3.5-flash-lite` **rejects `thinkingBudget=0`** with `400 INVALID_ARGUMENT` — it cannot
fully disable thinking the way the 3.1 preview could. NOCgentic's 7 fast-path call sites pass
`thinking_budget=0`. The fix is already in `agents/shared/llm_client.py` `_get_gemini_model`:
clamp `0 → -1` (dynamic) for the flash-lite family, so callers keep expressing "don't think
much" as 0. At the real budgets (256/1024 tokens) dynamic thinking spends ~0 thinking tokens
on classification prompts, so behaviour matches.

**Symptom if you hit this:** orchestrator 500 → downstream agent 500 →
`ChatGoogleGenerativeAIError (INVALID_ARGUMENT)` in that agent's logs.

## Where the model is pinned

- `docker-compose.agents.yml` — 5× `GEMINI_MODEL` defaults
- `.env.s3` — `GEMINI_MODEL=`, **authoritative**, overrides compose
- `agents/shared/llm_client.py` — cost map, plus a separate `gemini-3.1-pro-preview` fallback
  used only if the env var is unset
- `agents/alert-triage/main.py` — 2 hardcoded strings

Change via `.env.s3` for a quick swap; edit code and push to `main` for a permanent one (the
runner deploys from main).

## Testing an LLM change locally

Faithful, and no container rebuild: match the container's `langchain-google-genai` version,
then exercise the REAL module.

```bash
V=$(ops/ssm-run.sh 'docker exec app-athena-hunter-1 python -c "import langchain_google_genai as m;print(m.__version__)"' 2>/dev/null | tr -d '[:space:]')
python3 -m venv "$TMPDIR/llmtest" && "$TMPDIR/llmtest/bin/pip" install \
  "langchain-google-genai==$V" langchain-core
# then import agents/shared/llm_client.py and call llm_complete(..., thinking_budget=0)
```
