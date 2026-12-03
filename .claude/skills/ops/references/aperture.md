# Aperture: the LLM path (no API key)

The app calls its models through **Aperture**, the tailnet LLM gateway. There is no Gemini or
OpenRouter key in play: Aperture holds the real provider credentials, and the host reaches it
by being on the tailnet. `LLM_PROVIDER=aperture` is the default.

| Piece | Where |
|---|---|
| Client | `agents/shared/aperture_client.py` (wire formats, retries, learned parameter drops) |
| Provider switch | `agents/shared/llm_client.py` (`LLM_PROVIDER`, cloud lane) |
| Model variable | `APERTURE_MODEL` in `.env.s3`; default `gpt-6.2-sol` |
| Gateway URL | `APERTURE_BASE_URL` (default in the code and compose file) |
| Tailnet join | `ops/tailscale/` -> `tailscale-join.service`, runs at every boot |

## Change the model (no rebuild)

`APERTURE_MODEL` takes **any** model Aperture serves: a Sol, Claude, Gemini or Grok. The client
picks the wire format from the name (`gpt-*` OpenAI, `global.anthropic.*` / `global.xai.*`
Bedrock Converse, `gemini-*` Vertex).

```bash
curl -s "$APERTURE_BASE_URL/v1/models" | jq -r '.data[].id'        # what exists today (needs the tailnet)
ops/ssm-run.sh '
cd /opt/nocgentic/app
sed -i "s|^APERTURE_MODEL=.*|APERTURE_MODEL=<model id>|" .env.s3
docker compose -f docker-compose.agents.yml --env-file .env.s3 up -d --force-recreate \
  orchestrator alert-triage athena-hunter thousandeyes-analyst deter'
```

Confirm with `docker exec app-orchestrator-1 printenv APERTURE_MODEL`, and read the cloud-lane
label in the UI ("Cloud (<model>)"): it shows the model really called.

`deter` and `alert-triage` used to pin their own Gemini names. Under Aperture they pin nothing
and follow `APERTURE_MODEL`. Set `DETER_MODEL` only to give deter a different model.

## What a model rejects (learned 2026-12-03, handled in the client)

- **Sol:** wants `max_completion_tokens`; accepts only the default temperature, and not
  `reasoning_effort=none`. The client sends `reasoning_effort=low` and no temperature.
- **luna:** reasoning off, temperature allowed.
- **Claude 5, Grok 4.7:** reject `temperature`.
- **lite Gemini:** rejects `thinkingBudget=0`; the client sends -1.

Any other 400 that names an optional parameter makes the client drop it and remember that for
the model, so a new model usually works unchanged. Set `APERTURE_REASONING_EFFORT`
(`none|low|medium|high|xhigh`) to override the default, which is `low` (`none` for luna).
A reasoning model spends tokens thinking, so calls are slower than luna; check a hunt query
before a show if you switch.

## The tailnet join

The nocgentic box must wear the **instance profile that Tailscale trusts**
(`tailscale-outbound-federation`, shared and owned by IT). On any other role the join returns
403. The app's own S3 writes (trace archive, issue reports) are covered by one small inline
policy on that role, `nocgentic-app-s3-write`, scoped to those prefixes only.

```bash
# install or repair on the box; values come from the aperture-aws skill's tenant table
ops/ssm-run.sh 'cd /opt/nocgentic/app && TS_CLIENT_ID=<id> TS_TAG=<tag> bash ops/tailscale/install.sh'
ops/ssm-run.sh 'tailscale status | head -4; getent hosts <aperture host>; systemctl is-active tailscale-join'
```

Boot-time behaviour: the join does not survive a stop/start, so `tailscale-join.service` redoes
it at every boot (about a minute after SSM comes online).

| Symptom | Cause / fix |
|---|---|
| Every answer is "There was an issue calling the model" | Tailnet not joined or `ai` peer missing. Run the status line above. |
| `tailscale up` returns 403 | Wrong instance profile. Must be `tailscale-outbound-federation`. |
| Joined, but the host name does not resolve / no `ai` peer | Tailscale ACL grant missing for the tag. Ask SecInfra; do not route around it. |
| Host reaches it, container does not | Check from inside: `docker exec app-orchestrator-1 python -c "import socket;print(socket.gethostbyname('<host>'))"`. Worked on 2026-12-03 with no config. |
| HTTP 400 naming a parameter | New model rejects it; the client drops it once. Persistent 400: read the message in the container log. |
| Athena/S3 auth errors right after the profile swap | Re-run `refresh-env-creds.sh .env.s3` and recreate the stack. |

## Roll back to Gemini

```bash
ops/ssm-run.sh 'cd /opt/nocgentic/app && sed -i "s|^LLM_PROVIDER=.*|LLM_PROVIDER=gemini|" .env.s3 \
 && docker compose -f docker-compose.agents.yml --env-file .env.s3 up -d --force-recreate \
    orchestrator alert-triage athena-hunter thousandeyes-analyst deter'
```

Needs a valid `GEMINI_API_KEY` still in `.env.s3`. The old instance profile is
`blackhatnoc-ec2-profile`; the tailnet join needs the other one, so rolling the provider back
does not require rolling the profile back.

## Smoke test

```bash
ops/ssm-run.sh 'docker logs --since 10m app-orchestrator-1 2>&1 | grep -c ApertureError'      # want 0
```

then one real chat query (`smoke-tests.md`). On a box with no show data yet, "no tables" in the
answer is the lake, not the model; a real LLM answer around it proves the path.
