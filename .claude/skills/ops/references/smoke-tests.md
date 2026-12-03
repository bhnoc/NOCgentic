# Smoke-testing the app's query surface (from the host)

The SG blocks you unless you're on the allow-list, but from the box itself you can hit nginx
on localhost with a `Host:` header. Use this after a redeploy, a reboot, or a cred refresh.
Run the block below through SSM: save it as a file and `ops/ssm-run.sh - < smoke.sh`, or pass
it as the quoted script argument. (No SSH on this box.)

```bash
H='-H Host:ng.bhnoc.com -H Content-Type:application/json'

# Health + alert feed (what the dashboard polls)
curl -sk https://127.0.0.1/health $H
curl -sk https://127.0.0.1/api/v1/alerts/status $H        # {queueLength, emitted, ...}
curl -sk https://127.0.0.1/api/v1/alerts/recent $H        # last-24h alerts, newest first

# Chat is ASYNC — poll, don't block. Body field is `query`, NOT `message`.
JID=$(curl -sk $H -X POST https://127.0.0.1/api/v1/chat \
        -d '{"query":"How many alerts in the last 24 hours by severity?"}' \
      | python3 -c "import sys,json;print(json.load(sys.stdin)['jobId'])")
curl -sk $H https://127.0.0.1/api/v1/chat/$JID | python3 -m json.tool   # until status==done|error
```

The poll response carries `status`, `answer` (markdown), `agentUsed`, `confidence`, `data`.

**Real routes** (not the guessable ones): `POST /api/v1/chat`, `GET /api/v1/chat/:id`,
`GET /api/v1/alerts/recent`, `GET /api/v1/alerts/status`, `GET /health`, `GET /ws`. There is
**no** `/api/v1/alerts` — it 404s.

## Good default queries to confirm the pipeline end to end

| Query | Routes to | Confirms |
|-------|-----------|----------|
| "How many alerts in the last 24 hours by severity?" | `alert-triage` | alerts view + date window |
| "Top 5 source IPs by connection count in the last 24 hours?" | `athena-hunter` | conn NL→SQL on today's dt |
| "Show DNS queries to suspicious domains today" | `athena-hunter` | dns table |

**Known non-issue:** answers cap at `ALERT_MAX_FETCH` (200) alerts even when the raw table has
more. That's the app config, not missing data.
