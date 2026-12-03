---
name: deploy
description: Deploy the NOCgentic Black Hat NOC platform to its EC2 box — push-to-deploy via the self-hosted runner, credentials, TLS, DNS, per-show re-pointing, fresh-instance provisioning. All box access over SSM, never SSH. Trigger on "deploy nocgentic", "redeploy the agents", or "stand up the NOC app".
allowed-tools: Bash, Read, Write, Edit, Grep, Glob
---

# NOCgentic — Deploy Skill

Take the Black Hat NOC platform (**bhnocgentic**, repo `bhnoc/NOCgentic`) from nothing to fully
running. Live host: **`https://ng.bhnoc.com/`**. Sibling: [[../ops/SKILL.md]] (day-2 ops, SSM
access, show turn-up). **PostCog** (the Slack bot) is a separate app with its own skills.

Living document — append what you learn each deploy.

**Box access is SSM only** (no SSH, no key pair, no port 22). Use `ops/ssm-run.sh`; setup and
rules are in `../ops/SKILL.md` ("Access model").

**Read first, depending on the task:**

| Task | Reference |
|---|---|
| Box is stopped / bringing it back for a show | `../ops/references/show-turnup.md` |
| No instance yet / rebuilding from scratch | `references/fresh-instance.md` |
| Next show: new `EVENT_EDITION` and new Athena DB/workgroup | `references/event-edition.md` |
| Give a person 443 access | `references/guest-443-access.md` |
| How CI deploy is wired / host-agnostic `main` | `references/ci-wiring.md` |
| Run a local model on the GPU instead of Gemini | `references/local-llm-gpu.md` |

## What you're deploying

An agentic NOC/SOC dashboard. Docker Compose stack at `/opt/nocgentic/app`:

| Service | Port | Role |
|---------|------|------|
| `nginx` | 80/443 | TLS termination + reverse proxy (only public entry) |
| `web-server` | 3000 (internal) | Chat UI + alerts API (Node) |
| `orchestrator` | 8001 (internal) | Routes questions to the specialist agents |
| `alert-triage` | 8003 (internal) | Alert triage (Athena) |
| `thousandeyes-analyst` | 8004 (internal) | ThousandEyes network analysis |
| `athena-hunter` | 8005 (internal) | NL→SQL over the Athena tables |
| `deter` | 8006 (internal) | Contained answers for quarantined sessions |
| `redis` | 6379 (internal) | Response cache |
| `audit-monitor` | 8787 (internal) | Token-gated trace viewer at `/bh/1337/thetraces/` |

Agent ports are `expose:`-only, never published. Backend data: **Athena** over the show's
capture logs in S3, in the **same account and region as the box**. LLM: **Aperture** (the tailnet
gateway; no API key) with the model in `APERTURE_MODEL`, default a Sol. Gemini, OpenRouter and a
local model remain selectable with `LLM_PROVIDER`. Details: `../ops/references/aperture.md`.

## Finding the box (do not trust IDs in docs)

Instance ID, account, region and public IP change between shows. Look them up:

```bash
P=$NOCG_AWS_PROFILE; R=us-east-2          # flags, never `export AWS_PROFILE`
aws ec2 describe-instances --profile $P --region $R --filters Name=tag:Name,Values=nocgentic \
  --query 'Reservations[].Instances[].{Id:InstanceId,State:State.Name,IP:PublicIpAddress}' --output table
```

- Pass `--profile X --region Y` as **flags**. An exported `AWS_PROFILE` persists across shell
  calls and makes correct by-ID lookups return `InvalidInstanceID.NotFound`. Every NotFound
  chase on this project traced back to a stray export, not missing resources.
- Ground truth from the box itself:
  `ops/ssm-run.sh 'TOK=$(curl -s -X PUT http://169.254.169.254/latest/api/token -H "X-aws-ec2-metadata-token-ttl-seconds: 60"); curl -s -H "X-aws-ec2-metadata-token: $TOK" http://169.254.169.254/latest/dynamic/instance-identity/document'`
- The box also hosts PostCog (a different app). Never `pkill -f app.py` here.

## Source control & deploy flow

- **Repo:** `bhnoc/NOCgentic` (private). Work on a feature branch; never commit to `main`.
- **The deploy is `git push origin main`** (via PR). `.github/workflows/deploy.yml` runs on the
  self-hosted runner on the box (label `nocgentic`; it polls GitHub outbound, no inbound ports):
  tests (`ops/run-tests.sh`), then `ops/deploy.sh` (rsync into `/opt/nocgentic/app` preserving
  `.env*`, refresh IMDS creds, rebuild compose, health-check). It **refuses to deploy if
  `.env.s3` is absent**. Wiring: `references/ci-wiring.md`.
- **Test before merging:** `bash ops/run-tests.sh` (pytest + vitest). A red suite blocks deploy.
- Dependencies: `npm audit` and `pip-audit -r agents/*/requirements.txt` should both be clean
  before a show. Zod 4 needs `z.record(keySchema, valueSchema)` (two arguments).
- If you hand-edit on the box, mirror it into the repo or the next deploy erases it.

### Runner health

```bash
gh api /repos/bhnoc/NOCgentic/actions/runners --jq '.runners[]|{name,status,labels:[.labels[].name]}'
ops/ssm-run.sh 'systemctl is-active actions.runner.bhnoc-NOCgentic.nocgentic-box.service'
ops/ssm-run.sh 'systemctl restart actions.runner.bhnoc-NOCgentic.nocgentic-box.service'   # if offline
gh api -X POST /repos/bhnoc/NOCgentic/actions/runners/registration-token --jq .token       # re-register (expires fast)
```

Offline runner = deploys queue. There is no manual rsync-over-SSH path any more: fix the runner.
Make sure only the intended box's runner carries the `nocgentic` label, or main deploys there.

### The AWS-credentials gotcha

Containers **cannot reach IMDS**, so they cannot use the instance role. `scripts/refresh-env-creds.sh`
copies temporary role creds into `.env.s3`; they **expire in hours**. After any start or reboot:

```bash
ops/ssm-run.sh 'cd /opt/nocgentic/app && bash scripts/refresh-env-creds.sh .env.s3 | tail -2 \
  && docker compose -f docker-compose.agents.yml --env-file .env.s3 up -d'
```

Always pass `--env-file .env.s3` to compose, or it floods "variable is not set" and may start
containers with blank keys. (PostCog runs as a host service and uses the role directly.)

## Public endpoints

| URL | Serves |
|-----|--------|
| `https://ng.bhnoc.com/` | Chat UI |
| `POST /api/v1/chat` | Submit a query (body field is **`query`**) → `{jobId}` |
| `GET /api/v1/chat/:id` | Poll a job (`status`, `answer`, `agentUsed`, …) |
| `GET /api/v1/alerts/recent` | Alert feed |
| `GET /api/v1/alerts/status` | Alert cache/queue telemetry |
| `GET /api/v1/config` | Public UI config (event label, starter chips) |
| `GET /ws` | WebSocket |
| `GET /health` | Health check |
| `/bh/1337/thetraces/` | Audit/trace viewer (token-gated, operator IPs only) |

There is no bare `/api/v1/alerts`; it 404s. Smoke-test loop: `../ops/references/smoke-tests.md`.

## Known stale artifacts in the repo

1. `SETUP.md` and `.env.example` partly describe an abandoned OpenSearch design. The live stack
   is Athena (`docker-compose.agents.yml`).
2. `.env.s3` (not `.env`) is the canonical env file on the box.
3. `scripts/deploy-agents.sh` is only a wrapper around `ops/deploy.sh`; its old SSH/rsync
   options no longer apply.
4. `agents/zeek-detector/` exists in the repo but is not in the deployed stack unless compose
   lists it; check `docker compose ... config --services` before assuming.

## Deploy checklist

- [ ] Instance running; SSM `Online`
- [ ] `dig +short ng.bhnoc.com` equals the instance's public IP (auto-updated at boot)
- [ ] OS patched and rebooted if `reboot-required` (`../ops/references/show-turnup.md`)
- [ ] Cert valid (`../ops/references/tls-cert.md`)
- [ ] `.env.s3` names THIS show: `EVENT_EDITION`, `ATHENA_DATABASE`, `ATHENA_WORKGROUP`, `TRACE_S3_PREFIX`
- [ ] LLM: box is on the tailnet and `LLM_PROVIDER=aperture`, `APERTURE_MODEL` set (`../ops/references/aperture.md`)
- [ ] `refresh-env-creds.sh` run; `up -d --env-file .env.s3`; all containers up
- [ ] Runner `online`, and only one `nocgentic`-labelled runner
- [ ] `/health` 200 from an allow-listed IP **and** one real chat query answers
- [ ] No port 22 anywhere in the box's security groups
- [ ] Cost: stop the GPU instance when idle
