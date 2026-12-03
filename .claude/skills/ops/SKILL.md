---
name: ops
description: Day-2 ops for the running NOCgentic Black Hat NOC platform — start/stop the EC2 box, bring it back for a show, OS patching, renew TLS, restart or debug the Docker agent stack, refresh AWS creds, manage the SG allow-list. Everything over SSM, never SSH. Trigger on "the NOC app is down", "restart the agents", "spin the box up for the next show", or "patch the host".
allowed-tools: Bash, Read, Write, Edit, Grep, Glob
---

# NOCgentic — Ops Skill

Day-2 operations for the Black Hat NOC platform (**bhnocgentic**, repo `bhnoc/NOCgentic`),
served at **`https://ng.bhnoc.com/`**. First-time provisioning: [[../deploy/SKILL.md]].
**PostCog** (the Slack bot on the same box) is a separate app with its own skills.

Living document — append incidents, fixes, and gotchas as they happen.

## Access model: SSM only

There is **no SSH**: no key pair, no port 22 in any security group, no `~/.ssh` entry. Every
command on the box goes through SSM Run Command, using `ops/ssm-run.sh`:

```bash
export NOCG_AWS_PROFILE=<profile for the box's AWS account>   # NOT AWS_PROFILE; see below
ops/ssm-run.sh 'docker ps --format "{{.Names}}\t{{.Status}}"'
ops/ssm-run.sh -t 900 'apt-get -y dist-upgrade'      # -t = timeout seconds (default 600)
echo "$SCRIPT" | ops/ssm-run.sh -                     # script from stdin
```

- It finds the box by tag `Name=nocgentic` (running), so no instance ID lives in these docs.
  Pass `-i i-...` to target something else; `-r` / `NOCG_AWS_REGION` for another region.
- Commands run as **root** with no TTY. Use absolute paths; `sudo` is not needed.
- Exit code is the remote script's (0 = success). stderr from the box goes to stderr.
- **Pass the profile as a flag or `NOCG_AWS_PROFILE`; never `export AWS_PROFILE`.** An exported
  var persists across shell calls and silently poisons later commands: by-ID lookups then fail
  with `InvalidInstanceID.NotFound`, which looks like "the box moved accounts" when it did not.
- Prereq on the box: the SSM agent online and the instance role allowing SSM. Check:
  `aws ssm describe-instance-information --profile $P --region $R --filters Key=tag:Name,Values=nocgentic`.
  (Run Command needs no local Session Manager plugin; only interactive `start-session` does.)
- A shell on the box, if you truly need one: `aws ssm start-session --target <id>` (needs the
  plugin). Prefer `ssm-run.sh`, it leaves an audit trail per command.

## Read first, depending on the task

| Task | Reference |
|---|---|
| **Bring the box back for the next show (start → DNS → patch → TLS → creds → verify)** | `references/show-turnup.md` |
| Start/stop, `InsufficientInstanceCapacity`, OS patching + reboot | `references/instance-lifecycle.md` |
| Cert expiry, renewal, certbot lock gotchas | `references/tls-cert.md` |
| DNS auto-update on boot (`cf-dns-update`) | `references/dns-autoupdate.md` |
| SG allow-list, opening 443, the show-day flip | `references/access-and-show-day.md` |
| Gemini model swap, the `thinkingBudget=0` trap, AQLight | `references/llm-providers.md` |
| Athena tables, partitions, views, time columns | `references/athena-data-layout.md` |
| Smoke-test the chat/alerts API from the box | `references/smoke-tests.md` |
| **LLM path: Aperture, the model variable, tailnet join, rollback** | `references/aperture.md` |
| Re-brand / re-point for the next show (`EVENT_EDITION`, Athena DB) | `../deploy/references/event-edition.md` |

## The box at a glance

| Property | Value |
|----------|-------|
| Identify it | tag `Name=nocgentic` (instance ID, account and region are deliberately not written here; look them up) |
| Type | GPU instance (T4); the app itself does not need the GPU |
| App dir | `/opt/nocgentic/app` |
| Compose file | `docker-compose.agents.yml`, env file `.env.s3` (mode 600, **not in git**) |
| DNS | `ng.bhnoc.com`, kept current by `cf-dns-update.service` at every boot |
| Access | SSM only (see above) |
| CI runner | `actions.runner.bhnoc-NOCgentic.nocgentic-box.service` in `/opt/nocgentic/actions-runner-nocgentic` |
| Athena backend | per-show Glue DB + workgroup, same account/region as the box; see `../deploy/references/event-edition.md` |

> **Cost discipline:** it is a GPU box the app does not need. **Stop it whenever it is idle.**
> Between conferences, do not leave it running.

## Golden rules

1. **The public IP changes on every stop/start** (no Elastic IP, on purpose). The box fixes its
   own DNS record on boot via `cf-dns-update.service`. Verify with
   `dig +short ng.bhnoc.com @1.1.1.1` after a start; do not edit DNS by hand.
2. **Containers can't use the instance role directly.** They need AWS creds baked into
   `.env.s3` by `scripts/refresh-env-creds.sh`. Those creds **expire in hours**: the #1 cause
   of "agents suddenly can't query Athena/S3". After any start/reboot, refresh and recreate.
3. **The cert can't renew while the box is stopped.** A box that sleeps through the ~60-day
   window comes back with an expired cert. Always check expiry after a long downtime.
4. **Never `pkill -f "python.*app.py"` on this box.** `audit-monitor`'s main process is
   `python app.py`, and so is PostCog's. Target containers via `docker`, not process name.
5. **No inbound 22.** If a doc or script tells you to SSH, it is stale; use `ssm-run.sh`.
6. **The LLM is Aperture and needs the tailnet.** After any stop/start, `tailscale-join.service`
   rejoins by itself. A box on the wrong instance profile cannot join (`references/aperture.md`).

## Deploy a change

CI auto-deploy is live. **`git push origin main`** (after a PR): a self-hosted runner on the box
(label `nocgentic`) runs `.github/workflows/deploy.yml`: tests, then `ops/deploy.sh` (rsync
into `/opt/nocgentic/app`, preserving `.env*`, refresh creds, rebuild compose, health check).
Watch it: `gh run watch <id>` / `gh run list --branch main`.

> **Commit identity:** this repo commits under the project GitHub account via a repo-LOCAL git
> config, not the global work identity. If commits show up under the wrong name, the local
> config was lost: re-set `user.name` / `user.email` with `git config --local`.

> ⚠️ **Rate-limit correctness depends on topology.** The web-server rate limiter keys on
> `X-Real-IP`, which nginx overwrites with `$remote_addr`. That is only safe because
> web-server is `expose:`-only. If you ever add a `ports:` mapping publishing web-server (or
> any agent) to the host, the limit becomes bypassable. **Keep agents + web-server internal.**

> ⚠️ **Deploy gotchas:**
> 1. **`nginx/nginx-ssl.conf` edits need `--force-recreate nginx`, not a reload.** The file is
>    bind-mounted; rsync replaces it with a new inode, so `nginx -s reload` re-reads the old
>    one and silently no-ops. Fix: `docker compose -f docker-compose.agents.yml --env-file
>    .env.s3 up -d --force-recreate nginx`, then compare `sha256sum` of the host file and
>    `docker exec app-nginx-1 sha256sum /etc/nginx/nginx.conf`.
> 2. **`gh run list --limit 1` can return a stale run.** Match on `headSha`:
>    `gh run list --branch main --json databaseId,headSha --jq '.[]|select(.headSha|startswith("<sha>"))|.databaseId'`.

### Runner health

```bash
gh api /repos/bhnoc/NOCgentic/actions/runners --jq '.runners[]|{name,status}'     # want online
ops/ssm-run.sh 'systemctl is-active actions.runner.bhnoc-NOCgentic.nocgentic-box.service'
ops/ssm-run.sh 'systemctl restart actions.runner.bhnoc-NOCgentic.nocgentic-box.service'
# Offline runner = deploys queue. Token for re-registering expires quickly:
gh api -X POST /repos/bhnoc/NOCgentic/actions/runners/registration-token --jq .token
```

**Manual fallback** (runner down): the runner is the only thing that rsyncs the repo to the box.
Fix the runner first. Do not rebuild a separate rsync-over-SSH path.

## The Docker stack

Containers are `app-<service>-1`. Run these through `ops/ssm-run.sh`:

```bash
cd /opt/nocgentic/app; CF=docker-compose.agents.yml
docker compose -f $CF --env-file .env.s3 ps
docker compose -f $CF --env-file .env.s3 up -d                    # (re)start
docker compose -f $CF logs --tail 100 orchestrator                # one service's logs
docker compose -f $CF restart web-server
docker compose -f $CF --env-file .env.s3 up -d --build --remove-orphans   # rebuild

# AWS creds: do this after every start/reboot and when agents fail S3/Athena auth
bash scripts/refresh-env-creds.sh .env.s3 && docker compose -f $CF --env-file .env.s3 up -d
```

`docker compose` warns "variable is not set" for every secret if you forget `--env-file .env.s3`.
That is noise from the missing flag, not a missing secret.

## Health checks & troubleshooting

```bash
curl -s -o /dev/null -w "HTTP %{http_code}\n" https://ng.bhnoc.com/health      # from an allow-listed IP
ops/ssm-run.sh 'curl -sk -o /dev/null -w "HTTP %{http_code}\n" https://127.0.0.1/health -H "Host: ng.bhnoc.com"'
```

| Symptom | Likely cause | Fix |
|---------|--------------|-----|
| `ng.bhnoc.com` NXDOMAIN or old IP | DNS updater did not run / token lost DNS rights | `references/dns-autoupdate.md` |
| Unreachable from outside, 200 on localhost | SG does not allow your IP | add IP to the SG (`access-and-show-day.md`) |
| Browser cert error / expired | Cert lapsed (box was off) | `references/tls-cert.md` |
| Agents error on Athena/S3 | Expired temp creds in `.env.s3` | refresh creds + `up -d` |
| Every answer: "issue calling the model" | Tailnet not joined, or no Aperture peer | `references/aperture.md` |
| Agents query the wrong show's data | `.env.s3` still has the previous show's Athena DB/workgroup | `../deploy/references/event-edition.md` |
| One agent 502 via nginx | That container down/crashed | `ps`, `logs <svc>`, `restart <svc>` |
| `InsufficientInstanceCapacity` on start | No GPU capacity in the AZ | `references/instance-lifecycle.md` |
| nginx serving old cert after renew | Not reloaded | `docker exec app-nginx-1 nginx -s reload` |
| Agent 500 after a Gemini model change | Model rejects `thinkingBudget=0` | `references/llm-providers.md` |
| athena-hunter fails EVERY query | AQLight down (`SQLGEN_PROVIDER=local` has no cloud fallback) | `systemctl status aqlight` |
| "Athena syntax error / mismatched input 'LIMIT'" | Generated SQL truncated: thinking shares `max_output_tokens` | `generate_sql` uses `max_tokens=2048`; bump or check `llm.response_length` |
| athena-hunter returns **0 rows** but SQL is clean | Query used the literal string `'today'` instead of a real `dt` | fixed in `generate_sql`; otherwise the data is older than today's partition (`athena-data-layout.md`) |
