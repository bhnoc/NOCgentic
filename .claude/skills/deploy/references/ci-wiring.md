# CI auto-deploy wiring, and host-agnostic `main`

How `git push origin main` becomes a running stack, and what the 2026-07-31 host-agnostic
change means for a new box. Day-to-day you only need SKILL.md's deploy-flow section.

## Contents

- [The workflow and deploy script (2026-07-22)](#the-workflow-and-deploy-script-2026-07-22)
- [Runner arrangement (2026-07-31)](#runner-arrangement-2026-07-31)
- [Fresh-box CI deps](#fresh-box-ci-deps)
- [What made main host-agnostic (commit 86f998a)](#what-made-main-host-agnostic-commit-86f998a)

## The workflow and deploy script (2026-07-22)

- `.github/workflows/deploy.yml`: `on: push [main]` + `workflow_dispatch`,
  `runs-on: [self-hosted, nocgentic]`, `concurrency: deploy-nocgentic` (no racing deploys).
- `ops/deploy.sh`: rsync `--delete` from the runner checkout → `/opt/nocgentic/app`, excluding
  `.env .env.* node_modules/ venv/ .venv/ dist/ *.log *.pid .git/ __pycache__` (keeps
  `.env.example`). Then refresh IMDS creds into `.env.s3`,
  `docker compose -f docker-compose.agents.yml --env-file .env.s3 up -d --build
  --remove-orphans`, prune dangling images, and poll `https://127.0.0.1/health` (12×5s).
  **Refuses to deploy if `.env.s3` is missing** — the box's copy is authoritative, not in git.

## Runner arrangement (2026-07-31)

- **`nocgentic-box`** (label `nocgentic`, x64) lives on the nocgentic box at
  `/opt/nocgentic/actions-runner-nocgentic`, runs as `ubuntu` (in the `docker` group with
  passwordless sudo), systemd unit
  `actions.runner.bhnoc-NOCgentic.nocgentic-box.service`. **This is the only NOCgentic
  runner** — `git push origin main` auto-deploys to that box.
- A previous host's runner for this repo was stopped and deregistered. Only one runner may
  carry the `nocgentic` label.
- **A second app box (if any) has NO runner**: deploy it by hand when needed.
- **Distinct** from PostCog's runner (`postcog` label, repo `bhnoc/PostCog`) — one runner binds
  to one repo, but both can live on the same box.
- ⚠️ **Before pushing main, make sure only the intended box's runner is online.** A stray
  online runner with label `nocgentic` would deploy main onto it: one repo, one label, so
  GitHub routes to whichever runner is up.

## Fresh-box CI deps

The workflow's `test` job runs the regression suite **on the runner box** before deploying, so
the box needs **`python3.12-venv`** (for the pytest venv) and **Node/npm** for the web-server
workspace tests:

```bash
curl -fsSL https://deb.nodesource.com/setup_22.x | sudo -E bash - && sudo apt-get install -y nodejs
```

A container-only box won't have these, and the test job fails before deploy ever runs — that's
exactly how this was discovered on the nocgentic box.

## What made main host-agnostic (commit 86f998a)

The same code now deploys to any host with no host-specific edits:

- **nginx host-agnostic:** `nginx/nginx-ssl.conf` uses `server_name _;` (catch-all) and cert
  paths `/etc/letsencrypt/live/current/{fullchain,privkey}.pem`. **Each box owns the symlink:**
  `sudo ln -sfn /etc/letsencrypt/live/<fqdn> /etc/letsencrypt/live/current` — set once per box.
  The rsync deploy (`--delete`, no nginx exclude) would otherwise clobber a box's
  server_name/cert path; catch-all + symlink makes one conf safe everywhere. (deploy.sh's
  health check still sends `Host: ng.bhnoc.com` — harmless, the catch-all answers any Host.)
- **Per-tenant catalog:** athena-hunter rewrites AQLight's baked-in `blackhatnoc_glue.` prefix
  → `ATHENA_DATABASE` (a no-op when they're equal). Set
  `ATHENA_DATABASE`/`WORKGROUP`/`REGION` in `.env.s3`.
- **Per-tenant origin + traces:** compose passes `ALLOWED_ORIGIN` (the web-server WS origin
  check — set it to `https://<fqdn>` or the UI shows RECONNECT) and `TRACE_S3_*` (trace
  bucket) through. Defaults preserve the original host, so **set both explicitly in `.env.s3` per box**.
