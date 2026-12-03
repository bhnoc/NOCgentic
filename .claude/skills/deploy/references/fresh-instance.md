# NOCgentic from nothing: a fresh instance

Only when there is no instance, or you are rebuilding. The normal deploy is a merge to `main`
(see `../SKILL.md`). All box access is SSM; there is no SSH, no key pair, no port 22.

Prereqs: an AWS profile with EC2 + IAM-PassRole + SSM rights in the target account (pass
`--profile`/`--region` as flags, never export them), a Cloudflare API token with Zone → DNS →
Edit on the zone, and the repo locally.

## Contents

- [1. Launch the EC2 instance](#1-launch-the-ec2-instance)
- [2. Configure the instance](#2-configure-the-instance)
- [3. Code + env](#3-code--env)
- [4. TLS certificate and DNS](#4-tls-certificate-and-dns)
- [5. Bring up the stack](#5-bring-up-the-stack)
- [6. Verify](#6-verify)
- [7. Empty "last 24h" views outside a live event](#7-empty-last-24h-views-outside-a-live-event)

## 1. Launch the EC2 instance

The app needs no GPU. A CPU instance (e.g. `m7i.xlarge`) starts instantly, costs ~10x less and
never hits GPU capacity errors. Keep a GPU type only if something else on the box needs it
(`local-llm-gpu.md`). Ubuntu LTS AMI.

- Tag it `Name=nocgentic`: `ops/ssm-run.sh` and the docs find the box by that tag.
- Instance profile: use the one **Tailscale trusts** (`tailscale-outbound-federation`, shared, owned
  by IT) so the box can join the tailnet for Aperture. It must carry Athena/Glue/S3 for the show's
  database and bucket, the trace/issue-report S3 write, **and `AmazonSSMManagedInstanceCore`**
  (without it SSM cannot reach the box and there is no other way in). See `../../ops/references/aperture.md`.
- Security group: **443 from the allow-list, 80 open** (redirect + ACME fallback). **No port 22.**
- A public IPv4 (auto-assign). No Elastic IP: `cf-dns-update` keeps DNS right (`../../ops/references/dns-autoupdate.md`).
- No key pair at all.
- User data (minimal): install Docker, create `/opt/nocgentic/app`. The SSM agent ships with
  current Ubuntu AMIs; confirm it registers:
  `aws ssm describe-instance-information --filters Key=tag:Name,Values=nocgentic`.

## 2. Configure the instance

Through `ops/ssm-run.sh`:

```bash
ops/ssm-run.sh -t 900 '
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq && apt-get install -y docker.io docker-compose-plugin python3-venv certbot python3-certbot-dns-cloudflare
usermod -aG docker ubuntu
mkdir -p /opt/nocgentic/app && chown ubuntu:ubuntu /opt/nocgentic/app'
```

If the box also hosts the CI runner it needs `python3-venv` and Node/npm (`ci-wiring.md`).

## 3. Code + env

- Register the self-hosted runner (label `nocgentic`; steps in `ci-wiring.md`), then run the
  `deploy` workflow (`workflow_dispatch`): it rsyncs the repo to `/opt/nocgentic/app`. It will
  refuse to deploy until `.env.s3` exists, so create that first.
- Create `/opt/nocgentic/app/.env.s3` (mode 600, **not in git**, never printed) with: `LLM_PROVIDER=aperture`
  and `APERTURE_MODEL` (no LLM key needed; `GEMINI_API_KEY` / `OPENROUTER_API_KEY` only if you choose those
  providers), `S3_*`, `ATHENA_*`,
  OTEL settings, `THOUSANDEYES_BEARER_TOKEN`, `AUDIT_*`, `ADMIN_BEARER_TOKEN`,
  `ALLOWED_ORIGIN` (`https://<fqdn>`, or the UI shows RECONNECT) and `TRACE_S3_*` (`ci-wiring.md`),
  plus `EVENT_EDITION` and the show's Athena DB (`event-edition.md`). Write it with a heredoc
  from a secret manager; do not paste secrets into shell history or docs.
- Then `bash scripts/refresh-env-creds.sh .env.s3` to inject temporary AWS creds.

## 4. TLS certificate and DNS

Certbot with the **`dns-cloudflare`** authenticator (DNS-01: the box need not be reachable).
Put the token in `/etc/letsencrypt/cloudflare.ini` as `dns_cloudflare_api_token = <token>`,
mode 600, root-owned.

```bash
ops/ssm-run.sh -t 600 '
certbot certonly --dns-cloudflare \
  --dns-cloudflare-credentials /etc/letsencrypt/cloudflare.ini \
  --dns-cloudflare-propagation-seconds 30 \
  -d ng.bhnoc.com --key-type ecdsa \
  --server https://acme-v02.api.letsencrypt.org/directory
ln -sfn /etc/letsencrypt/live/ng.bhnoc.com /etc/letsencrypt/live/current'
```

The `live/current` symlink is required; the host-agnostic nginx config reads certs from it.
nginx mounts `/etc/letsencrypt` read-only.

Then install the DNS updater (needs the repo on the box, so after the first deploy):

```bash
ops/ssm-run.sh 'bash /opt/nocgentic/app/ops/dns/install.sh'
```

It creates the A record on its first run and keeps it current at every boot. No manual DNS step.

## 4b. Join the tailnet (Aperture)

```bash
ops/ssm-run.sh 'cd /opt/nocgentic/app && TS_CLIENT_ID=<id> TS_TAG=<tag> bash ops/tailscale/install.sh'
```

Values per AWS account are in the `aperture-aws` skill's tenant table. Needs the trusted instance
profile above; otherwise 403. Verify `getent hosts <aperture host>`. Details and troubleshooting:
`../../ops/references/aperture.md`.

## 5. Bring up the stack

```bash
ops/ssm-run.sh -t 1200 'cd /opt/nocgentic/app && docker compose -f docker-compose.agents.yml --env-file .env.s3 up -d --build --remove-orphans'
```

## 6. Verify

```bash
ops/ssm-run.sh 'cd /opt/nocgentic/app && docker compose -f docker-compose.agents.yml --env-file .env.s3 ps --format "table {{.Name}}\t{{.Status}}" 2>/dev/null
curl -sk -o /dev/null -w "health %{http_code}\n" https://127.0.0.1/health -H "Host: ng.bhnoc.com"'
dig +short ng.bhnoc.com @1.1.1.1                       # from your laptop
curl -s -o /dev/null -w "HTTP %{http_code}\n" https://ng.bhnoc.com/health     # from an allow-listed IP
```

Expect 200 and a valid cert. Then one real chat query (`../../ops/references/smoke-tests.md`).

## 7. Empty "last 24h" views outside a live event

Between conferences the "last 24h" views are empty because the capture data is in the past.
That is correct, not a bug. The old redate script was deleted: it dropped the target `dt=`
partition before each insert. For a populated demo lake, seed a SEPARATE throwaway bucket and
point `ATHENA_DATABASE` at it.
