# Show turn-up: from a stopped box to a live, patched stack

The runbook for "the next conference starts soon, bring the host back". Every command runs
through `ops/ssm-run.sh` (SSM only, no SSH). Set `NOCG_AWS_PROFILE` once, never `AWS_PROFILE`.
Whole run is ~25 minutes, most of it `apt` and the reboot. Done end to end on 2026-12-03.

```bash
export NOCG_AWS_PROFILE=<profile>     # the AWS account that owns the box; needs EC2 + SSM write
R=us-east-2
```

## 0. Look the box up (do not trust any ID written in a doc)

```bash
aws ec2 describe-instances --profile $NOCG_AWS_PROFILE --region $R \
  --filters Name=tag:Name,Values=nocgentic \
  --query 'Reservations[].Instances[].{Id:InstanceId,State:State.Name,Type:InstanceType}' --output table
```

## 1. Start it and wait

```bash
I=<instance id from step 0>
aws ec2 start-instances --profile $NOCG_AWS_PROFILE --region $R --instance-ids $I
aws ec2 wait instance-running --profile $NOCG_AWS_PROFILE --region $R --instance-ids $I
```

`InsufficientInstanceCapacity` → `instance-lifecycle.md`. Docker, the runner and `aqlight` come
up on their own (`unless-stopped` / enabled). **DNS fixes itself**: `cf-dns-update.service` runs
at boot (`dns-autoupdate.md`). Do not touch Cloudflare by hand.

Wait for SSM to register (usually under a minute):

```bash
aws ssm describe-instance-information --profile $NOCG_AWS_PROFILE --region $R \
  --filters Key=InstanceIds,Values=$I --query 'InstanceInformationList[].PingStatus' --output text   # Online
```

## 2. Patch the OS

A stopped box has missed months of updates (261 pending, 175 of them security, after ~4 months).

```bash
ops/ssm-run.sh -t 1800 '
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get -y -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold dist-upgrade 2>&1 | tail -25
apt-get -y autoremove | tail -3
[ -f /var/run/reboot-required ] && echo REBOOT-NEEDED || echo no-reboot-needed'
```

- `--force-confold` is mandatory: a dpkg prompt would hang the non-interactive run or overwrite a
  hand-tuned nginx/sshd conf.
- `needrestart` restarts services and says "No containers need to be restarted". Fine.
- The SSM agent itself is on the deferred-restart list; it keeps working through the upgrade.
- **Take no backup AMI unless asked.** The stack is rebuilt from git + `.env.s3`; the project
  owner chose not to keep pre-patch images.

If `REBOOT-NEEDED` (kernel bump, almost certain after a long gap), soft-reboot. This keeps the
public IP, so DNS needs nothing:

```bash
ops/ssm-run.sh 'shutdown -r +1 "patch reboot"'      # +1 so the SSM command can return first
sleep 90                                            # then wait for SSM Online again
ops/ssm-run.sh 'uname -r; [ -f /var/run/reboot-required ] && echo STILL-NEEDED || echo clean'
```

## 3. TLS: check, renew if lapsed

```bash
ops/ssm-run.sh 'openssl x509 -in /etc/letsencrypt/live/current/fullchain.pem -noout -dates'
```

If `notAfter` is in the past (or within ~2 weeks), `tls-cert.md`. The renewal needs DNS-01, so
it works even while the A record is stale. Do it **before** opening 443 to the audience.

## 4. Point the app at THIS show's data (easy to forget; wrong data is silent)

`.env.s3` survives stop/start unchanged, so it still names the **previous** show's lake.
Check, then follow `../../deploy/references/event-edition.md` to rotate:

```bash
ops/ssm-run.sh 'cd /opt/nocgentic/app; grep -E "^(EVENT_EDITION|ATHENA_DATABASE|ATHENA_WORKGROUP|ATHENA_REGION|TRACE_S3_PREFIX)=" .env.s3'
```

## 4b. LLM path (Aperture)

No key to rotate. Check the box is on the tailnet and sees the gateway, and which model it uses:

```bash
ops/ssm-run.sh 'tailscale status | head -3; systemctl is-active tailscale-join; cd /opt/nocgentic/app; grep -E "^(LLM_PROVIDER|APERTURE_MODEL)=" .env.s3'
```

Joined with an `ai` peer = fine (allow ~2 minutes after boot). Anything else: `aperture.md`.

## 5. Credentials + stack

```bash
ops/ssm-run.sh -t 600 '
cd /opt/nocgentic/app
bash scripts/refresh-env-creds.sh .env.s3 | tail -2
docker compose -f docker-compose.agents.yml --env-file .env.s3 up -d 2>&1 | grep -v level=warning | tail
sleep 25
docker compose -f docker-compose.agents.yml --env-file .env.s3 ps --format "table {{.Name}}\t{{.Status}}" 2>/dev/null
curl -sk -o /dev/null -w "health HTTP %{http_code}\n" https://127.0.0.1/health -H "Host: ng.bhnoc.com"'
```

Always pass `--env-file .env.s3`. Without it compose prints a wall of "variable is not set"
warnings and can start containers with blank keys.

## 6. Ship pending code

Merge to `main`; the self-hosted runner deploys (`../SKILL.md`, "Deploy a change"). Check the
runner is online first: `gh api /repos/bhnoc/NOCgentic/actions/runners --jq '.runners[]|{name,status}'`.

## 7. Verify from outside

```bash
dig +short ng.bhnoc.com @1.1.1.1                          # the instance's NEW public IP
curl -s -o /dev/null -w "HTTP %{http_code}\n" https://ng.bhnoc.com/health
```

Then the chat smoke test (`smoke-tests.md`): one query that hits Athena proves creds + the
right database. A 200 from `/health` alone does not.

## 8. Show-day flip and shutdown

Opening 443 to the audience, trace-viewer rules and lockdown: `access-and-show-day.md`.
**Stop the instance when the show is over** (`aws ec2 stop-instances`); it is a GPU box.

## Gotchas hit on 2026-12-03

- The cert had expired ~5 weeks earlier, and DNS had no record at all (the zone entry was
  gone). Both were found only by checking, never assume either survived the downtime.
- Compose looked broken (dozens of "variable is not set" warnings) because the check ran
  without `--env-file .env.s3`. The containers themselves were fine.
- A stale local helper pointed `ssm send-command` at a *different* instance and returned
  "no such directory". If an SSM result looks wrong, print `hostname` first.
