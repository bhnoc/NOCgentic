# Instance lifecycle: start, stop, patch, reboot

Everything that involves the EC2 instance itself rather than the app on it. All commands on the
box go through `ops/ssm-run.sh` (SSM only, no SSH). The full start-to-live sequence for a show
is `show-turnup.md`; this file holds the pieces.

Find the box by tag, never by a remembered ID (IDs, accounts and regions change between shows):

```bash
P=$NOCG_AWS_PROFILE; R=us-east-2          # pass as flags; never `export AWS_PROFILE`
I=$(aws ec2 describe-instances --profile $P --region $R --filters Name=tag:Name,Values=nocgentic \
      --query 'Reservations[].Instances[].InstanceId' --output text)
```

## Start / stop

```bash
aws ec2 start-instances --profile $P --region $R --instance-ids $I
aws ec2 wait instance-running --profile $P --region $R --instance-ids $I
aws ec2 stop-instances  --profile $P --region $R --instance-ids $I     # when idle: saves the GPU $$
aws ec2 describe-instances --profile $P --region $R --instance-ids $I \
  --query 'Reservations[].Instances[].{State:State.Name,IP:PublicIpAddress}' --output table
```

A start gives a **new public IP**. `cf-dns-update.service` repoints `ng.bhnoc.com` by itself at
boot (`dns-autoupdate.md`), so there is nothing to do except verify.

## `InsufficientInstanceCapacity` on start

No free GPU capacity right now. Transient. Retry on a loop, or resize to a CPU type (the app
does not need the GPU):

```bash
for i in $(seq 1 720); do
  OUT=$(aws ec2 start-instances --profile $P --region $R --instance-ids $I \
        --query 'StartingInstances[].CurrentState.Name' --output text 2>&1)
  [[ "$OUT" == pending* || "$OUT" == running* ]] && { echo started; break; }
  echo "[$i] no capacity, retry in 60s"; sleep 60
done
```

## After start: the short checklist

1. Wait for SSM `Online` (`show-turnup.md` step 1).
2. `dig +short ng.bhnoc.com @1.1.1.1` shows the new IP (updater did its job).
3. Cert expiry (`tls-cert.md`), renew + reload nginx if it lapsed.
4. `scripts/refresh-env-creds.sh .env.s3` then `up -d`; after hours off the temp creds are dead.
5. `/health` 200 from an allow-listed IP, then a real chat query (`smoke-tests.md`).
6. When done: **stop the instance.**

## OS patching (host security updates + kernel)

The stack survives a reboot on its own: containers are `unless-stopped`; the CI runner, the
DNS updater and `aqlight` are enabled units. A **soft reboot** (`shutdown -r`, NOT stop/start)
keeps the public IP, so no DNS change.

```bash
# 1. Baseline (want 200)
ops/ssm-run.sh 'curl -sk -o /dev/null -w "%{http_code}\n" https://127.0.0.1/health -H "Host: ng.bhnoc.com"'

# 2. Non-interactive upgrade. --force-confold keeps hand-tuned nginx/sshd confs; without it a
#    dpkg prompt hangs the run or silently overwrites them.
ops/ssm-run.sh -t 1800 '
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get -y -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold dist-upgrade 2>&1 | tail -25
apt-get -y autoremove | tail -3
[ -f /var/run/reboot-required ] && echo REBOOT-NEEDED || echo no-reboot-needed'

# 3. Reboot if needed. +1 lets the SSM command return before the box goes down.
ops/ssm-run.sh 'shutdown -r +1 "patch reboot"'
# wait ~90s for SSM Online, then:

# 4. Verify: kernel, no reboot flag, containers, units, health
ops/ssm-run.sh '
uname -r; [ -f /var/run/reboot-required ] && echo REBOOT-STILL-NEEDED || echo clean
cd /opt/nocgentic/app && docker compose -f docker-compose.agents.yml --env-file .env.s3 ps --format "table {{.Name}}\t{{.Status}}" 2>/dev/null
systemctl is-active actions.runner.bhnoc-NOCgentic.nocgentic-box.service aqlight cf-dns-update.service
curl -sk -o /dev/null -w "health %{http_code}\n" https://127.0.0.1/health -H "Host: ng.bhnoc.com"'
```

Notes:
- `cf-dns-update.service` shows `inactive` between boots: it is a oneshot that exits after it
  runs. `is-enabled` is the right check.
- A reboot re-reads the frozen `.env.s3`; if its creds had expired, agents fail Athena until you
  refresh them.
- Backup AMIs are optional. The stack is rebuilt from git plus `.env.s3`; take one only if asked,
  and delete it (AMI **and** snapshot) when done.
