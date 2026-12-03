# Security-group allow-list, and the show-day runbook

## Contents

- [Show-day runbook (flip from dev to live)](#show-day-runbook-flip-from-dev-to-live)
- [Security group / access allow-list](#security-group--access-allow-list)

## Show-day runbook (flip from dev to live)

Between events the box runs in dev posture: the SG is locked to a few operator IPs. On show
day, flip to live **in this order** (the box-side steps are all in `show-turnup.md`):

1. **Instance up + DNS.** Start it; `cf-dns-update` repoints `ng.bhnoc.com` on boot. Verify
   with `dig`. See `instance-lifecycle.md`.
2. **Cert valid.** Check expiry; renew + reload nginx if it lapsed (`tls-cert.md`). Do this
   **before** opening 443 to the audience.
3. **Show data + creds fresh.** `.env.s3` must name THIS show's Athena DB/workgroup and
   `EVENT_EDITION` (`../../deploy/references/event-edition.md`). Run `refresh-env-creds.sh`,
   recreate the stack, confirm `/health` 200 **and** that a chat query answers.
4. **Open 443 to the audience.** Add the audience CIDR(s) on port 443 only (`--protocol tcp
   --port 443`, not all-protocols). **There is no port 22 rule and there must not be one**; the
   box is administered over SSM.
5. **Live data.** At the conference, real capture populates today's Athena partition, so there
   is nothing to seed. (The old redate driver was deleted: on show day it would have dropped
   that partition.)
6. **Trace viewer stays operator-only.** `/bh/1337/thetraces/` keeps its nginx IP allow-list
   (operator IPs) even after 443 opens to attendees. Do not add the audience CIDR to that path.

At lockdown (event over): revoke the audience CIDR from 443, return to the dev allow-list, and
stop the instance.

## Security group / access allow-list

Look the group up from the instance; do not trust an ID written in a doc. The box may carry more
than one SG (a primary one plus a per-purpose one):

```bash
P=$NOCG_AWS_PROFILE; R=us-east-2             # flags, never exports
I=$(aws ec2 describe-instances --profile $P --region $R --filters Name=tag:Name,Values=nocgentic \
      --query 'Reservations[].Instances[].InstanceId' --output text)
aws ec2 describe-instances --profile $P --region $R --instance-ids $I \
  --query 'Reservations[].Instances[].SecurityGroups[].[GroupId,GroupName]' --output text

SG=<group id from above>
aws ec2 describe-security-groups --profile $P --region $R --group-ids $SG \
  --query 'SecurityGroups[].IpPermissions[].{Proto:IpProtocol,From:FromPort,Cidrs:IpRanges[].CidrIp}' --output json

# Add just 443 (prod style)
aws ec2 authorize-security-group-ingress --profile $P --region $R --group-id $SG \
  --ip-permissions 'IpProtocol=tcp,FromPort=443,ToPort=443,IpRanges=[{CidrIp=X.X.X.X/32,Description="who"}]'

# Remove
aws ec2 revoke-security-group-ingress --profile $P --region $R --group-id $SG \
  --ip-permissions 'IpProtocol=tcp,FromPort=443,ToPort=443,IpRanges=[{CidrIp=X.X.X.X/32}]'
```

- Find your own IP with `curl -s https://checkip.amazonaws.com`.
- Writes need an account profile with EC2 write rights, not a read-only one.
- **CIDR gotcha:** AWS silently normalizes a host-bit-set CIDR to the network address
  (`x.x.x.65/29` is stored as `x.x.x.64/29`, 8 addresses). One machine is `/32`.
- Since access to the box is SSM, revoking an operator IP can never lock you out of the host.
- The current allow-list (who is in it, with their IPs) is operational data, not documentation.
  Read it live with the `describe-security-groups` call above, and keep names out of this repo.
- Per-guest 443 grants: `../../deploy/references/guest-443-access.md`.
