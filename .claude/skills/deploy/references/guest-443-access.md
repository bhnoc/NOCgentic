# Granting someone 443 access (per-guest allow-list)

Guest 443 rules can live on their **own** security group, attached alongside the box's primary
SG, so adding or removing a guest never touches the primary rules. Look up the real group IDs
from the instance first; never reuse an ID from an old doc (this box has moved accounts and
regions before).

```bash
P=$NOCG_AWS_PROFILE; R=us-east-2           # flags, never exports; writes need an EC2-write profile
I=$(aws ec2 describe-instances --profile $P --region $R --filters Name=tag:Name,Values=nocgentic \
      --query 'Reservations[].Instances[].InstanceId' --output text)
aws ec2 describe-instances --profile $P --region $R --instance-ids $I \
  --query 'Reservations[].Instances[].SecurityGroups[].[GroupId,GroupName]' --output text
GUEST_SG=<the 443 allow-list group from the output above>
```

Add a person (443 only):

```bash
aws ec2 authorize-security-group-ingress --profile $P --region $R --group-id $GUEST_SG \
  --ip-permissions 'IpProtocol=tcp,FromPort=443,ToPort=443,IpRanges=[{CidrIp=<IP>/32,Description="<name>"}]'
```

- **CIDR gotcha:** AWS does NOT reject a host-bit-set CIDR; it silently normalizes it to the
  network address. `x.x.x.65/29` is stored as `x.x.x.64/29` (8 addresses). One machine = `/32`.
- **Remove:** same command with `revoke-security-group-ingress`.
- **List current guests:**
  `aws ec2 describe-security-groups --profile $P --region $R --group-ids $GUEST_SG --query 'SecurityGroups[].IpPermissions[].IpRanges[].[CidrIp,Description]' --output text`
- This opens **443 only**. There is no SSH rule and there must not be one; the box is SSM-only.
- **Recreating the guest SG** (fresh box): `create-security-group` in the box's VPC, add the 443
  rules, then `modify-instance-attribute --instance-id $I --groups <primary> <new-sg>`. List
  **both**: `--groups` REPLACES the set, so omitting the primary detaches it.
- Keep the "who is allowed" list in AWS (Description field), not in this repo.
