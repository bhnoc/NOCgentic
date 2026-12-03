---
name: billing
description: Pull a per-day AWS cost table for the Black Hat NOC project (nocgentic/socgentic/postcog EC2, the blackhatnoc bucket, Athena/Glue, the refresh Lambdas). Trigger on "what's this costing", "get the AWS bill", or "cost breakdown".
allowed-tools: Bash, Read, Write, Edit, Grep, Glob
---

# NOCgentic / Black Hat NOC — billing

Produces a **per-day cost table by service** (EC2, S3, Athena/Glue, Lambda, misc) for
everything related to the Black Hat NOC project. Everything lives in ONE AWS account, region
**`us-east-2`**. Use a profile with Cost Explorer access, passed as `--profile` (SSO: `aws sso
login --profile <profile>` if the session has expired). Set `NOCG_AWS_PROFILE` to it.

A narrow deploy-only profile (the one CLAUDE.md names for runtime Athena/S3 access) will not
have Cost Explorer or pricing API access; use an account-admin/billing-capable profile.

## The resources (verified 2026-08-07, re-verify if it's been a while)

| Resource | Region | Notes |
|---|---|---|
| EC2 `nocgentic` | us-east-2 | `g4dn.xlarge` |
| EC2 `socgentic` | us-east-2 | `g4dn.xlarge` |
| EC2 `blackhatnoc-postcog` | us-east-2 | `t4g.micro` |
| S3 `blackhatnoc` | us-east-2 | **untagged** — see gotcha 2 |
| Athena workgroups `blackhatnoc-*` (one per show, plus dev) | us-east-2 | |
| Glue databases `blackhatnoc_*glue` (one per show) | us-east-2 | Athena's catalog — bills as "AWS Glue" |
| Lambdas `*-athena-refresh*` (one per show) | us-east-2 | |

The EC2 instances carry a `Project=blackhatnoc` tag (the cost script filters on it). **Re-check this list before trusting it** — instances/buckets get added (e.g.
Precog probes) without warning:

```bash
P=$NOCG_AWS_PROFILE   # pass --profile $P on each call; do not export AWS_PROFILE
aws --profile $P ec2 describe-instances --region us-east-2 \
  --query 'Reservations[].Instances[].{Name:Tags[?Key==`Name`]|[0].Value,Type:InstanceType,State:State.Name,Tags:Tags}' --output json
aws --profile $P s3api list-buckets --query 'Buckets[].Name' --output text
aws --profile $P lambda list-functions --region us-east-2 --query 'Functions[].FunctionName' --output text
aws --profile $P athena list-work-groups --region us-east-2 --query 'WorkGroups[].Name' --output text
```

Also sanity-check other regions in case something got launched off-`us-east-2` (`us-east-1`,
`us-west-1/2` at minimum — this account also runs unrelated `eval-*` instances tagged
`Project=ai-sec-eval`, don't count those).

## Known gotchas (learned running this 2026-08-07)

1. **`aws ce list-cost-allocation-tags` is denied** in this account (`AccessDeniedException:
   Linked account doesn't have access to cost allocation tags`) — don't rely on it to confirm
   `Project` is activated. It still works fine as a **filter** in `get-cost-and-usage` even
   though you can't list it.

2. **The S3 bucket (`blackhatnoc`) has no tags at all** (`GetBucketTagging` → `NoSuchTagSet`).
   A `Project=blackhatnoc` tag filter **silently excludes S3 cost**. Don't trust a tag-filtered
   total as "the whole project's cost" — check what's tagged vs not first.

3. **Tag-filtered EC2 numbers can look internally inconsistent against the account-wide
   unfiltered total** — e.g. tag-filtered "Elastic Compute Cloud - Compute" appeared *larger*
   than the account's entire unfiltered figure for the same day. This is a real AWS Cost
   Explorer quirk (amortization / Savings-Plan allocation differs between a tag-filtered view
   and the account-total view), not a bug in your query. **Don't just eyeball
   tagged-vs-unfiltered and assume one is wrong** — verify EC2 compute bottom-up instead, since
   it's fully deterministic for on-demand instances.

4. **Billing data lags ~24h.** "Today" in Cost Explorer will show `$0` or a heavily
   `"Estimated": true` partial number. Compute today's EC2 cost bottom-up (deterministic) and
   say S3/Athena/Lambda for today aren't posted yet rather than reporting `$0` as if it were real.

5. **This account has other, unrelated resources** (`eval-*` EC2 instances,
   `eval-datasets-*` / `eval-tf-state-*` S3 buckets — all tagged `Project=ai-sec-eval`,
   `ManagedBy=terraform`). Don't count these. Since S3/Lambda/Athena/Glue in this account are
   otherwise **100% attributable to blackhatnoc** (verified by listing all resources in each
   service — nothing else uses them), it's safe to use the **unfiltered** per-day service totals
   for those three services directly, rather than fighting the tag-filter gaps in gotcha 2.
   **Re-verify this "100% attributable" assumption each time** — a new unrelated Lambda or
   bucket breaks it, and `cost_table.py` bakes the assumption in.

## Procedure

1. **Confirm the resource list** above — always re-check, don't assume it's stable. In
   particular re-confirm gotcha 5 still holds before running the script.

2. **Pull and render the table.** `scripts/cost_table.py` does both Cost Explorer calls (the
   unfiltered by-service pull for S3/Athena/Glue/Lambda/misc, and the `Project` tag-filtered
   pull for EC2), merges them per gotchas 2/3/5, and prints the markdown table:

   ```bash
   python3 scripts/cost_table.py --start 2026-08-01 --end 2026-08-08
   ```

   **`--end` is exclusive** — to cover through 8/7 inclusive, pass `--end 2026-08-08`. Raw
   responses are saved to the repo's `temp/` (override with `--save-dir`) so a re-render needs
   no second API call: `--from-json temp/ce-all.json temp/ce-by-service.json`.

3. **Sanity-check EC2 bottom-up** (deterministic, catches the gotcha-3 weirdness):

   ```bash
   aws pricing get-products --service-code AmazonEC2 --region us-east-1 \
     --filters 'Type=TERM_MATCH,Field=instanceType,Value=g4dn.xlarge' \
                'Type=TERM_MATCH,Field=location,Value=US East (Ohio)' \
                'Type=TERM_MATCH,Field=operatingSystem,Value=Linux' \
                'Type=TERM_MATCH,Field=tenancy,Value=Shared' \
                'Type=TERM_MATCH,Field=preInstalledSw,Value=NA' \
                'Type=TERM_MATCH,Field=capacitystatus,Value=Used' \
     --query 'PriceList' --output text | python3 -c "
   import json,sys
   for line in sys.stdin:
       d = json.loads(line)
       for t in d.get('terms',{}).get('OnDemand',{}).values():
           for p in t.get('priceDimensions',{}).values():
               print(p['pricePerUnit']['USD'], p['unit'])
   "
   ```

   The Pricing API is always `us-east-1` regardless of the resource's actual region — that's
   just where the endpoint lives. Repeat for `t4g.micro`. As of 2026-08-07: `g4dn.xlarge` =
   $0.526/hr, `t4g.micro` = $0.0084/hr on-demand, us-east-2. Full-day compute for the
   3-instance fleet (2× g4dn.xlarge + 1× t4g.micro, running continuously) =
   `2*0.526*24 + 0.0084*24` ≈ **$25.45/day**. For a partial "today," use elapsed hours instead
   of 24. If this roughly matches the script's EC2 column, trust that series for the whole range
   rather than recomputing every day by hand.

4. **Handle "today" (partial day, not yet in Cost Explorer).** If the range includes today, its
   row will be `0` or a rough estimate. Report EC2 for today via the bottom-up formula (elapsed
   hours × hourly rates) and say plainly that S3/Athena/Lambda for today aren't posted yet —
   don't imply the $0 is real. Flag the total as a **lower bound**, not final.

5. **Call out the trend, not just the table.** Athena has historically been the fastest-growing
   and largest line item for this project (~$5/day to ~$350+/day within a week during the
   2026-08 run) — S3 tends to climb alongside it (more scans → more storage/reads). If Athena or
   S3 is accelerating sharply day over day, say so explicitly; that's usually the actionable
   finding, not the raw total.

## Output format

A markdown table, one row per day, columns EC2 / S3 / Athena+Glue / Lambda / Misc / Daily
Total, plus a Total row for the range — which is what `cost_table.py` emits. Note explicitly
which day(s) are partial or CE-lagged. Close with 1-2 sentences on the biggest driver / trend
if costs moved meaningfully day over day.

## Files

- `scripts/cost_table.py` — both CE pulls, the merge, and the markdown table. `--from-json`
  re-renders a saved pull offline.
