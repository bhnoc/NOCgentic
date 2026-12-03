# Per-show re-point: `EVENT_EDITION` and the Athena database

Every show needs two things changed in `/opt/nocgentic/app/.env.s3`, and both are silent when
forgotten (the app starts fine and answers from last show's data or label). Check them on
**every** turn-up (`../../ops/references/show-turnup.md` step 4).

## 1. Event label

`EVENT_EDITION` drives the UI tagline, the header subtitle and all agent system prompts, composed
in code as `Black Hat {EVENT_EDITION}` (`agents/shared/event.py`, `/api/v1/config`).

- **Nation + year ONLY**, e.g. `Europe 2026`. The `Black Hat` prefix is added in code; putting it
  in the var yields "Black Hat Black Hat Europe 2026".
- Compose defaults to the original show when the var is absent, so a missing var is a stale label.
- **Display only.** Never tie S3 prefixes, IAM names or Athena config to it.

## 2. Athena database, workgroup and trace prefix

Each show has its own Glue database, Athena workgroup and S3 log prefix, created by that show's
refresh Lambda (`lambda/`, deployed by `lambda/deploy.sh`). The names follow a pattern; **read
the real ones from AWS, do not guess**:

```bash
P=$NOCG_AWS_PROFILE; R=us-east-2
aws athena list-work-groups --profile $P --region $R --query 'WorkGroups[].Name' --output text
aws glue get-databases     --profile $P --region $R --query 'DatabaseList[].Name' --output text
aws lambda list-functions  --profile $P --region $R --query 'Functions[?contains(FunctionName,`athena-refresh`)].FunctionName' --output text
# a show's Lambda config names its DB, workgroup and S3 prefix (values only, no secrets):
aws lambda get-function-configuration --profile $P --region $R --function-name <show>-athena-refresh \
  --query 'Environment.Variables' --output json
```

Pattern seen so far: workgroup `blackhatnoc-<show>`, database `blackhatnoc_<show>_glue`, S3 prefix
`corelight/<show>` in the shared bucket. The Lambda's hourly EventBridge rule must be `ENABLED`
for the show you are running (previous shows' rules are disabled).

## 3. Apply

```bash
ops/ssm-run.sh '
cd /opt/nocgentic/app
cp -p .env.s3 .env.s3.bak                      # holds secrets: back up before editing
sed -i "s/^EVENT_EDITION=.*/EVENT_EDITION=Europe 2026/" .env.s3
sed -i "s/^ATHENA_DATABASE=.*/ATHENA_DATABASE=<glue db>/" .env.s3
sed -i "s/^ATHENA_WORKGROUP=.*/ATHENA_WORKGROUP=<workgroup>/" .env.s3
grep -E "^(EVENT_EDITION|ATHENA_[A-Z_]*|TRACE_S3_PREFIX)=" .env.s3      # confirm; never cat the whole file
docker compose -f docker-compose.agents.yml --env-file .env.s3 up -d --force-recreate \
  web-server orchestrator alert-triage athena-hunter thousandeyes-analyst
sleep 20
docker exec app-web-server-1 printenv EVENT_EDITION
curl -sk https://127.0.0.1/api/v1/config -H "Host: ng.bhnoc.com"'      # expect {"eventLabel":"Black Hat Europe 2026"}
```

Notes:
- **Read compose's output.** `Recreated`/`Started` = the value is live; `Running` = no change
  was seen. `--force-recreate` guarantees it. Confirm with `docker exec ... printenv`, not compose.
- The athena-hunter rewrites the model's baked-in database prefix to `ATHENA_DATABASE`, so the
  database name change needs no code change.
- `.env.s3` is mode 600 and not in git. **Never print the whole file**: it holds LLM keys and
  injected AWS creds. grep single keys.
- Then run one real chat query (`../../ops/references/smoke-tests.md`) that touches Athena. If
  it returns zero rows before the show's data exists, that is expected, not a fault.
