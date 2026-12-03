#!/usr/bin/env bash
# ssm-run.sh: run a shell script on the NOCgentic box over SSM and print the result.
# No SSH, no key pair, no inbound port. Needs the AWS CLI and python3 locally.
#
#   ops/ssm-run.sh [-p PROFILE] [-r REGION] [-i INSTANCE_ID] [-t SECONDS] 'script'
#   echo 'script' | ops/ssm-run.sh [flags] -
#
# Defaults come from env (these are NOT the AWS CLI's own vars, so nothing leaks into other
# aws calls):  NOCG_AWS_PROFILE  NOCG_AWS_REGION (default us-east-2)  NOCG_INSTANCE_ID
# With no instance id, the box is found by tag Name=nocgentic (running, else stopped).
# Exit code: 0 when the remote script exits 0, 1 otherwise.
set -euo pipefail

PROFILE="${NOCG_AWS_PROFILE:-}"
REGION="${NOCG_AWS_REGION:-us-east-2}"
INSTANCE="${NOCG_INSTANCE_ID:-}"
TIMEOUT=600

while getopts "p:r:i:t:" opt; do
  case "$opt" in
    p) PROFILE=$OPTARG ;;
    r) REGION=$OPTARG ;;
    i) INSTANCE=$OPTARG ;;
    t) TIMEOUT=$OPTARG ;;
    *) sed -n '2,13p' "$0"; exit 2 ;;
  esac
done
shift $((OPTIND - 1))
[ $# -ge 1 ] || { sed -n '2,13p' "$0"; exit 2; }
SCRIPT="$1"; [ "$SCRIPT" = "-" ] && SCRIPT="$(cat)"
[ -n "$PROFILE" ] || { echo "set NOCG_AWS_PROFILE or pass -p PROFILE" >&2; exit 2; }

aws_() { aws --profile "$PROFILE" --region "$REGION" "$@"; }

if [ -z "$INSTANCE" ]; then
  INSTANCE=$(aws_ ec2 describe-instances \
    --filters Name=tag:Name,Values=nocgentic Name=instance-state-name,Values=running,pending \
    --query 'Reservations[].Instances[].InstanceId' --output text)
  [ -n "$INSTANCE" ] && [ "$INSTANCE" = "${INSTANCE%%[[:space:]]*}" ] \
    || { echo "no single running instance tagged Name=nocgentic (got: '${INSTANCE:-none}'); pass -i" >&2; exit 2; }
fi

PARAMS=$(python3 -c 'import json,sys; print(json.dumps({"commands":[sys.argv[1]],"executionTimeout":[sys.argv[2]]}))' "$SCRIPT" "$TIMEOUT")
CID=$(aws_ ssm send-command --instance-ids "$INSTANCE" --document-name AWS-RunShellScript \
  --timeout-seconds "$TIMEOUT" --parameters "$PARAMS" --query Command.CommandId --output text)

STATUS=Pending
for _ in $(seq 1 $((TIMEOUT / 3 + 20))); do
  STATUS=$(aws_ ssm get-command-invocation --command-id "$CID" --instance-id "$INSTANCE" \
    --query Status --output text 2>/dev/null || echo Pending)
  case "$STATUS" in Success|Failed|Cancelled|TimedOut) break ;; esac
  sleep 3
done

echo "[ssm-run] instance=$INSTANCE status=$STATUS" >&2
aws_ ssm get-command-invocation --command-id "$CID" --instance-id "$INSTANCE" \
  --query StandardOutputContent --output text
ERR=$(aws_ ssm get-command-invocation --command-id "$CID" --instance-id "$INSTANCE" \
  --query StandardErrorContent --output text)
[ -z "$ERR" ] || [ "$ERR" = "None" ] || echo "$ERR" >&2
[ "$STATUS" = "Success" ]
