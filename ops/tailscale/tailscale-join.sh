#!/usr/bin/env bash
# Join the tailnet using the instance's IAM role (no authkey). Idempotent: does nothing
# when already joined. The join does not survive a stop/start, so this runs at every boot.
set -euo pipefail
: "${TS_CLIENT_ID:?set in /etc/default/tailscale-join}"
: "${TS_TAG:?set in /etc/default/tailscale-join}"

if tailscale status >/dev/null 2>&1 && ! tailscale status 2>&1 | grep -q "Logged out"; then
  echo "tailscale-join: already joined"
else
  tailscale up --client-id="${TS_CLIENT_ID}" \
    --audience="api.tailscale.com/${TS_CLIENT_ID}" --advertise-tags="${TS_TAG}"
fi

for _ in $(seq 1 30); do
  getent hosts ai.taileb6e.ts.net >/dev/null 2>&1 && { echo "tailscale-join: Aperture resolves"; exit 0; }
  sleep 2
done
echo "tailscale-join: joined, but ai.taileb6e.ts.net does not resolve (ACL grant missing?)" >&2
exit 1
