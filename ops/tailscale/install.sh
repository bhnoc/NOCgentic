#!/usr/bin/env bash
# Install Tailscale and the boot-time join on THIS host. Run as root, on the box:
#   TS_CLIENT_ID=<oauth client id> TS_TAG=tag:<tag> sudo -E bash ops/tailscale/install.sh
# The values come from the tenant table in the aperture-aws skill. Needs the instance profile
# that Tailscale trusts (tailscale-outbound-federation); with any other role the join returns 403.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
[ "$(id -u)" -eq 0 ] || { echo "run as root" >&2; exit 1; }
: "${TS_CLIENT_ID:?}" "${TS_TAG:?}"

command -v tailscale >/dev/null || curl -fsSL https://tailscale.com/install.sh | sh
tailscale version | head -1
install -m 750 "$HERE/tailscale-join.sh" /usr/local/sbin/tailscale-join.sh
install -m 644 "$HERE/tailscale-join.service" /etc/systemd/system/tailscale-join.service
printf 'TS_CLIENT_ID=%s\nTS_TAG=%s\n' "$TS_CLIENT_ID" "$TS_TAG" > /etc/default/tailscale-join
chmod 644 /etc/default/tailscale-join
systemctl daemon-reload
systemctl enable --now tailscaled
systemctl enable tailscale-join.service
systemctl restart tailscale-join.service
tailscale status | head -5
