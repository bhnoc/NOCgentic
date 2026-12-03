#!/usr/bin/env bash
# Install (or refresh) the boot-time DNS updater on THIS host. Run as root, on the box:
#   sudo bash /opt/nocgentic/app/ops/dns/install.sh
# Needs /etc/letsencrypt/cloudflare.ini (dns_cloudflare_api_token=...) and DNS edit rights
# on the zone. Safe to re-run; it also runs the updater once so the record is right now.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

[ "$(id -u)" -eq 0 ] || { echo "run as root" >&2; exit 1; }
[ -r /etc/letsencrypt/cloudflare.ini ] || { echo "missing /etc/letsencrypt/cloudflare.ini" >&2; exit 1; }

install -m 750 -o root -g root "$HERE/cf-dns-update.py" /usr/local/sbin/cf-dns-update.py
install -m 644 -o root -g root "$HERE/cf-dns-update.service" /etc/systemd/system/cf-dns-update.service
chmod 600 /etc/letsencrypt/cloudflare.ini
systemctl daemon-reload
systemctl enable cf-dns-update.service
systemctl restart cf-dns-update.service
journalctl -u cf-dns-update.service -n 5 --no-pager -o cat
