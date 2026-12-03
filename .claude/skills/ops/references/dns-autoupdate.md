# DNS auto-update on boot (`cf-dns-update`)

The box has no Elastic IP, so its public IP changes on every stop/start. A systemd oneshot on
the box fixes the Cloudflare A record itself at every boot. Nothing outside the box is involved:
no Lambda, no EventBridge rule, no laptop step.

| Piece | Where |
|---|---|
| Updater | `ops/dns/cf-dns-update.py` → `/usr/local/sbin/cf-dns-update.py` |
| Unit | `ops/dns/cf-dns-update.service` → `/etc/systemd/system/` (enabled, `WantedBy=multi-user.target`) |
| Installer | `ops/dns/install.sh` (idempotent; also runs the updater once) |
| Token | `/etc/letsencrypt/cloudflare.ini` (`dns_cloudflare_api_token=`), the same file certbot uses |

What it does: read the public IPv4 from IMDS (retries for ~2.5 min while networking comes up),
look up the zone, then create / update / leave alone the A record. TTL 60, **not proxied**
(nginx terminates TLS itself). Override with env `DNS_NAME`, `DNS_ZONE`, `DNS_TTL`, `DNS_PROXIED`.
After a stop/start the name is stale for the first seconds of boot, then converges within ~1 min.

## Check it

```bash
ops/ssm-run.sh 'systemctl is-enabled cf-dns-update.service; journalctl -u cf-dns-update.service -n 6 --no-pager -o cat'
dig +short ng.bhnoc.com @1.1.1.1
```

Expected log lines: `created ...`, `updated <old> -> <new>`, or `already -> <ip>, nothing to do`.

## Install on a fresh box

```bash
ops/ssm-run.sh 'bash /opt/nocgentic/app/ops/dns/install.sh'     # after the repo is on the box
```

Needs `/etc/letsencrypt/cloudflare.ini` first (created when issuing the cert,
`../../deploy/references/fresh-instance.md`). Or, before the first deploy, push the two files
with `base64` through `ssm-run.sh` and run the same install steps by hand.

## Token scope

It reuses certbot's token, which therefore needs **Zone → DNS → Edit** on the zone (certbot
already needs it for the TXT record). Do not widen it. Better: replace it with a token scoped
to Zone DNS Edit on that one zone only, and keep it mode 600, root-owned. Never print it; check
it with `curl -H "Authorization: Bearer $TOK" https://api.cloudflare.com/client/v4/user/tokens/verify`
using a shell variable, not a literal.

## Troubleshooting

| Symptom | Cause / fix |
|---|---|
| `ng.bhnoc.com` NXDOMAIN after a start | Service failed. `journalctl -u cf-dns-update`. Run `systemctl restart cf-dns-update`. |
| `HTTP 403` from Cloudflare in the log | Token lacks DNS Edit on the zone, or was rotated/revoked. Fix `cloudflare.ini`. |
| `could not read public IPv4 from IMDS` | Instance has no public IP (subnet setting / ENI). Fix networking; DNS cannot be right without one. |
| Record exists but points at the old IP | Unit not enabled, or a boot-time failure. `systemctl enable --now cf-dns-update`. |
| Wanted a different hostname | Set `Environment=DNS_NAME=...` in a unit drop-in, not by editing the script. |

A soft reboot (`systemctl reboot`, kernel patching) keeps the IP, so the run is a no-op.
Only a real stop/start changes it.
