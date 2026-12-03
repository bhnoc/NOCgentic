# TLS certificate

Let's Encrypt via **certbot `dns-cloudflare`** (DNS-01). Renewal config lives at
`/etc/letsencrypt/renewal/<fqdn>.conf` (`ng.bhnoc.com.conf`); the Cloudflare token is at
`/etc/letsencrypt/cloudflare.ini` (also used by `cf-dns-update`, see `dns-autoupdate.md`). nginx
mounts `/etc/letsencrypt` read-only, and each box owns the symlink
`/etc/letsencrypt/live/current -> live/<its-fqdn>`.

**The cert cannot renew while the box is stopped.** If the instance sleeps through the ~60-day
window, the cert expires (it did, by ~5 weeks, before the Europe 2026 turn-up). Check after any
long downtime. DNS-01 needs no A record, so renewal works even before DNS is right.

```bash
# check expiry
ops/ssm-run.sh 'openssl x509 -in /etc/letsencrypt/live/current/fullchain.pem -noout -dates'

# renew (forced is fine when expired or within ~2 weeks) and reload nginx. ~1-3 min.
ops/ssm-run.sh -t 600 '
certbot renew --cert-name ng.bhnoc.com --force-renewal 2>&1 | tail -6
openssl x509 -in /etc/letsencrypt/live/current/fullchain.pem -noout -dates
docker exec app-nginx-1 nginx -t && docker exec app-nginx-1 nginx -s reload && echo reloaded'
```

**Always reload nginx after renewing**, or it keeps serving the cached old cert.
Re-check `notAfter` afterwards; it should be ~90 days out.

## Gotchas

- **"Another instance of Certbot is already running":** a prior run is stuck (a timed-out
  `--dry-run` is the usual cause). Kill it and clear the locks:
  ```bash
  ops/ssm-run.sh '
  pkill certbot || true
  rm -f /etc/letsencrypt/{,.}certbot.lock /var/lib/letsencrypt/.certbot.lock /var/log/letsencrypt/.certbot.lock'
  ```
  (Here `pkill certbot` is safe: it matches only certbot, unlike the `app.py` pattern in
  `../SKILL.md`'s golden rule 4.)
- **Non-interactive `certbot renew` adds a random pre-delay** (up to ~2 min) before doing
  anything. It is not hung. Give `ssm-run.sh` a `-t 600` so it waits.
- **Expired because the box was off:** just `--force-renewal`, then reload nginx.
