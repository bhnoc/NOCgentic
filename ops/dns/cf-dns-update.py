#!/usr/bin/env python3
"""Point an A record at this instance's current public IPv4 (Cloudflare).

Runs on the EC2 host at every boot (cf-dns-update.service). The box has no Elastic IP,
so its public IP changes on every stop/start. Idempotent: no write if already correct.

Token: the certbot dns-cloudflare credentials file (root-only), so no new secret is stored.
"""
import json
import os
import re
import sys
import time
import urllib.error
import urllib.request

NAME = os.environ.get("DNS_NAME", "ng.bhnoc.com")
ZONE = os.environ.get("DNS_ZONE", "bhnoc.com")
CREDS = os.environ.get("CF_CREDS_FILE", "/etc/letsencrypt/cloudflare.ini")
TTL = int(os.environ.get("DNS_TTL", "60"))
PROXIED = os.environ.get("DNS_PROXIED", "false").lower() == "true"
API = "https://api.cloudflare.com/client/v4"
IMDS = "http://169.254.169.254/latest"


def log(msg: str) -> None:
    print(f"cf-dns-update: {msg}", flush=True)


def read_token() -> str:
    with open(CREDS) as fh:
        m = re.search(r"^\s*dns_cloudflare_api_token\s*=\s*(\S+)", fh.read(), re.M)
    if not m:
        sys.exit(f"no dns_cloudflare_api_token in {CREDS}")
    return m.group(1)


def public_ip() -> str:
    last: Exception | None = None
    for _ in range(30):
        try:
            req = urllib.request.Request(
                f"{IMDS}/api/token", method="PUT",
                headers={"X-aws-ec2-metadata-token-ttl-seconds": "60"},
            )
            tok = urllib.request.urlopen(req, timeout=5).read().decode()
            req = urllib.request.Request(
                f"{IMDS}/meta-data/public-ipv4", headers={"X-aws-ec2-metadata-token": tok}
            )
            ip = urllib.request.urlopen(req, timeout=5).read().decode().strip()
            if re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", ip):
                return ip
        except (urllib.error.URLError, OSError) as exc:
            last = exc
        time.sleep(5)
    sys.exit(f"could not read public IPv4 from IMDS: {last}")


def cf(token: str, method: str, path: str, body: dict | None = None) -> dict:
    req = urllib.request.Request(
        f"{API}{path}",
        method=method,
        data=json.dumps(body).encode() if body is not None else None,
        headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
    )
    try:
        data = json.load(urllib.request.urlopen(req, timeout=20))
    except urllib.error.HTTPError as exc:
        sys.exit(f"Cloudflare {method} {path} -> HTTP {exc.code}: {exc.read().decode()[:300]}")
    if not data.get("success"):
        sys.exit(f"Cloudflare {method} {path} failed: {data.get('errors')}")
    return data


def main() -> None:
    token = read_token()
    ip = public_ip()
    zones = cf(token, "GET", f"/zones?name={ZONE}")["result"]
    if not zones:
        sys.exit(f"zone {ZONE} not visible to this token")
    zid = zones[0]["id"]
    recs = cf(token, "GET", f"/zones/{zid}/dns_records?type=A&name={NAME}")["result"]
    body = {"type": "A", "name": NAME, "content": ip, "ttl": TTL, "proxied": PROXIED}
    if not recs:
        cf(token, "POST", f"/zones/{zid}/dns_records", body)
        log(f"created {NAME} -> {ip}")
    elif recs[0]["content"] == ip:
        log(f"{NAME} already -> {ip}, nothing to do")
    else:
        cf(token, "PUT", f"/zones/{zid}/dns_records/{recs[0]['id']}", body)
        log(f"updated {NAME}: {recs[0]['content']} -> {ip}")


if __name__ == "__main__":
    main()
