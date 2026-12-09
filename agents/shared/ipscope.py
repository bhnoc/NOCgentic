"""Canonical IP scope policy for the Black Hat NOC.

Single source of truth for "which addresses may appear in user-facing output".
Every agent imports from here; do NOT re-implement the check locally.

Policy (allowlist, default-deny):
  * In-scope conference subnets  -> shown verbatim (investigation subjects)
  * Publicly routable addresses  -> shown verbatim (threat actors, C2, intel)
  * Everything else private      -> redacted to [OUT-OF-SCOPE-IP]

"Everything else private" deliberately includes loopback, link-local
(169.254.0.0/16 — the EC2 metadata endpoint), CGNAT (100.64/10), and any
10./172.16./192.168. address outside the conference ranges. Those are either
infrastructure detail or someone else's network; neither belongs in the UI.

This replaces five hand-rolled per-agent regexes that shared one octet suffix
across their private-range branches, leaving 10/8 an octet short and leaking the
final octet (10.0.1.63 -> "[INTERNAL-IP].63"). Matching every IPv4 literal and
deciding with `ipaddress` containment makes that class of bug impossible.
"""

from __future__ import annotations

import ipaddress
import os
import re
from typing import Any, Iterable

__all__ = [
    "EXCLUDED_DEST_DOMAINS",
    "IN_SCOPE_NETWORKS",
    "OUT_OF_SCOPE_PLACEHOLDER",
    "excluded_dest_domain_regex",
    "excluded_dest_ips",
    "set_learned_excluded_ips",
    "is_in_scope",
    "is_conference_network",
    "is_restricted",
    "text_touches_excluded_destination",
    "text_touches_restricted",
    "prefix_is_out_of_scope",
    "redact_text",
    "redact_obj",
    "row_in_scope",
    "filter_rows",
]

OUT_OF_SCOPE_PLACEHOLDER = "[OUT-OF-SCOPE-IP]"

# Conference ranges, as supplied by the NOC lead 2026-07-31.
#   * 10.220.30.0/25 is a HALF range (.0-.127), not a /24.
#   * 10.220.73.0/24 is absent by design ("n/a - reusing 72").
#   * 10.220.147 is the last in-scope third octet.
_CONFERENCE_CIDRS: tuple[str, ...] = (
    "10.220.30.0/25",
    *(f"10.220.{third}.0/24" for third in range(31, 73)),
    *(f"10.220.{third}.0/24" for third in range(74, 148)),
    "192.168.128.0/18",
)



def _networks_from_env(raw: str) -> tuple[ipaddress.IPv4Network, ...]:
    """Parse SCOPE_CIDRS: comma or whitespace separated IPv4 CIDRs.

    Fails LOUDLY on anything it cannot parse. A scope list is a security control, so a
    typo must stop the service rather than quietly fall back to another show's ranges
    (which would hide the wrong hosts) or to an empty list (which would hide them all).
    """
    nets = []
    for token in re.split(r"[,\s]+", raw.strip()):
        if not token:
            continue
        try:
            net = ipaddress.ip_network(token, strict=True)
        except ValueError as exc:
            raise ValueError(f"SCOPE_CIDRS has an invalid entry {token!r}: {exc}") from None
        if net.version != 4:
            raise ValueError(f"SCOPE_CIDRS entry {token!r} is not IPv4")
        nets.append(net)
    if not nets:
        raise ValueError("SCOPE_CIDRS is set but contains no networks")
    return tuple(nets)


# SCOPE_CIDRS, when set, REPLACES the built-in list (it does not add to it): the venue's
# address plan is per show, and ranges from the last show that are not this show's are
# exactly what must stay hidden. Unset = the USA 2026 plan above, so existing boxes are
# unchanged. Set it in .env.s3 for each show; compose passes it to every agent.
_ENV_SCOPE = os.environ.get("SCOPE_CIDRS", "").strip()

IN_SCOPE_NETWORKS: tuple[ipaddress.IPv4Network, ...] = (
    _networks_from_env(_ENV_SCOPE)
    if _ENV_SCOPE
    else tuple(ipaddress.ip_network(c) for c in _CONFERENCE_CIDRS)
)

# Any dotted quad. Intentionally broad: candidates are parsed and range-checked
# rather than pattern-trusted, so a sloppy match cannot cause a partial redact.
_IPV4_CANDIDATE = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b")

# IPv6. redact_text() previously only looked for a dotted-quad candidate, so an
# IPv6 literal (e.g. Zeek/Corelight logs carrying a link-local fe80::/10 or ULA
# fc00::/7 address) was never even considered for redaction — the allowlist
# machinery in is_in_scope() already handles IPv6 correctly via `ipaddress`,
# there was just no candidate regex feeding it one. Deliberately broad (same
# "let ipaddress decide, don't pattern-trust" approach as _IPV4_CANDIDATE):
# matches anything hex-and-colon shaped, including a leading "::" or one
# embedded IPv4 tail (::ffff:10.220.30.5); a non-address candidate simply
# fails ip_address() parsing in _sub() below and is left untouched.
_IPV6_CANDIDATE = re.compile(r"\b(?:[0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4}(?::\d{1,3}(?:\.\d{1,3}){3})?\b")

# --- Excluded destinations -------------------------------------------------------------
#
# Black Hat's own sites (registration, badging, surveys) are NOT part of what this platform
# may show. The Corelight decrypt feed logs registration traffic in the clear (URIs carrying
# Stripe payment_intent client secrets, POST bodies carrying passwords/tokens), and a hunt
# query surfaced it to an attendee. Scope here is "who the attendee is talking TO": any row
# that touches one of these destinations is dropped, whichever column it sits in and
# whichever direction.
#
# The durable identity is the NAME. The server's address changes every show (public IP in
# Las Vegas, Singapore, London; a private on-site address once the server is brought in),
# so no address is hard-coded. Addresses come from two places:
#   * learned: athena_client resolves the excluded names from the DNS logs and feeds the
#     addresses that ONLY excluded names resolved to into set_learned_excluded_ips()
#     (shared CDN addresses that also serve other sites are never learned);
#   * EXCLUDED_DEST_IPS: an operator pin, for a server the DNS logs cannot show.
# Env vars ADD to the built-in domains (never replace): a typo must not be able to
# un-exclude a site. Values are comma/whitespace separated; a domain covers its subdomains.
_BUILTIN_EXCLUDED_DEST_DOMAINS: tuple[str, ...] = (
    "blackhat.com",
    "informafestivals.com",
    "informafestivals.printercloud5.com",
    "informafestivals.orthebe.com",
    "informafestivals.qualtrics.com",
    "avolio.tech",
    "bhnoc.com",  # the NOC's own infrastructure (Aperture gateway, this app)
)
_DOMAIN_LABEL = re.compile(r"^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$")


def _excluded_ips_from_env(raw: str) -> frozenset[str]:
    out: set[str] = set()
    for token in re.split(r"[,\s]+", raw.strip()):
        if not token:
            continue
        try:
            out.add(str(ipaddress.ip_address(token)))
        except ValueError:
            raise ValueError(f"EXCLUDED_DEST_IPS has an invalid entry {token!r}") from None
    return frozenset(out)


def _excluded_domains_from_env(raw: str) -> tuple[str, ...]:
    out = list(_BUILTIN_EXCLUDED_DEST_DOMAINS)
    for token in re.split(r"[,\s]+", raw.strip().lower()):
        token = token.removeprefix("*.").strip(".")
        if not token:
            continue
        labels = token.split(".")
        if len(labels) < 2 or not all(_DOMAIN_LABEL.match(label) for label in labels):
            raise ValueError(f"EXCLUDED_DEST_DOMAINS has an invalid entry {token!r}")
        if token not in out:
            out.append(token)
    return tuple(out)


_PINNED_EXCLUDED_IPS: frozenset[str] = _excluded_ips_from_env(os.environ.get("EXCLUDED_DEST_IPS", ""))
EXCLUDED_DEST_DOMAINS: tuple[str, ...] = _excluded_domains_from_env(
    os.environ.get("EXCLUDED_DEST_DOMAINS", "")
)
_learned_excluded_ips: frozenset[str] = frozenset()


def set_learned_excluded_ips(ips: Iterable[str]) -> None:
    """Replace the set of addresses learned (from DNS) to belong only to excluded names."""
    global _learned_excluded_ips
    _learned_excluded_ips = frozenset(str(ipaddress.ip_address(ip)) for ip in ips)


def excluded_dest_ips() -> frozenset[str]:
    """Every address currently excluded: operator pins plus the DNS-learned set."""
    return _PINNED_EXCLUDED_IPS | _learned_excluded_ips


# The name itself or any subdomain, anywhere in free text. The lookbehind stops
# "notblackhat.com" matching; the lookahead lets ":443", "/path" and a trailing "." follow.
_EXCLUDED_DOMAIN_RE = re.compile(
    r"(?<![A-Za-z0-9-])(?:[A-Za-z0-9-]+\.)*(?:"
    + "|".join(re.escape(d) for d in EXCLUDED_DEST_DOMAINS)
    + r")(?![A-Za-z0-9-])",
    re.IGNORECASE,
)


def excluded_dest_domain_regex() -> str:
    """Regex (Java/Trino-safe) matching a hostname equal to, or under, an excluded domain.

    Anchored for a whole host value, optionally with ":port" and a trailing dot — the shape
    of http.host / ssl.server_name / dns.query — for use inside SQL regexp_like().
    """
    alternation = "|".join(re.escape(d) for d in EXCLUDED_DEST_DOMAINS)
    return rf"(^|\.)({alternation})\.?(:[0-9]+)?$"


def text_touches_excluded_destination(text: str) -> bool:
    """True if free text names an excluded destination IP or hostname."""
    if not isinstance(text, str) or "." not in text:
        return False
    if _EXCLUDED_DOMAIN_RE.search(text):
        return True
    excluded = excluded_dest_ips()
    if not excluded:
        return False
    for candidate in _IPV4_CANDIDATE.findall(text):
        normalized = _normalize_ipv4_leading_zeros(candidate) or candidate
        if normalized in excluded:
            return True
    return False


def is_in_scope(value: str) -> bool:
    """True if this address may be shown to users.

    Unparseable input returns False: if we cannot prove an address is safe to
    display, we do not display it.
    """
    try:
        addr = ipaddress.ip_address(value.strip())
    except (ValueError, AttributeError):
        return False
    if any(addr in net for net in IN_SCOPE_NETWORKS):
        return True
    # is_global is precisely "publicly routable" — excludes private, loopback,
    # link-local and CGNAT without enumerating them.
    return bool(addr.is_global)


def is_conference_network(value: str) -> bool:
    """True only if this address is inside one of the conference subnets.

    Distinct from is_in_scope(): that function also passes public internet
    addresses because "safe to display" and "is one of our monitored ranges"
    are different questions. This one answers the narrower question the alert
    feed's scope filter needs — is the venue itself on one side of this event.
    """
    try:
        addr = ipaddress.ip_address(value.strip())
    except (ValueError, AttributeError):
        return False
    return any(addr in net for net in IN_SCOPE_NETWORKS)


def is_restricted(value: str) -> bool:
    """True if this is an INTERNAL address that is not one of this show's in-scope ranges.

    "Restricted" used to be a second, hand-kept list of USA subnets (10.220.12-15, 150, 152-154,
    199), which was wrong for every other show and could only ever name what someone remembered
    to list. It is now the complement of the allowlist: whatever is private, loopback, link-local
    or CGNAT and is not in SCOPE_CIDRS. One list to keep per show, and a range nobody thought of
    is restricted by default instead of open by default.

    Public addresses are never restricted (threat actors, C2, intel), and neither is the
    unspecified address (Zeek's placeholder for an unset endpoint).
    """
    try:
        addr = ipaddress.ip_address(value.strip())
    except (ValueError, AttributeError):
        return False
    if addr.is_unspecified or addr.is_multicast:
        return False
    if any(addr in net for net in IN_SCOPE_NETWORKS):
        return False
    return not addr.is_global


def text_touches_restricted(text: str) -> bool:
    """True if free text names any restricted IPv4 address (leading zeros normalised)."""
    for m in _IPV4_CANDIDATE.finditer(text or ""):
        cand = m.group(0)
        try:
            ipaddress.ip_address(cand)
        except ValueError:
            cand = _normalize_ipv4_leading_zeros(cand)
            if cand is None:
                continue
        if is_restricted(cand):
            return True
    return False


def prefix_is_out_of_scope(prefix: str) -> bool:
    """True if NO address under this partial dotted prefix is in scope.

    Exists because a SQL predicate can target a subnet without ever writing a
    full dotted quad: `id_orig_h LIKE '192.168.1.%'` or `regexp_like(h, '^10\\.0\\.')`
    reaches out-of-scope hosts while a literal-only check sees nothing to reject.
    A prefix is blocked only when the ENTIRE block it covers is out of scope, so
    in-scope prefixes ("10.220.40") and public ones ("45.83.193") stay queryable.
    """
    parts = prefix.split(".")
    if not (2 <= len(parts) <= 3):
        return False
    if not all(p.isdigit() and 0 <= int(p) <= 255 for p in parts):
        return False
    padded = parts + ["0"] * (4 - len(parts))
    try:
        block = ipaddress.ip_network(".".join(padded) + f"/{8 * len(parts)}", strict=False)
    except ValueError:
        return False
    if any(block.overlaps(net) for net in IN_SCOPE_NETWORKS):
        return False
    # Public prefixes are threat-actor space and stay allowed.
    return not block[0].is_global


_IPV4_OCTET_RE = re.compile(r"^\d{1,3}$")


def _normalize_ipv4_leading_zeros(candidate: str) -> str | None:
    """"010.220.012.005" -> "10.220.12.5", or None if not IPv4-shaped.

    ipaddress.ip_address() rejects leading zeros outright (Python 3.9.5+
    treats them as octal-ambiguous), so a dotted quad written with them fell
    through _sub_candidate's except-ValueError branch as "not a real address"
    and displayed verbatim — including one inside a restricted subnet. This
    strips the ambiguity ourselves (always base-10, never octal) so the
    address gets range-checked instead of waved through.
    """
    parts = candidate.split(".")
    if len(parts) != 4 or not all(_IPV4_OCTET_RE.match(p) for p in parts):
        return None
    try:
        octets = [int(p) for p in parts]
    except ValueError:
        return None
    if any(o > 255 for o in octets):
        return None
    return ".".join(str(o) for o in octets)


def _sub_candidate(match: re.Match[str]) -> str:
    candidate = match.group(0)
    try:
        ipaddress.ip_address(candidate)
    except ValueError:
        normalized = _normalize_ipv4_leading_zeros(candidate)
        if normalized is None:
            # Not a real address (e.g. a version string like 1.2.3.400, or a
            # timestamp the IPv6 candidate regex also matches) — leave it.
            return candidate
        return candidate if is_in_scope(normalized) else OUT_OF_SCOPE_PLACEHOLDER
    return candidate if is_in_scope(candidate) else OUT_OF_SCOPE_PLACEHOLDER


def redact_text(text: str) -> str:
    """Replace every out-of-scope IPv4 or IPv6 literal in free text."""
    if not isinstance(text, str) or not text:
        return text
    text = _IPV4_CANDIDATE.sub(_sub_candidate, text)
    text = _IPV6_CANDIDATE.sub(_sub_candidate, text)
    return text


def redact_obj(obj: Any) -> Any:
    """Recursively redact out-of-scope IPs in any JSON-compatible structure."""
    if isinstance(obj, str):
        return redact_text(obj)
    if isinstance(obj, dict):
        return {k: redact_obj(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [redact_obj(v) for v in obj]
    if isinstance(obj, tuple):
        return tuple(redact_obj(v) for v in obj)
    return obj


def row_in_scope(row: dict[str, Any]) -> bool:
    """True if no value on this row contains an out-of-scope address or an excluded destination.

    Scans EVERY value rather than a list of known address column names. A
    name-based allowlist is trivially defeated by aliasing — this repo really
    does `SELECT id_orig_h as ip` (agents/alert-triage/main.py) — and it misses
    addresses embedded in free text (a DNS `answers` column, an alert detail).
    Scanning values needs no maintenance when a query adds a column or alias.

    Both directions must qualify: a flow from an out-of-scope private host is
    not ours to show even when the peer is a legitimate public address.

    Checks IPv6 candidates as well as IPv4: this previously only ran
    _IPV4_CANDIDATE, so an out-of-scope IPv6 literal (link-local, ULA, or an
    IPv6-mapped IPv4 tail like ::ffff:10.220.12.1) in a returned row passed
    through unfiltered even though redact_text()/is_in_scope() already handle
    IPv6 correctly — there was just no candidate regex feeding this function
    one, same shape gap _IPV6_CANDIDATE was added for redact_text.

    An excluded destination (see EXCLUDED_DEST_*) on any value drops the row too.
    """
    for value in row.values():
        if not isinstance(value, str) or not value:
            continue
        if text_touches_excluded_destination(value):
            return False
        for candidate in (*_IPV4_CANDIDATE.findall(value), *_IPV6_CANDIDATE.findall(value)):
            try:
                ipaddress.ip_address(candidate)
            except ValueError:
                continue  # not a real address; not ours to judge
            if not is_in_scope(candidate):
                return False
    return True


def filter_rows(rows: Iterable[dict[str, Any]]) -> list[dict[str, Any]]:
    """Drop rows touching an out-of-scope address (egress row-level filter)."""
    return [r for r in rows if row_in_scope(r)]
