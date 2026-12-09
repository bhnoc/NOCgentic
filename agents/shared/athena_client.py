"""
athena_client.py — Async Athena query client for Corelight/Zeek data.

Queries pre-optimized Parquet tables in AWS Athena with full OTel tracing.

Database: blackhatnoc_glue
Workgroup: blackhatnoc-usa2026
Region: us-east-2

Environment variables:
    ATHENA_DATABASE   — default: blackhatnoc_glue
    ATHENA_WORKGROUP  — default: blackhatnoc-usa2026
    ATHENA_REGION     — default: us-east-2
"""

from __future__ import annotations

import asyncio
import ipaddress
import logging
import os
import re
import time
from collections import OrderedDict
from datetime import datetime, timedelta, timezone, tzinfo
from typing import Any
from zoneinfo import ZoneInfo

import boto3

import credscrub
import ipscope

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

ATHENA_DATABASE: str = os.getenv("ATHENA_DATABASE", "blackhatnoc_glue")
ATHENA_WORKGROUP: str = os.getenv("ATHENA_WORKGROUP", "blackhatnoc-usa2026")
ATHENA_REGION: str = os.getenv("ATHENA_REGION", os.getenv("S3_REGION", "us-east-2"))

# Max rows accumulated by _fetch_results before we stop paginating. Hitting this
# cap silently truncates the result set, so we log a WARNING when it triggers.
MAX_RESULT_ROWS: int = 500

# ---------------------------------------------------------------------------
# Result cache
# ---------------------------------------------------------------------------
#
# Keyed on the SANITIZED SQL string (sanitize_sql() runs before any cache
# lookup — never cache/serve on raw LLM output, or a query that would now be
# rejected by the allowlist/scope check could be served from a prior hit).
#
# TTL default 300s (5 min): Athena partitions are daily (dt='YYYY-MM-DD'), so
# TTL has no relationship to partition boundaries — it exists purely to bound
# staleness of a live security feed. The alerts table / demo seed refreshes on
# a multi-minute cadence, so 5 minutes is short enough that a real new alert
# shows up promptly, while long enough that the common demo-booth pattern
# ("ask the same question a couple of times in a row") reliably hits cache.
# Override with ATHENA_CACHE_TTL_SECONDS for a live show where freshness
# matters more than cache hit rate.
#
# Cached hits sleep ~1.5s (ATHENA_CACHE_HIT_DELAY_SECONDS) via asyncio.sleep
# (non-blocking) before returning, so a demo answer doesn't look suspiciously
# instant, without stalling the event loop for other concurrent requests.
_CACHE_ENABLED: bool = os.getenv("ATHENA_CACHE_ENABLED", "true").strip().lower() not in (
    "false", "0", "no", "off",
)
_CACHE_TTL_SECONDS: float = float(os.getenv("ATHENA_CACHE_TTL_SECONDS", "300"))
_CACHE_MAX_ENTRIES: int = int(os.getenv("ATHENA_CACHE_MAX_ENTRIES", "200"))
_CACHE_HIT_DELAY_SECONDS: float = float(os.getenv("ATHENA_CACHE_HIT_DELAY_SECONDS", "0.0"))

# sql -> (expires_at_monotonic, rows, metadata). OrderedDict gives us cheap
# oldest-first eviction (popitem(last=False)) once we exceed the size bound.
_query_cache: "OrderedDict[str, tuple[float, list[dict[str, str]], dict[str, Any]]]" = OrderedDict()
# Guards all cache reads/writes. execute_query awaits network I/O between the
# cache-miss check and the cache-put, so without this two concurrent identical
# queries could both miss, both hit Athena (fine, just wasteful), and then
# race on OrderedDict mutation (not fine — dict corruption under concurrent
# asyncio tasks is possible once awaits interleave mutation). A plain
# asyncio.Lock (not threading.Lock) is correct here: everything in this
# module runs on the single event loop; boto3 calls are pushed to worker
# threads via asyncio.to_thread but the cache itself is only ever touched
# from event-loop code.
_cache_lock = asyncio.Lock()


def _cache_get(key: str) -> tuple[list[dict[str, str]], dict[str, Any]] | None:
    """Return (rows, metadata) for a live cache entry, or None on miss/expiry."""
    entry = _query_cache.get(key)
    if entry is None:
        return None
    expires_at, rows, metadata = entry
    if time.monotonic() >= expires_at:
        _query_cache.pop(key, None)
        return None
    return rows, metadata


def _cache_put(key: str, rows: list[dict[str, str]], metadata: dict[str, Any]) -> None:
    """Insert/refresh a cache entry, evicting the oldest entry past the size bound."""
    _query_cache[key] = (time.monotonic() + _CACHE_TTL_SECONDS, rows, metadata)
    _query_cache.move_to_end(key)
    while len(_query_cache) > _CACHE_MAX_ENTRIES:
        _query_cache.popitem(last=False)

def _get_athena():
    """Return a fresh boto3 Athena client on every call.

    We intentionally do NOT cache the client. A cached client holds its
    originally resolved credentials; when the EC2 instance role rotates
    (every ~6 hours via IMDS) the cached client continues using stale
    creds and starts throwing "expired token" errors. boto3 Session and
    client construction is cheap (<1 ms), so per-call creation is safe
    and ensures the credential resolver re-runs and picks up fresh IMDS
    creds. Internal boto3 caching still dedupes per-session credential
    fetches from IMDS so we don't hammer the metadata service.
    """
    session_kwargs: dict[str, str] = {}
    profile = os.getenv("AWS_PROFILE")
    if profile:
        session_kwargs["profile_name"] = profile
    session = boto3.Session(region_name=ATHENA_REGION, **session_kwargs)
    return session.client("athena")


# ---------------------------------------------------------------------------
# SQL safety
# ---------------------------------------------------------------------------

_RE_DANGEROUS = re.compile(
    r"\b(DROP|DELETE|INSERT|UPDATE|ALTER|CREATE|TRUNCATE|MERGE)\b",
    re.IGNORECASE,
)

# UNION is rejected outright: the athena-hunter's generated query patterns
# (single SELECT ... FROM <table> WHERE ... GROUP BY ... ORDER BY ... LIMIT,
# optionally with JOINs/subqueries/CTEs) never legitimately need UNION, so any
# UNION here is almost certainly UNION-based injection stitching a second SELECT.
_RE_UNION = re.compile(r"\bUNION\b", re.IGNORECASE)

# SQL comment sequences used to truncate/neutralize the rest of a query.
_RE_COMMENT = re.compile(r"(--|/\*|\*/|#)")

# Dotted quads appearing anywhere in a statement, for the scope check below.
_RE_IP_LITERAL = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b")

# Partial dotted prefixes (2-3 octets), optionally regex-escaped, as used in
# LIKE/regexp_like subnet predicates. Matched only when followed by a separator
# or wildcard so a full quad's leading octets don't re-trigger here.
_RE_IP_PREFIX = re.compile(
    r"\b(\d{1,3}(?:\\?\.\d{1,3}){1,2})\\?\.(?=[%_*']|$)"
)

# \xHH hex escapes, as accepted inside a regexp_like() pattern string by Trino's
# Java regex engine. A live PoC wrote the restricted-range dot as \x2e
# (`regexp_like(id_orig_h, '^10\x2e220\x2e12\x2e')`), which the literal/prefix
# scans above never saw because they look for an actual "." character in the SQL
# text. Decoding these BEFORE those scans run closes that specific bypass
# without touching the scans themselves.
_RE_HEX_ESCAPE = re.compile(r"\\x([0-9a-fA-F]{2})")


def _decode_hex_escapes(sql: str) -> str:
    """Expand \\xHH escapes so an obfuscated IP literal/prefix is scannable."""
    return _RE_HEX_ESCAPE.sub(lambda m: chr(int(m.group(1), 16)), sql)

# athena-hunter's whole purpose is broad NL->SQL hunting across the Zeek/Corelight
# tables in ATHENA_DATABASE, so this deliberately does NOT allowlist individual
# table names the way deter's safe_pool.py does — that would fight the agent's own
# design. What it must never reach is the Glue/Athena CATALOG itself:
# information_schema (and its aliases across engines) enumerates every table and
# database this execution role can see, which is a reconnaissance primitive no
# legitimate hunt query needs. Matches a bare reference or one qualified by any
# database, so `information_schema.tables` and `some_db.information_schema.columns`
# are both caught.
_RE_SYSTEM_CATALOG = re.compile(
    r"(?i)\b(?:[a-z_][a-z0-9_]*\.)*"
    r"(?:information_schema|pg_catalog|sys)\b"
)

# A FROM/JOIN qualified by a database name other than the one this client is
# configured for. Athena queries run inside QueryExecutionContext={"Database":
# ATHENA_DATABASE}; a query that names a different database explicitly steps
# outside that context and can reach data this agent was never scoped to (a
# different Glue database in the same AWS account). Bare/self-database
# references are unaffected.
_RE_CROSS_DATABASE_REF = re.compile(
    r"(?i)\b(from|join)\s+([a-z_][a-z0-9_]*)\.[a-z_][a-z0-9_]*\b"
)


def sanitize_sql(sql: str) -> str:
    """Validate and strip dangerous SQL — only allow a single SELECT query.

    Defense-in-depth (the LLM sits in front of this, but do not rely on it):
      * DDL/DML keyword blocklist (DROP/DELETE/INSERT/... — unchanged).
      * Reject multiple statements: at most one optional trailing semicolon.
      * Reject UNION / UNION ALL (see _RE_UNION above).
      * Reject SQL comment sequences (--, /*, */, #) used to truncate queries.
    Raises ValueError on any rejection; returns the cleaned SELECT on success.
    All checks are case-insensitive and operate on the whole statement so inline
    whitespace/comment obfuscation cannot slip a keyword past a prefix check.
    """
    sql = sql.strip()

    # Allow exactly one optional trailing semicolon; anything after it (or an
    # interior semicolon) means a second stacked statement -> reject.
    if sql.endswith(";"):
        sql = sql[:-1].rstrip()
    if ";" in sql:
        raise ValueError(f"Multiple SQL statements not allowed: {sql[:200]}")

    if _RE_COMMENT.search(sql):
        raise ValueError(f"SQL comment sequence not allowed: {sql[:200]}")
    if _RE_UNION.search(sql):
        raise ValueError(f"UNION not allowed: {sql[:200]}")
    if _RE_DANGEROUS.search(sql):
        raise ValueError(f"Dangerous SQL detected: {sql[:200]}")
    if not sql.upper().startswith("SELECT"):
        raise ValueError(f"Only SELECT queries allowed, got: {sql[:100]}")

    # System-catalog reconnaissance (information_schema et al) is blocked
    # outright: it isn't a Zeek/Corelight table an analyst would ever hunt in,
    # only a way to enumerate what else this execution role can see.
    if _RE_SYSTEM_CATALOG.search(sql):
        raise ValueError(f"System catalog access not allowed: {sql[:200]}")

    # A query naming a database other than the one this client is scoped to
    # steps outside QueryExecutionContext and can reach an unrelated Glue
    # database in the same account. `db.tbl` is only fine when `db` IS this
    # client's own database (a query the model wrote redundantly, per
    # athena-hunter's _RE_DB_QUALIFIER comment above it).
    for _keyword, db in _RE_CROSS_DATABASE_REF.findall(sql):
        if db.lower() != ATHENA_DATABASE.lower():
            raise ValueError(f"Cross-database reference not allowed: {db}")

    # Scope enforcement, in code and after the LLM. The SQL-generation prompt
    # asks the model to stay in scope, but a prompt is a suggestion; this is the
    # control. Any IP literal in the statement must be in scope, so a query for
    # an out-of-scope host cannot execute even if the model is talked into
    # writing one.
    #
    # Scanned on the hex-decoded copy, not the raw sql, so a restricted subnet
    # written as \x2e-escaped octets inside a regexp_like() pattern is caught —
    # see _decode_hex_escapes above.
    scan_sql = _decode_hex_escapes(sql)
    for literal in _RE_IP_LITERAL.findall(scan_sql):
        # Only judge things that are actually addresses. A dotted-numeric token
        # like a version string ("1.2.3.400") matches the candidate pattern but
        # is not an IP, and rejecting it would break legitimate queries.
        try:
            ipaddress.ip_address(literal)
        except ValueError:
            continue
        # '::' and '0.0.0.0' are the IPv6/IPv4 unspecified-address placeholders
        # Zeek emits for an unset/unknown endpoint (failed connections, some
        # ICMP/UDP edge cases) — never a real host, so they carry no scope risk
        # either named directly or (the common case) EXCLUDED via NOT IN to keep
        # them out of host-ranking results. A live bug rejected the entire query
        # whenever the model wrote NOT IN ('::', '0.0.0.0') to filter them out,
        # because this scope check does not distinguish "referencing an
        # out-of-scope host" from "excluding a non-host placeholder."
        if literal in ("::", "0.0.0.0"):
            continue
        if not ipscope.is_in_scope(literal):
            raise ValueError(f"Out-of-scope IP in query: {literal}")

    # Partial prefixes too: LIKE '192.168.1.%' and regexp_like(h, '^10\.0\.')
    # target an out-of-scope subnet without containing a full dotted quad.
    for prefix in _RE_IP_PREFIX.findall(scan_sql):
        if ipscope.prefix_is_out_of_scope(prefix.replace("\\", "")):
            raise ValueError(f"Out-of-scope IP prefix in query: {prefix}")
    return sql


# ---------------------------------------------------------------------------
# Excluded destinations (Black Hat's own sites) — enforced inside the query
# ---------------------------------------------------------------------------
#
# ipscope.row_in_scope() drops rows that SHOW an excluded destination, but a hunt such as
# `SELECT uri, post_body FROM http WHERE uri LIKE '%secret%'` returns the leaked payload
# without selecting the host or address, so the row filter never sees it. The only control
# that holds is stopping those rows inside Athena: every FROM/JOIN of a table that names a
# destination is wrapped in a filtering subquery before the statement is sent.
#
# Columns per table: ("ip", col) is compared against ipscope.EXCLUDED_DEST_IPS, ("host", col)
# is matched against the excluded domains (name or any subdomain, optional :port).
# Tables not listed here (or reached some way not covered) are still caught by the row
# filter on whatever they return.
_EXCLUDED_DEST_COLUMNS: dict[str, tuple[tuple[str, str], ...]] = {
    "conn": (("ip", "id_resp_h"),),
    "conn_long": (("ip", "id_resp_h"),),
    "suricata_corelight": (("ip", "id_resp_h"),),
    "files": (("ip", "id_resp_h"),),
    "notice": (("ip", "id_resp_h"), ("ip", "dst")),
    "http": (("ip", "id_resp_h"), ("host", "host")),
    "http2": (("ip", "id_resp_h"), ("host", "host")),
    "ssl": (("ip", "id_resp_h"), ("host", "server_name")),
    "dns": (("host", "query"),),
    "alerts": (("ip", "resp_h"),),
    "uid_lookup": (("ip", "resp_h"),),
}
_TABLE_ALT = "|".join(sorted(_EXCLUDED_DEST_COLUMNS, key=len, reverse=True))
_SQL_ALIAS_STOP = (
    "where|group|order|limit|join|left|right|inner|outer|full|cross|on|using|union|having"
    "|window|offset|fetch|natural|lateral|tablesample"
)
# FROM/JOIN <table> [AS] [alias]; tolerates a own-database qualifier and "quoted" names.
_RE_DEST_TABLE_REF = re.compile(
    r'(?i)\b(?P<kw>from|join)(?P<ws>\s+)(?:"?[a-z_][a-z0-9_]*"?\.)?"?(?P<table>' + _TABLE_ALT + r')"?'
    r"(?![\w.(\"])"
    r"(?:\s+(?:as\s+)?(?!(?:" + _SQL_ALIAS_STOP + r")\b)(?P<alias>[a-z_][a-z0-9_]*))?"
)
# `FROM a, http` — an implicit join the FROM/JOIN pattern cannot wrap.
_RE_DEST_TABLE_COMMA = re.compile(
    r'(?i),\s*(?:"?[a-z_][a-z0-9_]*"?\.)?"?(?:' + _TABLE_ALT + r')"?(?![\w.(\'"])'
)


def _excluded_dest_predicate(table: str) -> str:
    ips = ", ".join(f"'{ip}'" for ip in sorted(ipscope.excluded_dest_ips()))
    regex = ipscope.excluded_dest_domain_regex()
    parts = []
    for kind, col in _EXCLUDED_DEST_COLUMNS[table]:
        if kind == "host":
            parts.append(f"NOT REGEXP_LIKE(LOWER(COALESCE({col}, '')), '{regex}')")
        elif ips:
            parts.append(f"COALESCE({col}, '') NOT IN ({ips})")
    return " AND ".join(parts)


def exclude_destinations(sql: str) -> str:
    """Wrap every excluded-destination-bearing table in the statement in a filtering subquery.

    Call on SQL that already passed sanitize_sql(). Not idempotent: apply exactly once, at the
    point the statement is sent to Athena.
    """
    if _RE_DEST_TABLE_COMMA.search(sql):
        raise ValueError(f"Comma joins are not supported: {sql[:200]}")

    def _wrap(m: re.Match[str]) -> str:
        table = m.group("table").lower()
        alias = m.group("alias") or table
        return (
            f"{m.group('kw')}{m.group('ws')}"
            f"(SELECT * FROM {table} WHERE {_excluded_dest_predicate(table)}) AS {alias}"
        )

    return _RE_DEST_TABLE_REF.sub(_wrap, sql)


# Addresses of the excluded sites change every show (public IP, then a private on-site
# address once the server is brought in), so they are learned from the DNS logs rather than
# configured: an address qualifies when it appeared in a DNS answer for an excluded name AND
# no other name resolved to it in the window. The second condition keeps shared CDN
# addresses (e.g. the Cloudflare fronts of www.blackhat.com) from hiding unrelated sites;
# traffic to those is still excluded by name wherever a host/SNI/query column exists.
_LEARN_TTL_SECONDS: float = float(os.getenv("EXCLUDED_DEST_LEARN_TTL_SECONDS", "600"))
_LEARN_HOURS = 24
_LEARN_MAX_IPS = 500
_learn_lock = asyncio.Lock()
_learn_next_at: float = 0.0


def _learn_sql() -> str:
    rx = ipscope.excluded_dest_domain_regex()
    return (
        "SELECT ip FROM ("
        " SELECT LOWER(d.query) AS q, t.ip AS ip"
        " FROM dns d CROSS JOIN UNNEST(SPLIT(d.answers, ',')) AS t(ip)"
        f" WHERE {date_filter(_LEARN_HOURS)} AND d.answers IS NOT NULL"
        ") WHERE REGEXP_LIKE(ip, '^[0-9a-f:.]+$')"
        " GROUP BY ip"
        f" HAVING COUNT_IF(REGEXP_LIKE(q, '{rx}')) > 0"
        f" AND COUNT_IF(NOT REGEXP_LIKE(q, '{rx}')) = 0"
        f" LIMIT {_LEARN_MAX_IPS}"
    )


async def _refresh_learned_destinations() -> None:
    """Refresh ipscope's learned excluded addresses at most once per TTL (per process).

    A failed refresh keeps the previous set and retries in a minute; the by-name exclusions
    do not depend on it, so a learner outage degrades rather than breaks queries.
    """
    global _learn_next_at
    if time.monotonic() < _learn_next_at:
        return
    async with _learn_lock:
        if time.monotonic() < _learn_next_at:
            return
        try:
            rows, _ = await execute_query(_learn_sql(), timeout=60, _trusted=True)
            ipscope.set_learned_excluded_ips(r["ip"] for r in rows if r.get("ip"))
            _learn_next_at = time.monotonic() + _LEARN_TTL_SECONDS
        except Exception as exc:  # noqa: BLE001 — never block a user query on the learner
            logger.warning("Excluded-destination learner failed: %s", exc)
            _learn_next_at = time.monotonic() + 60


def sanitize_value(val: str) -> str:
    """Escape a value for use in an EQUALITY SQL string literal (prevent injection).

    NOTE: this deliberately does NOT escape the LIKE metacharacters % and _.
    For equality (`col = '...'`) they are ordinary characters and escaping them
    would break legit matches. For values interpolated into a LIKE pattern use
    sanitize_like_value() (which escapes %/_/\\ and requires an ESCAPE clause).
    """
    # Truncate the RAW input BEFORE escaping. Escaping first and slicing after
    # can chop a doubled '' back to a lone trailing ' at the 500-char boundary,
    # breaking out of the '...' SQL literal (injection). Truncate, then escape.
    val = val[:500]
    return val.replace("'", "''").replace("\\", "\\\\")


def sanitize_like_value(val: str) -> str:
    """Escape a value for interpolation into a LIKE pattern (prevent wildcard injection).

    Unlike sanitize_value(), this also neutralizes the LIKE metacharacters % and _
    so caller-supplied text cannot inject wildcards. Uses backslash as the escape
    char, so the surrounding query MUST append `ESCAPE '\\'`, e.g.:

        f"col LIKE '%{sanitize_like_value(v)}%' ESCAPE '\\'"

    The literal `%`/`_` wildcards the caller adds around the value stay active;
    only metacharacters *inside* the value are escaped.
    """
    val = val[:500]
    # Escape backslash first (it's the ESCAPE char), then the LIKE wildcards,
    # then finally the single-quote for the surrounding SQL string literal.
    val = val.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    return val.replace("'", "''")


# ---------------------------------------------------------------------------
# Date helpers
# ---------------------------------------------------------------------------

# The event's wall-clock timezone. The dt partition is a UTC calendar day, but the
# analyst asking the question is standing in the NOC, and Las Vegas is UTC-7. From
# 17:00 local until midnight local, the UTC date has already rolled over, so "today"
# in UTC terms is only the sliver of the evening that has passed since 17:00.
#
# Measured on prod at 19:33 Vegas (02:33 UTC the next day): `dt = '<utc today>'`
# returned 778,187 alerts where the analyst's actual local day held 4,186,931. That
# is a 5.4x undercount presented as a confident total, and it gets WORSE earlier in
# the evening, reaching ~100% missing just after 17:00 local. It is the dangerous
# kind of wrong: the number looks plausible, the query succeeds, nothing logs an
# error, and the show floor is busiest exactly during the broken window.
#
# EVENT_TZ is config, not branding, so it does not belong in event.py (see the
# note there). Default to the Black Hat USA venue; Asia editions set it to
# Asia/Singapore.
EVENT_TZ_NAME: str = os.getenv("EVENT_TZ", "America/Los_Angeles").strip() or "UTC"


def event_tz() -> tzinfo:
    """The event's local timezone, falling back to UTC on a bad name.

    A typo in EVENT_TZ must not take the agents down: an unknown zone degrades to
    UTC (today's behaviour) rather than raising at import time on every box.
    """
    try:
        return ZoneInfo(EVENT_TZ_NAME)
    except Exception:  # noqa: BLE001 - ZoneInfoNotFoundError + bad-type guard
        logger.warning("EVENT_TZ=%r is not a known timezone; falling back to UTC",
                       EVENT_TZ_NAME)
        return timezone.utc


def event_now() -> datetime:
    """Now, in the event's local wall clock."""
    return datetime.now(timezone.utc).astimezone(event_tz())


def today_partition() -> str:
    """Return the analyst's local 'today' as an Athena partition string.

    This is the EVENT-LOCAL calendar date, not the UTC one. The partition column
    itself is UTC-keyed, so a local day spans two dt values in the evening; use
    local_day_partitions() / local_day_filter() when you need to cover the whole
    local day rather than name it.
    """
    return event_now().strftime("%Y-%m-%d")


def utc_today_partition() -> str:
    """The UTC calendar date, for callers that genuinely mean the partition key."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%d")


def local_day_bounds(day_offset: int = 0) -> tuple[int, int]:
    """Epoch bounds of an event-local calendar day (0 = today, -1 = yesterday).

    Returns (start, end) where end is capped at now for the current day, so
    "today" is [local midnight, now] rather than a window running into the future.
    """
    now_utc = datetime.now(timezone.utc)
    local = now_utc.astimezone(event_tz()) + timedelta(days=day_offset)
    start = local.replace(hour=0, minute=0, second=0, microsecond=0)
    end = start + timedelta(days=1)
    end_utc = min(end.astimezone(timezone.utc), now_utc) if day_offset >= 0 \
        else end.astimezone(timezone.utc)
    return int(start.astimezone(timezone.utc).timestamp()), int(end_utc.timestamp())


def local_day_partitions(day_offset: int = 0) -> list[str]:
    """The dt partitions an event-local day touches (1 or 2, UTC-keyed)."""
    start, end = local_day_bounds(day_offset)
    s = datetime.fromtimestamp(start, timezone.utc)
    e = datetime.fromtimestamp(end, timezone.utc)
    days = {s.strftime("%Y-%m-%d"), e.strftime("%Y-%m-%d")}
    return sorted(days)


def local_day_filter(day_offset: int = 0) -> str:
    """SQL fragment for a whole event-local calendar day.

    Partition prune plus explicit ts bounds, because the prune alone is
    whole-UTC-day granularity and would pull in the wrong end of both days.
    """
    parts = local_day_partitions(day_offset)
    start, end = local_day_bounds(day_offset)
    prune = f"dt = '{parts[0]}'" if len(parts) == 1 \
        else f"dt IN ({', '.join(repr(d) for d in parts)})"
    return f"{prune} AND ts >= {start} AND ts <= {end}"


def date_partitions(hours: int = 24) -> list[str]:
    """Return partition dates covering the last N hours — every day inclusive.

    Walks day-by-day from the actual window start (now - hours) to today so no
    intermediate day is missed. The start day is derived from the real boundary
    rather than ceil(hours/24) days back, which previously over-generated a
    trailing extra partition (e.g. hours=1 near mid-day still emitted yesterday).

    hours <= 0 means "the current day", which is the analyst's LOCAL day, and that
    straddles two UTC partitions for most of a Vegas evening. A rolling window
    (hours > 0) needs no timezone handling: it is anchored to now either way.
    """
    now = datetime.now(timezone.utc)
    if hours <= 0:
        return local_day_partitions()
    start = now - timedelta(hours=hours)
    dates: set[str] = {now.strftime("%Y-%m-%d")}
    cur = start
    while cur <= now:
        dates.add(cur.strftime("%Y-%m-%d"))
        cur += timedelta(days=1)
    return sorted(dates)


def date_filter(hours: int = 24) -> str:
    """Return SQL WHERE fragment bounding results to the last N hours.

    The dt partition list is a coarse PRUNE (whole-day granularity), not the actual
    window: "last 24h" spans two partitions (yesterday + today), so partition-only
    filtering returns up to ~48h of rows. That over-counts every metric on real data
    (two distinct capture days summed) and, in the redated dev slice, doubles counts
    exactly (each partition holds a full copy of the window). Bound BOTH ends of the
    window: `ts >= now - hours` AND `ts <= now`. The upper bound matters as much as the
    lower one: a rolling window is [now-hours, now], not [now-hours, infinity). Without
    it, any rows stamped in the FUTURE relative to now still match (e.g. the dev demo
    seeds today's 00:00-03:00 block, which is in the future when queried at 01:00, so a
    lower-only bound double-counted it against yesterday's copy). ts is epoch seconds
    (double) in every table.

    hours <= 0 means the analyst's local calendar day, which needs its own ts bounds
    (local midnight to now) because the partition prune spans two UTC days.
    """
    if hours <= 0:
        return f"({local_day_filter()})"
    parts = date_partitions(hours)
    if len(parts) == 1:
        part_clause = f"dt = '{parts[0]}'"
    else:
        part_clause = f"dt IN ({', '.join(repr(d) for d in parts)})"
    now = datetime.now(timezone.utc)
    epoch_start = (now - timedelta(hours=hours)).timestamp()
    epoch_end = now.timestamp()
    return f"({part_clause} AND ts >= {epoch_start:.0f} AND ts <= {epoch_end:.0f})"


# ---------------------------------------------------------------------------
# Core query execution
# ---------------------------------------------------------------------------

async def execute_query(
    sql: str,
    timeout: int = 30,
    _trusted: bool = False,
) -> tuple[list[dict[str, str]], dict[str, Any]]:
    """Execute an Athena SQL query and return (rows, metadata).

    Rows are returned as list of dicts. Metadata includes timing and bytes scanned.
    Runs the blocking boto3 calls in a thread to avoid blocking the event loop.
    """
    if _trusted:
        sql = sanitize_sql(sql)
    else:
        await _refresh_learned_destinations()
        sql = exclude_destinations(sanitize_sql(sql))

    if _CACHE_ENABLED and not _trusted:
        async with _cache_lock:
            cached = _cache_get(sql)
        if cached is not None:
            rows, metadata = cached
            # Non-blocking: asyncio.sleep yields to the event loop, so other
            # concurrent requests (cache hits or cold Athena calls) are not
            # stalled while this one "looks like" it's working.
            await asyncio.sleep(_CACHE_HIT_DELAY_SECONDS)
            hit_metadata = dict(metadata)
            hit_metadata["cached"] = True
            # execution_time_ms/total_time_ms below are left as the ORIGINAL
            # cold-query timings (not overwritten with the fake delay) so a
            # caller inspecting them isn't misled about how long Athena took.
            # Callers that feed execution_time_ms into OTel duration metrics
            # (e.g. agents/athena-hunter/main.py's _athena_query_duration)
            # should check `metadata.get("cached")` and skip re-recording on
            # a hit — recording the original duration again would silently
            # double-count that histogram bucket for work that didn't happen.
            hit_metadata["cache_hit_delay_ms"] = round(_CACHE_HIT_DELAY_SECONDS * 1000, 1)
            return list(rows), hit_metadata

    athena = _get_athena()

    start_time = time.monotonic()

    # Start query
    response = await asyncio.to_thread(
        athena.start_query_execution,
        QueryString=sql,
        QueryExecutionContext={"Database": ATHENA_DATABASE},
        WorkGroup=ATHENA_WORKGROUP,
    )
    query_id = response["QueryExecutionId"]
    # Do NOT log the raw SQL body at INFO — query strings embed sanitized values
    # (internal IPs, domains) that would leak to the OTLP/S3 log archive.
    logger.info("Athena query started: id=%s", query_id)

    # Poll for completion
    elapsed = 0.0
    while elapsed < timeout:
        await asyncio.sleep(0.5)
        elapsed = time.monotonic() - start_time
        result = await asyncio.to_thread(
            athena.get_query_execution,
            QueryExecutionId=query_id,
        )
        state = result["QueryExecution"]["Status"]["State"]

        if state == "SUCCEEDED":
            break
        elif state in ("FAILED", "CANCELLED"):
            reason = result["QueryExecution"]["Status"].get(
                "StateChangeReason", "Unknown"
            )
            raise RuntimeError(f"Athena query {state}: {reason}")
    else:
        # Try to cancel on timeout
        try:
            await asyncio.to_thread(
                athena.stop_query_execution, QueryExecutionId=query_id
            )
        except Exception:
            pass
        raise TimeoutError(f"Athena query timed out after {timeout}s")

    # Get execution stats
    exec_info = result["QueryExecution"]
    stats = exec_info.get("Statistics", {})
    metadata = {
        "query_id": query_id,
        "execution_time_ms": stats.get("EngineExecutionTimeInMillis", 0),
        "data_scanned_bytes": stats.get("DataScannedInBytes", 0),
        "data_scanned_mb": round(stats.get("DataScannedInBytes", 0) / 1048576, 2),
        "total_time_ms": round((time.monotonic() - start_time) * 1000, 1),
        "state": "SUCCEEDED",
    }
    logger.info(
        "Athena query done: id=%s time=%dms scanned=%.1fMB",
        query_id,
        metadata["execution_time_ms"],
        metadata["data_scanned_mb"],
    )

    # Fetch results
    rows = await _fetch_results(query_id)

    # Row-level egress filter — second layer behind the SQL scope check, so a
    # query that reaches Athena without an explicit IP literal (a broad scan, a
    # JOIN) still cannot return out-of-scope hosts. Skipped ONLY for the learner's own
    # code-authored query, whose rows are the excluded destinations themselves.
    kept = rows if _trusted else credscrub.redact_sensitive_columns(ipscope.filter_rows(rows))
    if len(kept) != len(rows):
        dropped = len(rows) - len(kept)
        logger.info(
            "Scope filter dropped %d/%d rows: id=%s", dropped, len(rows), query_id
        )
        metadata["rows_dropped_out_of_scope"] = dropped

    # Mark this as an uncached/original execution so callers can distinguish
    # a cold run from a later cache hit via the same "cached" field either way.
    metadata["cached"] = False

    if _CACHE_ENABLED and not _trusted:
        # Cache the FILTERED rows (post-ipscope).
        async with _cache_lock:
            _cache_put(sql, kept, dict(metadata))

    return kept, metadata


async def _fetch_results(query_id: str) -> list[dict[str, str]]:
    """Fetch paginated results from a completed Athena query."""
    athena = _get_athena()
    rows: list[dict[str, str]] = []
    headers: list[str] = []
    next_token: str | None = None

    while True:
        kwargs: dict[str, Any] = {"QueryExecutionId": query_id, "MaxResults": 1000}
        if next_token:
            kwargs["NextToken"] = next_token

        page = await asyncio.to_thread(athena.get_query_results, **kwargs)
        result_rows = page["ResultSet"]["Rows"]

        if not headers:
            # First row is column headers
            headers = [col.get("VarCharValue", f"col_{i}") for i, col in enumerate(result_rows[0]["Data"])]
            result_rows = result_rows[1:]

        for row in result_rows:
            values = [col.get("VarCharValue", "") for col in row["Data"]]
            rows.append(dict(zip(headers, values)))

        next_token = page.get("NextToken")
        if len(rows) >= MAX_RESULT_ROWS:
            if next_token:
                logger.warning(
                    "Athena results truncated at %d rows (more pages available): id=%s",
                    MAX_RESULT_ROWS, query_id,
                )
            break
        if not next_token:
            break

    return rows


# ---------------------------------------------------------------------------
# Convenience query builders
# ---------------------------------------------------------------------------

async def query_by_ip(
    ip: str,
    hours: int = 24,
    limit: int = 100,
) -> tuple[list[dict], dict]:
    """Get connections for an IP address.

    conn table uses raw Zeek naming: id_orig_h, id_resp_h.
    """
    safe_ip = sanitize_value(ip)
    dt = date_filter(hours)
    sql = f"""
    SELECT ts_datetime, uid, id_orig_h, id_orig_p, id_resp_h, id_resp_p,
           proto, service, duration, orig_bytes, resp_bytes, conn_state
    FROM conn
    WHERE {dt}
      AND (id_orig_h = '{safe_ip}' OR id_resp_h = '{safe_ip}')
    ORDER BY ts DESC
    LIMIT {min(limit, 500)}
    """
    return await execute_query(sql)


async def query_by_uid(
    uid: str,
    hours: int = 48,
) -> tuple[list[dict], dict]:
    """Get all logs for a session UID using the pre-computed index."""
    safe_uid = sanitize_value(uid)
    dt = date_filter(hours)
    sql = f"""
    SELECT uid, log_type, ts, ts_datetime, orig_h, resp_h, orig_network_name
    FROM uid_lookup
    WHERE {dt}
      AND uid = '{safe_uid}'
    ORDER BY ts
    """
    return await execute_query(sql)


async def query_alerts(
    hours: int = 24,
    severity: str | None = None,
    src_ip: str | None = None,
    limit: int = 100,
) -> tuple[list[dict], dict]:
    """Get alerts from the unified alerts table."""
    dt = date_filter(hours)
    conditions = [dt]
    if severity:
        conditions.append(f"severity = '{sanitize_value(severity)}'")
    if src_ip:
        safe_ip = sanitize_value(src_ip)
        conditions.append(f"(orig_h = '{safe_ip}' OR resp_h = '{safe_ip}')")
    where = " AND ".join(conditions)
    sql = f"""
    SELECT ts_datetime, alert_type, alert_name, alert_detail, severity,
           orig_h, resp_h, uid
    FROM alerts
    WHERE {where}
    ORDER BY ts DESC
    LIMIT {min(limit, 500)}
    """
    return await execute_query(sql)


async def query_dns(
    domain: str | None = None,
    client_ip: str | None = None,
    hours: int = 24,
    limit: int = 100,
) -> tuple[list[dict], dict]:
    """Search DNS query logs. dns table uses id_orig_h."""
    dt = date_filter(hours)
    conditions = [dt]
    if domain:
        conditions.append(f"query LIKE '%{sanitize_like_value(domain)}%' ESCAPE '\\'")
    if client_ip:
        conditions.append(f"id_orig_h = '{sanitize_value(client_ip)}'")
    where = " AND ".join(conditions)
    sql = f"""
    SELECT ts_datetime, uid, id_orig_h, query, qtype_name, rcode_name,
           answers, icann_domain
    FROM dns
    WHERE {where}
    ORDER BY ts DESC
    LIMIT {min(limit, 500)}
    """
    return await execute_query(sql)


async def query_top_talkers(
    hours: int = 24,
    limit: int = 20,
) -> tuple[list[dict], dict]:
    """Get top talkers by bytes. conn table uses id_orig_h."""
    dt = date_filter(hours)
    sql = f"""
    SELECT id_orig_h,
           SUM(CAST(orig_bytes AS bigint)) as bytes_sent,
           SUM(CAST(resp_bytes AS bigint)) as bytes_received,
           COUNT(*) as connection_count
    FROM conn
    WHERE {dt}
    GROUP BY id_orig_h
    ORDER BY bytes_sent DESC
    LIMIT {min(limit, 50)}
    """
    return await execute_query(sql)


async def query_ssl(
    server_name: str | None = None,
    ja3: str | None = None,
    ip: str | None = None,
    hours: int = 24,
    limit: int = 100,
) -> tuple[list[dict], dict]:
    """Search SSL/TLS logs. ssl table uses id_orig_h/id_resp_h."""
    dt = date_filter(hours)
    conditions = [dt]
    if server_name:
        conditions.append(f"server_name LIKE '%{sanitize_like_value(server_name)}%' ESCAPE '\\'")
    if ja3:
        conditions.append(f"ja3 = '{sanitize_value(ja3)}'")
    if ip:
        safe_ip = sanitize_value(ip)
        conditions.append(f"(id_orig_h = '{safe_ip}' OR id_resp_h = '{safe_ip}')")
    where = " AND ".join(conditions)
    sql = f"""
    SELECT ts_datetime, uid, id_orig_h, id_resp_h, server_name, version, cipher, ja3, ja3s
    FROM ssl
    WHERE {where}
    ORDER BY ts DESC
    LIMIT {min(limit, 500)}
    """
    return await execute_query(sql)


async def execute_custom_sql(sql: str) -> tuple[list[dict], dict]:
    """Execute a custom SELECT query (sanitized)."""
    return await execute_query(sql, timeout=30)
