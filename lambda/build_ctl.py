"""Control plane for the refresh cycle: leases, versioned tables, data-through metadata.

Why this exists. The cycle moved from hourly to every 15 minutes, and three things that were
harmless at hourly cadence stop being harmless:

  * OVERLAP. A cycle that runs long meets the next one. Two workers loading the same
    (log_type, day) both read the same watermark and both INSERT the same rows: duplicates in
    the table every agent reads. Lambda's async retry can do the same at any cadence. A lease
    per unit of work (S3 conditional write) makes the second one stand down.
  * THE GAP. DROP TABLE then CTAS leaves a derived table absent for the length of the build
    (~1 minute for entity_context on the largest day). At 15-minute cadence that is a missing
    table ~6% of the time. Builds now go to a NEW versioned table, the stable view is repointed
    with one CREATE OR REPLACE VIEW, and old versions are dropped afterwards. A failed build
    leaves the previous version serving.
  * HONESTY ABOUT AGE. Every cycle writes meta/<day>.json: when it finished and the newest
    event each key log type had loaded. Readers say "context as of HH:MM" from that, instead
    of guessing from a schedule.

Everything here takes its AWS clients as arguments so it is testable without AWS.
"""
import json
import re
import time
import uuid
from datetime import datetime, timedelta, timezone

CTL_PREFIX = "_ctl"
_VERSIONED = re.compile(r"^(?P<stable>.+?)_(?P<day>\d{4}_\d{2}_\d{2})(?:_v(?P<ver>\d+))?$")


# ── leases ───────────────────────────────────────────────────────────────────

def _lease_key(prefix: str, name: str) -> str:
    return f"{prefix.rstrip('/')}/{CTL_PREFIX}/lease/{name}.json"


def acquire_lease(s3, bucket: str, prefix: str, name: str, ttl_s: int, now: float | None = None) -> str | None:
    """Return a token if we now hold the lease, else None. Never raises on contention.

    Created with a conditional write (If-None-Match: *), so two racers cannot both win. A lease
    past its expiry is taken over with If-Match on the ETag we read, so two takers cannot both
    win either. A crashed holder therefore blocks work for at most `ttl_s`.
    """
    now = time.time() if now is None else now
    key = _lease_key(prefix, name)
    token = uuid.uuid4().hex
    body = json.dumps({"token": token, "expires": now + ttl_s, "at": now}).encode()
    try:
        s3.put_object(Bucket=bucket, Key=key, Body=body, IfNoneMatch="*")
        return token
    except Exception as e:  # noqa: BLE001
        if not _is_precondition(e):
            raise
    try:
        cur = s3.get_object(Bucket=bucket, Key=key)
        etag = cur["ETag"]
        held = json.loads(cur["Body"].read() or b"{}")
    except Exception as e:  # noqa: BLE001
        if _is_missing(e):
            return acquire_lease(s3, bucket, prefix, name, ttl_s, now)   # released between calls
        raise
    if held.get("expires", 0) > now:
        return None
    try:
        s3.put_object(Bucket=bucket, Key=key, Body=body, IfMatch=etag)
        return token
    except Exception as e:  # noqa: BLE001
        if _is_precondition(e):
            return None
        raise


def release_lease(s3, bucket: str, prefix: str, name: str, token: str) -> None:
    """Delete the lease only if it is still ours (an expired lease may have been taken over)."""
    key = _lease_key(prefix, name)
    try:
        cur = s3.get_object(Bucket=bucket, Key=key)
        if json.loads(cur["Body"].read() or b"{}").get("token") == token:
            s3.delete_object(Bucket=bucket, Key=key)
    except Exception:  # noqa: BLE001 - releasing is best effort; the TTL is the backstop
        pass


def _code(e) -> str:
    return str(getattr(e, "response", {}).get("Error", {}).get("Code", ""))


def _is_precondition(e) -> bool:
    return _code(e) in ("PreconditionFailed", "ConditionalRequestConflict", "412", "409")


def _is_missing(e) -> bool:
    return _code(e) in ("NoSuchKey", "404")


# ── run markers: dispatcher waits for the workers it started ─────────────────

def marker_key(prefix: str, run_id: str, log_type: str) -> str:
    return f"{prefix.rstrip('/')}/{CTL_PREFIX}/run/{run_id}/{log_type}.json"


def write_marker(s3, bucket, prefix, run_id, log_type, status: str) -> None:
    s3.put_object(Bucket=bucket, Key=marker_key(prefix, run_id, log_type),
                  Body=json.dumps({"status": status, "at": time.time()}).encode())


def wait_for_markers(s3, bucket, prefix, run_id, expected: set, deadline: float,
                     sleep=time.sleep, now=time.time, poll_s: float = 5.0) -> dict:
    """Block until every expected worker has written its marker or `deadline` passes.
    Returns {"done": {...status}, "pending": [...]}. Pending workers are reported, never hidden."""
    pref = f"{prefix.rstrip('/')}/{CTL_PREFIX}/run/{run_id}/"
    done: dict = {}
    while True:
        tok = None
        while True:
            kw = {"Bucket": bucket, "Prefix": pref}
            if tok:
                kw["ContinuationToken"] = tok
            r = s3.list_objects_v2(**kw)
            for o in r.get("Contents", []):
                lt = o["Key"].rsplit("/", 1)[-1][:-5]
                if lt in expected and lt not in done:
                    try:
                        done[lt] = json.loads(s3.get_object(Bucket=bucket, Key=o["Key"])["Body"].read()).get("status")
                    except Exception:  # noqa: BLE001
                        done[lt] = "unknown"
            if not r.get("IsTruncated"):
                break
            tok = r.get("NextContinuationToken")
        pending = sorted(expected - set(done))
        if not pending or now() >= deadline:
            return {"done": done, "pending": pending}
        sleep(poll_s)


def clear_markers(s3, bucket, prefix, run_id) -> int:
    """Delete a finished run's markers. One cycle writes ~55 of them; at 96 cycles a day that is
    5,000 objects a day of pure bookkeeping if left."""
    pref = f"{prefix.rstrip('/')}/{CTL_PREFIX}/run/{run_id}/"
    n, tok = 0, None
    while True:
        kw = {"Bucket": bucket, "Prefix": pref}
        if tok:
            kw["ContinuationToken"] = tok
        r = s3.list_objects_v2(**kw)
        for o in r.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=o["Key"])
            n += 1
        if not r.get("IsTruncated"):
            return n
        tok = r.get("NextContinuationToken")


# ── versioned derived tables ─────────────────────────────────────────────────

def versioned_name(base: str, version: int) -> str:
    return f"{base}_v{version}"


def parse_table(name: str, stable: str):
    """(day 'YYYY_MM_DD', version int) for `<stable>_<day>[_v<epoch>]`, else None. An
    unversioned table (the pre-blue/green layout) counts as version 0 so it is always oldest."""
    m = _VERSIONED.match(name)
    if not m or m.group("stable") != stable:
        return None
    return m.group("day"), int(m.group("ver") or 0)


def serving_tables(names, stable: str) -> list[str]:
    """For each day, the single newest version. This is what the stable view unions."""
    best: dict[str, tuple[int, str]] = {}
    for n in names:
        p = parse_table(n, stable)
        if p and (p[0] not in best or p[1] > best[p[0]][0]):
            best[p[0]] = (p[1], n)
    return [best[d][1] for d in sorted(best)]


def prunable(names, stable: str, day: str, keep: int = 2) -> list[str]:
    """Versions of one day to drop: everything but the `keep` newest. The previous version is
    kept one cycle so a query that started before the swap can finish reading it."""
    vs = sorted((p[1], n) for n in names for p in [parse_table(n, stable)] if p and p[0] == day)
    return [n for _, n in vs[:-keep]] if len(vs) > keep else []


# ── which days a cycle must touch ────────────────────────────────────────────

def days_to_build(now: datetime, grace_hours: int = 3) -> list[str]:
    """Today, plus yesterday until `grace_hours` after midnight UTC.

    Without the grace, the last hour of every day was never rebuilt: the clock rolled over,
    the cycle started targeting the new day, and the finished day's derived tables stayed
    frozen at the moment of the last cycle before midnight (measured: entity_context ended at
    22:59:59 on a day whose conn ended at 23:59:59, ~7% fewer connections per host).
    """
    now = now.astimezone(timezone.utc)
    days = [now.strftime("%Y-%m-%d")]
    if now.hour < grace_hours:
        days.append((now - timedelta(days=1)).strftime("%Y-%m-%d"))
    return days


# ── data-through metadata ────────────────────────────────────────────────────

def meta_key(prefix: str, day: str) -> str:
    return f"{prefix.rstrip('/')}/{CTL_PREFIX}/meta/{day}.json"


def iso(ts) -> str | None:
    try:
        return datetime.fromtimestamp(float(ts), timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
    except (TypeError, ValueError, OverflowError, OSError):
        return None


def write_meta(s3, bucket, prefix, day: str, *, watermarks: dict, builds: dict, pending: list,
               started: float, now: float | None = None) -> dict:
    now = time.time() if now is None else now
    conn = watermarks.get("conn")
    meta = {
        "day": day, "built_at": iso(now), "cycle_seconds": round(now - started, 1),
        # The honest freshness figure: the newest event the conn table has loaded. Quiet log
        # types legitimately trail it, so they are listed rather than folded into one number.
        "data_through_utc": iso(conn) if conn else None,
        # Epoch seconds, exact. Readers start their live tail at `ts > data_through_ts`: every
        # conn row at or below it was loaded before the derived tables were built, every row
        # above it was not. A string timestamp truncated to the second cannot say that.
        "data_through_ts": float(conn) if conn else None,
        "watermarks_utc": {k: iso(v) for k, v in sorted(watermarks.items())},
        "builds": builds, "workers_pending": pending,
    }
    s3.put_object(Bucket=bucket, Key=meta_key(prefix, day), Body=json.dumps(meta).encode(),
                  ContentType="application/json")
    return meta
