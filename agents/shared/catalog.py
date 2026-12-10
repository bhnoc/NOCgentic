"""
catalog.py: live column facts for ATHENA_DATABASE, read from the Glue catalog.

Why this exists. athena-hunter's SQL_GEN_PROMPT documents every table by hand, and the
catalog changes underneath it: a new show builds a new database, a Lambda version builds a
table under a different name, a column is renamed. A prompt that names a column the
catalog does not have is worse than no prompt, because the model uses it and the query dies
COLUMN_NOT_FOUND. On 2026-12-10 that was ~1 in 4 of an analyst's answers ("how many devices
are connected" died on `asset_classification.hostname`, which the Europe 2026 catalog does
not have). Nothing noticed, because nothing compared the prompt to the catalog.

This module is the comparison's data source. It is Glue and not information_schema for two
reasons: sanitize_sql() blocks information_schema on purpose (it is a reconnaissance
primitive), and a metadata read should not cost an Athena query. The read is one paginated
`get_tables` call (~0.4s for 140 tables), cached.

Failure is never fatal. A catalog we cannot read means "no live facts": callers fall back to
the static prompt exactly as it behaved before this module existed.
"""

from __future__ import annotations

import asyncio
import logging
import os
import time

import boto3

from athena_client import ATHENA_DATABASE, ATHENA_REGION

logger = logging.getLogger(__name__)

CATALOG_TTL_SECONDS: float = float(os.getenv("CATALOG_TTL_SECONDS", "600"))
# After a failed read, do not retry for this long. A denied or throttled Glue call must not be
# re-issued on every chat query.
_RETRY_AFTER_FAILURE_SECONDS: float = 60.0

Catalog = dict[str, frozenset[str]]

_cache: tuple[float, Catalog] | None = None
_retry_at: float = 0.0
_lock: asyncio.Lock | None = None


def _fetch_columns() -> Catalog:
    """Table -> lowercase column names (data columns and partition keys) for ATHENA_DATABASE.

    A fresh boto3 client per call, for the same reason as athena_client._get_athena: a cached
    client keeps its originally resolved credentials and starts failing when the instance
    role rotates.
    """
    kwargs: dict[str, str] = {}
    profile = os.getenv("AWS_PROFILE")
    if profile:
        kwargs["profile_name"] = profile
    client = boto3.Session(region_name=ATHENA_REGION, **kwargs).client("glue")
    out: Catalog = {}
    for page in client.get_paginator("get_tables").paginate(DatabaseName=ATHENA_DATABASE):
        for table in page["TableList"]:
            cols = [c["Name"] for c in table.get("StorageDescriptor", {}).get("Columns", [])]
            cols += [c["Name"] for c in table.get("PartitionKeys", [])]
            out[table["Name"].lower()] = frozenset(c.lower() for c in cols)
    return out


async def live_columns(*, force: bool = False) -> Catalog | None:
    """Cached live catalog, or None when it cannot be read and nothing is cached.

    Serves the previous snapshot if a refresh fails: a slightly stale catalog beats none.
    """
    global _cache, _retry_at, _lock
    now = time.monotonic()
    if not force and _cache and now - _cache[0] < CATALOG_TTL_SECONDS:
        return _cache[1]
    if not force and now < _retry_at:
        return _cache[1] if _cache else None
    if _lock is None:
        _lock = asyncio.Lock()
    async with _lock:
        now = time.monotonic()
        if not force and _cache and now - _cache[0] < CATALOG_TTL_SECONDS:
            return _cache[1]
        try:
            fresh = await asyncio.to_thread(_fetch_columns)
        except Exception as exc:  # noqa: BLE001 - metadata read must never break a query
            _retry_at = time.monotonic() + _RETRY_AFTER_FAILURE_SECONDS
            logger.warning("catalog read failed (%s): %s", type(exc).__name__, exc)
            return _cache[1] if _cache else None
        _cache = (time.monotonic(), fresh)
        return fresh


def reset_for_tests() -> None:
    global _cache, _retry_at, _lock
    _cache, _retry_at, _lock = None, 0.0, None
