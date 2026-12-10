"""agents/shared/catalog.py: the live Glue column list the SQL prompt is checked against.

The behaviour that matters is what it does when it cannot read the catalog: never raise into
a chat query, never hammer Glue, and keep serving the last good snapshot.
"""

from __future__ import annotations

import asyncio

import pytest

import catalog


class _Paginator:
    def __init__(self, pages):
        self._pages = pages

    def paginate(self, **kw):
        assert kw == {"DatabaseName": catalog.ATHENA_DATABASE}
        return iter(self._pages)


class _Glue:
    def __init__(self, pages):
        self._pages = pages

    def get_paginator(self, name):
        assert name == "get_tables"
        return _Paginator(self._pages)


def _table(name, cols, parts=()):
    return {"Name": name,
            "StorageDescriptor": {"Columns": [{"Name": c} for c in cols]},
            "PartitionKeys": [{"Name": p} for p in parts]}


@pytest.fixture(autouse=True)
def _clean(monkeypatch):
    catalog.reset_for_tests()
    monkeypatch.setattr(catalog, "CATALOG_TTL_SECONDS", 600.0)
    yield
    catalog.reset_for_tests()


def _fake_glue(monkeypatch, pages):
    class _Session:
        def __init__(self, **kw):
            pass

        def client(self, name):
            assert name == "glue"
            return _Glue(pages)

    monkeypatch.setattr(catalog.boto3, "Session", _Session)


def test_columns_are_lowercased_and_include_partition_keys(monkeypatch):
    _fake_glue(monkeypatch, [
        {"TableList": [_table("Conn", ["Uid", "id_orig_h"], parts=["dt"])]},
        {"TableList": [_table("dns", ["query"])]},
    ])
    live = asyncio.run(catalog.live_columns())
    assert live == {"conn": frozenset({"uid", "id_orig_h", "dt"}), "dns": frozenset({"query"})}


def test_a_second_call_inside_the_ttl_does_not_hit_glue(monkeypatch):
    calls = []

    def _fetch():
        calls.append(1)
        return {"conn": frozenset({"uid"})}

    monkeypatch.setattr(catalog, "_fetch_columns", _fetch)
    asyncio.run(catalog.live_columns())
    asyncio.run(catalog.live_columns())
    assert len(calls) == 1
    asyncio.run(catalog.live_columns(force=True))
    assert len(calls) == 2


def test_unreadable_catalog_is_none_and_is_not_retried_every_query(monkeypatch):
    calls = []

    def _boom():
        calls.append(1)
        raise PermissionError("glue:GetTables denied")

    monkeypatch.setattr(catalog, "_fetch_columns", _boom)
    assert asyncio.run(catalog.live_columns()) is None
    assert asyncio.run(catalog.live_columns()) is None
    assert len(calls) == 1, "a denied Glue call must back off, not retry on every chat query"


def test_a_failed_refresh_keeps_serving_the_last_good_snapshot(monkeypatch):
    state = {"ok": True}

    def _fetch():
        if state["ok"]:
            return {"conn": frozenset({"uid"})}
        raise RuntimeError("throttled")

    monkeypatch.setattr(catalog, "_fetch_columns", _fetch)
    first = asyncio.run(catalog.live_columns())
    monkeypatch.setattr(catalog, "CATALOG_TTL_SECONDS", 0.0)
    state["ok"] = False
    assert asyncio.run(catalog.live_columns()) is first
