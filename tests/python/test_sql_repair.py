"""One-shot repair of a query that named a column its table does not have.

Live, 2026-12-10: 12 of 17 failed hunter queries in 12 hours were COLUMN_NOT_FOUND
(`hostname`/`last_seen`/`network_name` on asset_classification, `ts` on entity_context) and
each one ended an analyst's question with "could not be completed". The error names the column
and the catalog knows the real ones, so hand both back once.

The guard rails matter as much as the repair: ONLY COLUMN_NOT_FOUND, ONE attempt, and the
repaired SQL still goes through execute_custom_sql (sanitize_sql, scope, excluded destinations).
"""

from __future__ import annotations

import asyncio

import pytest

from conftest import load_agent_main

_ah = load_agent_main("athena-hunter", "athena_hunter_main")

_ERR = ("Athena query FAILED: COLUMN_NOT_FOUND: line 1:12: Column 'hostname' cannot be resolved "
        "or requester is not authorized to access requested resources")
_BAD = "SELECT hostname, ip FROM asset_classification WHERE dt = '2026-12-10' LIMIT 10"
_GOOD = "SELECT ip FROM asset_classification WHERE dt = '2026-12-10' LIMIT 10"
_LIVE = {"asset_classification": frozenset({"ip", "mac", "dt", "type_name"})}


@pytest.fixture
def llm(monkeypatch):
    seen = {"calls": [], "reply": f'["{_GOOD}"]'}

    async def _live():
        return _LIVE

    async def _complete(**kw):
        seen["calls"].append(kw)
        return seen["reply"]

    monkeypatch.setattr(_ah, "live_columns", _live)
    monkeypatch.setattr(_ah, "llm_complete", _complete)
    return seen


def _repair(sql=_BAD, error=_ERR):
    return asyncio.run(_ah.repair_sql("how many devices", sql, error, "local"))


def test_error_names_the_column():
    assert _ah.missing_column_from_error(_ERR) == "hostname"
    assert _ah.missing_column_from_error("Athena query FAILED: SYNTAX_ERROR: mismatched input") is None
    assert _ah.missing_column_from_error("Out-of-scope IP in query: 100.64.0.1") is None


def test_repair_sends_the_real_columns_and_returns_the_fix(llm):
    assert _repair() == _GOOD
    call = llm["calls"][0]
    assert call["role"] == "sqlgen" and call["lane"] == "local"
    assert "ip, mac, dt, type_name" in call["user_content"] or "dt, ip, mac, type_name" in call["user_content"]
    assert "hostname" in call["user_content"]          # the error is passed back
    assert call["temperature"] == 0.0


@pytest.mark.parametrize("error", [
    "Athena query FAILED: SYNTAX_ERROR: line 1:5: mismatched input 'LIMIT'",
    "Out-of-scope IP in query: 100.100.100.100",
    "UNION not allowed: SELECT ...",
])
def test_only_a_missing_column_is_repaired(llm, error):
    assert _repair(error=error) is None
    assert llm["calls"] == [], "a non-column failure must not cost a model call"


def test_a_repair_that_still_names_the_column_is_rejected(llm):
    llm["reply"] = '["SELECT hostname FROM asset_classification WHERE dt = \'2026-12-10\' LIMIT 5"]'
    assert _repair() is None


def test_a_repair_that_changed_nothing_is_rejected(llm):
    llm["reply"] = f'["{_BAD}"]'
    assert _repair() is None


def test_unparseable_model_reply_is_no_repair(llm):
    llm["reply"] = "sorry, I cannot help with that"
    assert _repair() is None


def test_a_table_the_catalog_does_not_know_is_not_repaired(llm):
    assert _repair(sql="SELECT hostname FROM nonexistent_table LIMIT 1") is None
    assert llm["calls"] == []


def test_a_model_failure_is_no_repair_not_an_exception(monkeypatch, llm):
    async def _down(**kw):
        raise RuntimeError("model unreachable")

    monkeypatch.setattr(_ah, "llm_complete", _down)
    assert _repair() is None


# --------------------------------------------------------------------------
# Wired into the query loop
# --------------------------------------------------------------------------

def _gather(monkeypatch, execute, queries=(_BAD,)):
    async def _gen(query, classified, today, lane=None):
        return list(queries)

    monkeypatch.setattr(_ah, "generate_sql", _gen)
    monkeypatch.setattr(_ah, "execute_custom_sql", execute)
    return asyncio.run(_ah.gather_athena_context([], "how many devices", lane="local"))


_META = {"execution_time_ms": 5, "data_scanned_mb": 0.1, "data_scanned_bytes": 100}


def test_a_failed_column_is_recovered_by_the_repair(monkeypatch, llm):
    ran = []

    async def _exec(sql):
        ran.append(sql)
        if sql == _BAD:
            raise RuntimeError(_ERR)
        return [{"ip": "192.0.2.1"}], dict(_META)

    ctx = _gather(monkeypatch, _exec)
    assert ran == [_BAD, _GOOD]
    assert ctx["errors"] == []
    assert [q["sql"] for q in ctx["query_results"]] == [_GOOD]
    assert ctx["total_rows"] == 1


def test_a_repair_that_also_fails_is_one_error_and_no_third_attempt(monkeypatch, llm):
    ran = []

    async def _exec(sql):
        ran.append(sql)
        raise RuntimeError(_ERR)

    ctx = _gather(monkeypatch, _exec)
    assert ran == [_BAD, _GOOD]
    assert len(ctx["errors"]) == 1 and ctx["query_results"] == []
    assert "hostname" in ctx["errors"][0]["error"]


def test_other_errors_are_not_retried(monkeypatch, llm):
    ran = []

    async def _exec(sql):
        ran.append(sql)
        raise ValueError("UNION not allowed: SELECT 1 UNION SELECT 2")

    ctx = _gather(monkeypatch, _exec)
    assert ran == [_BAD]
    assert llm["calls"] == []
    assert len(ctx["errors"]) == 1


def test_a_healthy_query_never_reaches_the_repair(monkeypatch, llm):
    async def _exec(sql):
        return [{"ip": "192.0.2.1"}], dict(_META)

    ctx = _gather(monkeypatch, _exec)
    assert ctx["errors"] == [] and llm["calls"] == []
