"""Gate: the SQL prompt must agree with the catalog the agent is actually querying.

On 2026-12-10, about one answer in four at Black Hat Europe died on prompt drift. The
hand-written SQL_GEN_PROMPT said `asset_classification` has hostname / last_seen /
network_name; the Europe 2026 catalog builds the Lambda's inventory as
`asset_classification_derived` (a raw sensor log owns the plain name) and
`known_users.user_` is plain `user` there. Every "how many devices are connected" question
died COLUMN_NOT_FOUND, and nothing noticed because nothing compared the prompt to the catalog.

fixtures/catalog_europe26.json is the column list read from that catalog's Glue tables on
2026-12-10 (column names only). The offline tests pin the behaviour against it; only a live
read can prove a NEW catalog, which is what render_sql_gen_prompt does at runtime.
"""

from __future__ import annotations

import asyncio
import json
import logging
import pathlib

import pytest

from conftest import load_agent_main

_ah = load_agent_main("athena-hunter", "athena_hunter_main")

_FIXTURE = pathlib.Path(__file__).parent / "fixtures" / "catalog_europe26.json"


@pytest.fixture(scope="module")
def europe26() -> dict[str, frozenset[str]]:
    raw = json.loads(_FIXTURE.read_text())["tables"]
    return {t: frozenset(cols) for t, cols in raw.items()}


@pytest.fixture(autouse=True)
def _fresh_memo(monkeypatch):
    monkeypatch.setattr(_ah, "_prompt_memo", None)


class TestTheStaticPromptDriftsOnEurope26:
    """If this stops being true the fixture, or the parser, has gone blind."""

    def test_drift_finder_sees_exactly_the_two_known_problems(self, europe26):
        absent, stale = _ah.find_prompt_drift(_ah.SQL_GEN_PROMPT, europe26)
        assert absent == []
        assert set(stale) == {"asset_classification", "known_users"}
        assert {"hostname", "last_seen", "network_name"} <= set(stale["asset_classification"])
        assert stale["known_users"] == ["user_"]

    def test_the_parser_reads_the_documented_tables(self):
        doc = _ah.documented_columns(_ah.SQL_GEN_PROMPT)
        assert {"conn", "alerts", "entity_context", "asset_classification", "known_users"} <= set(doc)
        assert "hostname" in doc["entity_context"]
        assert "dt" in doc["alerts"]


class TestRenderingAgainstALiveCatalog:
    def test_rendered_prompt_has_no_drift_left(self, europe26):
        rendered = _ah.render_sql_gen_prompt(europe26)
        assert _ah.find_prompt_drift(rendered, europe26) == ([], {})

    def test_the_inventory_is_pointed_at_the_derived_table(self, europe26):
        p = _ah.render_sql_gen_prompt(europe26)
        derived = p[p.index("- asset_classification_derived:"):].split("\n- ")[0]
        assert "hostname" in derived and "last_seen" in derived
        raw = p[p.index("\n- asset_classification:"):].split("\n- ")[1]
        assert "type_name" in raw and "hostname" not in raw.split("(")[0]
        assert "NO hostname" in raw

    def test_known_users_uses_the_live_account_column(self, europe26):
        p = _ah.render_sql_gen_prompt(europe26)
        assert "user_ (NOTE" not in p
        assert "- known_users: host_ip, user (" in p

    def test_nothing_the_prompt_still_documents_is_missing_from_the_catalog(self, europe26):
        for table, cols in _ah.documented_columns(_ah.render_sql_gen_prompt(europe26)).items():
            assert table in europe26, table
            assert set(cols) <= europe26[table], (table, set(cols) - europe26[table])


class TestACatalogThePromptAlreadyMatchesIsLeftAlone:
    def test_no_catalog_means_the_static_prompt(self):
        assert _ah.render_sql_gen_prompt(None) == _ah.SQL_GEN_PROMPT
        assert _ah.render_sql_gen_prompt({}) == _ah.SQL_GEN_PROMPT

    def test_a_matching_catalog_changes_nothing(self):
        live = {t: frozenset(c) for t, c in _ah.documented_columns(_ah.SQL_GEN_PROMPT).items()}
        assert _ah.render_sql_gen_prompt(live) == _ah.SQL_GEN_PROMPT


class TestUnknownFutureDrift:
    """The two known cases are special-cased; the NEXT drift must not need a code change."""

    def test_a_dropped_column_is_corrected_from_the_live_list(self, europe26):
        live = dict(europe26)
        live["dns"] = frozenset(europe26["dns"] - {"icann_tld"})
        p = _ah.render_sql_gen_prompt(live)
        assert "LIVE CATALOG CORRECTIONS" in p
        line = next(l for l in p.splitlines() if l.startswith("- dns: ") and "ALL its columns" in l)
        assert "icann_tld" not in line
        assert "query" in line

    def test_a_table_the_catalog_lacks_is_marked_unqueryable(self, europe26):
        live = {t: c for t, c in europe26.items() if t != "dhcp"}
        p = _ah.render_sql_gen_prompt(live)
        assert "- dhcp: does NOT exist in this database. Do not query it." in p

    def test_corrections_come_before_the_closing_instruction(self, europe26):
        live = {t: c for t, c in europe26.items() if t != "dhcp"}
        p = _ah.render_sql_gen_prompt(live)
        assert p.index("LIVE CATALOG CORRECTIONS") < p.index("Generate 1-3 SQL queries")
        assert p.rstrip().endswith("No markdown, no explanation.")


class TestCurrentSqlPrompt:
    def _patch(self, monkeypatch, live):
        calls = []

        async def _live():
            calls.append(1)
            return live

        monkeypatch.setattr(_ah, "live_columns", _live)
        return calls

    def test_unreadable_catalog_falls_back_to_the_static_prompt(self, monkeypatch, caplog):
        self._patch(monkeypatch, None)
        with caplog.at_level(logging.WARNING, logger="athena-hunter"):
            assert asyncio.run(_ah.current_sql_prompt()) == _ah.SQL_GEN_PROMPT
        assert "unreadable" in caplog.text

    def test_drift_is_logged_once_per_catalog_snapshot(self, monkeypatch, caplog, europe26):
        self._patch(monkeypatch, europe26)
        with caplog.at_level(logging.WARNING, logger="athena-hunter"):
            first = asyncio.run(_ah.current_sql_prompt())
            second = asyncio.run(_ah.current_sql_prompt())
        assert first is second
        assert caplog.text.count("disagrees with the live catalog") == 1
        assert "asset_classification" in caplog.text

    def test_generate_sql_sends_the_corrected_prompt(self, monkeypatch, europe26):
        self._patch(monkeypatch, europe26)
        sent = {}

        async def _llm(**kw):
            sent.update(kw)
            return '["SELECT COUNT(DISTINCT ip) FROM entity_context WHERE dt = \'2026-12-10\' LIMIT 1"]'

        monkeypatch.setattr(_ah, "llm_complete", _llm)
        iocs = {"ips": [], "domains": [], "uids": [], "md5s": [], "sha256s": []}
        asyncio.run(_ah.generate_sql("how many devices are connected", iocs, "2026-12-10"))
        assert "asset_classification_derived" in sent["system_prompt"]
        assert "user_ (NOTE" not in sent["system_prompt"]


def test_boot_checks_the_prompt_against_the_catalog(monkeypatch, caplog, europe26):
    """The drift line must show in the first seconds of the log, not wait for a first query."""
    from starlette.testclient import TestClient

    async def _live():
        return europe26

    monkeypatch.setattr(_ah, "live_columns", _live)
    with caplog.at_level(logging.WARNING, logger="athena-hunter"):
        with TestClient(_ah.app):
            pass
    assert "disagrees with the live catalog" in caplog.text
