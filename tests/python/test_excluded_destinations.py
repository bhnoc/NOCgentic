"""Gate for the excluded-destination policy (Black Hat's own sites).

Background: the Corelight decrypt feed logs registration traffic in the clear, so an
attendee's hunt surfaced Stripe client secrets and POST-body credentials from
blackhatonsite.informafestivals.com (86.28.74.226). Rows touching those destinations must
never leave the data layer, whichever column carries the evidence.
"""

import os
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "..", "agents", "shared"))

import ipscope  # noqa: E402
from athena_client import exclude_destinations, sanitize_sql  # noqa: E402

REG_IP = "86.28.74.226"
REG_HOST = "blackhatonsite.informafestivals.com"


@pytest.fixture(autouse=True)
def _learned_ip():
    """The server address is per show and learned from DNS; simulate a learned one."""
    ipscope.set_learned_excluded_ips([REG_IP])
    yield
    ipscope.set_learned_excluded_ips([])


class TestRowFilter:
    def test_row_with_excluded_ip_is_dropped(self):
        assert not ipscope.row_in_scope({"id_resp_h": REG_IP, "n": "1"})

    def test_row_with_excluded_ip_in_free_text_is_dropped(self):
        assert not ipscope.row_in_scope({"alert_detail": f"POST to {REG_IP}:443"})

    @pytest.mark.parametrize(
        "host",
        [
            REG_HOST,
            f"{REG_HOST}:443",
            "BLACKHAT.COM",
            "www.blackhat.com",
            "informafestivals.printercloud5.com:443",
            "blackhatonsite-informafestivals.avolio.tech",
            f"https://{REG_HOST}/europe/2026/login",
        ],
    )
    def test_row_naming_excluded_host_is_dropped_whatever_the_column(self, host):
        assert not ipscope.row_in_scope({"whatever_alias": host})

    @pytest.mark.parametrize(
        "value", ["notblackhat.com", "example.com", "86.28.74.2260", "186.28.74.226"]
    )
    def test_lookalikes_are_not_excluded(self, value):
        assert ipscope.row_in_scope({"v": value})

    def test_leading_zero_form_of_excluded_ip_is_caught(self):
        assert not ipscope.row_in_scope({"v": "086.028.074.226"})

    def test_filter_rows_keeps_the_rest(self):
        rows = [{"h": "8.8.8.8"}, {"h": REG_IP}, {"h": "x." + REG_HOST}]
        assert ipscope.filter_rows(rows) == [{"h": "8.8.8.8"}]


class TestSqlRewrite:
    def _rewritten(self, sql):
        return exclude_destinations(sanitize_sql(sql))

    def test_leak_query_without_host_column_is_filtered_inside_the_query(self):
        """The row filter cannot see this row (no host/IP selected); the query must exclude it."""
        out = self._rewritten(
            "SELECT uri FROM http WHERE dt = '2026-12-09' AND lower(uri) LIKE '%secret%'"
        )
        assert f"COALESCE(id_resp_h, '') NOT IN ('{REG_IP}')" in out
        assert "NOT REGEXP_LIKE(LOWER(COALESCE(host, ''))" in out
        assert "FROM (SELECT * FROM http WHERE" in out
        # the caller's own predicates stay outside the wrapper
        assert out.rstrip().endswith("LIKE '%secret%'")

    def test_alias_is_preserved_for_qualified_columns(self):
        out = self._rewritten("SELECT h.uri FROM http h WHERE h.dt = 'x'")
        assert ") AS h WHERE h.dt = 'x'" in out

    def test_as_alias_and_unaliased_qualified_refs(self):
        assert ") AS h WHERE" in self._rewritten("SELECT h.uri FROM http AS h WHERE h.dt = 'x'")
        # no alias: `http.uri` must still resolve, so the wrapper is aliased as the table
        assert ") AS http WHERE" in self._rewritten("SELECT http.uri FROM http WHERE http.dt = 'x'")

    def test_every_table_in_a_join_is_wrapped(self):
        out = self._rewritten(
            "SELECT c.id_orig_h FROM conn c JOIN ssl s ON c.uid = s.uid "
            "LEFT JOIN alerts a ON a.uid = c.uid WHERE c.dt = 'x'"
        )
        assert out.count("(SELECT * FROM") == 3
        assert "COALESCE(server_name, '')" in out
        assert "COALESCE(resp_h, '')" in out

    def test_subquery_references_are_wrapped(self):
        out = self._rewritten(
            "SELECT * FROM dns WHERE uid IN (SELECT uid FROM conn WHERE dt = 'x')"
        )
        assert out.count("(SELECT * FROM") == 2

    def test_database_qualified_and_quoted_table_is_wrapped(self):
        import athena_client

        db = athena_client.ATHENA_DATABASE
        assert "(SELECT * FROM http WHERE" in self._rewritten(f"SELECT 1 FROM {db}.http")
        assert "(SELECT * FROM http WHERE" in self._rewritten('SELECT 1 FROM "http"')

    def test_comma_join_is_refused_not_bypassed(self):
        with pytest.raises(ValueError, match="Comma joins"):
            self._rewritten("SELECT 1 FROM alerts a, http h WHERE a.uid = h.uid")

    def test_unrelated_tokens_are_left_alone(self):
        sql = "SELECT service, conn_state, 'http' AS p FROM conn_summary WHERE service = 'http'"
        assert exclude_destinations(sql) == sql

    def test_table_not_in_the_map_is_left_to_the_row_filter(self):
        sql = "SELECT * FROM dhcp WHERE dt = 'x'"
        assert exclude_destinations(sql) == sql

    def test_dns_is_filtered_on_the_queried_name(self):
        out = self._rewritten("SELECT query FROM dns WHERE dt = 'x'")
        assert "COALESCE(query, '')" in out and "id_resp_h" not in out

    def test_domain_regex_matches_name_subdomain_port_only(self):
        import re

        rx = re.compile(ipscope.excluded_dest_domain_regex())
        for hit in (REG_HOST, "informafestivals.com", f"{REG_HOST}:443", "a.b.blackhat.com."):
            assert rx.search(hit.lower()), hit
        for miss in ("notblackhat.com", "blackhat.com.evil.net", "example.com", "bhnoc.com"):
            assert not rx.search(miss), miss


class TestEnvExtension:
    def test_env_adds_to_builtins_never_replaces(self):
        ips = ipscope._excluded_ips_from_env("203.0.113.9, 2001:db8::1")
        assert ips == {"203.0.113.9", "2001:db8::1"}
        doms = ipscope._excluded_domains_from_env("*.Example.org other.example.net")
        assert "blackhat.com" in doms and "example.org" in doms and "other.example.net" in doms

    @pytest.mark.parametrize("bad", ["not-an-ip", "300.1.1.1"])
    def test_bad_ip_fails_loudly(self, bad):
        with pytest.raises(ValueError, match="EXCLUDED_DEST_IPS"):
            ipscope._excluded_ips_from_env(bad)

    @pytest.mark.parametrize("bad", ["localhost", "-bad.com", "a_b.com", "x'.com"])
    def test_bad_domain_fails_loudly(self, bad):
        with pytest.raises(ValueError, match="EXCLUDED_DEST_DOMAINS"):
            ipscope._excluded_domains_from_env(bad)


class TestLearnedAddresses:
    def test_no_address_is_hardcoded(self):
        ipscope.set_learned_excluded_ips([])
        assert not ipscope.excluded_dest_ips() - ipscope._PINNED_EXCLUDED_IPS
        assert ipscope.row_in_scope({"id_resp_h": REG_IP})

    def test_learned_set_is_replaced_not_accumulated(self):
        ipscope.set_learned_excluded_ips(["10.220.40.9"])
        assert not ipscope.row_in_scope({"id_resp_h": "10.220.40.9"})
        assert ipscope.row_in_scope({"id_resp_h": REG_IP})

    def test_learner_query_passes_the_sql_guard_and_targets_only_excluded_names(self):
        import athena_client

        sql = sanitize_sql(athena_client._learn_sql())
        assert "COUNT_IF(NOT REGEXP_LIKE(q," in sql and "= 0" in sql
        assert "FROM dns d" in sql

    def test_no_ip_clause_when_nothing_is_learned(self):
        import athena_client

        ipscope.set_learned_excluded_ips([])
        out = exclude_destinations("SELECT 1 FROM conn WHERE dt = 'x'")
        assert "NOT IN ()" not in out
