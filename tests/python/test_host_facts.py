"""host_facts: SQL shape and graceful degradation. Equivalence with raw conn was measured live."""
import os, sys
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "..", "lambda"))
import host_facts as hf

CAT = {"conn": {"id_orig_h", "id_resp_h", "id_resp_p", "ts_datetime", "dt"},
       "http": {"id_orig_h", "id_resp_h", "dt"}, "ssl": {"id_orig_h", "id_resp_h", "dt"}}


def test_needs_conn():
    assert hf.build_host_facts_sql("d", "2026-08-05", {"dns": {"dt"}}) is None


def test_every_source_is_day_filtered():
    sql = hf.build_host_facts_sql("d", "2026-08-05", CAT)
    assert sql.count("dt = '2026-08-05'") >= 7 and "WHERE dt" in sql


def test_missing_http_or_ssl_degrades_to_zero_not_failure():
    sql = hf.build_host_facts_sql("d", "2026-08-05", {"conn": CAT["conn"]})
    assert "CAST(0 AS BIGINT) http_rows" in sql and "CAST(0 AS BIGINT) ssl_rows" in sql and "d.http" not in sql


def test_a_host_talking_to_itself_is_not_counted_twice():
    sql = hf.build_host_facts_sql("d", "2026-08-05", CAT)
    assert sql.count("id_resp_h <> id_orig_h") == 3


def test_hourly_is_ordered_and_bounded():
    assert "ORDER BY h" in hf.build_host_facts_sql("d", "2026-08-05", CAT) and hf._HOURS == 48


def test_table_name_matches_the_versioned_view_scheme():
    assert hf.table_name("2026-08-05") == "host_facts_2026_08_05"
    assert hf.build_ctas("d", "2026-08-05", CAT).startswith("CREATE TABLE d.host_facts_2026_08_05 AS")
