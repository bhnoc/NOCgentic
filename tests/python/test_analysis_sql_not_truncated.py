"""The SQL shown to the analysis model must never be cut inside its time bounds.

Live failure (Europe 2026, Sol): `[:300]` of a long explicit-column query ended at
"... AND ts <= 1796484", right after "ts >= 1796398340". The analysis model read the
window as ending before it began and told the analyst the lookup "did not cover a valid
time window", discarding a correct empty result at 0.15 confidence.
"""
import importlib.util
import os
import re
import sys

import pytest

_HUNTER = os.path.join(os.path.dirname(__file__), "..", "..", "agents", "athena-hunter", "main.py")


@pytest.fixture(scope="module")
def hunter():
    spec = importlib.util.spec_from_file_location("hunter_sql_trunc", _HUNTER)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


_LIVE = (
    "SELECT ts_datetime, uid, id_orig_h, id_orig_p, id_resp_h, id_resp_p, proto, service, "
    "duration, orig_bytes, resp_bytes, conn_state, id_orig_network_name, id_resp_network_name, "
    "remote_organization, remote_country FROM conn WHERE dt IN ('2026-12-05', '2026-12-04') "
    "AND ts >= 1796398340 AND ts <= 1796484740 AND (id_orig_h = '10.220.44.9' OR "
    "id_resp_h = '10.220.44.9') ORDER BY ts DESC LIMIT 200"
)


def test_the_live_query_is_the_one_the_old_cut_broke():
    assert len(_LIVE) > 300 and _LIVE[:300].rstrip().endswith("ts <= 1796484")


def test_the_time_bounds_survive_whole(hunter):
    out = hunter._sql_for_analysis(_LIVE)
    assert "ts >= 1796398340" in out and "ts <= 1796484740" in out
    assert "LIMIT 200" in out and "10.220.44.9" in out


def test_a_short_query_is_unchanged_apart_from_whitespace(hunter):
    assert hunter._sql_for_analysis("SELECT  a\n FROM t  WHERE x=1") == "SELECT a FROM t WHERE x=1"


def test_the_select_list_is_what_gets_dropped(hunter):
    out = hunter._sql_for_analysis(_LIVE, limit=300)
    assert out.startswith("SELECT ...") and " FROM conn WHERE " in out


def test_an_oversized_where_cuts_at_a_word_boundary_with_a_marker(hunter):
    big = "SELECT a FROM t WHERE " + " OR ".join(f"x = '{i}'" for i in range(400))
    out = hunter._sql_for_analysis(big, limit=200)
    assert out.endswith("...[truncated]") and len(out) <= 220
    assert not re.search(r"\d\.\.\.\[truncated\]$", out), "cut in the middle of a token"


@pytest.mark.parametrize("n", [100, 299, 300, 301, 600, 1199, 1200, 1201, 5000])
def test_never_cuts_a_number_in_half(hunter, n):
    sql = "SELECT * FROM conn WHERE dt = '2026-12-05' AND " + ("a = 1 AND " * (n // 10)) + \
          "ts >= 1796398340 AND ts <= 1796484740 LIMIT 5"
    out = hunter._sql_for_analysis(sql)
    for num in re.findall(r"\b\d{6,}\b", out):
        assert num in ("1796398340", "1796484740"), f"partial number {num!r}"
