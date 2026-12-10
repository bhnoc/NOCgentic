"""The prompt may only point the model at SQL shapes the query checker accepts.

2026-12-10: "highest frequency IP" was generated as a UNION of id_orig_h and id_resp_h and
rejected by sanitize_sql, which rejects UNION on purpose (a UNION is how a second SELECT is
stitched onto a query). The checker stays strict; the prompt now teaches the unpivot instead.
"""

from __future__ import annotations

import pytest

from conftest import load_agent_main

import athena_client

_ah = load_agent_main("athena-hunter", "athena_hunter_main")

_UNNEST = (
    "SELECT t.ip, COUNT(*) AS c FROM conn CROSS JOIN UNNEST(ARRAY[id_orig_h, id_resp_h]) AS t(ip) "
    "WHERE dt IN ('2026-12-10') GROUP BY t.ip ORDER BY c DESC LIMIT 20"
)


def test_the_unnest_the_prompt_recommends_passes_the_checker():
    athena_client.sanitize_sql(_UNNEST)


@pytest.mark.parametrize("kw", ["UNION", "UNION ALL"])
def test_union_is_still_rejected(kw):
    sql = f"SELECT id_orig_h FROM conn WHERE dt = '2026-12-10' {kw} SELECT id_resp_h FROM conn WHERE dt = '2026-12-10'"
    with pytest.raises(ValueError, match="UNION"):
        athena_client.sanitize_sql(sql)


def test_the_prompt_teaches_the_alternative_and_the_inventory_table():
    p = _ah.SQL_GEN_PROMPT
    assert "UNION and UNION ALL are rejected" in p
    assert "CROSS JOIN UNNEST(ARRAY[id_orig_h, id_resp_h])" in p
    assert "entity_context (one row per host per day, NO ts" in p
