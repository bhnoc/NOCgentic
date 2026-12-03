"""Per-host, per-day facts an analyst question needs on the first query, pre-aggregated.

`entity_context` says WHO a host is. This says WHAT it did, in the shapes PostCog's facts block
asks for on every host question: hourly activity, protocol visibility, and the two scan-shape
inputs (how many ports it hit on its busiest target, how many distinct hosts/ports it reached).

Each is a plain per-host aggregate over `conn`/`http`/`ssl` for one day, rebuilt by the same
15-minute cycle as the other derived tables. Hourly counts and row counts are ADDITIVE, so a
reader can add the rows loaded after the build (its live tail) and get the exact total. The two
distinct-count figures are NOT additive; they are published so a reader can PROVE a host is far
from any scan threshold (base + tail connections still under it) and skip the raw query, and
must fall back to the raw query whenever it cannot prove that.
"""

_HOURS = 48


def table_name(date_str: str) -> str:
    return f"host_facts_{date_str.replace('-', '_')}"


def build_host_facts_sql(database: str, date_str: str, tables: dict[str, set]) -> str | None:
    if "conn" not in tables:
        return None
    have = lambda t, *cols: t in tables and all(c in tables[t] for c in cols)  # noqa: E731
    http = (f"""SELECT ip, SUM(n) http_rows FROM (
    SELECT id_orig_h ip, COUNT(*) n FROM {database}.http WHERE dt = '{date_str}' AND id_orig_h IS NOT NULL GROUP BY 1
    UNION ALL
    SELECT id_resp_h ip, COUNT(*) n FROM {database}.http WHERE dt = '{date_str}' AND id_resp_h IS NOT NULL AND id_resp_h <> id_orig_h GROUP BY 1
  ) GROUP BY ip""" if have("http", "id_orig_h", "id_resp_h") else None)
    ssl = (f"""SELECT ip, SUM(n) ssl_rows FROM (
    SELECT id_orig_h ip, COUNT(*) n FROM {database}.ssl WHERE dt = '{date_str}' AND id_orig_h IS NOT NULL GROUP BY 1
    UNION ALL
    SELECT id_resp_h ip, COUNT(*) n FROM {database}.ssl WHERE dt = '{date_str}' AND id_resp_h IS NOT NULL AND id_resp_h <> id_orig_h GROUP BY 1
  ) GROUP BY ip""" if have("ssl", "id_orig_h", "id_resp_h") else None)
    ctes = [f"""hr AS (
  SELECT ip,
         ARRAY_JOIN(SLICE(ARRAY_AGG(h || '=' || CAST(c AS VARCHAR) ORDER BY h), 1, {_HOURS}), ';') hourly
  FROM (
    SELECT ip, h, SUM(c) c FROM (
      SELECT id_orig_h ip, substr(ts_datetime, 1, 13) h, COUNT(*) c
      FROM {database}.conn WHERE dt = '{date_str}' AND id_orig_h IS NOT NULL GROUP BY 1, 2
      UNION ALL
      SELECT id_resp_h ip, substr(ts_datetime, 1, 13) h, COUNT(*) c
      FROM {database}.conn WHERE dt = '{date_str}' AND id_resp_h IS NOT NULL AND id_resp_h <> id_orig_h GROUP BY 1, 2
    ) GROUP BY ip, h
  ) GROUP BY ip
)""", f"""fo AS (
  SELECT ip, MAX(ports) max_ports_per_target, SUM(ports) sum_target_ports FROM (
    SELECT id_orig_h ip, id_resp_h, COUNT(DISTINCT id_resp_p) ports
    FROM {database}.conn WHERE dt = '{date_str}' AND id_orig_h IS NOT NULL GROUP BY 1, 2
  ) GROUP BY ip
)""", f"""fan AS (
  SELECT id_orig_h ip, COUNT(DISTINCT id_resp_h) fanout_hosts, COUNT(DISTINCT id_resp_p) fanout_ports
  FROM {database}.conn WHERE dt = '{date_str}' AND id_orig_h IS NOT NULL GROUP BY 1
)"""]
    if http:
        ctes.append(f"hp AS (\n  {http}\n)")
    if ssl:
        ctes.append(f"sl AS (\n  {ssl}\n)")
    sel = ["hr.ip ip", "hr.hourly hourly", "fo.max_ports_per_target max_ports_per_target",
           "fan.fanout_hosts fanout_hosts", "fan.fanout_ports fanout_ports",
           "COALESCE(hp.http_rows, 0) http_rows" if http else "CAST(0 AS BIGINT) http_rows",
           "COALESCE(sl.ssl_rows, 0) ssl_rows" if ssl else "CAST(0 AS BIGINT) ssl_rows",
           f"'{date_str}' dt"]
    joins = ["LEFT JOIN fo ON fo.ip = hr.ip", "LEFT JOIN fan ON fan.ip = hr.ip"]
    if http:
        joins.append("LEFT JOIN hp ON hp.ip = hr.ip")
    if ssl:
        joins.append("LEFT JOIN sl ON sl.ip = hr.ip")
    return "WITH " + ",\n".join(ctes) + "\nSELECT " + ", ".join(sel) + "\nFROM hr\n" + "\n".join(joins)


def build_ctas(database: str, date_str: str, tables: dict[str, set]) -> str | None:
    body = build_host_facts_sql(database, date_str, tables)
    if not body:
        return None
    return f"CREATE TABLE {database}.{table_name(date_str)} AS\n{body}"
