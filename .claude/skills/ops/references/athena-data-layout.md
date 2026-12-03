# Athena data layout (bucket, partitions, views)

Read this before touching the lake.

> The re-dated "demo day" seeding procedure that used to live here is **gone**, along with
> `scripts/redate_slice.py`. That driver deleted the target `dt=` partition from Glue and S3
> before every insert, and the only thing keeping it off real data was a hardcoded bucket name
> pointing at a bucket that no longer exists. A runbook that says "edit these constants and
> run it" one paragraph away from a partition delete is a foot-gun — and at a live show the
> real capture already populates today's partition, so there is nothing to seed. If a dev
> slice is ever wanted again, do it against a SEPARATE throwaway bucket.

## How the data is laid out

- Athena DB + workgroup are **per show** (the live values are `ATHENA_DATABASE` /
  `ATHENA_WORKGROUP` in `.env.s3`; see `../../deploy/references/event-edition.md`), region
  **`us-east-2`**. A
  Glue call against `us-west-2` returns `EntityNotFoundException`, which reads like a missing
  table rather than a wrong region — so check the region first when that appears. The
  `athena-hunter` / `alert-triage` agents query this DB directly (the containers use the temp
  creds from `.env.s3`, not the app URL).
- Tables live in bucket **`blackhatnoc`**, Hive-partitioned by **`dt=YYYY-MM-DD`**. The
  partition is the *ingestion* date, so one partition's `ts_datetime` can sprawl across a
  couple of calendar days — pick a window by inspecting `ts_datetime`, not by trusting `dt`.
- **Time columns that matter:** `ts` (epoch **double**) and `ts_datetime` (**string**,
  `'%Y-%m-%d %H:%i:%s'`). Those are the only two the app reads. Other `*_time` columns
  (`http.trans_time`, `dhcp.lease_time`, `ntp.*_time`, `ocsp.*`) are durations or
  protocol-internal stamps — leave them alone.
- **`alerts`, `uid_lookup`, `fuid_lookup` are VIEWS** (`TableType=VIRTUAL_VIEW`) over base
  tables (`notice`, `suricata_corelight`, `conn`, `dns`, …). Do **not** copy them — they
  auto-populate once the base tables have the new partition.
- **`corelight_raw` has no `ts_datetime`**, so it can't be windowed at all. The dashboard
  doesn't use it; ignore it.

## Picking a window with a histogram

Useful for any windowed query. `conn` is ~65% of a day's bytes; rough dial ~0.5 GB/hour.

```sql
SELECT substr(ts_datetime,1,13) AS date_hr, COUNT(*) rows
FROM conn WHERE dt='<DT>' GROUP BY 1 ORDER BY 1;
```

> Athena gotcha: do not `SELECT from_unixtime(ts)` on its own. It serializes a `timestamp(3)`
> and errors. Wrap it in `date_format(...)` to get a string.
