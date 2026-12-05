"""Gates for the 15-minute refresh cycle: leases, blue/green builds, day selection, metadata."""
import importlib.util
import json
import os
import sys
import threading
from datetime import datetime, timezone

import pytest

_LAMBDA = os.path.join(os.path.dirname(__file__), "..", "..", "lambda")
sys.path.insert(0, _LAMBDA)
import build_ctl as c  # noqa: E402


class ClientError(Exception):
    def __init__(self, code):
        self.response = {"Error": {"Code": code}}


class FakeS3:
    """S3 with the conditional-write semantics the leases rely on."""
    def __init__(self):
        self.objs, self.n, self.lock = {}, 0, threading.Lock()

    def put_object(self, Bucket, Key, Body, IfNoneMatch=None, IfMatch=None, **kw):
        with self.lock:
            cur = self.objs.get(Key)
            if IfNoneMatch == "*" and cur is not None:
                raise ClientError("PreconditionFailed")
            if IfMatch is not None and (cur is None or cur[1] != IfMatch):
                raise ClientError("PreconditionFailed")
            self.n += 1
            self.objs[Key] = (Body, f'"e{self.n}"')

    def get_object(self, Bucket, Key):
        with self.lock:
            if Key not in self.objs:
                raise ClientError("NoSuchKey")
            b, e = self.objs[Key]

        class B:
            def read(self_inner): return b
        return {"Body": B(), "ETag": e}

    def delete_object(self, Bucket, Key):
        with self.lock:
            self.objs.pop(Key, None)

    def list_objects_v2(self, Bucket, Prefix, ContinuationToken=None):
        with self.lock:
            return {"Contents": [{"Key": k} for k in self.objs if k.startswith(Prefix)], "IsTruncated": False}


B, P = "b", "corelight/x/parquet"


def test_second_taker_is_refused_and_release_frees_it():
    s3 = FakeS3()
    t = c.acquire_lease(s3, B, P, "cycle-d", 60)
    assert t and c.acquire_lease(s3, B, P, "cycle-d", 60) is None
    c.release_lease(s3, B, P, "cycle-d", "not-the-token")
    assert c.acquire_lease(s3, B, P, "cycle-d", 60) is None, "a stranger's token must not release it"
    c.release_lease(s3, B, P, "cycle-d", t)
    assert c.acquire_lease(s3, B, P, "cycle-d", 60)


def test_expired_lease_is_taken_over_by_exactly_one_racer():
    s3 = FakeS3()
    assert c.acquire_lease(s3, B, P, "w", 10, now=1000)
    wins, ts = [], []

    def go():
        wins.append(c.acquire_lease(s3, B, P, "w", 10, now=5000))
    for _ in range(8):
        ts.append(threading.Thread(target=go)); ts[-1].start()
    [t.join() for t in ts]
    assert sum(1 for w in wins if w) == 1, wins


def test_concurrent_fresh_acquire_has_one_winner():
    s3 = FakeS3()
    wins = []
    ts = [threading.Thread(target=lambda: wins.append(c.acquire_lease(s3, B, P, "n", 60))) for _ in range(10)]
    [t.start() for t in ts]; [t.join() for t in ts]
    assert sum(1 for w in wins if w) == 1


def test_serving_tables_pick_one_newest_version_per_day():
    names = ["entity_context_2026_08_04", "entity_context_2026_08_05", "entity_context_2026_08_05_v200",
             "entity_context_2026_08_05_v100", "entity_context", "asset_classification_2026_08_05_v300", "conn"]
    got = c.serving_tables(names, "entity_context")
    assert got == ["entity_context_2026_08_04", "entity_context_2026_08_05_v200"]


def test_prune_keeps_the_serving_version_and_the_previous_one():
    names = ["t_2026_08_05", "t_2026_08_05_v100", "t_2026_08_05_v200", "t_2026_08_06_v1"]
    assert c.prunable(names, "t", "2026_08_05", keep=2) == ["t_2026_08_05"]
    assert c.prunable(names, "t", "2026_08_06", keep=2) == []


def test_previous_day_is_rebuilt_for_a_grace_period_after_midnight():
    assert c.days_to_build(datetime(2026, 8, 6, 0, 10, tzinfo=timezone.utc)) == ["2026-08-06", "2026-08-05"]
    assert c.days_to_build(datetime(2026, 8, 6, 2, 59, tzinfo=timezone.utc)) == ["2026-08-06", "2026-08-05"]
    assert c.days_to_build(datetime(2026, 8, 6, 3, 0, tzinfo=timezone.utc)) == ["2026-08-06"]


def test_dispatcher_waits_for_workers_and_reports_stragglers():
    s3 = FakeS3()
    clock = {"t": 0.0}
    c.write_marker(s3, B, P, "r1", "conn", "done")

    def sleep(_):
        clock["t"] += 5
        if clock["t"] >= 10:
            c.write_marker(s3, B, P, "r1", "dns", "done")
    r = c.wait_for_markers(s3, B, P, "r1", {"conn", "dns"}, deadline=100, sleep=sleep, now=lambda: clock["t"])
    assert r["pending"] == [] and set(r["done"]) == {"conn", "dns"}
    r = c.wait_for_markers(s3, B, P, "r1", {"conn", "dns", "ssl"}, deadline=20, sleep=sleep, now=lambda: clock["t"])
    assert r["pending"] == ["ssl"], "a worker that never finished must be reported, not hidden"


def test_meta_publishes_data_through_from_conn_not_the_slowest_table():
    s3 = FakeS3()
    m = c.write_meta(s3, B, P, "2026-08-05", watermarks={"conn": 1786057199.0, "notice": 1786000000.0},
                     builds={}, pending=[], started=1786057200.0, now=1786057260.0)
    assert m["data_through_utc"] == "2026-08-06 22:59:59" and m["cycle_seconds"] == 60.0
    assert m["data_through_ts"] == 1786057199.0
    assert json.loads(s3.objs[c.meta_key(P, "2026-08-05")][0])["watermarks_utc"]["notice"].startswith("2026-08-06")


# ── the Lambda module itself ────────────────────────────────────────────────

@pytest.fixture()
def refresh(monkeypatch):
    for k, v in {"REGION": "us-east-2", "S3_LOG_BUCKET": "b", "S3_LOG_PREFIX": "p", "S3_PARQUET_BUCKET": "b",
                 "GLUE_DATABASE": "d", "ATHENA_WORKGROUP": "w", "S3_PARQUET_PREFIX": "p/parquet"}.items():
        os.environ.setdefault(k, v)
    path = os.path.join(_LAMBDA, "athena_refresh_lambda_v6.py")
    spec = importlib.util.spec_from_file_location("refresh_cycle_mod", path)
    mod = importlib.util.module_from_spec(spec)
    try:
        spec.loader.exec_module(mod)
    except Exception as exc:
        pytest.skip(f"lambda deps unavailable: {exc}")
    return mod


def test_stable_view_unions_only_the_newest_version_of_each_day(refresh, monkeypatch):
    cols = {"ip", "dt"}
    monkeypatch.setattr(refresh, "_catalog_columns", lambda: {
        "entity_context_2026_08_04": cols, "entity_context_2026_08_05": cols,
        "entity_context_2026_08_05_v200": cols, "entity_context_2026_08_05_v100": cols, "conn": {"dt"}})
    ddl = refresh._stable_view_ddl("entity_context", "entity_context_2026_08_05_v200")
    assert ddl.count("SELECT") == 2 and "_v200" in ddl and "_v100" not in ddl and "_08_05 " not in ddl.replace("_v200", "")


def test_overlapping_cycle_stands_down_without_touching_anything(refresh, monkeypatch):
    fake = FakeS3()
    monkeypatch.setattr(refresh, "s3", fake)
    assert c.acquire_lease(fake, "b", refresh.CTL_BASE, "cycle-2026-08-05", 900)
    called = []
    monkeypatch.setattr(refresh, "get_log_types_in_s3", lambda d: called.append(d) or {"conn"})
    assert refresh.dispatch_for_date("2026-08-05")["status"] == "skipped_cycle_running"
    assert not called


def test_duplicate_worker_does_not_load_twice(refresh, monkeypatch):
    fake = FakeS3()
    monkeypatch.setattr(refresh, "s3", fake)
    loads = []
    monkeypatch.setattr(refresh, "_process_single_locked", lambda lt, d: loads.append((lt, d)) or {"status": "loaded"})
    assert c.acquire_lease(fake, "b", refresh.CTL_BASE, "load-conn-2026-08-05", 900)
    assert refresh.process_single("conn", "2026-08-05", None, "r1")["status"] == "skipped_load_running"
    assert not loads


def test_worker_always_writes_its_marker_even_when_the_load_raises(refresh, monkeypatch):
    fake = FakeS3()
    monkeypatch.setattr(refresh, "s3", fake)

    def boom(lt, d):
        raise RuntimeError("athena exploded")
    monkeypatch.setattr(refresh, "_process_single_locked", boom)
    with pytest.raises(RuntimeError):
        refresh.process_single("conn", "2026-08-05", None, "r9")
    assert any(k.endswith("/run/r9/conn.json") for k in fake.objs), "dispatcher would wait the full deadline"
    assert not any("lease/load-conn" in k for k in fake.objs), "a failed load must free its lease"


def test_failed_build_leaves_the_serving_table_alone(refresh, monkeypatch):
    mod = type("M", (), {"table_name": staticmethod(lambda d: "entity_context_2026_08_05"),
                         "build_ctas": staticmethod(lambda db, d, cat: f"CREATE TABLE {db}.entity_context_2026_08_05 AS SELECT 1")})
    monkeypatch.setattr(refresh, "_catalog_columns", lambda: {"conn": {"dt"}})
    ran, dropped = [], []
    monkeypatch.setattr(refresh, "run_athena_query", lambda q, timeout=0, retries=0: (ran.append(q) or ("id", "FAILED", "boom")))
    monkeypatch.setattr(refresh, "_drop_and_delete", lambda t: dropped.append(t))
    r = refresh._build_versioned(mod, "entity_context", "2026-08-05")
    assert r["built"] is False
    assert len(ran) == 1 and "DROP" not in ran[0] and "entity_context_2026_08_05_v" in ran[0]
    assert dropped and dropped[0].startswith("entity_context_2026_08_05_v"), "the half-built table is cleaned up"


def _ac_module(day="2026_12_05"):
    return type("M", (), {
        "table_name": staticmethod(lambda d: f"asset_classification_{d.replace('-', '_')}"),
        "build_ctas": staticmethod(lambda db, d, cat:
                                   f"CREATE TABLE {db}.asset_classification_{d.replace('-', '_')} AS SELECT 1")})


def test_a_raw_asset_log_does_not_stop_the_derived_build_it_moves_to_a_new_name(refresh, monkeypatch):
    """Europe 2026: the sensor emits a RAW `asset_classification` (ip, device_type, brand...; no
    hostname). The derived build used to be skipped, so entity_context read the raw table and failed
    COLUMN_NOT_FOUND every cycle. It now serves as `asset_classification_derived`."""
    cats = [{"asset_classification": {"ip", "device_type", "dt"}, "conn": {"dt"}}]
    monkeypatch.setattr(refresh, "_catalog_columns", lambda: cats[0])
    ran = []
    monkeypatch.setattr(refresh, "run_athena_query",
                        lambda q, timeout=0, retries=0: (ran.append(q) or ("i", "SUCCEEDED", None)))
    monkeypatch.setattr(refresh, "_stable_view_ddl", lambda stable, table: f"VIEW {stable} <- {table}")
    r = refresh._build_versioned(_ac_module(), "asset_classification", "2026-12-05")
    assert r["built"] is True and r["stable"] == "asset_classification_derived"
    assert "asset_classification_derived_2026_12_05_v" in ran[0], "CTAS targets the new name"
    assert "asset_classification_2026_12_05" not in ran[0].replace("asset_classification_derived_2026_12_05", "")
    assert ran[1].startswith("VIEW asset_classification_derived <- asset_classification_derived_2026_12_05_v")
    assert not any("DROP" in q and " asset_classification " in q for q in ran), "the raw table is untouched"


def test_the_raw_table_is_never_dropped_or_overwritten(refresh, monkeypatch):
    monkeypatch.setattr(refresh, "_catalog_columns", lambda: {"asset_classification": {"ip", "dt"}})
    ran = []
    monkeypatch.setattr(refresh, "run_athena_query", lambda q, **k: (ran.append(q) or ("i", "SUCCEEDED", None)))
    monkeypatch.setattr(refresh, "_stable_view_ddl", lambda s, t: "V")
    dropped = []
    monkeypatch.setattr(refresh, "_drop_and_delete", lambda t: dropped.append(t))
    refresh._build_versioned(_ac_module(), "asset_classification", "2026-12-05")
    assert "asset_classification" not in dropped
    assert not any(q.startswith("DROP") for q in ran)


def test_no_raw_log_means_the_normal_name_is_used(refresh, monkeypatch):
    monkeypatch.setattr(refresh, "_catalog_columns", lambda: {"conn": {"dt"}})
    monkeypatch.setattr(refresh, "run_athena_query", lambda q, **k: ("i", "SUCCEEDED", None))
    monkeypatch.setattr(refresh, "_stable_view_ddl", lambda s, t: "V")
    r = refresh._build_versioned(_ac_module(), "asset_classification", "2026-12-05")
    assert r["built"] is True and r["stable"] == "asset_classification"


def test_other_labels_still_report_a_collision_instead_of_moving(refresh, monkeypatch):
    """Only labels we know how to relocate move. entity_context/device_links/host_facts keep the old
    skip, because a reader of those names would not know to look for a renamed one."""
    mod = type("M", (), {"table_name": staticmethod(lambda d: "entity_context_2026_12_05"),
                         "build_ctas": staticmethod(lambda db, d, cat: "CREATE TABLE x AS SELECT 1")})
    monkeypatch.setattr(refresh, "_catalog_columns", lambda: {"entity_context": {"ip", "dt"}})
    ran = []
    monkeypatch.setattr(refresh, "run_athena_query", lambda *a, **k: ran.append(a) or ("i", "SUCCEEDED", None))
    r = refresh._build_versioned(mod, "entity_context", "2026-12-05")
    assert r["built"] is False and r["reason"].startswith("name_collision_with_raw_log") and not ran


def test_derived_stable_name_only_moves_a_collided_known_label(refresh):
    assert refresh.derived_stable_name("asset_classification", {"asset_classification": set()}) == "asset_classification_derived"
    assert refresh.derived_stable_name("asset_classification", {"conn": set()}) == "asset_classification"
    assert refresh.derived_stable_name("entity_context", {"entity_context": set()}) == "entity_context"


def test_markers_are_cleared_after_a_cycle():
    s3 = FakeS3()
    for lt in ("conn", "dns", "ssl"):
        c.write_marker(s3, B, P, "r5", lt, "done")
    c.write_marker(s3, B, P, "r6", "conn", "done")
    assert c.clear_markers(s3, B, P, "r5") == 3
    assert [k for k in s3.objs if "/run/r5/" in k] == [] and any("/run/r6/" in k for k in s3.objs)


def test_data_through_is_read_before_the_derived_builds_not_after(refresh):
    import inspect
    body = inspect.getsource(refresh._dispatch_locked)
    assert body.index("watermarks_at_build = ") < body.index("rebuild_derived_views()") \
        < body.index("write_meta("), "the cut-off must be captured before the builds start"
    assert "watermarks=watermarks_at_build" in body
