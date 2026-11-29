"""独立审计：投影层（projection）对原版 AW 的写入语义。

AW 侧事实（aw-server-rust 6fd29025 ``aw-datastore/src/datastore.rs``）：
``events.id INTEGER PRIMARY KEY AUTOINCREMENT`` 是**跨 bucket 的单一全局
rowid 空间**，``insert_events`` 执行 ``INSERT OR REPLACE`` 且使用客户端的
``event.id``；因此写错 id 会覆盖或搬移别的 bucket 的行。

本文件用内存假 AW 复刻这一语义（含全局 id 与 REPLACE），只喂合成数据，
不连接真实 AW。

运行：PYTHONPATH=src python3 -m unittest tests.test_audit_projection -v
"""
from __future__ import annotations

import copy
import json
from pathlib import Path
import sqlite3
import tempfile
import unittest

from aw_cloud_sync.ledger import Ledger
from aw_cloud_sync.projection import (RESERVED_BASE, AwError, Projector, ProjectionError,
                                      Store, duration_ns, duration_wire, iso_from_ns,
                                      timestamp_ns)


def batch(revision=1, duration=10, batch_id="batch-1", epoch="epoch-1",
          bucket="aw-watcher-window_h", host="h", data=None):
    return {"protocol": 1, "epoch": epoch, "batch_id": batch_id, "buckets": [{
        "id": bucket, "metadata": {"type": "currentwindow", "client": "aw-watcher-window",
                                  "hostname": host},
        "events": [{"id": 123, "revision": revision, "event": {
            "timestamp": "2026-11-19T09:00:00Z", "duration": duration,
            "data": data if data is not None else {"app": "editor", "title": "synthetic"}}}]
    }]}


class FakeAw:
    """Minimal AW replica: one global id space, INSERT OR REPLACE semantics."""

    def __init__(self):
        self.buckets: dict[str, dict] = {}
        self.events: dict[int, tuple[str, dict]] = {}
        self.next_id = 1
        self.writes = 0

    # -- AW endpoints used by the projector --------------------------------
    def list_buckets(self):
        return {name: dict(bucket["metadata"]) for name, bucket in self.buckets.items()}

    def event_count(self, bucket):
        return sum(1 for name, _ in self.events.values() if name == bucket)

    def create_bucket(self, bucket, metadata, data):
        if bucket in self.buckets:
            return "existing"
        self.buckets[bucket] = {"metadata": dict(metadata), "data": data}
        return "created"

    def get_bucket(self, bucket):
        entry = self.buckets.get(bucket)
        return dict(entry["metadata"]) if entry else None

    def insert_events(self, bucket, events):
        self.writes += 1
        stored = []
        for event in events:
            payload = {"timestamp": event["timestamp"], "duration": event["duration"],
                       "data": copy.deepcopy(event["data"])}
            event_id = event.get("id")
            if event_id is None:
                event_id = self.next_id
                self.next_id += 1
            else:
                # INSERT OR REPLACE: the row moves to this bucket, id unchanged.
                self.events.pop(int(event_id), None)
            self.events[int(event_id)] = (bucket, payload)
            stored.append({"id": int(event_id), **copy.deepcopy(payload)})
        return stored

    def get_event(self, bucket, event_id):
        entry = self.events.get(int(event_id))
        if entry is None or entry[0] != bucket:
            return None
        return {"id": int(event_id), **copy.deepcopy(entry[1])}

    def events_in(self, bucket, start_ns, end_ns):
        result = []
        for event_id, (name, payload) in self.events.items():
            if name != bucket:
                continue
            start = timestamp_ns(payload["timestamp"])
            end = start + duration_ns(payload["duration"])
            if start < end_ns and end > start_ns:
                result.append({"id": event_id, **copy.deepcopy(payload)})
        return result

    def all_events(self, bucket):
        return [{"id": event_id, **copy.deepcopy(payload)}
                for event_id, (name, payload) in self.events.items() if name == bucket]

    # -- test helpers ------------------------------------------------------
    def plant(self, bucket, event_id, payload):
        self.buckets.setdefault(bucket, {"metadata": {}, "data": {}})
        self.events[event_id] = (bucket, copy.deepcopy(payload))


class ProjectionBase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        root = Path(self.tmp.name)
        self.ledger = Ledger(root / "ledger.sqlite")
        self.store = Store(root / "projection.sqlite")
        self.aw = FakeAw()
        self.projector = Projector(self.ledger, self.store, self.aw, batch=200,
                                   clock=lambda: 0.0)

    def tearDown(self):
        self.tmp.cleanup()

    def accept(self, **kwargs):
        return self.ledger.accept("pc-a", batch(**kwargs))

    def sync(self):
        return self.projector.sync()

    def cloud_rows(self):
        with self.store.connect() as db:
            return [dict(row) for row in db.execute("SELECT * FROM cloud_events")]

    def cloud_bucket_of(self, row):
        bucket = self.store.bucket_row(row["device"], row["epoch"], row["bucket"])
        return bucket["cloud_bucket"]


class TargetingTests(ProjectionBase):
    def test_reserved_ids_are_used_and_never_the_source_id(self):
        self.accept()
        self.sync()
        row, = self.cloud_rows()
        self.assertGreaterEqual(row["cloud_id"], RESERVED_BASE)
        self.assertNotEqual(row["cloud_id"], 123)
        self.assertEqual(list(self.aw.events), [row["cloud_id"]])
        self.assertEqual(row["applied_revision"], 1)

    def test_bucket_metadata_and_origin_marker_are_written(self):
        self.accept()
        self.sync()
        name, = self.aw.buckets
        metadata = self.aw.buckets[name]["metadata"]
        self.assertEqual(metadata, {"type": "currentwindow", "client": "aw-watcher-window",
                                    "hostname": "h"})
        self.assertEqual(self.aw.buckets[name]["data"]["aw_cloud_sync"]["source_bucket"],
                         "aw-watcher-window_h")

    def test_devices_and_epochs_never_share_a_cloud_bucket(self):
        self.ledger.accept("pc-a", batch(batch_id="a1"))
        self.ledger.accept("pc-b", batch(batch_id="a1"))
        self.ledger.accept("pc-a", batch(batch_id="a2", epoch="epoch-2"))
        self.sync()
        self.assertEqual(len(self.aw.buckets), 3)
        self.assertEqual(len(self.aw.events), 3)

    def test_retry_reuses_the_pinned_id_and_stays_idempotent(self):
        self.accept()
        self.sync()
        first, = self.cloud_rows()
        with self.store.connect() as db:
            db.execute("UPDATE cloud_events SET applied_revision=0")
        result = self.sync()
        self.assertEqual(result["applied"], 1)
        again, = self.cloud_rows()
        self.assertEqual(again["cloud_id"], first["cloud_id"])
        self.assertEqual(list(self.aw.events), [first["cloud_id"]])
        self.assertEqual(self.aw.writes, 2)   # 第二次是 REPLACE，不是新行

    def test_guard_blocks_writing_when_aw_id_space_is_too_large(self):
        self.accept()
        original = self.aw.event_count
        self.aw.list_buckets = lambda: {"existing": {}}
        self.aw.event_count = lambda _bucket: RESERVED_BASE
        try:
            result = self.sync()
        finally:
            self.aw.event_count = original
        self.assertIsNotNone(result["error"])
        self.assertEqual(result["applied"], 0)
        self.assertEqual(self.aw.events, {})

    def test_second_projector_is_excluded_by_the_process_lock(self):
        from aw_cloud_sync.projection import ProcessLock
        path = Path(self.tmp.name) / "projector.lock"
        with ProcessLock(path):
            with self.assertRaises(ProjectionError):
                with ProcessLock(path):
                    pass


class FailClosedTests(ProjectionBase):
    def test_crash_between_aw_write_and_mark_attempted_must_not_block_the_bucket(self):
        """QA-05 (P2，已修)：写入前的标记/形状必须写在前，崩溃后能自愈。

        旧实现``mark_attempted``在``insert_events``之后：进程在“AW 已写入、attempted
        未落库”之间崩溃，重试看到“id 已存在且 attempted=0”就判冲突并把整个 bucket
        ​置 blocked（需人工解锁）。

        修复：写入前提前``note_write``记录形状并置 attempted；重试时形状与本修订一致
        即认作自己先前的写入，重写幂等。断言保持原样：必须自动回到 applied。
        """
        self.accept()
        self.sync()
        row, = self.cloud_rows()
        with self.store.connect() as db:   # 模拟崩溃后状态：AW 有行，本地未标记
            db.execute("UPDATE cloud_events SET applied_revision=0, attempted=0")
        result = self.sync()
        self.assertEqual(result["applied"], 1, result)
        self.assertEqual(result["blocked"], 0, result)
        self.assertEqual(self.store.buckets("blocked"), [])

    def test_a_foreign_row_at_our_reserved_id_is_never_overwritten(self):
        """QA-06 (P2，已修)：占位 id 上是别人的行时绝不覆盖。

        旧实现``_preflight``只对``attempted=0``的行 fail closed，一旦 attempted=1，
        即使该 id 上是别人的行也会被``INSERT OR REPLACE``覆盖。

        修复：所有权按内容判定（当前形状 / 本投影在該 id 写过的历史形状），
        ``attempted`` 标志不再单独授予写入权。断言保持原样：blocked 1 且外来内容不变。
        """
        self.accept()
        self.sync()
        row, = self.cloud_rows()
        foreign = {"timestamp": "2026-11-19T10:00:00Z", "duration": 60,
                   "data": {"app": "someone-elses-data"}}
        self.aw.plant(self.cloud_bucket_of(row), row["cloud_id"], foreign)
        with self.store.connect() as db:
            db.execute("UPDATE cloud_events SET applied_revision=0")
        result = self.sync()
        self.assertEqual(result["blocked"], 1, result)
        self.assertEqual(self.aw.get_event(self.cloud_bucket_of(row), row["cloud_id"])["data"],
                         foreign["data"])

    def test_unprojectable_payload_is_recorded_and_never_sent(self):
        self.accept()
        # 模拟恢复自坏数据：直接改写账本 payload 绕过协议校验
        with self.ledger.connect() as db:
            db.execute("UPDATE events SET payload=?",
                       (json.dumps({"timestamp": "2026-11-19T09:00:00Z",
                                    "duration": 10 ** 30, "data": {}}),))
        result = self.sync()
        self.assertEqual(result["applied"], 0)
        self.assertEqual(self.aw.events, {})
        row, = self.cloud_rows()
        self.assertTrue(row["reason"].startswith("unprojectable"), row["reason"])

    def test_existing_cloud_bucket_with_other_metadata_blocks_the_bucket(self):
        self.accept()
        self.sync()
        row, = self.cloud_rows()
        with self.store.connect() as db:
            db.execute("UPDATE cloud_buckets SET ready=0, metadata=?"
                       " WHERE cloud_bucket=?",
                       (json.dumps({"type": "afkstatus", "client": "aw-watcher-window",
                                    "hostname": "h"}), self.cloud_bucket_of(row)))
        with self.store.connect() as db:
            db.execute("UPDATE cloud_events SET applied_revision=0")
        result = self.sync()
        self.assertEqual(result["blocked"], 1, result)
        self.assertEqual(len(self.store.buckets("blocked")), 1)


class ReconciliationTests(ProjectionBase):
    def test_deleted_cloud_event_is_detected_and_restored_with_the_same_id(self):
        self.accept()
        self.sync()
        row, = self.cloud_rows()
        bucket = self.cloud_bucket_of(row)
        del self.aw.events[row["cloud_id"]]

        report = self.projector.reconcile(repair=True)
        detail = report["buckets"][bucket]
        self.assertEqual((detail["missing"], detail["repaired"]), (1, 1))
        restored = self.aw.get_event(bucket, row["cloud_id"])
        self.assertIsNotNone(restored)
        self.assertEqual(restored["data"]["app"], "editor")

    def test_tampered_cloud_event_is_detected_as_mismatched(self):
        self.accept()
        self.sync()
        row, = self.cloud_rows()
        bucket = self.cloud_bucket_of(row)
        payload = {"timestamp": "2026-11-19T09:00:00Z", "duration": 10,
                   "data": {"app": "tampered"}}
        self.aw.plant(bucket, row["cloud_id"], payload)
        report = self.projector.reconcile(repair=True)
        self.assertGreaterEqual(report["mismatched"], 1)
        self.assertEqual(self.aw.get_event(bucket, row["cloud_id"])["data"]["app"], "editor")

    def test_foreign_event_in_our_bucket_is_reported_and_blocks(self):
        self.accept()
        self.sync()
        row, = self.cloud_rows()
        bucket = self.cloud_bucket_of(row)
        self.aw.plant(bucket, 10 ** 9, {"timestamp": "2026-11-19T11:00:00Z",
                                        "duration": 1, "data": {"app": "foreign"}})
        report = self.projector.reconcile(repair=True)
        detail = report["buckets"][bucket]
        self.assertEqual(detail["foreign"], 1)
        self.assertIn(bucket, report["blocked"])
        self.assertEqual(self.store.buckets("blocked")[0]["cloud_bucket"], bucket)

    def test_report_only_mode_repairs_nothing_and_blocks(self):
        self.accept()
        self.sync()
        row, = self.cloud_rows()
        bucket = self.cloud_bucket_of(row)
        del self.aw.events[row["cloud_id"]]
        report = self.projector.reconcile(repair=False)
        self.assertEqual(report["buckets"][bucket]["missing"], 1)
        self.assertEqual(report["buckets"][bucket]["repaired"], 0)
        self.assertIsNone(self.aw.get_event(bucket, row["cloud_id"]))
        self.assertEqual(len(self.store.buckets("blocked")), 1)


class SafeReconcileTests(ProjectionBase):
    """``serve`` 周期自动对账：``reconcile(repair=False, recover_missing=True)``。

    自动路径的写入权限必须只有一种：**直接被 GET 证明缺失**的行可以重发（首写，
    不覆盖任何东西）。篡改、外来内容或无法证明的空缺一律不写，只置 blocked。
    """

    def safe(self):
        return self.projector.reconcile(repair=False, recover_missing=True)

    def test_only_a_confirmed_missing_row_is_recovered_and_the_bucket_returns_active(self):
        self.accept()
        self.sync()
        row, = self.cloud_rows()
        bucket = self.cloud_bucket_of(row)
        del self.aw.events[row["cloud_id"]]
        report = self.safe()
        self.assertEqual(report["mode"], "safe")
        self.assertEqual(report["missing"], 1, report)
        self.assertEqual(report["recovered"], 1, report)
        self.assertEqual(report["mismatched"], 0, report)
        self.assertEqual(report["blocked"], [], report)
        restored = self.aw.get_event(bucket, row["cloud_id"])
        self.assertIsNotNone(restored)
        self.assertEqual(restored["data"]["app"], "editor")
        self.assertEqual([b["state"] for b in self.store.buckets() if b["cloud_bucket"] == bucket],
                         ["active"])

    def test_a_tampered_row_is_reported_but_never_rewritten(self):
        self.accept()
        self.sync()
        row, = self.cloud_rows()
        bucket = self.cloud_bucket_of(row)
        tampered = {"timestamp": "2026-11-19T09:00:00Z", "duration": 10,
                    "data": {"app": "tampered-by-someone"}}
        self.aw.plant(bucket, row["cloud_id"], tampered)
        report = self.safe()
        self.assertEqual(report["mode"], "safe")
        self.assertGreaterEqual(report["mismatched"], 1, report)
        self.assertEqual(report["recovered"], 0, report)
        self.assertIn(bucket, report["blocked"])
        self.assertEqual(self.aw.get_event(bucket, row["cloud_id"]), {**tampered, "id": row["cloud_id"]})
        self.assertIn(bucket, [b["cloud_bucket"] for b in self.store.buckets("blocked")])

    def test_a_foreign_row_at_our_reserved_id_survives_automatic_reconcile(self):
        self.accept()
        self.sync()
        row, = self.cloud_rows()
        bucket = self.cloud_bucket_of(row)
        foreign = {"timestamp": "2026-11-19T10:30:00Z", "duration": 60,
                   "data": {"app": "not-ours"}}
        self.aw.plant(bucket, row["cloud_id"], foreign)
        # 先抹掉本地 applied 标记，模拟“以为丢了”的自动路径试图重写
        with self.store.connect() as db:
            db.execute("UPDATE cloud_events SET applied_revision=0")
        report = self.safe()
        self.assertEqual(report["recovered"], 0, report)
        self.assertIn(bucket, report["blocked"])
        self.assertEqual(self.aw.get_event(bucket, row["cloud_id"])["data"], foreign["data"])

    def test_a_missing_row_is_not_recovered_while_a_foreign_row_exists(self):
        """缺失 + 外来行同时存在时不自动重发：无法证明每次写入都只发生在我们自己的 id 上。"""
        self.accept()
        self.sync()
        row, = self.cloud_rows()
        bucket = self.cloud_bucket_of(row)
        del self.aw.events[row["cloud_id"]]
        self.aw.plant(bucket, 10 ** 9, {"timestamp": "2026-11-19T11:00:00Z",
                                       "duration": 1, "data": {"app": "foreign"}})
        report = self.safe()
        self.assertEqual(report["missing"], 1, report)
        self.assertGreaterEqual(report["foreign"], 1, report)
        self.assertEqual(report["recovered"], 0, report)
        self.assertIsNone(self.aw.get_event(bucket, row["cloud_id"]))
        self.assertIn(bucket, report["blocked"])

    def test_automatic_reconcile_writes_nothing_when_nothing_is_missing(self):
        self.accept()
        self.sync()
        before = self.aw.writes
        report = self.safe()
        self.assertEqual((report["missing"], report["mismatched"], report["recovered"]), (0, 0, 0))
        self.assertEqual(report["blocked"], [])
        self.assertEqual(self.aw.writes, before)


class WireFormatTests(unittest.TestCase):
    def test_timestamp_round_trip_with_offset_and_fraction(self):
        for text in ("2026-11-19T09:00:00Z", "2026-11-19T09:00:00.123456789Z",
                     "2026-11-19T17:30:00+08:00", "1970-01-01T00:00:00Z"):
            with self.subTest(text=text):
                value = timestamp_ns(text)
                self.assertEqual(timestamp_ns(iso_from_ns(value)), value)

    def test_duration_wire_is_exactly_representable(self):
        for seconds in (0, 1, 10, 0.5, 1 / 3, 0.001, 123456.789):
            with self.subTest(seconds=seconds):
                nano = duration_ns(seconds)
                self.assertEqual(duration_ns(duration_wire(nano)), nano)

    def test_duration_wire_rejects_values_aw_could_not_represent(self):
        for value in (float("nan"), float("inf"), -1, True, "1", None):
            with self.subTest(value=value):
                with self.assertRaises(Exception):
                    duration_ns(value)


class IngestCursorTests(ProjectionBase):
    def test_every_protocol_valid_event_becomes_pending_once(self):
        for index in range(3):
            self.ledger.accept("pc-a", batch(revision=index + 1, batch_id=f"b{index}",
                                             duration=index + 1))
        self.assertEqual(self.projector.ingest(), 3)
        self.assertEqual(self.projector.ingest(), 0)
        self.assertEqual(len(self.cloud_rows()), 1)   # 同一 event_id 的最新修订
        receipt, = self.cloud_rows()
        self.assertEqual(receipt["revision"], 3)

    def test_consumed_change_feed_rows_are_not_kept_forever(self):
        """QA-08 (P3，已修)：已消费的 change feed 必须回收。

        旧实现``ledger.prune_changes``在 src 中无任何调用方，``changes`` 每接收一次
        修订就追加一行且永不清理。修复：``ingest`` 在同一事务提交游标后调用 prune。
        """
        for index in range(3):
            self.ledger.accept("pc-a", batch(revision=index + 1, batch_id=f"p{index}",
                                             duration=index + 1))
        self.projector.ingest()
        self.assertEqual(self.ledger.stats()["changes"], 0)

    def test_batch_budget_converges_over_repeated_syncs(self):
        projector = Projector(self.ledger, self.store, self.aw, batch=1, clock=lambda: 0.0)
        for index in range(3):
            self.ledger.accept("pc-a", batch(batch_id=f"c{index}",
                                             bucket=f"bucket-{index}"))
        applied = 0
        for _ in range(5):
            result = projector.sync()
            applied += result["applied"]
            if result["applied"] == 0:
                break
        self.assertEqual(applied, 3)
        self.assertEqual(len(self.aw.events), 3)

    def test_pending_rows_are_consumed_in_time_order(self):
        for index, stamp in enumerate(("2026-11-19T09:00:00Z", "2026-11-19T08:00:00Z",
                                       "2026-11-19T10:00:00Z")):
            value = batch(batch_id=f"t{index}", bucket=f"bucket-{index}")
            value["buckets"][0]["events"][0]["event"]["timestamp"] = stamp
            self.ledger.accept("pc-a", value)
        rows = self.store.pending(10)
        self.assertEqual([row["start_ns"] for row in rows],
                         sorted(row["start_ns"] for row in rows))


if __name__ == "__main__":
    unittest.main()
