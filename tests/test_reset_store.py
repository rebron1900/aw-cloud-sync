#!/usr/bin/env python3
"""r5.0 S2: reset 的存储语义（R1–R8）与桶列表读接口。

被测对象是 ``aw_cloud_sync.ledger`` + ``aw_cloud_sync.duckstore`` 的 reset 契约
（``docs/release-r5-0-0-20261126/s2-contract-reset-20261127.md``）。每个用例对应
契约里的一条要求，名字里带编号，缺一条就不算完成。

核心不变量：DuckDB 只是投影，**账本才是真相**。所以 reset 必须把墓碑写进账本，
否则 ``rebuild_from_ledger`` 一跑就复活；重放页也由同一批墓碑挡住。

运行::

    .venv/bin/python -m pytest tests/test_reset_store.py -v
"""
from __future__ import annotations

import hashlib
import json
import os
import sys
import tempfile
import time
import unittest
from pathlib import Path

import pytest

pytest.importorskip("duckdb", reason="duckdb is an optional dependency of the store")

sys.path.insert(0, str(Path(__file__).resolve().parent))

from aw_cloud_sync.duckstore import (  # noqa: E402
    DuckStore, DuckStoreError, ResetScope,
)
from aw_cloud_sync.ledger import Conflict, Ledger, event_bounds  # noqa: E402

DEVICE = "pc-a"
EPOCH = "gen-1"
WINDOW = "aw-watcher-window_pc-a"
AFK = "aw-watcher-afk_pc-a"
META = {"type": "currentwindow", "client": "aw-watcher-window", "hostname": "pc-a"}
AFK_META = {"type": "afkstatus", "client": "aw-watcher-afk", "hostname": "pc-a"}

#: 2026-11-26T09:00:00Z and friends, in nanoseconds (no float rounding).
T0900 = event_bounds(json.dumps({"timestamp": "2026-11-26T09:00:00Z",
                                 "duration": 10}))[0]
MINUTE = 60 * 1_000_000_000


def event(second: int, *, duration: float = 10, app: str = "editor") -> dict:
    hour, rest = 9 + second // 3600, second % 3600
    return {"timestamp": f"2026-11-26T{hour:02d}:{rest // 60:02d}:{rest % 60:02d}Z",
            "duration": duration, "data": {"app": app}}


def batch(batch_id: str, events: list[tuple], *, bucket: str = WINDOW,
          metadata: dict | None = None) -> dict:
    return {"protocol": 1, "epoch": EPOCH, "batch_id": batch_id, "buckets": [{
        "id": bucket,
        "metadata": dict(META if metadata is None else metadata),
        "events": [{"id": event_id, "revision": revision,
                    "event": payload if isinstance(payload, dict) else event(payload)}
                   for event_id, revision, payload in events],
    }]}


def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest() if path.exists() else "-"


class ResetCase(unittest.TestCase):
    """One ledger, one projection, seeded through the real accept path."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.ledger_path = self.root / "ledger.sqlite"
        self.db_path = self.root / "store.duckdb"
        self.ledger = Ledger(self.ledger_path)
        self.store = DuckStore(self.db_path, ledger_path=self.ledger_path,
                               linger_ms=5)
        self.addCleanup(self._cleanup)
        # 09:00 and 09:10 in the window bucket, 11:00 in afk.
        self.ledger.accept(DEVICE, batch("b-1", [(0, 1, 0), (1, 1, 600)]))
        self.ledger.accept(DEVICE, batch("b-2", [(2, 1, 7200)], bucket=AFK,
                                         metadata=AFK_META))
        self.store.rebuild_from_ledger(self.ledger_path)

    def _cleanup(self):
        try:
            self.store.close()
        finally:
            self.tmp.cleanup()

    # helpers ---------------------------------------------------------
    def rows(self, bucket: str = WINDOW) -> list[dict]:
        return self.store.bucket_events(DEVICE, EPOCH, bucket, 0, 2 ** 62)

    def count(self) -> int:
        return self.store.count_window(0, 2 ** 62)

    def window_scope(self, start: int, end: int, reason: str = "test") -> ResetScope:
        return ResetScope(bucket=WINDOW, start_ns=start, end_ns=end, reason=reason)


class ReadApiAfterResetTests(ResetCase):
    def test_r1_readers_stop_returning_reset_events(self):
        self.assertEqual(len(self.rows()), 2)
        result = self.store.reset_scope(ResetScope(bucket=WINDOW, reason="r1"),
                                        actor="admin")
        self.assertEqual(result["deleted"], 2)
        self.assertEqual(self.rows(), [], "按桶读不能再返回已 reset 的事件")
        self.assertEqual(self.store.count_window(0, 2 ** 62), 1,
                         "只删了 window 桶，afk 桶必须还在")
        self.assertEqual(self.store.top_app(0, 2 ** 62, 10)[0]["events"], 1)
        with self.store.reader() as reader:
            self.assertEqual(reader.revisions(DEVICE, EPOCH, WINDOW), {})
            self.assertEqual(reader.latest(DEVICE, EPOCH, WINDOW, "0"), None)
            self.assertEqual(reader.bucket_keys(WINDOW), [(DEVICE, EPOCH)],
                             "桶元数据还在：reset 删事件，不删桶")

    def test_r1_buckets_lists_device_epoch_and_metadata(self):
        listed = {item["id"]: item for item in self.store.buckets()}
        self.assertEqual(set(listed), {WINDOW, AFK})
        self.assertEqual(listed[WINDOW]["device"], DEVICE)
        self.assertEqual(listed[WINDOW]["epoch"], EPOCH)
        self.assertEqual(listed[WINDOW]["type"], "currentwindow")
        self.assertEqual(listed[WINDOW]["hostname"], "pc-a")
        self.assertEqual(self.store.bucket_keys(AFK), [(DEVICE, EPOCH)])
        self.assertEqual(self.store.bucket_keys("no-such-bucket"), [])


class RebuildTests(ResetCase):
    def test_r2_rebuild_does_not_resurrect(self):
        self.store.reset_scope(ResetScope(bucket=WINDOW, reason="r2"), actor="admin")
        report = self.store.rebuild_from_ledger(self.ledger_path, resume=False)
        self.assertEqual(report["events"], 1, "账本里只剩没被 reset 的那一行")
        self.assertEqual(self.rows(), [], "被 reset 的桶不得复活")
        self.assertEqual(self.count(), 1)

    def test_r2_sync_does_not_resurrect(self):
        self.store.reset_scope(ResetScope(bucket=WINDOW, reason="r2"), actor="admin")
        report = self.store.sync_from_ledger(self.ledger_path)
        self.assertFalse(report["feed_reset"])
        self.assertEqual(report["events"], 0)
        self.assertEqual(self.rows(), [])

    def test_r2_a_crash_between_ledger_and_projection_is_caught_up(self):
        # 模拟：账本已 reset，但投影那次删除没跑完（进程被杀）。
        self.ledger.reset_scope(bucket=WINDOW, reason="crash", actor="admin")
        self.assertEqual(len(self.rows()), 2, "投影此时仍是旧的")
        self.store.rebuild_from_ledger(self.ledger_path, resume=False)
        self.assertEqual(self.rows(), [],
                         "重启后的 rebuild 必须按 reset_cursor 把投影补齐")


class ReplayTests(ResetCase):
    def test_r3_a_replayed_page_does_not_resurrect(self):
        self.store.reset_scope(ResetScope(bucket=WINDOW, reason="r3"), actor="admin")
        ack = self.ledger.accept(DEVICE, batch("b-3", [(0, 1, 0), (1, 1, 600)]))
        self.assertTrue(ack["received"])
        self.assertEqual(ack.get("reset_skipped"), 2, "旧批重发必须被墓碑挡住")
        self.assertEqual(self.ledger.stats()["events"], 1, "账本里只剩 afk 那一行")
        self.store.sync_from_ledger(self.ledger_path)
        self.assertEqual(self.rows(), [], "同步一遍也不能复活")

    def test_r3_a_newer_revision_is_accepted(self):
        # 墓碑只挡到被 reset 的那个 revision：之后的编辑是新数据。
        self.store.reset_scope(ResetScope(bucket=WINDOW, reason="r3"), actor="admin")
        ack = self.ledger.accept(DEVICE, batch("b-4", [(0, 2, 0)]))
        self.assertNotIn("reset_skipped", ack)
        self.store.sync_from_ledger(self.ledger_path)
        self.assertEqual([row["revision"] for row in self.rows()], [2])

    def test_r4_the_sender_is_told_to_advance_and_the_loop_terminates(self):
        """A naive sender that follows ``advance_to_ns`` must stop after one page.

        This is the "not an endless retry" requirement: the ACK is a success with
        a hint, never a conflict, and following the hint yields an empty page.
        """
        self.store.reset_scope(ResetScope(bucket=WINDOW, reason="r4"), actor="admin")
        watermark = 0
        sends = 0
        for _ in range(5):
            pending = [(event_id, revision, payload)
                       for event_id, revision, payload in [(0, 1, 0), (1, 1, 600)]
                       if event_bounds(json.dumps(event(payload)))[1] > watermark]
            if not pending:
                break
            sends += 1
            ack = self.ledger.accept(DEVICE, batch(f"retry-{sends}", pending))
            self.assertTrue(ack["received"])
            self.assertNotIn("error", ack)
            if ack.get("reset_skipped"):
                watermark = ack["advance_to_ns"]
        self.assertEqual(sends, 1, "跟一次 advance_to_ns 就没有下一批了，不能重试到死")
        self.assertGreater(watermark, 0)
        self.assertEqual(self.ledger.stats()["events"], 1)

    def test_r4_a_duplicate_batch_after_a_reset_is_not_an_error(self):
        self.store.reset_scope(ResetScope(bucket=WINDOW, reason="r4"), actor="admin")
        first = self.ledger.accept(DEVICE, batch("b-5", [(0, 1, 0)]))
        second = self.ledger.accept(DEVICE, batch("b-5", [(0, 1, 0)]))
        self.assertTrue(first["received"])
        self.assertTrue(second["duplicate"])
        self.assertEqual(self.ledger.stats()["events"], 1)


class AuditTests(ResetCase):
    def test_r5_audit_records_who_when_scope_and_counts(self):
        before = time.time_ns()
        result = self.store.reset_scope(
            self.window_scope(T0900, T0900 + 30 * MINUTE, reason="cleanup window"),
            actor="admin")
        rows = self.ledger.resets()
        self.assertEqual(len(rows), 1)
        row = rows[0]
        self.assertEqual(row["reset_id"], result["tombstone_id"])
        self.assertEqual(row["actor"], "admin")
        self.assertEqual(row["reason"], "cleanup window")
        self.assertEqual(row["bucket"], WINDOW)
        self.assertEqual(row["start_ns"], T0900)
        self.assertEqual(row["end_ns"], T0900 + 30 * MINUTE)
        self.assertEqual(row["events_deleted"], 2)
        self.assertEqual(json.loads(row["counts"]), {WINDOW: 2})
        self.assertGreaterEqual(row["created_ns"], before)
        self.assertLessEqual(row["created_ns"], time.time_ns())
        self.assertEqual(self.ledger.tombstone(DEVICE, EPOCH, WINDOW, "0"), 1,
                         "墓碑必须引用这次 reset")
        self.assertEqual(list(self.ledger.reset_keys(row["reset_id"])),
                         [[(DEVICE, EPOCH, WINDOW, "0"), (DEVICE, EPOCH, WINDOW, "1")]])

    def test_r5_a_failed_reset_writes_no_audit_row(self):
        with self.assertRaises(ValueError):
            self.store.reset_scope(ResetScope(reason="no scope"), actor="admin")
        self.assertEqual(self.ledger.resets(), [])
        self.assertEqual(self.ledger.stats()["events"], 3)


class DryRunTests(ResetCase):
    def test_r6_dry_run_writes_nothing_at_all(self):
        self.store.flush()
        files = [self.db_path, Path(str(self.db_path) + ".wal"), self.ledger_path,
                 Path(str(self.ledger_path) + "-wal")]
        before = {path.name: (path.stat().st_size if path.exists() else None,
                              digest(path)) for path in files}
        before_state = self.store.state()
        before_stats = self.ledger.stats()

        preview = self.store.reset_preview(ResetScope(bucket=WINDOW, reason="dry"))
        result = self.store.reset_scope(ResetScope(bucket=WINDOW, reason="dry"),
                                        actor="admin", dry_run=True)
        self.assertEqual(result["deleted"], 2)
        self.assertTrue(result["dry_run"])
        self.assertIsNone(result["tombstone_id"])
        self.assertEqual(result["buckets"], {WINDOW: 2})
        self.assertEqual(preview["projection_rows"], 2)

        after = {path.name: (path.stat().st_size if path.exists() else None,
                             digest(path)) for path in files}
        self.assertEqual(before, after, "dry_run 不得改动任何一个数据库文件")
        self.assertEqual(self.store.state(), before_state)
        self.assertEqual(self.ledger.stats(), before_stats)
        self.assertEqual(self.ledger.resets(), [], "dry_run 不写审计行")
        self.assertEqual(len(self.rows()), 2, "预览不删行")

    def test_r6_dry_run_of_a_whole_store_is_read_only_too(self):
        preview = self.store.reader().reset_preview(ResetScope(reason="look"))
        self.assertEqual(preview["events"], 3)
        self.assertEqual(preview["projection_rows"], 3)
        self.assertEqual(preview["scope"]["bucket"], None)


class ValidationTests(ResetCase):
    def test_r7_whole_store_needs_confirm_all(self):
        for confirm in (None, "", "all", "ALL "):
            with self.assertRaises(ValueError, msg=repr(confirm)):
                self.store.reset_scope(ResetScope(reason="wipe"), actor="admin",
                                       confirm=confirm)
        self.assertEqual(self.count(), 3, "被拒绝的 reset 不能动任何数据")
        result = self.store.reset_scope(ResetScope(reason="wipe"), actor="admin",
                                        confirm="ALL")
        self.assertEqual(result["deleted"], 3)
        self.assertEqual(self.count(), 0)

    def test_r7_a_scope_without_actor_or_reason_is_refused(self):
        with self.assertRaises(ValueError):
            self.store.reset_scope(ResetScope(bucket=WINDOW, reason="x"), actor="")
        with self.assertRaises(ValueError):
            self.store.reset_scope(ResetScope(bucket=WINDOW, reason="   "), actor="a")
        self.assertEqual(self.count(), 3)

    def test_r7_bad_window_shapes_are_refused(self):
        for scope in (ResetScope(bucket=WINDOW, start_ns=10, end_ns=5, reason="x"),
                      ResetScope(bucket=WINDOW, start_ns=True, reason="x"),
                      ResetScope(bucket=WINDOW, end_ns="2026", reason="x"),
                      ResetScope(bucket="", reason="x")):
            with self.assertRaises(ValueError, msg=repr(scope)):
                self.store.reset_scope(scope, actor="admin")
        self.assertEqual(self.count(), 3)

    def test_a_store_without_a_ledger_refuses_to_reset(self):
        orphan = DuckStore(self.root / "orphan.duckdb", linger_ms=5)
        self.addCleanup(orphan.close)
        with self.assertRaises(DuckStoreError):
            orphan.reset_scope(ResetScope(bucket=WINDOW, reason="x"), actor="admin")


class WindowTests(ResetCase):
    def test_r8_none_means_the_whole_bucket(self):
        result = self.store.reset_scope(ResetScope(bucket=WINDOW, reason="r8"),
                                        actor="admin")
        self.assertEqual(result["deleted"], 2)
        self.assertEqual(result["scope"], {"bucket": WINDOW, "start_ns": None,
                                           "end_ns": None})

    def test_r8_the_window_overlaps_like_the_read_api(self):
        # 事件 0: [09:00, 09:00:10). 窗口 [09:00:10, 09:05) 不含它（恰好结束在起点）,
        # 窗口 [09:00:05, 09:05) 含它（重叠）, 窗口 [09:10, ...) 不含 09:00 那条。
        self.assertEqual(self.store.count_window(T0900 + 9 * 1_000_000_000,
                                                 T0900 + 5 * MINUTE), 1)
        result = self.store.reset_scope(
            self.window_scope(T0900 + 5 * 1_000_000_000, T0900 + 5 * MINUTE),
            actor="admin")
        self.assertEqual(result["deleted"], 1, "重叠的那一条才算在窗口里")
        self.assertEqual(json.loads(self.ledger.resets()[0]["counts"]), {WINDOW: 1})
        self.assertEqual(len(self.rows()), 1)
        self.assertEqual([row["event_id"] for row in self.rows()], ["1"])

    def test_r8_a_window_that_matches_nothing_writes_an_empty_audit_row(self):
        result = self.store.reset_scope(
            self.window_scope(T0900 - 24 * 60 * MINUTE, T0900 - 60 * MINUTE),
            actor="admin")
        self.assertEqual(result["deleted"], 0)
        self.assertEqual(len(self.ledger.resets()), 1, "一次也没删，但意图要留审计")
        self.assertEqual(self.count(), 3)


class ResetConflictTests(ResetCase):
    def test_a_reset_then_a_conflicting_revision_still_reports_the_conflict(self):
        """reset 不能把 revision 冲突的判定弄丢：同 revision 不同内容仍 409。"""
        self.store.reset_scope(ResetScope(bucket=WINDOW, reason="x"), actor="admin")
        self.ledger.accept(DEVICE, batch("b-6", [(0, 2, 0)]))
        with self.assertRaises(Conflict):
            self.ledger.accept(DEVICE, batch("b-7", [
                (0, 2, event(0, duration=99))]))
        self.assertEqual(self.ledger.stats()["events"], 2)
        self.store.sync_from_ledger(self.ledger_path)
        self.assertEqual([row["revision"] for row in self.rows()], [2],
                         "冲突的批整批回滚，已提交的行不动")


if __name__ == "__main__":  # pragma: no cover
    unittest.main(verbosity=2)
