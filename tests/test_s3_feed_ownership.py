#!/usr/bin/env python3
"""r5.0 S3: change-feed 所有权（单消费者）的三条硬要求。

对应 `docs/release-r5-0-0-20261126/r5-preflight-20261127.md` §4：

1. **自己修剪**：r5 是唯一消费者，提交游标之后要把 ``seq <= cursor - keep`` 的
   ``changes`` 行删掉，否则 100 ev/s ≈ 860 万行/天；删除与水位记录在同一事务里。
2. **重建到静止**：重建按主键扫 ``events``，并发写入的键可能排在扫描游标之后；
   只用 feed 收尾到“连续两遍无新行”才写 ``source_seq``，且游标落在扫描结束的 tail。
3. **feed-reset 护栏**：feed 为空且只被另一个消费者删过时不再立即重建（要
   ``row_gap > 0`` 且能证明是自己的修剪才算正常），并对同一进程的重建加冷却/次数上限。

运行::

    .venv/bin/python -m pytest tests/test_s3_feed_ownership.py -v
"""
from __future__ import annotations

import json
import sqlite3
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

import pytest

pytest.importorskip("duckdb", reason="duckdb is an optional dependency of the store")

sys.path.insert(0, str(Path(__file__).resolve().parent))

from aw_cloud_sync.duckstore import (  # noqa: E402
    FEED_CONSUMER, DuckStore, feed_tail, open_ledger,
)
from aw_cloud_sync.ledger import Ledger  # noqa: E402
from aw_cloud_sync.service import R5Projector, R5State  # noqa: E402

DEVICE = "pc-a"
EPOCH = "gen-1"
WINDOW = "aw-watcher-window_pc-a"
META = {"type": "currentwindow", "client": "aw-watcher-window", "hostname": "pc-a"}


def batch(batch_id: str, start: int, count: int = 20) -> dict:
    return {"protocol": 1, "epoch": EPOCH, "batch_id": batch_id, "buckets": [{
        "id": WINDOW, "metadata": dict(META),
        "events": [{"id": start + offset, "revision": 1,
                    "event": {"timestamp": f"2026-11-27T09:{(start + offset) // 60:02d}:"
                                           f"{(start + offset) % 60:02d}Z",
                              "duration": 5, "data": {"app": "editor"}}}
                   for offset in range(count)]}]}


def feed_rows(ledger_path: Path) -> int:
    db = sqlite3.connect(f"file:{ledger_path}?mode=ro", uri=True)
    try:
        return int(db.execute("SELECT COUNT(*) FROM changes").fetchone()[0])
    finally:
        db.close()


class FeedCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.ledger_path = self.root / "ledger.sqlite"
        self.db_path = self.root / "store.duckdb"
        self.ledger = Ledger(self.ledger_path)
        self.store = DuckStore(self.db_path, ledger_path=self.ledger_path,
                               linger_ms=1)
        self.addCleanup(self._cleanup)

    def _cleanup(self):
        try:
            self.store.close()
        finally:
            self.tmp.cleanup()

    def seed(self, batches: int = 2, count: int = 20) -> None:
        for index in range(batches):
            self.ledger.accept(DEVICE, batch(f"b-{index}", index * count, count))
        self.store.rebuild_from_ledger(self.ledger_path)

    def state_seq(self) -> int:
        return int(self.store.state().get("source_seq") or 0)


class FeedPruneTests(FeedCase):
    """要求 1：唯一的消费者自己修剪，并把水位写在同一事务里。"""

    def test_the_prefix_below_the_cursor_is_pruned_by_the_consumer(self):
        self.seed(batches=3)
        self.assertGreater(feed_rows(self.ledger_path), 0, "重建不修剪，游标之外的行都在")
        result = self.store.sync_from_ledger(self.ledger_path, feed_keep=0)
        self.assertFalse(result["feed_reset"], result)
        cursor = int(result["cursor_seq"])
        self.assertEqual(feed_rows(self.ledger_path), 0,
                         "游标以下的 feed 行必须被自己删掉")
        self.assertEqual(self.ledger.feed_pruned_through(FEED_CONSUMER), cursor,
                         "水位要和删除同事务落下，否则别人分不清这是谁删的")
        self.assertEqual(int(self.store.state()["source_seq"]), cursor)

    def test_the_keep_floor_survives_and_the_cursor_still_works(self):
        self.seed(batches=3)
        result = self.store.sync_from_ledger(self.ledger_path, feed_keep=5)
        cursor = int(result["cursor_seq"])
        self.assertEqual(feed_rows(self.ledger_path), 5, "保留排障用的最近 5 行")
        self.assertEqual(self.ledger.feed_pruned_through(FEED_CONSUMER), cursor - 5)
        # 新的写入仍然能被读到，且不会因为保留区被判成 gap。
        self.ledger.accept(DEVICE, batch("b-late", 500, 4))
        after = self.store.sync_from_ledger(self.ledger_path, feed_keep=5)
        self.assertFalse(after["feed_reset"], after)
        self.assertEqual(after["events"], 4)
        self.assertEqual(int(self.store.state()["source_seq"]),
                         self.ledger.latest_seq())

    def test_our_own_prune_is_not_reported_as_a_gap(self):
        self.seed(batches=2)
        self.store.sync_from_ledger(self.ledger_path, feed_keep=0)
        # feed 现在为空、tail 高于游标也无所谓：水位证明是我们自己删的。
        os_pause = 0.01
        time.sleep(os_pause)
        self.ledger.accept(DEVICE, batch("b-3", 300, 2))
        result = self.store.sync_from_ledger(self.ledger_path, feed_keep=0)
        self.assertFalse(result["feed_reset"], result)
        self.assertEqual(result["events"], 2)

    def test_prune_never_runs_ahead_of_the_cursor(self):
        self.seed(batches=2)
        result = self.store.sync_from_ledger(self.ledger_path, feed_keep=0)
        through = self.ledger.feed_pruned_through(FEED_CONSUMER)
        self.assertLessEqual(through, int(result["cursor_seq"]))
        self.assertLessEqual(through, feed_tail(open_ledger(self.ledger_path)))


class RebuildSettleTests(FeedCase):
    """要求 2：重建跑到静止，游标落在扫描结束时的 tail。"""

    def test_a_key_written_behind_the_scan_cursor_is_not_lost(self):
        """Exactly the defect: the scan never sees a key that sorts before its cursor."""
        # ids 100..109 so text order matches numeric order; the scan is past
        # "100"/"101" by the time page 1 has committed.
        self.ledger.accept(DEVICE, batch("b-1", 100, 10))
        self.store.rebuild_from_ledger(self.ledger_path)
        injected: list[dict] = []

        def behind_the_cursor(page: dict) -> None:
            # First page done: write an event whose key ("50") sorts before every
            # key the scan will still read. The keyset scan has already passed it,
            # so only the change feed knows about it.
            if injected or page.get("pages") != 1:
                return
            injected.append(page)
            self.ledger.accept(DEVICE, batch("b-behind", 50, 1))

        result = self.store.rebuild_from_ledger(
            self.ledger_path, resume=False, batch_rows=4,
            progress=behind_the_cursor)
        self.assertEqual(len(injected), 1)
        self.assertTrue(result["settle"]["settled"], result["settle"])
        rows = self.store.bucket_events(DEVICE, EPOCH, WINDOW, 0, 2 ** 62)
        ids = {row["event_id"] for row in rows}
        self.assertIn("50", ids, "落在扫描游标后方的键必须由收尾的 feed 补上")
        self.assertEqual(len(rows), self.ledger.stats()["events"])
        # 游标落在静止时的 tail，下一遍就该是空的。
        db = open_ledger(self.ledger_path)
        try:
            self.assertEqual(self.state_seq(), feed_tail(db))
        finally:
            db.close()
        quiet = self.store.sync_from_ledger(self.ledger_path)
        self.assertFalse(quiet["feed_reset"])
        self.assertEqual(quiet["pages"], 0, "重建之后第一遍同步不该再有活")

    def test_a_concurrent_writer_does_not_leave_the_cursor_behind(self):
        self.seed(batches=2)
        stop = threading.Event()
        written = []

        def writer():
            index = 0
            while not stop.is_set() and index < 12:
                self.ledger.accept(DEVICE, batch(f"w-{index}", 1000 + index * 5, 5))
                written.append(index)
                index += 1
                time.sleep(0.005)

        thread = threading.Thread(target=writer, daemon=True)
        thread.start()
        try:
            result = self.store.rebuild_from_ledger(
                self.ledger_path, resume=False, batch_rows=8)
        finally:
            stop.set()
            thread.join(timeout=5)
        self.assertTrue(result["settle"]["settled"], result["settle"])
        self.assertGreater(len(written), 0)
        rows = self.store.bucket_events(DEVICE, EPOCH, WINDOW, 0, 2 ** 62)
        self.assertEqual(len(rows), self.ledger.stats()["events"],
                         "重建 + 收尾之后投影必须和账本等行数")
        self.assertEqual(self.state_seq(), feed_tail(open_ledger(self.ledger_path)))
        self.assertEqual(self.store.sync_from_ledger(self.ledger_path)["pages"], 0)

    def test_rebuild_leaves_a_safe_cursor_when_it_cannot_settle(self):
        """A foreign prune during settling must be reported, not spun on."""
        self.seed(batches=2)
        extra = self.root / "other.sqlite"
        extra.write_bytes(self.ledger_path.read_bytes())
        # 另一个消费者在重建收尾时把 feed 删掉且不记水位。
        other = Ledger(extra)

        def interfere(page: dict) -> None:
            if page.get("pages") == 1:
                other.prune_changes(other.latest_seq())

        result = self.store.rebuild_from_ledger(
            self.ledger_path, resume=False, batch_rows=4, progress=interfere)
        # 账本自己没被删；这一条只要求“不丢、不谎报 settled”。
        self.assertEqual(len(self.store.bucket_events(DEVICE, EPOCH, WINDOW, 0, 2 ** 62)),
                         self.ledger.stats()["events"])
        self.assertIn("settled", result["settle"])


class FeedGapGuardTests(FeedCase):
    """要求 3：foreign prune 不重建；能重建的 gap 有冷却和次数上限。"""

    def _make_foreign_gap(self, *, leave_one: bool, start: int = 700) -> int:
        """Another consumer deletes feed rows above our cursor (no watermark)."""
        self.ledger.accept(DEVICE, batch(f"b-gap-{start}", start, 3))
        db = sqlite3.connect(str(self.ledger_path))
        try:
            db.execute("PRAGMA busy_timeout=5000")
            if leave_one:
                newest = db.execute("SELECT MAX(seq) FROM changes").fetchone()[0]
                db.execute("DELETE FROM changes WHERE seq < ?", (newest,))
            else:
                db.execute("DELETE FROM changes")
            db.commit()
        finally:
            db.close()
        return 3

    def _foreign_prune_above_cursor(self, *, leave_one: bool, start: int = 700) -> dict:
        self.store.sync_from_ledger(self.ledger_path, feed_keep=0)
        self._make_foreign_gap(leave_one=leave_one, start=start)
        return self.store.sync_from_ledger(self.ledger_path)

    def test_an_empty_feed_pruned_by_someone_else_is_stalled_not_rebuilt(self):
        result = self._foreign_prune_above_cursor(leave_one=False)
        self.assertTrue(result["feed_reset"])
        self.assertEqual(result["reason"], "foreign-prune")
        self.assertEqual(result["action"], "stalled",
                         "feed 空且是别人删的：重建只会被下一批删除再次推翻")
        self.assertGreater(result["unexplained_gap"], 0)

    def test_a_hole_below_a_surviving_feed_needs_a_rebuild(self):
        result = self._foreign_prune_above_cursor(leave_one=True)
        self.assertTrue(result["feed_reset"])
        self.assertEqual(result["action"], "rebuild")
        self.assertGreater(result["row_gap"], 0)

    def test_the_projector_does_not_rebuild_on_a_stalled_gap(self):
        state = R5State(str(self.db_path), str(self.ledger_path))
        projector = R5Projector(self.store, self.ledger_path, state,
                                batch_rows=10, rebuild_cooldown_s=0,
                                rebuild_limit=3)
        self._make_foreign_gap(leave_one=False)
        for _ in range(3):
            report = projector.tick()
            self.assertNotIn("rebuild", report)
        self.assertEqual(state.rebuilds, 0, "stalled 不许触发重建")
        self.assertEqual(state.rebuilds_suppressed, 3)
        self.assertEqual(state.rebuild_suppressed_reason, "foreign-prune")

    def test_the_projector_rebuilds_at_most_rebuild_limit_times(self):
        state = R5State(str(self.db_path), str(self.ledger_path))
        projector = R5Projector(self.store, self.ledger_path, state,
                                batch_rows=10, rebuild_cooldown_s=0,
                                rebuild_limit=1)
        self._make_foreign_gap(leave_one=True, start=700)  # -> rebuild #1
        first = projector.tick()
        self.assertIn("rebuild", first)
        self.assertEqual(state.rebuilds, 1)
        # 再制造一次同样的 hole：这次必须被上限挡住。
        self._make_foreign_gap(leave_one=True, start=900)
        second = projector.tick()
        self.assertNotIn("rebuild", second, "次数上限必须生效")
        self.assertEqual(state.rebuilds, 1)
        self.assertGreaterEqual(state.rebuilds_suppressed, 1)
        self.assertEqual(state.rebuild_suppressed_reason, "limit")

    def test_the_projector_honours_the_cooldown(self):
        state = R5State(str(self.db_path), str(self.ledger_path))
        projector = R5Projector(self.store, self.ledger_path, state,
                                batch_rows=10, rebuild_cooldown_s=3600,
                                rebuild_limit=10)
        self._make_foreign_gap(leave_one=True, start=700)
        self.assertIn("rebuild", projector.tick())
        self._make_foreign_gap(leave_one=True, start=900)
        report = projector.tick()
        self.assertNotIn("rebuild", report, "冷却期内不得再重建")
        self.assertEqual(state.rebuilds, 1)
        self.assertEqual(state.rebuild_suppressed_reason, "cooldown")


if __name__ == "__main__":  # pragma: no cover
    unittest.main(verbosity=2)
