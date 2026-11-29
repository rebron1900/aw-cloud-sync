"""A completed rebuild must be complete in the *file*, not only in its counters.

The failure this pins (r5.0 S3.1): a 176 949-row ledger rebuilt at
``batch_rows=200`` reported ``pages=885 events=176749 complete=True`` while a
reader that could only see ``projection.duckdb`` -- a read-only connection, or
a plain ``cp`` -- saw 153 600 rows with the last bucket cut at its 768th page.
Nothing was lost: the tail was still in the WAL, and the only fold was the
housekeeping checkpoint at batch 768. The same run also left
``ingest_state.rows_applied`` at 172 800, because the counters move on the
housekeeping path and the rebuild never flushed.

So these tests assert three things on a real-shaped ledger:

* per-bucket row counts equal the ledger's, at ``batch_rows=200``, five times;
* ``rows_applied`` equals the total;
* ``complete=True`` implies the main file alone answers the full count -- and a
  rebuild whose pages are silently dropped raises instead of reporting success.
"""
import os
import shutil
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path

import pytest

pytest.importorskip("duckdb", reason="duckdb is an optional dependency of the store")

sys.path.insert(0, str(Path(__file__).resolve().parent))

from aw_cloud_sync.duckstore import DuckStore, DuckStoreError
from aw_cloud_sync.ledger import Ledger

DEVICE = "test-device"
EPOCH = "gen-1"
BATCH_ROWS = 200
#: The tail bucket, deliberately last in ``(device, epoch, bucket, event_id)``
#: order, with more rows than a single housekeeping checkpoint interval -- the
#: shape that made the truncation visible.
TAIL_BUCKET = "aw-watcher-window_pc-1"
TAIL_ROWS = 30_000
HEAD_BUCKETS = (("aw-watcher-afk_pc-1", 3_000, "afkstatus"),
                ("aw-watcher-input_pc-1", 3_000, "os.hid.input"))
TOTAL_ROWS = TAIL_ROWS + sum(count for _bucket, count, _kind in HEAD_BUCKETS)


def bucket_meta(name: str, kind: str) -> dict:
    return {"type": kind, "client": name.split("_")[0], "hostname": "pc-1"}


def batch(batch_id: str, bucket: str, kind: str, start: int, count: int) -> dict:
    events = []
    for offset in range(count):
        event_id = start + offset
        events.append({
            "id": event_id,
            "revision": 1,
            "event": {"timestamp": f"2026-11-20T{event_id % 24:02d}:"
                                   f"{event_id % 60:02d}:00Z",
                      "duration": 1.5,
                      "data": {"app": f"app-{event_id % 11}.exe",
                               "title": f"title-{event_id % 97}"}},
        })
    return {"protocol": 1, "epoch": EPOCH, "batch_id": batch_id, "buckets": [{
        "id": bucket, "metadata": bucket_meta(bucket, kind), "events": events}]}


def build_ledger(path: Path) -> None:
    ledger = Ledger(path)
    for bucket, count, kind in HEAD_BUCKETS:
        for start in range(0, count, BATCH_ROWS):
            ledger.accept(DEVICE, batch(f"{bucket}-{start}", bucket, kind,
                                        start, min(BATCH_ROWS, count - start)))
    for start in range(0, TAIL_ROWS, BATCH_ROWS):
        ledger.accept(DEVICE, batch(f"{TAIL_BUCKET}-{start}", TAIL_BUCKET,
                                    "currentwindow", start,
                                    min(BATCH_ROWS, TAIL_ROWS - start)))
    # The real preview ledger has an empty change feed and a sequence far above
    # it (every change already pruned); a rebuild must not care.
    con = sqlite3.connect(path)
    try:
        con.execute("DELETE FROM changes")
        con.execute("UPDATE sqlite_sequence SET seq=9_999_999 WHERE name='changes'")
        if con.total_changes == 0:
            con.execute("INSERT INTO sqlite_sequence(name, seq) VALUES ('changes', 9999999)")
        con.commit()
    finally:
        con.close()


def ledger_counts(path: Path) -> dict:
    con = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
    try:
        return {str(bucket): int(count) for bucket, count in con.execute(
            "SELECT bucket, count(*) FROM events GROUP BY 1")}
    finally:
        con.close()


def projection_counts(store: DuckStore) -> dict:
    reader = store.reader()
    try:
        return {str(bucket): int(count) for bucket, count in reader._query(
            "SELECT bucket, count(*) FROM cloud_events GROUP BY 1")}
    finally:
        reader.close()


def count_main_file_only(path: str) -> int:
    """Rows a reader sees in ``<db>`` alone: what a backup or ``cp`` copies."""
    import duckdb

    bare = path + ".bare"
    for suffix in ("", ".wal"):
        if os.path.exists(bare + suffix):
            os.remove(bare + suffix)
    shutil.copyfile(path, bare)
    try:
        con = duckdb.connect(bare, read_only=True)
        try:
            return int(con.execute("SELECT count(*) FROM cloud_events").fetchone()[0])
        finally:
            con.close()
    finally:
        os.remove(bare)


class RebuildCompletenessTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="awcs-rebuild-")
        cls.ledger = Path(cls.tmp) / "ledger.sqlite"
        build_ledger(cls.ledger)
        cls.expected = ledger_counts(cls.ledger)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def store(self, name: str, **kwargs) -> DuckStore:
        path = os.path.join(self.tmp, name)
        for suffix in ("", ".wal"):
            if os.path.exists(path + suffix):
                os.remove(path + suffix)
        kwargs.setdefault("memory_limit", "2GB")
        store = DuckStore(path, **kwargs)
        self.addCleanup(store.close)
        return store

    def test_the_ledger_is_the_shape_the_bug_needed(self):
        self.assertEqual(sum(self.expected.values()), TOTAL_ROWS)
        self.assertEqual(self.expected[TAIL_BUCKET], TAIL_ROWS)
        con = sqlite3.connect(f"file:{self.ledger}?mode=ro", uri=True)
        try:
            self.assertEqual(con.execute("SELECT count(*) FROM changes").fetchone()[0], 0)
        finally:
            con.close()

    def test_five_rebuilds_at_200_rows_agree_with_the_ledger(self):
        # ``checkpoint_batches=2`` puts a housekeeping fold inside the run, which
        # is the situation the real 176k rebuild hit at its 768th page.
        for run in range(1, 6):
            with self.subTest(run=run):
                store = self.store(f"run{run}.duckdb", checkpoint_batches=2)
                report = store.rebuild_from_ledger(self.ledger, batch_rows=BATCH_ROWS,
                                                   resume=False)
                self.assertTrue(report["complete"])
                self.assertEqual(report["events"], TOTAL_ROWS)
                actual = projection_counts(store)
                self.assertEqual(actual, self.expected)
                self.assertEqual(sum(actual.values()), TOTAL_ROWS)
                self.assertEqual(int(store.state()["rows_applied"]), TOTAL_ROWS)
                # complete=True must be true of the file, not just of the loop.
                self.assertEqual(count_main_file_only(store.db_path), TOTAL_ROWS)
                self.assertEqual(store.wal_bytes(), 0)
                verified = report["verified"]
                self.assertIsNotNone(verified)
                self.assertEqual(verified["projection"], TOTAL_ROWS)
                self.assertEqual(verified["ledger_at_end"], TOTAL_ROWS)

    def test_a_tail_page_that_never_lands_fails_the_rebuild(self):
        store = self.store("lossy.duckdb", checkpoint_batches=2)
        original = store._append_page
        calls = {"n": 0}

        def lossy(rows, by_column, *, state):
            calls["n"] += 1
            if calls["n"] == 3:
                # The old failure mode: the page is counted, nothing is written,
                # and no exception is raised.
                return len(rows), 0
            return original(rows, by_column, state=state)

        store._append_page = lossy
        with self.assertRaises(DuckStoreError) as caught:
            store.rebuild_from_ledger(self.ledger, batch_rows=BATCH_ROWS, resume=False)
        self.assertIn("were not committed", str(caught.exception))
        self.assertLess(sum(projection_counts(store).values()), TOTAL_ROWS)

    def test_verification_can_be_skipped_and_then_the_loss_is_silent(self):
        # Documents the opt-out: without ``verify`` the same lossy rebuild reports
        # success. This is why the check is on by default.
        store = self.store("lossy-noverify.duckdb")
        original = store._append_page
        calls = {"n": 0}

        def lossy(rows, by_column, *, state):
            calls["n"] += 1
            if calls["n"] == 3:
                return len(rows), 0
            return original(rows, by_column, state=state)

        store._append_page = lossy
        report = store.rebuild_from_ledger(self.ledger, batch_rows=BATCH_ROWS,
                                           resume=False, verify=False)
        self.assertTrue(report["complete"])
        self.assertEqual(report["events"], TOTAL_ROWS)
        self.assertIsNone(report["verified"])
        self.assertLess(sum(projection_counts(store).values()), TOTAL_ROWS)

    def test_a_resumed_rebuild_still_ends_complete(self):
        store = self.store("resume.duckdb")
        first = store.rebuild_from_ledger(self.ledger, batch_rows=BATCH_ROWS,
                                          resume=False, limit=1_000)
        self.assertFalse(first["complete"])
        self.assertEqual(sum(projection_counts(store).values()), 1_000)
        second = store.rebuild_from_ledger(self.ledger, batch_rows=BATCH_ROWS,
                                           resume=True)
        self.assertTrue(second["complete"])
        self.assertEqual(projection_counts(store), self.expected)
        self.assertEqual(int(store.state()["rows_applied"]), TOTAL_ROWS)

    def test_a_missing_ledger_is_still_a_clear_error(self):
        store = self.store("missing.duckdb")
        with self.assertRaises(Exception) as caught:
            store.rebuild_from_ledger(os.path.join(self.tmp, "nope.sqlite"),
                                      batch_rows=BATCH_ROWS, resume=False)
        self.assertIn("ledger", str(caught.exception))


if __name__ == "__main__":
    unittest.main()
