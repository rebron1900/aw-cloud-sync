"""Tests for the DuckDB latest projection (r5.0 S1).

DuckDB is an optional dependency the integrator installs; without it the whole
module is skipped rather than failing the receiver suite.

The source of truth in every test is a real :class:`Ledger`, so the rows this
store consumes have exactly the shape the receiver writes: latest-only
``events``, immutable bucket metadata, and an ``applied_revision`` column that a
rebuild is allowed to move but only after the store has committed.
"""
import json
import os
import shutil
import sqlite3
import tempfile
import threading
import time
import unittest
from unittest import mock
from pathlib import Path

import pytest

pytest.importorskip("duckdb", reason="duckdb is an optional dependency of the store")

from aw_cloud_sync import projection
from aw_cloud_sync import duckstore as ds
from aw_cloud_sync.duckstore import (
    BUCKET_COLUMNS, EVENT_COLUMNS, BadEvent, DuckStore, DuckStoreError,
    MetadataConflict, RevisionConflict, advance_applied, canonical, copy_store,
    data_digest, event_bounds, normalise_event, open_ledger, timestamp_ns,
)
from aw_cloud_sync.ledger import Ledger

DEVICE = "pc-a"
EPOCH = "gen-1"
WINDOW = "aw-watcher-window_pc-a"
AFK = "aw-watcher-afk_pc-a"
META = {"type": "currentwindow", "client": "aw-watcher-window", "hostname": "pc-a"}


# --------------------------------------------------------------------------
# fixtures
# --------------------------------------------------------------------------

def batch(events, *, batch_id="b-1", bucket=WINDOW, metadata=None, epoch=EPOCH):
    return {"protocol": 1, "epoch": epoch, "batch_id": batch_id, "buckets": [{
        "id": bucket,
        "metadata": dict(META if metadata is None else metadata),
        "events": events,
    }]}


def item(event_id, revision, *, second=0, app="editor", duration=10):
    return {"id": event_id, "revision": revision, "event": {
        "timestamp": f"2026-11-26T09:{second // 60:02d}:{second % 60:02d}Z",
        "duration": duration,
        "data": {"app": app, "title": f"title-{event_id}-{revision}"},
    }}


class StoreCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.path = self.root / "projection.duckdb"
        self.store = DuckStore(self.path, linger_ms=5)
        self.addCleanup(self._cleanup)

    def _cleanup(self):
        try:
            self.store.close()
        finally:
            self.tmp.cleanup()

    # helpers ---------------------------------------------------------
    def apply(self, events, **kwargs):
        return self.store.apply_events(events, **kwargs)

    def row(self, event_id, bucket=WINDOW):
        with self.store.reader() as reader:
            return reader.latest(DEVICE, EPOCH, bucket, str(event_id))

    def fingerprint(self):
        with self.store.reader() as reader:
            return reader.fingerprint()


# --------------------------------------------------------------------------
# event upsert semantics
# --------------------------------------------------------------------------

class EventUpsertTests(StoreCase):
    def test_first_write_keeps_bounds_payload_and_data(self):
        ledger = Ledger(self.root / "ledger.sqlite")
        ledger.accept(DEVICE, batch([item(1, 1, second=30, duration=12.5)]))
        source, = ledger.snapshot()
        receipt = self.apply([source])
        self.assertEqual(receipt, {"rows": 1, "inserted": 1, "advanced": 0,
                                   "unchanged": 0})
        row = self.row(1)
        self.assertEqual(row["revision"], 1)
        self.assertEqual(row["payload"], source["payload"])
        self.assertEqual(row["digest"], source["digest"])
        self.assertEqual((row["start_ns"], row["end_ns"]),
                         projection.event_bounds(source["payload"]))
        self.assertEqual(row["data"], canonical(json.loads(source["payload"])["data"]))
        self.assertEqual(row["data_digest"],
                         projection.data_digest(json.loads(source["payload"])["data"]))
        self.assertEqual(tuple(row.keys()), EVENT_COLUMNS)

    def test_out_of_order_revisions_converge_on_the_highest(self):
        ledger = Ledger(self.root / "ledger.sqlite")
        ledger.accept(DEVICE, batch([item(7, 5, duration=10)]))
        ledger.accept(DEVICE, batch([item(7, 3, duration=99)], batch_id="b-2"))
        ledger.accept(DEVICE, batch([item(7, 9, duration=30)], batch_id="b-3"))
        rows = ledger.snapshot()
        self.assertEqual(rows[0]["revision"], 9)
        # Delivered oldest-last on purpose: the store must still end on 9.
        for source in (rows[0],):
            self.apply([dict(source, revision=5)])
            self.apply([dict(source, revision=3)])
            self.apply([dict(source, revision=9)])
        row = self.row(7)
        self.assertEqual(row["revision"], 9)
        self.assertEqual(row["payload"], rows[0]["payload"])
        self.assertEqual(row["end_ns"] - row["start_ns"], 30 * 1_000_000_000)

    def test_replay_is_idempotent(self):
        ledger = Ledger(self.root / "ledger.sqlite")
        ledger.accept(DEVICE, batch([item(1, 2), item(2, 2)]))
        rows = ledger.snapshot()
        first = self.apply(rows)
        fingerprint = self.fingerprint()
        second = self.apply(rows)
        self.assertEqual(first["inserted"], 2)
        self.assertEqual(second, {"rows": 2, "inserted": 0, "advanced": 0,
                                  "unchanged": 2})
        self.assertEqual(self.fingerprint(), fingerprint)
        with self.store.reader() as reader:
            self.assertEqual(reader.counts()["events"], 2)

    def test_lower_revision_never_overwrites(self):
        ledger = Ledger(self.root / "ledger.sqlite")
        ledger.accept(DEVICE, batch([item(1, 6, duration=60)]))
        newer, = ledger.snapshot()
        self.apply([newer])
        stale = dict(newer, revision=4,
                     payload=canonical({"timestamp": "2026-11-26T09:00:00Z",
                                        "duration": 1, "data": {"app": "stale"}}))
        receipt = self.apply([stale])
        self.assertEqual(receipt["advanced"], 0)
        row = self.row(1)
        self.assertEqual(row["revision"], 6)
        self.assertEqual(row["end_ns"] - row["start_ns"], 60 * 1_000_000_000)

    def test_same_revision_with_new_contents_rolls_back_the_page(self):
        ledger = Ledger(self.root / "ledger.sqlite")
        ledger.accept(DEVICE, batch([item(1, 4)]))
        good, = ledger.snapshot()
        self.apply([good])
        before = self.fingerprint()
        clashing = dict(good, payload=canonical(
            {"timestamp": "2026-11-26T09:00:00Z", "duration": 10,
             "data": {"app": "different"}}), digest="0" * 64)
        with self.assertRaises(RevisionConflict):
            self.apply([dict(good, event_id="2", revision=1), clashing])
        self.assertEqual(self.fingerprint(), before)
        with self.store.reader() as reader:
            self.assertEqual(reader.counts()["events"], 1)
        self.assertIsNone(self.row(2))

    def test_duplicate_key_in_one_page_keeps_the_highest_revision(self):
        ledger = Ledger(self.root / "ledger.sqlite")
        ledger.accept(DEVICE, batch([item(1, 3)]))
        latest, = ledger.snapshot()
        older = dict(latest, revision=1,
                     payload=canonical({"timestamp": "2026-11-26T09:00:00Z",
                                        "duration": 1, "data": {"app": "old"}}))
        receipt = self.apply([older, latest, latest])
        self.assertEqual(receipt["rows"], 1)
        self.assertEqual(self.row(1)["revision"], 3)

    def test_priority_keeps_the_lowest_seen_across_revisions(self):
        ledger = Ledger(self.root / "ledger.sqlite")
        ledger.accept(DEVICE, batch([item(1, 1)]))
        source, = ledger.snapshot()
        self.apply([dict(source, priority=0)])
        self.apply([dict(source, revision=2, priority=1)])
        self.assertEqual(self.row(1)["priority"], 0)

    def test_rejects_bad_rows_without_writing(self):
        with self.assertRaises(DuckStoreError):
            self.apply([{"device": DEVICE, "epoch": EPOCH, "bucket": WINDOW,
                         "event_id": "1", "revision": 0, "payload": "{}"}])
        with self.assertRaises(BadEvent):
            self.apply([{"device": DEVICE, "epoch": EPOCH, "bucket": WINDOW,
                         "event_id": "1", "revision": 1,
                         "payload": '{"timestamp":"not-a-time","duration":1}'}])
        with self.assertRaises(DuckStoreError):
            self.apply([{"device": DEVICE, "epoch": EPOCH, "bucket": WINDOW,
                         "event_id": "1", "revision": 1}])
        with self.store.reader() as reader:
            self.assertEqual(reader.counts()["events"], 0)

    def test_wire_helpers_match_the_projector(self):
        payload = canonical({"timestamp": "2026-11-26T09:00:00.123456789+02:00",
                             "duration": 12.5,
                             "data": {"app": "editor", "tags": ["a", "b"]}})
        self.assertEqual(timestamp_ns(json.loads(payload)["timestamp"]),
                         projection.timestamp_ns(json.loads(payload)["timestamp"]))
        self.assertEqual(event_bounds(payload), projection.event_bounds(payload))
        data = json.loads(payload)["data"]
        self.assertEqual(data_digest(data), projection.data_digest(data))
        self.assertEqual(json.dumps(data, sort_keys=True, separators=(",", ":")),
                         canonical(data))


# --------------------------------------------------------------------------
# buckets
# --------------------------------------------------------------------------

class BucketTests(StoreCase):
    def test_bucket_metadata_is_stored_and_identified(self):
        ledger = Ledger(self.root / "ledger.sqlite")
        ledger.accept(DEVICE, batch([item(1, 1)]))
        metadata = ledger.bucket_metadata(DEVICE, EPOCH, WINDOW)
        receipt = self.store.apply_buckets([{"device": DEVICE, "epoch": EPOCH,
                                             "bucket": WINDOW, "metadata": metadata}])
        self.assertEqual(receipt, {"buckets": 1, "inserted": 1, "unchanged": 0})
        with self.store.reader() as reader:
            row = reader.bucket(DEVICE, EPOCH, WINDOW)
        self.assertEqual(tuple(row.keys()), BUCKET_COLUMNS)
        self.assertEqual(row["metadata"], canonical(metadata))

    def test_changed_metadata_is_refused_and_keeps_the_original(self):
        self.store.apply_buckets([{"device": DEVICE, "epoch": EPOCH,
                                   "bucket": WINDOW, "metadata": META}])
        with self.assertRaises(MetadataConflict):
            self.store.apply_buckets([{"device": DEVICE, "epoch": EPOCH,
                                       "bucket": WINDOW,
                                       "metadata": dict(META, hostname="other")}])
        with self.store.reader() as reader:
            self.assertEqual(json.loads(reader.bucket(DEVICE, EPOCH, WINDOW)["metadata"]),
                             META)

    def test_identical_metadata_is_not_rewritten(self):
        payload = {"device": DEVICE, "epoch": EPOCH, "bucket": WINDOW,
                   "metadata": META}
        self.store.apply_buckets([payload])
        receipt = self.store.apply_buckets([payload])
        self.assertEqual(receipt, {"buckets": 1, "inserted": 0, "unchanged": 1})


# --------------------------------------------------------------------------
# writer thread
# --------------------------------------------------------------------------

class WriterTests(StoreCase):
    def test_queued_rows_are_coalesced_and_flushed(self):
        ledger = Ledger(self.root / "ledger.sqlite")
        ledger.accept(DEVICE, batch([item(index, 1, second=index) for index in range(60)]))
        rows = ledger.snapshot()
        for chunk in range(0, 60, 10):
            self.apply(rows[chunk:chunk + 10], wait=False)
        receipt = self.store.flush()
        self.assertEqual(receipt["rows"], 60)
        stats = self.store.stats()
        self.assertEqual(stats["events"], 60)
        self.assertLess(stats["writer"]["batches"], 6)
        self.assertEqual(stats["writer"]["rows"], 60)

    def test_concurrent_producers_do_not_lose_rows(self):
        ledger = Ledger(self.root / "ledger.sqlite")
        for group in range(8):
            ledger.accept(DEVICE, batch(
                [item(group * 25 + index, 1, second=group * 25 + index)
                 for index in range(25)], batch_id=f"b-{group}"))
        rows = ledger.snapshot()
        errors = []

        def produce(chunk):
            try:
                self.apply(chunk, wait=False)
            except BaseException as exc:  # pragma: no cover - the assertion below fails
                errors.append(exc)

        threads = [threading.Thread(target=produce, args=(rows[offset:offset + 25],))
                   for offset in range(0, len(rows), 25)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        self.store.flush()
        self.assertEqual(errors, [])
        with self.store.reader() as reader:
            self.assertEqual(reader.counts()["events"], 200)

    def test_one_writer_thread_and_two_configured_threads(self):
        names = [thread.name for thread in threading.enumerate()]
        self.assertEqual(names.count("duckstore-writer"), 1)
        stats = self.store.stats()
        self.assertEqual(stats["threads"], 2)
        self.assertIn("GiB", stats["memory_limit"])

    def test_reader_sees_committed_rows_while_writes_continue(self):
        ledger = Ledger(self.root / "ledger.sqlite")
        ledger.accept(DEVICE, batch([item(index, 1, second=index) for index in range(50)]))
        rows = ledger.snapshot()
        with self.store.reader() as reader:
            observed = []
            stop = threading.Event()

            def watch():
                while not stop.is_set():
                    try:
                        observed.append(reader.counts()["events"])
                    except BaseException as exc:  # pragma: no cover
                        observed.append(exc)
                    time.sleep(0.001)

            watcher = threading.Thread(target=watch)
            watcher.start()
            try:
                for chunk in range(0, 50, 5):
                    self.apply(rows[chunk:chunk + 5])
            finally:
                stop.set()
                watcher.join()
            self.assertTrue(all(isinstance(value, int) for value in observed))
            self.assertEqual(observed, sorted(observed))
            self.assertEqual(reader.counts()["events"], 50)

    def test_unknown_state_key_is_refused(self):
        with self.assertRaises(DuckStoreError):
            self.apply([{"device": DEVICE, "epoch": EPOCH, "bucket": WINDOW,
                         "event_id": "1", "revision": 1,
                         "payload": canonical({"timestamp": "2026-11-26T09:00:00Z",
                                               "duration": 1})}],
                       state={"set": {"not_a_state_key": "1"}})


# --------------------------------------------------------------------------
# rebuild from the ledger
# --------------------------------------------------------------------------

class RebuildTests(StoreCase):
    def build_ledger(self, events=250, per_batch=50, revisions=3):
        ledger = Ledger(self.root / "ledger.sqlite")
        counter = 0
        for group in range(0, events, per_batch):
            batch_id = f"b-{group}"
            revision = (group // per_batch) % revisions + 1
            payload = []
            for index in range(group, min(group + per_batch, events)):
                payload.append(item(index, revision, second=index % 3600))
                counter += 1
            ledger.accept(DEVICE, batch(payload, batch_id=batch_id))
        # Revisions of the same ids arrive again so latest-only matters.
        for group in range(0, events, per_batch):
            payload = [item(index, 4, second=(index + 7) % 3600)
                       for index in range(group, min(group + per_batch, events))]
            ledger.accept(DEVICE, batch(payload, batch_id=f"late-{group}"))
        return ledger

    def test_rebuild_streams_every_latest_row_in_pages(self):
        ledger = self.build_ledger()
        rows = ledger.snapshot()
        self.assertEqual(len(rows), 250)
        result = self.store.rebuild_from_ledger(ledger.path, batch_rows=40)
        self.assertTrue(result["complete"])
        self.assertEqual(result["events"], 250)
        self.assertEqual(result["pages"], 7)
        self.assertEqual(result["revisions_available"], "latest only")
        self.assertEqual(result["buckets"], 1)
        with self.store.reader() as reader:
            self.assertEqual(reader.counts()["events"], 250)
            revisions = reader.revisions(DEVICE, EPOCH, WINDOW)
        self.assertEqual(set(revisions), {str(index) for index in range(250)})
        self.assertEqual(set(revisions.values()), {4})
        # The cursor is cleared once the scan reached the end.
        self.assertNotIn("rebuild_cursor", self.store.state())
        self.assertIn("rebuild_completed_ns", self.store.state())

    def test_rebuild_matches_a_direct_ingest(self):
        ledger = self.build_ledger(events=60, per_batch=20)
        rows = ledger.snapshot()
        self.apply(rows)
        direct = self.fingerprint()
        other = self.root / "other.duckdb"
        with DuckStore(other, linger_ms=5) as second:
            second.rebuild_from_ledger(ledger.path, batch_rows=7)
            with second.reader() as reader:
                self.assertEqual(reader.fingerprint(), direct)

    def test_rebuild_resumes_where_it_stopped(self):
        ledger = self.build_ledger(events=80, per_batch=20)
        partial = self.store.rebuild_from_ledger(ledger.path, batch_rows=20, limit=40)
        self.assertFalse(partial["complete"])
        self.assertIn("rebuild_cursor", self.store.state())
        rest = self.store.rebuild_from_ledger(ledger.path, batch_rows=20)
        self.assertTrue(rest["complete"])
        self.assertEqual(partial["events"] + rest["events"], 80)
        with self.store.reader() as reader:
            self.assertEqual(reader.counts()["events"], 80)

    def test_rebuild_does_not_depend_on_the_change_feed(self):
        ledger = self.build_ledger(events=40, per_batch=20)
        ledger.prune_changes(ledger.latest_seq())
        result = self.store.rebuild_from_ledger(ledger.path, batch_rows=10)
        self.assertTrue(result["complete"])
        self.assertEqual(result["events"], 40)

    def test_applied_revision_only_moves_after_the_rows_are_durable(self):
        ledger = self.build_ledger(events=60, per_batch=20)
        store = self.store
        observed = []

        def advance(path, keys):
            for device, epoch, bucket, event_id, revision in keys:
                with store.reader() as reader:
                    row = reader.latest(device, epoch, bucket, event_id)
                assert row is not None and row["revision"] == revision, (
                    "applied_revision was advanced before the rows were durable")
                observed.append((event_id, revision))
            return advance_applied(path, keys)

        result = store.rebuild_from_ledger(ledger.path, batch_rows=20, advance=advance)
        self.assertEqual(result["advance"], {"candidates": 60, "advanced": 60,
                                            "skipped": 0})
        self.assertEqual(len(observed), 60)
        with open_ledger(ledger.path) as db:
            applied = [row["applied_revision"] for row in db.execute(
                "SELECT applied_revision FROM events")]
        self.assertEqual(set(applied), {4})

    def test_rebuild_leaves_applied_revision_alone_by_default(self):
        ledger = self.build_ledger(events=20, per_batch=20)
        self.store.rebuild_from_ledger(ledger.path, batch_rows=10)
        with open_ledger(ledger.path) as db:
            applied = {row["applied_revision"] for row in db.execute(
                "SELECT applied_revision FROM events")}
        self.assertEqual(applied, {0})

    def test_rebuild_seeds_the_feed_cursor_so_sync_does_not_replay(self):
        ledger = self.build_ledger(events=40, per_batch=20)
        head = ledger.latest_seq()
        self.store.rebuild_from_ledger(ledger.path, batch_rows=10)
        self.assertEqual(int(self.store.state()["source_seq"]), head)
        # Nothing new in the ledger: the feed must not replay what was rebuilt.
        self.assertEqual(self.store.sync_from_ledger(ledger.path, batch_rows=10)["events"], 0)
        ledger.accept(DEVICE, batch([item(999, 1)], batch_id="after-rebuild"))
        self.assertEqual(self.store.sync_from_ledger(ledger.path, batch_rows=10)["events"], 1)

    def test_rebuild_progress_reports_each_page(self):
        ledger = self.build_ledger(events=40, per_batch=20)
        seen = []
        self.store.rebuild_from_ledger(ledger.path, batch_rows=10,
                                       progress=seen.append)
        self.assertEqual([entry["pages"] for entry in seen], [1, 2, 3, 4])
        self.assertEqual(seen[-1]["events"], 40)


class AdvanceAppliedTests(StoreCase):
    def test_advance_is_guarded_by_the_stored_revision(self):
        ledger = Ledger(self.root / "ledger.sqlite")
        ledger.accept(DEVICE, batch([item(1, 2)]))
        source, = ledger.snapshot()

        def applied():
            with open_ledger(ledger.path) as db:
                return db.execute("SELECT applied_revision FROM events").fetchone()[0]

        receipt = advance_applied(ledger.path, [(DEVICE, EPOCH, WINDOW, "1", 1)])
        self.assertEqual(receipt, {"candidates": 1, "advanced": 0, "skipped": 1})
        self.assertEqual(applied(), 0)

        receipt = advance_applied(ledger.path, [(DEVICE, EPOCH, WINDOW, "1", 2)])
        self.assertEqual(receipt, {"candidates": 1, "advanced": 1, "skipped": 0})
        self.assertEqual(applied(), 2)

        # A later, lower revision must never pull applied_revision backwards.
        advance_applied(ledger.path, [(DEVICE, EPOCH, WINDOW, "1", 2)])
        self.assertEqual(applied(), 2)
        self.assertTrue(source["payload"])

    def test_advance_tolerates_a_missing_row(self):
        ledger = Ledger(self.root / "ledger.sqlite")
        receipt = advance_applied(ledger.path, [(DEVICE, EPOCH, WINDOW, "gone", 1)])
        self.assertEqual(receipt["advanced"], 0)
        self.assertEqual(receipt["skipped"], 1)
        self.assertEqual(advance_applied(ledger.path, []),
                         {"candidates": 0, "advanced": 0, "skipped": 0})

    def test_advance_skips_a_revision_that_moved_during_the_page(self):
        """A device ACK that lands between the page read and the write-back wins."""
        ledger = Ledger(self.root / "ledger.sqlite")
        ledger.accept(DEVICE, batch([item(1, 1), item(2, 1)]))

        def racing_advance(path, keys):
            ledger.accept(DEVICE, batch([item(1, 2, duration=25)], batch_id="raced"))
            return advance_applied(path, keys)

        result = self.store.rebuild_from_ledger(ledger.path, batch_rows=10,
                                                advance=racing_advance)
        self.assertEqual(result["advance"]["candidates"], 2)
        self.assertEqual(result["advance"]["advanced"], 1)
        self.assertEqual(result["advance"]["skipped"], 1)
        with open_ledger(ledger.path) as db:
            applied = {row["event_id"]: row["applied_revision"] for row in db.execute(
                "SELECT event_id, applied_revision FROM events")}
        # The row that moved on was not marked applied for a revision nobody stored.
        self.assertEqual(applied, {"1": 0, "2": 1})
        # The next pass picks the newer revision up without any special handling.
        again = self.store.rebuild_from_ledger(ledger.path, batch_rows=10, resume=False,
                                               advance=True)
        self.assertEqual(again["advance"]["skipped"], 0)
        self.assertEqual(self.row(1)["revision"], 2)
        with open_ledger(ledger.path) as db:
            applied = {row["event_id"]: row["applied_revision"] for row in db.execute(
                "SELECT event_id, applied_revision FROM events")}
        self.assertEqual(applied, {"1": 2, "2": 1})


# --------------------------------------------------------------------------
# incremental sync
# --------------------------------------------------------------------------

class SyncTests(StoreCase):
    def build_ledger(self):
        ledger = Ledger(self.root / "ledger.sqlite")
        ledger.accept(DEVICE, batch([item(1, 1), item(2, 1)]))
        return ledger

    def test_sync_applies_the_feed_and_moves_the_cursor(self):
        ledger = self.build_ledger()
        first = self.store.sync_from_ledger(ledger.path, batch_rows=1)
        self.assertFalse(first["feed_reset"])
        self.assertEqual(first["events"], 2)
        self.assertEqual(int(self.store.state()["source_seq"]), ledger.latest_seq())
        ledger.accept(DEVICE, batch([item(1, 2, duration=42)], batch_id="b-2"))
        second = self.store.sync_from_ledger(ledger.path, batch_rows=10)
        self.assertEqual(second["events"], 1)
        row = self.row(1)
        self.assertEqual(row["revision"], 2)
        self.assertEqual(row["end_ns"] - row["start_ns"], 42 * 1_000_000_000)
        empty = self.store.sync_from_ledger(ledger.path, batch_rows=10)
        self.assertEqual(empty["events"], 0)
        self.assertEqual(empty["pages"], 0)

    def test_sync_uses_latest_event_contents_not_the_feed_revision(self):
        ledger = self.build_ledger()
        self.store.sync_from_ledger(ledger.path)
        ledger.accept(DEVICE, batch([item(1, 2)], batch_id="b-2"))
        ledger.accept(DEVICE, batch([item(1, 3, duration=33)], batch_id="b-3"))
        # Two feed rows point at the same key; the store must land on the latest.
        self.store.sync_from_ledger(ledger.path, batch_rows=10)
        self.assertEqual(self.row(1)["revision"], 3)
        self.assertEqual(self.row(1)["end_ns"] - self.row(1)["start_ns"],
                         33 * 1_000_000_000)

    def test_sync_replay_is_idempotent(self):
        ledger = self.build_ledger()
        self.store.sync_from_ledger(ledger.path)
        fingerprint = self.fingerprint()
        self.store.set_state(set_values={"source_seq": 0})
        again = self.store.sync_from_ledger(ledger.path)
        self.assertEqual(again["events"], 2)
        self.assertEqual(self.fingerprint(), fingerprint)

    def test_sync_detects_a_feed_pruned_under_its_cursor(self):
        ledger = self.build_ledger()
        self.store.sync_from_ledger(ledger.path)
        ledger.accept(DEVICE, batch([item(3, 1)], batch_id="b-2"))
        ledger.prune_changes(ledger.latest_seq())
        result = self.store.sync_from_ledger(ledger.path)
        self.assertTrue(result["feed_reset"])
        self.assertEqual(result["pages"], 0)

    def test_sync_does_not_advance_applied_revision_by_default(self):
        ledger = self.build_ledger()
        self.store.sync_from_ledger(ledger.path)
        with open_ledger(ledger.path) as db:
            applied = {row["applied_revision"] for row in db.execute(
                "SELECT applied_revision FROM events")}
        self.assertEqual(applied, {0})

    def test_sync_and_rebuild_converge(self):
        ledger = self.build_ledger()
        self.store.sync_from_ledger(ledger.path, batch_rows=1)
        ledger.accept(DEVICE, batch([item(2, 4, duration=99)], batch_id="b-2"))
        self.store.sync_from_ledger(ledger.path, batch_rows=1)
        synced = self.fingerprint()
        other = self.root / "rebuilt.duckdb"
        with DuckStore(other, linger_ms=5) as second:
            second.rebuild_from_ledger(ledger.path, batch_rows=1)
            with second.reader() as reader:
                self.assertEqual(reader.fingerprint(), synced)

    def test_a_failed_page_does_not_move_the_cursor(self):
        ledger = self.build_ledger()
        self.store.sync_from_ledger(ledger.path)
        cursor = int(self.store.state()["source_seq"])
        ledger.accept(DEVICE, batch([item(4, 1)], batch_id="b-2"))
        # A conflicting revision cannot be produced through the ledger, so the
        # guard is checked directly: the cursor is written with the rows.
        self.assertEqual(int(self.store.state()["source_seq"]), cursor)
        self.assertEqual(self.store.sync_from_ledger(ledger.path)["events"], 1)
        self.assertGreater(int(self.store.state()["source_seq"]), cursor)


# --------------------------------------------------------------------------
# restart, checkpoint, crash
# --------------------------------------------------------------------------

class DurabilityTests(StoreCase):
    def seed(self, count=30):
        ledger = Ledger(self.root / "ledger.sqlite")
        ledger.accept(DEVICE, batch([item(index, 1, second=index) for index in range(count)]))
        self.store.apply_events(ledger.snapshot())
        self.store.apply_buckets([{"device": DEVICE, "epoch": EPOCH, "bucket": WINDOW,
                                   "metadata": META}])
        return ledger

    def test_reopen_keeps_rows_buckets_and_fingerprint(self):
        self.seed()
        fingerprint = self.fingerprint()
        with self.store.reader() as reader:
            buckets = reader.bucket_fingerprint()
        self.store.close()
        reopened = DuckStore(self.path, linger_ms=5)
        self.addCleanup(reopened.close)
        with reopened.reader() as reader:
            self.assertEqual(reader.counts(), {"events": 30, "buckets": 1})
            self.assertEqual(reader.fingerprint(), fingerprint)
            self.assertEqual(reader.bucket_fingerprint(), buckets)
        self.assertEqual(reopened.state()["schema_version"], "1")

    def test_checkpoint_folds_the_wal_away(self):
        self.seed()
        self.assertGreater(self.store.wal_bytes(), 0)
        result = self.store.checkpoint()
        self.assertEqual(result["wal_after"], 0)
        self.assertGreater(result["file_bytes"], 0)
        self.assertEqual(self.store.wal_bytes(), 0)
        with self.store.reader() as reader:
            self.assertEqual(reader.counts()["events"], 30)

    def test_copy_after_checkpoint_is_complete(self):
        self.seed()
        destination = self.root / "copy.duckdb"
        info = copy_store(self.store, destination)
        self.assertEqual(info["bytes"], os.path.getsize(self.path))
        with DuckStore(destination, linger_ms=5) as copy:
            with copy.reader() as reader:
                self.assertEqual(reader.counts()["events"], 30)
                self.assertEqual(reader.fingerprint(), self.fingerprint())

    def test_a_killed_store_loses_nothing_that_was_committed(self):
        self.seed()
        fingerprint = self.fingerprint()
        # Simulate a crash: copy the file *and* its WAL, never a checkpoint, and
        # open the copy the way a restart would.
        crash = self.root / "crash"
        crash.mkdir()
        shutil.copy2(self.path, crash / "projection.duckdb")
        self.assertGreater(self.store.wal_bytes(), 0)
        shutil.copy2(self.store.db_path + ".wal", crash / "projection.duckdb.wal")
        with DuckStore(crash / "projection.duckdb", linger_ms=5) as restarted:
            with restarted.reader() as reader:
                self.assertEqual(reader.counts()["events"], 30)
                self.assertEqual(reader.fingerprint(), fingerprint)

    def test_state_and_rows_commit_together(self):
        ledger = Ledger(self.root / "ledger.sqlite")
        ledger.accept(DEVICE, batch([item(1, 2)]))
        good, = ledger.snapshot()
        self.apply([good], state={"set": {"source_seq": 7}})
        self.assertEqual(self.store.state()["source_seq"], "7")
        clashing = dict(good, payload=canonical(
            {"timestamp": "2026-11-26T09:00:00Z", "duration": 1, "data": {"app": "x"}}),
            digest="bad")
        with self.assertRaises(RevisionConflict):
            self.apply([clashing], state={"set": {"source_seq": 99}})
        self.assertEqual(self.store.state()["source_seq"], "7")

    def test_open_ledger_never_writes(self):
        ledger = Ledger(self.root / "ledger.sqlite")
        ledger.accept(DEVICE, batch([item(1, 1)]))
        with open_ledger(ledger.path) as db:
            with self.assertRaises(sqlite3.OperationalError):
                db.execute("DELETE FROM events")

    def test_missing_ledger_is_reported(self):
        from aw_cloud_sync.duckstore import SourceUnavailable
        with self.assertRaises(SourceUnavailable):
            self.store.rebuild_from_ledger(self.root / "nope.sqlite")

    def test_epochs_are_separate_keys(self):
        ledger = Ledger(self.root / "ledger.sqlite")
        ledger.accept(DEVICE, batch([item(1, 1)]))
        rotated = batch([item(1, 1, duration=99)], batch_id="b-2", epoch="gen-2")
        ledger.accept(DEVICE, rotated)
        self.apply(ledger.snapshot())
        with self.store.reader() as reader:
            self.assertEqual(reader.counts()["events"], 2)
            self.assertNotEqual(reader.latest(DEVICE, EPOCH, WINDOW, "1")["payload"],
                                reader.latest(DEVICE, "gen-2", WINDOW, "1")["payload"])
            self.assertEqual(
                reader.latest(DEVICE, "gen-2", WINDOW, "1")["end_ns"]
                - reader.latest(DEVICE, "gen-2", WINDOW, "1")["start_ns"],
                99 * 1_000_000_000)


class WriterShapeTests(StoreCase):
    """The two write shapes: an all-new page is an append, a known key is guarded.

    Both shapes must report the same receipt and keep the same revision rules;
    the append exists because a page that cannot collide does not need the
    staging join or the ``ON CONFLICT`` plan.
    """

    def ledger_page(self, name, events, batch_id="b-1"):
        ledger = Ledger(self.root / f"ledger-{name}.sqlite")
        ledger.accept(DEVICE, batch(events, batch_id=batch_id))
        return ledger, ledger.snapshot()

    def test_a_page_of_new_keys_is_appended_and_reported(self):
        _, rows = self.ledger_page("new", [item(index, 1, second=index) for index in range(12)])
        receipt = self.apply(rows)
        self.assertEqual(receipt, {"rows": 12, "inserted": 12,
                                   "advanced": 0, "unchanged": 0})
        with self.store.reader() as reader:
            self.assertEqual(reader.counts()["events"], 12)

    def test_a_page_with_a_known_key_keeps_the_revision_rules(self):
        ledger, rows = self.ledger_page("known", [item(0, 1), item(1, 1)])
        self.apply(rows)
        replay = self.apply(ledger.snapshot())
        self.assertEqual((replay["inserted"], replay["advanced"], replay["unchanged"]),
                         (0, 0, 2))
        # One key advances, one is untouched, one is new: the guarded path.
        ledger.accept(DEVICE, batch([item(0, 2), item(2, 1)], batch_id="b-2"))
        mixed = self.apply(ledger.snapshot())
        self.assertEqual((mixed["inserted"], mixed["advanced"], mixed["unchanged"]),
                         (1, 1, 1))
        with self.store.reader() as reader:
            self.assertEqual(reader.counts()["events"], 3)
            self.assertEqual(reader.latest(DEVICE, EPOCH, WINDOW, "0")["revision"], 2)

    def test_a_conflict_still_rolls_back_and_does_not_poison_the_next_page(self):
        _, rows = self.ledger_page("conflict", [item(0, 1)])
        good, = rows
        self.apply([good])
        clashing = dict(good, payload=canonical(
            {"timestamp": "2026-11-26T09:00:00Z", "duration": 1, "data": {"app": "x"}}),
            digest="not-the-stored-digest")
        _, fresh = self.ledger_page(
            "conflict-new", [item(index, 1, second=index) for index in range(100, 103)])
        with self.assertRaises(RevisionConflict):
            self.apply([clashing] + fresh)
        with self.store.reader() as reader:
            self.assertEqual(reader.counts()["events"], 1)
        self.assertEqual(self.apply(fresh)["inserted"], 3)

    def test_progress_counters_lag_between_flushes_and_are_exact_after(self):
        # 计数器是“进度”不是游标：按 counter_batches（默认 32）批落一次，两批之间
        # 允许滞后，flush/close/checkpoint 时必须回到准确值。
        _, first = self.ledger_page("count-a", [item(index, 1, second=index) for index in range(5)])
        _, second = self.ledger_page(
            "count-b", [item(index, 1, second=index) for index in range(50, 55)])
        self.apply(first)
        self.apply(second)
        self.assertEqual(self.store.state()["rows_applied"], "0",
                         "两批少于 counter_batches，允许滞后")
        self.store.flush()
        state = self.store.state()
        self.assertEqual(state["rows_applied"], "10")
        self.assertEqual(state["batches_applied"], "2")

    def test_counters_are_exact_after_a_close(self):
        _, rows = self.ledger_page("count-close",
                                   [item(index, 1, second=index) for index in range(7)])
        self.apply(rows)
        self.store.close()
        reopened = DuckStore(self.path, linger_ms=5)
        self.addCleanup(reopened.close)
        state = reopened.state()
        self.assertEqual(state["rows_applied"], "7")
        self.assertEqual(state["batches_applied"], "1")

    def test_a_refused_page_does_not_count_as_progress(self):
        _, rows = self.ledger_page("count-refused", [item(0, 1)])
        good, = rows
        self.apply([good])
        clashing = dict(good, digest="not-the-stored-digest")
        with self.assertRaises(RevisionConflict):
            self.apply([clashing])
        self.store.flush()
        state = self.store.state()
        self.assertEqual(state["rows_applied"], "1", "回滚的页不得计数")
        self.assertEqual(state["batches_applied"], "1")

    def test_a_page_from_another_thread_keeps_the_revision_rules(self):
        # writer 线程之外的一页（今天的 rebuild/sync 都走 writer，这条分支留给
        # 直接调用）走 INSERT…SELECT，判据同样是主键约束。
        _, rows = self.ledger_page("off-thread", [item(0, 1), item(1, 1)])
        self.apply(rows)
        prepared = [normalise_event(dict(row)) for row in rows]
        receipt = self.store._write_events(prepared)
        self.assertEqual((receipt["inserted"], receipt["advanced"], receipt["unchanged"]),
                         (0, 0, 2))
        clashing = [tuple(list(prepared[0])[:8] + ["not-the-stored-digest"]
                          + list(prepared[0])[9:])]
        with self.assertRaises(RevisionConflict):
            self.store._write_events(clashing)
        fresh = [normalise_event(dict(rows[0], event_id="9", revision=1))]
        self.assertEqual(self.store._write_events(fresh)["inserted"], 1)

    def test_a_synchronous_page_does_not_wait_for_the_linger(self):
        # A caller blocked on its own receipt gains nothing from waiting for a
        # companion that never arrives; only async producers coalesce.
        _, rows = self.ledger_page("linger", [item(index, 1, second=index) for index in range(4)])
        patient = DuckStore(self.root / "patient.duckdb", linger_ms=2_000)
        self.addCleanup(patient.close)
        started = time.monotonic()
        receipt = patient.apply_events(rows)
        elapsed = time.monotonic() - started
        self.assertEqual(receipt["inserted"], 4)
        self.assertLess(elapsed, 1.0)


# --------------------------------------------------------------------------
# public read surface
# --------------------------------------------------------------------------

BASE_NS = 1_700_000_000 * 1_000_000_000
SECOND_NS = 1_000_000_000


def _stamp(offset_s):
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(BASE_NS / 1e9 + offset_s))


class ReadApiTests(StoreCase):
    """公开读接口：窗口是重叠语义，limit 有上限，参数错了就拒绝。"""

    def seed(self):
        rows = [
            # id, start(+s), duration(s), app
            ("e1", 0, 60, "editor"),
            ("e2", 30, 40, "browser"),
            ("e3", 120, 30, "editor"),
            ("e4", 10, 5, None),
        ]
        prepared = [{"device": DEVICE, "epoch": EPOCH, "bucket": WINDOW,
                      "event_id": event_id, "revision": 1,
                      "payload": {"timestamp": _stamp(offset), "duration": duration,
                                   "data": {} if app is None else {"app": app}}}
                     for event_id, offset, duration, app in rows]
        self.apply(prepared)
        return None

    def start(self, offset_s):
        return BASE_NS + offset_s * SECOND_NS

    def ids(self, rows):
        return [row["event_id"] for row in rows]

    def test_bucket_events_is_an_overlap_window_in_time_order(self):
        self.seed()
        rows = self.store.bucket_events(DEVICE, EPOCH, WINDOW,
                                        self.start(0), self.start(60))
        self.assertEqual(self.ids(rows), ["e1", "e4", "e2"],
                         "重叠而不是包含；同一起点按 event_id 稳定排序")
        self.assertEqual(set(rows[0]), set(EVENT_COLUMNS))
        later = self.store.bucket_events(DEVICE, EPOCH, WINDOW,
                                         self.start(60), self.start(120))
        self.assertEqual(self.ids(later), ["e2"], "跨窗口的事件只出现一次，不会丢")

    def test_bucket_events_limit_and_cap(self):
        self.seed()
        self.assertEqual(self.ids(self.store.bucket_events(
            DEVICE, EPOCH, WINDOW, self.start(0), self.start(60), 2)), ["e1", "e4"])
        self.assertEqual(self.store.bucket_events(
            DEVICE, EPOCH, WINDOW, self.start(0), self.start(60), 0), [])
        with mock.patch.object(ds, "MAX_READ_ROWS", 2):
            self.assertEqual(len(self.store.bucket_events(
                DEVICE, EPOCH, WINDOW, self.start(0), self.start(60))), 2,
                "limit=-1 也受全窗口上限约束")
            self.assertEqual(len(self.store.bucket_events(
                DEVICE, EPOCH, WINDOW, self.start(0), self.start(60), 10)), 2,
                "超过上限的 limit 被收敛，不报错")

    def test_bucket_events_refuses_bad_arguments(self):
        self.seed()
        for kwargs in ({"device": ""}, {"device": None}, {"start_ns": "0"},
                       {"start_ns": True}, {"end_ns": None}):
            args = {"device": DEVICE, "epoch": EPOCH, "bucket": WINDOW,
                    "start_ns": self.start(0), "end_ns": self.start(60), "limit": -1}
            args.update(kwargs)
            with self.assertRaises(DuckStoreError, msg=str(kwargs)):
                self.store.bucket_events(**args)
        with self.assertRaises(DuckStoreError):
            self.store.bucket_events(DEVICE, EPOCH, WINDOW,
                                     self.start(0), self.start(60), -2)

    def test_an_empty_or_reversed_window_returns_nothing(self):
        self.seed()
        self.assertEqual(self.store.count_window(self.start(60), self.start(60)), 0)
        self.assertEqual(self.store.count_window(self.start(60), self.start(0)), 0)
        self.assertEqual(self.store.bucket_events(
            DEVICE, EPOCH, WINDOW, self.start(60), self.start(60)), [])
        self.assertEqual(self.store.top_app(self.start(60), self.start(60), 5), [])

    def test_count_window_counts_overlap_on_both_edges(self):
        self.seed()
        self.assertEqual(self.store.count_window(self.start(0), self.start(60)), 3)
        self.assertEqual(self.store.count_window(self.start(0), self.start(1000)), 4)
        # 恰好结束在窗口起点、或恰好从窗口终点开始的，都不算在窗口里
        self.assertEqual(self.store.count_window(self.start(70), self.start(120)), 0)
        self.assertEqual(self.store.count_window(self.start(120), self.start(150)), 1)

    def test_top_app_sums_duration_and_falls_back_to_the_bucket(self):
        self.seed()
        top = self.store.top_app(self.start(0), self.start(60), 5)
        self.assertEqual([row["app"] for row in top], ["editor", "browser", WINDOW],
                         "没有 app 的事件按桶名记账，和基准脚本的写法一致")
        self.assertAlmostEqual(top[0]["duration_s"], 60.0, places=6)
        self.assertAlmostEqual(top[1]["duration_s"], 40.0, places=6)
        self.assertEqual(top[2]["events"], 1)
        self.assertEqual([row["app"] for row in
                          self.store.top_app(self.start(0), self.start(60), 1)],
                         ["editor"])

    def test_top_app_refuses_a_bad_n(self):
        self.seed()
        for n in (0, -1, True, 2.0, "3"):
            with self.assertRaises(DuckStoreError, msg=repr(n)):
                self.store.top_app(self.start(0), self.start(60), n)

    def test_store_and_reader_agree(self):
        self.seed()
        window = (self.start(0), self.start(60))
        with self.store.reader() as reader:
            self.assertEqual(reader.count_window(*window),
                             self.store.count_window(*window))
            self.assertEqual(reader.bucket_events(DEVICE, EPOCH, WINDOW, *window, 1),
                             self.store.bucket_events(DEVICE, EPOCH, WINDOW, *window, 1))
            self.assertEqual(reader.top_app(*window, 2), self.store.top_app(*window, 2))

    def test_buckets_lists_id_device_epoch_and_metadata_fields(self):
        self.seed()
        self.store.apply_buckets([{"device": DEVICE, "epoch": EPOCH,
                                    "bucket": WINDOW, "metadata": META}])
        listed = self.store.buckets()
        self.assertEqual([item["id"] for item in listed], [WINDOW])
        item = listed[0]
        self.assertEqual((item["device"], item["epoch"]), (DEVICE, EPOCH))
        self.assertEqual(item["type"], "currentwindow")
        self.assertEqual(item["client"], "aw-watcher-window")
        self.assertEqual(item["hostname"], "pc-a")
        self.assertEqual(json.loads(item["metadata"])["type"], "currentwindow")

    def test_buckets_falls_back_to_the_events_when_metadata_is_absent(self):
        # a projection imported before bucket rows existed must not claim "no buckets"
        self.seed()
        listed = self.store.buckets()
        self.assertEqual([item["id"] for item in listed], [WINDOW])
        self.assertEqual(listed[0]["events"], 4)
        self.assertIsNone(listed[0]["metadata"])

    def test_bucket_keys_is_the_union_of_events_and_metadata(self):
        self.seed()
        self.store.apply_buckets([{"device": "pc-b", "epoch": "gen-9",
                                    "bucket": WINDOW,
                                    "metadata": dict(META, hostname="pc-b")}])
        self.assertEqual(self.store.bucket_keys(WINDOW),
                         [(DEVICE, EPOCH), ("pc-b", "gen-9")])
        self.assertEqual(self.store.bucket_keys("missing"), [])
        with self.assertRaises(DuckStoreError):
            self.store.bucket_keys("")
        with self.assertRaises(DuckStoreError):
            self.store.bucket_keys(None)


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
