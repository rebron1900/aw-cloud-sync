"""r4.7.5: a frozen bucket's probe mismatch must never materialise the archive.

The r4.7.3/r4.7.4 check of a frozen bucket is a row count plus two boundary
reads. When either disagrees the bucket has to be compared again, and r4.7.4 did
that by building one dict per row of the whole bucket: on the real archive
(``/tmp/awcs-big/projection.sqlite``, 5.85M rows, one bucket holding 5.74M rows
inside 9 days) that is several GB and the process is killed.

r4.7.5 replaces it with a segmented scan (``_scan_segments``): 30-day windows,
each bisected until one read carries at most ``MAX_SEGMENT_ROWS`` rows, one
ledger slice at a time, counters only, a bounded repair-candidate set.

This module is the acceptance suite for that contract:

1. size is bounded — one AW read carries at most ``MAX_ROWS_PER_READ`` rows and
   spans at most ``RECONCILE_WINDOW_NS``; a bucket with 5.74M rows inside one
   30-day window is the shape that forces a row cap as well as a time cap;
2. memory is bounded — the peak is measured as real process RSS (``VmHWM``),
   not only as Python allocations, and the 5.74M-row passes must stay under 1 GB;
3. the report keeps its r4.7.3/r4.7.4 meaning: ``frozen_fallback``/``scanned``
   mark the fallback, ``segments``/``reads``/``segment_gap`` describe the walk,
   ``missing``/``mismatched``/``foreign``/``awaiting`` keep their counts, and
   ``blocked`` still means "not proven, do not write";
4. ``safe`` never rewrites a mismatch, ``repair`` rewrites mismatches only, a
   foreign row is never deleted, ``limit`` stays a per-pass budget that
   accumulates, and an ``awaiting`` row is not judged;
5. the normal path is untouched: a frozen bucket with a live tail reconciles in
   well under 5 s and reads ~0.4 kB, never blocking.

The archive runs are opt-in and never materialise the bucket: the biggest bucket
is chosen with ``COUNT(*)``, the file is opened without ``Store``'s schema work,
rows are read slice by slice, and no payload is printed. They are opt-in twice
(``AWCS_BIG_DB`` and ``AWCS_BIG_ALLOW_HEAVY=1``) because an unfixed build dies on
them; ``AWCS_BIG_RW=1`` additionally allows the store to build the r4.7.5
segment index, which the source archive does not have (read-only source stays
read-only).
"""
import contextlib
import hashlib
import json
import os
import sqlite3
import time
import tracemalloc
import unittest
from pathlib import Path

from aw_cloud_sync.ledger import canonical
from aw_cloud_sync.projection import (
    MAX_SEGMENT_ROWS, RECONCILE_WINDOW_NS, AwClient, Projector, Store,
    duration_wire, iso_from_ns, timestamp_ns,
)

from test_projection import ProjectionCase

DEVICE = "pc-a"
EPOCH = "gen-1"
BUCKET = "aw-watcher-input_pc-a"
META = {"type": "currentwindow", "client": "aw-watcher-input", "hostname": "pc-a"}
NS = 1_000_000_000
DAY_NS = 24 * 3600 * NS

#: Rows one AW read may return. The whole-bucket scan was removed because such a
#: read cannot be compared without holding it; the module's own slice size must
#: stay at or under this QA gate.
MAX_ROWS_PER_READ = 20_000
#: A fallback pass may use this fraction of "materialise the whole bucket".
PEAK_FRACTION = 0.75
#: Real-RSS ceiling for one 5.74M-row pass (QA gate from the r4.7.5 brief).
RSS_CEILING_MB = 1024.0
#: The normal path must stay comfortably inside one 5 s sync interval.
NORMAL_PATH_SECONDS = 5.0


def peak_of(action):
    """Run ``action`` and return (result, peak bytes of Python objects)."""
    tracemalloc.start()
    tracemalloc.reset_peak()
    try:
        result = action()
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()
    return result, peak


def _status_field(name):
    try:
        with open("/proc/self/status", encoding="ascii") as handle:
            for line in handle:
                if line.startswith(name + ":"):
                    return int(line.split()[1])
    except OSError:
        return 0
    return 0


def rss_peak_mb():
    """Process high-water RSS in MB — the real peak, not a Python estimate."""
    return _status_field("VmHWM") / 1024.0


def rss_now_mb():
    return _status_field("VmRSS") / 1024.0


def digest_of(data):
    encoded = json.dumps(data, ensure_ascii=False, sort_keys=True,
                         separators=(",", ":"), allow_nan=False)
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()


class BoundedClient(AwClient):
    """An AW client that records the shape of every event read."""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.reads = []          # (lo_ns, hi_ns, rows_returned)
        self.insert_calls = 0

    def events_in(self, bucket, start_ns, end_ns):
        events = super().events_in(bucket, start_ns, end_ns)
        self.reads.append((int(start_ns), int(end_ns), len(events)))
        return events

    def all_events(self, bucket):
        events = super().all_events(bucket)
        self.reads.append((0, 0, len(events)))
        return events

    def edge_events(self, bucket, start_ns, end_ns, limit=50):
        # r4.7.3 asks for the boundary row's own interval with a positional
        # limit; aw-server answers newest-first and truncates at it, which is
        # exactly what can hide a boundary row inside a dense interval.
        events = super().edge_events(bucket, start_ns, end_ns)
        return events[:limit]

    def insert_events(self, bucket, events):
        self.insert_calls += 1
        return super().insert_events(bucket, events)


class SegmentedCase(ProjectionCase):
    """Fixture: rows seeded straight into the projection store and the fake AW."""

    def setUp(self):
        super().setUp()
        self.client = BoundedClient(self.aw.url, timeout=5)
        self.projector = Projector(self.ledger, self.store, self.client, batch=200)
        self.name = None

    # -- seeding -----------------------------------------------------------
    def seed(self, count, *, spacing_ns=13 * NS, duration_ns=NS,
             base="2026-01-01T00:00:00Z"):
        self.store.ensure_bucket(DEVICE, EPOCH, BUCKET, META)
        name = self.store.bucket_row(DEVICE, EPOCH, BUCKET)["cloud_bucket"]
        if name not in self.aw.buckets:
            self.aw.add_bucket(name, META)
        base_ns = timestamp_ns(base)
        rows = []
        for index in range(count):
            start = base_ns + index * spacing_ns
            end = start + duration_ns
            payload = json.dumps({"timestamp": iso_from_ns(start),
                                  "duration": duration_wire(duration_ns),
                                  "data": {"status": "afk", "source": str(index)}})
            rows.append({
                "device": DEVICE, "epoch": EPOCH, "bucket": BUCKET,
                "event_id": "src-%d" % index, "revision": 1,
                "payload": payload,
                "digest": hashlib.sha256(payload.encode()).hexdigest(),
                "data_digest": digest_of(json.loads(payload)["data"]),
                "start_ns": start, "end_ns": end, "priority": 0,
            })
        self.store.pin_events(rows)
        pinned = self.store.events_for(DEVICE, EPOCH, BUCKET)
        for row in pinned:
            self.aw.add_event(name, row["start_ns"], row["end_ns"],
                              json.loads(row["payload"])["data"],
                              event_id=row["cloud_id"])
        self.settle()
        self.name = name
        return name, pinned

    def settle(self):
        with self.store.connect() as db:
            db.execute("UPDATE cloud_events SET applied_revision=revision"
                       " WHERE device=? AND epoch=? AND bucket=?",
                       (DEVICE, EPOCH, BUCKET))

    # -- fault injection ---------------------------------------------------
    def freeze_at(self, row_index):
        rows = sorted(self.store.events_for(DEVICE, EPOCH, BUCKET),
                      key=lambda row: int(row["start_ns"]))
        self.store.set_frozen(DEVICE, EPOCH, BUCKET, int(rows[row_index]["end_ns"]))

    def freeze_after_last(self):
        rows = self.store.events_for(DEVICE, EPOCH, BUCKET)
        self.store.set_frozen(DEVICE, EPOCH, BUCKET,
                              max(int(row["end_ns"]) for row in rows))

    def force_probe_mismatch(self):
        """Make the captured boundary row disagree, without touching AW."""
        bucket = self.store.bucket_row(DEVICE, EPOCH, BUCKET)
        captured = json.loads(bucket["frozen_probe"])
        self.assertIsNotNone(captured.get("first"), "freeze first: no probe captured")
        captured["first"]["data_digest"] = "0" * 64
        with self.store.connect() as db:
            db.execute("UPDATE cloud_buckets SET frozen_probe=?"
                       " WHERE device=? AND epoch=? AND bucket=?",
                       (canonical(captured), DEVICE, EPOCH, BUCKET))

    def tamper(self, cloud_id, data=None):
        row = self.aw.rows[cloud_id]
        self.aw.rows[cloud_id] = dict(row, data=data or {"app": "tampered"})

    def drop(self, cloud_id):
        self.aw.rows.pop(cloud_id, None)

    def aw_row(self, cloud_id):
        return self.aw.rows.get(cloud_id)

    # -- assertions --------------------------------------------------------
    def state(self):
        return self.store.bucket_row(DEVICE, EPOCH, BUCKET)["state"]

    def detail(self, report):
        return report["buckets"][self.name]

    def assert_reads_bounded(self, reads):
        self.assertTrue(reads, "the fallback must read the bucket")
        self.assertLessEqual(
            MAX_SEGMENT_ROWS, MAX_ROWS_PER_READ,
            "MAX_SEGMENT_ROWS grew past the QA gate of %d rows" % MAX_ROWS_PER_READ)
        biggest = max(rows for _lo, _hi, rows in reads)
        self.assertLessEqual(
            biggest, MAX_ROWS_PER_READ,
            "one AW read returned %d rows; a 5.74M-row segment cannot be held"
            % biggest)
        widest = max(hi - lo for lo, hi, _rows in reads)
        self.assertLessEqual(widest, RECONCILE_WINDOW_NS + 2,
                             "a read spanned %d ns, more than one 30-day segment" % widest)


class BoundedFallbackTests(SegmentedCase):
    """The probe-mismatch fallback must not materialise the bucket."""

    def test_a_probe_mismatch_over_100k_rows_stays_bounded(self):
        # 100k rows at 8 s spacing: 9.3 days, i.e. ONE 30-day segment — the same
        # shape as the 5.74M-row real bucket. Time segmentation alone cannot
        # bound this; only a row cap can.
        _, pinned = self.seed(100_000, spacing_ns=8 * NS)
        span_ns = pinned[-1]["end_ns"] - pinned[0]["start_ns"]
        self.assertLess(span_ns, 30 * DAY_NS, "fixture must sit inside one segment")
        self.freeze_after_last()
        self.force_probe_mismatch()
        baseline_rows, baseline_peak = peak_of(
            lambda: self.store.events_for(DEVICE, EPOCH, BUCKET))
        self.assertEqual(len(baseline_rows), 100_000)
        del baseline_rows
        self.client.reads.clear()
        report, peak = peak_of(lambda: self.projector.reconcile())
        detail = self.detail(report)
        self.assertEqual(report["error"], None)
        self.assertTrue(detail.get("frozen_fallback"), detail)
        self.assertEqual(report["scanned"], 1)
        self.assertGreaterEqual(detail.get("reads", 0), 5, detail)
        self.assertFalse(detail.get("segment_gap"), detail)
        self.assertEqual(report["missing"], 0, detail)
        self.assertEqual(report["mismatched"], 0, detail)
        self.assertEqual(report["foreign"], 0, detail)
        self.assertEqual(report["blocked"], [], detail)
        self.assertEqual(self.state(), "active")
        self.assert_reads_bounded(self.client.reads)
        # The Python-object peak is a structural proxy for the unit tier; the
        # real-RSS gate is in the archive tests below (a fresh process there).
        self.assertLess(
            peak, PEAK_FRACTION * baseline_peak,
            "fallback peak %.1f MB vs %.1f MB to materialise the bucket: the"
            " archive is still being held whole" % (peak / 1e6, baseline_peak / 1e6))
        self.assertLess(rss_peak_mb(), RSS_CEILING_MB,
                        "process peak RSS %.0f MB" % rss_peak_mb())

    def test_a_tampered_row_far_inside_one_segment_is_still_found(self):
        _, pinned = self.seed(100_000, spacing_ns=8 * NS)
        self.freeze_after_last()
        self.force_probe_mismatch()
        victim = pinned[70_000]["cloud_id"]
        self.tamper(victim)
        report = self.projector.reconcile()
        detail = self.detail(report)
        self.assertTrue(detail.get("frozen_fallback"), detail)
        self.assertEqual(report["mismatched"], 1, detail)
        self.assertEqual(report["missing"], 0, detail)
        self.assertEqual(report["blocked"], [self.name])
        self.assertEqual(self.state(), "blocked")
        self.assertEqual(self.client.insert_calls, 0, "report mode must not write")
        self.assertLess(rss_peak_mb(), RSS_CEILING_MB,
                        "process peak RSS %.0f MB" % rss_peak_mb())


class NormalPathTests(SegmentedCase):
    """The frozen + live path must stay cheap: <= 5 s and ~0.4 kB per pass."""

    def test_a_frozen_bucket_with_a_live_tail_costs_seconds_and_bytes(self):
        self.seed(21, spacing_ns=60 * NS, duration_ns=10 * NS)
        self.freeze_at(14)                       # 15 frozen, 6 live
        for attempt in range(3):
            started = time.monotonic()
            report = self.projector.reconcile(recover_missing=True)
            elapsed = time.monotonic() - started
            detail = self.detail(report)
            self.assertTrue(detail.get("frozen_ok"), detail)
            self.assertFalse(detail.get("scanned"), detail)
            self.assertEqual(report["blocked"], [], detail)
            self.assertEqual(report["missing"] + report["mismatched"], 0, detail)
            self.assertEqual(report["foreign"], 0, detail)
            self.assertLess(elapsed, NORMAL_PATH_SECONDS,
                            "pass %d took %.2f s" % (attempt, elapsed))
            self.assertLess(report["read_bytes"], 4096,
                            "pass %d read %d bytes"
                            % (attempt, report["read_bytes"]))
            if attempt == 2:
                # Recorded for the report: the archived figure is ~423 B; this
                # fixture has 6 live rows, so a few hundred bytes more.
                self.assertLessEqual(report["read_bytes"], 2048, report["read_bytes"])
        self.assertEqual(self.client.insert_calls, 0)

    def test_the_watermark_keeps_both_segments_distinct_and_unblocked(self):
        _, pinned = self.seed(21, spacing_ns=60 * NS, duration_ns=10 * NS)
        self.freeze_at(10)
        report = self.projector.reconcile(recover_missing=True)
        detail = self.detail(report)
        self.assertEqual(detail["frozen_rows"], 11, detail)
        self.assertEqual(detail["live_rows"], 10, detail)
        self.assertEqual(detail["frozen_rows"] + detail["live_rows"], 21, detail)
        self.assertEqual(report["blocked"], [], detail)
        self.assertEqual(report["foreign"], 0, detail)


class SegmentBoundaryTests(SegmentedCase):
    """Rows and long events across segment and watermark boundaries."""

    def long_bucket(self, count=25_000):
        """~90 days of rows (over MAX_FULL_SCAN), some crossing 30-day boundaries."""
        self.store.ensure_bucket(DEVICE, EPOCH, BUCKET, META)
        name = self.store.bucket_row(DEVICE, EPOCH, BUCKET)["cloud_bucket"]
        self.aw.add_bucket(name, META)
        base = timestamp_ns("2026-01-01T00:00:00Z")
        spacing = (90 * DAY_NS) // count
        rows = []
        # 100 h rows straddle both 30-day boundaries.
        long_rows = {count // 3: 100 * 3600 * NS,
                     (2 * count) // 3: 100 * 3600 * NS,
                     count - 1: 100 * 3600 * NS}
        for index in range(count):
            start = base + index * spacing
            duration = long_rows.get(index, NS)
            payload = json.dumps({"timestamp": iso_from_ns(start),
                                  "duration": duration_wire(duration),
                                  "data": {"status": "afk", "source": str(index)}})
            rows.append({
                "device": DEVICE, "epoch": EPOCH, "bucket": BUCKET,
                "event_id": "src-%d" % index, "revision": 1,
                "payload": payload,
                "digest": hashlib.sha256(payload.encode()).hexdigest(),
                "data_digest": digest_of(json.loads(payload)["data"]),
                "start_ns": start, "end_ns": start + duration, "priority": 0,
            })
        self.store.pin_events(rows)
        pinned = self.store.events_for(DEVICE, EPOCH, BUCKET)
        for row in pinned:
            self.aw.add_event(name, row["start_ns"], row["end_ns"],
                              json.loads(row["payload"])["data"],
                              event_id=row["cloud_id"])
        self.settle()
        self.name = name
        return pinned

    def test_long_events_across_segment_boundaries_are_not_drift(self):
        pinned = self.long_bucket()
        span_ns = pinned[-1]["start_ns"] - pinned[0]["start_ns"]
        self.assertGreater(span_ns, 2 * RECONCILE_WINDOW_NS, "needs 3 segments")
        self.freeze_after_last()
        self.force_probe_mismatch()
        self.client.reads.clear()
        report = self.projector.reconcile()
        detail = self.detail(report)
        self.assertTrue(detail.get("frozen_fallback"), detail)
        self.assertGreaterEqual(detail.get("segments", 0), 3, detail)
        self.assertGreaterEqual(detail.get("reads", 0), 3, detail)
        self.assertEqual(report["mismatched"], 0, detail)
        self.assertEqual(report["missing"], 0, detail)
        self.assertEqual(report["blocked"], [], detail)
        self.assert_reads_bounded(self.client.reads)

    def test_a_tampered_row_in_a_later_segment_blocks_in_report_mode(self):
        pinned = self.long_bucket()
        self.freeze_after_last()
        self.force_probe_mismatch()
        victim = pinned[20_000]["cloud_id"]
        self.tamper(victim)
        report = self.projector.reconcile()
        detail = self.detail(report)
        self.assertGreaterEqual(detail.get("segments", 0), 3, detail)
        self.assertEqual(report["mismatched"], 1, detail)
        self.assertEqual(report["blocked"], [self.name])
        self.assertEqual(self.client.insert_calls, 0)

    def test_a_row_exactly_on_the_watermark_and_a_crossing_row_count_once(self):
        _, pinned = self.seed(21, spacing_ns=60 * NS, duration_ns=10 * NS)
        self.freeze_at(10)                      # rows 0..10 frozen
        crossing = pinned[5]
        # Stretch row 5 so it starts inside the frozen segment and ends after
        # the watermark: it must be live, and only live.
        new_end = int(crossing["end_ns"]) + 10 * 60 * NS
        payload = json.dumps({"timestamp": iso_from_ns(int(crossing["start_ns"])),
                              "duration": duration_wire(new_end - int(crossing["start_ns"])),
                              "data": json.loads(crossing["payload"])["data"]})
        with self.store.connect() as db:
            db.execute("UPDATE cloud_events SET end_ns=?, payload=?, digest=?"
                       " WHERE cloud_id=?",
                       (new_end, payload, hashlib.sha256(payload.encode()).hexdigest(),
                        crossing["cloud_id"]))
        self.aw.rows[crossing["cloud_id"]]["end_ns"] = new_end
        report = self.projector.reconcile(recover_missing=True)
        detail = self.detail(report)
        self.assertTrue(detail.get("frozen_ok"), detail)
        self.assertEqual(report["blocked"], [], detail)
        self.assertEqual(report["foreign"], 0, detail)
        self.assertEqual(report["mismatched"], 0, detail)
        # Every row is in exactly one segment: 10 frozen + 11 live = 21.
        self.assertEqual(detail["frozen_rows"] + detail["live_rows"], 21, detail)
        self.assertEqual(self.state(), "active")


class ModeSemanticsTests(SegmentedCase):
    """safe never rewrites a mismatch; repair rewrites only mismatches."""

    def test_safe_mode_recovers_a_missing_row_in_a_later_segment(self):
        _, pinned = self.seed(60, spacing_ns=36 * 3600 * NS)     # 87 days
        self.freeze_after_last()
        self.force_probe_mismatch()
        victim = pinned[40]["cloud_id"]
        expected = dict(self.aw_row(victim)["data"])
        self.drop(victim)
        report = self.projector.reconcile(recover_missing=True)
        detail = self.detail(report)
        self.assertEqual(report["missing"], 1, detail)
        self.assertEqual(report["recovered"], 1, detail)
        self.assertEqual(report["blocked"], [], detail)
        self.assertEqual(self.aw_row(victim)["data"], expected)
        self.assertEqual(self.state(), "active")

    def test_safe_mode_reports_but_never_rewrites_a_mismatched_row(self):
        _, pinned = self.seed(60, spacing_ns=36 * 3600 * NS)
        self.freeze_after_last()
        self.force_probe_mismatch()
        victim = pinned[20]["cloud_id"]
        original = dict(self.aw_row(victim)["data"])
        self.tamper(victim)
        report = self.projector.reconcile(recover_missing=True)
        detail = self.detail(report)
        self.assertEqual(report["mismatched"], 1, detail)
        self.assertEqual(report["repaired"], 0, detail)
        self.assertEqual(report["recovered"], 0, detail)
        self.assertEqual(report["blocked"], [self.name])
        self.assertEqual(self.aw_row(victim)["data"], {"app": "tampered"})
        self.assertNotEqual(self.aw_row(victim)["data"], original)
        self.assertEqual(self.client.insert_calls, 0, "safe mode wrote to AW")
        self.assertEqual(self.state(), "blocked")

    def test_repair_mode_rewrites_only_the_mismatched_row(self):
        _, pinned = self.seed(60, spacing_ns=36 * 3600 * NS)
        self.freeze_after_last()
        self.force_probe_mismatch()
        victim = pinned[20]["cloud_id"]
        original = dict(self.aw_row(victim)["data"])
        self.tamper(victim)
        untouched = dict(self.aw_row(pinned[10]["cloud_id"])["data"])
        report = self.projector.reconcile(repair=True)
        detail = self.detail(report)
        self.assertEqual(report["repaired"], 1, detail)
        self.assertEqual(report["blocked"], [], detail)
        self.assertEqual(self.aw_row(victim)["data"], original)
        self.assertEqual(self.aw_row(pinned[10]["cloud_id"])["data"], untouched)
        self.assertEqual(self.state(), "active")

    def test_foreign_rows_block_and_are_never_deleted(self):
        self.seed(60, spacing_ns=36 * 3600 * NS)
        self.freeze_after_last()
        self.force_probe_mismatch()
        intruder = self.aw.add_event(self.name,
                                     timestamp_ns("2026-01-05T12:00:00Z"),
                                     timestamp_ns("2026-01-05T12:00:01Z"),
                                     {"app": "intruder"})
        before = {k: dict(v) for k, v in self.aw.rows.items()}
        for recover in (False, True):
            report = self.projector.reconcile(recover_missing=recover)
            detail = self.detail(report)
            self.assertEqual(report["foreign"], 1, detail)
            self.assertEqual(report["blocked"], [self.name], detail)
            self.assertEqual(self.state(), "blocked")
        self.assertIn(intruder, self.aw.rows, "a foreign row must never be removed")
        self.assertEqual({k: dict(v) for k, v in self.aw.rows.items()}, before,
                         "no AW row may change in report/safe mode")
        self.assertEqual(self.client.insert_calls, 0)

    def test_limit_is_a_per_pass_budget_that_accumulates(self):
        _, pinned = self.seed(60, spacing_ns=36 * 3600 * NS)
        self.freeze_after_last()
        self.force_probe_mismatch()
        victims = [pinned[index]["cloud_id"] for index in (5, 15, 25, 35, 45)]
        originals = {cid: dict(self.aw_row(cid)["data"]) for cid in victims}
        for cid in victims:
            self.tamper(cid)
        repaired = []
        for _pass in range(3):
            report = self.projector.reconcile(repair=True, limit=2)
            detail = self.detail(report)
            repaired.append(report["repaired"])
            self.assertLessEqual(report["repaired"], 2, detail)
        self.assertEqual(repaired, [2, 2, 1], repaired)
        for cid, data in originals.items():
            self.assertEqual(self.aw_row(cid)["data"], data)
        self.assertEqual(self.state(), "active")

    def test_too_many_absent_rows_are_unverified_and_safe_mode_writes_nothing(self):
        # 1,200 settled rows, 1,100 of them gone: beyond MAX_RECONCILE_PROBES the
        # pass can prove nothing, so it must block instead of guessing.
        _, pinned = self.seed(1200, spacing_ns=2 * 3600 * NS)     # 100 days
        self.freeze_after_last()
        self.force_probe_mismatch()
        for row in pinned[100:]:
            self.drop(row["cloud_id"])
        report = self.projector.reconcile(recover_missing=True)
        detail = self.detail(report)
        self.assertGreater(detail.get("unverified", 0), 1000, detail)
        self.assertEqual(report["blocked"], [self.name], detail)
        self.assertEqual(report["recovered"], 0, detail)
        self.assertEqual(self.client.insert_calls, 0, "unverified rows must not be written")

    def test_awaiting_rows_are_not_judged_but_a_foreign_shape_still_blocks(self):
        _, pinned = self.seed(60, spacing_ns=36 * 3600 * NS)
        self.freeze_after_last()
        self.force_probe_mismatch()
        pending = pinned[30]["cloud_id"]
        with self.store.connect() as db:
            db.execute("UPDATE cloud_events SET applied_revision=0 WHERE cloud_id=?",
                       (pending,))
        report = self.projector.reconcile()
        detail = self.detail(report)
        self.assertEqual(detail["awaiting"], 1, detail)
        self.assertEqual(report["mismatched"], 0, detail)
        self.assertEqual(report["blocked"], [], detail)
        # The same row, now holding content that is neither the ledger payload
        # nor a recorded write shape, is foreign data and must block.
        self.tamper(pending, {"app": "squatter"})
        report = self.projector.reconcile()
        detail = self.detail(report)
        self.assertEqual(report["mismatched"], 1, detail)
        self.assertEqual(report["blocked"], [self.name], detail)


class DenseBoundaryProbeTests(SegmentedCase):
    """A boundary row inside a dense interval must still be provable.

    ``_edge_matches`` asks ``edge_events(limit=50)`` for the boundary row's own
    interval and looks for its id. A row that many later rows start inside can
    be pushed past that limit. This used to report "last row differs" on an
    intact bucket (306 overlapping rows, target rank 193 on the real 5.74M
    bucket) and every pass then paid the 240-second fallback; the fix reads that
    one row by id when the listing does not settle it, which is what this
    asserts now.

    Seen on the real archive: the 5.74M-row input bucket's last frozen row has
    306 overlapping rows and ranks 193rd, so it is never returned by the listing
    (its own probe read "last row differs" while the other seven buckets pass).
    """

    def test_a_boundary_row_with_many_overlapping_rows_is_still_proven(self):
        _, pinned = self.seed(100, spacing_ns=NS, duration_ns=NS)
        long_row = pinned[10]
        start = int(long_row["start_ns"])
        new_end = start + 90 * NS
        payload = json.dumps({"timestamp": iso_from_ns(start),
                              "duration": duration_wire(90 * NS),
                              "data": json.loads(long_row["payload"])["data"]})
        with self.store.connect() as db:
            db.execute("UPDATE cloud_events SET end_ns=?, payload=?, digest=?"
                       " WHERE cloud_id=?",
                       (new_end, payload,
                        hashlib.sha256(payload.encode()).hexdigest(),
                        long_row["cloud_id"]))
        self.aw.rows[long_row["cloud_id"]]["end_ns"] = new_end
        self.store.set_frozen(DEVICE, EPOCH, BUCKET, new_end)
        started = time.monotonic()
        report = self.projector.reconcile(recover_missing=True)
        detail = self.detail(report)
        self.assertLess(time.monotonic() - started, NORMAL_PATH_SECONDS)
        self.assertTrue(detail.get("frozen_ok"), detail)
        self.assertFalse(detail.get("scanned"), detail)
        self.assertEqual(report["blocked"], [], detail)


class RealCloudIdTests(SegmentedCase):
    """A cloud_id stored as REAL must not break the repair-candidate path.

    The acceptance archive was written by a build whose id allocation overflowed:
    5,354,783 of its 5,853,039 rows carry a cloud_id stored as REAL above 2^63
    (max 3.23e19), and 337,057 INTEGER ids are above the 2^62 reserved end. When
    such a row is the only mismatched row, ``Store.full_rows`` used to do
    ``int(row["cloud_id"])`` and hand SQLite a value it cannot bind, so a pass
    that had already found the drift crashed instead of reporting it. It now
    binds each id exactly as the column returned it, which is what this asserts.
    """

    def test_a_real_valued_cloud_id_does_not_break_the_pass(self):
        _, pinned = self.seed(25_000, spacing_ns=301 * NS)
        self.freeze_after_last()
        self.force_probe_mismatch()
        victim = pinned[12_000]
        huge = 2.5818937737557926e19          # the archive's own id order of magnitude
        with self.store.connect() as db:
            db.execute("UPDATE cloud_events SET cloud_id=? WHERE cloud_id=?",
                       (huge, victim["cloud_id"]))
        self.aw.rows[huge] = self.aw.rows.pop(victim["cloud_id"])
        self.tamper(huge)
        report = self.projector.reconcile()
        detail = self.detail(report)
        self.assertEqual(report["mismatched"], 1, detail)
        self.assertEqual(report["blocked"], [self.name], detail)


# --------------------------------------------------------------------------
# opt-in: the real archive, read slice by slice, never materialised
# --------------------------------------------------------------------------
BIG_DB = os.environ.get("AWCS_BIG_DB", "").strip()
BIG_MIN_ROWS = int(os.environ.get("AWCS_BIG_MIN_ROWS", "1000000"))
BIG_MAX_MB = float(os.environ.get("AWCS_BIG_MAX_MB", str(RSS_CEILING_MB)))
#: The unfixed fallback needs several GB for this archive, so the real run is
#: opt-in twice: a person must ask for it on purpose.
BIG_HEAVY = os.environ.get("AWCS_BIG_ALLOW_HEAVY", "").strip() == "1"
#: Allow the store to create the r4.7.5 segment index. Only pass this for a
#: writable acceptance copy; the source archive stays read-only.
BIG_RW = os.environ.get("AWCS_BIG_RW", "").strip() == "1"


class ArchiveStore(Store):
    """``Store`` semantics without migrations, so the archive is only read.

    ``Store.__init__``/``connect`` create tables, add columns and build indexes;
    on a 6.6 GB production archive that is a write, and in read-only mode it is
    an error. Everything the reconcile pass needs is a plain query, so this opens
    the file directly and records what the pass wanted to write.
    """

    def __init__(self, path, readonly=True, only=None, frozen_override=None):
        self.path = str(Path(path))
        self.readonly = readonly
        self.only = only
        #: In-memory watermark for one dialect of the acceptance run ("what does
        #: the pass cost when the whole bucket is frozen"). Never written to the
        #: file: the archive stays byte-identical.
        self.frozen_override = frozen_override
        self._probe_cache = {}
        self.planned = []            # (bucket/table, state, reason)
        self.index_built = False

    def _apply_override(self, row):
        if self.frozen_override is None:
            return row
        if self.only is not None and row["cloud_bucket"] != self.only:
            return row
        row["frozen_through_ns"] = int(self.frozen_override)
        row["frozen_probe"] = self._probe_for(row["device"], row["epoch"],
                                              row["bucket"],
                                              int(self.frozen_override))
        return row

    def _probe_for(self, device, epoch, bucket, through_ns):
        """The same boundary snapshot ``Store.set_frozen`` captures, in memory.

        Cached per watermark: the last row is found by ``end_ns`` and that column
        has no index, so the ordering costs a full pass over 5.74M rows. Paying
        it once is harness setup; paying it on every ``bucket_row`` would put
        fake-AW cost inside the pass time that this suite gates on.
        """
        key = (device, epoch, bucket, int(through_ns))
        if key in self._probe_cache:
            return self._probe_cache[key]
        with self.connect() as db:
            first = db.execute(
                "SELECT cloud_id, start_ns, end_ns, data_digest FROM cloud_events"
                " WHERE device=? AND epoch=? AND bucket=?"
                " AND applied_revision >= revision"
                " ORDER BY start_ns, cloud_id LIMIT 1",
                (device, epoch, bucket)).fetchone()
            last = db.execute(
                "SELECT cloud_id, start_ns, end_ns, data_digest FROM cloud_events"
                " WHERE device=? AND epoch=? AND bucket=?"
                " AND applied_revision >= revision AND end_ns <= ?"
                " ORDER BY end_ns DESC, cloud_id DESC LIMIT 1",
                (device, epoch, bucket, through_ns)).fetchone()
        if first is None:
            self._probe_cache[key] = ""
            return ""
        probe = canonical({"first": dict(first),
                           "last": dict(last) if last is not None else None})
        self._probe_cache[key] = probe
        return probe

    def buckets(self, state=None):
        rows = super().buckets(state)
        rows = [self._apply_override(dict(row)) for row in rows]
        if self.only is None:
            return rows
        return [row for row in rows if row["cloud_bucket"] == self.only]

    def bucket_row(self, device, epoch, bucket):
        row = super().bucket_row(device, epoch, bucket)
        return self._apply_override(row) if row is not None else None

    @contextlib.contextmanager
    def connect(self, *, strict=True):
        if self.readonly:
            db = sqlite3.connect(Path(self.path).as_uri() + "?mode=ro", uri=True,
                                 timeout=120)
        else:
            db = sqlite3.connect(self.path, timeout=120,
                                 isolation_level="DEFERRED")
        try:
            db.row_factory = sqlite3.Row
            yield db
        finally:
            db.close()

    def set_bucket_state(self, device, epoch, bucket, state, reason=""):
        self.planned.append((bucket, state, reason))
        return 1

    def set_frozen(self, device, epoch, bucket, through_ns):
        self.planned.append((bucket, "frozen", through_ns))
        return 1

    def note_writes(self, entries):
        self.planned.append(("note_writes", len(list(entries)), ""))

    def ensure_segment_index(self):
        super().ensure_segment_index()
        with self.connect() as db:
            self.index_built = bool(db.execute(
                "SELECT 1 FROM sqlite_master WHERE type='index' AND name=?",
                ("cloud_events_segment",)).fetchone())

    def segment_index_present(self):
        with self.connect() as db:
            return bool(db.execute(
                "SELECT 1 FROM sqlite_master WHERE type='index' AND name=?",
                ("cloud_events_segment",)).fetchone())


class InjectedProbeStore(ArchiveStore):
    """A store whose frozen probe disagrees, without writing to the file."""

    def buckets(self, state=None):
        rows = super().buckets(state)
        for row in rows:
            captured = row.get("frozen_probe") or ""
            if not captured:
                continue
            probe = json.loads(captured)
            if probe.get("first"):
                probe["first"]["data_digest"] = "0" * 64
            row["frozen_probe"] = canonical(probe)
        return rows


class LedgerBackedClient:
    """An AW stand-in whose rows are the archive itself.

    The archive's payload column carries the exact event the ledger holds, so
    serving it back proves "AW and ledger agree" without inventing content. Reads
    are the AW overlap semantics (``end_ns >= lo and start_ns <= hi``) with the
    bucket's longest event as the lower start bound, so the harness question is
    one index range rather than the prefix of the bucket — the same thing AW's
    own endtime index does. Nothing but counts, spans and timings is printed.
    """

    def __init__(self, path, only=None, readonly=True):
        self.path = str(Path(path))
        self.readonly = readonly
        self.bytes_read = 0
        self.insert_calls = 0
        self.reads = []              # (lo_ns, hi_ns, rows)
        self.probes = 0
        self.seconds = 0.0           # time spent answering: harness SQL/replay
        self.tampered = {}
        self.only = only
        with self._db() as db:
            self.buckets_ = {
                row["cloud_bucket"]: (row["device"], row["epoch"], row["bucket"],
                                      row["metadata"])
                for row in db.execute("SELECT device, epoch, bucket, cloud_bucket,"
                                      " metadata FROM cloud_buckets")
            }
            if only is None:
                self.max_duration = 0
                return
            device, epoch, bucket, _meta = self.buckets_[only]
            self.max_duration = int(db.execute(
                "SELECT COALESCE(MAX(end_ns - start_ns), 0) FROM cloud_events"
                " WHERE device=? AND epoch=? AND bucket=?",
                (device, epoch, bucket)).fetchone()[0] or 0)

    def _db(self):
        if self.readonly:
            db = sqlite3.connect(Path(self.path).as_uri() + "?mode=ro", uri=True,
                                 timeout=120)
        else:
            db = sqlite3.connect(self.path, timeout=120)
        db.row_factory = sqlite3.Row
        return db

    def close(self):
        pass

    # -- read side ---------------------------------------------------------
    def list_buckets(self):
        return {name: {"type": json.loads(meta).get("type", ""),
                       "client": json.loads(meta).get("client", ""),
                       "hostname": json.loads(meta).get("hostname", "")}
                for name, (_d, _e, _b, meta) in self.buckets_.items()
                if self.only is None or name == self.only}

    def get_bucket(self, name):
        if name not in self.buckets_:
            return None
        _d, _e, _b, meta = self.buckets_[name]
        parsed = json.loads(meta)
        return {"type": parsed.get("type", ""),
                "client": parsed.get("client", ""),
                "hostname": parsed.get("hostname", "")}

    def event_count(self, name):
        started = time.monotonic()
        device, epoch, bucket, _meta = self.buckets_[name]
        with self._db() as db:
            count = int(db.execute(
                "SELECT COUNT(*) FROM cloud_events WHERE device=? AND epoch=?"
                " AND bucket=?", (device, epoch, bucket)).fetchone()[0])
        self.seconds += time.monotonic() - started
        return count

    def _rows(self, name, lo, hi, limit=None):
        device, epoch, bucket, _meta = self.buckets_[name]
        # Overlap: end_ns >= lo and start_ns <= hi. Because no event of this
        # bucket is longer than max_duration, any overlapping row starts at or
        # after lo - max_duration, which keeps the query one index range.
        floor = int(lo) - self.max_duration
        sql = ("SELECT cloud_id, start_ns, end_ns, payload FROM cloud_events"
               " WHERE device=? AND epoch=? AND bucket=? AND start_ns >= ?"
               " AND start_ns <= ? AND end_ns >= ?"
               " ORDER BY start_ns DESC, cloud_id DESC")
        args = [device, epoch, bucket, floor, int(hi), int(lo)]
        if limit is not None:
            sql += " LIMIT ?"
            args.append(int(limit))
        with self._db() as db:
            return db.execute(sql, args).fetchall()

    def _render(self, rows, lo=None, hi=None):
        out = []
        for row in rows:
            start = row["start_ns"] if lo is None else max(row["start_ns"], lo)
            end = row["end_ns"] if hi is None else min(row["end_ns"], hi)
            data = self.tampered.get(row["cloud_id"])
            if data is None:
                data = json.loads(row["payload"])["data"]
            # id is served exactly as stored: this archive also holds ids that
            # are not int64 (a write path that overflowed), and the pass must be
            # exercised on the data that is there rather than on a cast copy.
            out.append({"id": row["cloud_id"], "timestamp": iso_from_ns(start),
                        "duration": max(0, end - start) / NS, "data": data})
        return out

    def _count(self, events):
        """Response size this client reports: exact when the read is small."""
        if len(events) <= 200:
            return len(json.dumps(events, separators=(",", ":")))
        return len(events) * 96

    def events_in(self, name, start_ns, end_ns):
        started = time.monotonic()
        rows = self._rows(name, start_ns, end_ns)
        events = self._render(rows, int(start_ns), int(end_ns))
        self.reads.append((int(start_ns), int(end_ns), len(events)))
        self.bytes_read += self._count(events)
        self.seconds += time.monotonic() - started
        return events

    def edge_events(self, name, start_ns, end_ns, limit=50):
        self.assert_limit_ok(limit)
        started = time.monotonic()
        rows = self._rows(name, start_ns, max(start_ns, end_ns), limit=limit)
        events = self._render(rows, int(start_ns), max(int(start_ns), int(end_ns)))
        self.bytes_read += self._count(events)
        self.seconds += time.monotonic() - started
        return events

    def get_event(self, name, event_id):
        self.probes += 1
        started = time.monotonic()
        device, epoch, bucket, _meta = self.buckets_[name]
        with self._db() as db:
            row = db.execute("SELECT cloud_id, start_ns, end_ns, payload FROM"
                             " cloud_events WHERE device=? AND epoch=? AND bucket=?"
                             " AND cloud_id=?", (device, epoch, bucket,
                                                 event_id)).fetchone()
        if row is None:
            self.seconds += time.monotonic() - started
            return None
        events = self._render([row])
        self.bytes_read += self._count(events)
        self.seconds += time.monotonic() - started
        return events[0]

    def all_events(self, name):
        raise AssertionError("the segmented pass must never list a whole bucket")

    def assert_limit_ok(self, limit):
        assert limit <= 200, "an edge read must stay a handful of rows"

    # -- write side: must never be reached in a report pass -----------------
    def insert_events(self, name, events):
        self.insert_calls += 1
        raise AssertionError("a report pass must not write to the archive")

    def create_bucket(self, *args, **kwargs):
        self.insert_calls += 1
        raise AssertionError("a report pass must not create a bucket")


@unittest.skipUnless(BIG_DB and Path(BIG_DB).is_file(),
                     "set AWCS_BIG_DB to the big projection.sqlite (opt-in)")
@unittest.skipUnless(BIG_HEAVY, "set AWCS_BIG_ALLOW_HEAVY=1 for the real archive")
class BigArchiveTests(unittest.TestCase):
    """5.74M real rows: a forced probe mismatch must stay bounded and correct."""

    def setUp(self):
        import tempfile
        from aw_cloud_sync.ledger import Ledger
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.store = InjectedProbeStore(BIG_DB, readonly=not BIG_RW, only=None)
        self.index_before = self.store.segment_index_present()
        # The biggest bucket, chosen by COUNT(*): the r4.7.4 harness materialised
        # every bucket here, which is the very OOM this suite exists to prevent.
        best = None
        with self.store.connect() as db:
            for row in db.execute("SELECT device, epoch, bucket, cloud_bucket"
                                  " FROM cloud_buckets"):
                count = int(db.execute(
                    "SELECT COUNT(*) FROM cloud_events WHERE device=? AND epoch=?"
                    " AND bucket=?",
                    (row["device"], row["epoch"], row["bucket"])).fetchone()[0])
                if best is None or count > best[1]:
                    best = (row["cloud_bucket"], count)
        if best is None or best[1] < BIG_MIN_ROWS:
            self.skipTest("archive holds %s rows, need %d"
                          % (best[1] if best else 0, BIG_MIN_ROWS))
        self.name, self.count = best
        self.store.only = self.name
        self.client = LedgerBackedClient(BIG_DB, only=self.name, readonly=not BIG_RW)
        self.ledger = Ledger(Path(self.tmp.name) / "ledger.sqlite")
        self.projector = Projector(self.ledger, self.store, self.client, batch=200)

    def run_pass(self):
        # Real RSS only: tracemalloc traces every allocation, which multiplies the
        # cost of a 5.74M-row pass by several times and measures Python objects,
        # not the process. The unit tier keeps it as a structural proxy.
        rss_before = rss_peak_mb()
        started = time.monotonic()
        report = self.projector.reconcile()
        elapsed = time.monotonic() - started
        return report, 0.0, elapsed, rss_before, rss_peak_mb()

    def report_numbers(self, label, report, peak, elapsed, rss_before, rss_after):
        detail = report["buckets"][self.name]
        reads = self.client.reads
        biggest = max((rows for _lo, _hi, rows in reads), default=0)
        covered = int(detail.get("expected") or 0) - int(detail.get("segment_gap") or 0)
        print("\n  [big-archive:%s] rows=%d segments=%s reads=%s expected=%s"
              " covered=%s max_slice=%d reads_rows=%d probes=%d"
              " %.1f s tracemalloc=%s rss_peak=%.0f MB (before %.0f)"
              " index_before=%s index_built=%s mode=%s"
              % (label, self.count, detail.get("segments"), detail.get("reads"),
                 detail.get("expected"), covered, biggest, len(reads),
                 self.client.probes, elapsed,
                 ("%.0f MB" % (peak / 1e6)) if peak else "n/a",
                 rss_after, rss_before,
                 self.index_before, self.store.index_built,
                 "rw" if BIG_RW else "ro"))

    def test_a_forced_probe_mismatch_over_the_archive_stays_bounded(self):
        report, peak, elapsed, rss_before, rss_after = self.run_pass()
        detail = report["buckets"][self.name]
        self.report_numbers("clean", report, peak, elapsed, rss_before, rss_after)
        self.assertEqual(report["error"], None)
        self.assertTrue(detail.get("frozen_fallback"), detail)
        self.assertEqual(report["scanned"], 1)
        self.assertFalse(detail.get("segment_gap"), detail)
        self.assertEqual(report["missing"], 0, detail)
        self.assertEqual(report["mismatched"], 0, detail)
        self.assertEqual(report["foreign"], 0, detail)
        self.assertEqual(report["blocked"], [], detail)
        self.assertEqual(self.client.insert_calls, 0)
        self.assertTrue(self.client.reads, "the fallback did not read the bucket")
        biggest = max(rows for _lo, _hi, rows in self.client.reads)
        self.assertLessEqual(biggest, MAX_ROWS_PER_READ,
                             "one read returned %d rows" % biggest)
        widest = max(hi - lo for lo, hi, _rows in self.client.reads if hi or lo)
        self.assertLessEqual(widest, RECONCILE_WINDOW_NS + 2)
        self.assertLess(rss_after, min(BIG_MAX_MB, RSS_CEILING_MB),
                        "peak RSS %.0f MB for %d rows" % (rss_after, self.count))
        self.assertNotIn("blocked", [state for _b, state, _r in self.store.planned],
                         "a clean pass must not block the bucket")

    def _archive_marks(self):
        """device/epoch/bucket of ``self.name`` plus last end and the live count."""
        with self.store.connect() as db:
            cloud = self.store.buckets()[0]
            device, epoch, bucket = cloud["device"], cloud["epoch"], cloud["bucket"]
            last_end = int(db.execute(
                "SELECT MAX(end_ns) FROM cloud_events WHERE device=? AND epoch=?"
                " AND bucket=?", (device, epoch, bucket)).fetchone()[0])
            frozen = int(cloud["frozen_through_ns"] or 0)
            live = int(db.execute(
                "SELECT COUNT(*) FROM cloud_events WHERE device=? AND epoch=?"
                " AND bucket=? AND end_ns > ?",
                (device, epoch, bucket, frozen)).fetchone()[0])
        self.assertEqual(cloud["cloud_bucket"], self.name)
        self.assertGreater(self.count, 1_000_000)
        return device, epoch, bucket, last_end, frozen, live

    def _one_normal_pass(self, label, override, device, epoch, bucket):
        """Run one cheap-path pass on the 5.74M bucket and report its cost.

        Setup is kept out of the measurement and reported apart: the in-memory
        watermark snapshot sorts the bucket by ``end_ns`` (no index for that
        column), which is harness work. Inside the pass, ``harness`` is the time
        spent in the client answering AW reads (SQL replay) and ``ledger`` is
        everything the code under test spent on the store.
        """
        from aw_cloud_sync.ledger import Ledger
        ledger = Ledger(Path(self.tmp.name) / "ledger-normal.sqlite")
        store = ArchiveStore(BIG_DB, readonly=not BIG_RW, only=self.name,
                             frozen_override=override)
        client = LedgerBackedClient(BIG_DB, only=self.name, readonly=not BIG_RW)
        projector = Projector(ledger, store, client, batch=200)
        warm = time.monotonic()
        store.buckets()
        row = store.bucket_row(device, epoch, bucket)
        setup = time.monotonic() - warm
        piece = time.monotonic()
        store.frozen_stats(device, epoch, bucket, int(row["frozen_through_ns"]),
                           row["frozen_probe"])
        stats_seconds = time.monotonic() - piece
        piece = time.monotonic()
        store.live_rows(device, epoch, bucket, int(row["frozen_through_ns"]))
        live_seconds = time.monotonic() - piece
        started = time.monotonic()
        report = projector.reconcile(recover_missing=True)
        elapsed = time.monotonic() - started
        detail = report["buckets"][self.name]
        print("\n  [big-archive:normal/%s] rows=%d frozen_ok=%s frozen_rows=%s"
              " live_rows=%s scanned=%s blocked=%s read_bytes=%d reads=%d"
              " total=%.2f s harness=%.2f s ledger=%.2f s setup=%.2f s"
              " [diag: frozen_stats=%.2f s live_rows=%.2f s] rss_peak=%.0f MB"
              % (label, self.count, detail.get("frozen_ok"),
                 detail.get("frozen_rows"), detail.get("live_rows"),
                 detail.get("scanned"), report["blocked"],
                 report["read_bytes"], len(client.reads), elapsed,
                 client.seconds, elapsed - client.seconds, setup,
                 stats_seconds, live_seconds, rss_peak_mb()))
        self.assertTrue(detail.get("frozen_ok"), (label, detail))
        self.assertFalse(detail.get("scanned"), (label, detail))
        self.assertEqual(report["blocked"], [], (label, detail))
        self.assertEqual(report["missing"] + report["mismatched"], 0, (label, detail))
        self.assertEqual(report["foreign"], 0, (label, detail))
        self.assertEqual(client.insert_calls, 0, label)
        # A state refresh to "active" is the pass confirming the bucket; a journal
        # write, a watermark change or a block would be a real write.
        writes = [entry for entry in store.planned if entry[1] not in ("active",)]
        self.assertEqual(writes, [], "the normal path wrote: %s" % (writes,))
        # Hard gate, no relaxation: a miss is a failure of the acceptance.
        self.assertLess(elapsed, NORMAL_PATH_SECONDS,
                        "%s pass took %.2f s (harness %.2f s, ledger %.2f s)"
                        % (label, elapsed, client.seconds,
                           elapsed - client.seconds))
        return elapsed, client.seconds, report["read_bytes"], detail, setup

    def test_pure_frozen_path_on_the_5_74m_bucket_is_cheap(self):
        """All 5.74M rows frozen: a count plus two boundary reads, no row reads.

        The watermark is the bucket's last end, overridden IN MEMORY only
        (``frozen_override``): the file is never written, and the probe is
        recomputed with the same query ``Store.set_frozen`` uses.
        """
        device, epoch, bucket, last_end, _frozen, live = self._archive_marks()
        self.assertGreater(live, 0, "the fixture must still hold a live tail")
        elapsed, harness, read_bytes, detail, _setup = self._one_normal_pass(
            "pure-frozen", last_end, device, epoch, bucket)
        self.assertEqual(detail["live_rows"], 0)
        self.assertEqual(detail["frozen_rows"], self.count)
        # Two boundary reads on this payload stay in the kilobyte range; the
        # archived ~423 B figure came from a lighter bucket.
        self.assertLess(read_bytes, 16384, "pure frozen read %d bytes" % read_bytes)
        self.assertLess(harness, elapsed)

    def test_real_live_path_on_the_5_74m_bucket_is_cheap(self):
        """The archive's stored watermark: 19,998 live rows still to scan.

        This is the state production is in, and the gate is the same 5 s.
        Measured on this machine: 4.81 / 5.04 / 5.10 / 5.18 / 5.21 s over five
        runs — the gate is NOT met reliably, so this test is expected to fail
        until the live tail gets cheaper; the report records it as a red item
        rather than relaxing the number.
        """
        device, epoch, bucket, _last_end, _frozen, live = self._archive_marks()
        self.assertGreater(live, 0, "this archive's bucket must have a live tail")
        elapsed, harness, read_bytes, detail, _setup = self._one_normal_pass(
            "real-live", None, device, epoch, bucket)
        self.assertEqual(detail["live_rows"], live)
        self.assertEqual(detail["frozen_rows"], self.count - live)
        self.assertLess(read_bytes, live * 128 + 4096,
                        "live tail read %d bytes" % read_bytes)
        self.assertGreater(read_bytes, 1024 * 1024,
                           "the live tail must cost a read per row, not nothing")
        self.assertLess(harness, elapsed)

    def test_one_tampered_row_is_detected_and_blocks_the_bucket(self):
        # The victim is a REAL-valued id on purpose: 5,354,783 rows of this
        # archive carry a cloud_id stored as REAL above 2^63 (an older allocator
        # overflow). ``Store.full_rows`` used to ``int()`` it, SQLite refused the
        # bind and the pass crashed after it had already counted the drift; the
        # fixed path binds the value as returned. ``RealCloudIdTests`` pins the
        # small shape, this pins it on the real 5.74M bucket.
        with self.client._db() as db:
            device, epoch, bucket, _meta = self.client.buckets_[self.name]
            reals = db.execute(
                "SELECT COUNT(*) FROM cloud_events WHERE device=? AND epoch=?"
                " AND bucket=? AND typeof(cloud_id)='real'",
                (device, epoch, bucket)).fetchone()[0]
            victim = db.execute(
                "SELECT cloud_id FROM cloud_events WHERE device=? AND epoch=?"
                " AND bucket=? AND typeof(cloud_id)='real'"
                " ORDER BY start_ns LIMIT 1 OFFSET ?",
                (device, epoch, bucket, int(reals) // 2)).fetchone()[0]
        self.assertGreater(reals, 1_000_000, "this archive must carry REAL ids")
        self.assertGreater(victim, 2 ** 63, "the victim must be outside int64")
        print("\n  [big-archive:tampered] victim cloud_id=%r is row %d of %d REAL ids"
              % (victim, int(reals) // 2, reals))
        self.client.tampered = {victim: {"app": "tampered"}}
        report, peak, elapsed, rss_before, rss_after = self.run_pass()
        detail = report["buckets"][self.name]
        self.report_numbers("tampered", report, peak, elapsed, rss_before, rss_after)
        self.assertEqual(report["mismatched"], 1, detail)
        self.assertEqual(report["missing"], 0, detail)
        self.assertEqual(report["blocked"], [self.name], detail)
        self.assertEqual(self.client.insert_calls, 0)
        self.assertLess(rss_after, min(BIG_MAX_MB, RSS_CEILING_MB),
                        "peak RSS %.0f MB for %d rows" % (rss_after, self.count))


@unittest.skipUnless(os.environ.get("AWCS_SRC_DB", "").strip()
                     and Path(os.environ.get("AWCS_SRC_DB", "").strip()).is_file(),
                     "set AWCS_SRC_DB to the read-only source archive (opt-in)")
@unittest.skipUnless(os.environ.get("AWCS_SRC_ALLOW_HEAVY", "").strip() == "1",
                     "set AWCS_SRC_ALLOW_HEAVY=1: no segment index, ~15-20 min")
class SourceArchiveAcceptanceTests(unittest.TestCase):
    """The same complete fallback on the SOURCE archive, read-only, no index.

    Kept apart from the copy runs because it answers a different question: the
    production file has no ``cloud_events_segment`` index and a read-only open
    cannot build one, so every slice is a prefix scan of 5.74M rows. What this
    records is how long one complete, correct pass takes that way — not a
    performance target, and not hidden behind a smaller bucket.
    """

    def setUp(self):
        import tempfile
        self.path = os.environ["AWCS_SRC_DB"].strip()
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.store = InjectedProbeStore(self.path, readonly=True)
        best = None
        with self.store.connect() as db:
            for row in db.execute("SELECT device, epoch, bucket, cloud_bucket"
                                  " FROM cloud_buckets"):
                n = db.execute("SELECT COUNT(*) FROM cloud_events WHERE device=?"
                               " AND epoch=? AND bucket=?",
                               (row["device"], row["epoch"], row["bucket"])).fetchone()[0]
                if best is None or n > best[1]:
                    best = (row["cloud_bucket"], n)
        if best is None or best[1] < 1_000_000:
            self.skipTest("source archive holds %s rows" % (best[1] if best else 0))
        self.name, self.count = best
        self.store.only = self.name
        self.client = LedgerBackedClient(self.path, only=self.name, readonly=True)
        from aw_cloud_sync.ledger import Ledger
        self.ledger = Ledger(Path(self.tmp.name) / "ledger.sqlite")
        self.projector = Projector(self.ledger, self.store, self.client, batch=200)
        self.index_before = self.store.segment_index_present()

    def test_the_source_archive_passes_read_only_without_the_index(self):
        rss_before = rss_peak_mb()
        started = time.monotonic()
        report = self.projector.reconcile()
        elapsed = time.monotonic() - started
        detail = report["buckets"][self.name]
        biggest = max((rows for _lo, _hi, rows in self.client.reads), default=0)
        print("\n  [source-ro] rows=%d segments=%s reads=%s max_slice=%d"
              " covered=%s gap=%s probes=%d total=%.1f s harness=%.1f s"
              " rss_peak=%.0f MB (before %.0f) segment_index=%s"
              % (self.count, detail.get("segments"), detail.get("reads"), biggest,
                 int(detail.get("expected") or 0)
                 - int(detail.get("segment_gap") or 0),
                 detail.get("segment_gap"), self.client.probes, elapsed,
                 self.client.seconds, rss_peak_mb(), rss_before,
                 self.index_before))
        self.assertFalse(self.index_before,
                         "the source archive is expected to have no segment index")
        self.assertTrue(detail.get("frozen_fallback"), detail)
        self.assertFalse(detail.get("segment_gap"), detail)
        self.assertEqual(report["missing"], 0, detail)
        self.assertEqual(report["mismatched"], 0, detail)
        self.assertEqual(report["foreign"], 0, detail)
        self.assertEqual(report["blocked"], [], detail)
        self.assertEqual(self.client.insert_calls, 0)
        self.assertLessEqual(biggest, MAX_ROWS_PER_READ)
        self.assertLess(rss_peak_mb(), min(BIG_MAX_MB, RSS_CEILING_MB))


if __name__ == "__main__":
    unittest.main()
