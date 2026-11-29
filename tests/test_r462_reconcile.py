"""r4.6.2: a window-clipped row must not read as drift.

``GET /events?start&end`` clips the row to the query window. A long event that
straddles a window boundary therefore comes back with ``timestamp == lo`` (or
``end == hi``). r4.6.1 treated such a row as "fully contained" and compared the
clipped copy with the unclipped ledger row, so every long row that crossed a
boundary was reported as drift and blocked its bucket — on a real afk bucket
(32,658 rows, hours-long events) 21 rows blocked the whole bucket forever.

These tests build the same shape synthetically: spans longer than
``RECONCILE_WINDOW_NS`` force several windows, and the rows are long enough to
straddle the boundaries in both directions.
"""
import unittest
from datetime import datetime, timedelta, timezone

from aw_cloud_sync.projection import RECONCILE_WINDOW_NS, timestamp_ns

from test_projection import ProjectionCase

BUCKET = "aw-watcher-afk_pc-a"
BASE = datetime(2026, 1, 1, tzinfo=timezone.utc)


def iso(moment):
    return moment.strftime("%Y-%m-%dT%H:%M:%SZ")


def at(hours, minutes=0):
    return BASE + timedelta(hours=hours, minutes=minutes)


class AfkCase(ProjectionCase):
    """Fixture helpers: a synthetic afk bucket seeded straight into the ledger."""

    def state(self):
        return self.store.bucket_row("pc-a", "gen-1", BUCKET)["state"]

    def seed_afk(self, rows, batch_id="afk-1"):
        """``rows`` items are (source id, start datetime, duration seconds)."""
        meta = {"type": "afkstatus", "client": "aw-watcher-afk", "hostname": "pc-a"}
        self.ledger.accept("pc-a", {
            "protocol": 1, "epoch": "gen-1", "batch_id": batch_id,
            "buckets": [{"id": BUCKET, "metadata": meta,
                         "events": [{"id": source_id, "revision": 1,
                                     "event": {"timestamp": iso(start), "duration": duration,
                                               "data": {"status": "afk",
                                                        "source": str(source_id)}}}
                                    for source_id, start, duration in rows]}],
        })

    def cloud_bucket(self):
        return self.store.buckets()[0]["cloud_bucket"]

    def row_of(self, source):
        name = self.cloud_bucket()
        return next((event_id, event) for event_id, event in self.aw.events(name).items()
                    if event["data"]["source"] == str(source))


class WindowClipTests(AfkCase):
    def boundary_rows(self):
        """Rows that straddle the only window boundary of a 50-day span.

        50 days with a 30-day window budget gives two windows, so the boundary
        sits at +25 days: ``2026-01-26T00:00Z``.
        """
        return [
            (1, at(0), 60),                       # ordinary row, window 0
            (2, at(599, 30), 8 * 3600),           # 01-25 21:30 -> 01-26 05:30 (end clipped)
            (3, at(588), 30 * 3600),              # 01-25 12:00 -> 01-26 18:00 (both sides)
            (4, at(1180), 60),                    # ordinary row, window 1
        ]

    def test_long_events_across_the_window_boundary_are_not_drift(self):
        rows = self.boundary_rows()
        span_ns = timestamp_ns(iso(at(1180))) - timestamp_ns(iso(at(0)))
        self.assertGreater(span_ns, RECONCILE_WINDOW_NS, "test needs more than one window")
        self.seed_afk(rows)
        self.projector.sync()
        report = self.projector.reconcile(recover_missing=True)
        detail = report["buckets"][self.cloud_bucket()]
        self.assertEqual(report["error"], None)
        self.assertEqual((report["missing"], report["mismatched"], report["foreign"]), (0, 0, 0))
        self.assertEqual(report["blocked"], [])
        self.assertEqual(self.state(), "active")
        self.assertEqual(detail["expected"], len(rows))

    def test_a_changed_end_on_a_row_inside_a_window_is_still_drift(self):
        self.seed_afk(self.boundary_rows())
        self.projector.sync()
        name = self.cloud_bucket()
        event_id, row = self.row_of(4)
        self.aw.add_event(name, row["start_ns"], row["end_ns"] + 5 * 10**9,
                          row["data"], event_id=event_id)
        report = self.projector.reconcile(recover_missing=True)
        self.assertEqual(report["mismatched"], 1)
        self.assertEqual(report["blocked"], [name])
        self.assertEqual(self.state(), "blocked")

    def test_changed_content_on_a_straddling_row_is_still_drift(self):
        self.seed_afk(self.boundary_rows())
        self.projector.sync()
        name = self.cloud_bucket()
        event_id, row = self.row_of(3)
        self.aw.add_event(name, row["start_ns"], row["end_ns"],
                          {"status": "afk", "source": "tampered"}, event_id=event_id)
        report = self.projector.reconcile(recover_missing=True)
        self.assertEqual(report["mismatched"], 1)
        self.assertEqual(report["blocked"], [name])

    def test_repair_restores_a_straddling_row_and_clears_the_block(self):
        self.seed_afk(self.boundary_rows())
        self.projector.sync()
        name = self.cloud_bucket()
        event_id, row = self.row_of(2)
        self.aw.add_event(name, row["start_ns"], row["end_ns"] - 3600 * 10**9,
                          {"status": "afk", "source": "tampered"}, event_id=event_id)
        self.assertEqual(self.projector.reconcile()["blocked"], [name])
        repaired = self.projector.reconcile(repair=True)
        self.assertEqual((repaired["repaired"], repaired["blocked"]), (1, []))
        self.assertEqual(self.state(), "active")
        self.assertEqual(self.row_of(2)[1]["data"]["source"], "2")


class ScaleTests(AfkCase):
    """The shape that broke the real bucket: hundreds of multi-hour afk rows."""

    def long_rows(self, count=400):
        rows = []
        for index in range(count):
            start = at(index * 5)                       # 400 rows over ~83 days
            duration = (6 + (index * 7) % 25) * 3600    # 6h .. 30h
            rows.append((index + 1, start, duration))
        return rows

    def test_hundreds_of_long_rows_across_boundaries_report_no_drift(self):
        rows = self.long_rows()
        span_ns = timestamp_ns(iso(at(400 * 5))) - timestamp_ns(iso(at(0)))
        self.assertGreater(span_ns, 2 * RECONCILE_WINDOW_NS,
                           "scale test needs at least three windows")
        self.seed_afk(rows)
        self.projector.sync()
        self.assertEqual(len(self.aw.events(self.cloud_bucket())), len(rows))
        report = self.projector.reconcile(recover_missing=True)
        self.assertEqual(report["error"], None)
        self.assertEqual((report["missing"], report["mismatched"], report["foreign"]), (0, 0, 0))
        self.assertEqual(report["blocked"], [])
        self.assertEqual(self.state(), "active")

    def test_a_single_deleted_row_is_still_found_among_the_long_rows(self):
        self.seed_afk(self.long_rows())
        self.projector.sync()
        name = self.cloud_bucket()
        event_id, _row = self.row_of(200)
        self.aw.rows.pop(event_id)
        report = self.projector.reconcile()
        self.assertEqual(report["missing"], 1)
        self.assertEqual(report["blocked"], [name])
        self.assertEqual(self.state(), "blocked")


if __name__ == "__main__":
    unittest.main()
