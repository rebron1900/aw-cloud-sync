"""r4.6.1: reconciliation must not judge rows the queue has not written yet.

The defect this covers, seen on a real install: a bucket that carries a
"current event" (afk, currentwindow, media-player) grows its duration every
minute. The ledger therefore holds a newer revision than ActivityWatch can
possibly hold at the moment a reconciliation pass reads it. The old pass
compared the two payloads, called it drift, and blocked the bucket — and a
blocked bucket is skipped by ``sync``, so the bucket never advanced and never
unblocked itself.

Everything here is synthetic: the fake AW from ``test_projection`` and a
temporary directory. No real activity is read, sent or stored.
"""
import contextlib
import io
import json
import unittest

from aw_cloud_sync.projection import timestamp_ns
from aw_cloud_sync.service import Config, cmd_unblock

from test_projection import ProjectionCase

BUCKET = "aw-watcher-window_pc-a"
START = "2026-11-25T09:00:00Z"


class GrowingEventTests(ProjectionCase):
    """A source event whose duration keeps growing must never block the bucket."""

    def state(self):
        return self.store.bucket_row("pc-a", "gen-1", BUCKET)["state"]

    def test_five_passes_while_the_event_grows_never_block(self):
        for revision in range(1, 6):
            self.accept([(1, revision, START, 10 * revision)], batch_id=f"grow-{revision}")
            self.projector.sync()
            # The source grew again before the next projection pass: the
            # ledger now holds revision+1 while AW still holds revision.
            self.accept([(1, revision + 1, START, 10 * (revision + 1))],
                        batch_id=f"grow-{revision + 1}")
            self.projector.ingest()
            self.assertEqual(self.store.counts()["pending"], 1)
            report = self.projector.reconcile(recover_missing=True)
            self.assertIsNone(report["error"])
            self.assertEqual(report["blocked"], [], f"pass {revision} blocked")
            self.assertEqual((report["missing"], report["mismatched"], report["foreign"]),
                             (0, 0, 0), f"pass {revision} reported drift")
            self.assertEqual(self.state(), "active", f"pass {revision} left a block")

    def test_the_row_settles_once_the_last_revision_is_written(self):
        self.accept([(1, 1, START, 10)])
        self.projector.sync()
        self.accept([(1, 2, START, 60)], batch_id="settle-2")
        self.projector.ingest()
        self.assertEqual(self.projector.reconcile()["blocked"], [])
        self.projector.sync()
        report = self.projector.reconcile()
        self.assertEqual(report["blocked"], [])
        row = self.store.events_for("pc-a", "gen-1", BUCKET)[0]
        stored = self.aw.events(self.store.buckets()[0]["cloud_bucket"])[row["cloud_id"]]
        self.assertEqual((stored["start_ns"], stored["end_ns"]),
                         (row["start_ns"], row["end_ns"]))

    def test_a_growing_row_does_not_hide_a_real_deletion(self):
        self.accept([(1, 1, START, 10), (2, 1, "2026-11-25T10:00:00Z", 10)])
        self.projector.sync()
        name = self.store.buckets()[0]["cloud_bucket"]
        # Delete the row that is *not* growing; the growing one is pending and
        # will simply be rewritten.
        victim = next(event_id for event_id, row in self.aw.events(name).items()
                      if row["start_ns"] == timestamp_ns("2026-11-25T10:00:00Z"))
        self.aw.rows.pop(victim)
        # The first event keeps growing while the second one is really gone.
        self.accept([(1, 2, START, 60)], batch_id="grow-2")
        self.projector.ingest()
        report = self.projector.reconcile()
        self.assertEqual(report["missing"], 1)
        self.assertEqual(report["blocked"], [name])
        self.assertEqual(self.state(), "blocked")
        self.projector.sync()
        repaired = self.projector.reconcile(repair=True)
        self.assertEqual((repaired["repaired"], repaired["blocked"]), (1, []))
        self.assertEqual(self.state(), "active")


class RepairClearsItsOwnBlockTests(ProjectionCase):
    """``reconcile --repair`` used to resolve the drift and block anyway."""

    def test_a_repaired_bucket_ends_active(self):
        self.accept([(1, 1, START, 10), (2, 1, "2026-11-25T10:00:00Z", 10)])
        self.projector.sync()
        name = self.store.buckets()[0]["cloud_bucket"]
        victim = sorted(self.aw.events(name))[0]
        self.aw.add_event(name, timestamp_ns(START), timestamp_ns("2026-11-25T09:00:20Z"),
                          {"app": "tampered"}, event_id=victim)
        report = self.projector.reconcile(repair=True)
        self.assertEqual((report["mismatched"], report["repaired"]), (1, 1))
        self.assertEqual(report["blocked"], [])
        self.assertEqual(self.store.bucket_row("pc-a", "gen-1", BUCKET)["state"], "active")
        self.assertEqual(self.aw.events(name)[victim]["data"]["app"], "editor")

    def test_a_foreign_row_still_blocks_after_repair(self):
        self.accept([(1, 1, START, 10)])
        self.projector.sync()
        name = self.store.buckets()[0]["cloud_bucket"]
        self.aw.add_event(name, timestamp_ns("2026-11-25T11:00:00Z"),
                          timestamp_ns("2026-11-25T11:00:01Z"), {"app": "intruder"})
        report = self.projector.reconcile(repair=True)
        self.assertGreaterEqual(report["foreign"], 1)
        self.assertEqual(report["blocked"], [name])
        self.assertEqual(self.store.bucket_row("pc-a", "gen-1", BUCKET)["state"], "blocked")


class UnblockCommandTests(ProjectionCase):
    def block_one_bucket(self):
        self.accept([(1, 1, START, 10), (2, 1, "2026-11-25T10:00:00Z", 10)])
        self.projector.sync()
        name = self.store.buckets()[0]["cloud_bucket"]
        self.aw.rows.pop(sorted(self.aw.events(name))[0])
        report = self.projector.reconcile()
        self.assertEqual(report["blocked"], [name])
        return name

    def run_unblock(self, *names):
        cfg = Config(data_dir=str(self.dir))
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = cmd_unblock(cfg, list(names))
        return code, json.loads(out.getvalue())

    def test_unblock_clears_the_gate_and_the_queue_resumes(self):
        name = self.block_one_bucket()
        code, report = self.run_unblock(name)
        self.assertEqual(code, 0)
        self.assertEqual(report["unblocked"], [name])
        self.assertEqual(report["still_blocked"], [])
        self.assertEqual(self.store.bucket_row("pc-a", "gen-1", BUCKET)["state"], "active")
        # The state gate was the only thing holding the queue: the next
        # automatic pass restores the row AW lost and keeps the bucket active.
        report = self.projector.reconcile(recover_missing=True)
        self.assertEqual((report["recovered"], report["blocked"]), (1, []))
        self.assertEqual(len(self.aw.events(name)), 2)
        self.assertEqual(self.store.bucket_row("pc-a", "gen-1", BUCKET)["state"], "active")

    def test_an_unknown_name_is_reported_and_nothing_else_changes(self):
        self.block_one_bucket()
        code, report = self.run_unblock("no-such-bucket")
        self.assertEqual(code, 2)
        self.assertEqual(report["unblocked"], [])
        self.assertEqual(report["unknown_or_not_blocked"], ["no-such-bucket"])
        self.assertEqual(len(report["still_blocked"]), 1)


if __name__ == "__main__":
    unittest.main()
