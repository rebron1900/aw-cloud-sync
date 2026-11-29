"""r4.7.3: the frozen watermark — O(1) reconciliation over finished history.

A bucket that has been imported and frozen is checked with a row count and two
one-instant reads; its rows are never paged, listed or fetched one by one. Any
disagreement falls back to the full scan with the same proof chain, so the
"never overwrite what we cannot prove we wrote" rule is unchanged.
"""
import collections
import json
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from aw_cloud_sync.ledger import Ledger
from aw_cloud_sync.projection import AwClient, Projector, Store, timestamp_ns
from aw_cloud_sync.service import Config, cmd_freeze

from test_projection import ProjectionCase, make_batch

DEVICE = "pc-a"
EPOCH = "gen-1"
BUCKET = "aw-watcher-window_pc-a"


class CountingClient(AwClient):
    """Counts the reads the reconcile path is allowed (and not allowed) to make."""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.calls = collections.Counter()

    def events_in(self, *args, **kwargs):
        self.calls["events_in"] += 1
        return super().events_in(*args, **kwargs)

    def all_events(self, *args, **kwargs):
        self.calls["all_events"] += 1
        return super().all_events(*args, **kwargs)

    def get_event(self, *args, **kwargs):
        self.calls["get_event"] += 1
        return super().get_event(*args, **kwargs)

    def edge_events(self, *args, **kwargs):
        self.calls["edge_events"] += 1
        return super().edge_events(*args, **kwargs)


class FrozenCase(ProjectionCase):
    def setUp(self):
        super().setUp()
        self.client = CountingClient(self.aw.url, timeout=5)
        self.projector = Projector(self.ledger, self.store, self.client, batch=200)

    def seed(self, count=20, start="2026-11-01T00:00:00Z"):
        base = datetime(2026, 11, 1, tzinfo=timezone.utc)
        events = []
        for index in range(count):
            moment = (base + timedelta(minutes=index)).strftime("%Y-%m-%dT%H:%M:%SZ")
            events.append((index + 1, 1, moment, 10))
        for chunk in range(0, len(events), 500):
            self.ledger.accept(DEVICE, make_batch(events[chunk:chunk + 500], device=DEVICE,
                                                  epoch=EPOCH, bucket=BUCKET,
                                                  batch_id=f"frozen-{chunk}"))
        self.projector.sync()

    def freeze(self, through="2026-11-02T00:00:00Z"):
        from aw_cloud_sync.projection import timestamp_ns
        self.store.set_frozen(DEVICE, EPOCH, BUCKET, timestamp_ns(through))

    def state(self):
        return self.store.bucket_row(DEVICE, EPOCH, BUCKET)["state"]


class ZeroReadTests(FrozenCase):
    def test_a_frozen_bucket_is_checked_without_reading_events(self):
        self.seed()
        self.freeze()
        self.client.calls.clear()
        report = self.projector.reconcile(recover_missing=True)
        self.assertEqual(report["error"], None)
        self.assertEqual(report["blocked"], [])
        self.assertEqual(self.client.calls["events_in"], 0)
        self.assertEqual(self.client.calls["all_events"], 0)
        self.assertEqual(self.client.calls["get_event"], 0)
        self.assertEqual(self.client.calls["edge_events"], 2)   # first + last row
        self.assertEqual(report["frozen_ok"], 1)
        self.assertEqual(report["scanned"], 0)
        self.assertGreater(report["read_bytes"], 0)
        self.assertLess(report["read_bytes"], 64 * 1024)

    def test_ten_passes_stay_clean_and_write_nothing(self):
        self.seed()
        self.freeze()
        for _ in range(10):
            report = self.projector.reconcile(recover_missing=True)
            self.assertEqual(report["blocked"], [])
            self.assertEqual(report["frozen_ok"], 1)
            self.assertEqual(report["repaired"] + report["recovered"], 0)
        self.assertEqual(self.state(), "active")

    def test_frozen_rows_are_exempt_from_the_probe_budget(self):
        # 1,200 frozen rows: the old path would need 1,200 boundary probes.
        self.seed(count=1200)
        self.freeze()
        self.client.calls.clear()
        report = self.projector.reconcile(recover_missing=True)
        self.assertEqual(report["blocked"], [])
        self.assertEqual(report["unverified"] if "unverified" in report else 0, 0)
        self.assertEqual(self.client.calls["get_event"], 0)
        self.assertEqual(self.client.calls["edge_events"], 2)


class FallbackTests(FrozenCase):
    def test_a_changed_first_row_falls_back_and_blocks_in_report_mode(self):
        self.seed()
        self.freeze()
        name = self.store.buckets()[0]["cloud_bucket"]
        first = min(self.store.events_for(DEVICE, EPOCH, BUCKET),
                    key=lambda row: int(row["start_ns"]))
        first_id = first["cloud_id"]
        row = self.aw.events(name)[first_id]
        self.aw.add_event(name, row["start_ns"], row["end_ns"], {"app": "tampered"},
                          event_id=first_id)
        self.client.calls.clear()
        report = self.projector.reconcile()
        detail = report["buckets"][name]
        self.assertEqual(detail["frozen_fallback"], "first row differs")
        self.assertGreater(self.client.calls["events_in"], 0, "fallback must scan")
        self.assertEqual(report["mismatched"], 1)
        self.assertEqual(report["blocked"], [name])
        self.assertEqual(self.state(), "blocked")

    def test_a_deleted_row_is_recovered_without_blocking(self):
        self.seed()
        self.freeze()
        name = self.store.buckets()[0]["cloud_bucket"]
        rows = sorted(self.aw.events(name))
        victim = rows[len(rows) // 2]          # a middle row: count catches it
        expected = dict(self.aw.events(name)[victim]["data"])
        self.aw.rows.pop(victim)
        self.client.calls.clear()
        report = self.projector.reconcile(recover_missing=True)
        detail = report["buckets"][name]
        self.assertIn("count", detail["frozen_fallback"])
        self.assertEqual(report["missing"], 1)
        self.assertEqual(report["recovered"], 1)
        self.assertEqual(report["blocked"], [])
        self.assertEqual(self.aw.events(name)[victim]["data"], expected)
        self.assertEqual(self.state(), "active")

    def test_repair_mode_restores_a_tampered_boundary_row(self):
        self.seed()
        self.freeze()
        name = self.store.buckets()[0]["cloud_bucket"]
        last = max(self.store.events_for(DEVICE, EPOCH, BUCKET),
                   key=lambda row: int(row["end_ns"]))
        last_id = last["cloud_id"]
        row = self.aw.events(name)[last_id]
        self.aw.add_event(name, row["start_ns"], row["end_ns"], {"app": "tampered"},
                          event_id=last_id)
        report = self.projector.reconcile(repair=True)
        self.assertEqual(report["repaired"], 1)
        self.assertEqual(report["blocked"], [])
        self.assertEqual(self.aw.events(name)[last_id]["data"]["app"], "editor")

    def test_live_rows_after_the_watermark_are_still_scanned(self):
        self.seed(count=5)
        self.freeze(through="2026-11-01T00:03:00Z")   # first three rows frozen
        name = self.store.buckets()[0]["cloud_bucket"]
        # A live row changes *content* (the row count is unchanged, so the
        # frozen segment's cheap checks stay green): only scanning the live tail
        # can see it.
        live = max(self.store.events_for(DEVICE, EPOCH, BUCKET),
                   key=lambda row: int(row["end_ns"]))
        row = self.aw.events(name)[live["cloud_id"]]
        self.aw.add_event(name, row["start_ns"], row["end_ns"], {"app": "tampered"},
                          event_id=live["cloud_id"])
        report = self.projector.reconcile(recover_missing=True)
        detail = report["buckets"][name]
        self.assertTrue(detail.get("frozen_ok"), detail)
        self.assertFalse(detail.get("scanned"), detail)
        self.assertEqual(report["mismatched"], 1)
        self.assertEqual(report["blocked"], [name])


class FreezeCommandTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        self.addCleanup(self.tmp.cleanup)
        self.cfg = Config(data_dir=str(self.dir))
        store = Store(self.cfg.projection_path)
        store.set_bucket_state(DEVICE, EPOCH, BUCKET, "active", "")
        with store.connect() as db:
            db.execute(
                "INSERT OR IGNORE INTO cloud_buckets(device, epoch, bucket, cloud_bucket,"
                " metadata, digest, state, reason, ready)"
                " VALUES (?, ?, ?, ?, '{}', 'x', 'active', '', 1)",
                (DEVICE, EPOCH, BUCKET, "acs.pc-a.gen-1.bucket~abc"))
        self.store = store

    def freeze_once(self, through):
        import contextlib
        import io
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = cmd_freeze(self.cfg, through)
        return code, json.loads(out.getvalue())

    def test_setting_the_same_watermark_twice_is_idempotent(self):
        first = self.freeze_once("2026-11-02T00:00:00Z")
        second = self.freeze_once("2026-11-02T00:00:00Z")
        self.assertEqual(first[0], 0)
        self.assertEqual(len(first[1]["changed"]), 1)
        self.assertEqual(second[1]["changed"], [])
        self.assertEqual(len(second[1]["unchanged"]), 1)

    def test_unfreeze_clears_every_bucket(self):
        self.freeze_once("2026-11-02T00:00:00Z")
        import contextlib
        import io
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            cmd_freeze(self.cfg, None, clear=True)
        self.assertIsNone(self.store.bucket_named("acs.pc-a.gen-1.bucket~abc")["frozen_through_ns"])

    def test_a_bad_instant_is_a_configuration_error(self):
        from aw_cloud_sync.service import ConfigError
        with self.assertRaises(ConfigError):
            self.freeze_once("not-an-instant")


if __name__ == "__main__":
    unittest.main()


class FrozenWithLiveTests(FrozenCase):
    """r4.7.4: every real bucket keeps writing after its history is frozen.

    r4.7.3 counted the whole bucket against the live segment only, so every
    frozen row was reported as foreign: the bucket blocked and stopped syncing.
    """

    def freeze_at_row(self, row_index):
        row = sorted(self.store.events_for(DEVICE, EPOCH, BUCKET),
                     key=lambda item: int(item["start_ns"]))[row_index]
        self.store.set_frozen(DEVICE, EPOCH, BUCKET, int(row["end_ns"]))

    def test_report_and_safe_modes_report_no_foreign_and_no_block(self):
        self.seed(count=20)
        self.freeze_at_row(14)          # 15 frozen, 5 live
        for mode in ("report", "safe"):
            self.client.calls.clear()
            report = self.projector.reconcile(recover_missing=(mode == "safe"))
            detail = report["buckets"][self.store.buckets()[0]["cloud_bucket"]]
            self.assertTrue(detail.get("frozen_ok"), detail)
            self.assertEqual(detail["frozen_rows"], 15, detail)
            self.assertEqual(detail["live_rows"], 5, detail)
            self.assertEqual(report["foreign"], 0, f"{mode}: {detail}")
            self.assertEqual(report["blocked"], [], mode)
            self.assertEqual(report["missing"] + report["mismatched"], 0, mode)
            self.assertLess(report["read_bytes"], 2048, mode)
            self.assertEqual(self.state(), "active", mode)

    def test_new_events_still_reach_the_target_after_the_freeze(self):
        self.seed(count=20)
        self.freeze_at_row(14)
        self.assertTrue(self.projector.reconcile(recover_missing=True)["blocked"] == [])
        self.ledger.accept(DEVICE, make_batch(
            [(99, 1, "2026-11-01T05:00:00Z", 10)], device=DEVICE, epoch=EPOCH,
            bucket=BUCKET, batch_id="after-freeze"))
        pushed = self.projector.sync()
        self.assertIsNone(pushed["error"])
        self.assertEqual(pushed["applied"], 1, pushed)
        self.assertEqual(pushed["skipped"], 0, pushed)
        self.assertEqual(self.state(), "active")
        report = self.projector.reconcile(recover_missing=True)
        self.assertEqual(report["blocked"], [])
        self.assertEqual(report["foreign"], 0)

    def test_a_foreign_row_in_the_live_segment_is_still_reported(self):
        self.seed(count=20)
        self.freeze_at_row(14)
        name = self.store.buckets()[0]["cloud_bucket"]
        self.aw.add_event(name, timestamp_ns("2026-11-01T06:00:00Z"),
                          timestamp_ns("2026-11-01T06:00:01Z"), {"app": "intruder"})
        report = self.projector.reconcile()
        self.assertEqual(report["foreign"], 1, report["buckets"][name])
        self.assertEqual(report["blocked"], [name])


class CoveringIndexTests(unittest.TestCase):
    """r4.7.4: one covering index replaces the two that did not cover."""

    def test_the_covering_index_is_created_once_and_the_old_ones_are_dropped(self):
        import sqlite3
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "projection.sqlite"
            Store(path)
            with sqlite3.connect(path) as db:
                names = {row[0] for row in db.execute(
                    "SELECT name FROM sqlite_master WHERE type='index'"
                    " AND name LIKE 'cloud_events_frozen%'")}
            self.assertEqual(names, {"cloud_events_frozen_cover"})
            Store(path)          # idempotent: a second open changes nothing
            with sqlite3.connect(path) as db:
                names = {row[0] for row in db.execute(
                    "SELECT name FROM sqlite_master WHERE type='index'"
                    " AND name LIKE 'cloud_events_frozen%'")}
            self.assertEqual(names, {"cloud_events_frozen_cover"})
