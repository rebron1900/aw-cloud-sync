"""Projection tests against a fake AW that mirrors aw-server-rust semantics.

The fake reproduces the behaviour this design depends on, taken from
aw-server-rust commit 6fd29025 (aw-datastore/src/datastore.rs and
aw-server/src/endpoints/bucket.rs):

* ``INSERT OR REPLACE INTO events(bucketrow, id, ...)`` — a client-supplied id
  creates that row or replaces an existing one anywhere in the single global
  id space;
* missing ids get the next AUTOINCREMENT value, starting at 1;
* creating an existing bucket answers 304;
* ``GET /events?start&end`` filters with ``endtime >= start AND starttime <=
  end`` and clips returned events to the window;
* ``GET /events/<id>`` answers 404 when the row is absent;
* ``/events/count`` returns the number of rows in the bucket;
* a negative duration is rejected with 400.

Each test also asserts that a projectable write is read back before it counts
as applied: the fake can answer 200 and forget the write.
"""
import hashlib
import http.client
import json
import tempfile
import threading
import unittest
import unittest.mock
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs

from aw_cloud_sync.ledger import Ledger
from aw_cloud_sync.projection import (
    RESERVED_BASE, AwClient, AwError, Projector, Store, cloud_bucket_name, duration_ns,
    event_bounds, iso_from_ns, timestamp_ns,
)


def make_batch(events, *, device="pc-a", epoch="gen-1", batch_id="b1",
               bucket="aw-watcher-window_pc-a", meta=None):
    """Build a v1 batch; ``events`` items are (source id, revision, timestamp, duration)."""
    metadata = meta or {"type": "currentwindow", "client": "aw-watcher-window",
                        "hostname": "pc-a"}
    return {
        "protocol": 1, "epoch": epoch, "batch_id": batch_id,
        "buckets": [{
            "id": bucket, "metadata": metadata,
            "events": [{"id": source_id, "revision": revision, "event": {
                "timestamp": stamp, "duration": duration,
                "data": {"app": "editor", "title": f"synthetic {source_id}"},
            }} for source_id, revision, stamp, duration in events],
        }],
    }


class FakeAW:
    """In-process stand-in for aw-server-rust's bucket/event endpoints."""

    def __init__(self):
        self.buckets = {}
        self.rows = {}          # global id -> dict(bucket, start_ns, end_ns, data)
        self.next_id = 1
        self.fail_insert_with = None      # status to answer instead of writing
        self.drop_insert = False          # answer 200 but store nothing
        self.count_override = None
        self.creates = 0
        self.insert_calls = 0
        self.lock = threading.Lock()
        fake = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *_args):
                pass

            def reply(self, status, body=b""):
                payload = b"" if body == b"" else json.dumps(body).encode()
                self.send_response(status)
                if payload:
                    self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.send_header("Connection", "close")
                self.end_headers()
                if payload:
                    self.wfile.write(payload)
                self.close_connection = True

            def do_GET(self):
                fake.handle(self, "GET", None)

            def do_POST(self):
                length = int(self.headers.get("Content-Length", "0"))
                raw = self.rfile.read(length)
                fake.handle(self, "POST", raw)

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    @property
    def url(self):
        host, port = self.server.server_address[:2]
        return f"http://{host}:{port}"

    def close(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join()

    # -- helpers -----------------------------------------------------------
    def add_bucket(self, name, metadata):
        self.buckets[name] = {"type": metadata["type"], "client": metadata["client"],
                              "hostname": metadata["hostname"], "created": None,
                              "data": dict(metadata.get("data") or {})}

    def add_event(self, bucket, start_ns, end_ns, data, event_id=None):
        with self.lock:
            if event_id is None:
                event_id = self.next_id
                self.next_id += 1
            # INSERT OR REPLACE semantics: assigning the key already replaces the
            # row (a dict rebuild here made every insert O(rows) and slowed the
            # 50k-scale tests by two orders of magnitude).
            self.rows[event_id] = {"bucket": bucket, "start_ns": start_ns,
                                   "end_ns": end_ns, "data": data}
            self.next_id = max(self.next_id, event_id + 1)
            return event_id

    def events(self, bucket):
        return {i: row for i, row in self.rows.items() if row["bucket"] == bucket}

    def render(self, event_id, row, clip=None):
        start, end = row["start_ns"], row["end_ns"]
        if clip is not None:
            start = max(start, clip[0])
            end = min(end, clip[1])
        return {"id": event_id, "timestamp": iso_from_ns(start),
                "duration": (end - start) / 1_000_000_000.0, "data": row["data"]}

    # -- routing -----------------------------------------------------------
    def handle(self, handler, method, raw):
        path, _, query = handler.path.partition("?")
        parts = [p for p in path.split("/") if p]
        if parts[:2] != ["api", "0"] or parts[2:3] != ["buckets"]:
            return handler.reply(404, {"error": "not found"})
        rest = parts[3:]
        if method == "GET":
            if not rest:
                with self.lock:
                    body = {name: dict(meta) for name, meta in self.buckets.items()}
                return handler.reply(200, body)
            name = rest[0]
            if name not in self.buckets:
                return handler.reply(404, {"error": "no such bucket"})
            if len(rest) == 1:
                return handler.reply(200, dict(self.buckets[name]))
            if rest[1] == "events" and len(rest) == 3 and rest[2] == "count":
                return handler.reply(200, self.count_override
                                     if self.count_override is not None
                                     else len(self.events(name)))
            if rest[1] == "events" and len(rest) == 2:
                params = {key: values[0] for key, values
                          in parse_qs(query, keep_blank_values=True).items()}
                lo = timestamp_ns(params["start"]) if "start" in params else None
                hi = timestamp_ns(params["end"]) if "end" in params else None
                with self.lock:
                    rows = []
                    for event_id, row in self.events(name).items():
                        if lo is not None and row["end_ns"] < lo:
                            continue
                        if hi is not None and row["start_ns"] > hi:
                            continue
                        rows.append((row["start_ns"], event_id))
                    rows.sort(key=lambda item: (-item[0], item[1]))
                    body = [self.render(event_id, self.rows[event_id],
                                        None if lo is None else (lo, hi))
                            for _, event_id in rows]
                return handler.reply(200, body)
            if rest[1] == "events" and len(rest) == 3:
                event_id = int(rest[2])
                with self.lock:
                    row = self.rows.get(event_id)
                    if row is None or row["bucket"] != name:
                        return handler.reply(404, {"error": "no such event"})
                    return handler.reply(200, self.render(event_id, row))
            return handler.reply(404, {"error": "not found"})
        # POST
        if not rest:
            return handler.reply(404, {"error": "not found"})
        name = rest[0]
        body = json.loads(raw or b"{}")
        if len(rest) == 1:
            with self.lock:
                if name in self.buckets:
                    return handler.reply(304)
                self.buckets[name] = {"type": body.get("type", ""),
                                      "client": body.get("client", ""),
                                      "hostname": body.get("hostname", ""),
                                      "created": None,
                                      "data": body.get("data", {})}
                self.creates += 1
            return handler.reply(200)
        if rest[1:] == ["events"]:
            with self.lock:
                if name not in self.buckets:
                    return handler.reply(404, {"error": "no such bucket"})
                self.insert_calls += 1
                if self.fail_insert_with is not None:
                    return handler.reply(self.fail_insert_with, {"error": "synthetic"})
                for event in body:
                    if isinstance(event.get("duration", 0), (int, float)) \
                            and event.get("duration", 0) < 0:
                        return handler.reply(400, {"error": "negative duration"})
                stored = []
                for event in body:
                    if self.drop_insert:
                        stored.append(dict(event))
                        continue
                    start = timestamp_ns(event["timestamp"])
                    end = start + duration_ns(event.get("duration", 0))
                    event_id = event.get("id")
                    if event_id is None:
                        event_id = self.next_id
                        self.next_id += 1
                    self.rows[event_id] = {"bucket": name, "start_ns": start,
                                           "end_ns": end, "data": event["data"]}
                    self.next_id = max(self.next_id, event_id + 1)
                    stored.append({**event, "id": event_id})
                return handler.reply(200, stored)
        return handler.reply(404, {"error": "not found"})


class ProjectionCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        self.ledger = Ledger(self.dir / "ledger.sqlite")
        self.store = Store(self.dir / "projection.sqlite")
        self.aw = FakeAW()
        self.addCleanup(self.tmp.cleanup)
        self.addCleanup(self.aw.close)
        self.client = AwClient(self.aw.url, timeout=5)
        self.projector = Projector(self.ledger, self.store, self.client, batch=50)

    def sync(self):
        return self.projector.sync()

    def accept(self, events, **kwargs):
        return self.ledger.accept(kwargs.pop("device", "pc-a"), make_batch(events, **kwargs))


class PushTests(ProjectionCase):
    def test_push_uses_reserved_ids_and_verifies_each_row(self):
        self.accept([(1, 1, "2026-11-19T09:00:00Z", 10),
                     (2, 1, "2026-11-19T09:00:10Z", 10)])
        result = self.sync()
        self.assertIsNone(result["error"])
        self.assertEqual(result["applied"], 2)
        self.assertEqual(result["retry"], 0)
        bucket = self.store.buckets()[0]["cloud_bucket"]
        rows = self.aw.events(bucket)
        self.assertEqual(len(rows), 2)
        self.assertTrue(all(event_id >= RESERVED_BASE for event_id in rows))
        counts = self.store.counts()
        self.assertEqual((counts["applied"], counts["pending"]), (2, 0))

    def test_bucket_created_once_with_source_metadata(self):
        self.accept([(1, 1, "2026-11-19T09:00:00Z", 10)])
        self.sync()
        self.sync()
        bucket = self.store.buckets()[0]["cloud_bucket"]
        self.assertEqual(self.aw.creates, 1)
        self.assertEqual(self.aw.buckets[bucket]["type"], "currentwindow")
        self.assertEqual(self.aw.buckets[bucket]["hostname"], "pc-a")
        self.assertEqual(self.aw.buckets[bucket]["client"], "aw-watcher-window")

    def test_aw_reports_success_without_storing_is_not_applied(self):
        self.accept([(1, 1, "2026-11-19T09:00:00Z", 10)])
        self.aw.drop_insert = True
        result = self.sync()
        self.assertEqual(result["applied"], 0)
        self.assertEqual(self.store.counts()["applied"], 0)
        self.assertEqual(self.store.counts()["pending"], 1)
        self.aw.drop_insert = False
        result = self.sync()
        self.assertEqual(result["applied"], 1)
        self.assertEqual(self.store.counts()["applied"], 1)
        self.assertEqual(len(self.aw.events(self.store.buckets()[0]["cloud_bucket"])), 1)

    def test_retry_after_crash_reuses_the_same_cloud_id(self):
        self.accept([(7, 1, "2026-11-19T09:00:00Z", 10)])
        self.projector.ingest()
        pinned = self.store.pending(10)[0]["cloud_id"]
        # Simulate a crash between "intent committed" and "write verified".
        reopened = Projector(Ledger(self.dir / "ledger.sqlite"),
                             Store(self.dir / "projection.sqlite"), self.client, batch=50)
        result = reopened.sync()
        self.assertEqual(result["applied"], 1)
        bucket = self.store.buckets()[0]["cloud_bucket"]
        self.assertEqual(list(self.aw.events(bucket)), [pinned])

    def test_revision_update_replaces_the_same_row(self):
        self.accept([(1, 1, "2026-11-19T09:00:00Z", 10)])
        self.sync()
        cloud_id = list(self.aw.events(self.store.buckets()[0]["cloud_bucket"]))[0]
        self.ledger.accept("pc-a", make_batch([(1, 2, "2026-11-19T09:00:00Z", 55)],
                                              batch_id="b2"))
        result = self.sync()
        self.assertEqual(result["applied"], 1)
        rows = self.aw.events(self.store.buckets()[0]["cloud_bucket"])
        self.assertEqual(list(rows), [cloud_id])
        self.assertEqual(rows[cloud_id]["end_ns"] - rows[cloud_id]["start_ns"],
                         55 * 1_000_000_000)

    def test_fractional_and_zero_durations_round_trip_exactly(self):
        self.accept([(1, 1, "2026-11-19T09:00:00Z", 10.123),
                     (2, 1, "2026-11-19T09:00:11Z", 0)])
        self.assertEqual(self.sync()["applied"], 2)
        bucket = self.store.buckets()[0]["cloud_bucket"]
        expected = {row["cloud_id"]: (row["start_ns"], row["end_ns"])
                    for row in self.store.events_for("pc-a", "gen-1",
                                                     "aw-watcher-window_pc-a")}
        for event_id, row in self.aw.events(bucket).items():
            self.assertEqual((row["start_ns"], row["end_ns"]), expected[event_id])

    def test_devices_and_epochs_get_isolated_cloud_buckets(self):
        self.accept([(1, 1, "2026-11-19T09:00:00Z", 10)])
        self.accept([(1, 1, "2026-11-19T09:00:00Z", 10)], device="pc-b")
        self.accept([(1, 1, "2026-11-19T09:00:00Z", 10)], epoch="gen-2")
        self.assertEqual(self.sync()["applied"], 3)
        names = {row["cloud_bucket"] for row in self.store.buckets()}
        self.assertEqual(len(names), 3)
        ids = set()
        for name in names:
            ids.update(self.aw.events(name))
        self.assertEqual(len(ids), 3)

    def test_cloud_bucket_name_is_stable_and_injective(self):
        first = cloud_bucket_name("pc-a", "gen-1", "aw-watcher-window_pc-a")
        self.assertEqual(first, cloud_bucket_name("pc-a", "gen-1", "aw-watcher-window_pc-a"))
        # Ambiguous separators must not collapse two different sources.
        self.assertNotEqual(cloud_bucket_name("a.b", "c", "d"),
                            cloud_bucket_name("a", "b.c", "d"))
        self.assertNotIn("/", first)
        self.assertLessEqual(len(first), 320)

    def test_bucket_metadata_conflict_fails_closed(self):
        self.accept([(1, 1, "2026-11-19T09:00:00Z", 10)])
        name = cloud_bucket_name("pc-a", "gen-1", "aw-watcher-window_pc-a")
        self.aw.add_bucket(name, {"type": "web.tab.current", "client": "other",
                                  "hostname": "pc-a"})
        result = self.sync()
        self.assertEqual(result["applied"], 0)
        self.assertEqual(result["blocked"], 1)
        self.assertEqual(len(self.aw.events(name)), 0)
        self.assertEqual(self.store.bucket_row("pc-a", "gen-1",
                                               "aw-watcher-window_pc-a")["state"], "blocked")

    def test_foreign_row_at_the_allocated_id_is_never_overwritten(self):
        self.accept([(1, 1, "2026-11-19T09:00:00Z", 10)])
        self.projector.ingest()
        row = self.store.pending(10)[0]
        name = cloud_bucket_name("pc-a", "gen-1", "aw-watcher-window_pc-a")
        self.aw.add_bucket(name, {"type": "currentwindow", "client": "aw-watcher-window",
                                  "hostname": "pc-a"})
        self.aw.add_event(name, timestamp_ns("2026-11-19T09:00:00Z"),
                          timestamp_ns("2026-11-19T09:00:00Z") + 1_000_000_000,
                          {"app": "foreign"}, event_id=row["cloud_id"])
        result = self.sync()
        self.assertEqual(result["applied"], 0)
        stored = self.aw.events(name)[row["cloud_id"]]
        self.assertEqual(stored["data"], {"app": "foreign"})
        self.assertEqual(self.store.bucket_row("pc-a", "gen-1",
                                               "aw-watcher-window_pc-a")["state"], "blocked")
        self.assertTrue(self.store.event("pc-a", "gen-1", "aw-watcher-window_pc-a", "1")["reason"])

    def test_reserved_range_guard_blocks_every_write(self):
        self.accept([(1, 1, "2026-11-19T09:00:00Z", 10)])
        self.aw.add_bucket("pre-existing", {"type": "currentwindow", "client": "x",
                                             "hostname": "y"})
        self.aw.count_override = RESERVED_BASE
        result = self.sync()
        self.assertIn("reserved id range", result["error"] or "")
        self.assertEqual(result["applied"], 0)
        self.assertEqual(self.aw.insert_calls, 0)

    def test_transient_aw_failure_keeps_the_event_pending(self):
        self.accept([(1, 1, "2026-11-19T09:00:00Z", 10)])
        self.aw.fail_insert_with = 503
        result = self.sync()
        self.assertEqual(result["applied"], 0)
        self.assertEqual(self.store.counts()["pending"], 1)
        self.assertIsNotNone(result["error"])
        self.aw.fail_insert_with = None
        self.assertEqual(self.sync()["applied"], 1)

    def test_crash_after_write_before_verify_replays_idempotently(self):
        self.accept([(1, 1, "2026-11-19T09:00:00Z", 10)])
        self.projector.ingest()
        row = self.store.pending(10)[0]
        # Attempt committed, AW written, verification never ran (crash).
        self.store.mark_attempted(row["cloud_id"])
        name = self.store.buckets()[0]["cloud_bucket"]
        self.projector._prepare_bucket("pc-a", "gen-1", "aw-watcher-window_pc-a",
                                       self.store.bucket_row("pc-a", "gen-1",
                                                             "aw-watcher-window_pc-a"))
        self.client.insert_events(name, [{
            "id": row["cloud_id"], "timestamp": iso_from_ns(row["start_ns"]),
            "duration": 10, "data": json.loads(row["payload"])["data"],
        }])
        result = self.sync()
        self.assertEqual(result["applied"], 1)
        self.assertEqual(result["blocked"], 0)
        self.assertEqual(len(self.aw.events(name)), 1)
        self.assertEqual(self.store.buckets("blocked"), [])

    def test_two_projectors_over_one_data_dir_converge(self):
        events = [(index, 1, f"2026-11-19T09:{index:02d}:00Z", 5) for index in range(12)]
        self.accept(events)
        other = Projector(self.ledger, Store(self.dir / "projection.sqlite"),
                          AwClient(self.aw.url, timeout=5), batch=50)
        barrier = threading.Barrier(2)

        def run(projector):
            barrier.wait()
            projector.sync()

        threads = [threading.Thread(target=run, args=(self.projector,)),
                   threading.Thread(target=run, args=(other,))]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=20)
        name = self.store.buckets()[0]["cloud_bucket"]
        self.assertEqual(len(self.aw.events(name)), len(events))
        self.assertEqual(self.store.counts()["total"], len(events))
        self.assertEqual(self.store.counts()["applied"], len(events))
        self.assertEqual(len({row["cloud_id"] for row in
                              self.store.events_for("pc-a", "gen-1",
                                                    "aw-watcher-window_pc-a")}), len(events))


class ReconcileTests(ProjectionCase):
    def test_clean_reconciliation_reports_no_drift(self):
        self.accept([(1, 1, "2026-11-19T09:00:00Z", 10),
                     (2, 1, "2026-11-19T10:00:00Z", 20)])
        self.sync()
        report = self.projector.reconcile()
        self.assertIsNone(report["error"])
        self.assertEqual((report["missing"], report["mismatched"], report["foreign"]), (0, 0, 0))
        self.assertEqual(report["guard"]["ok"], True)

    def test_deleted_aw_row_is_detected_and_repaired(self):
        self.accept([(1, 1, "2026-11-19T09:00:00Z", 10),
                     (2, 1, "2026-11-19T10:00:00Z", 20)])
        self.sync()
        name = self.store.buckets()[0]["cloud_bucket"]
        victim = sorted(self.aw.events(name))[0]
        self.aw.rows.pop(victim)
        report = self.projector.reconcile(repair=True)
        self.assertEqual(report["missing"], 1)
        self.assertEqual(report["repaired"], 1)
        self.assertEqual(report["blocked"], [])
        restored = self.aw.events(name)
        self.assertIn(victim, restored)

    def test_report_only_mode_leaves_drift_and_blocks(self):
        self.accept([(1, 1, "2026-11-19T09:00:00Z", 10),
                     (2, 1, "2026-11-19T10:00:00Z", 20)])
        self.sync()
        name = self.store.buckets()[0]["cloud_bucket"]
        victim = sorted(self.aw.events(name))[0]
        self.aw.rows.pop(victim)
        report = self.projector.reconcile(repair=False)
        self.assertEqual(report["missing"], 1)
        self.assertEqual(report["blocked"], [name])
        self.assertNotIn(victim, self.aw.events(name))
        self.assertEqual(self.store.bucket_row("pc-a", "gen-1",
                                               "aw-watcher-window_pc-a")["state"], "blocked")

    def test_foreign_event_in_our_bucket_is_detected(self):
        self.accept([(1, 1, "2026-11-19T09:00:00Z", 10)])
        self.sync()
        name = self.store.buckets()[0]["cloud_bucket"]
        self.aw.add_event(name, timestamp_ns("2026-11-19T11:00:00Z"),
                          timestamp_ns("2026-11-19T11:00:01Z"), {"app": "intruder"})
        report = self.projector.reconcile(repair=False)
        self.assertGreaterEqual(report["foreign"], 1)
        self.assertEqual(self.store.bucket_row("pc-a", "gen-1",
                                               "aw-watcher-window_pc-a")["state"], "blocked")

    def test_changed_aw_content_is_repaired_from_the_ledger(self):
        self.accept([(1, 1, "2026-11-19T09:00:00Z", 10)])
        self.sync()
        name = self.store.buckets()[0]["cloud_bucket"]
        event_id = next(iter(self.aw.events(name)))
        self.aw.add_event(name, timestamp_ns("2026-11-19T09:00:00Z"),
                          timestamp_ns("2026-11-19T09:00:20Z"), {"app": "tampered"},
                          event_id=event_id)
        report = self.projector.reconcile(repair=True)
        self.assertEqual(report["mismatched"], 1)
        self.assertEqual(report["repaired"], 1)
        self.assertEqual(self.aw.events(name)[event_id]["data"]["app"], "editor")

    # -- the default is report-only; the automatic pass may only restore
    #    rows that are provably absent, never rewrite one that exists. ------

    def test_default_mode_is_report_only(self):
        self.accept([(1, 1, "2026-11-19T09:00:00Z", 10)])
        self.sync()
        name = self.store.buckets()[0]["cloud_bucket"]
        victim = sorted(self.aw.events(name))[0]
        self.aw.rows.pop(victim)
        report = self.projector.reconcile()
        self.assertEqual(report["mode"], "report")
        self.assertEqual((report["missing"], report["repaired"]), (1, 0))
        self.assertEqual(report["blocked"], [name])
        self.assertNotIn(victim, self.aw.events(name))

    def test_safe_mode_restores_only_rows_aw_provably_lost(self):
        self.accept([(1, 1, "2026-11-19T09:00:00Z", 10)])
        self.sync()
        name = self.store.buckets()[0]["cloud_bucket"]
        victim = sorted(self.aw.events(name))[0]
        expected = dict(self.aw.events(name)[victim]["data"])
        self.aw.rows.pop(victim)
        report = self.projector.reconcile(recover_missing=True)
        self.assertEqual(report["mode"], "safe")
        self.assertEqual((report["missing"], report["recovered"], report["repaired"]),
                         (1, 1, 0))
        self.assertEqual(report["blocked"], [])
        self.assertIn(victim, self.aw.events(name))
        self.assertEqual(self.aw.events(name)[victim]["data"], expected)
        self.assertEqual(self.store.bucket_row("pc-a", "gen-1",
                                               "aw-watcher-window_pc-a")["state"], "active")

    def test_safe_mode_blocks_a_drifted_row_and_leaves_it_alone(self):
        self.accept([(1, 1, "2026-11-19T09:00:00Z", 10)])
        self.sync()
        name = self.store.buckets()[0]["cloud_bucket"]
        event_id = next(iter(self.aw.events(name)))
        tampered = {"app": "tampered"}
        self.aw.add_event(name, timestamp_ns("2026-11-19T09:00:00Z"),
                          timestamp_ns("2026-11-19T09:00:20Z"), tampered,
                          event_id=event_id)
        report = self.projector.reconcile(recover_missing=True)
        self.assertEqual(report["mismatched"], 1)
        self.assertEqual((report["repaired"], report["recovered"]), (0, 0))
        self.assertEqual(report["blocked"], [name])
        self.assertEqual(self.aw.events(name)[event_id]["data"], tampered)
        self.assertEqual(self.store.bucket_row("pc-a", "gen-1",
                                               "aw-watcher-window_pc-a")["state"], "blocked")

    def test_safe_mode_blocks_foreign_rows_and_keeps_them(self):
        self.accept([(1, 1, "2026-11-19T09:00:00Z", 10)])
        self.sync()
        name = self.store.buckets()[0]["cloud_bucket"]
        intruder = self.aw.add_event(name, timestamp_ns("2026-11-19T11:00:00Z"),
                                     timestamp_ns("2026-11-19T11:00:01Z"), {"app": "intruder"})
        report = self.projector.reconcile(recover_missing=True)
        self.assertGreaterEqual(report["foreign"], 1)
        self.assertEqual(report["blocked"], [name])
        self.assertIn(intruder, self.aw.events(name))
        self.assertEqual(self.store.bucket_row("pc-a", "gen-1",
                                               "aw-watcher-window_pc-a")["state"], "blocked")

    def test_a_row_the_window_missed_is_not_reported_missing(self):
        """A windowed query is not proof of absence; only the direct lookup is."""
        self.accept([(1, 1, "2026-11-19T09:00:00Z", 10)])
        self.sync()
        with unittest.mock.patch.object(self.projector.client, "events_in",
                                        return_value=[]):
            report = self.projector.reconcile(recover_missing=True)
        self.assertEqual((report["missing"], report["mismatched"]), (0, 0), report)
        self.assertEqual(report["blocked"], [])


class WholeDatabaseLossTests(ProjectionCase):
    """AW lost its database: no bucket at all, every bucket route answers 404.

    That answer is an absent bucket, not "zero events" and not drift. The
    rebuild may only use metadata the ledger recorded and ids proven free in
    AW's whole id space; anything else blocks the bucket without writing.
    """

    def two_bucket_sync(self):
        self.accept([(11, 1, "2026-11-19T09:00:00Z", 30)],
                    batch_id="batch-window", bucket="aw-watcher-window_pc-a")
        self.accept([(22, 1, "2026-11-19T09:30:00Z", 60)],
                    batch_id="batch-afk", bucket="aw-watcher-afk_pc-a",
                    meta={"type": "afkstatus", "client": "aw-watcher-afk",
                          "hostname": "pc-a"})
        result = self.sync()
        self.assertIsNone(result["error"])
        self.assertEqual(len(self.store.buckets()), 2)
        return {(row["cloud_bucket"]): dict(row) for row in self.store.buckets()}

    def wipe_aw(self):
        self.aw.buckets.clear()
        self.aw.rows.clear()
        self.aw.next_id = 1

    def reserved_ids(self):
        ids = set()
        for cloud in self.store.buckets():
            for row in self.store.events_for(cloud["device"], cloud["epoch"],
                                             cloud["bucket"]):
                ids.add(int(row["cloud_id"]))
        return ids

    def test_a_wiped_aw_database_is_rebuilt_from_the_ledger(self):
        clouds = self.two_bucket_sync()
        reserved = self.reserved_ids()
        expected = {event_id: dict(row) for event_id, row in self.aw.rows.items()}
        self.assertEqual(set(expected), reserved)
        self.wipe_aw()
        report = self.projector.reconcile(recover_missing=True)
        self.assertIsNone(report["error"])
        self.assertIn("bucket_missing", report["buckets"][next(iter(clouds))])
        self.assertEqual((report["rebuilt"], report["recovered"]), (2, 2))
        self.assertEqual(report["blocked"], [])
        # Events come back at their pinned ids, with the same content.
        self.assertEqual(set(self.aw.rows), reserved)
        for event_id, row in expected.items():
            self.assertEqual(self.aw.rows[event_id]["data"], row["data"])
            self.assertEqual(self.aw.rows[event_id]["start_ns"], row["start_ns"])
            self.assertEqual(self.aw.rows[event_id]["end_ns"], row["end_ns"])
        # The buckets are the ones this device/epoch projected, re-marked.
        for cloud in self.store.buckets():
            info = self.aw.buckets[cloud["cloud_bucket"]]
            self.assertEqual(info["type"], json.loads(cloud["metadata"])["type"])
            self.assertEqual(info["data"]["aw_cloud_sync"], {
                "device": cloud["device"], "epoch": cloud["epoch"],
                "source_bucket": cloud["bucket"]})
            self.assertEqual(cloud["state"], "active")
        counts = self.store.counts()
        self.assertEqual((counts["applied"], counts["pending"]), (2, 0))

    def test_report_mode_records_the_loss_and_never_creates_a_bucket(self):
        clouds = self.two_bucket_sync()
        self.wipe_aw()
        report = self.projector.reconcile()
        self.assertEqual(report["mode"], "report")
        self.assertEqual((report["rebuilt"], report["recovered"]), (0, 0))
        self.assertEqual(report["missing"], 2)
        self.assertEqual(report["blocked"], sorted(clouds))
        self.assertEqual(self.aw.buckets, {})
        self.assertEqual(self.aw.creates, 2)   # only the two original creates
        for cloud in self.store.buckets():
            self.assertEqual(cloud["state"], "blocked")

    def test_a_reserved_id_held_elsewhere_blocks_the_rebuild(self):
        self.two_bucket_sync()
        victim_row = self.store.events_for("pc-a", "gen-1", "aw-watcher-window_pc-a")[0]
        victim = int(victim_row["cloud_id"])
        blocked_name = self.store.bucket_row("pc-a", "gen-1",
                                             "aw-watcher-window_pc-a")["cloud_bucket"]
        self.wipe_aw()
        self.aw.add_bucket("someone-elses-bucket", {
            "type": "currentwindow", "client": "aw-watcher-window",
            "hostname": "other-host"})
        self.aw.add_event("someone-elses-bucket", timestamp_ns("2026-11-19T08:00:00Z"),
                          timestamp_ns("2026-11-19T08:00:05Z"), {"app": "foreign"},
                          event_id=victim)
        report = self.projector.reconcile(recover_missing=True)
        # The unaffected bucket is rebuilt; the one whose id is held is not.
        self.assertEqual(report["rebuilt"], 1)
        self.assertNotIn(blocked_name, self.aw.buckets)
        self.assertEqual(report["blocked"], [blocked_name])
        self.assertEqual(self.aw.rows[victim]["data"], {"app": "foreign"})
        reason = self.store.bucket_row("pc-a", "gen-1", "aw-watcher-window_pc-a")["reason"]
        self.assertIn(str(victim), reason)

    def test_metadata_that_drifted_from_the_ledger_blocks_the_rebuild(self):
        self.two_bucket_sync()
        self.wipe_aw()
        drifted = {"type": "currentwindow", "client": "aw-watcher-window",
                   "hostname": "somewhere-else"}
        with unittest.mock.patch.object(self.projector.ledger, "bucket_metadata",
                                        return_value=drifted):
            report = self.projector.reconcile(recover_missing=True)
        self.assertEqual(report["rebuilt"], 0)
        self.assertEqual(self.aw.buckets, {})
        self.assertEqual(len(report["blocked"]), 2)
        self.assertIn("cannot be proven from the ledger",
                      self.store.bucket_row("pc-a", "gen-1",
                                            "aw-watcher-window_pc-a")["reason"])

    def test_auth_and_network_failures_never_trigger_a_rebuild(self):
        """Only AW's own 404 means "bucket absent"; nothing else may create one."""
        self.two_bucket_sync()
        self.wipe_aw()
        failures = (AwError("AW returned 401", retryable=False, status=401),
                    AwError("AW is unreachable (URLError)", retryable=True))
        for failure in failures:
            with unittest.mock.patch.object(self.projector.client, "get_bucket",
                                            side_effect=failure):
                report = self.projector.reconcile(recover_missing=True)
            self.assertEqual(report["rebuilt"], 0)
            self.assertEqual(report["error"], str(failure))
            self.assertEqual(self.aw.buckets, {})

    def test_a_rebuild_is_idempotent_across_a_restart(self):
        self.two_bucket_sync()
        self.wipe_aw()
        first = self.projector.reconcile(recover_missing=True)
        self.assertEqual(first["recovered"], 2)
        creates, inserts = self.aw.creates, self.aw.insert_calls
        rows = {event_id: dict(row) for event_id, row in self.aw.rows.items()}
        # A restart is a new projector over the same data directory.
        restarted = Projector(self.ledger, Store(self.dir / "projection.sqlite"),
                              AwClient(self.aw.url, timeout=5), batch=50)
        second = restarted.reconcile(recover_missing=True)
        self.assertIsNone(second["error"])
        self.assertEqual((second["rebuilt"], second["recovered"], second["missing"]),
                         (0, 0, 0))
        self.assertEqual(second["blocked"], [])
        self.assertEqual((self.aw.creates, self.aw.insert_calls), (creates, inserts))
        self.assertEqual({i: dict(r) for i, r in self.aw.rows.items()}, rows)


class LedgerFeedTests(ProjectionCase):
    def test_change_feed_seeds_existing_rows_and_tracks_new_ones(self):
        self.accept([(1, 1, "2026-11-19T09:00:00Z", 10)])
        fresh = Ledger(self.dir / "ledger.sqlite")
        self.assertGreaterEqual(len(fresh.changes_after(0, 100)), 1)
        self.projector.ingest()
        self.assertEqual(self.projector.ingest(), 0)
        self.ledger.accept("pc-a", make_batch([(2, 1, "2026-11-19T09:00:11Z", 5)],
                                              batch_id="b2"))
        self.assertEqual(len(self.ledger.changes_after(self.store.cursor(), 100)), 1)

    def test_cursor_never_skips_a_change_before_it_is_persisted(self):
        self.accept([(1, 1, "2026-11-19T09:00:00Z", 10)])
        self.projector.ingest()
        self.assertEqual(len(self.store.pending(10)), 1)
        self.assertEqual(self.projector.ingest(), 0)
        self.assertEqual(len(self.store.pending(10)), 1)

    def test_pruning_stops_behind_the_cursor(self):
        """The change feed is pruned up to the consumed cursor and no further."""
        self.accept([(1, 1, "2026-11-19T09:00:00Z", 10)])
        consumed = self.ledger.latest_seq()
        self.projector.ingest()
        # Ingestion is the consumer: it prunes what it has durably applied.
        self.assertEqual(self.ledger.stats()["changes"], 0)
        self.ledger.accept("pc-a", make_batch([(2, 1, "2026-11-19T09:00:11Z", 5)],
                                              batch_id="b2"))
        self.assertGreater(self.ledger.latest_seq(), consumed)
        self.assertEqual(self.ledger.prune_changes(consumed), 0)
        self.assertEqual(len(self.ledger.changes_after(consumed, 10)), 1)


class WireFormatTests(unittest.TestCase):
    @staticmethod
    def epoch(text):
        return int(datetime.fromisoformat(text.replace("Z", "+00:00")).timestamp())

    def test_timestamp_parsing_keeps_nanoseconds(self):
        self.assertEqual(timestamp_ns("2026-11-19T09:00:00.123456789Z"),
                         self.epoch("2026-11-19T09:00:00+00:00") * 1_000_000_000 + 123456789)
        self.assertEqual(timestamp_ns("2026-11-19T11:00:00.5+02:00"),
                         self.epoch("2026-11-19T09:00:00+00:00") * 1_000_000_000 + 500000000)

    def test_iso_round_trip(self):
        for text in ("2026-11-19T09:00:00Z", "2026-11-19T09:00:00.000000001Z"):
            self.assertEqual(iso_from_ns(timestamp_ns(text)), text)

    def test_event_bounds_matches_aw_nanosecond_storage(self):
        payload = json.dumps({"timestamp": "2026-11-19T09:00:00Z",
                              "duration": 0.1, "data": {}})
        start, end = event_bounds(payload)
        self.assertEqual(end - start, 100_000_000)


if __name__ == "__main__":
    unittest.main()
