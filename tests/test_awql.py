"""AWQL over the r5 projection: the engine, the adapter, the guards, the door.

The engine is ``aw-core``'s ``aw_query`` (query2), so nothing here re-tests its
parser. What this file pins is the part this project wrote:

* :class:`awql.DuckStorage` -- one bucket id merges every ``(device, epoch)`` and
  comes back ordered by start, exactly the shape the transforms assume;
* every write raises :class:`awql.StorageReadOnly`;
* the guards turn an oversized period into one 400, never a partial answer;
* the door: admin session only, reader token 403, GET 405.

The tests read a real ``DuckStore``; ``aw-core`` is an optional dependency, so
the whole module is skipped when it is not installed.
"""
import hashlib
import http.client
import json
import os
import shutil
import tempfile
import threading
import unittest
from datetime import datetime, timedelta, timezone

import pytest

pytest.importorskip("duckdb", reason="duckdb is an optional dependency of the store")
pytest.importorskip("aw_core", reason="aw-core ships the AWQL engine")

from aw_cloud_sync import awql
from aw_cloud_sync.auth import AdminAuth, ReaderAuth, hash_password
from aw_cloud_sync.duckstore import DuckStore
from aw_cloud_sync.http_api import ReadApi, make_server

PASSWORD = "correct horse battery staple"
TZ8 = timezone(timedelta(hours=8))
WIN = "aw-watcher-window_pc-1"
DAY = datetime(2026, 11, 20, tzinfo=TZ8)
PERIOD = "2026-11-20T00:00:00+08:00/2026-11-21T00:00:00+08:00"
META = {"type": "currentwindow", "client": "aw-watcher-window", "hostname": "pc-1"}


def at(hours: float) -> datetime:
    return DAY + timedelta(hours=hours)


def digest(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def event(device: str, epoch: str, index: int, start: datetime, seconds: float,
          data: dict) -> dict:
    return {"device": device, "epoch": epoch, "bucket": WIN,
            "event_id": f"e-{index:03d}", "revision": 1,
            "payload": {"timestamp": start.isoformat(), "duration": seconds,
                        "data": data}}


class StoreCase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="awcs-awql-")
        cls.store = DuckStore(os.path.join(cls.tmp, "awql.duckdb"))
        cls.store.apply_buckets([
            {"device": "pc-1", "epoch": "gen-1", "bucket": WIN, "metadata": META}])
        # The same bucket under two devices/epochs, interleaved in time: a query
        # must see one chronological stream, not two blocks.
        cls.store.apply_events([
            event("pc-1", "gen-1", 1, at(9), 600, {"app": "chrome.exe", "title": "Docs"}),
            event("pc-2", "gen-2", 2, at(9.25), 600, {"app": "Code.exe", "title": "main.py"}),
            event("pc-1", "gen-1", 3, at(9.5), 600, {"app": "chrome.exe", "title": "Mail"}),
            event("pc-2", "gen-2", 4, at(10), 300, {"app": "Code.exe", "title": "main.py"}),
            event("pc-1", "gen-1", 5, at(11), 120, {"app": "WeChat.exe", "title": "chat"}),
        ])
        cls.password_hash = hash_password(PASSWORD)

    @classmethod
    def tearDownClass(cls):
        cls.store.close()
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def reader(self):
        reader = self.store.reader()
        self.addCleanup(reader.close)
        return reader

    def storage(self, **kwargs):
        return awql._storage_class()(self.reader(), **kwargs)

    def fingerprint(self) -> str:
        reader = self.store.reader()
        try:
            return reader.fingerprint()
        finally:
            reader.close()


class AdapterTests(StoreCase):
    def test_get_events_merges_devices_and_sorts_by_start(self):
        storage = self.storage()
        events = storage.get_events(WIN, -1, at(0), at(23))
        self.assertEqual(len(events), 5)
        stamps = [item.timestamp for item in events]
        self.assertEqual(stamps, sorted(stamps))
        self.assertEqual([item.data["app"] for item in events],
                         ["chrome.exe", "Code.exe", "chrome.exe", "Code.exe",
                          "WeChat.exe"])

    def test_a_window_is_overlap_based(self):
        storage = self.storage()
        events = storage.get_events(WIN, -1, at(9.2), at(9.6))
        self.assertEqual(len(events), 2)  # the 09:00-09:10 and 09:15-09:25 ones

    def test_limit_keeps_the_newest(self):
        storage = self.storage()
        events = storage.get_events(WIN, 2, at(0), at(23))
        self.assertEqual(len(events), 2)
        self.assertEqual(events[-1].data["app"], "WeChat.exe")

    def test_buckets_and_metadata(self):
        storage = self.storage()
        self.assertEqual(list(storage.buckets()), [WIN])
        meta = storage.get_metadata(WIN)
        self.assertEqual(meta["type"], "currentwindow")
        self.assertEqual(meta["hostname"], "pc-1")
        self.assertEqual(storage.get_eventcount(WIN, at(0), at(23)), 5)

    def test_every_write_is_refused(self):
        storage = self.storage()
        from aw_core.models import Event

        one = Event(timestamp=at(12), duration=1, data={})
        calls = {
            "insert_one": lambda: storage.insert_one(WIN, one),
            "insert_many": lambda: storage.insert_many(WIN, [one]),
            "delete": lambda: storage.delete(WIN, 1),
            "replace": lambda: storage.replace(WIN, 1, one),
            "replace_last": lambda: storage.replace_last(WIN, one),
            "create_bucket": lambda: storage.create_bucket(
                "x", "currentwindow", "c", "h", ""),
            "update_bucket": lambda: storage.update_bucket(WIN, type_id="afk"),
            "delete_bucket": lambda: storage.delete_bucket(WIN),
        }
        for name, call in calls.items():
            with self.subTest(name=name):
                with self.assertRaises(awql.StorageReadOnly):
                    call()

    def test_a_query_never_changes_the_projection(self):
        before = self.fingerprint()
        storage = self.storage()
        awql.run_query(self.reader(), [
            'events = query_bucket("%s");' % WIN,
            "events = merge_events_by_keys(events, [\"app\"]);",
            "RETURN = events;"], [PERIOD])
        self.assertEqual(self.fingerprint(), before)


class EngineTests(StoreCase):
    def run_query(self, statements, periods=(PERIOD,), **kwargs):
        return awql.run_query(self.reader(), statements, list(periods), **kwargs)

    def test_query_bucket_returns_serialised_events(self):
        result = self.run_query([f'events = query_bucket("{WIN}");',
                                 "RETURN = events;"])
        self.assertEqual(len(result), 1)
        events = result[0]
        self.assertEqual(len(events), 5)
        self.assertEqual(set(events[0]), {"timestamp", "duration", "data"})
        self.assertEqual(events[0]["data"]["app"], "chrome.exe")
        self.assertAlmostEqual(events[0]["duration"], 600.0, places=3)
        self.assertTrue(events[0]["timestamp"].startswith("2026-11-20T01:00:00"))
        self.assertTrue(events[0]["timestamp"].endswith("+00:00"))

    def test_merge_events_by_keys_sums_per_key(self):
        result = self.run_query([f'events = query_bucket("{WIN}");',
                                 'events = merge_events_by_keys(events, ["app"]);',
                                 "RETURN = events;"])
        merged = {item["data"]["app"]: item["duration"] for item in result[0]}
        self.assertAlmostEqual(merged["chrome.exe"], 1200.0, places=3)
        self.assertAlmostEqual(merged["Code.exe"], 900.0, places=3)
        self.assertAlmostEqual(merged["WeChat.exe"], 120.0, places=3)
        self.assertEqual(sum(merged.values()), 2220.0)

    def test_the_aw_webui_activity_program_runs(self):
        # What aw-webui's activity page sends: bucket, merge by keys, sort.
        program = [
            f'events = query_bucket("{WIN}");',
            'events = merge_events_by_keys(events, ["app", "title"]);',
            "RETURN = events;",
        ]
        result = self.run_query(program)
        titles = {item["data"]["title"] for item in result[0]}
        self.assertEqual(titles, {"Docs", "Mail", "main.py", "chat"})

    def test_filter_and_eventcount(self):
        result = self.run_query([f'events = query_bucket("{WIN}");',
                                 'events = filter_keyvals(events, "app", ["Code.exe"]);',
                                 "RETURN = events;"])
        self.assertEqual(len(result[0]), 2)
        count = self.run_query([f'count = query_bucket_eventcount("{WIN}");',
                                "RETURN = count;"])
        self.assertEqual(count[0], 5)

    def test_one_result_per_timeperiod(self):
        periods = ["2026-11-20T00:00:00+08:00/2026-11-20T10:00:00+08:00",
                   "2026-11-20T10:00:00+08:00/2026-11-21T00:00:00+08:00"]
        result = self.run_query([f'events = query_bucket("{WIN}");', "RETURN = events;"],
                                periods=periods)
        # aw-core widens a period's end by up to 1 ms (so an event starting
        # exactly on the boundary is kept), which puts the 10:00 event in both.
        self.assertEqual([len(item) for item in result], [4, 2])

    def test_an_unknown_bucket_is_a_query_error(self):
        with self.assertRaises(awql.QueryFailed) as caught:
            self.run_query(['events = query_bucket("nope_pc-9");', "RETURN = events;"])
        self.assertEqual(caught.exception.kind, "QueryFunctionException")
        self.assertIn("nope_pc-9", caught.exception.message)

    def test_syntax_and_missing_return_are_query_errors(self):
        for program, kind in (
                (["events = merge_events_by_keys("], "QueryParseException"),
                (["RETURN = undefined_variable;"], "QueryInterpretException"),
                ([f'events = query_bucket("{WIN}");'], "QueryParseException"),
                (["RETURN = query_bucket(1, 2);"], "QueryFunctionException")):
            with self.subTest(program=program):
                with self.assertRaises(awql.QueryFailed) as caught:
                    self.run_query(program)
                self.assertEqual(caught.exception.kind, kind,
                                 caught.exception.message)

    def test_the_event_guard_stops_before_a_partial_answer(self):
        with self.assertRaises(awql.QueryTooLarge) as caught:
            self.run_query([f'events = query_bucket("{WIN}");', "RETURN = events;"],
                           max_events=2)
        self.assertEqual(caught.exception.kind, "QueryTooLarge")
        self.assertIn("2 source events", caught.exception.message)

    def test_the_wall_clock_guard_fires(self):
        with self.assertRaises(awql.QueryTooLarge):
            self.run_query([f'events = query_bucket("{WIN}");', "RETURN = events;"],
                           max_seconds=0.0)

    def test_a_bad_timeperiod_is_a_parse_error(self):
        for period in ("not-a-period", "2026-11-20T00:00:00+08:00/",
                       "2026-11-21T00:00:00+08:00/2026-11-20T00:00:00+08:00"):
            with self.subTest(period=period):
                with self.assertRaises(awql.QueryFailed) as caught:
                    self.run_query([f'events = query_bucket("{WIN}");',
                                    "RETURN = events;"], periods=(period,))
                self.assertEqual(caught.exception.kind, "QueryParseException")


class DoorTests(StoreCase):
    """``POST /api/0/query/`` over HTTP: auth, status codes, guard body."""

    def start(self, **api_kwargs):
        self.admin = AdminAuth(self.password_hash)
        readers = ReaderAuth({"full": digest("token-full")})
        api = ReadApi(self.store, settings={}, **api_kwargs)
        server = make_server(("127.0.0.1", 0), api, self.admin, readers)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()

        def stop():
            server.shutdown()
            server.server_close()
            thread.join(timeout=5)

        self.addCleanup(stop)
        return server

    def call(self, server, path, *, method="POST", body=None, cookie=None, token=None):
        headers = {}
        payload = None
        if body is not None:
            payload = json.dumps(body).encode()
            headers["Content-Type"] = "application/json"
        if cookie:
            headers["Cookie"] = cookie
        if token:
            headers["Authorization"] = "Bearer " + token
        connection = http.client.HTTPConnection("127.0.0.1", server.server_address[1],
                                                timeout=60)
        try:
            connection.request(method, path, body=payload, headers=headers)
            reply = connection.getresponse()
            data = reply.read()
            return (reply.status,
                    {key.lower(): value for key, value in reply.getheaders()}, data)
        finally:
            connection.close()

    def login(self, server):
        status, headers, _body = self.call(
            server, "/api/0/auth/login",
            body={"username": "admin", "password": PASSWORD})
        self.assertEqual(status, 200)
        return headers["set-cookie"].split(";")[0]

    def body(self, **overrides):
        program = [f'events = query_bucket("{WIN}");',
                   'events = merge_events_by_keys(events, ["app"]);',
                   "RETURN = events;"]
        doc = {"query": program, "timeperiods": [PERIOD]}
        doc.update(overrides)
        return doc

    def test_a_session_runs_a_query(self):
        server = self.start()
        cookie = self.login(server)
        status, headers, body = self.call(server, "/api/0/query/", body=self.body(),
                                          cookie=cookie)
        self.assertEqual(status, 200, body)
        self.assertEqual(headers["content-type"], "application/json")
        result = json.loads(body)
        self.assertEqual(len(result), 1)
        self.assertEqual({item["data"]["app"] for item in result[0]},
                         {"chrome.exe", "Code.exe", "WeChat.exe"})

    def test_a_reader_token_is_403(self):
        server = self.start()
        status, _headers, body = self.call(server, "/api/0/query/", body=self.body(),
                                           token="token-full")
        self.assertEqual(status, 403)
        self.assertEqual(json.loads(body), {"error": "reader tokens cannot query"})

    def test_anonymous_is_401_and_get_is_405(self):
        server = self.start()
        status, _headers, _body = self.call(server, "/api/0/query/", body=self.body())
        self.assertEqual(status, 401)
        status, headers, _body = self.call(server, "/api/0/query/", method="GET")
        self.assertEqual(status, 405)
        self.assertEqual(headers["allow"], "POST")

    def test_the_event_guard_is_400_querytoolarge_without_a_result(self):
        server = self.start(awql_max_events=3)
        cookie = self.login(server)
        status, _headers, body = self.call(server, "/api/0/query/", body=self.body(),
                                           cookie=cookie)
        self.assertEqual(status, 400)
        payload = json.loads(body)
        self.assertEqual(payload["type"], "QueryTooLarge")
        self.assertIn("3 source events", payload["message"])
        self.assertNotIn("result", payload)

    def test_the_time_guard_is_400_querytoolarge(self):
        server = self.start(awql_max_seconds=0.0)
        cookie = self.login(server)
        status, _headers, body = self.call(server, "/api/0/query/", body=self.body(),
                                           cookie=cookie)
        self.assertEqual(status, 400)
        self.assertEqual(json.loads(body)["type"], "QueryTooLarge")

    def test_a_bad_program_is_400_with_the_engine_type(self):
        server = self.start()
        cookie = self.login(server)
        status, _headers, body = self.call(
            server, "/api/0/query/",
            body={"query": ["RETURN = nope;"], "timeperiods": [PERIOD]}, cookie=cookie)
        self.assertEqual(status, 400)
        payload = json.loads(body)
        self.assertEqual(payload["type"], "QueryInterpretException")
        self.assertIn("nope", payload["message"])

    def test_a_malformed_body_is_400(self):
        server = self.start()
        cookie = self.login(server)
        for doc in ({}, {"query": []}, {"query": "RETURN = 1;", "timeperiods": []},
                    {"query": ["RETURN = 1;"], "timeperiods": [1]},
                    {"query": ["RETURN = 1;"], "timeperiods": [PERIOD], "x": 1}):
            with self.subTest(doc=doc):
                status, _headers, _body = self.call(server, "/api/0/query/", body=doc,
                                                    cookie=cookie)
                self.assertEqual(status, 400)

    def test_a_string_query_is_accepted_like_a_one_line_program(self):
        server = self.start()
        cookie = self.login(server)
        status, _headers, body = self.call(
            server, "/api/0/query/",
            body={"query": f'events = query_bucket("{WIN}");\nRETURN = events;',
                  "timeperiods": [PERIOD]}, cookie=cookie)
        self.assertEqual(status, 200, body)
        self.assertEqual(len(json.loads(body)[0]), 5)


if __name__ == "__main__":
    unittest.main()
