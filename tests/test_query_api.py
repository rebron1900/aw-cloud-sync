"""``/api/1/*``: the six read routes the v1 UI uses (contract §2-§7).

Every test drives a real ``ThreadingHTTPServer`` over a real ``DuckStore``: the
properties worth pinning here are wire behaviour (status codes, streaming CSV,
``Content-Disposition``), the aggregation rules (overlap windows, whole-duration
summing, no bucket-name fallback), and the auth boundary between a session and a
scoped reader token.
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

from aw_cloud_sync.auth import AdminAuth, ReaderAuth, hash_password
from aw_cloud_sync.duckstore import DuckStore
from aw_cloud_sync.http_api import ReadApi, make_server

PASSWORD = "correct horse battery staple"
TZ8 = timezone(timedelta(hours=8))

WIN = "aw-watcher-window_pc-1"
AFK = "aw-watcher-afk_pc-1"
WEB = "aw-watcher-web-chrome_pc-1"
META = {
    WIN: {"type": "currentwindow", "client": "aw-watcher-window", "hostname": "pc-1"},
    AFK: {"type": "afkstatus", "client": "aw-watcher-afk", "hostname": "pc-1"},
    WEB: {"type": "web.tab.current", "client": "aw-watcher-web", "hostname": "pc-1"},
}

DAY = datetime(2026, 11, 20, tzinfo=TZ8)
DAY_NS = int(DAY.timestamp()) * 1_000_000_000


def ns(moment: datetime) -> int:
    return int(moment.timestamp()) * 1_000_000_000


def at(hours: float, day: datetime = DAY) -> datetime:
    return day + timedelta(hours=hours)


def digest(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def row(bucket: str, start: datetime, seconds: float, data: dict, index: int) -> dict:
    return {"device": "pc-1", "epoch": "gen-1", "bucket": bucket,
            "event_id": f"e-{index:03d}", "revision": 1,
            "payload": {"timestamp": start.isoformat(), "duration": seconds,
                        "data": data}}


def day_query(**params) -> str:
    """``?start=..&end=..`` for the whole local day, plus ``params``."""
    from urllib.parse import urlencode

    values = {"start": at(0).isoformat(), "end": at(24).isoformat()}
    values.update(params)
    return "?" + urlencode(values)


class Case(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="awcs-v1-")
        cls.store = DuckStore(os.path.join(cls.tmp, "v1.duckdb"))
        cls.store.apply_buckets([
            {"device": "pc-1", "epoch": "gen-1", "bucket": bucket, "metadata": meta}
            for bucket, meta in META.items()])
        rows = [
            # window scope: 1800 + 1800 + 600 + 600 = 4800 s, plus a 1200 s event
            # that crosses local midnight and belongs to this day in full.
            row(WIN, at(9), 1800, {"app": "chrome.exe", "title": "Docs"}, 1),
            row(WIN, at(9.5), 1800, {"app": "chrome.exe", "title": "Mail"}, 2),
            row(WIN, at(10), 600, {"app": "Code.exe", "title": "main.py"}, 3),
            row(WIN, at(10.1667), 600, {"app": "Code.exe", "title": "main.py"}, 4),
            row(WIN, at(23.8333), 1200, {"app": "chrome.exe", "title": "Late"}, 5),
            # afk: 300 s away, 6900 s at the desk
            row(AFK, at(9), 300, {"status": "afk"}, 6),
            row(AFK, at(9.0833), 6900, {"status": "not-afk"}, 7),
            # another bucket with an app name: only scope=all may see it
            row(WEB, at(9), 7200, {"app": "chrome.exe", "title": "web"}, 8),
            # a window event with no app at all: it must never become a row
            row(WIN, at(11), 60, {"title": "orphan"}, 9),
            # oversize data for the /events cap
            row(WIN, at(12), 30, {"app": "Big.exe", "title": "x" * 3000}, 10),
        ]
        cls.store.apply_events(rows)
        cls.password_hash = hash_password(PASSWORD)

    @classmethod
    def tearDownClass(cls):
        cls.store.close()
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def start(self, readers=None):
        self.admin = AdminAuth(self.password_hash)
        self.readers = readers if readers is not None else ReaderAuth({
            "full": digest("token-full"),
            "scoped": {"token_sha256": digest("token-scoped"), "buckets": [AFK]},
        })
        api = ReadApi(self.store, settings={})
        server = make_server(("127.0.0.1", 0), api, self.admin, self.readers)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()

        def stop():
            server.shutdown()
            server.server_close()
            thread.join(timeout=5)

        self.addCleanup(stop)
        return server

    def call(self, server, path, *, method="GET", cookie=None, token=None):
        headers = {}
        if cookie:
            headers["Cookie"] = cookie
        if token:
            headers["Authorization"] = "Bearer " + token
        connection = http.client.HTTPConnection("127.0.0.1", server.server_address[1],
                                                timeout=30)
        try:
            connection.request(method, path, headers=headers)
            reply = connection.getresponse()
            body = reply.read()
            return (reply.status,
                    {key.lower(): value for key, value in reply.getheaders()}, body)
        finally:
            connection.close()

    def login(self, server):
        connection = http.client.HTTPConnection("127.0.0.1", server.server_address[1],
                                                timeout=10)
        try:
            payload = json.dumps({"username": "admin", "password": PASSWORD}).encode()
            connection.request("POST", "/api/0/auth/login", body=payload,
                               headers={"Content-Type": "application/json"})
            reply = connection.getresponse()
            reply.read()
            return reply.getheader("Set-Cookie").split(";")[0]
        finally:
            connection.close()

    def get(self, server, path, cookie, **kwargs):
        status, headers, body = self.call(server, path, cookie=cookie, **kwargs)
        self.assertEqual(status, 200, body[:400])
        return json.loads(body)


class MetaTests(Case):
    def test_meta_has_the_contract_fields(self):
        server = self.start()
        meta = self.get(server, "/api/1/meta", self.login(server))
        self.assertEqual(meta["version"], "r5.0")
        self.assertEqual(meta["hosts"], ["pc-1"])
        self.assertEqual(meta["range"]["first_ns"],
                         min(bucket["first_ns"] for bucket in meta["buckets"]))
        self.assertEqual(meta["range"]["last_ns"],
                         max(bucket["last_ns"] for bucket in meta["buckets"]))
        self.assertEqual(set(meta["buckets"][0]),
                         {"id", "type", "hostname", "events", "first_ns", "last_ns"})
        self.assertEqual(meta["buckets"][0]["type"], "currentwindow")
        self.assertEqual(meta["buckets"][0]["events"], 7)

    def test_meta_buckets_are_newest_first(self):
        server = self.start()
        meta = self.get(server, "/api/1/meta", self.login(server))
        lasts = [bucket["last_ns"] for bucket in meta["buckets"]]
        self.assertEqual(lasts, sorted(lasts, reverse=True))
        # The window bucket ends latest (12:00:30), so it sorts first.
        self.assertEqual(meta["buckets"][0]["id"], WIN)

    def test_meta_always_carries_categories(self):
        server = self.start()
        meta = self.get(server, "/api/1/meta", self.login(server))
        self.assertIn("kinds", meta["categories"])
        self.assertIn("apps", meta["categories"])
        self.assertEqual(meta["categories"]["apps"]["chrome.exe"], "browsing")

    def test_meta_refuses_a_query_string(self):
        server = self.start()
        status, _headers, body = self.call(server, "/api/1/meta?x=1",
                                           cookie=self.login(server))
        self.assertEqual(status, 400, body)


class ReportTests(Case):
    def setUp(self):
        self.server = self.start()
        self.cookie = self.login(self.server)

    def report(self, **params):
        return self.get(self.server, "/api/1/report" + day_query(**params), self.cookie)

    def test_window_scope_sums_whole_durations(self):
        payload = self.report()
        self.assertEqual(payload["group"], "app")
        self.assertEqual(payload["scope"], "window")
        # The orphan (60 s, no app) is in the window but is not an app row, so it
        # is in neither the rows nor the total (§3: total is the filtered set).
        self.assertAlmostEqual(payload["total"]["duration_s"], 6030.0, places=3)
        self.assertEqual(payload["total"]["events"], 6)
        rows = {row["key"]: row for row in payload["rows"]}
        self.assertAlmostEqual(rows["chrome.exe"]["duration_s"], 4800.0, places=3)
        self.assertAlmostEqual(rows["Code.exe"]["duration_s"], 1200.0, places=3)
        self.assertAlmostEqual(rows["Big.exe"]["duration_s"], 30.0, places=3)
        self.assertNotIn("orphan", rows)
        self.assertEqual(rows["chrome.exe"]["category"], "browsing")

    def test_the_crossing_event_counts_in_full_in_the_day(self):
        payload = self.report()
        row = next(item for item in payload["rows"] if item["key"] == "chrome.exe")
        self.assertAlmostEqual(row["duration_s"], 4800.0, places=3)

    def test_share_is_of_the_group_total(self):
        payload = self.report()
        total = payload["total"]["duration_s"]
        for item in payload["rows"]:
            self.assertAlmostEqual(item["share"], item["duration_s"] / total, places=6)

    def test_all_scope_includes_every_bucket(self):
        payload = self.report(scope="all")
        self.assertAlmostEqual(payload["total"]["duration_s"], 13230.0, places=3)

    def test_a_single_bucket_scope(self):
        payload = self.report(scope=WEB)
        self.assertEqual([item["key"] for item in payload["rows"]], ["chrome.exe"])
        self.assertAlmostEqual(payload["rows"][0]["duration_s"], 7200.0, places=3)

    def test_an_afk_bucket_never_becomes_an_application(self):
        payload = self.report(scope=AFK)
        self.assertEqual(payload["rows"], [])
        self.assertEqual(payload["total"], {"duration_s": 0.0, "events": 0})

    def test_group_title_and_category_and_bucket_and_host(self):
        titles = self.report(group="title")
        self.assertEqual([item["key"] for item in titles["rows"]],
                         ["Docs", "Mail", "Late", "main.py", "orphan", "x" * 3000])
        categories = self.report(group="category")
        kinds = {item["key"]: item["duration_s"] for item in categories["rows"]}
        self.assertAlmostEqual(kinds["browsing"], 4800.0, places=3)
        self.assertAlmostEqual(kinds["development"], 1200.0, places=3)
        self.assertEqual(categories["rows"][0]["category"], "browsing")
        buckets = self.report(group="bucket")
        self.assertEqual([item["key"] for item in buckets["rows"]], [WIN])
        hosts = self.report(group="host")
        self.assertEqual(hosts["rows"][0]["key"], "pc-1")
        self.assertAlmostEqual(hosts["rows"][0]["duration_s"], 6090.0, places=3)

    def test_q_filters_the_group_key(self):
        payload = self.report(q="CODE")
        self.assertEqual([item["key"] for item in payload["rows"]], ["Code.exe"])
        self.assertAlmostEqual(payload["total"]["duration_s"], 1200.0, places=3)

    def test_sort_and_paging_and_truncated(self):
        asc = self.report(sort="duration_asc", limit=2)
        self.assertEqual([item["key"] for item in asc["rows"]], ["Big.exe", "Code.exe"])
        self.assertTrue(asc["truncated"])
        name = self.report(sort="name_asc")
        self.assertEqual([item["key"] for item in name["rows"]],
                         ["Big.exe", "chrome.exe", "Code.exe"])
        events = self.report(sort="events_desc")
        self.assertEqual(events["rows"][0]["key"], "chrome.exe")
        page = self.report(limit=1, offset=1)
        self.assertEqual(len(page["rows"]), 1)
        self.assertEqual(page["limit"], 1)
        self.assertEqual(page["offset"], 1)
        self.assertEqual(page["total"]["events"], 6)  # the page never moves the total

    def test_a_tie_breaks_on_key_ascending(self):
        # Docs and Mail both last 1800 s; the tie is decided by key.
        payload = self.report(group="title", sort="duration_desc")
        keys = [item["key"] for item in payload["rows"]]
        self.assertEqual(keys[:2], ["Docs", "Mail"])
        self.assertEqual(keys, sorted(
            keys, key=lambda key: (-{item["key"]: item["duration_s"]
                                     for item in payload["rows"]}[key], key)))

    def test_bucket_filter_narrows_the_scope(self):
        payload = self.report(bucket=WIN)
        # Default order is duration desc (ties on key asc), and the bucket filter
        # is applied in SQL before the aggregate, not after it.
        self.assertEqual([item["key"] for item in payload["rows"]],
                         ["chrome.exe", "Code.exe", "Big.exe"])
        self.assertAlmostEqual(payload["total"]["duration_s"], 6030.0, places=3)
        empty = self.report(scope=AFK, bucket=WIN)
        self.assertEqual(empty["rows"], [])

    def test_bad_parameters_are_400(self):
        for query in ("?group=nope", "?sort=nope", "?limit=0", "?limit=501",
                      "?limit=abc", "?offset=-1", "?start=yesterday", "?bogus=1",
                      "?group=app&group=title"):
            with self.subTest(query=query):
                status, _headers, body = self.call(self.server, "/api/1/report" + query,
                                                   cookie=self.cookie)
                self.assertEqual(status, 400, body)

    def test_an_unknown_bucket_is_404_and_a_foreign_one_is_403(self):
        status, _headers, _body = self.call(
            self.server, "/api/1/report" + day_query(scope="nope_pc-9"), cookie=self.cookie)
        self.assertEqual(status, 404)
        status, _headers, _body = self.call(
            self.server, "/api/1/report" + day_query(bucket="nope_pc-9"), cookie=self.cookie)
        self.assertEqual(status, 404)

    def test_a_reversed_window_is_400(self):
        from urllib.parse import urlencode
        query = "?" + urlencode({"start": at(24).isoformat(), "end": at(0).isoformat()})
        status, _headers, _body = self.call(self.server, "/api/1/report" + query,
                                           cookie=self.cookie)
        self.assertEqual(status, 400)


class TimeseriesTests(Case):
    def setUp(self):
        self.server = self.start()
        self.cookie = self.login(self.server)

    def series(self, **params):
        return self.get(self.server, "/api/1/timeseries" + day_query(**params),
                        self.cookie)

    def test_hourly_buckets_are_local_and_complete(self):
        payload = self.series(interval="hour", top=2)
        self.assertEqual(payload["interval"], "hour")
        self.assertEqual(len(payload["buckets"]), 24)
        self.assertEqual(payload["buckets"][0], "2026-11-20T00:00:00+08:00")
        self.assertEqual(payload["buckets"][9], "2026-11-20T09:00:00+08:00")
        chrome = next(item for item in payload["series"] if item["key"] == "chrome.exe")
        # Hour 9 holds two 1800 s chrome events; a crossing event is summed whole
        # into the interval it starts in (contract §1).
        self.assertAlmostEqual(chrome["values"][9], 3600.0, places=3)
        self.assertAlmostEqual(chrome["values"][23], 1200.0, places=3)
        self.assertAlmostEqual(sum(payload["total"]["values"]), 6030.0, places=3)

    def test_everything_past_top_goes_into_other(self):
        payload = self.series(interval="hour", top=1)
        self.assertEqual([item["key"] for item in payload["series"]], ["chrome.exe"])
        self.assertEqual(payload["other"]["key"], "other")
        self.assertAlmostEqual(sum(payload["other"]["values"]), 1230.0, places=3)
        for index, value in enumerate(payload["total"]["values"]):
            self.assertAlmostEqual(
                value, payload["series"][0]["values"][index]
                + payload["other"]["values"][index], places=6)

    def test_daily_and_weekly_intervals(self):
        day = self.series(interval="day")
        self.assertEqual(len(day["buckets"]), 1)
        self.assertEqual(day["buckets"][0], "2026-11-20T00:00:00+08:00")
        self.assertAlmostEqual(sum(day["total"]["values"]), 6030.0, places=3)
        week = self.series(interval="week")
        self.assertEqual(len(week["buckets"]), 1)
        self.assertTrue(week["buckets"][0].startswith("2026-11-16T00:00:00+08:00"))

    def test_a_utc_client_gets_utc_buckets(self):
        payload = self.series(interval="hour", tz_offset_min=0)
        self.assertEqual(payload["buckets"][0], "2026-11-19T16:00:00+00:00")
        chrome = next(item for item in payload["series"] if item["key"] == "chrome.exe")
        # 09:00 local (+08) is 01:00 UTC = slot 9; two 1800 s events live there.
        self.assertAlmostEqual(chrome["values"][9], 3600.0, places=3)

    def test_category_series_and_bad_parameters(self):
        payload = self.series(interval="hour", group="category")
        keys = [item["key"] for item in payload["series"]]
        self.assertIn("browsing", keys)
        for query in ("?interval=minute", "?group=host", "?top=0", "?top=13"):
            with self.subTest(query=query):
                status, _headers, _body = self.call(
                    self.server, "/api/1/timeseries" + day_query() + "&" + query[1:],
                    cookie=self.cookie)
                self.assertEqual(status, 400)


class SummaryTests(Case):
    def setUp(self):
        self.server = self.start()
        self.cookie = self.login(self.server)

    def test_summary_totals_and_estimates(self):
        payload = self.get(self.server, "/api/1/summary" + day_query(), self.cookie)
        totals = payload["totals"]
        self.assertAlmostEqual(totals["recorded_s"], 6090.0, places=3)
        self.assertAlmostEqual(totals["afk_s"], 300.0, places=3)
        self.assertAlmostEqual(totals["active_s"], 5790.0, places=3)
        self.assertEqual(totals["events"], 7)
        self.assertEqual(totals["apps"], 3)
        self.assertEqual(totals["titles"], 6)
        self.assertEqual(len(payload["hours"]), 24)
        self.assertEqual(payload["hours"][9]["duration_s"], 3600.0)
        self.assertEqual(payload["hours"][23]["duration_s"], 1200.0)
        self.assertEqual([item["date"] for item in payload["days"]], ["2026-11-20"])
        self.assertEqual(payload["hosts"], [{"host": "pc-1", "duration_s": 6090.0}])
        self.assertEqual(payload["range"]["start"], at(0).isoformat())

    def test_summary_top_lists_and_categories(self):
        payload = self.get(self.server, "/api/1/summary" + day_query(), self.cookie)
        self.assertEqual(payload["top_apps"][0]["key"], "chrome.exe")
        self.assertEqual(len(payload["top_apps"]), 3)
        self.assertEqual(payload["top_titles"][0]["key"], "Docs")
        kinds = {item["key"]: item["duration_s"] for item in payload["categories"]}
        self.assertAlmostEqual(kinds["browsing"], 4800.0, places=3)
        self.assertAlmostEqual(kinds["development"], 1200.0, places=3)
        self.assertAlmostEqual(sum(item["share"] for item in payload["categories"]),
                               1.0, places=6)

    def test_summary_host_filter(self):
        payload = self.get(self.server, "/api/1/summary" + day_query(host="pc-1"),
                           self.cookie)
        self.assertAlmostEqual(payload["totals"]["recorded_s"], 6090.0, places=3)
        other = self.get(self.server, "/api/1/summary" + day_query(host="pc-9"),
                         self.cookie)
        self.assertEqual(other["totals"]["recorded_s"], 0.0)
        self.assertEqual(other["hosts"], [])


class EventsTests(Case):
    def setUp(self):
        self.server = self.start()
        self.cookie = self.login(self.server)

    def test_events_are_window_scoped_newest_first(self):
        payload = self.get(self.server, "/api/1/events" + day_query(), self.cookie)
        starts = [item["start"] for item in payload["items"]]
        self.assertEqual(starts, sorted(starts, reverse=True))
        self.assertEqual(payload["limit"], 100)
        self.assertFalse(payload["truncated"])
        self.assertEqual(set(payload["items"][0]),
                         {"bucket", "event_id", "start", "end", "duration_s",
                          "app", "title", "data"})

    def test_events_q_sort_and_paging(self):
        payload = self.get(self.server, "/api/1/events" + day_query(q="CODE"),
                           self.cookie)
        self.assertEqual(len(payload["items"]), 2)
        self.assertEqual(payload["items"][0]["app"], "Code.exe")
        asc = self.get(self.server, "/api/1/events" + day_query(sort="start_asc", limit=2),
                       self.cookie)
        self.assertEqual(len(asc["items"]), 2)
        self.assertTrue(asc["truncated"])
        self.assertLess(asc["items"][0]["start"], asc["items"][1]["start"])

    def test_oversize_data_is_omitted(self):
        payload = self.get(self.server, "/api/1/events" + day_query(q="Big.exe"),
                           self.cookie)
        self.assertEqual(len(payload["items"]), 1)
        self.assertTrue(payload["items"][0]["data_omitted"])
        self.assertEqual(payload["items"][0]["data"], {})

    def test_events_cap_is_400(self):
        status, _headers, _body = self.call(self.server, "/api/1/events?limit=501",
                                           cookie=self.cookie)
        self.assertEqual(status, 400)


class CsvTests(Case):
    def setUp(self):
        self.server = self.start()
        self.cookie = self.login(self.server)

    def test_csv_columns_quoting_and_disposition(self):
        status, headers, body = self.call(
            self.server, "/api/1/export.csv" + day_query(), cookie=self.cookie)
        self.assertEqual(status, 200)
        self.assertTrue(headers["content-type"].startswith("text/csv"))
        self.assertIn("attachment; filename=\"report-app-2026-11-20_2026-11-20.csv\"",
                      headers["content-disposition"])
        self.assertIn(b"\r\n", body)
        text = body.decode("utf-8")
        lines = text.split("\r\n")
        self.assertEqual(lines[0], "key,duration_s,events,share,category")
        self.assertTrue(text.endswith("\r\n"))
        self.assertEqual([line.split(",")[0] for line in lines[1:] if line],
                         ["chrome.exe", "Code.exe", "Big.exe"])

    def test_csv_totals_equal_the_table_total(self):
        payload = self.get(self.server, "/api/1/report" + day_query(), self.cookie)
        status, _headers, body = self.call(
            self.server, "/api/1/export.csv" + day_query(), cookie=self.cookie)
        self.assertEqual(status, 200)
        total = sum(float(line.split(",")[1]) for line in
                    body.decode("utf-8").split("\r\n")[1:] if line)
        self.assertAlmostEqual(total, payload["total"]["duration_s"], places=2)

    def test_csv_streams_every_row_of_a_long_ranking(self):
        status, _headers, body = self.call(
            self.server, "/api/1/export.csv" + day_query(group="title"),
            cookie=self.cookie)
        self.assertEqual(status, 200)
        self.assertEqual(len([line for line in body.decode().split("\r\n")[1:] if line]),
                         6)


class AuthTests(Case):
    def test_anonymous_is_401(self):
        server = self.start()
        for path in ("/api/1/meta", "/api/1/report", "/api/1/export.csv"):
            with self.subTest(path=path):
                status, headers, _body = self.call(server, path)
                self.assertEqual(status, 401)
                self.assertEqual(headers["www-authenticate"], "Bearer")

    def test_a_full_reader_token_reads_everything(self):
        server = self.start()
        meta = self.get(server, "/api/1/meta", None, token="token-full")
        self.assertEqual(len(meta["buckets"]), 3)
        status, _headers, body = self.call(server, "/api/1/export.csv" + day_query(),
                                           token="token-full")
        self.assertEqual(status, 200, body[:200])

    def test_a_scoped_reader_only_sees_its_bucket(self):
        server = self.start()
        meta = self.get(server, "/api/1/meta", None, token="token-scoped")
        self.assertEqual([bucket["id"] for bucket in meta["buckets"]], [AFK])
        status, _headers, _body = self.call(server, "/api/1/report" + day_query(scope=WIN),
                                            token="token-scoped")
        self.assertEqual(status, 403)
        status, _headers, _body = self.call(
            server, "/api/1/report" + day_query(bucket=WIN), token="token-scoped")
        self.assertEqual(status, 403)

    def test_a_scoped_reader_gets_a_narrowed_all_scope(self):
        server = self.start()
        payload = self.get(server, "/api/1/report" + day_query(scope="all"),
                           None, token="token-scoped")
        self.assertEqual(payload["rows"], [])

    def test_writes_are_405_and_unknown_v1_paths_are_403(self):
        server = self.start()
        cookie = self.login(server)
        status, headers, _body = self.call(server, "/api/1/report", method="POST",
                                           cookie=cookie)
        self.assertEqual(status, 405)
        self.assertIn("GET", headers["allow"])
        status, _headers, _body = self.call(server, "/api/1/buckets", cookie=cookie)
        self.assertEqual(status, 403)


class ClassificationTests(unittest.TestCase):
    def test_the_built_in_mapping_covers_the_named_apps(self):
        from aw_cloud_sync.http_api import DEFAULT_CATEGORIES, load_categories

        apps = DEFAULT_CATEGORIES["apps"]
        for app in ("chrome.exe", "Code.exe", "WeChat.exe".lower(), "wxwork.exe",
                    "telegram.exe", "explorer.exe", "WindowsTerminal.exe".lower()):
            self.assertIn(app, apps)
        self.assertEqual(load_categories(None)["apps"]["chrome.exe"], "browsing")
        for kind in set(apps.values()):
            self.assertIn(kind, DEFAULT_CATEGORIES["kinds"])

    def test_a_configured_file_replaces_the_defaults(self):
        from aw_cloud_sync.http_api import load_categories

        tmp = tempfile.mkdtemp(prefix="awcs-cat-")
        self.addCleanup(shutil.rmtree, tmp, True)
        path = os.path.join(tmp, "categories.json")
        with open(path, "w", encoding="utf-8") as handle:
            json.dump({"kinds": {"focus": "productive"},
                       "apps": {"chrome.exe": "focus"}}, handle)
        loaded = load_categories(path)
        self.assertEqual(loaded["apps"], {"chrome.exe": "focus"})
        self.assertEqual(loaded["kinds"], {"focus": "productive"})
        missing = load_categories(os.path.join(tmp, "nope.json"))
        self.assertIn("chrome.exe", missing["apps"])

    def test_categories_path_reaches_the_api_and_falls_back(self):
        from aw_cloud_sync.http_api import ReadApi

        tmp = tempfile.mkdtemp(prefix="awcs-cat2-")
        self.addCleanup(shutil.rmtree, tmp, True)
        store = DuckStore(os.path.join(tmp, "cat.duckdb"))
        self.addCleanup(store.close)
        path = os.path.join(tmp, "categories.json")
        with open(path, "w", encoding="utf-8") as handle:
            json.dump({"kinds": {"focus": "productive"},
                       "apps": {"chrome.exe": "focus"}}, handle)
        configured = ReadApi(store, categories_path=path)
        self.assertEqual(configured.categories["apps"], {"chrome.exe": "focus"})
        # A path that cannot be read is a deployment mistake, not a crash: the
        # built-in mapping is what a caller still gets.
        fallen_back = ReadApi(store, categories_path=os.path.join(tmp, "nope.json"))
        self.assertIn("chrome.exe", fallen_back.categories["apps"])
        self.assertIn("kinds", fallen_back.categories)


if __name__ == "__main__":
    unittest.main()
