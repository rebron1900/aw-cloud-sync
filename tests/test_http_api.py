"""r5.0 read API over HTTP: auth, shapes, scoping, refusal and audit.

Every test drives a real ``ThreadingHTTPServer`` on a loopback port and a real
:class:`DuckStore`, because the properties worth asserting here — a session
cookie that survives a request, ``Content-Length`` on a HEAD, one audit line per
request, an export that closes its own body — only exist on the wire.

The store is built once per class and never written afterwards; each test gets
its own ``AdminAuth`` so a lockout in one test cannot leak into the next.
"""
import hashlib
import json
import logging
import os
import shutil
import tempfile
import threading
import time
import unittest
from typing import NamedTuple

import pytest

pytest.importorskip("duckdb", reason="duckdb is an optional dependency of the store")

from aw_cloud_sync.auth import (
    AdminAuth, LockoutFile, ReaderAuth, ReaderScope, hash_password, iso_from_ns,
)
from aw_cloud_sync.duckstore import DuckStore
from aw_cloud_sync.ledger import Ledger
from aw_cloud_sync.http_api import (
    AUDIT, MAX_EVENTS, TOP_MAX, ApiConfig, ReadApi, Refused,
    aw_event, default_lockout_path, event_json, load_config,
    lockout_path_from_config, main, make_server, reset_request, route_for, _window,
)

import http.client
from urllib.parse import quote

BASE = 1_700_000_000  # 2023-11-14T22:13:20Z
B1 = "aw-watcher-window_pc-1"
B2 = "aw-watcher-afk_pc-1"
B3 = "aw-watcher-web_pc-1"      # metadata only, no events
PASSWORD = "correct horse battery staple"

META1 = {"type": "currentwindow", "client": "aw-watcher-window", "hostname": "pc-1"}
META2 = {"type": "afk", "client": "aw-watcher-afk", "hostname": "pc-1"}
META3 = {"type": "web.tab.current", "client": "aw-watcher-web", "hostname": "pc-1"}


def digest(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def at(offset_seconds: float) -> str:
    return iso_from_ns(int(BASE * 1_000_000_000 + offset_seconds * 1_000_000_000))


def event_row(bucket: str, index: int, *, bucket_meta=None, duration=30.0) -> dict:
    return {
        "device": "pc-1", "epoch": "gen-1", "bucket": bucket,
        "event_id": index, "revision": 1,
        "payload": {"timestamp": at(index * 60), "duration": duration,
                    "data": {"app": f"app-{index}", "title": f"title-{index}"}},
    }


class Reply(NamedTuple):
    status: int
    headers: dict
    body: bytes

    @property
    def json(self):
        return json.loads(self.body) if self.body else None


class ServerCase(unittest.TestCase):
    """A store with three buckets, twelve events on B1 and five on B2."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="awcs-api-")
        cls.store = DuckStore(os.path.join(cls.tmp, "api.duckdb"))
        cls.store.apply_buckets([
            {"device": "pc-1", "epoch": "gen-1", "bucket": B1, "metadata": META1},
            {"device": "pc-1", "epoch": "gen-1", "bucket": B2, "metadata": META2},
            {"device": "pc-1", "epoch": "gen-1", "bucket": B3, "metadata": META3},
        ])
        rows = [event_row(B1, i) for i in range(12)]
        rows += [event_row(B2, i) for i in range(5)]
        cls.store.apply_events(rows)
        cls.password_hash = hash_password(PASSWORD)

    @classmethod
    def tearDownClass(cls):
        cls.store.close()
        shutil.rmtree(cls.tmp, ignore_errors=True)

    # -- server ------------------------------------------------------------
    def start(self, *, readers=None, admin=None, max_events=MAX_EVENTS,
              export_rate=None, read_concurrency=8, default_events=None,
              settings=None, store=None, static_root=None):
        self.readers = readers if readers is not None else ReaderAuth(self.reader_spec())
        self.admin = admin or AdminAuth(self.password_hash)
        kwargs = {"export_rate": export_rate} if export_rate else {}
        if static_root is not None:
            kwargs["static_root"] = static_root
        api = ReadApi(self.store if store is None else store,
                      settings=settings if settings is not None
                      else {"theme": "dark", "startOfDay": "04:00"},
                      max_events=max_events,
                      default_events=default_events or min(1000, max_events))
        self.api = api
        server = make_server(("127.0.0.1", 0), api, self.admin, self.readers,
                             read_concurrency=read_concurrency, **kwargs)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()

        def stop():
            server.shutdown()
            server.server_close()
            thread.join(timeout=5)

        self.addCleanup(stop)
        return server

    @staticmethod
    def reader_spec():
        return {
            "full": digest("token-full"),
            "scoped": {"token_sha256": digest("token-scoped"), "buckets": [B2]},
            "floored": {"token_sha256": digest("token-floored"),
                        "since_ns": int(BASE * 1_000_000_000) + 180 * 1_000_000_000},
        }

    # -- requests ----------------------------------------------------------
    def call(self, server, path, *, method="GET", token=None, cookie=None, csrf=None,
             body=None, headers=None):
        hdrs = dict(headers or {})
        if token:
            hdrs["Authorization"] = "Bearer " + token
        if cookie:
            hdrs["Cookie"] = cookie
        if csrf:
            hdrs["X-CSRF-Token"] = csrf
        payload = None
        if body is not None:
            payload = json.dumps(body).encode("utf-8")
            hdrs.setdefault("Content-Type", "application/json")
        connection = http.client.HTTPConnection("127.0.0.1", server.server_address[1],
                                                timeout=20)
        try:
            connection.request(method, path, body=payload, headers=hdrs)
            response = connection.getresponse()
            data = response.read()
            return Reply(response.status,
                         {key.lower(): value for key, value in response.getheaders()}, data)
        finally:
            connection.close()

    def login(self, server, password=PASSWORD):
        reply = self.call(server, "/api/0/auth/login", method="POST",
                          body={"username": "admin", "password": password})
        self.assertEqual(reply.status, 200, reply.body)
        cookie = reply.headers["set-cookie"].split(";")[0]
        return cookie, reply.json["csrf_token"]

    def get(self, server, path, **kwargs):
        return self.call(server, path, **kwargs)


# --------------------------------------------------------------------------
# authentication over the wire
# --------------------------------------------------------------------------


class AuthFlowTests(ServerCase):
    def test_an_anonymous_read_learns_only_401(self):
        server = self.start()
        reply = self.get(server, "/api/0/buckets")
        self.assertEqual(reply.status, 401)
        self.assertEqual(reply.json, {"error": "unauthorized"})
        self.assertEqual(reply.headers["www-authenticate"], "Bearer")

    def test_login_returns_a_session_cookie_and_a_csrf_token(self):
        server = self.start()
        reply = self.call(server, "/api/0/auth/login", method="POST",
                          body={"username": "admin", "password": PASSWORD})
        self.assertEqual(reply.status, 200)
        self.assertTrue(reply.json["authenticated"])
        self.assertEqual(reply.json["user"], "admin")
        self.assertGreaterEqual(len(reply.json["csrf_token"]), 16)
        cookie = reply.headers["set-cookie"]
        self.assertIn("awcs_session=", cookie)
        self.assertIn("HttpOnly", cookie)
        self.assertIn("SameSite=Lax", cookie)
        self.assertIn("Max-Age=604800", cookie)
        self.assertEqual(reply.json["expires_in"], 604800)

    def test_a_wrong_password_is_401(self):
        server = self.start()
        reply = self.call(server, "/api/0/auth/login", method="POST",
                          body={"username": "admin", "password": "wrong password"})
        self.assertEqual(reply.status, 401)
        self.assertEqual(reply.json, {"error": "invalid credentials"})
        self.assertNotIn("set-cookie", reply.headers)

    def test_five_failures_lock_the_account_for_fifteen_minutes(self):
        server = self.start()
        for _ in range(4):
            self.assertEqual(self.call(server, "/api/0/auth/login", method="POST",
                                       body={"password": "wrong password"}).status, 401)
        locked = self.call(server, "/api/0/auth/login", method="POST",
                           body={"password": "wrong password"})
        self.assertEqual(locked.status, 423)
        self.assertEqual(locked.headers["retry-after"], "900")
        # The correct password does not shortcut the lock.
        still = self.call(server, "/api/0/auth/login", method="POST",
                          body={"password": PASSWORD})
        self.assertEqual(still.status, 423)
        self.assertNotIn("set-cookie", still.headers)

    def test_login_rejects_an_unexpected_field(self):
        server = self.start()
        reply = self.call(server, "/api/0/auth/login", method="POST",
                          body={"password": PASSWORD, "remember": True})
        self.assertEqual(reply.status, 400)

    def test_login_requires_a_json_object(self):
        server = self.start()
        self.assertEqual(self.call(server, "/api/0/auth/login", method="POST",
                                   body=[1, 2, 3]).status, 400)
        self.assertEqual(self.call(server, "/api/0/auth/login", method="POST").status, 400)
    def test_a_get_on_login_is_refused(self):
        server = self.start()
        self.assertEqual(self.get(server, "/api/0/auth/login").status, 403)

    def test_the_session_route_reports_the_csrf_token(self):
        server = self.start()
        cookie, csrf = self.login(server)
        reply = self.get(server, "/api/0/auth/session", cookie=cookie)
        self.assertEqual(reply.status, 200)
        self.assertEqual(reply.json["user"], "admin")
        self.assertEqual(reply.json["csrf_token"], csrf)
        self.assertLessEqual(reply.json["expires_in"], 604800)

    def test_logout_needs_the_csrf_token(self):
        server = self.start()
        cookie, csrf = self.login(server)
        self.assertEqual(self.call(server, "/api/0/auth/logout", method="POST",
                                   cookie=cookie).status, 403)
        self.assertEqual(self.call(server, "/api/0/auth/logout", method="POST",
                                   cookie=cookie, csrf="x" * 32).status, 403)
        self.assertEqual(self.get(server, "/api/0/buckets", cookie=cookie).status, 200)

    def test_logout_with_the_csrf_token_ends_the_session(self):
        server = self.start()
        cookie, csrf = self.login(server)
        reply = self.call(server, "/api/0/auth/logout", method="POST",
                          cookie=cookie, csrf=csrf)
        self.assertEqual(reply.status, 200)
        self.assertIn("Max-Age=0", reply.headers["set-cookie"])
        self.assertEqual(self.get(server, "/api/0/buckets", cookie=cookie).status, 401)

    def test_a_reader_token_cannot_log_out(self):
        server = self.start()
        # A reader token is a credential without a session: no cookie to clear.
        self.assertEqual(self.call(server, "/api/0/auth/logout", method="POST",
                                   token="token-full").status, 403)

    def test_a_forged_cookie_is_not_a_session(self):
        server = self.start()
        reply = self.get(server, "/api/0/buckets", cookie="awcs_session=forged")
        self.assertEqual(reply.status, 401)


# --------------------------------------------------------------------------
# read shapes
# --------------------------------------------------------------------------


class ReadTests(ServerCase):
    def setUp(self):
        self.server = self.start()
        self.cookie, self.csrf = self.login(self.server)

    def test_info(self):
        reply = self.get(self.server, "/api/0/info", cookie=self.cookie)
        self.assertEqual(reply.status, 200)
        self.assertEqual(set(reply.json), {"hostname", "version", "device_id", "testing"})
        self.assertEqual(reply.json["device_id"], "gen-1")
        self.assertFalse(reply.json["testing"])

    def test_settings_is_the_configured_mapping(self):
        reply = self.get(self.server, "/api/0/settings", cookie=self.cookie)
        self.assertEqual(reply.status, 200)
        self.assertEqual(reply.json["theme"], "dark")

    def test_settings_carry_the_category_classes_aw_webui_reads(self):
        # The served bundle reads settings["classes"] as
        # [{name: [...], rule: {type, regex, ignore_case}, data: {...}}] and
        # compiles rule.regex with the ignore_case flag.
        reply = self.get(self.server, "/api/0/settings", cookie=self.cookie)
        classes = reply.json["classes"]
        self.assertTrue(classes)
        by_name = {tuple(item["name"]): item for item in classes}
        browsing = by_name[("browsing",)]
        self.assertEqual(browsing["rule"]["type"], "regex")
        self.assertTrue(browsing["rule"]["ignore_case"])
        self.assertTrue(browsing["data"]["color"].startswith("#"))
        import re as _re
        pattern = _re.compile(browsing["rule"]["regex"], _re.IGNORECASE)
        self.assertTrue(pattern.search("Chrome.exe"))
        self.assertFalse(pattern.search("not-a-browser.exe"))
        development = by_name[("development",)]
        dev = _re.compile(development["rule"]["regex"], _re.IGNORECASE)
        self.assertTrue(dev.search("Code.exe"))
        self.assertFalse(dev.search("vscode-helper.exe"))  # anchored on the name
        # The [name, rule] pairs the AWQL ``categorize`` function takes.
        self.assertEqual(reply.json["categories"][0][0],
                         classes[0]["name"])
        self.assertEqual(self.get(self.server, "/api/0/settings/classes",
                                  cookie=self.cookie).json, classes)

    def test_a_configured_classes_key_wins(self):
        server = self.start(settings={"theme": "dark", "classes": [
            {"name": ["custom"], "rule": {"type": "none"}}]})
        cookie, _csrf = self.login(server)
        reply = self.get(server, "/api/0/settings", cookie=cookie)
        self.assertEqual(reply.json["classes"][0]["name"], ["custom"])

    def test_one_setting_and_an_unknown_one(self):
        self.assertEqual(self.get(self.server, "/api/0/settings/theme",
                                  cookie=self.cookie).json, "dark")
        self.assertEqual(self.get(self.server, "/api/0/settings/nope",
                                  cookie=self.cookie).status, 404)

    def test_the_bucket_list_is_a_mapping_of_documents(self):
        reply = self.get(self.server, "/api/0/buckets", cookie=self.cookie)
        self.assertEqual(reply.status, 200)
        self.assertEqual(set(reply.json), {B1, B2, B3})
        doc = reply.json[B1]
        self.assertEqual(doc["id"], B1)
        self.assertEqual(doc["type"], "currentwindow")
        self.assertEqual(doc["hostname"], "pc-1")
        self.assertIsInstance(doc["data"], dict)
        self.assertTrue(doc["created"].startswith("20"))

    def test_every_bucket_carries_last_updated_for_the_real_client(self):
        """aw-webui decides "this bucket has no events" from ``last_updated`` alone.

        Without the field ``Buckets.vue`` renders "no events" under every bucket
        and cannot sort hosts by recency, even when the events are all there.
        """
        reply = self.get(self.server, "/api/0/buckets", cookie=self.cookie)
        self.assertEqual(reply.status, 200)
        for bucket, doc in reply.json.items():
            with self.subTest(bucket=bucket):
                self.assertTrue(doc["last_updated"].startswith("20"))
                self.assertEqual(doc["last_updated"], doc["created"])
        one = self.get(self.server, f"/api/0/buckets/{B3}", cookie=self.cookie)
        self.assertEqual(one.status, 200)
        self.assertEqual(one.json["last_updated"], one.json["created"])

    def test_a_trailing_slash_routes_the_same_way_the_real_client_asks(self):
        """aw-client asks for "/0/buckets/" and "/0/query/"; bare paths must work too."""
        for path in ("/api/0/buckets/", "/api/0/info/"):
            with self.subTest(path=path):
                self.assertEqual(self.get(self.server, path, cookie=self.cookie).status, 200)
        self.assertEqual(
            self.get(self.server, f"/api/0/buckets/{B1}/events/",
                     cookie=self.cookie).status, 200)

    def test_one_bucket_and_an_unknown_one(self):
        reply = self.get(self.server, f"/api/0/buckets/{B2}", cookie=self.cookie)
        self.assertEqual(reply.status, 200)
        self.assertEqual(reply.json["type"], "afk")
        self.assertEqual(self.get(self.server, "/api/0/buckets/nope_pc-1",
                                  cookie=self.cookie).status, 404)

    def test_events_are_aw_shaped_and_ordered(self):
        reply = self.get(self.server, f"/api/0/buckets/{B1}/events", cookie=self.cookie)
        self.assertEqual(reply.status, 200)
        rows = reply.json
        self.assertEqual(len(rows), 12)
        self.assertEqual(set(rows[0]), {"id", "timestamp", "duration", "data"})
        self.assertEqual([row["id"] for row in rows], list(range(12)))
        self.assertEqual(rows[0]["timestamp"], at(0))
        self.assertEqual(rows[0]["duration"], 30.0)
        self.assertEqual(rows[0]["data"]["app"], "app-0")

    def test_the_default_limit_is_reported(self):
        reply = self.get(self.server, f"/api/0/buckets/{B1}/events", cookie=self.cookie)
        self.assertEqual(reply.headers["x-aw-limit"], "1000")
        self.assertEqual(reply.headers["x-aw-returned"], "12")
        self.assertEqual(reply.headers["x-aw-truncated"], "false")

    def test_a_short_limit_truncates_and_says_so(self):
        reply = self.get(self.server, f"/api/0/buckets/{B1}/events?limit=5",
                         cookie=self.cookie)
        self.assertEqual(len(reply.json), 5)
        self.assertEqual(reply.headers["x-aw-limit"], "5")
        self.assertEqual(reply.headers["x-aw-truncated"], "true")

    def test_a_limit_over_the_maximum_is_capped_not_ignored(self):
        server = self.start(max_events=5)
        reply = self.get(server, f"/api/0/buckets/{B1}/events?limit=999",
                         cookie=self.login(server)[0])
        self.assertEqual(len(reply.json), 5)
        self.assertEqual(reply.headers["x-aw-limit"], "5")
        self.assertEqual(reply.headers["x-aw-truncated"], "true")

    def test_minus_one_means_the_whole_window(self):
        reply = self.get(self.server, f"/api/0/buckets/{B1}/events?limit=-1",
                         cookie=self.cookie)
        self.assertEqual(len(reply.json), 12)
        self.assertEqual(reply.headers["x-aw-truncated"], "false")

    def test_the_window_is_an_overlap_test(self):
        # Half-open on the end: an event that starts exactly at ``end`` is out.
        reply = self.get(self.server, f"/api/0/buckets/{B1}/events"
                                      f"?start={at(120)}&end={at(300)}", cookie=self.cookie)
        self.assertEqual([row["id"] for row in reply.json], [2, 3, 4])

    def test_an_event_running_into_the_window_belongs_to_it(self):
        # Event 1 runs 60..90 and event 2 runs 120..150; a window of 61..122
        # contains neither start, and both events overlap it.
        reply = self.get(self.server, f"/api/0/buckets/{B1}/events"
                                      f"?start={at(61)}&end={at(122)}", cookie=self.cookie)
        self.assertEqual([row["id"] for row in reply.json], [1, 2])

    def test_a_bucket_without_events_answers_an_empty_list(self):
        reply = self.get(self.server, f"/api/0/buckets/{B3}/events", cookie=self.cookie)
        self.assertEqual(reply.status, 200)
        self.assertEqual(reply.json, [])
        self.assertEqual(reply.headers["x-aw-truncated"], "false")

    def test_the_count_route(self):
        reply = self.get(self.server, f"/api/0/buckets/{B1}/events/count",
                         cookie=self.cookie)
        self.assertEqual(reply.status, 200)
        self.assertEqual(reply.json, 12)
        windowed = self.get(self.server, f"/api/0/buckets/{B1}/events/count"
                                         f"?start={at(120)}&end={at(300)}", cookie=self.cookie)
        self.assertEqual(windowed.json, 3)

    def test_bad_windows_are_400(self):
        cases = [
            "?start=yesterday",
            f"?start={at(300)}&end={at(120)}",
            "?limit=0",
            "?limit=abc",
            "?limit=1&limit=2",
            "?offset=5",
            "?start=",
            "?limit=-2",
        ]
        for suffix in cases:
            with self.subTest(suffix=suffix):
                reply = self.get(self.server, f"/api/0/buckets/{B1}/events{suffix}",
                                 cookie=self.cookie)
                self.assertEqual(reply.status, 400, reply.body)

    def test_a_query_string_on_a_route_that_takes_none_is_400(self):        self.assertEqual(self.get(self.server, "/api/0/buckets?x=1",
                                  cookie=self.cookie).status, 400)

    def test_export_of_one_bucket(self):
        reply = self.get(self.server, f"/api/0/buckets/{B1}/export", cookie=self.cookie)
        self.assertEqual(reply.status, 200)
        doc = reply.json["buckets"][B1]
        self.assertEqual(doc["type"], "currentwindow")
        self.assertEqual(len(doc["events"]), 12)
        first = doc["events"][0]
        self.assertEqual(set(first), {"id", "timestamp", "duration", "data"})
        self.assertEqual(first["id"], 0)
        self.assertEqual(first["timestamp"], at(0))
        self.assertEqual(first["data"]["app"], "app-0")

    def test_the_exported_event_text_is_the_same_document(self):
        """The export splices ``id`` into the stored payload; prove it parses equal."""
        row = {"event_id": 7, "start_ns": BASE * 1_000_000_000,
               "end_ns": (BASE + 30) * 1_000_000_000,
               "payload": json.dumps({"timestamp": at(0), "duration": 30.0,
                                      "data": {"app": "x"}})}
        self.assertEqual(json.loads(event_json(row)), aw_event(row))
        empty = dict(row, event_id=1, payload="{}")
        self.assertEqual(json.loads(event_json(empty)), {"id": 1})
        broken = dict(row, event_id="abc", payload="not json")
        self.assertEqual(json.loads(event_json(broken))["id"], "abc")

    def test_export_of_everything(self):
        reply = self.get(self.server, "/api/0/export", cookie=self.cookie)
        self.assertEqual(reply.status, 200)
        buckets = reply.json["buckets"]
        self.assertEqual(set(buckets), {B1, B2, B3})
        self.assertEqual(len(buckets[B1]["events"]), 12)
        self.assertEqual(buckets[B3]["events"], [])

    def test_head_has_the_length_but_no_body(self):
        reply = self.call(self.server, "/api/0/buckets", method="HEAD", cookie=self.cookie)
        self.assertEqual(reply.status, 200)
        self.assertEqual(reply.body, b"")
        self.assertGreater(int(reply.headers["content-length"]), 2)

    def test_query_is_a_real_awql_surface_now(self):
        # r5.0 §8 replaced the 501 with the engine. A program without RETURN is
        # still refused, and the engine's own type/message is what comes back.
        reply = self.call(self.server, "/api/0/query/", method="POST",
                          cookie=self.cookie,
                          body={"query": ["RETURN = nope;"],
                                "timeperiods": [f"{at(0)}/{at(3600)}"]})
        self.assertEqual(reply.status, 400, reply.body)
        self.assertEqual(reply.json["type"], "QueryInterpretException")
        self.assertIn("nope", reply.json["message"])

    def test_a_trailing_slash_on_query_is_the_same_route(self):
        # Both spellings reach the same handler, so an empty body is the same 400.
        reply = self.call(self.server, "/api/0/query", method="POST",
                          cookie=self.cookie, body={})
        self.assertEqual(reply.status, 400)

    def test_query_runs_a_program_over_the_projection(self):
        pytest.importorskip("aw_core", reason="aw-core ships the AWQL engine")
        reply = self.call(self.server, "/api/0/query/", method="POST",
                          cookie=self.cookie,
                          body={"query": [f'events = query_bucket("{B1}");',
                                          'events = merge_events_by_keys(events, ["app"]);',
                                          "RETURN = events;"],
                                "timeperiods": [f"{at(0)}/{at(3600)}"]})
        self.assertEqual(reply.status, 200, reply.body)
        result = reply.json
        self.assertEqual(len(result), 1)
        self.assertTrue(result[0])
        self.assertEqual(set(result[0][0]), {"timestamp", "duration", "data"})
        self.assertEqual({item["data"]["app"] for item in result[0]},
                         {f"app-{index}" for index in range(12)})

    def test_encoded_and_traversing_paths_are_refused(self):
        for path in ("/api/0/buckets/../export", "/api/0/buckets/%2e%2e/export",
                     "/api/0/buckets/a%2fb/events", "/api/0/buckets/../settings",
                     "/api/0//buckets"):
            with self.subTest(path=path):
                self.assertEqual(self.get(self.server, path, cookie=self.cookie).status, 403)

    def test_an_unknown_api_path_is_403_not_404(self):
        self.assertEqual(self.get(self.server, "/api/0/unknown", cookie=self.cookie).status, 403)
        self.assertEqual(self.get(self.server, "/api/1/buckets", cookie=self.cookie).status, 403)


# --------------------------------------------------------------------------
# writes
# --------------------------------------------------------------------------


class WriteBlockTests(ServerCase):
    def setUp(self):
        self.server = self.start()
        self.cookie, self.csrf = self.login(self.server)

    def test_every_write_method_is_403_for_a_session(self):
        for method in ("POST", "PUT", "DELETE", "PATCH"):
            for path in ("/api/0/buckets", f"/api/0/buckets/{B1}/events",
                         "/api/0/settings/theme", "/api/0/info"):
                with self.subTest(method=method, path=path):
                    reply = self.call(self.server, path, method=method,
                                      cookie=self.cookie, csrf=self.csrf, body={})
                    self.assertEqual(reply.status, 403)
                    self.assertEqual(reply.json, {"error": "write methods are disabled"})

    def test_every_write_method_is_403_for_a_reader_token(self):
        for method in ("POST", "PUT", "DELETE", "PATCH"):
            with self.subTest(method=method):
                reply = self.call(self.server, f"/api/0/buckets/{B1}/events",
                                  method=method, token="token-full", body={})
                self.assertEqual(reply.status, 403)

    def test_a_write_is_refused_without_credentials_too(self):
        reply = self.call(self.server, "/api/0/buckets", method="POST", body={})
        self.assertEqual(reply.status, 403)

    def test_a_refused_write_still_answers_when_it_carries_a_body(self):
        # The refusal happens before the body is parsed, so the body is drained
        # first: closing on unread bytes would reset the connection and the
        # caller would never see its 403.
        reply = self.call(self.server, "/api/0/buckets", method="POST",
                          body={"note": "y" * 10_000},
                          cookie=self.cookie, csrf=self.csrf)
        self.assertEqual(reply.status, 403)
        self.assertEqual(reply.json, {"error": "write methods are disabled"})

    def test_a_refused_write_writes_exactly_one_audit_line(self):
        with self.assertLogs(AUDIT, level="INFO") as captured:
            reply = self.call(self.server, f"/api/0/buckets/{B1}/events",
                              method="PUT", cookie=self.cookie, body={"x": 1})
        self.assertEqual(reply.status, 403)
        lines = [record.getMessage() for record in captured.records]
        self.assertEqual(len(lines), 1, lines)
        line = lines[0]
        self.assertIn("method=PUT", line)
        self.assertIn(f"path=/api/0/buckets/{B1}/events", line)
        self.assertIn("status=403", line)
        self.assertIn("kind=write-blocked", line)
        self.assertIn("reader=admin", line)

    def test_an_anonymous_write_audits_the_anonymous_reader(self):
        with self.assertLogs(AUDIT, level="INFO") as captured:
            self.call(self.server, "/api/0/buckets", method="DELETE")
        line = captured.records[0].getMessage()
        self.assertIn("reader=-", line)
        self.assertIn("status=403", line)

    def test_an_audit_line_never_carries_the_query_string(self):
        with self.assertLogs(AUDIT, level="INFO") as captured:
            self.get(self.server, f"/api/0/buckets/{B1}/events?start={at(0)}&limit=2",
                     cookie=self.cookie)
        line = captured.records[0].getMessage()
        self.assertIn(f"path=/api/0/buckets/{B1}/events", line)
        self.assertNotIn("limit=2", line)
        self.assertNotIn("start=", line)
        self.assertIn("status=200", line)
        self.assertIn("reader=admin", line)
        self.assertIn("kind=read", line)

    def test_exactly_one_audit_line_per_request(self):
        for path in ("/api/0/info", "/api/0/buckets", "/api/0/settings"):
            with self.assertLogs(AUDIT, level="INFO") as captured:
                self.get(self.server, path, cookie=self.cookie)
            self.assertEqual(len(captured.records), 1, path)


# --------------------------------------------------------------------------
# reader tokens
# --------------------------------------------------------------------------


class ReaderTokenTests(ServerCase):
    def setUp(self):
        self.server = self.start()

    def test_a_global_reader_reads_the_same_paths_as_an_admin(self):
        for path in ("/api/0/info", "/api/0/buckets", f"/api/0/buckets/{B1}",
                     f"/api/0/buckets/{B1}/events", f"/api/0/buckets/{B1}/export",
                     "/api/0/export", "/api/0/settings"):
            with self.subTest(path=path):
                self.assertEqual(self.get(self.server, path, token="token-full").status, 200)

    def test_a_wrong_token_is_401(self):
        self.assertEqual(self.get(self.server, "/api/0/buckets",
                                  token="token-wrong").status, 401)
        self.assertEqual(self.get(self.server, "/api/0/buckets",
                                  headers={"Authorization": "Basic abc"}).status, 401)

    def test_a_scoped_reader_only_lists_its_bucket(self):
        reply = self.get(self.server, "/api/0/buckets", token="token-scoped")
        self.assertEqual(reply.status, 200)
        self.assertEqual(set(reply.json), {B2})

    def test_a_scoped_reader_is_403_on_another_bucket(self):
        for path in (f"/api/0/buckets/{B1}", f"/api/0/buckets/{B1}/events",
                     f"/api/0/buckets/{B1}/export", f"/api/0/buckets/{B1}/events/count"):
            with self.subTest(path=path):
                self.assertEqual(self.get(self.server, path, token="token-scoped").status, 403)
        self.assertEqual(self.get(self.server, f"/api/0/buckets/{B2}/events",
                                  token="token-scoped").status, 200)

    def test_a_scoped_reader_cannot_read_settings(self):
        self.assertEqual(self.get(self.server, "/api/0/settings",
                                  token="token-scoped").status, 403)
        self.assertEqual(self.get(self.server, "/api/0/settings/theme",
                                  token="token-scoped").status, 403)

    def test_a_scoped_reader_cannot_export_everything(self):
        self.assertEqual(self.get(self.server, "/api/0/export",
                                  token="token-scoped").status, 403)

    def test_a_history_floor_must_be_proved_by_an_explicit_window(self):
        base = int(BASE * 1_000_000_000)
        floor = iso_from_ns(base + 180 * 1_000_000_000)
        token = "token-floored"
        bucket = f"/api/0/buckets/{B1}/events"
        self.assertEqual(self.get(self.server, bucket, token=token).status, 403)
        self.assertEqual(self.get(self.server, f"{bucket}?start={at(0)}",
                                  token=token).status, 403)
        self.assertEqual(self.get(self.server, f"{bucket}?start={at(179)}",
                                  token=token).status, 403)
        reply = self.get(self.server, f"{bucket}?start={floor}", token=token)
        self.assertEqual(reply.status, 200)
        self.assertEqual([row["id"] for row in reply.json], [3, 4, 5, 6, 7, 8, 9, 10, 11])

    def test_a_history_floor_blocks_export_and_count(self):
        for path in (f"/api/0/buckets/{B1}/export", "/api/0/export",
                     f"/api/0/buckets/{B1}/events/count"):
            with self.subTest(path=path):
                self.assertEqual(self.get(self.server, path, token="token-floored").status, 403)

    def test_a_reader_token_cannot_query(self):
        reply = self.call(self.server, "/api/0/query/", method="POST",
                          token="token-full", body={})
        self.assertEqual(reply.status, 403)
        self.assertEqual(reply.json, {"error": "reader tokens cannot query"})

    def test_a_reader_token_cannot_have_a_session(self):
        reply = self.get(self.server, "/api/0/auth/session", token="token-full")
        self.assertEqual(reply.status, 200)
        self.assertEqual(reply.json["kind"], "reader")
        self.assertIsNone(reply.json["csrf_token"])

    def test_the_audit_line_names_the_reader(self):
        with self.assertLogs(AUDIT, level="INFO") as captured:
            self.get(self.server, "/api/0/buckets", token="token-scoped")
        self.assertIn("reader=scoped", captured.records[0].getMessage())


# --------------------------------------------------------------------------
# reset: the one write
# --------------------------------------------------------------------------


class ResetStore:
    """Delegates every read to the real store and records ``reset_scope`` calls.

    r5.0 §1 owns the write; this test double is what lets the HTTP layer be
    finished and reviewed before that lands, and it asserts the exact arguments
    the handler is supposed to hand over.
    """

    def __init__(self, inner, *, deleted=3, buckets=None, tombstone=11,
                 error=None, block=None):
        self.inner = inner
        self.deleted = deleted
        self.buckets = {B1: deleted} if buckets is None else buckets
        self.tombstone = tombstone
        self.error = error
        self.block = block
        self.calls: list[dict] = []

    def reader(self):
        return self.inner.reader()

    def reset_scope(self, scope, *, actor, dry_run=False, confirm=None):
        self.calls.append({"bucket": scope.bucket, "start_ns": scope.start_ns,
                           "end_ns": scope.end_ns, "reason": scope.reason,
                           "actor": actor, "dry_run": dry_run, "confirm": confirm})
        if self.block is not None:
            self.block.wait(5)
        if self.error is not None:
            raise self.error
        return {"deleted": self.deleted, "buckets": self.buckets,
                "dry_run": dry_run, "tombstone_id": self.tombstone}


class ResetTests(ServerCase):
    def setUp(self):
        self.reset = ResetStore(self.store)
        self.server = self.start(store=self.reset)
        self.cookie, self.csrf = self.login(self.server)

    def reset_call(self, body, *, cookie="keep", csrf="keep", token=None):
        headers = {}
        if csrf == "keep":
            headers = {"X-CSRF-Token": self.csrf}
        elif csrf is not None:
            headers = {"X-CSRF-Token": csrf}
        use_cookie = self.cookie if cookie == "keep" else cookie
        return self.call(self.server, "/api/0/reset", method="POST", body=body,
                         cookie=use_cookie, headers=headers, token=token)

    # -- the happy paths ---------------------------------------------------
    def test_a_dry_run_returns_the_preview_and_passes_dry_run_through(self):
        reply = self.reset_call({"bucket": B1, "reason": "cleanup", "dry_run": True})
        self.assertEqual(reply.status, 200, reply.body)
        self.assertEqual(reply.json, {"deleted": 3, "buckets": {B1: 3}, "dry_run": True})
        self.assertEqual(self.reset.calls, [{
            "bucket": B1, "start_ns": None, "end_ns": None, "reason": "cleanup",
            "actor": "admin", "dry_run": True, "confirm": None}], self.reset.calls)

    def test_a_real_reset_reports_what_it_deleted(self):
        reply = self.reset_call({"bucket": B1, "reason": "retention",
                                 "start_ns": 1, "end_ns": 2})
        self.assertEqual(reply.status, 200)
        self.assertFalse(reply.json["dry_run"])
        self.assertEqual(reply.json["deleted"], 3)
        self.assertEqual(self.reset.calls[0]["start_ns"], 1)
        self.assertEqual(self.reset.calls[0]["end_ns"], 2)
        self.assertFalse(self.reset.calls[0]["dry_run"])

    def test_a_global_reset_needs_confirm_all(self):
        reply = self.reset_call({"bucket": None, "reason": "wipe", "confirm": "ALL"})
        self.assertEqual(reply.status, 200, reply.body)
        self.assertEqual(self.reset.calls[0]["bucket"], None)
        self.assertEqual(self.reset.calls[0]["confirm"], "ALL")

    # -- scopes that must be refused before anything is written ------------
    def test_invalid_scopes_are_400_and_touch_nothing(self):
        cases = [
            {"bucket": None, "reason": "wipe"},
            {"bucket": "bad bucket", "reason": "x"},
            {"bucket": "b/../x", "reason": "x"},
            {"bucket": B1},
            {"bucket": B1, "reason": ""},
            {"bucket": B1, "reason": "   "},
            {"bucket": B1, "reason": "x" * 501},
            {"bucket": B1, "reason": "two\nlines"},
            {"bucket": B1, "reason": "tab\there"},
            {"bucket": B1, "reason": "x", "start_ns": "1"},
            {"bucket": B1, "reason": "x", "start_ns": True},
            {"bucket": B1, "reason": "x", "start_ns": 1.5},
            {"bucket": B1, "reason": "x", "start_ns": 2**63},
            {"bucket": B1, "reason": "x", "start_ns": 10, "end_ns": 5},
            {"bucket": B1, "reason": "x", "dry_run": 1},
            {"bucket": B1, "reason": "x", "confirm": "all"},
            {"bucket": B1, "reason": "x", "confirm": "yes"},
            {"bucket": B1, "reason": "x", "extra": 1},
            [1, 2, 3],
        ]
        for body in cases:
            with self.subTest(body=body):
                reply = self.reset_call(body)
                self.assertEqual(reply.status, 400, reply.body)
                self.assertIn("error", reply.json)
        self.assertEqual(self.reset.calls, [], "a refused scope must not reach the store")

    def test_a_global_reset_refused_for_its_confirm_never_reaches_the_store(self):
        self.assertEqual(self.reset_call({"bucket": None, "reason": "wipe"}).status, 400)
        self.assertEqual(self.reset.calls, [])

    # -- who may call it ---------------------------------------------------
    def test_a_reader_token_gets_the_same_answer_as_any_write(self):
        reply = self.reset_call({"bucket": B1, "reason": "x"}, cookie=None,
                                csrf=None, token="token-full")
        self.assertEqual(reply.status, 403)
        self.assertEqual(reply.json, {"error": "write methods are disabled"})
        self.assertEqual(self.reset.calls, [])

    def test_without_a_session_it_is_401(self):
        reply = self.call(self.server, "/api/0/reset", method="POST",
                          body={"bucket": B1, "reason": "x"})
        self.assertEqual(reply.status, 401)
        self.assertEqual(self.reset.calls, [])

    def test_without_the_csrf_token_it_is_403(self):
        for csrf in (None, "x" * 32):
            with self.subTest(csrf=csrf):
                reply = self.reset_call({"bucket": B1, "reason": "x"}, csrf=csrf)
                self.assertEqual(reply.status, 403)
                self.assertEqual(reply.json, {"error": "CSRF token required"})
        self.assertEqual(self.reset.calls, [])

    def test_another_sessions_csrf_token_is_refused(self):
        _other_cookie, other_csrf = self.login(self.server)
        reply = self.reset_call({"bucket": B1, "reason": "x"}, csrf=other_csrf)
        self.assertEqual(reply.status, 403)
        self.assertEqual(self.reset.calls, [])

    def test_a_get_on_reset_is_refused(self):
        self.assertEqual(self.get(self.server, "/api/0/reset", cookie=self.cookie).status, 403)

    # -- failures must never look like success ----------------------------
    def test_a_store_failure_is_500_never_200(self):
        store = ResetStore(self.store, error=RuntimeError("duckdb went away"))
        server = self.start(store=store)
        cookie, csrf = self.login(server)
        with self.assertLogs(AUDIT, level="INFO") as captured:
            reply = self.call(server, "/api/0/reset", method="POST",
                              body={"bucket": B1, "reason": "x"},
                              cookie=cookie, headers={"X-CSRF-Token": csrf})
        self.assertEqual(reply.status, 500)
        self.assertEqual(reply.json, {"error": "reset failed"})
        self.assertNotIn("deleted", reply.body.decode("utf-8"))
        line = [record.getMessage() for record in captured.records][-1]
        self.assertIn("status=500", line)
        self.assertIn("kind=reset", line)
        self.assertNotIn("deleted=", line.split("kind=reset")[1])

    def test_a_store_refusal_is_400(self):
        store = ResetStore(self.store, error=ValueError("scope is not allowed"))
        server = self.start(store=store)
        cookie, csrf = self.login(server)
        reply = self.call(server, "/api/0/reset", method="POST",
                          body={"bucket": B1, "reason": "x"},
                          cookie=cookie, headers={"X-CSRF-Token": csrf})
        self.assertEqual(reply.status, 400)
        self.assertEqual(reply.json, {"error": "scope is not allowed"})

    def test_a_store_without_reset_is_501(self):
        # A store that predates r5.0 §1 exposes reads but no reset_scope.
        class ReadOnlyStore:
            def __init__(self, inner):
                self.inner = inner

            def reader(self):
                return self.inner.reader()

        server = self.start(store=ReadOnlyStore(self.store))
        cookie, csrf = self.login(server)
        reply = self.call(server, "/api/0/reset", method="POST",
                          body={"bucket": B1, "reason": "x"},
                          cookie=cookie, headers={"X-CSRF-Token": csrf})
        self.assertEqual(reply.status, 501)
        self.assertIn("error", reply.json)

    def test_an_invalid_store_answer_is_500(self):
        for kwargs in ({"deleted": "3"}, {"buckets": "nope"}, {"deleted": -1}):
            with self.subTest(kwargs=kwargs):
                store = ResetStore(self.store, **kwargs)
                server = self.start(store=store)
                cookie, csrf = self.login(server)
                reply = self.call(server, "/api/0/reset", method="POST",
                                  body={"bucket": B1, "reason": "x"},
                                  cookie=cookie, headers={"X-CSRF-Token": csrf})
                self.assertEqual(reply.status, 500, reply.body)

    def test_a_second_reset_is_429_while_one_is_running(self):
        block = threading.Event()
        store = ResetStore(self.store, block=block)
        server = self.start(store=store)
        cookie, csrf = self.login(server)
        started = threading.Thread(target=lambda: self.call(
            server, "/api/0/reset", method="POST",
            body={"bucket": B1, "reason": "slow"},
            cookie=cookie, headers={"X-CSRF-Token": csrf}), daemon=True)
        started.start()
        try:
            for _ in range(50):
                if store.calls:
                    break
                time.sleep(0.02)
            self.assertTrue(store.calls, "the first reset never started")
            second = self.call(server, "/api/0/reset", method="POST",
                               body={"bucket": B2, "reason": "second"},
                               cookie=cookie, headers={"X-CSRF-Token": csrf})
            self.assertEqual(second.status, 429)
        finally:
            block.set()
            started.join(5)

    # -- the audit record --------------------------------------------------
    def test_the_audit_line_carries_actor_scope_counts_and_tombstone(self):
        with self.assertLogs(AUDIT, level="INFO") as captured:
            self.reset_call({"bucket": B1, "reason": "retention policy"})
        line = [record.getMessage() for record in captured.records][-1]
        for fragment in ("kind=reset", "actor=admin", f"bucket={B1}",
                         "start_ns=*", "end_ns=*", "reason=retention policy",
                         "counts=" + f"{B1}:3", "deleted=3", "dry_run=false",
                         "tombstone=11", "status=200"):
            self.assertIn(fragment, line)
        self.assertEqual(line.count("\n"), 0)

    def test_the_audit_line_of_a_dry_run_says_so(self):
        with self.assertLogs(AUDIT, level="INFO") as captured:
            self.reset_call({"bucket": B1, "reason": "preview", "dry_run": True})
        line = [record.getMessage() for record in captured.records][-1]
        self.assertIn("dry_run=true", line)

    def test_exactly_one_audit_line_per_reset(self):
        with self.assertLogs(AUDIT, level="INFO") as captured:
            self.reset_call({"bucket": B1, "reason": "x"})
        self.assertEqual(len(captured.records), 1)


# --------------------------------------------------------------------------
# reset against the real store and a real ledger
# --------------------------------------------------------------------------


def _accept_batch(ledger, bucket, count, *, batch_id="b-1", device="pc-1",
                  epoch="gen-1"):
    events = [{"id": index, "revision": 1,
               "event": {"timestamp": at(index * 60), "duration": 10.0,
                         "data": {"app": f"app-{index}"}}}
              for index in range(count)]
    ledger.accept(device, {"protocol": 1, "epoch": epoch, "batch_id": batch_id,
                           "buckets": [{"id": bucket, "metadata": META1,
                                         "events": events}]})


class ResetIntegrationTests(unittest.TestCase):
    """HTTP reset -> DuckStore.reset_scope -> ledger tombstones, for real.

    The test double in :class:`ResetTests` proves the handler's contract. This
    proves the wiring: rows really disappear from ``/events`` and a rebuild from
    the ledger does not bring them back (r5.0 R1 + R2 at the API boundary).
    """

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="awcs-reset-")
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.ledger_path = os.path.join(self.tmp, "ledger.sqlite")
        self.ledger = Ledger(self.ledger_path)
        self.store = DuckStore(os.path.join(self.tmp, "projection.duckdb"),
                               ledger_path=self.ledger_path, linger_ms=5)
        self.addCleanup(self.store.close)
        _accept_batch(self.ledger, B1, 4)
        self.store.apply_buckets([{"device": "pc-1", "epoch": "gen-1",
                                   "bucket": B1, "metadata": META1}])
        self.store.apply_events(self.ledger.snapshot())

        self.server = make_server(("127.0.0.1", 0), ReadApi(self.store),
                                  AdminAuth(hash_password(PASSWORD)),
                                  ReaderAuth({"full": digest("token-real")}))
        thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(thread.join, 5)
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        reply = ServerCase.call(self, self.server, "/api/0/auth/login", method="POST",
                                body={"password": PASSWORD})
        self.assertEqual(reply.status, 200, reply.body)
        self.cookie = reply.headers["set-cookie"].split(";")[0]
        self.csrf = reply.json["csrf_token"]

    def events(self):
        reply = ServerCase.call(self, self.server, f"/api/0/buckets/{B1}/events",
                                cookie=self.cookie)
        self.assertEqual(reply.status, 200, reply.body)
        return reply.json

    def reset(self, **body):
        body.setdefault("bucket", B1)
        body.setdefault("reason", "retention")
        return ServerCase.call(self, self.server, "/api/0/reset", method="POST",
                               body=body, cookie=self.cookie,
                               headers={"X-CSRF-Token": self.csrf})

    def test_the_three_steps_the_operator_runs(self):
        self.assertEqual(len(self.events()), 4)

        preview = self.reset(dry_run=True)
        self.assertEqual(preview.status, 200, preview.body)
        self.assertTrue(preview.json["dry_run"])
        self.assertEqual(preview.json["deleted"], 4)
        self.assertEqual(len(self.events()), 4, "a dry run wrote something")

        real = self.reset()
        self.assertEqual(real.status, 200, real.body)
        self.assertEqual(real.json["deleted"], 4)
        self.assertFalse(real.json["dry_run"])
        self.assertEqual(self.events(), [])
        count = ServerCase.call(self, self.server,
                                f"/api/0/buckets/{B1}/events/count",
                                cookie=self.cookie)
        self.assertEqual(count.json, 0)

    def test_a_rebuild_does_not_resurrect_the_events(self):
        self.assertEqual(self.reset().status, 200)
        self.store.rebuild_from_ledger(self.ledger_path)
        self.assertEqual(self.events(), [])

    def test_a_window_reset_keeps_the_rest_of_the_bucket(self):
        reply = self.reset(start_ns=int(BASE * 1e9),
                           end_ns=int((BASE + 120) * 1e9))
        self.assertEqual(reply.status, 200, reply.body)
        self.assertEqual(reply.json["deleted"], 2)
        self.assertEqual([row["id"] for row in self.events()], [2, 3])

    def test_a_global_reset_needs_confirm_all_then_empties_the_api(self):
        self.assertEqual(self.reset(bucket=None).status, 400)
        self.assertEqual(len(self.events()), 4, "the refused global reset deleted rows")
        reply = self.reset(bucket=None, confirm="ALL")
        self.assertEqual(reply.status, 200, reply.body)
        self.assertEqual(reply.json["deleted"], 4)
        self.assertEqual(len(self.events()), 0)
        # The bucket itself is still known (metadata is not an event), and the
        # list route keeps answering instead of 500-ing on an empty window.
        listed = ServerCase.call(self, self.server, "/api/0/buckets", cookie=self.cookie)
        self.assertEqual(listed.status, 200)
        self.assertIn(B1, listed.json)


# --------------------------------------------------------------------------
# login lockout over HTTP
# --------------------------------------------------------------------------


class LockoutHttpTests(ServerCase):
    def quiet_admin(self):
        return AdminAuth(self.password_hash, sleep=lambda _seconds: None)

    def test_five_failures_lock_this_client_only(self):
        server = self.start(admin=self.quiet_admin())
        for _ in range(5):
            reply = self.call(server, "/api/0/auth/login", method="POST",
                              body={"password": "wrong password"})
            self.assertIn(reply.status, (401, 423))
        locked = self.call(server, "/api/0/auth/login", method="POST",
                           body={"password": PASSWORD})
        self.assertEqual(locked.status, 423)
        # The lock is keyed on the address the server actually saw.
        self.assertTrue(self.admin.lock_state(client="127.0.0.1")["locked"])
        self.assertFalse(self.admin.lock_state(client="10.9.9.9")["locked"])

    def test_unlocking_the_client_lets_it_log_in_again(self):
        server = self.start(admin=self.quiet_admin())
        for _ in range(5):
            self.call(server, "/api/0/auth/login", method="POST",
                      body={"password": "wrong password"})
        self.assertEqual(self.admin.unlock(client="127.0.0.1"), 1)
        reply = self.call(server, "/api/0/auth/login", method="POST",
                          body={"password": PASSWORD})
        self.assertEqual(reply.status, 200)

    def test_the_audit_line_names_the_client_and_the_delay(self):
        server = self.start(admin=self.quiet_admin())
        with self.assertLogs(AUDIT, level="INFO") as captured:
            self.call(server, "/api/0/auth/login", method="POST",
                      body={"password": "wrong password"})
        line = [record.getMessage() for record in captured.records][-1]
        self.assertIn("client=127.0.0.1", line)
        self.assertIn("reason=invalid", line)
        self.assertIn("delay_ms=200", line)
        self.assertIn("status=401", line)

    def test_a_failed_login_is_actually_held_open(self):
        # Real sleep here on purpose: this is the property, not the bookkeeping.
        server = self.start()
        started = time.monotonic()
        reply = self.call(server, "/api/0/auth/login", method="POST",
                          body={"password": "wrong password"})
        self.assertEqual(reply.status, 401)
        self.assertGreaterEqual(time.monotonic() - started, 0.18)


# --------------------------------------------------------------------------
# empty store, derived buckets, limits
# --------------------------------------------------------------------------


class EmptyStoreTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="awcs-empty-")
        cls.store = DuckStore(os.path.join(cls.tmp, "empty.duckdb"))

    @classmethod
    def tearDownClass(cls):
        cls.store.close()
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def test_every_read_route_answers_on_an_empty_database(self):
        admin = AdminAuth(hash_password(PASSWORD))
        server = make_server(("127.0.0.1", 0), ReadApi(self.store),
                             admin, ReaderAuth({"full": digest("t")}))
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        try:
            reply = ServerCase.call(self, server, "/api/0/buckets", token="t")
            self.assertEqual((reply.status, reply.json), (200, {}))
            self.assertEqual(ServerCase.call(self, server, "/api/0/export",
                                             token="t").json, {"buckets": {}})
            info = ServerCase.call(self, server, "/api/0/info", token="t")
            self.assertEqual(info.json["device_id"], "")
            settings = ServerCase.call(self, server, "/api/0/settings",
                                       token="t").json
            self.assertNotIn("theme", settings)
            # The read-only category mapping is answered even with no settings
            # file, because aw-webui's category charts need it.
            self.assertTrue(settings["classes"])
            self.assertTrue(settings["categories"])
            gone = ServerCase.call(self, server, "/api/0/buckets/none_pc-1/events",
                                   token="t")
            self.assertEqual(gone.status, 404)
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=5)


class DerivedBucketTests(unittest.TestCase):
    """A store projected before bucket rows existed still lists its buckets."""

    def test_buckets_are_derived_from_events_when_metadata_is_missing(self):
        tmp = tempfile.mkdtemp(prefix="awcs-derived-")
        store = DuckStore(os.path.join(tmp, "derived.duckdb"))
        self.addCleanup(shutil.rmtree, tmp, True)
        try:
            store.apply_events([event_row(B1, i) for i in range(3)])
            api = ReadApi(store)
            from aw_cloud_sync.auth import ReaderScope
            docs = api.buckets(ReaderScope("admin", human=True))
            self.assertEqual(list(docs), [B1])
            self.assertEqual(docs[B1]["type"], "aw-watcher-window")
            self.assertEqual(docs[B1]["hostname"], "pc-1")
            self.assertEqual(docs[B1]["events"], 3)
            self.assertTrue(docs[B1]["last_updated"].startswith("20"))
        finally:
            store.close()


class LimitTests(ServerCase):
    def test_the_export_rate_is_enforced_per_reader(self):
        server = self.start(export_rate=2)
        for _ in range(2):
            self.assertEqual(self.get(server, f"/api/0/buckets/{B1}/export",
                                      token="token-full").status, 200)
        throttled = self.get(server, f"/api/0/buckets/{B1}/export", token="token-full")
        self.assertEqual(throttled.status, 429)

    def test_a_second_concurrent_request_is_429_at_a_concurrency_of_one(self):
        # Hold the only read slot with a store whose query blocks, then ask again.
        release = threading.Event()
        entered = threading.Event()

        class SlowStore:
            def __init__(self, inner):
                self.inner = inner

            def reader(self):
                inner = self.inner.reader()

                class Slow:
                    def _query(self, sql, args=()):
                        entered.set()
                        release.wait(5)
                        return inner._query(sql, args)

                    def buckets(self):
                        # ``/buckets`` goes through the public bucket list now.
                        entered.set()
                        release.wait(5)
                        return inner.buckets()

                    def close(self):
                        inner.close()

                return Slow()

        api = ReadApi(SlowStore(self.store))
        server = make_server(("127.0.0.1", 0), api, AdminAuth(self.password_hash),
                             ReaderAuth({"full": digest("token-slow")}),
                             read_concurrency=1)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(thread.join, 5)
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        try:
            first = threading.Thread(target=lambda: self.get(
                server, "/api/0/buckets", token="token-slow"), daemon=True)
            first.start()
            self.assertTrue(entered.wait(5), "the slow read never started")
            reply = self.get(server, "/api/0/buckets", token="token-slow")
            self.assertEqual(reply.status, 429)
            release.set()
            first.join(5)
        finally:
            release.set()
            server.shutdown()
            server.server_close()
            thread.join(timeout=5)


# --------------------------------------------------------------------------
# ranked summary: /api/0/top and the page that reads it
# --------------------------------------------------------------------------


class TopTests(ServerCase):
    """Rankings are aggregated by the store, one window for both dimensions."""

    def setUp(self):
        self.server = self.start()
        self.cookie, self.csrf = self.login(self.server)

    def top(self, query="", **kwargs):
        return self.get(self.server, f"/api/0/top{query}", cookie=self.cookie, **kwargs)

    def full_window(self):
        return f"?start={at(0)}&end={at(700)}"

    def test_the_shape_and_the_ranking(self):
        reply = self.top(self.full_window())
        self.assertEqual(reply.status, 200, reply.body)
        payload = reply.json
        self.assertEqual(set(payload), {"start", "end", "start_ns", "end_ns",
                                        "limit", "window_buckets", "apps", "titles"})
        self.assertEqual(payload["limit"], 10)
        self.assertEqual(payload["window_buckets"], [B1])
        self.assertEqual(set(payload["apps"][0]), {"app", "duration_s", "events"})
        self.assertEqual(set(payload["titles"][0]), {"title", "duration_s", "events"})
        # Only the currentwindow bucket is ranked, so each app is one 30 s row,
        # ordered by name on the tie.
        apps = [row["app"] for row in payload["apps"]]
        self.assertEqual(apps[0], "app-0")
        self.assertEqual(payload["apps"][0]["events"], 1)
        self.assertEqual(payload["apps"][0]["duration_s"], 30.0)
        durations = [row["duration_s"] for row in payload["apps"]]
        self.assertEqual(durations, sorted(durations, reverse=True))
        self.assertGreaterEqual(len(payload["titles"]), 5)

    def test_a_narrower_window_returns_fewer_rows(self):
        wide = self.top(self.full_window()).json
        narrow = self.top(f"?start={at(0)}&end={at(120)}").json
        self.assertLess(len(narrow["titles"]), len(wide["titles"]))
        self.assertEqual({row["duration_s"] for row in narrow["titles"]}, {30.0})
        self.assertEqual(len(narrow["titles"]), 2)

    def test_limit_caps_both_lists(self):
        payload = self.top(self.full_window() + "&limit=2").json
        self.assertEqual(payload["limit"], 2)
        self.assertEqual(len(payload["apps"]), 2)
        self.assertEqual(len(payload["titles"]), 2)

    def test_a_limit_over_the_maximum_is_capped(self):
        with self.assertLogs(AUDIT, level="INFO") as captured:
            payload = self.top(self.full_window() + "&limit=5000").json
        self.assertEqual(payload["limit"], TOP_MAX)
        self.assertIn("capped=true", captured.records[0].getMessage())

    def test_bad_queries_are_400(self):
        for query in ("?limit=0", "?limit=abc", "?limit=-2", "?start=yesterday",
                      f"?start={at(300)}&end={at(100)}", "?offset=1",
                      "?limit=1&limit=2"):
            with self.subTest(query=query):
                self.assertEqual(self.top(query).status, 400, query)

    def test_a_missing_window_means_everything(self):
        payload = self.top("?limit=1").json
        self.assertIsNone(payload["start"])
        self.assertIsNone(payload["end"])
        self.assertEqual(len(payload["apps"]), 1)

    def test_a_reader_token_may_read_it(self):
        reply = self.get(self.server, "/api/0/top" + self.full_window(),
                         token="token-full")
        self.assertEqual(reply.status, 200)

    def test_a_bucket_scoped_reader_is_refused(self):
        # An all-bucket aggregate cannot be proved to stay inside an allow-list.
        reply = self.get(self.server, "/api/0/top" + self.full_window(),
                         token="token-scoped")
        self.assertEqual(reply.status, 403)
        self.assertEqual(reply.json, {"error": "top cannot be scoped to buckets"})

    def test_a_history_floor_needs_an_explicit_later_start(self):
        self.assertEqual(self.get(self.server, "/api/0/top", token="token-floored").status, 403)
        self.assertEqual(self.get(self.server, "/api/0/top?start=" + at(0),
                                  token="token-floored").status, 403)
        ok = self.get(self.server, "/api/0/top?start=" + at(180), token="token-floored")
        self.assertEqual(ok.status, 200)

    def test_the_audit_line_names_the_window_and_the_counts(self):
        with self.assertLogs(AUDIT, level="INFO") as captured:
            self.top(self.full_window() + "&limit=3")
        line = captured.records[0].getMessage()
        self.assertIn("path=/api/0/top", line)
        self.assertIn("kind=read", line)
        self.assertIn("n=3", line)
        self.assertIn("apps=", line)
        self.assertIn("titles=", line)
        self.assertIn("start=", line)
        self.assertNotIn("limit=3", line, "the audit line must not carry the query string")

    def test_an_anonymous_call_is_401(self):
        self.assertEqual(self.get(self.server, "/api/0/top").status, 401)

    def test_a_write_on_top_is_refused(self):
        reply = self.call(self.server, "/api/0/top", method="POST",
                          cookie=self.cookie, csrf=self.csrf, body={})
        self.assertEqual(reply.status, 403)


class TopBucketFilterTests(unittest.TestCase):
    """The bug the first live preview showed: afk buckets ranked as applications.

    ``DuckReader.top_app`` groups every bucket and falls back to the bucket name
    when ``data.app`` is missing. An afk row can span hours, so five buckets
    became five six-hour "applications" above every real one.
    """

    WINDOW = "aw-watcher-window_pc-1"
    AFK = "aw-watcher-afk_pc-1"
    WEB = "aw-watcher-web-chrome_pc-1"
    INPUT = "aw-watcher-input_pc-1"

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="awcs-topfilter-")
        self.store = DuckStore(os.path.join(self.tmp, "filter.duckdb"))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.addCleanup(self.store.close)
        self.store.apply_buckets([
            {"device": "pc-1", "epoch": "gen-1", "bucket": self.WINDOW,
             "metadata": {"type": "currentwindow", "client": "aw-watcher-window",
                          "hostname": "pc-1"}},
            {"device": "pc-1", "epoch": "gen-1", "bucket": self.AFK,
             "metadata": {"type": "afkstatus", "client": "aw-watcher-afk",
                          "hostname": "pc-1"}},
            {"device": "pc-1", "epoch": "gen-1", "bucket": self.WEB,
             "metadata": {"type": "web.tab.current", "client": "aw-watcher-web",
                          "hostname": "pc-1"}},
            {"device": "pc-1", "epoch": "gen-1", "bucket": self.INPUT,
             "metadata": {"type": "os.hid.input", "client": "aw-watcher-input",
                          "hostname": "pc-1"}},
        ])
        rows = [
            self.event(self.WINDOW, 1, 60.0, {"app": "chrome.exe", "title": "Docs"}),
            self.event(self.WINDOW, 2, 30.0, {"app": "Code.exe", "title": "main.rs"}),
            # A six-hour afk row with no app: this is what used to top the list.
            self.event(self.AFK, 1, 6 * 3600.0, {"status": "afk"}),
            # A browser tab: it has a title, but it is not the window watcher.
            self.event(self.WEB, 1, 300.0, {"url": "https://example.com",
                                            "title": "web tab title"}),
            self.event(self.INPUT, 1, 120.0, {"presses": 42}),
        ]
        self.store.apply_events(rows)
        self.api = ReadApi(self.store)

    @staticmethod
    def event(bucket, index, duration, data):
        return {"device": "pc-1", "epoch": "gen-1", "bucket": bucket,
                "event_id": index, "revision": 1,
                "payload": {"timestamp": at(index), "duration": duration,
                            "data": data}}

    def test_only_the_window_watcher_is_ranked(self):
        payload = self.api.top(ReaderScope("admin", human=True), None, None, 10)
        self.assertEqual(payload["window_buckets"], [self.WINDOW])
        self.assertEqual([row["app"] for row in payload["apps"]],
                         ["chrome.exe", "Code.exe"])
        self.assertEqual([row["duration_s"] for row in payload["apps"]], [60.0, 30.0])

    def test_no_bucket_name_can_appear_as_an_application(self):
        payload = self.api.top(ReaderScope("admin", human=True), None, None, 10)
        names = [row["app"] for row in payload["apps"]]
        for bucket in (self.AFK, self.WEB, self.INPUT):
            self.assertNotIn(bucket, names)
        self.assertNotIn("(unknown)", names)
        self.assertNotIn("(no title)", [row["title"] for row in payload["titles"]])

    def test_titles_come_from_the_window_watcher_only(self):
        payload = self.api.top(ReaderScope("admin", human=True), None, None, 10)
        self.assertEqual([row["title"] for row in payload["titles"]],
                         ["Docs", "main.rs"])

    def test_a_store_without_bucket_metadata_falls_back_to_the_bucket_name_prefix(self):
        from aw_cloud_sync.http_api import window_bucket_ids
        rows = [{"id": self.WINDOW}, {"id": self.AFK}, {"id": self.WEB}]
        self.assertEqual(window_bucket_ids(rows), [self.WINDOW])

    def test_type_wins_over_the_prefix(self):
        from aw_cloud_sync.http_api import window_bucket_ids
        rows = [{"id": "aw-watcher-window_old", "type": "afkstatus"},
                {"id": "custom-name_new", "type": "currentwindow"}]
        self.assertEqual(window_bucket_ids(rows), ["custom-name_new"])

    def test_no_window_bucket_means_an_empty_ranking_not_a_wrong_one(self):
        from aw_cloud_sync.http_api import window_bucket_ids
        self.assertEqual(window_bucket_ids([]), [])
        self.assertEqual(window_bucket_ids([{"id": "aw-watcher-afk_pc"}]), [])


class EmptyTopTests(unittest.TestCase):
    def test_an_empty_store_answers_two_empty_lists(self):
        tmp = tempfile.mkdtemp(prefix="awcs-top-empty-")
        store = DuckStore(os.path.join(tmp, "empty.duckdb"))
        self.addCleanup(shutil.rmtree, tmp, True)
        try:
            api = ReadApi(store)
            payload = api.top(ReaderScope("admin", human=True), None, None, 10)
            self.assertEqual((payload["apps"], payload["titles"]), ([], []))
        finally:
            store.close()


class SummaryPageTests(unittest.TestCase):
    """The read-only page: same origin, same cookie, no JavaScript."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="awcs-summary-")
        cls.dist = os.path.join(cls.tmp, "dist")
        os.makedirs(cls.dist)
        with open(os.path.join(cls.dist, "index.html"), "wb") as handle:
            handle.write(b"<!doctype html><div id=app></div>")
        cls.store = DuckStore(os.path.join(cls.tmp, "summary.duckdb"))
        cls.store.apply_buckets([
            {"device": "pc-1", "epoch": "gen-1", "bucket": B1, "metadata": META1},
        ])
        now = time.time_ns()
        base = now - 3600 * 1_000_000_000
        rows = []
        for index, (app, title, hours_back) in enumerate((
                ("Editor", "a.rs", 1), ("Editor", "b.rs", 2),
                ("Terminal", "zsh", 3))):
            start = now - hours_back * 3600 * 1_000_000_000
            rows.append({
                "device": "pc-1", "epoch": "gen-1", "bucket": B1,
                "event_id": index + 1, "revision": 1,
                "payload": {"timestamp": iso_from_ns(start), "duration": 600.0,
                            "data": {"app": app, "title": title}},
            })
        rows.append({
            "device": "pc-1", "epoch": "gen-1", "bucket": B1,
            "event_id": 99, "revision": 1,
            "payload": {"timestamp": iso_from_ns(base), "duration": 60.0,
                        "data": {"app": "<script>alert(1)</script>",
                                 "title": "<img src=x onerror=alert(1)>"}},
        })
        cls.store.apply_events(rows)
        cls.password_hash = hash_password(PASSWORD)

    @classmethod
    def tearDownClass(cls):
        cls.store.close()
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def setUp(self):
        self.server = make_server(
            ("127.0.0.1", 0), ReadApi(self.store),
            AdminAuth(self.password_hash, sleep=lambda _s: None), ReaderAuth(),
            static_root=self.dist)
        thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(thread.join, 5)
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)

    def sign_in(self):
        connection = http.client.HTTPConnection("127.0.0.1",
                                                self.server.server_address[1], timeout=20)
        body = "username=admin&password=" + quote(PASSWORD, safe="") + "&next=/summary"
        try:
            connection.request("POST", "/login", body=body,
                               headers={"Content-Type":
                                        "application/x-www-form-urlencoded"})
            response = connection.getresponse()
            response.read()
            return response.status, {k.lower(): v for k, v in response.getheaders()}
        finally:
            connection.close()

    def page(self, path="/summary", cookie=None):
        return ServerCase.call(self, self.server, path, cookie=cookie)

    def cookie(self):
        status, headers = self.sign_in()
        self.assertEqual(status, 303, headers)
        return headers["set-cookie"].split(";")[0]

    def test_without_a_session_the_page_sends_you_to_the_door(self):
        reply = self.page()
        self.assertEqual(reply.status, 303)
        self.assertTrue(reply.headers["location"].startswith("/login?next=/summary"))

    def test_the_page_renders_both_rankings_from_the_store(self):
        reply = self.page(cookie=self.cookie())
        self.assertEqual(reply.status, 200)
        html = reply.body.decode("utf-8")
        self.assertIn("Top Applications", html)
        self.assertIn("Top Window Titles", html)
        self.assertIn("Editor", html)
        self.assertIn("Terminal", html)
        self.assertIn("a.rs", html)
        # 2 x 600 s = 20m for the Editor row, 600 s = 10m for Terminal.
        self.assertIn("20m 00s", html)
        self.assertIn("10m 00s", html)
        self.assertNotIn("<script", html.lower())
        self.assertIn("/summary?range=4h", html)

    def test_the_range_switch_is_a_link_not_javascript(self):
        cookie = self.cookie()
        today = self.page("/summary?range=today", cookie=cookie)
        last4 = self.page("/summary?range=4h", cookie=cookie)
        self.assertEqual((today.status, last4.status), (200, 200))
        today_html = today.body.decode("utf-8")
        last4_html = last4.body.decode("utf-8")
        self.assertIn("今天", today_html)
        self.assertIn("最近 4 小时", last4_html)
        # Exactly one chip is marked current, and it is the requested one.
        self.assertEqual(today_html.count("aria-current"), 1)
        self.assertEqual(last4_html.count("aria-current"), 1)
        self.assertIn('href="/summary?range=today" aria-current', today_html)
        self.assertIn('href="/summary?range=4h" aria-current', last4_html)
        self.assertNotIn("<script", today_html.lower())

    def test_an_unknown_range_is_400(self):
        self.assertEqual(self.page("/summary?range=all").status, 303)
        self.assertEqual(self.page("/summary?range=everything", cookie=self.cookie()).status,
                         400)

    def test_the_all_range_has_no_lower_bound(self):
        html = self.page("/summary?range=all", cookie=self.cookie()).body.decode("utf-8")
        self.assertIn("全部", html)
        self.assertIn("Everything in this projection", html)

    def test_event_text_is_escaped(self):
        html = self.page(cookie=self.cookie()).body.decode("utf-8")
        self.assertNotIn("<script>alert(1)</script>", html)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", html)
        self.assertNotIn("<img src=x", html)

    def test_a_post_is_refused(self):
        reply = ServerCase.call(self, self.server, "/summary", method="POST",
                                cookie=self.cookie())
        self.assertEqual(reply.status, 403)

    def test_the_page_is_logged_like_any_other_request(self):
        with self.assertLogs(AUDIT, level="INFO") as captured:
            self.page(cookie=self.cookie())
        line = captured.records[-1].getMessage()
        self.assertIn("path=/summary", line)
        self.assertIn("kind=page", line)
        self.assertIn("status=200", line)

    def test_without_a_static_root_it_is_a_401_not_a_redirect_loop(self):
        server = make_server(("127.0.0.1", 0), ReadApi(self.store),
                             AdminAuth(self.password_hash, sleep=lambda _s: None),
                             ReaderAuth())
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            reply = ServerCase.call(self, server, "/summary")
            self.assertEqual(reply.status, 401)
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=5)


# --------------------------------------------------------------------------
# routing / parsing units
# --------------------------------------------------------------------------


class RouteTests(unittest.TestCase):
    def test_the_documented_paths_route(self):
        cases = {
            ("api", "0", "info"): "info",
            ("api", "0", "settings"): "settings",
            ("api", "0", "settings", "theme"): "setting",
            ("api", "0", "buckets"): "buckets",
            ("api", "0", "buckets", B1): "bucket",
            ("api", "0", "buckets", B1, "events"): "events",
            ("api", "0", "buckets", B1, "events", "count"): "bucket-count",
            ("api", "0", "buckets", B1, "export"): "export-bucket",
            ("api", "0", "export"): "export-all",
            ("api", "0", "query"): "query",
            ("api", "0", "reset"): "reset",
            ("api", "0", "top"): "top",
            ("api", "0", "auth", "login"): "auth-login",
            ("api", "0", "auth", "logout"): "auth-logout",
            ("api", "0", "auth", "session"): "auth-session",
        }
        for segments, kind in cases.items():
            with self.subTest(segments=segments):
                route = route_for(list(segments))
                self.assertIsNotNone(route)
                self.assertEqual(route.kind, kind)

    def test_unknown_paths_do_not_route(self):
        for segments in (["api"], ["api", "0"], ["api", "0", "buckets", "a b"],
                         ["api", "0", "auth"], ["api", "0", "auth", "reset"],
                         ["api", "0", "buckets", B1, "events", "sum"],
                         ["api", "1", "info"], ["v1", "batches"]):
            with self.subTest(segments=segments):
                self.assertIsNone(route_for(segments))

    def test_window_parsing(self):
        start, end, limit, capped = _window(f"start={at(0)}&end={at(60)}&limit=10",
                                            limit_allowed=True, default_limit=100,
                                            max_limit=1000)
        self.assertEqual((limit, capped), (10, False))
        self.assertEqual(end - start, 60 * 1_000_000_000)

    def test_minus_one_expands_to_the_maximum(self):
        _start, _end, limit, capped = _window("limit=-1", limit_allowed=True,
                                             default_limit=100, max_limit=1000)
        self.assertEqual((limit, capped), (1000, False))

    def test_a_limit_over_the_maximum_is_capped(self):
        _s, _e, limit, capped = _window("limit=5000", limit_allowed=True,
                                       default_limit=100, max_limit=1000)
        self.assertEqual((limit, capped), (1000, True))

    def test_malformed_queries_raise_400(self):
        for raw in ("start=nope", "limit=0", "limit=", "offset=1", "start=1&start=2"):
            with self.subTest(raw=raw):
                with self.assertRaises(Refused) as caught:
                    _window(raw, limit_allowed=True, default_limit=100, max_limit=1000)
                self.assertEqual(caught.exception.status, 400)


class ResetRequestTests(unittest.TestCase):
    """The body validator, on its own: every refusal is a 400 before any I/O."""

    def test_a_minimal_scope_is_accepted(self):
        parsed = reset_request({"bucket": B1, "reason": "cleanup"})
        self.assertEqual(parsed, {"bucket": B1, "start_ns": None, "end_ns": None,
                                  "reason": "cleanup", "dry_run": False,
                                  "confirm": None})

    def test_a_window_and_dry_run_are_passed_through(self):
        parsed = reset_request({"bucket": B1, "reason": "r", "start_ns": 1,
                                "end_ns": 2, "dry_run": True})
        self.assertEqual((parsed["start_ns"], parsed["end_ns"], parsed["dry_run"]),
                         (1, 2, True))

    def test_an_equal_window_is_allowed(self):
        # An empty window is a valid, zero-row scope; only a reversed one is not.
        parsed = reset_request({"bucket": B1, "reason": "r", "start_ns": 5,
                                "end_ns": 5})
        self.assertEqual(parsed["end_ns"], 5)

    def test_the_reason_is_stripped(self):
        self.assertEqual(reset_request({"bucket": B1, "reason": "  x  "})["reason"], "x")

    def test_global_needs_confirm(self):
        with self.assertRaises(Refused) as caught:
            reset_request({"reason": "r"})
        self.assertEqual(caught.exception.status, 400)
        self.assertIn("confirm", caught.exception.message)

    def test_a_non_object_body_is_refused(self):
        for body in ([], "text", 5, None):
            with self.subTest(body=body):
                with self.assertRaises(Refused):
                    reset_request(body)

    def test_refusals_are_400(self):
        for body in ({"bucket": 5, "reason": "r"},
                     {"bucket": B1, "reason": 5},
                     {"bucket": B1, "reason": "r", "start_ns": -2**63 - 1},
                     {"bucket": B1, "reason": "r", "dry_run": "yes"},
                     {"bucket": B1, "reason": "r", "confirm": "all"},
                     {"reason": "r", "confirm": "ALL", "bogus": 1}):
            with self.subTest(body=body):
                with self.assertRaises(Refused) as caught:
                    reset_request(body)
                self.assertEqual(caught.exception.status, 400)

    def test_a_bucket_scope_may_carry_confirm_all(self):
        # ``confirm`` only guards a global reset; sending it for one bucket is
        # redundant, not an error (a client that always sends it must work).
        parsed = reset_request({"bucket": B1, "reason": "r", "confirm": "ALL"})
        self.assertEqual(parsed["confirm"], "ALL")


class ConfigTests(unittest.TestCase):
    def write(self, payload) -> str:
        directory = tempfile.mkdtemp(prefix="awcs-cfg-")
        self.addCleanup(shutil.rmtree, directory, True)
        path = os.path.join(directory, "config.json")
        with open(path, "w", encoding="utf-8") as handle:
            json.dump(payload, handle)
        return path

    def base(self) -> dict:
        return {"listen": "127.0.0.1:8080", "store": "/tmp/x.duckdb",
                "admin_password_hash": hash_password(PASSWORD)}

    def test_a_minimal_config_loads(self):
        cfg = load_config(self.write(self.base()))
        self.assertEqual(cfg.bind(), ("127.0.0.1", 8080))
        self.assertEqual(cfg.admin_username, "admin")

    def test_unknown_keys_are_refused(self):
        payload = self.base()
        payload["admin_password"] = "oops"
        with self.assertRaises(ValueError):
            load_config(self.write(payload))

    def test_a_missing_store_or_hash_is_refused(self):
        for missing in ("store", "admin_password_hash"):
            payload = self.base()
            del payload[missing]
            with self.subTest(missing=missing):
                with self.assertRaises(ValueError):
                    load_config(self.write(payload))

    def test_plaintext_on_a_public_bind_is_refused(self):
        payload = self.base()
        payload["listen"] = "0.0.0.0:8080"
        with self.assertRaises(ValueError):
            load_config(self.write(payload))

    def test_tls_turns_a_public_bind_into_a_valid_config(self):
        payload = self.base()
        payload["listen"] = "0.0.0.0:8443"
        payload["tls"] = {"cert": "/tmp/cert.pem", "key": "/tmp/key.pem"}
        cfg = load_config(self.write(payload))
        self.assertEqual(cfg.bind(), ("0.0.0.0", 8443))

    def test_a_bad_listen_is_refused(self):
        payload = self.base()
        payload["listen"] = "8080"
        with self.assertRaises(ValueError):
            load_config(self.write(payload))

    def test_a_non_json_config_is_refused(self):
        directory = tempfile.mkdtemp(prefix="awcs-cfg-")
        self.addCleanup(shutil.rmtree, directory, True)
        path = os.path.join(directory, "config.json")
        with open(path, "w", encoding="utf-8") as handle:
            handle.write("not json")
        with self.assertRaises(ValueError):
            load_config(path)

    def test_the_dataclass_defaults_are_the_documented_ones(self):
        cfg = ApiConfig()
        self.assertEqual(cfg.session_ttl, 7 * 24 * 3600)
        self.assertEqual(cfg.max_events, MAX_EVENTS)
        self.assertIsNone(cfg.lockout_path)

    # -- the lockout mirror and the unlock subcommand ----------------------
    def test_lockout_path_is_accepted_and_defaults_next_to_the_store(self):
        payload = self.base()
        self.assertEqual(load_config(self.write(payload)).lockout_path, None)
        self.assertEqual(
            lockout_path_from_config(self.write(payload)),
            default_lockout_path(payload["store"]))
        payload["lockout_path"] = "/var/lib/awcs/lockout.json"
        path = self.write(payload)
        self.assertEqual(load_config(path).lockout_path, "/var/lib/awcs/lockout.json")
        self.assertEqual(lockout_path_from_config(path), "/var/lib/awcs/lockout.json")

    def test_lockout_path_from_config_reports_a_missing_file(self):
        with self.assertRaises(ValueError):
            lockout_path_from_config(os.path.join(tempfile.gettempdir(), "nope-awcs.json"))

    def test_config_without_store_or_lockout_path_is_refused(self):
        with self.assertRaises(ValueError):
            lockout_path_from_config(self.write({"listen": "127.0.0.1:1"}))

    def test_the_unlock_subcommand_clears_the_file(self):
        directory = tempfile.mkdtemp(prefix="awcs-unlock-")
        self.addCleanup(shutil.rmtree, directory, True)
        path = os.path.join(directory, "lockout.json")
        store = LockoutFile(path)
        store.save({"admin\u001f10.0.0.1": {"failures": 5, "locked_until": 1e12,
                                             "last": 1.0},
                    "admin\u001f10.0.0.2": {"failures": 1, "locked_until": 0.0,
                                             "last": 2.0}}, 1)
        self.assertEqual(main(["unlock", "--lockout", path, "--client", "10.0.0.1"]), 0)
        sources, rev = store.load()
        self.assertEqual(list(sources), ["admin\u001f10.0.0.2"])
        self.assertEqual(rev, 2)
        self.assertEqual(main(["unlock", "--lockout", path]), 0)
        self.assertEqual(store.load()[0], {})

    def test_the_unlock_subcommand_reports_a_bad_config(self):
        self.assertEqual(main(["unlock", "--config", "/nonexistent/awcs.json"]), 2)


if __name__ == "__main__":
    unittest.main()
