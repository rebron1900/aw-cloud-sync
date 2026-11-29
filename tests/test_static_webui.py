"""One process serves both the API and the built aw-webui pages.

``make_server(..., static_root=dist)`` is what makes the r5.0 runtime a page a
browser can open instead of a JSON endpoint: the embedded AW server served its
own build the same way. These tests use a synthetic ``dist`` so they do not
depend on a checked-out aw-webui, and they assert what matters on the wire: the
SPA shell answers deep links, nothing outside the real root is readable, the
human sign-in page turns the admin password into a session cookie, and no
served page logs a server error.
"""
import http.client
import json
import logging
import os
import shutil
import tempfile
import threading
import unittest
from urllib.parse import urlencode

import pytest

pytest.importorskip("duckdb", reason="duckdb is an optional dependency of the store")

from aw_cloud_sync.auth import AdminAuth, ReaderAuth, hash_password
from aw_cloud_sync.duckstore import DuckStore
from aw_cloud_sync.http_api import MAX_EVENTS, ReadApi, make_server

SHELL = b"<!doctype html><div id=app></div></body>"
BUNDLE = b"console.log('awcs');\n" * 40
PASSWORD = "password-pw"
FORM = {"Content-Type": "application/x-www-form-urlencoded"}


class StaticWebUiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="awcs-static-")
        cls.dist = os.path.join(cls.tmp, "dist")
        os.makedirs(os.path.join(cls.dist, "js"))
        os.makedirs(os.path.join(cls.dist, "css"))
        with open(os.path.join(cls.dist, "index.html"), "wb") as handle:
            handle.write(SHELL)
        with open(os.path.join(cls.dist, "js", "app.js"), "wb") as handle:
            handle.write(BUNDLE)
        with open(os.path.join(cls.dist, "css", "app.css"), "wb") as handle:
            handle.write(b"body{}")
        # A file that must stay unreachable, one level above the root.
        cls.secret = os.path.join(cls.tmp, "secret.txt")
        with open(cls.secret, "w", encoding="utf-8") as handle:
            handle.write("do not serve me")

        cls.store = DuckStore(os.path.join(cls.tmp, "static.duckdb"))
        cls.store.apply_buckets([
            {"device": "pc-1", "epoch": "gen-1", "bucket": "aw-watcher-window_pc-1",
             "metadata": {"type": "currentwindow", "client": "aw-watcher-window",
                          "hostname": "pc-1"}},
        ])
        cls.password_hash = hash_password(PASSWORD)

    @classmethod
    def tearDownClass(cls):
        cls.store.close()
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def setUp(self):
        # ``_serve`` turns any handler bug into a 500 *after* the status line is
        # already on the wire: the client sees 200 and only the log knows. The
        # static path returned an int once and did exactly that.
        self.errors = []
        handler = logging.Handler()
        handler.emit = self.errors.append
        logger = logging.getLogger("aw_cloud_sync.http_api")
        logger.addHandler(handler)
        self.addCleanup(logger.removeHandler, handler)

    def assert_no_server_error(self):
        self.assertEqual([record.getMessage() for record in self.errors], [])

    def start(self, static_root="default"):
        root = self.dist if static_root == "default" else static_root
        api = ReadApi(self.store, settings={}, max_events=MAX_EVENTS)
        server = make_server(("127.0.0.1", 0), api,
                             AdminAuth(self.password_hash), ReaderAuth(),
                             static_root=root)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()

        def stop():
            server.shutdown()
            server.server_close()
            thread.join(timeout=5)

        self.addCleanup(stop)
        return server

    def call(self, server, path, method="GET", headers=None, body=None):
        connection = http.client.HTTPConnection("127.0.0.1", server.server_address[1],
                                                timeout=10)
        try:
            connection.request(method, path, body=body, headers=headers or {})
            response = connection.getresponse()
            payload = response.read()
            return response.status, {k.lower(): v for k, v in response.getheaders()}, payload
        finally:
            connection.close()

    def form(self, **fields):
        return urlencode(fields).encode("utf-8")

    def sign_in(self, server, password=PASSWORD):
        status, headers, body = self.call(server, "/login", "POST", headers=FORM,
                                          body=self.form(username="admin",
                                                         password=password))
        self.assertEqual(status, 303, body)
        return headers["set-cookie"].split(";")[0]

    # -- nothing a browser asks for may log an error ----------------------
    def test_every_static_answer_is_clean(self):
        server = self.start()
        for path in ("/", "/timeline", "/js/app.js", "/css/app.css", "/js/nope.js",
                     "/login"):
            self.call(server, path)
        self.assert_no_server_error()

    # -- the door, and the blank page it prevents -------------------------
    def test_the_shell_is_never_served_to_an_anonymous_visitor(self):
        # aw-webui has no login of its own: it renders a blank page behind two
        # 401s, which reads as "the app is broken". The door is the answer.
        server = self.start()
        for path in ("/", "/timeline", "/buckets/aw-watcher-window_pc-1"):
            status, headers, body = self.call(server, path)
            self.assertEqual(status, 303, path)
            self.assertEqual(headers["location"], "/login?next=" + path, path)
            self.assertEqual(body, b"", path)
        self.assert_no_server_error()

    def test_assets_and_the_door_stay_reachable_without_a_session(self):
        server = self.start()
        self.assertEqual(self.call(server, "/js/app.js")[0], 200)
        self.assertEqual(self.call(server, "/login")[0], 200)

    def test_a_stale_cookie_goes_back_to_the_door(self):
        server = self.start()
        status, headers, _ = self.call(server, "/",
                                       headers={"Cookie": "awcs_session=not-a-session"})
        self.assertEqual(status, 303)
        self.assertEqual(headers["location"], "/login?next=/")

    def test_the_door_remembers_where_you_were_going(self):
        server = self.start()
        status, _, body = self.call(server, "/login?next=/timeline")
        self.assertEqual(status, 200)
        self.assertIn(b'name=next value="/timeline"', body)

        status, headers, _ = self.call(
            server, "/login", "POST", headers=FORM,
            body=self.form(username="admin", password=PASSWORD, next="/timeline"))
        self.assertEqual(status, 303)
        self.assertEqual(headers["location"], "/timeline")

    def test_an_offsite_next_is_ignored(self):
        server = self.start()
        for value in ("//evil.example/", "https://evil.example/", "/\\evil",
                      "javascript:alert(1)"):
            status, headers, _ = self.call(
                server, "/login", "POST", headers=FORM,
                body=self.form(username="admin", password=PASSWORD, next=value))
            self.assertEqual(status, 303, value)
            self.assertEqual(headers["location"], "/", value)

    # -- the page ---------------------------------------------------------
    def test_root_serves_the_shell_uncached(self):
        server = self.start()
        cookie = self.sign_in(server)
        status, headers, body = self.call(server, "/", headers={"Cookie": cookie})
        self.assertEqual(status, 200)
        # Byte for byte what the build ships: the r5.0 runtime no longer injects
        # anything into the shell (the AWQL notice is gone, /query/ works).
        self.assertEqual(body, SHELL)
        self.assertNotIn(b"awcs-activity-note", body)
        self.assertNotIn(b"awcs-notice.js", body)
        self.assertIn("text/html", headers["content-type"])
        self.assertEqual(headers["cache-control"], "no-store")
        self.assertEqual(headers["content-length"], str(len(body)))
        self.assert_no_server_error()

    def test_the_removed_notice_route_is_gone(self):
        server = self.start()
        status, _headers, body = self.call(server, "/awcs-notice.js")
        self.assertEqual(status, 404)
        self.assertNotIn(b"awcs-activity-note", body)

    def test_a_deep_link_falls_back_to_the_shell(self):
        server = self.start()
        cookie = self.sign_in(server)
        for path in ("/timeline", "/activity", "/buckets/aw-watcher-window_pc-1"):
            status, headers, body = self.call(server, path, headers={"Cookie": cookie})
            self.assertEqual(status, 200, path)
            self.assertEqual(body, SHELL, path)

    def test_assets_are_served_with_their_type_and_bytes(self):
        server = self.start()
        status, headers, body = self.call(server, "/js/app.js")
        self.assertEqual(status, 200)
        self.assertEqual(body, BUNDLE)
        self.assertIn("javascript", headers["content-type"])
        self.assertEqual(headers["content-length"], str(len(BUNDLE)))
        self.assertIn("max-age", headers["cache-control"])

        status, headers, _ = self.call(server, "/css/app.css")
        self.assertEqual(status, 200)
        self.assertIn("text/css", headers["content-type"])

    def test_a_missing_asset_is_a_json_404_not_the_shell(self):
        server = self.start()
        status, headers, body = self.call(server, "/js/nope.js")
        self.assertEqual(status, 404)
        self.assertEqual(json.loads(body), {"error": "not found"})
        self.assertIn("application/json", headers["content-type"])

    def test_head_sends_the_length_and_no_body(self):
        server = self.start()
        status, headers, body = self.call(server, "/js/app.js", "HEAD")
        self.assertEqual(status, 200)
        self.assertEqual(body, b"")
        self.assertEqual(headers["content-length"], str(len(BUNDLE)))

    # -- nothing outside the root -----------------------------------------
    def test_traversal_is_refused(self):
        server = self.start()
        for path in ("/../secret.txt", "/js/../../secret.txt", "/..%2fsecret.txt",
                     "/%2e%2e/secret.txt"):
            status, _, body = self.call(server, path)
            self.assertIn(status, (403, 404), path)
            self.assertNotIn(b"do not serve me", body, path)

    # -- and the API still is the API -------------------------------------
    def test_api_paths_are_not_shadowed_by_the_shell(self):
        server = self.start()
        status, headers, body = self.call(server, "/api/0/info")
        self.assertEqual(status, 401)
        self.assertEqual(json.loads(body), {"error": "unauthorized"})
        self.assertIn("application/json", headers["content-type"])

    def test_writes_stay_refused_with_a_webui_configured(self):
        server = self.start()
        status, _, body = self.call(server, "/api/0/buckets", "POST",
                                    headers={"Content-Type": "application/json"},
                                    body=b"{}")
        self.assertEqual(status, 403)
        self.assertEqual(json.loads(body), {"error": "write methods are disabled"})

    # -- the human door ----------------------------------------------------
    def test_the_login_page_is_html_and_locked_down(self):
        server = self.start()
        status, headers, body = self.call(server, "/login")
        self.assertEqual(status, 200)
        self.assertIn("text/html", headers["content-type"])
        self.assertIn(b"<form method=post action=/login>", body)
        self.assertEqual(headers["cache-control"], "no-store")
        self.assertIn("default-src 'none'", headers["content-security-policy"])
        self.assert_no_server_error()

    def test_head_on_the_login_page_has_no_body(self):
        server = self.start()
        status, headers, body = self.call(server, "/login", "HEAD")
        self.assertEqual(status, 200)
        self.assertEqual(body, b"")
        self.assertGreater(int(headers["content-length"]), 0)

    def test_a_correct_password_becomes_a_session_cookie(self):
        server = self.start()
        status, headers, body = self.call(server, "/login", "POST", headers=FORM,
                                          body=self.form(username="admin",
                                                         password=PASSWORD))
        self.assertEqual(status, 303)
        self.assertEqual(headers["location"], "/")
        self.assertIn("awcs_session=", headers["set-cookie"])
        self.assertIn("HttpOnly", headers["set-cookie"])
        self.assertEqual(body, b"")
        self.assert_no_server_error()

        cookie = headers["set-cookie"].split(";")[0]
        status, _, payload = self.call(server, "/api/0/info",
                                       headers={"Cookie": cookie})
        self.assertEqual(status, 200)
        self.assertIn("version", json.loads(payload))

    def test_a_wrong_password_returns_the_form_not_a_cookie(self):
        server = self.start()
        status, headers, body = self.call(server, "/login", "POST", headers=FORM,
                                          body=self.form(username="admin",
                                                         password="wrong-password"))
        self.assertEqual(status, 401)
        self.assertIn("text/html", headers["content-type"])
        self.assertIn(b"Wrong user name or password", body)
        self.assertNotIn("set-cookie", headers)
        self.assert_no_server_error()

    def test_an_unknown_field_is_refused(self):
        server = self.start()
        status, _, _ = self.call(server, "/login", "POST", headers=FORM,
                                 body=self.form(username="admin", password=PASSWORD,
                                                redirect="//evil"))
        self.assertEqual(status, 400)

    def test_a_signed_in_visitor_never_sees_the_form_again(self):
        server = self.start()
        cookie = self.sign_in(server)
        status, headers, _ = self.call(server, "/login", headers={"Cookie": cookie})
        self.assertEqual(status, 303)
        self.assertEqual(headers["location"], "/")

    def test_logout_ends_the_session(self):
        server = self.start()
        cookie = self.sign_in(server)
        status, headers, _ = self.call(server, "/logout", "POST",
                                       headers={"Cookie": cookie})
        self.assertEqual(status, 303)
        self.assertEqual(headers["location"], "/login")
        status, _, _ = self.call(server, "/api/0/info", headers={"Cookie": cookie})
        self.assertEqual(status, 401)

    def test_get_on_logout_is_refused(self):
        server = self.start()
        status, _, _ = self.call(server, "/logout")
        self.assertEqual(status, 403)

    # -- configuration -----------------------------------------------------
    def test_without_a_root_the_old_behaviour_is_unchanged(self):
        server = self.start(static_root=None)
        for path in ("/", "/login"):
            status, _, _ = self.call(server, path)
            self.assertEqual(status, 403, path)

    def test_a_root_that_is_not_a_directory_is_refused_at_construction(self):
        with self.assertRaises(ValueError):
            self.start(static_root=os.path.join(self.tmp, "missing"))


class DefaultRootTests(unittest.TestCase):
    """``/`` is aw-webui unless a v1 UI is configured (r5.0 default)."""

    def setUp(self):
        from aw_cloud_sync.http_api import ApiConfig, build_server

        self.tmp = tempfile.mkdtemp(prefix="awcs-root-")
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.dist = os.path.join(self.tmp, "dist")
        self.ui = os.path.join(self.tmp, "webui-v1")
        for folder, marker in ((self.dist, b"<div id=aw-legacy></div>"),
                               (self.ui, b"<div id=ui-v1></div>")):
            os.makedirs(folder)
            with open(os.path.join(folder, "index.html"), "wb") as handle:
                handle.write(marker)
        self.store_path = os.path.join(self.tmp, "root.duckdb")
        self.hash = hash_password(PASSWORD)
        self.build_server = build_server
        self.config = ApiConfig

    def serve(self, **overrides):
        cfg = self.config(listen="127.0.0.1:0", store=self.store_path,
                          admin_password_hash=self.hash, webui_dist=self.dist,
                          **overrides)
        server = self.build_server(cfg)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()

        def stop():
            server.shutdown()
            server.server_close()
            thread.join(timeout=5)
            server.store.close()

        self.addCleanup(stop)
        return server

    def test_without_webui_v1_the_root_is_aw_webui(self):
        server = self.serve()
        connection = http.client.HTTPConnection("127.0.0.1", server.server_address[1],
                                                timeout=10)
        try:
            connection.request("POST", "/login",
                               body=urlencode({"username": "admin",
                                               "password": PASSWORD}).encode(),
                               headers=FORM)
            reply = connection.getresponse()
            reply.read()
            cookie = reply.getheader("Set-Cookie").split(";")[0]
            connection.request("GET", "/", headers={"Cookie": cookie})
            page = connection.getresponse()
            body = page.read()
        finally:
            connection.close()
        self.assertEqual(page.status, 200)
        self.assertIn(b"aw-legacy", body)
        self.assertNotIn(b"ui-v1", body)

    def test_a_configured_webui_v1_still_owns_the_root(self):
        server = self.serve(webui_v1=self.ui)
        connection = http.client.HTTPConnection("127.0.0.1", server.server_address[1],
                                                timeout=10)
        try:
            connection.request("POST", "/login",
                               body=urlencode({"username": "admin",
                                               "password": PASSWORD}).encode(),
                               headers=FORM)
            reply = connection.getresponse()
            reply.read()
            cookie = reply.getheader("Set-Cookie").split(";")[0]
            connection.request("GET", "/", headers={"Cookie": cookie})
            page = connection.getresponse()
            body = page.read()
        finally:
            connection.close()
        self.assertEqual(page.status, 200)
        self.assertIn(b"ui-v1", body)
        self.assertNotIn(b"aw-legacy", body)


if __name__ == "__main__":
    unittest.main()
