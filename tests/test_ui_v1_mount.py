"""The v1 UI owns ``/`` and ``/assets/v1/``; aw-webui keeps every other path.

The mount is deliberately narrow and opt-in: a UI directory without an
``index.html`` is ignored, so a half-copied deployment never replaces the page
with a 404. These tests pin that boundary (including traversal) without
depending on the real ``webui-v1`` contents.
"""
import http.client
import json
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

PASSWORD = "ui-v1-password"
FORM = {"Content-Type": "application/x-www-form-urlencoded"}


class UiV1MountTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="awcs-ui-v1-")
        cls.dist = os.path.join(cls.tmp, "dist")
        cls.ui = os.path.join(cls.tmp, "webui-v1")
        os.makedirs(cls.dist)
        os.makedirs(cls.ui)
        with open(os.path.join(cls.dist, "index.html"), "wb") as handle:
            handle.write(b"<!doctype html><div id=aw-legacy></div>")
        with open(os.path.join(cls.ui, "index.html"), "wb") as handle:
            handle.write(b"<!doctype html><div id=ui-v1></div>")
        with open(os.path.join(cls.ui, "app.js"), "wb") as handle:
            handle.write(b"console.log('v1');")
        cls.secret = os.path.join(cls.tmp, "secret.txt")
        with open(cls.secret, "w", encoding="utf-8") as handle:
            handle.write("do not serve me")

        cls.store = DuckStore(os.path.join(cls.tmp, "ui.duckdb"))
        cls.password_hash = hash_password(PASSWORD)

    @classmethod
    def tearDownClass(cls):
        cls.store.close()
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def start(self, ui_root="default"):
        api = ReadApi(self.store, settings={}, max_events=MAX_EVENTS)
        server = make_server(("127.0.0.1", 0), api,
                             AdminAuth(self.password_hash), ReaderAuth(),
                             static_root=self.dist,
                             ui_v1_root=self.ui if ui_root == "default" else ui_root)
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

    def sign_in(self, server):
        status, headers, body = self.call(
            server, "/login", "POST", headers=FORM,
            body=urlencode({"username": "admin", "password": PASSWORD}).encode())
        self.assertEqual(status, 303, body)
        return headers["set-cookie"].split(";")[0]

    def test_root_is_the_v1_shell_and_assets_come_from_the_v1_root(self):
        server = self.start()
        cookie = self.sign_in(server)
        status, headers, body = self.call(server, "/", headers={"Cookie": cookie})
        self.assertEqual(status, 200)
        self.assertIn(b"ui-v1", body)
        self.assertNotIn(b"aw-legacy", body)
        status, headers, body = self.call(server, "/assets/v1/app.js")
        self.assertEqual(status, 200)
        self.assertEqual(body, b"console.log('v1');")
        self.assertIn("javascript", headers["content-type"])

    def test_the_v1_root_still_goes_through_the_door(self):
        server = self.start()
        status, headers, body = self.call(server, "/")
        self.assertEqual(status, 303)
        self.assertEqual(headers["location"], "/login?next=/")
        self.assertEqual(body, b"")

    def test_aw_webui_keeps_every_other_path(self):
        server = self.start()
        cookie = self.sign_in(server)
        for path in ("/timeline", "/buckets/x", "/settings"):
            status, headers, body = self.call(server, path, headers={"Cookie": cookie})
            self.assertEqual(status, 200, path)
            self.assertIn(b"aw-legacy", body, path)

    def test_the_v1_space_cannot_escape_its_root(self):
        server = self.start()
        for path in ("/assets/v1/../secret.txt", "/assets/v1/..%2Fsecret.txt",
                     "/assets/v1/", "/assets/v1/sub/app.js"):
            status, headers, body = self.call(server, path)
            self.assertIn(status, (403, 404), path)
            self.assertNotIn(b"do not serve me", body, path)

    def test_a_ui_root_without_index_is_ignored(self):
        empty = os.path.join(self.tmp, "empty-ui")
        os.makedirs(empty, exist_ok=True)
        server = self.start(ui_root=empty)
        cookie = self.sign_in(server)
        status, headers, body = self.call(server, "/", headers={"Cookie": cookie})
        self.assertEqual(status, 200)
        self.assertIn(b"aw-legacy", body)


if __name__ == "__main__":
    unittest.main()
