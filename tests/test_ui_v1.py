"""The v1 UI (`webui-v1/`) as served: login-gated shell, flat assets, no network.

These tests use the real ``webui-v1`` directory (not a fixture) because the point
is the shipped page: it must be reachable only through the door, its assets must
be exactly the flat names ``/assets/v1/<name>`` can serve, and nothing in it may
point at another host -- the LAN has no reliable CDN, and a page that silently
fetches one breaks offline.

The JS parse check uses ``node --check`` when Node is installed, then the pure
Python ``esprima`` parser, and skips with a reason when neither exists (this
project's toolchain is Python-only by default).
"""
import http.client
import os
import re
import shutil
import subprocess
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

UI_ROOT = os.path.realpath(os.path.join(os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))), "webui-v1"))

#: Served files, in the order the page loads them.
ASSETS = ("index.html", "styles.css", "charts.js", "app.js")

#: The SVG namespace is an identifier, not a request: ``createElementNS`` needs
#: the literal string, and it is the only ``http://`` allowed in these files.
NAMESPACE = "http://www.w3.org/2000/svg"

#: Hash routes the shell must know about (contract section 9).
ROUTES = ("overview", "apps", "titles", "hours", "events", "settings")


def read(name: str) -> str:
    with open(os.path.join(UI_ROOT, name), "r", encoding="utf-8") as handle:
        return handle.read()


def strip_namespaces(text: str) -> str:
    return text.replace(NAMESPACE, "")


class UiV1StaticTests(unittest.TestCase):
    """Everything that can be checked without an HTTP server."""

    def test_the_ui_files_exist(self):
        for name in ASSETS:
            path = os.path.join(UI_ROOT, name)
            self.assertTrue(os.path.isfile(path), name)
            self.assertGreater(os.path.getsize(path), 0, name)
        # Dev-only files live in a sub-directory, which the flat mount never serves.
        self.assertTrue(os.path.isfile(os.path.join(UI_ROOT, "dev", "devmock.py")))
        self.assertFalse(os.path.isfile(os.path.join(UI_ROOT, "devmock.py")))

    def test_no_external_addresses(self):
        """No CDN, no fonts, no analytics: the page loads offline."""
        pattern = re.compile(r"https?://[^\s\"'()<>]+")
        for name in ASSETS:
            found = [match.group(0) for match in pattern.finditer(strip_namespaces(read(name)))]
            self.assertEqual([], found, f"{name} points outside the deployment")

    def test_the_shell_only_loads_its_own_flat_assets(self):
        html = read("index.html")
        referenced = re.findall(r'(?:src|href)="([^"]+)"', html)
        local = [ref for ref in referenced if ref.startswith("/assets/v1/")]
        # A ``?v=<build>`` query busts the 5-minute static cache after a deploy:
        # the shell is no-store, so a new shell always asks for the new assets.
        names = sorted(ref.split("?")[0] for ref in local)
        self.assertEqual(names, sorted(["/assets/v1/styles.css",
                                        "/assets/v1/charts.js",
                                        "/assets/v1/app.js"]))
        for ref in local:
            self.assertIn("?v=", ref, "every asset URL carries its build stamp")
            name = ref[len("/assets/v1/"):].split("?")[0]
            self.assertNotIn("/", name, "the mount is flat: no sub-directories")
            self.assertTrue(os.path.isfile(os.path.join(UI_ROOT, name)), ref)
        # Everything else is an in-page target: no scheme, no protocol-relative.
        for ref in referenced:
            self.assertTrue(ref.startswith("/") or ref.startswith("#") or ref.startswith("data:"), ref)

    def test_every_route_has_a_nav_entry_and_a_renderer(self):
        html = read("index.html")
        js = read("app.js")
        for route in ROUTES:
            self.assertIn(f'href="#/{route}"', html)
            self.assertIn(f'data-route="{route}"', html)
            self.assertIn(f"'{route}'" if route not in ("overview", "apps")
                          else f"{route}:", js)
        for function in ("renderOverview", "renderApps", "renderTitles", "renderHours",
                         "renderEvents", "renderSettings"):
            self.assertIn("function " + function, js)
    def test_the_ui_reads_only_api_v1(self):
        js = read("app.js")
        self.assertIn("var API = '/api/1'", js)
        for endpoint in ("/meta", "/report", "/timeseries", "/summary", "/events", "/export.csv"):
            self.assertIn("'" + endpoint, js, endpoint)
        # The contract forbids paging /api/0/events to build a total.
        self.assertNotIn("/api/0/events", js)
        self.assertNotIn("/api/0/top", js)

    def test_the_export_button_points_at_the_csv_endpoint(self):
        js = read("app.js")
        self.assertIn("download href", read("index.html") + js)
        self.assertIn("API + '/export.csv?'", js)

    def test_durations_and_counts_are_formatted_tabular(self):
        css = read("styles.css")
        self.assertIn("font-variant-numeric: tabular-nums", css)
        self.assertIn("--row: 34px", css)
        self.assertIn("position: sticky", css)
        self.assertIn("aria-sort", read("app.js"))

    def test_javascript_parses(self):
        node = shutil.which("node")
        if node:
            for name in ("app.js", "charts.js"):
                result = subprocess.run([node, "--check", os.path.join(UI_ROOT, name)],
                                        capture_output=True, text=True)
                self.assertEqual(0, result.returncode, result.stderr)
            return
        try:
            import esprima
        except ImportError:
            self.skipTest("no node and no esprima: JS parse check skipped")
        for name in ("app.js", "charts.js"):
            try:
                esprima.parseScript(read(name))
            except Exception as error:  # noqa: BLE001 - report whatever the parser said
                self.fail(f"{name} does not parse: {error}")


class UiV1ServedTests(unittest.TestCase):
    """The HTTP side: the door, the shell, and one asset per type."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="awcs-ui-v1-tests-")
        cls.dist = os.path.join(cls.tmp, "dist")
        os.makedirs(cls.dist)
        with open(os.path.join(cls.dist, "index.html"), "wb") as handle:
            handle.write(b"<!doctype html><div id=aw-legacy></div>")
        cls.store = DuckStore(os.path.join(cls.tmp, "ui.duckdb"))
        cls.password_hash = hash_password(PASSWORD)

    @classmethod
    def tearDownClass(cls):
        cls.store.close()
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def start(self):
        api = ReadApi(self.store, settings={}, max_events=MAX_EVENTS)
        server = make_server(("127.0.0.1", 0), api,
                             AdminAuth(self.password_hash), ReaderAuth(),
                             static_root=self.dist, ui_v1_root=UI_ROOT)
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
        self.assertEqual(303, status, body)
        return headers["set-cookie"].split(";")[0]

    def test_root_goes_through_the_door(self):
        server = self.start()
        status, headers, body = self.call(server, "/")
        self.assertEqual(303, status)
        self.assertEqual("/login?next=/", headers["location"])
        self.assertEqual(b"", body)

    def test_assets_are_plain_files_and_the_shell_is_not(self):
        """CSS/JS are public static files (no data); only the shell is gated.

        That matches aw-webui: a cached stylesheet is not a secret, and gating it
        would break the login page's own assets.
        """
        server = self.start()
        status, _, _ = self.call(server, "/")
        self.assertEqual(303, status)
        for name in ASSETS[1:]:
            status, headers, body = self.call(server, "/assets/v1/" + name)
            self.assertEqual(200, status, name)
            self.assertNotIn(b"<html", body.lower(), name)

    def test_the_shell_is_served_at_root_after_login(self):
        server = self.start()
        cookie = self.sign_in(server)
        status, headers, body = self.call(server, "/", headers={"Cookie": cookie})
        self.assertEqual(200, status)
        self.assertIn("text/html", headers["content-type"])
        text = body.decode("utf-8")
        self.assertIn('id="view"', text)
        self.assertNotIn("aw-legacy", text)
        self.assertIn("/assets/v1/app.js", text)

    def test_every_asset_comes_back_with_the_right_type(self):
        server = self.start()
        cookie = self.sign_in(server)
        expected = {"index.html": "text/html", "styles.css": "text/css",
                    "charts.js": "javascript", "app.js": "javascript"}
        for name, content_type in expected.items():
            status, headers, body = self.call(server, "/assets/v1/" + name,
                                              headers={"Cookie": cookie})
            self.assertEqual(200, status, name)
            self.assertIn(content_type, headers["content-type"], name)
            self.assertGreater(len(body), 0, name)

    def test_the_served_shell_has_no_external_host(self):
        server = self.start()
        cookie = self.sign_in(server)
        pattern = re.compile(r"https?://[^\s\"'()<>]+")
        for name in ASSETS:
            status, _, body = self.call(server, "/assets/v1/" + name,
                                        headers={"Cookie": cookie})
            self.assertEqual(200, status, name)
            text = strip_namespaces(body.decode("utf-8"))
            self.assertEqual([], pattern.findall(text), name)

    def test_the_v1_space_cannot_reach_past_its_root(self):
        server = self.start()
        cookie = self.sign_in(server)
        for path in ("/assets/v1/../dist/index.html", "/assets/v1/..%2Fdist%2Findex.html",
                     "/assets/v1/devmock.py", "/assets/v1/sub/app.js"):
            status, _, body = self.call(server, path, headers={"Cookie": cookie})
            self.assertIn(status, (403, 404), path)
            self.assertNotIn(b"aw-legacy", body, path)


if __name__ == "__main__":
    unittest.main()
