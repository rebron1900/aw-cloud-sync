"""Read-only REST proxy tests (r4.8).

Runs a real upstream AW stub and a real front server, so header/streaming
behaviour is exercised at the wire level. Synthetic data only.

    PYTHONPATH=src python3 -m unittest tests.test_read_proxy -v
"""
from __future__ import annotations

from contextlib import contextmanager
import gzip
import hashlib
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import threading
import time
import unittest
from urllib.parse import parse_qs, urlsplit

from aw_cloud_sync.read_proxy import ReadProxy


def digest(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


READER = "grafana"
READER_TOKEN = "reader-token-" + "a" * 32
DEVICE = "pc-a"
DEVICE_TOKEN = "device-token-" + "b" * 32
AW_TOKEN = "aw-upstream-token-" + "c" * 32
ALLOWED = "aw-watcher-window_host"
OTHER = "aw-watcher-afk_host"
GZIP_BODY = gzip.compress(b'{"export":true,"rows":[1,2,3]}')


class _Quiet(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *_args):
        pass


class FakeAw:
    """Minimal AW surface plus request recording and deliberate slow routes."""

    def __init__(self):
        self.requests: list[dict] = []
        self.lock = threading.Lock()
        owner = self

        class Handler(_Quiet):
            protocol_version = "HTTP/1.1"
            timeout = 10

            def do_GET(self):
                owner._handle(self, "GET")

            def do_HEAD(self):
                owner._handle(self, "HEAD")

            def do_POST(self):
                owner._handle(self, "POST")

            def do_PUT(self):
                owner._handle(self, "PUT")

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        host, port = self.server.server_address
        self.url = f"http://{host}:{port}"

    def close(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=10)

    def last(self) -> dict:
        with self.lock:
            return self.requests[-1]

    def _handle(self, handler, method):
        split = urlsplit(handler.path)
        length = int(handler.headers.get("Content-Length") or 0)
        body = handler.rfile.read(length) if length else b""
        with self.lock:
            self.requests.append({
                "method": method, "path": split.path,
                "query": parse_qs(split.query, keep_blank_values=True),
                "headers": dict(handler.headers.items()), "body": body,
            })
        parts = split.path.strip("/").split("/")
        if parts[:2] != ["api", "0"]:
            return self._send(handler, 404, b'{"error":"no route"}')
        rest = parts[2:]
        try:
            if rest == ["buckets"]:
                self._json(handler, 200, {
                    ALLOWED: {"id": ALLOWED, "type": "currentwindow"},
                    OTHER: {"id": OTHER, "type": "afk"},
                }, cookie=True)
            elif rest and rest[0] == "buckets" and len(rest) >= 2:
                self._bucket(handler, method, rest[1], rest[2:], split.query)
            elif rest == ["export"]:
                self._export(handler, "global")
            elif rest == ["events", "count"]:
                self._json(handler, 200, 7)
            elif rest == ["info"]:
                self._json(handler, 200, {"version": "stub"})
            elif rest == ["settings"]:
                self._json(handler, 200, {"theme": "dark",
                                          "landingpage": "/buckets/" + OTHER})
            elif len(rest) == 2 and rest[0] == "settings":
                self._json(handler, 200, {"key": rest[1]})
            elif rest == ["query"]:
                self._query(handler, body)
            else:
                self._send(handler, 404, b'{"error":"no route"}')
        except (BrokenPipeError, ConnectionResetError):
            pass

    def _bucket(self, handler, method, bucket, suffix, query):
        if bucket == "missing":
            return self._send(handler, 404, b'{"error":"no bucket"}')
        if bucket == "boom":
            return self._send(handler, 500, b'{"error":"upstream exploded"}')
        if not suffix:
            return self._json(handler, 200, {"id": bucket, "type": "stub"})
        if suffix == ["events"]:
            if bucket == "slow":
                time.sleep(1.5)
            if bucket == "slowhead":
                time.sleep(1.5)
            return self._json(handler, 200, [{"id": 1, "bucket": bucket}])
        if suffix == ["events", "count"]:
            return self._json(handler, 200, 3)
        if suffix == ["export"]:
            return self._export(handler, bucket)
        return self._send(handler, 404, b'{"error":"no route"}')

    def _export(self, handler, bucket):
        if bucket == "slowhead":
            time.sleep(1.5)
        if bucket == "slowbody":
            handler.send_response(200)
            handler.send_header("Content-Type", "application/json")
            handler.send_header("Content-Encoding", "gzip")
            handler.send_header("Connection", "X-Hop")
            handler.send_header("X-Hop", "should-not-pass")
            handler.send_header("Set-Cookie", "session=secret")
            handler.send_header("Server", "upstream/1.0")
            handler.end_headers()
            handler.wfile.flush()
            time.sleep(1.5)
            handler.wfile.write(GZIP_BODY)
            handler.wfile.flush()
            handler.close_connection = True
            return
        handler.send_response(200)
        handler.send_header("Content-Type", "application/json")
        handler.send_header("Content-Encoding", "gzip")
        handler.send_header("Content-Length", str(len(GZIP_BODY)))
        handler.send_header("Connection", "X-Hop")
        handler.send_header("X-Hop", "should-not-pass")
        handler.send_header("Set-Cookie", "session=secret")
        handler.send_header("Server", "upstream/1.0")
        handler.end_headers()
        handler.wfile.write(GZIP_BODY)
        handler.close_connection = True

    def _query(self, handler, body):
        if b"slow" in body:
            time.sleep(1.5)
        self._json(handler, 200, {"received": len(body)})

    def _json(self, handler, status, value, cookie=False):
        payload = json.dumps(value).encode()
        self._send(handler, status, payload, cookie)

    def _send(self, handler, status, payload, cookie=False):
        handler.send_response(status)
        handler.send_header("Content-Type", "application/json")
        handler.send_header("Content-Length", str(len(payload)))
        if cookie:
            handler.send_header("Set-Cookie", "session=secret")
            handler.send_header("Server", "upstream/1.0")
        handler.end_headers()
        if handler.command != "HEAD":
            handler.wfile.write(payload)
        handler.close_connection = True


def make_front(proxy: ReadProxy):
    class Handler(_Quiet):
        protocol_version = "HTTP/1.1"
        timeout = 15

        def _run(self):
            if not proxy.handle(self):
                self.send_error(503, "proxy disabled")

        do_GET = _run
        do_HEAD = _run
        do_POST = _run
        do_PUT = _run
        do_DELETE = _run
        do_PATCH = _run

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    server.daemon_threads = True
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, thread


class ProxyTestCase(unittest.TestCase):
    def setUp(self):
        self.aw = FakeAw()
        self.fronts = []
        self.addCleanup(self._cleanup)

    def _cleanup(self):
        for server, thread in self.fronts:
            server.shutdown()
            server.server_close()
            thread.join(timeout=10)
        self.aw.close()

    def proxy(self, *, readers=None, devices=None, allow=False,
              url=None, read_concurrency=8, **kwargs):
        if readers is None:
            readers = {READER: {"token_sha256": digest(READER_TOKEN)}}
        if devices is None:
            devices = {DEVICE: digest(DEVICE_TOKEN)}
        instance = ReadProxy(readers, devices,
                             {"url": url or self.aw.url, "token": AW_TOKEN},
                             allow, read_concurrency, **kwargs)
        server, thread = make_front(instance)
        self.fronts.append((server, thread))
        return instance, server.server_address[1]

    def call(self, port, method, path, token=READER_TOKEN, body=None,
             headers=None, timeout=15):
        connection = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
        request = dict(headers or {})
        if token is not None:
            request.setdefault("Authorization", "Bearer " + token)
        try:
            connection.request(method, path, body=body, headers=request)
            response = connection.getresponse()
            return response.status, dict(response.getheaders()), response.read()
        finally:
            connection.close()


class DisabledTests(ProxyTestCase):
    def test_no_readers_is_fully_disabled(self):
        instance, port = self.proxy(readers={}, allow=True)
        self.assertFalse(instance.enabled)
        status, _, _ = self.call(port, "GET", "/api/0/buckets", token=None)
        self.assertEqual(status, 503)
        self.assertEqual(instance.snapshot()["requests"], 0)

    def test_reader_required_to_enable(self):
        instance, _port = self.proxy()
        self.assertTrue(instance.enabled)


class AuthTests(ProxyTestCase):
    def test_missing_and_bad_tokens_are_401(self):
        _instance, port = self.proxy()
        for token in (None, "wrong-" + "x" * 40):
            with self.subTest(token=token):
                status, _, _ = self.call(port, "GET", "/api/0/buckets", token=token)
                self.assertEqual(status, 401)
        # A real device credential is authenticated but not allowed to read.
        status, _, _ = self.call(port, "GET", "/api/0/buckets", token=DEVICE_TOKEN)
        self.assertEqual(status, 403)
        self.assertEqual(self.aw.requests, [])

    def test_malformed_schemes_are_401(self):
        _instance, port = self.proxy()
        for value in ("Basic abc", "Bearer", "bearer  " + READER_TOKEN,
                      "Bearerx " + READER_TOKEN, "Bearer " + READER_TOKEN + " x"):
            with self.subTest(value=value):
                status, _, _ = self.call(port, "GET", "/api/0/buckets", token=None,
                                         headers={"Authorization": value})
                self.assertEqual(status, 401)

    def test_lowercase_bearer_is_accepted(self):
        _instance, port = self.proxy()
        status, _, _ = self.call(port, "GET", "/api/0/buckets", token=None,
                                 headers={"Authorization": "bearer " + READER_TOKEN})
        self.assertEqual(status, 200)

    def test_reader_is_a_separate_credential_from_devices(self):
        _instance, port = self.proxy()
        status, _, _ = self.call(port, "GET", "/api/0/buckets", token=DEVICE_TOKEN)
        self.assertEqual(status, 403)
        self.assertEqual(self.aw.requests, [])
        allowed, second = self.proxy(allow=True)
        status, _, _ = self.call(second, "GET", "/api/0/buckets", token=DEVICE_TOKEN)
        self.assertEqual(status, 200)
        # ... but a device token still cannot upload.
        status, _, _ = self.call(second, "POST", "/v1/batches", token=DEVICE_TOKEN,
                                 body=b"{}")
        self.assertEqual(status, 403)


class RouteTests(ProxyTestCase):
    def test_upload_and_unknown_routes_are_403(self):
        _instance, port = self.proxy()
        for method, path in [("POST", "/v1/batches"), ("POST", "/v1/settings"),
                             ("GET", "/v1/batches"), ("GET", "/api/0/buckets/x/events/1"),
                             ("GET", "/api/0/buckets/x/events/count/extra"),
                             ("GET", "/api/0/settings/a/b"), ("POST", "/api/0/buckets"),
                             ("DELETE", "/api/0/buckets"), ("PUT", "/api/0/buckets/x"),
                             ("GET", "/healthz"), ("GET", "/api/1/buckets")]:
            with self.subTest(method=method, path=path):
                status, _, _ = self.call(port, method, path, body=b"{}")
                self.assertEqual(status, 403)

    def test_method_is_checked_after_authentication(self):
        _instance, port = self.proxy()
        status, _, _ = self.call(port, "PUT", "/api/0/buckets", token="x" * 40)
        self.assertEqual(status, 401)

    def test_path_ambiguity_is_rejected(self):
        _instance, port = self.proxy()
        for path in ("/api/0/buckets/../export", "/api/0/buckets//export",
                     "/api/0/buckets/%61w-watcher-window_host",
                     "/api/0/buckets/aw%2Dwatcher-window_host",
                     "/api/0/buckets\\..\\export", "/api/0/buckets/./x",
                     "/api/0/buckets/aw-watcher-window_host%00"):
            with self.subTest(path=path):
                status, _, _ = self.call(port, "GET", path)
                self.assertEqual(status, 403)

    def test_upstream_errors_pass_through(self):
        _instance, port = self.proxy()
        status, _, body = self.call(port, "GET", "/api/0/buckets/missing")
        self.assertEqual(status, 404)
        self.assertIn(b"no bucket", body)
        status, _, _ = self.call(port, "GET", "/api/0/buckets/boom")
        self.assertEqual(status, 500)


class BucketScopeTests(ProxyTestCase):
    def scoped(self):
        return self.proxy(readers={READER: {
            "token_sha256": digest(READER_TOKEN), "buckets": [ALLOWED]}})

    def test_list_is_filtered(self):
        _instance, port = self.proxy()
        status, _, body = self.call(port, "GET", "/api/0/buckets")
        self.assertEqual(status, 200)
        self.assertIn(OTHER.encode(), body)

        _scoped, port = self.scoped()
        status, _, body = self.call(port, "GET", "/api/0/buckets")
        self.assertEqual(status, 200)
        listed = json.loads(body)
        self.assertEqual(set(listed), {ALLOWED})

    def test_scoped_reader_cannot_read_other_buckets(self):
        _instance, port = self.scoped()
        for path in (f"/api/0/buckets/{OTHER}", f"/api/0/buckets/{OTHER}/events",
                     f"/api/0/buckets/{OTHER}/events/count",
                     f"/api/0/buckets/{OTHER}/export",
                     f"/api/0/events/count?bucket_id={OTHER}"):
            with self.subTest(path=path):
                status, _, _ = self.call(port, "GET", path)
                self.assertEqual(status, 403)
        status, _, _ = self.call(port, "GET", f"/api/0/buckets/{ALLOWED}")
        self.assertEqual(status, 200)

    def test_scoped_reader_cannot_reach_global_export_query_or_settings(self):
        _instance, port = self.scoped()
        status, _, _ = self.call(port, "GET", "/api/0/export")
        self.assertEqual(status, 403)
        status, _, _ = self.call(port, "POST", "/api/0/query/",
                                 body=b'{"query":["bucket",{"bucket_id":"x"}]}',
                                 headers={"Content-Type": "application/json"})
        self.assertEqual(status, 403)
        status, _, _ = self.call(port, "GET", "/api/0/settings")
        self.assertEqual(status, 403)
        status, _, _ = self.call(port, "GET", "/api/0/settings/theme")
        self.assertEqual(status, 403)

    def test_unscoped_reader_gets_global_paths(self):
        _instance, port = self.proxy()
        status, _, body = self.call(port, "GET", "/api/0/settings")
        self.assertEqual(status, 200)
        self.assertIn(b"landingpage", body)
        status, _, _ = self.call(port, "GET", "/api/0/settings/theme")
        self.assertEqual(status, 200)
        status, _, body = self.call(port, "GET", "/api/0/export")
        self.assertEqual(status, 200)
        self.assertEqual(body, GZIP_BODY)


class EventsTests(ProxyTestCase):
    def test_limit_is_injected_and_bounded(self):
        _instance, port = self.proxy()
        status, _, _ = self.call(port, "GET", f"/api/0/buckets/{ALLOWED}/events")
        self.assertEqual(status, 200)
        self.assertEqual(self.aw.last()["query"]["limit"], ["1000"])

        status, _, _ = self.call(port, "GET",
                                 f"/api/0/buckets/{ALLOWED}/events?limit=5000")
        self.assertEqual(status, 200)
        self.assertEqual(self.aw.last()["query"]["limit"], ["5000"])

        for limit in ("10001", "0", "-1", "abc", "10.0"):
            with self.subTest(limit=limit):
                status, _, _ = self.call(
                    port, "GET", f"/api/0/buckets/{ALLOWED}/events?limit={limit}")
                self.assertEqual(status, 403)

    def test_unknown_and_duplicate_parameters_are_refused(self):
        _instance, port = self.proxy()
        for query in ("filter_afk=true", "start=2026-01-01T00:00:00Z&start=2026-01-02T00:00:00Z",
                      "start=2026-01-01T00:00:00Z&start=", "%73tart=2026-01-01T00:00:00Z"):
            with self.subTest(query=query):
                status, _, _ = self.call(
                    port, "GET", f"/api/0/buckets/{ALLOWED}/events?{query}")
                self.assertEqual(status, 403)

    def test_bad_instants_are_refused(self):
        _instance, port = self.proxy()
        for query in ("start=yesterday", "start=2026-01-01T00:00:00",
                      "start=2026-01-01T00:00:00Z&end=nope"):
            with self.subTest(query=query):
                status, _, _ = self.call(
                    port, "GET", f"/api/0/buckets/{ALLOWED}/events?{query}")
                self.assertEqual(status, 403)

    def test_since_floor_requires_explicit_start(self):
        since = "2026-01-01T00:00:00Z"
        _instance, port = self.proxy(readers={READER: {
            "token_sha256": digest(READER_TOKEN), "since_ns": 1767225600 * 10**9}})
        status, _, _ = self.call(port, "GET", f"/api/0/buckets/{ALLOWED}/events")
        self.assertEqual(status, 403)
        status, _, _ = self.call(
            port, "GET", f"/api/0/buckets/{ALLOWED}/events?start=2020-01-01T00:00:00Z")
        self.assertEqual(status, 403)
        status, _, _ = self.call(
            port, "GET", f"/api/0/buckets/{ALLOWED}/events?start={since}")
        self.assertEqual(status, 200)

    def test_since_floor_accepts_single_encoded_instant(self):
        _instance, port = self.proxy(readers={READER: {
            "token_sha256": digest(READER_TOKEN), "since_ns": 1767225600 * 10**9}})
        status, _, _ = self.call(
            port, "GET",
            f"/api/0/buckets/{ALLOWED}/events?start=2026-01-01T00%3A00%3A00Z")
        self.assertEqual(status, 200)
        status, _, _ = self.call(
            port, "GET",
            f"/api/0/buckets/{ALLOWED}/events?start=2026-01-01T00%253A00%253A00Z")
        self.assertEqual(status, 403)

    def test_since_floor_blocks_unprovable_history_reads(self):
        _instance, port = self.proxy(readers={READER: {
            "token_sha256": digest(READER_TOKEN), "since_ns": 1767225600 * 10**9}})
        status, _, _ = self.call(port, "GET", "/api/0/export")
        self.assertEqual(status, 403)
        status, _, _ = self.call(port, "GET", f"/api/0/buckets/{ALLOWED}/export")
        self.assertEqual(status, 403)
        status, _, _ = self.call(port, "GET", f"/api/0/buckets/{ALLOWED}/events/count")
        self.assertEqual(status, 403)
        status, _, _ = self.call(port, "GET", f"/api/0/events/count?bucket_id={ALLOWED}")
        self.assertEqual(status, 403)
        status, _, _ = self.call(port, "POST", "/api/0/query/", body=b"{}",
                                 headers={"Content-Type": "application/json"})
        self.assertEqual(status, 403)

    def test_counts(self):
        _instance, port = self.proxy()
        status, _, body = self.call(port, "GET", f"/api/0/buckets/{ALLOWED}/events/count")
        self.assertEqual((status, body), (200, b"3"))
        # The global count is deliberately not routed. Measured against a live
        # aw-webui: it only asks for /settings, /info, /buckets/ and per-bucket
        # events, so nothing needs this endpoint -- and it is a whole-table
        # aggregate, the most expensive read a reader token could ask for. The
        # bucket-scoped count above is the only count the interface uses.
        status, _, _ = self.call(port, "GET", f"/api/0/events/count?bucket_id={ALLOWED}")
        self.assertEqual(status, 403)
        status, _, _ = self.call(port, "GET", "/api/0/events/count")
        self.assertEqual(status, 403)


class ForwardingTests(ProxyTestCase):
    def test_streamed_export_is_not_buffered_or_decoded(self):
        _instance, port = self.proxy()
        status, headers, body = self.call(port, "GET", "/api/0/export")
        self.assertEqual(status, 200)
        self.assertEqual(body, GZIP_BODY)
        self.assertEqual(headers.get("Content-Encoding"), "gzip")
        self.assertEqual(headers.get("Cache-Control"), "no-store")
        self.assertNotIn("Set-Cookie", headers)
        self.assertNotIn("Server", headers)
        self.assertNotIn("X-Hop", headers)

    def test_aw_token_is_used_and_caller_token_is_not_forwarded(self):
        _instance, port = self.proxy()
        status, _, _ = self.call(port, "GET", "/api/0/buckets")
        self.assertEqual(status, 200)
        seen = self.aw.last()
        self.assertEqual(seen["headers"].get("Authorization"), "Bearer " + AW_TOKEN)
        self.assertNotIn(READER_TOKEN, json.dumps(seen["headers"]))

    def test_head_has_no_body(self):
        _instance, port = self.proxy()
        status, headers, body = self.call(port, "HEAD", "/api/0/buckets")
        self.assertEqual(status, 200)
        self.assertEqual(body, b"")
        length = int(headers["Content-Length"])
        _status, _headers, full = self.call(port, "GET", "/api/0/buckets")
        self.assertEqual(length, len(full))


class QueryTests(ProxyTestCase):
    QUERY = b'{"query":["events",{"limit":10}]}'
    JSON = {"Content-Type": "application/json"}

    def test_query_is_forwarded_with_body(self):
        _instance, port = self.proxy()
        status, _, body = self.call(port, "POST", "/api/0/query/", body=self.QUERY,
                                    headers=self.JSON)
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(body), {"received": len(self.QUERY)})
        seen = self.aw.last()
        self.assertEqual(seen["method"], "POST")
        self.assertEqual(seen["path"], "/api/0/query/")
        self.assertEqual(seen["body"], self.QUERY)
        self.assertEqual(seen["headers"].get("Authorization"), "Bearer " + AW_TOKEN)

    def test_query_body_and_type_are_bounded(self):
        from aw_cloud_sync import read_proxy

        self.assertEqual(read_proxy.MAX_QUERY_BODY, 256 * 1024)
        _instance, port = self.proxy(max_query_body=64)
        status, _, _ = self.call(port, "POST", "/api/0/query/",
                                 body=b"x" * 65, headers=self.JSON)
        self.assertEqual(status, 413)
        status, _, _ = self.call(port, "POST", "/api/0/query/", body=self.QUERY,
                                 headers={"Content-Type": "text/plain"})
        self.assertEqual(status, 415)
        status, _, _ = self.call(port, "POST", "/api/0/query/", body=self.QUERY)
        self.assertEqual(status, 415)
        status, _, _ = self.call(port, "POST", "/api/0/query/", body=self.QUERY,
                                 headers={"Content-Type": "application/json; charset=utf-8"})
        self.assertEqual(status, 200)

    def test_query_rate_and_single_flight(self):
        _instance, port = self.proxy(rate_max=2)
        for _ in range(2):
            status, _, _ = self.call(port, "POST", "/api/0/query/", body=self.QUERY,
                                     headers=self.JSON)
            self.assertEqual(status, 200)
        status, _, _ = self.call(port, "POST", "/api/0/query/", body=self.QUERY,
                                 headers=self.JSON)
        self.assertEqual(status, 429)

    def test_query_concurrency_one_per_token(self):
        _instance, port = self.proxy()
        slow = b'{"slow":true}'
        first = {}

        def run():
            first["result"] = self.call(port, "POST", "/api/0/query/", body=slow,
                                        headers=self.JSON, timeout=20)

        worker = threading.Thread(target=run)
        worker.start()
        time.sleep(0.3)
        status, _, _ = self.call(port, "POST", "/api/0/query/", body=self.QUERY,
                                 headers=self.JSON)
        worker.join(timeout=20)
        self.assertEqual(status, 429)
        self.assertEqual(first["result"][0], 200)


class ThrottleTests(ProxyTestCase):
    def test_global_read_concurrency(self):
        _instance, port = self.proxy(read_concurrency=1)
        first = {}

        def run():
            first["result"] = self.call(
                port, "GET", f"/api/0/buckets/slow/events?limit=10", timeout=20)

        worker = threading.Thread(target=run)
        worker.start()
        time.sleep(0.3)
        status, _, _ = self.call(port, "GET", "/api/0/buckets")
        worker.join(timeout=20)
        self.assertEqual(status, 429)
        self.assertEqual(first["result"][0], 200)
        self.assertEqual(_instance.snapshot()["throttled"], 1)


class DeadlineTests(ProxyTestCase):
    def test_timeout_before_headers_is_504(self):
        instance, port = self.proxy(request_deadline=0.4)
        status, _, _ = self.call(port, "GET", "/api/0/buckets/slowhead/export")
        self.assertEqual(status, 504)
        self.assertIn("timeout", instance.snapshot()["last_error"])

    def test_timeout_after_headers_truncates_and_records(self):
        instance, port = self.proxy(request_deadline=0.4)
        status, _headers, body = self.call(port, "GET", "/api/0/buckets/slowbody/export",
                                           timeout=15)
        self.assertEqual(status, 200)
        self.assertEqual(body, b"")
        self.assertIn("stream-timeout", instance.snapshot()["last_error"])


class AuditTests(ProxyTestCase):
    def test_audit_line_has_no_query_and_counts_denials(self):
        instance, port = self.proxy()
        path = f"/api/0/buckets/{ALLOWED}/events"
        with self.assertLogs("aw_cloud_sync.read_proxy", level="INFO") as captured:
            self.call(port, "GET", path + "?start=2026-01-01T00%3A00%3A00Z&limit=5")
            self.call(port, "GET", path + "?filter=SECRET")
            self.call(port, "GET", "/v1/batches")
            self.call(port, "GET", "/api/0/buckets", token="nope")
        joined = "\n".join(captured.output)
        self.assertIn(f"reader={READER} GET {path} status=200", joined)
        self.assertIn(f"reader={READER} GET {path} status=403", joined)
        self.assertIn(f"reader={READER} GET /v1/batches status=403", joined)
        self.assertIn("reader=- GET /api/0/buckets status=401", joined)
        self.assertNotIn("SECRET", joined)
        self.assertNotIn("2026-01-01", joined)
        self.assertNotIn(READER_TOKEN, joined)
        self.assertNotIn("start=", joined)
        snapshot = instance.snapshot()
        self.assertEqual(snapshot["requests"], 4)
        self.assertEqual(snapshot["denied"], 3)


class ConfigTests(unittest.TestCase):
    aw = {"url": "http://127.0.0.1:1"}

    def test_rejects_bad_configuration(self):
        cases = [
            ({}, {}, {}),
            ({"r": {"token_sha256": "short"}}, {}, self.aw),
            ({"r": {"token_sha256": "ab"}}, {}, self.aw),
            ({"r": {"token_sha256": digest("a"), "extra": 1}}, {}, self.aw),
            ({"r": {"token_sha256": digest("a"), "buckets": ["bad bucket"]}}, {}, self.aw),
            ({"r": {"token_sha256": digest("a"), "since_ns": True}}, {}, self.aw),
            ({"a": {"token_sha256": digest("a")}, "b": {"token_sha256": digest("a")}},
             {}, self.aw),
            ({}, {}, {"url": "ftp://host"}),
        ]
        for readers, devices, aw in cases:
            with self.subTest(readers=readers, aw=aw):
                with self.assertRaises(ValueError):
                    ReadProxy(readers, devices, aw)

    def test_accepts_shorthand_and_device_auth(self):
        from aw_cloud_sync.receiver import DeviceAuth

        auth = DeviceAuth({DEVICE: digest(DEVICE_TOKEN)})
        instance = ReadProxy({READER: digest(READER_TOKEN)}, auth, self.aw)
        self.assertTrue(instance.enabled)
        self.assertEqual(instance.snapshot(),
                         {"requests": 0, "throttled": 0, "denied": 0, "last_error": None})


if __name__ == "__main__":
    unittest.main()
