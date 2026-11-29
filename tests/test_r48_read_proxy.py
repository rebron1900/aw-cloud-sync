"""r4.8 独立验收：只读 REST 反代（``aw_cloud_sync.read_proxy``）。

合同来源：研发负责人 r4.8 brief（2026-11-26）。测试只依赖本地合成 AW HTTP
服务与合成令牌，不读取真实活动、不部署、不修改生产模块。

被验收的接口形状（brief 原文约定）：

* ``make_server(..., read_proxy=None)``；
* ``ReadProxy(readers, devices, aw, allow_device_tokens_read=False,
  read_concurrency=8)``，具备 ``enabled``、``snapshot()`` 与 ``handle(handler)``；
* reader 配置 ``{id: {token_sha256, buckets: null|[id], since_ns: null|int}}``，
  devices 仍为 ``{id: digest}``；
* GET/HEAD ``/api/0/buckets``、``/api/0/buckets/{id}``、
  ``/api/0/buckets/{id}/events``、``/api/0/buckets/{id}/events/count``、
  ``/api/0/buckets/{id}/export``、``/api/0/export``、``/api/0/info``、
  ``/api/0/settings``、``/api/0/settings/{key}``，POST ``/api/0/query/``；
* 401 覆盖无效令牌；403 覆盖方法/路径越权、reader 上传、device 默认读；
* readers 为空时所有 ``/api/*`` 一律 404；
* events ``limit`` 默认 1000、上限 10000；query/export 每令牌并发 1、
  每分钟 30 次、请求体 <= 256 KB、30 秒截止（超时 504）；读并发 8，超出 429；
* 上游原始字节（gzip/br）逐字节透传，``Cache-Control: no-store``，
  不转发 ``Set-Cookie``/上游 ``Server``；
* ``/healthz`` 暴露计数器。

实现尚未落地时（前端工程师负责 ``read_proxy.py``）测试整体 skip，并在
skip 原因里写明缺哪个模块——那是阻塞证据，不是通过。

运行：
    cd ~/workspace/projects/active/aw-cloud-sync
    PYTHONPATH=src python3 -m unittest tests.test_r48_read_proxy -v
"""
from __future__ import annotations

import gzip
import hashlib
import http.client
import importlib
import inspect
import json
import socket
import tempfile
import threading
import time
import unittest
import unittest.mock
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, unquote, urlsplit

READER_ID = "qa-reader"
READER_TOKEN = "qa-reader-token-" + "r" * 24
DEVICE_ID = "pc-a"
DEVICE_TOKEN = "qa-device-token-" + "d" * 24
UPSTREAM_TOKEN = "qa-upstream-aw-token"
UPSTREAM_SERVER_HEADER = "aw-server-test"
MAX_QUERY_BODY = 256 * 1024


def sha256(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def iso_ns(text: str) -> int:
    return int(datetime.strptime(text, "%Y-%m-%dT%H:%M:%SZ")
               .replace(tzinfo=timezone.utc).timestamp() * 1_000_000_000)


def parse_iso_ns(text: str) -> int:
    """AW 的 start/end 是 RFC 3339 字符串，不是纳秒整数。"""
    stamp = text[:-1] + "+00:00" if text.endswith(("z", "Z")) else text
    return int(datetime.fromisoformat(stamp).timestamp() * 1_000_000_000)


def canonical(payload) -> bytes:
    return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()


#: 合成活动：三个桶、五个事件，时间戳固定，绝不来自本机 ActivityWatch。
BUCKET_A = "aw-watcher-window_pc-a"
BUCKET_B = "aw-watcher-input_pc-a"
BUCKET_FOREIGN = "aw-watcher-window_pc-b"
EVENTS = {
    BUCKET_A: [
        {"id": 1, "timestamp": "2026-11-20T10:00:00Z", "duration": 60.0,
         "data": {"app": "editor", "title": "synthetic one"}},
        {"id": 2, "timestamp": "2026-11-20T12:30:00Z", "duration": 30.0,
         "data": {"app": "browser", "title": "synthetic two"}},
        {"id": 3, "timestamp": "2026-11-20T13:00:00Z", "duration": 15.0,
         "data": {"app": "editor", "title": "synthetic three"}},
    ],
    BUCKET_B: [
        {"id": 4, "timestamp": "2026-11-20T11:00:00Z", "duration": 5.0,
         "data": {"presses": 12}},
    ],
    BUCKET_FOREIGN: [
        {"id": 5, "timestamp": "2026-11-20T09:00:00Z", "duration": 10.0,
         "data": {"app": "terminal", "title": "synthetic foreign"}},
    ],
}
BUCKETS = {
    BUCKET_A: {"type": "currentwindow", "client": "aw-watcher-window",
               "hostname": "pc-a", "created": "2026-11-19T00:00:00Z", "data": {}},
    BUCKET_B: {"type": "input", "client": "aw-watcher-input",
               "hostname": "pc-a", "created": "2026-11-19T00:00:00Z", "data": {}},
    BUCKET_FOREIGN: {"type": "currentwindow", "client": "aw-watcher-window",
                     "hostname": "pc-b", "created": "2026-11-19T00:00:00Z", "data": {}},
}
SETTINGS = {"theme": "dark", "startOfDay": "04:00"}
INFO = {"hostname": "qa-synthetic-host", "version": "v0.13.2", "testing": True}
EXPORT_BODY = (b'{"buckets":[{"id":"aw-watcher-window_pc-a","events":['
               b'{"id":1,"timestamp":"2026-11-20T10:00:00Z"}]},'
               b'{"id":"aw-watcher-input_pc-a","events":[]}]}\n')


class FakeAW:
    """进程内合成 AW：只实现读接口，并记录反代真正发来的字节与头。

    上游要求自己的令牌（``UPSTREAM_TOKEN``）；拿不到就以 403 回答，这样
    "反代用 reader 令牌冒充上游" 会立刻暴露。写接口会记录命中，但反代不应
    转发它们。
    """

    def __init__(self):
        self.lock = threading.Lock()
        self.requests: list[dict] = []
        self.write_hits: list[tuple[str, str]] = []
        self.query_bodies: list[bytes] = []
        self.limits: list[str | None] = []
        self.active = 0
        self.max_active = 0
        self.gate: threading.Event | None = None
        self.gate_paths: set[str] = set()
        self.delay_paths: dict[str, float] = {}
        self.gzip_events = False
        self.chunked_export = False
        self.last_compressed: bytes | None = None
        fake = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"
            server_version = UPSTREAM_SERVER_HEADER
            sys_version = ""

            def log_message(self, *_args):
                pass

            def _reply(self, status, payload=b"", *, ctype="application/json",
                       chunked=False, compress=False, close=True):
                self.send_response(status)
                if ctype:
                    self.send_header("Content-Type", ctype)
                self.send_header("Set-Cookie", "aw_session=qa-upstream-session")
                if compress:
                    payload = gzip.compress(payload, mtime=0)
                    self.send_header("Content-Encoding", "gzip")
                if chunked:
                    self.send_header("Transfer-Encoding", "chunked")
                    self.end_headers()
                    for i in range(0, len(payload), 137):
                        piece = payload[i:i + 137]
                        self.wfile.write(b"%x\r\n" % len(piece) + piece + b"\r\n")
                    self.wfile.write(b"0\r\n\r\n")
                    return
                self.send_header("Content-Length", str(len(payload)))
                if close:
                    self.send_header("Connection", "close")
                    self.close_connection = True
                self.end_headers()
                if payload:
                    self.wfile.write(payload)

            def _go(self):
                length = int(self.headers.get("Content-Length") or 0)
                raw = self.rfile.read(length) if length else b""
                fake.serve(self, self.command, raw)

            do_GET = do_HEAD = do_POST = do_PUT = do_DELETE = do_PATCH = _go

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    @property
    def url(self) -> str:
        host, port = self.server.server_address[:2]
        return f"http://{host}:{port}"

    def close(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=10)

    # -- 请求处理 ---------------------------------------------------------
    def serve(self, handler, method: str, raw: bytes):
        split = urlsplit(handler.path)
        path = split.path
        # 记录时连 reader 令牌一起记下，测试才能断言它没有到上游。
        with self.lock:
            self.requests.append({"method": method, "path": handler.path,
                                  "headers": dict(handler.headers.items())})
            self.active += 1
            self.max_active = max(self.max_active, self.active)
            gate = self.gate if path in self.gate_paths or any(
                path.startswith(p) for p in self.gate_paths) else None
        try:
            if gate is not None:
                gate.wait(20)
            if path in self.delay_paths:
                time.sleep(self.delay_paths[path])
            if path.startswith("/api/0"):
                if handler.headers.get("Authorization") != "Bearer " + UPSTREAM_TOKEN:
                    handler._reply(403, b'{"error":"upstream auth"}')
                    return
            self.route(handler, method, path, parse_qs(split.query), raw)
        finally:
            with self.lock:
                self.active -= 1

    def route(self, handler, method: str, path: str, query: dict, raw: bytes):
        if method in ("POST", "PUT", "DELETE", "PATCH") and not (
                method == "POST" and path.rstrip("/") == "/api/0/query"):
            with self.lock:
                self.write_hits.append((method, path))
            handler._reply(201, b'{"write":"must-not-be-reached"}')
            return
        if method not in ("GET", "HEAD", "POST"):
            handler._reply(405, b'{"error":"method"}')
            return
        if path == "/api/0/buckets":
            handler._reply(200, canonical(BUCKETS))
        elif path.startswith("/api/0/buckets/"):
            self.route_bucket(handler, method, path, query)
        elif path == "/api/0/export":
            handler._reply(200, EXPORT_BODY, chunked=self.chunked_export)
        elif path == "/api/0/events/count":
            bucket = query.get("bucket_id", [None])[0]
            if bucket not in EVENTS:
                handler._reply(404, b'{"error":"no such bucket"}')
            else:
                handler._reply(200, canonical(len(EVENTS[bucket])))
        elif path == "/api/0/info":
            handler._reply(200, canonical(INFO))
        elif path == "/api/0/settings":
            handler._reply(200, canonical(SETTINGS))
        elif path.startswith("/api/0/settings/"):
            key = unquote(path[len("/api/0/settings/"):])
            if key not in SETTINGS:
                handler._reply(404, b'{"error":"no such setting"}')
            else:
                handler._reply(200, canonical(SETTINGS[key]))
        elif path.rstrip("/") == "/api/0/query" and method == "POST":
            with self.lock:
                self.query_bodies.append(raw)
            handler._reply(200, canonical({"results": [{"id": 1}]}))
        else:
            handler._reply(404, b'{"error":"no such endpoint"}')

    def route_bucket(self, handler, method: str, path: str, query: dict):
        rest = path[len("/api/0/buckets/"):]
        parts = rest.split("/")
        bucket = unquote(parts[0])
        if bucket not in BUCKETS:
            handler._reply(404, b'{"error":"no such bucket"}')
            return
        if len(parts) == 1:
            handler._reply(200, canonical(BUCKETS[bucket]))
            return
        suffix = parts[1]
        if suffix == "events" and len(parts) == 2:
            limit = query.get("limit", [None])[0]
            with self.lock:
                self.limits.append(limit)
            rows = list(EVENTS[bucket])
            try:
                if "start" in query:
                    start = parse_iso_ns(query["start"][0])
                    rows = [r for r in rows if iso_ns(r["timestamp"]) >= start]
                if "end" in query:
                    end = parse_iso_ns(query["end"][0])
                    rows = [r for r in rows if iso_ns(r["timestamp"]) <= end]
                if limit is not None:
                    rows = rows[:max(0, int(limit))]
            except ValueError:
                handler._reply(400, b'{"error":"bad window"}')
                return
            payload = canonical(rows)
            if self.gzip_events:
                self.last_compressed = gzip.compress(payload, mtime=0)
            handler._reply(200, payload, compress=self.gzip_events)
        elif suffix == "events" and parts[2] == "count":
            handler._reply(200, canonical(len(EVENTS[bucket])))
        elif suffix == "export":
            handler._reply(200, EXPORT_BODY, chunked=self.chunked_export)
        else:
            handler._reply(404, b'{"error":"no such endpoint"}')


class ProxyHarness:
    """把 ``ReadProxy.handle(handler)`` 直接挂在一个 HTTP 服务上。

    这样读语义可以独立于 receiver 集成先验收；集成另由 ReceiverTests 覆盖。
    """

    def __init__(self, proxy):
        outer = self
        self.proxy = proxy

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *_args):
                pass

            def _simple(self, status, payload):
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Cache-Control", "no-store")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                if self.command != "HEAD":
                    self.wfile.write(payload)

            def _go(self):
                try:
                    handled = outer.proxy.handle(self)
                except Exception as exc:  # 让客户端看到失败而不是挂住
                    payload = json.dumps(
                        {"error": "proxy harness", "detail": type(exc).__name__}).encode()
                    try:
                        self._simple(500, payload)
                    except Exception:
                        pass
                    return
                # 禁用状态（readers 为空）时 handle 不接手，交给原路由：404。
                if not handled:
                    self._simple(404, b'{"error":"not found"}')

            do_GET = do_HEAD = do_POST = do_PUT = do_DELETE = do_PATCH = _go

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    @property
    def url(self) -> str:
        host, port = self.server.server_address[:2]
        return f"http://{host}:{port}"

    def close(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=10)


def http_request(base: str, method: str, path: str, *, token: str | None = READER_TOKEN,
                 body: bytes | None = None, headers: dict | None = None,
                 timeout: float = 15.0) -> tuple[int, dict, bytes]:
    """发一个请求并返回 (status, 小写头字典, 原始响应字节)。"""
    split = urlsplit(base)
    connection = http.client.HTTPConnection(split.hostname, split.port, timeout=timeout)
    request_headers = {}
    if token is not None:
        request_headers["Authorization"] = "Bearer " + token
    request_headers.update(headers or {})
    try:
        connection.request(method, path, body=body, headers=request_headers)
        response = connection.getresponse()
        data = response.read()
        merged = {k.lower(): v for k, v in response.getheaders()}
        return response.status, merged, data
    finally:
        connection.close()


def read_proxy_module():
    try:
        return importlib.import_module("aw_cloud_sync.read_proxy")
    except Exception as exc:  # 模块缺失或自身导入失败都算阻塞
        raise unittest.SkipTest(
            "read_proxy 尚未落地（前端工程师负责 src/aw_cloud_sync/read_proxy.py）："
            f"{type(exc).__name__}: {exc}") from exc


def build_proxy(fake: FakeAW, readers: dict, devices: dict, *,
                allow_device_tokens_read: bool = False,
                read_concurrency: int = 8, **options):
    """按 brief 的构造签名建 ReadProxy。

    ``aw`` 的类型 brief 未定；先按映射 ``{url, token}`` 建立，再退回
    URL 字符串与 AwClient。三种都不成立时给出明确失败，避免把签名不一致
    误判成行为缺陷。
    """
    module = read_proxy_module()
    ReadProxy = module.ReadProxy
    from aw_cloud_sync.projection import AwClient
    variants = [
        ("dict{url,token}", lambda: {"url": fake.url, "token": UPSTREAM_TOKEN}),
        ("url str", lambda: fake.url),
        ("AwClient(url, token=...)", lambda: AwClient(fake.url, token=UPSTREAM_TOKEN)),
    ]
    errors = []
    for label, make_aw in variants:
        try:
            return ReadProxy(readers, devices, make_aw(),
                             allow_device_tokens_read=allow_device_tokens_read,
                             read_concurrency=read_concurrency, **options)
        except (TypeError, ValueError) as exc:
            errors.append(f"{label}: {exc}")
    raise AssertionError("ReadProxy 构造签名与约定不符：" + " | ".join(errors))


class ReadProxyCase(unittest.TestCase):
    """每个用例一套独立的反代 + 合成 AW，避免限流计数互相污染。"""

    reader_buckets = None
    reader_since_ns = None
    readers_enabled = True
    allow_device_tokens_read = False
    read_concurrency = 8

    def setUp(self):
        read_proxy_module()
        self.fake = FakeAW()
        self.addCleanup(self.fake.close)
        self.readers = {}
        if self.readers_enabled:
            self.readers = {READER_ID: {
                "token_sha256": sha256(READER_TOKEN),
                "buckets": self.reader_buckets,
                "since_ns": self.reader_since_ns,
            }}
        self.devices = {DEVICE_ID: sha256(DEVICE_TOKEN)}
        self.proxy = build_proxy(
            self.fake, self.readers, self.devices,
            allow_device_tokens_read=self.allow_device_tokens_read,
            read_concurrency=self.read_concurrency)
        self.harness = ProxyHarness(self.proxy)
        self.addCleanup(self.harness.close)

    def rebuild_proxy(self, **options):
        self.harness.close()
        self.proxy = build_proxy(
            self.fake, self.readers, self.devices,
            allow_device_tokens_read=self.allow_device_tokens_read,
            read_concurrency=self.read_concurrency, **options)
        self.harness = ProxyHarness(self.proxy)
        self.addCleanup(self.harness.close)

    # -- 断言助手 ---------------------------------------------------------
    def get(self, path, **kwargs):
        return http_request(self.harness.url, "GET", path, **kwargs)

    def head(self, path, **kwargs):
        return http_request(self.harness.url, "HEAD", path, **kwargs)

    def post(self, path, body=None, **kwargs):
        payload = body if isinstance(body, bytes) else canonical(body or {})
        headers = {"Content-Type": "application/json", "Accept-Encoding": "gzip"}
        headers.update(kwargs.pop("headers", {}) or {})
        return http_request(self.harness.url, "POST", path, body=payload,
                            headers=headers, **kwargs)

    def assert_json(self, status, headers, body, expected_status=200):
        self.assertEqual(status, expected_status, body[:400])
        self.assertEqual(headers.get("cache-control"), "no-store")
        return json.loads(body)

    def upstream_paths(self):
        return [entry["path"] for entry in self.fake.requests]


class AuthTests(ReadProxyCase):
    def test_invalid_token_is_401(self):
        status, _, body = self.get("/api/0/info", token="wrong-" + "x" * 40)
        self.assertEqual(status, 401, body[:400])

    def test_missing_authorization_is_401(self):
        status, _, _ = self.get("/api/0/info", token=None)
        self.assertEqual(status, 401)

    def test_device_token_cannot_read_by_default(self):
        status, _, body = self.get("/api/0/info", token=DEVICE_TOKEN)
        self.assertEqual(status, 403, body[:400])
        self.assertEqual(self.fake.requests, [], "越权请求不得到达上游")

    def test_reader_token_is_never_forwarded_upstream(self):
        status, _, _ = self.get("/api/0/info")
        self.assertEqual(status, 200)
        upstream_auth = self.fake.requests[-1]["headers"].get("Authorization")
        self.assertEqual(upstream_auth, "Bearer " + UPSTREAM_TOKEN)
        self.assertNotIn(READER_TOKEN, json.dumps(self.fake.requests[-1]["headers"]))

    def test_unknown_api_path_is_403(self):
        # 已认证但终点不在允许表内属于路径越权，不是 404。
        status, _, _ = self.get("/api/0/no-such-endpoint")
        self.assertEqual(status, 403)


class DeviceReadAllowedTests(ReadProxyCase):
    allow_device_tokens_read = True

    def test_device_token_reads_when_explicitly_enabled(self):
        status, _, body = self.get("/api/0/info", token=DEVICE_TOKEN)
        self.assertEqual(status, 200, body[:400])
        self.assertEqual(json.loads(body), INFO)


class WriteDeniedTests(ReadProxyCase):
    """每一种写方法对每一个读终点都必须 403（brief：reader 不得上传）。"""

    PATHS = [
        "/api/0/buckets",
        f"/api/0/buckets/{BUCKET_A}",
        f"/api/0/buckets/{BUCKET_A}/events",
        f"/api/0/buckets/{BUCKET_A}/export",
        "/api/0/export",
        "/api/0/info",
        "/api/0/settings",
        "/api/0/settings/theme",
        "/v1/batches",
    ]

    def test_every_write_method_is_refused(self):
        for path in self.PATHS:
            for method in ("POST", "PUT", "DELETE", "PATCH"):
                status, _, body = http_request(
                    self.harness.url, method, path, body=b"{}",
                    headers={"Content-Type": "application/json"})
                self.assertEqual(status, 403, f"{method} {path}: {status} {body[:200]}")
        self.assertEqual(self.fake.write_hits, [], "写请求不得到达上游")

    def test_query_accepts_only_post(self):
        for method in ("GET", "PUT", "DELETE"):
            status, _, _ = http_request(self.harness.url, method, "/api/0/query/")
            self.assertEqual(status, 403, method)

    def test_path_traversal_is_rejected(self):
        for path in ("/api/0/buckets/../export",
                     "/api/0/buckets/%2e%2e/export",
                     "/api/0/buckets/..%2fexport",
                     "/api/0//info"):
            status, _, body = self.get(path)
            self.assertEqual(status, 403, f"{path}: {status} {body[:200]}")


class AuditLogTests(ReadProxyCase):
    """每请求一行审计日志：带状态与规范化路径，不带查询串也不带令牌。"""

    def test_audit_line_is_one_line_without_secrets(self):
        import logging
        records: list[str] = []

        class Capture(logging.Handler):
            def emit(self, record):
                records.append(record.getMessage())

        logger = logging.getLogger("aw_cloud_sync.read_proxy")
        handler = Capture()
        logger.addHandler(handler)
        self.addCleanup(logger.removeHandler, handler)
        previous = logger.level
        logger.setLevel(logging.INFO)
        self.addCleanup(logger.setLevel, previous)

        self.assertEqual(self.get("/api/0/buckets")[0], 200)
        self.assertEqual(self.get("/api/0/buckets?limit=1")[0], 403)
        self.assertEqual(self.get("/api/0/info", token="bad-" + "y" * 40)[0], 401)

        lines = [line for line in records if "status=" in line]
        self.assertEqual(len(lines), 3, records)
        self.assertTrue(any("/api/0/buckets status=200" in line for line in lines), lines)
        for line in lines:
            self.assertNotIn(READER_TOKEN, line)
            self.assertNotIn(DEVICE_TOKEN, line)
            self.assertNotIn("limit=1", line, "查询串不得进入日志")
            self.assertNotIn("bad-", line)


class ReadEndpointTests(ReadProxyCase):
    def test_buckets_listing(self):
        status, headers, body = self.get("/api/0/buckets")
        self.assertEqual(self.assert_json(status, headers, body), BUCKETS)

    def test_bucket_metadata(self):
        status, headers, body = self.get(f"/api/0/buckets/{BUCKET_A}")
        self.assertEqual(self.assert_json(status, headers, body), BUCKETS[BUCKET_A])

    def test_events_default_limit_is_1000(self):
        status, _, body = self.get(f"/api/0/buckets/{BUCKET_A}/events")
        self.assertEqual(status, 200, body[:400])
        self.assertEqual(self.fake.limits, ["1000"],
                         "反代必须显式把默认 limit=1000 传给上游")

    def test_events_limit_upper_bound_is_enforced(self):
        status, _, body = self.get(f"/api/0/buckets/{BUCKET_A}/events?limit=10000")
        self.assertEqual(status, 200, body[:400])
        self.assertEqual(self.fake.limits, ["10000"])
        status, _, body = self.get(f"/api/0/buckets/{BUCKET_A}/events?limit=10001")
        self.assertEqual(status, 403, body[:400])
        self.assertEqual(self.fake.limits, ["10000"], "越界 limit 不得到达上游")

    def test_event_count(self):
        status, headers, body = self.get(f"/api/0/buckets/{BUCKET_A}/events/count")
        self.assertEqual(self.assert_json(status, headers, body), 3)

    def test_global_count_is_outside_exact_allowlist(self):
        status, headers, body = self.get(f"/api/0/events/count?bucket_id={BUCKET_A}")
        self.assertEqual(status, 403, body[:400])
        status, _, body = self.get("/api/0/events/count")
        self.assertEqual(status, 403, body[:400])

    def test_info(self):
        status, headers, body = self.get("/api/0/info")
        self.assertEqual(self.assert_json(status, headers, body), INFO)

    def test_settings(self):
        status, headers, body = self.get("/api/0/settings")
        self.assertEqual(self.assert_json(status, headers, body), SETTINGS)

    def test_setting_by_key(self):
        status, headers, body = self.get("/api/0/settings/theme")
        self.assertEqual(self.assert_json(status, headers, body), "dark")

    def test_head_on_read_endpoints(self):
        for path in ("/api/0/buckets", "/api/0/info",
                     f"/api/0/buckets/{BUCKET_A}/events"):
            status, headers, body = self.head(path)
            self.assertEqual(status, 200, f"{path}: {body[:200]}")
            self.assertEqual(body, b"", f"{path}: HEAD 不得带响应体")
            self.assertIn("content-length", headers, f"{path}: 缺少 Content-Length")
            self.assertEqual(headers.get("cache-control"), "no-store")

    def test_query_posts_to_upstream(self):
        payload = {"query": "events", "timeperiods": ["2026-11-20T00:00:00Z/2026-11-21T00:00:00Z"]}
        status, headers, body = self.post("/api/0/query/", payload)
        self.assertEqual(status, 200, body[:400])
        self.assertEqual(json.loads(body), {"results": [{"id": 1}]})
        self.assertTrue(self.fake.query_bodies)
        self.assertEqual(json.loads(self.fake.query_bodies[-1]), payload)

    def test_bucket_export(self):
        status, _, body = self.get(f"/api/0/buckets/{BUCKET_A}/export")
        self.assertEqual(status, 200, body[:200])
        self.assertEqual(body, EXPORT_BODY)

    def test_global_export(self):
        status, _, body = self.get("/api/0/export")
        self.assertEqual(status, 200, body[:200])
        self.assertEqual(body, EXPORT_BODY)


class RestrictedReaderTests(ReadProxyCase):
    reader_buckets = [BUCKET_A]

    def test_listing_is_filtered_to_allowed_buckets(self):
        status, headers, body = self.get("/api/0/buckets")
        payload = self.assert_json(status, headers, body)
        self.assertEqual(set(payload), {BUCKET_A})

    def test_disallowed_bucket_is_denied(self):
        for path in (f"/api/0/buckets/{BUCKET_FOREIGN}",
                     f"/api/0/buckets/{BUCKET_FOREIGN}/events",
                     f"/api/0/buckets/{BUCKET_FOREIGN}/export"):
            status, _, body = self.get(path)
            self.assertIn(status, (403, 404), f"{path}: {status} {body[:200]}")

    def test_allowed_bucket_still_reads(self):
        status, _, body = self.get(f"/api/0/buckets/{BUCKET_A}/events")
        self.assertEqual(status, 200, body[:200])
        self.assertEqual(len(json.loads(body)), 3)

    def test_global_query_is_denied_for_restricted_reader(self):
        status, _, body = self.post("/api/0/query/", {"query": "events"})
        self.assertEqual(status, 403, body[:400])
        self.assertEqual(self.fake.query_bodies, [])

    def test_global_export_is_denied_for_restricted_reader(self):
        status, _, body = self.get("/api/0/export")
        self.assertEqual(status, 403, body[:400])


class SinceTests(ReadProxyCase):
    """历史下限：任何无法证明落在下限之后的事件读都必须 403。"""

    reader_since_ns = iso_ns("2026-11-20T12:00:00Z")

    def test_events_without_start_is_refused(self):
        status, _, body = self.get(f"/api/0/buckets/{BUCKET_A}/events")
        self.assertEqual(status, 403, body[:400])
        self.assertEqual(self.fake.limits, [], "无法证明下限的请求不得到达上游")

    def test_events_window_before_floor_is_refused(self):
        status, _, body = self.get(
            f"/api/0/buckets/{BUCKET_A}/events?start=2026-11-20T10:00:00Z&limit=100")
        self.assertEqual(status, 403, body[:400])

    def test_events_window_at_or_after_floor_is_served(self):
        status, _, body = self.get(
            f"/api/0/buckets/{BUCKET_A}/events?start=2026-11-20T12:00:00Z&limit=100")
        self.assertEqual(status, 200, body[:400])
        ids = [row["id"] for row in json.loads(body)]
        self.assertEqual(ids, [2, 3], "早于下限的事件不得返回")

    def test_settings_are_not_history_scoped(self):
        # 设置不携带活动内容，只按历史下限限制没有意义；拒绝与否在这里固定为允许。
        status, _, body = self.get("/api/0/settings")
        self.assertEqual(status, 200, body[:400])

    def test_global_query_is_denied_when_since_is_set(self):
        status, _, _ = self.post("/api/0/query/", {"query": "events"})
        self.assertEqual(status, 403)

    def test_global_export_is_denied_when_since_is_set(self):
        status, _, _ = self.get("/api/0/export")
        self.assertEqual(status, 403)


class UnrestrictedQueryTests(ReadProxyCase):
    def test_unrestricted_reader_may_query_and_export(self):
        self.assertEqual(self.post("/api/0/query/", {"query": "events"})[0], 200)
        self.assertEqual(self.get("/api/0/export")[0], 200)


class LimitTests(ReadProxyCase):
    def test_query_body_over_256kb_is_413(self):
        body = b"x" * (MAX_QUERY_BODY + 1)
        status, raw = self.raw_post("/api/0/query/", body)
        self.assertEqual(status, 413, raw[:400])
        self.assertEqual(self.fake.query_bodies, [], "越界请求体不得到达上游")

    def raw_post(self, path: str, body: bytes):
        """413 会在请求体发完前关连接，用裸 socket 才能稳定拿到响应码。"""
        split = urlsplit(self.harness.url)
        head = (f"POST {path} HTTP/1.1\r\nHost: {split.hostname}\r\n"
                f"Authorization: Bearer {READER_TOKEN}\r\n"
                f"Content-Type: application/json\r\n"
                f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n").encode()
        with socket.create_connection((split.hostname, split.port), timeout=10) as sock:
            try:
                sock.sendall(head + body)
            except (BrokenPipeError, ConnectionResetError):
                pass
            chunks = []
            while True:
                try:
                    part = sock.recv(65536)
                except (ConnectionResetError, socket.timeout):
                    break
                if not part:
                    break
                chunks.append(part)
        raw = b"".join(chunks)
        status = int(raw.split(b" ", 2)[1]) if raw.startswith(b"HTTP/") else 0
        return status, raw

    def test_query_body_at_limit_is_accepted(self):
        padding = MAX_QUERY_BODY - len(canonical({"q": ""}))
        payload = canonical({"q": "x" * max(0, padding)})
        payload += b" " * (MAX_QUERY_BODY - len(payload))
        self.assertEqual(len(payload), MAX_QUERY_BODY)
        status, _, text = self.post("/api/0/query/", body=payload)
        self.assertEqual(status, 200, text[:400])

    def test_query_rate_limit_30_per_minute(self):
        for index in range(30):
            status, _, body = self.post("/api/0/query/", {"seq": index})
            self.assertEqual(status, 200, f"第 {index + 1} 次: {body[:200]}")
        status, _, body = self.post("/api/0/query/", {"seq": 30})
        self.assertEqual(status, 429, body[:400])

    def test_read_concurrency_is_8(self):
        self.fake.gate = threading.Event()
        self.fake.gate_paths = {"/api/0/info"}
        results: list[int] = []
        lock = threading.Lock()

        def worker():
            status, _, _ = self.get("/api/0/info", timeout=25)
            with lock:
                results.append(status)

        threads = [threading.Thread(target=worker, daemon=True) for _ in range(8)]
        for thread in threads:
            thread.start()
        deadline = time.monotonic() + 10
        while self.fake.active < 8 and time.monotonic() < deadline:
            time.sleep(0.02)
        self.assertEqual(self.fake.active, 8, "上游未同时收到 8 个读请求")
        status, _, body = self.get("/api/0/info", timeout=10)
        self.assertEqual(status, 429, body[:400])
        self.fake.gate.set()
        for thread in threads:
            thread.join(timeout=20)
        self.assertEqual(results, [200] * 8)
        self.assertLessEqual(self.fake.max_active, 8)

    def test_query_concurrency_is_1_per_token(self):
        self.fake.gate = threading.Event()
        self.fake.gate_paths = {"/api/0/query/"}
        results: list[int] = []
        lock = threading.Lock()

        def worker():
            status, _, _ = self.post("/api/0/query/", {"q": "blocked"}, timeout=25)
            with lock:
                results.append(status)

        first = threading.Thread(target=worker, daemon=True)
        first.start()
        deadline = time.monotonic() + 10
        while self.fake.active < 1 and time.monotonic() < deadline:
            time.sleep(0.02)
        self.assertEqual(self.fake.active, 1)
        status, _, body = self.post("/api/0/query/", {"q": "second"}, timeout=10)
        self.assertEqual(status, 429, body[:400])
        self.fake.gate.set()
        first.join(timeout=20)
        self.assertEqual(results, [200])

    def test_query_deadline_returns_504(self):
        # 30 秒截止按构造参数注入 0.2 秒，避免测试真的等 30 秒。
        self.fake.delay_paths = {"/api/0/query/": 1.5}
        self.rebuild_proxy(request_deadline=0.2)
        started = time.monotonic()
        status, _, body = self.post("/api/0/query/", {"q": "slow"}, timeout=15)
        elapsed = time.monotonic() - started
        self.assertEqual(status, 504, body[:400])
        self.assertLess(elapsed, 1.4, "截止时间未生效：请求等满了上游延迟")


class PassthroughTests(ReadProxyCase):
    def test_gzip_body_is_byte_identical(self):
        self.fake.gzip_events = True
        status, headers, body = self.get(
            f"/api/0/buckets/{BUCKET_A}/events", headers={"Accept-Encoding": "gzip"})
        self.assertEqual(status, 200, body[:200])
        self.assertEqual(headers.get("content-encoding"), "gzip",
                         "上游压缩响应被解开后重发，不再是原字节流")
        self.assertIsNotNone(self.fake.last_compressed)
        self.assertEqual(body, self.fake.last_compressed)
        self.assertEqual(json.loads(gzip.decompress(body)), EVENTS[BUCKET_A])

    def test_no_store_and_header_scrubbing(self):
        status, headers, _ = self.get(f"/api/0/buckets/{BUCKET_A}/events")
        self.assertEqual(status, 200)
        self.assertEqual(headers.get("cache-control"), "no-store")
        self.assertNotIn("set-cookie", headers, "上游 Set-Cookie 不得转发")
        self.assertNotIn(UPSTREAM_SERVER_HEADER,
                         " ".join(headers.values()),
                         "上游 Server 头不得原样转发")

    def test_chunked_export_is_byte_identical(self):
        self.fake.chunked_export = True
        status, headers, body = self.get("/api/0/export")
        self.assertEqual(status, 200, body[:200])
        self.assertEqual(body, EXPORT_BODY)


class DisabledTests(ReadProxyCase):
    readers_enabled = False

    def test_every_api_path_is_404_when_no_readers(self):
        read_paths = [
            "/api/0/buckets",
            f"/api/0/buckets/{BUCKET_A}",
            f"/api/0/buckets/{BUCKET_A}/events",
            f"/api/0/buckets/{BUCKET_A}/events/count",
            f"/api/0/buckets/{BUCKET_A}/export",
            "/api/0/export",
            "/api/0/info",
            "/api/0/settings",
            "/api/0/settings/theme",
        ]
        for path in read_paths:
            status, _, body = self.get(path)
            self.assertEqual(status, 404, f"{path}: {status} {body[:200]}")
        self.assertEqual(self.post("/api/0/query/", {"query": "events"})[0], 404)
        self.assertEqual(self.fake.requests, [], "禁用时不得访问上游")


class ReceiverIntegrationTests(unittest.TestCase):
    """receiver 集成（研发负责人负责 make_server(read_proxy=...) 接入）。

    make_server 尚未接受 read_proxy 时整类 skip，并说明原因。
    """

    reader_buckets = None

    def setUp(self):
        module = read_proxy_module()
        from aw_cloud_sync.receiver import DeviceAuth, make_server
        if "read_proxy" not in inspect.signature(make_server).parameters:
            raise unittest.SkipTest("make_server 尚未接入 read_proxy 参数（研发负责人负责）")
        self.fake = FakeAW()
        self.addCleanup(self.fake.close)
        self.readers = {READER_ID: {"token_sha256": sha256(READER_TOKEN),
                                    "buckets": self.reader_buckets, "since_ns": None}}
        self.devices = {DEVICE_ID: sha256(DEVICE_TOKEN)}
        self.proxy = build_proxy(self.fake, self.readers, self.devices)
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        from aw_cloud_sync.ledger import Ledger
        self.ledger = Ledger(Path(self.tmp.name) / "qa.sqlite")
        self.auth = DeviceAuth(self.devices)
        self.server = make_server(("127.0.0.1", 0), self.ledger, self.auth,
                                  status=lambda: {"ok": True},
                                  read_proxy=self.proxy)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.addCleanup(self._stop)
        host, port = self.server.server_address[:2]
        self.base = f"http://{host}:{port}"

    def _stop(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=10)

    def test_reader_reads_through_receiver(self):
        status, headers, body = http_request(self.base, "GET", "/api/0/info")
        self.assertEqual(status, 200, body[:400])
        self.assertEqual(headers.get("cache-control"), "no-store")
        self.assertEqual(json.loads(body), INFO)

    def test_reader_token_cannot_upload(self):
        status, _, body = http_request(
            self.base, "POST", "/v1/batches", token=READER_TOKEN,
            body=b"{}", headers={"Content-Type": "application/json"})
        self.assertEqual(status, 403, body[:400])

    def test_device_token_cannot_read_by_default(self):
        status, _, body = http_request(self.base, "GET", "/api/0/info", token=DEVICE_TOKEN)
        self.assertEqual(status, 403, body[:400])

    def test_healthz_exposes_counters(self):
        self.assertEqual(http_request(self.base, "GET", "/api/0/info")[0], 200)
        self.assertEqual(http_request(self.base, "GET", "/api/0/buckets")[0], 200)
        status, _, body = http_request(self.base, "GET", "/healthz", token=None)
        self.assertEqual(status, 200, body[:400])
        payload = json.loads(body)
        counters = self._integer_maps(payload)
        self.assertTrue(counters, f"/healthz 未暴露读代理计数器: {payload}")
        self.assertGreaterEqual(max(max(m.values()) for m in counters.values()), 2,
                                f"读取后计数器没有增长: {counters}")

    @staticmethod
    def _integer_maps(node, prefix=""):
        found = {}
        if isinstance(node, dict):
            integers = {k: v for k, v in node.items()
                        if isinstance(v, int) and not isinstance(v, bool)}
            if integers:
                found[prefix or "/"] = integers
            for key, value in node.items():
                found.update(ReceiverIntegrationTests._integer_maps(
                    value, f"{prefix}/{key}"))
        return found


if __name__ == "__main__":
    unittest.main()
