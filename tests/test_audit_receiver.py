"""独立审计：HTTP 接收端（receiver）的线级行为。

重点：认证先于读体、无持久化就没有 ACK、错误码不泄漏内容、日志不含令牌/活动数据。

运行：PYTHONPATH=src python3 -m unittest tests.test_audit_receiver -v
"""
from __future__ import annotations

import contextlib
import hashlib
import http.client
import io
import json
import os
from pathlib import Path
import socket
import tempfile
import threading
import unittest

from aw_cloud_sync.ledger import Ledger
from aw_cloud_sync.receiver import DeviceAuth, make_server

TOKEN = "synthetic-test-token-not-for-production-1234567890"
DEVICE = "pc-a"


def batch(revision=1, duration=10, batch_id="batch-1"):
    """审计自带的合成夹具，不依赖开发方测试代码。"""
    return {"protocol": 1, "epoch": "db-generation-1", "batch_id": batch_id, "buckets": [{
        "id": "aw-watcher-window_same-host", "metadata": {
            "type": "currentwindow", "client": "aw-watcher-window", "hostname": "same-host"
        }, "events": [{"id": 123, "revision": revision, "event": {
            "timestamp": "2026-11-19T09:00:00Z", "duration": duration,
            "data": {"app": "editor", "title": "synthetic test"}
        }}]
    }]}


class ReceiverAuditBase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = Path(self.tmp.name) / "receiver.sqlite"
        self.ledger = Ledger(self.path)
        self.auth = DeviceAuth({DEVICE: hashlib.sha256(TOKEN.encode()).hexdigest()})
        self.server = make_server(("127.0.0.1", 0), self.ledger, self.auth)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=10)
        self.tmp.cleanup()

    def post(self, body=None, token=TOKEN, device=DEVICE, raw=None, headers=None):
        connection = http.client.HTTPConnection(*self.server.server_address, timeout=15)
        data = raw if raw is not None else json.dumps(body if body is not None else batch()).encode()
        request = {"Authorization": "Bearer " + token, "X-AW-Device": device,
                   "Content-Type": "application/json"}
        request.update(headers or {})
        try:
            connection.request("POST", "/v1/batches", data, request)
            response = connection.getresponse()
            return response.status, json.loads(response.read() or b"{}")
        finally:
            connection.close()

    def raw_request(self, head, body=b"", timeout=15):
        with socket.create_connection(self.server.server_address, timeout=timeout) as sock:
            sock.sendall(head + body)
            sock.shutdown(socket.SHUT_WR)
            chunks = []
            while True:
                part = sock.recv(65536)
                if not part:
                    break
                chunks.append(part)
        raw = b"".join(chunks)
        status = int(raw.split(b" ", 2)[1]) if raw else 0
        return status, raw


class AckTests(ReceiverAuditBase):
    def test_ack_shape_and_duplicate_retry(self):
        status, body = self.post()
        self.assertEqual(status, 200)
        self.assertEqual(body["state"], "durably_received")
        self.assertFalse(body["aw_applied"])          # ACK 不代表云端已应用
        self.assertTrue(body["received"])
        self.assertFalse(body["duplicate"])

        status, again = self.post()
        self.assertEqual((status, again["duplicate"], again["state"]), (200, True, "durably_received"))
        self.assertEqual(len(Ledger(self.path).snapshot()), 1)

    def test_ack_is_only_returned_after_sqlite_commit(self):
        self.post()
        code = ("import sqlite3,sys;"
                "db=sqlite3.connect(sys.argv[1]);"
                "print(db.execute('select count(*) from events').fetchone()[0])")
        import subprocess, sys
        done = subprocess.run([sys.executable, "-c", code, str(self.path)],
                              capture_output=True, text=True, timeout=60)
        self.assertEqual(done.stdout.strip(), "1", done.stderr)

    def test_storage_failure_is_503_and_never_a_durable_ack(self):
        original = self.ledger.accept
        self.ledger.accept = lambda *a, **k: (_ for _ in ()).throw(OSError("synthetic disk full"))
        try:
            status, body = self.post()
        finally:
            self.ledger.accept = original
        self.assertEqual(status, 503)
        self.assertNotIn("state", body)
        self.assertEqual(self.ledger.snapshot(), [])

    def test_conflict_is_409_and_changes_nothing(self):
        self.post()
        status, body = self.post(batch(revision=2, duration=99))
        self.assertEqual(status, 409)
        self.assertNotIn("state", body)
        row, = self.ledger.snapshot()
        self.assertEqual(row["revision"], 1)


class AuthorizationTests(ReceiverAuditBase):
    def test_every_unauthenticated_shape_is_401(self):
        cases = [
            {"token": "wrong"},
            {"device": "pc-b"},
            {"headers": {"Authorization": ""}},
            {"headers": {"X-AW-Device": ""}},
        ]
        for index, case in enumerate(cases):
            with self.subTest(case=index):
                self.assertEqual(self.post(**case)[0], 401)
        self.assertEqual(self.ledger.snapshot(), [])

    def test_duplicate_identity_headers_are_rejected(self):
        head = (b"POST /v1/batches HTTP/1.1\r\nHost: x\r\n"
                b"Content-Type: application/json\r\nContent-Length: 2\r\n"
                b"Authorization: Bearer " + TOKEN.encode() + b"\r\n"
                b"X-AW-Device: pc-a\r\nX-AW-Device: pc-a\r\n\r\n")
        status, _ = self.raw_request(head, b"{}")
        self.assertEqual(status, 401)

    def test_unauthenticated_request_is_rejected_before_the_body_is_read(self):
        """大体积未认证请求应立即 401，而不是先读完 2MB。"""
        head = (b"POST /v1/batches HTTP/1.1\r\nHost: x\r\n"
                b"Content-Type: application/json\r\n"
                b"Content-Length: 2000000\r\nX-AW-Device: pc-a\r\n\r\n")
        status, _ = self.raw_request(head, b"")   # 不发送 body
        self.assertEqual(status, 401)

    def test_lowercase_bearer_scheme_is_accepted(self):
        """QA-04 (P3，已修) 的 HTTP 层复现：小写 scheme 必须真正被接收（200 + ACK）。"""
        status, body = self.post(headers={"Authorization": "bearer " + TOKEN})
        self.assertEqual(status, 200)
        self.assertEqual(body["state"], "durably_received")
        self.assertFalse(body["aw_applied"])
        self.assertEqual(len(self.ledger.snapshot()), 1)


class ParsingAndLimitsTests(ReceiverAuditBase):
    def test_bad_json_and_duplicate_keys_are_400(self):
        for raw in (b"{", b"[]", b"null", b'{"protocol":1,"protocol":1}',
                    b'{"protocol":NaN}', b"\xff\xfe{}"):
            with self.subTest(raw=raw[:12]):
                self.assertEqual(self.post(raw=raw)[0], 400)
        self.assertEqual(self.ledger.snapshot(), [])

    def test_wrong_media_type_is_415(self):
        self.assertEqual(self.post(headers={"Content-Type": "text/plain"})[0], 415)

    def test_body_limits_are_enforced_before_reading(self):
        status, _ = self.post(headers={"Content-Length": str(2 * 1024 * 1024 + 1)})
        self.assertEqual(status, 413)
        status, _ = self.post(headers={"Content-Length": "0"})
        self.assertEqual(status, 413)

    def test_transfer_encoding_and_duplicate_length_are_411(self):
        head = (b"POST /v1/batches HTTP/1.1\r\nHost: x\r\n"
                b"Content-Type: application/json\r\nTransfer-Encoding: chunked\r\n"
                b"Authorization: Bearer " + TOKEN.encode() + b"\r\nX-AW-Device: pc-a\r\n\r\n")
        self.assertEqual(self.raw_request(head, b"0\r\n\r\n")[0], 411)

        head = (b"POST /v1/batches HTTP/1.1\r\nHost: x\r\n"
                b"Content-Type: application/json\r\nContent-Length: 2\r\nContent-Length: 2\r\n"
                b"Authorization: Bearer " + TOKEN.encode() + b"\r\nX-AW-Device: pc-a\r\n\r\n")
        self.assertEqual(self.raw_request(head, b"{}")[0], 411)

    def test_truncated_body_is_not_acknowledged(self):
        body = json.dumps(batch()).encode()
        head = (b"POST /v1/batches HTTP/1.1\r\nHost: x\r\n"
                b"Content-Type: application/json\r\n"
                b"Content-Length: " + str(len(body) + 50).encode() + b"\r\n"
                b"Authorization: Bearer " + TOKEN.encode() + b"\r\nX-AW-Device: pc-a\r\n\r\n")
        status, _ = self.raw_request(head, body)
        self.assertEqual(status, 400)
        self.assertEqual(self.ledger.snapshot(), [])

    def test_unknown_paths_are_404(self):
        connection = http.client.HTTPConnection(*self.server.server_address, timeout=10)
        try:
            connection.request("POST", "/v1/other", b"{}",
                               {"Authorization": "Bearer " + TOKEN, "X-AW-Device": DEVICE})
            self.assertEqual(connection.getresponse().status, 404)
        finally:
            connection.close()
        connection = http.client.HTTPConnection(*self.server.server_address, timeout=10)
        try:
            connection.request("GET", "/v1/batches")
            self.assertEqual(connection.getresponse().status, 404)
        finally:
            connection.close()


class HealthTests(ReceiverAuditBase):
    def test_healthz_is_unauthenticated_and_scoped(self):
        connection = http.client.HTTPConnection(*self.server.server_address, timeout=10)
        try:
            connection.request("GET", "/healthz")
            response = connection.getresponse()
            body = json.loads(response.read())
        finally:
            connection.close()
        self.assertEqual(response.status, 200)
        self.assertEqual(body["receiver"], "ready")
        self.assertIn("not AW sync status", body["meaning"])

    def test_healthz_still_reports_ready_when_storage_is_read_only(self):
        """文档型（P3）：``/healthz`` 不触碰存储，只读库时仍返回 ready。

        实测同一状态下 POST 返回 503，因此健康检查不能作为“可接收”的判据。
        """
        os.chmod(self.path, 0o444)
        os.chmod(self.path.parent, 0o555)
        try:
            connection = http.client.HTTPConnection(*self.server.server_address, timeout=10)
            try:
                connection.request("GET", "/healthz")
                self.assertEqual(connection.getresponse().status, 200)
            finally:
                connection.close()
            self.assertEqual(self.post()[0], 503)
        finally:
            os.chmod(self.path.parent, 0o755)
            os.chmod(self.path, 0o644)


class ConfidentialityTests(ReceiverAuditBase):
    def test_token_and_activity_payload_never_reach_stderr(self):
        captured = io.StringIO()
        with contextlib.redirect_stderr(captured):
            self.post()
            self.post(token="wrong-token-value")
            self.post(raw=b"{")
        text = captured.getvalue()
        self.assertNotIn(TOKEN, text)
        self.assertNotIn("synthetic test", text)
        self.assertNotIn("wrong-token-value", text)

    def test_response_headers_forbid_caching(self):
        connection = http.client.HTTPConnection(*self.server.server_address, timeout=10)
        try:
            connection.request("POST", "/v1/batches", json.dumps(batch()).encode(),
                               {"Authorization": "Bearer " + TOKEN, "X-AW-Device": DEVICE,
                                "Content-Type": "application/json"})
            response = connection.getresponse()
            response.read()
            self.assertEqual(response.getheader("Cache-Control"), "no-store")
            self.assertEqual(response.getheader("Connection"), "close")
        finally:
            connection.close()


class ConcurrencyTests(ReceiverAuditBase):
    def test_forty_parallel_posts_all_commit(self):
        statuses, lock = [], threading.Lock()
        barrier = threading.Barrier(40)

        def worker(index):
            body = json.dumps({"protocol": 1, "epoch": "e1", "batch_id": f"p{index}",
                               "buckets": [{"id": "aw-watcher-window_h",
                                            "metadata": {"type": "currentwindow",
                                                         "client": "aw-watcher-window",
                                                         "hostname": "h"},
                                            "events": [{"id": index, "revision": 1,
                                                        "event": {"timestamp": "2026-11-19T09:00:00Z",
                                                                  "duration": 1, "data": {"app": "x"}}}]}]}).encode()
            connection = http.client.HTTPConnection(*self.server.server_address, timeout=60)
            try:
                barrier.wait(timeout=30)
                connection.request("POST", "/v1/batches", body,
                                   {"Authorization": "Bearer " + TOKEN, "X-AW-Device": DEVICE,
                                    "Content-Type": "application/json"})
                response = connection.getresponse()
                status = response.status
                response.read()
            except Exception as exc:
                status = f"{type(exc).__name__}: {exc}"
            finally:
                connection.close()
            with lock:
                statuses.append(status)

        threads = [threading.Thread(target=worker, args=(i,)) for i in range(40)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=120)
        self.assertEqual([s for s in statuses if s != 200], [], statuses)
        self.assertEqual(len(self.ledger.snapshot()), 40)


if __name__ == "__main__":
    unittest.main()
