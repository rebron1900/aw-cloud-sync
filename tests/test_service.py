"""Service tests: configuration, TLS, ingress/ACK independence, CLI commands.

Every test runs against a real loopback socket (plain and TLS) and the fake AW
from test_projection.py. Nothing here touches a real ActivityWatch datastore.
"""
import hashlib
import http.client
import io
import json
import os
from pathlib import Path
import shutil
import ssl
import subprocess
import tempfile
import threading
import time
import unittest
from contextlib import redirect_stdout

from aw_cloud_sync.ledger import Ledger
from aw_cloud_sync import service
from test_ledger import batch
from test_projection import FakeAW

TOKEN = "synthetic-test-token-not-for-production-1234567890"
DIGEST = hashlib.sha256(TOKEN.encode()).hexdigest()


def write_config(directory: Path, **overrides) -> Path:
    payload = {
        "listen": "127.0.0.1:0",
        "data_dir": str(directory / "data"),
        "devices": {"pc-a": DIGEST},
        "aw": {"url": "http://127.0.0.1:1", "timeout": 2},
        "sync_interval": 0.2,
        "reconcile_interval": 3600,
        "batch": 50,
    }
    for key, value in overrides.items():
        payload[key] = value
    path = directory / "config.json"
    path.write_text(json.dumps(payload), encoding="utf-8")
    return path


class ConfigTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        self.addCleanup(self.tmp.cleanup)

    def test_file_values_and_environment_overrides(self):
        path = write_config(self.dir)
        cfg = service.load_config(str(path), env={
            "AWCS_SYNC_INTERVAL": "2.5",
            "AWCS_AW_URL": "http://10.0.0.5:5600",
            "AWCS_TLS_CERT": "/run/secrets/cert",
            "AWCS_TLS_KEY": "/run/secrets/key",
        })
        self.assertEqual(cfg.sync_interval, 2.5)
        self.assertEqual(cfg.aw["url"], "http://10.0.0.5:5600")
        self.assertEqual(cfg.tls["cert"], "/run/secrets/cert")
        self.assertEqual(cfg.devices, {"pc-a": DIGEST})
        self.assertEqual(cfg.bind, ("127.0.0.1", 0))

    def test_unknown_keys_are_rejected(self):
        path = write_config(self.dir, log_level="debug")
        with self.assertRaises(service.ConfigError):
            service.load_config(str(path), env={})
        path = write_config(self.dir, aw={"url": "http://127.0.0.1:1", "proxies": {}})
        with self.assertRaises(service.ConfigError):
            service.load_config(str(path), env={})

    def test_missing_devices_and_bad_digests_are_rejected(self):
        path = write_config(self.dir, devices={})
        with self.assertRaises(service.ConfigError):
            service.load_config(str(path), env={})
        path = write_config(self.dir, devices={"pc-a": "not-a-digest"})
        with self.assertRaises(service.ConfigError):
            service.load_config(str(path), env={})

    def test_plaintext_is_refused_on_a_public_bind(self):
        path = write_config(self.dir, listen="0.0.0.0:8443")
        with self.assertRaises(service.ConfigError) as caught:
            service.load_config(str(path), env={})
        self.assertIn("plaintext", str(caught.exception))
        allowed = service.load_config(
            str(write_config(self.dir, listen="0.0.0.0:8443", allow_plaintext=True)),
            env={})
        self.assertEqual(allowed.bind, ("0.0.0.0", 8443))

    def test_tls_material_must_be_complete_and_loadable(self):
        path = write_config(self.dir, listen="0.0.0.0:8443", tls={"cert": "/x/cert"})
        with self.assertRaises(service.ConfigError):
            service.load_config(str(path), env={})
        cfg = service.load_config(
            str(write_config(self.dir, tls={"cert": "/x/cert", "key": "/x/key"})), env={})
        with self.assertRaises(service.ConfigError):
            service.build_tls(cfg)

    def test_listen_port_validation(self):
        for value in ("127.0.0.1", "127.0.0.1:70000", "127.0.0.1:eight"):
            with self.subTest(value=value):
                path = write_config(self.dir, listen=value)
                with self.assertRaises(service.ConfigError):
                    service.load_config(str(path), env={})
        self.assertEqual(service.load_config(
            str(write_config(self.dir, listen="127.0.0.1:0")), env={}).bind[1], 0)

    def test_digest_token_reads_stdin_without_echoing_it(self):
        stdin, stdout = io.StringIO(TOKEN + "\n"), io.StringIO()
        original = service.sys.stdin
        service.sys.stdin = stdin
        try:
            with redirect_stdout(stdout):
                self.assertEqual(service.cmd_digest_token(), 0)
        finally:
            service.sys.stdin = original
        self.assertEqual(stdout.getvalue().strip(), DIGEST)
        self.assertNotIn(TOKEN, stdout.getvalue())

    def test_missing_explicit_config_is_an_error(self):
        with self.assertRaises(service.ConfigError):
            service.load_config(str(self.dir / "absent.json"), env={})


class ServeHarness(unittest.TestCase):
    """Shared loopback harness: a real socket, the fake AW, and a stop event."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        self.addCleanup(self.tmp.cleanup)
        self.aw = FakeAW()
        self.addCleanup(self.aw.close)
        self.stop = threading.Event()
        self.thread = None
        self.port = None

    def start(self, cfg, ready_timeout=5):
        cfg.allow_plaintext = True
        ready = threading.Event()

        def on_ready(server):
            self.port = server.server_address[1]
            ready.set()

        self.thread = threading.Thread(
            target=lambda: service.serve(cfg, stop=self.stop, ready=on_ready), daemon=True)
        self.thread.start()
        self.assertTrue(ready.wait(ready_timeout), "server did not become ready")

    def tearDown(self):
        self.stop.set()
        if self.thread is not None:
            self.thread.join(timeout=10)
            self.assertFalse(self.thread.is_alive(), "serve() did not stop")

    def post(self, body=None, token=TOKEN, device="pc-a", secure=False, cafile=None):
        if secure:
            context = ssl.create_default_context(cafile=cafile)
            connection = http.client.HTTPSConnection("127.0.0.1", self.port, timeout=5,
                                                     context=context)
        else:
            connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        connection.request("POST", "/v1/batches", json.dumps(body or batch()).encode(),
                           {"Authorization": "Bearer " + token, "X-AW-Device": device,
                            "Content-Type": "application/json"})
        response = connection.getresponse()
        try:
            payload = json.loads(response.read())
        finally:
            connection.close()
        return response.status, payload

    def get(self, path="/healthz", secure=False, cafile=None):
        if secure:
            context = ssl.create_default_context(cafile=cafile)
            connection = http.client.HTTPSConnection("127.0.0.1", self.port, timeout=5,
                                                     context=context)
        else:
            connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        connection.request("GET", path)
        response = connection.getresponse()
        try:
            body = json.loads(response.read())
        finally:
            connection.close()
        return response.status, body

class ServeTests(ServeHarness):
    def test_ingress_acknowledges_while_aw_is_unreachable(self):
        path = write_config(self.dir, aw={"url": "http://127.0.0.1:1", "timeout": 1})
        cfg = service.load_config(str(path), env={})
        self.start(cfg)
        status, body = self.post()
        self.assertEqual(status, 200)
        self.assertEqual(body["state"], "durably_received")
        self.assertFalse(body["aw_applied"])
        self.assertEqual(len(Ledger(cfg.ledger_path).snapshot()), 1)
        deadline = time.time() + 5
        health = {}
        while time.time() < deadline:
            state, health = self.get()
            projection = health["projection"]
            if projection["events"]["pending"] == 1 and projection["aw"] == "unreachable":
                break
            time.sleep(0.05)
        self.assertEqual(state, 200)
        self.assertEqual(health["projection"]["events"]["pending"], 1)
        self.assertEqual(health["projection"]["events"]["applied"], 0)
        self.assertEqual(health["projection"]["aw"], "unreachable")
        self.assertEqual(health["receiver"], "ready")
        self.assertNotIn("title", json.dumps(health))

    def test_tls_end_to_end_and_plaintext_refused(self):
        if shutil.which("openssl") is None:
            self.skipTest("openssl is not available")
        cert, key = make_cert(self.dir)
        path = write_config(self.dir, listen="127.0.0.1:0",
                            tls={"cert": str(cert), "key": str(key)})
        cfg = service.load_config(str(path), env={})
        self.start(cfg)
        status, body = self.post(secure=True, cafile=str(cert))
        self.assertEqual(status, 200)
        self.assertEqual(body["state"], "durably_received")
        with self.assertRaises(Exception):
            self.post()  # a plaintext client must not be served
        with self.assertRaises(ssl.SSLError):
            self.post(secure=True)  # untrusted certificate


class ServeReconcileSafetyTests(ServeHarness):
    """The timer-driven reconcile inside ``serve``, not ``Projector.sync``.

    The worker runs on a real thread against a real loopback AW, so these
    assertions cover the path that is actually deployed: `sync_interval` and
    `reconcile_interval` are milliseconds, which makes the first pass (and every
    later one) deterministic within the polling deadline.
    """

    def configure(self):
        path = write_config(self.dir, aw={"url": self.aw.url, "timeout": 5},
                            sync_interval=0.2, reconcile_interval=60, batch=50)
        cfg = service.load_config(str(path), env={})
        # The file must pass validation (sync >= 0.2s, reconcile >= 60s); the
        # worker interval itself is a plain attribute, so the test drives the
        # real timer fast instead of waiting a minute for the first pass.
        cfg.reconcile_interval = 0.05
        # r4.7.2: this harness drives the event workers only. Leaving the settings
        # worker at its 5 s default made it reopen the same ledger/store in a
        # 0.2 s event loop and pushed the liveness waits over their budget when
        # the whole suite ran on a loaded machine.
        cfg.settings_interval = 3600.0
        return cfg

    def wait_until(self, predicate, timeout=20.0, message="condition not reached"):
        # 20 s, not 10: these are liveness assertions ("the worker eventually
        # rebuilt it"), and a loaded machine running the whole suite can make a
        # 0.05 s loop take several seconds between passes. The threshold is not a
        # performance claim, so the margin only removes flakiness.
        deadline = time.time() + timeout
        while time.time() < deadline:
            value = predicate()
            if value:
                return value
            time.sleep(0.02)
        self.fail(message)

    def health(self):
        _status, body = self.get()
        return body["projection"]

    def test_the_worker_never_overwrites_a_drifted_row(self):
        cfg = self.configure()
        Ledger(cfg.ledger_path).accept("pc-a", batch())
        self.start(cfg)
        self.wait_until(lambda: dict(self.aw.rows), message="sync never reached AW")
        event_id, row = next(iter(self.aw.rows.items()))
        tampered = {"app": "tampered"}
        row["data"] = tampered
        # Wait until an automatic pass has seen the drift and blocked the bucket.
        self.wait_until(lambda: (self.health().get("last_reconcile_at")
                                 and self.health().get("blocked_buckets")),
                        message="reconcile worker never observed the drift")
        # Several further cycles must leave the drifted row exactly as it is.
        time.sleep(0.5)
        self.assertEqual(self.aw.rows[event_id]["data"], tampered,
                         "the automatic path overwrote drift without --repair")
        self.assertEqual(self.health()["blocked_buckets"], 1)

    def test_the_worker_recovers_rows_aw_lost(self):
        cfg = self.configure()
        Ledger(cfg.ledger_path).accept("pc-a", batch())
        self.start(cfg)
        self.wait_until(lambda: dict(self.aw.rows), message="sync never reached AW")
        event_id = next(iter(self.aw.rows))
        expected = dict(self.aw.rows[event_id]["data"])
        self.aw.rows.pop(event_id)          # what an AW crash leaves behind
        self.wait_until(lambda: event_id in self.aw.rows,
                        message="the worker never restored the lost row")
        self.assertEqual(self.aw.rows[event_id]["data"], expected)
        self.assertEqual(self.health()["blocked_buckets"], 0)

    def test_the_worker_rebuilds_a_wiped_aw_database(self):
        """A datastore that lost its database answers 404 for every bucket."""
        cfg = self.configure()
        Ledger(cfg.ledger_path).accept("pc-a", batch())
        self.start(cfg)
        self.wait_until(lambda: dict(self.aw.rows), message="sync never reached AW")
        reserved = {event_id: dict(row) for event_id, row in self.aw.rows.items()}
        self.aw.buckets.clear()
        self.aw.rows.clear()
        self.wait_until(lambda: set(self.aw.rows) == set(reserved),
                        message="the worker never rebuilt the lost bucket and rows")
        for event_id, row in reserved.items():
            self.assertEqual(self.aw.rows[event_id]["data"], row["data"])
        self.wait_until(lambda: self.health()["events"]["applied"] == len(reserved)
                        and self.health()["events"]["pending"] == 0,
                        message="health never settled after recovery")
        projection = self.health()
        self.assertEqual(projection["blocked_buckets"], 0)
        self.assertEqual(projection["aw"], "ok")
        # ``State.last_error`` keeps the newest recorded failure until a later
        # failure replaces it; a successful pass records ``error=None`` and does
        # not clear it, so recovery is read from the counts, not from that field.
        self.assertEqual(projection["events"]["applied"], len(reserved))


def make_cert(directory: Path):
    cert, key = directory / "cert.pem", directory / "key.pem"
    subprocess.run([
        "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
        "-keyout", str(key), "-out", str(cert),
        "-subj", "/CN=aw-cloud-sync-test",
        "-addext", "subjectAltName=IP:127.0.0.1,DNS:localhost",
    ], check=True, capture_output=True)
    return cert, key


class CommandTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        self.addCleanup(self.tmp.cleanup)
        self.aw = FakeAW()
        self.addCleanup(self.aw.close)

    def config(self, **overrides):
        aw = {"url": self.aw.url, "timeout": 5}
        aw.update(overrides.pop("aw", {}))
        path = write_config(self.dir, aw=aw, **overrides)
        return service.load_config(str(path), env={})

    def seed(self, cfg, count=1):
        ledger = Ledger(cfg.ledger_path)
        ledger.accept("pc-a", batch())
        return ledger

    def run_cli(self, argv):
        stdout = io.StringIO()
        with redirect_stdout(stdout):
            code = service.main(argv)
        return code, stdout.getvalue()

    def test_sync_status_and_reconcile_cli(self):
        cfg = self.config()
        self.seed(cfg)
        code, out = self.run_cli(["sync", "--config", str(self.dir / "config.json")])
        self.assertEqual(code, 0, out)
        report = json.loads(out)
        self.assertEqual(report["applied"], 1)
        self.assertIsNone(report["error"])
        self.assertEqual(len(self.aw.rows), 1)
        code, out = self.run_cli(["status", "--config", str(self.dir / "config.json")])
        self.assertEqual(code, 0, out)
        status = json.loads(out)
        self.assertEqual(status["events"]["applied"], 1)
        self.assertTrue(status["guard"]["ok"])
        code, out = self.run_cli(["reconcile", "--config", str(self.dir / "config.json")])
        self.assertEqual(code, 0, out)
        report = json.loads(out)
        self.assertEqual((report["missing"], report["mismatched"], report["foreign"]), (0, 0, 0))

    def test_sync_cli_exits_3_when_aw_is_unreachable(self):
        cfg = self.config(aw={"url": "http://127.0.0.1:1", "timeout": 1})
        ledger = self.seed(cfg)
        code, out = self.run_cli(["sync", "--config", str(self.dir / "config.json")])
        self.assertEqual(code, 3, out)
        self.assertIsNotNone(json.loads(out)["error"])
        self.assertEqual(len(Ledger(cfg.ledger_path).snapshot()), 1)
        self.assertEqual(len(self.aw.rows), 0)

    def test_reconcile_defaults_to_report_only(self):
        cfg = self.config()
        self.seed(cfg)
        self.run_cli(["sync", "--config", str(self.dir / "config.json")])
        next(iter(self.aw.rows.values()))["data"] = {"app": "tampered"}
        code, out = self.run_cli(["reconcile", "--config", str(self.dir / "config.json")])
        self.assertEqual(code, 2, out)
        report = json.loads(out)
        self.assertEqual(report["mode"], "report")
        self.assertEqual((report["mismatched"], report["repaired"]), (1, 0))
        self.assertEqual(next(iter(self.aw.rows.values()))["data"], {"app": "tampered"})

    def test_reconcile_no_repair_flag_is_still_report_only(self):
        cfg = self.config()
        self.seed(cfg)
        self.run_cli(["sync", "--config", str(self.dir / "config.json")])
        next(iter(self.aw.rows.values()))["data"] = {"app": "tampered"}
        code, out = self.run_cli(
            ["reconcile", "--no-repair", "--config", str(self.dir / "config.json")])
        self.assertEqual(code, 2, out)
        self.assertEqual(json.loads(out)["mismatched"], 1)
        self.assertEqual(next(iter(self.aw.rows.values()))["data"], {"app": "tampered"})

    def test_reconcile_repair_flag_rewrites_drift(self):
        cfg = self.config()
        self.seed(cfg)
        self.run_cli(["sync", "--config", str(self.dir / "config.json")])
        next(iter(self.aw.rows.values()))["data"] = {"app": "tampered"}
        code, out = self.run_cli(
            ["reconcile", "--repair", "--config", str(self.dir / "config.json")])
        self.assertEqual(code, 0, out)
        report = json.loads(out)
        self.assertEqual((report["mode"], report["repaired"]), ("repair", 1))
        self.assertEqual(next(iter(self.aw.rows.values()))["data"]["app"], "editor")

    def test_status_cli_does_not_need_aw(self):
        cfg = self.config(aw={"url": "http://127.0.0.1:1", "timeout": 1})
        code, out = self.run_cli(["status", "--config", str(self.dir / "config.json")])
        self.assertEqual(code, 0, out)
        self.assertEqual(json.loads(out)["events"]["total"], 0)

    def test_invalid_config_exits_2(self):
        broken = self.dir / "broken.json"
        broken.write_text("{not json", encoding="utf-8")
        stderr = io.StringIO()
        original = service.sys.stderr
        service.sys.stderr = stderr
        try:
            with redirect_stdout(io.StringIO()):
                code = service.main(["sync", "--config", str(broken)])
        finally:
            service.sys.stderr = original
        self.assertEqual(code, 2)
        self.assertIn("configuration error", stderr.getvalue())


if __name__ == "__main__":
    unittest.main()
