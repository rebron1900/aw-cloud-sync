import hashlib
import http.client
import json
from pathlib import Path
import stat
import tempfile
import threading
import unittest

from aw_cloud_sync.ledger import Ledger
from aw_cloud_sync.receiver import DeviceAuth, make_server
from aw_cloud_sync.service import ConfigError, load_config

TOKEN = "t" * 40
DIGEST = hashlib.sha256(TOKEN.encode()).hexdigest()


def batch(device="android-phone"):
    return {
        "protocol": 1,
        "epoch": "epoch-1",
        "batch_id": "batch-1",
        "buckets": [{
            "id": "aw-watcher-android_" + device,
            "metadata": {
                "type": "currentwindow",
                "client": "controlfree-android",
                "hostname": device,
            },
            "events": [{
                "id": 1,
                "revision": 1,
                "event": {
                    "timestamp": "2026-11-29T10:00:00+08:00",
                    "duration": 60,
                    "data": {"app": "示例", "package": "com.example.app", "classname": "com.example.app"},
                },
            }],
        }],
    }


class DeviceAuthAutoEnrollTests(unittest.TestCase):
    def test_first_request_enrolls_and_persists(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "devices.json"
            auth = DeviceAuth({}, auto_enroll=True, devices_path=path)

            self.assertTrue(auth.authenticate("android-phone", "Bearer " + TOKEN))
            self.assertTrue(path.exists())
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
            stored = json.loads(path.read_text(encoding="utf-8"))
            self.assertEqual(stored["android-phone"]["sha256"], DIGEST)
            self.assertIn("created", stored["android-phone"])
            self.assertFalse(auth.authenticate("android-phone", "Bearer " + "x" * 40))

            restarted = DeviceAuth({}, auto_enroll=True, devices_path=path)
            self.assertTrue(restarted.authenticate("android-phone", "Bearer " + TOKEN))

    def test_auto_enroll_rejects_short_token_and_invalid_device(self):
        with tempfile.TemporaryDirectory() as tmp:
            auth = DeviceAuth({}, auto_enroll=True, devices_path=Path(tmp) / "devices.json")
            self.assertFalse(auth.authenticate("android-phone", "Bearer " + "s" * 20))
            self.assertFalse(auth.authenticate("has space", "Bearer " + TOKEN))
            self.assertEqual(auth.devices, {})

    def test_auto_enroll_off_rejects_unknown_device(self):
        auth = DeviceAuth({"pc-a": DIGEST}, auto_enroll=False)
        self.assertFalse(auth.authenticate("android-phone", "Bearer " + TOKEN))
        with self.assertRaises(ValueError):
            DeviceAuth({})


class ConfigAutoEnrollTests(unittest.TestCase):
    def write_config(self, root: Path, **extra) -> Path:
        path = root / "config.json"
        value = {
            "listen": "127.0.0.1:0",
            "data_dir": str(root),
            "auto_enroll": True,
        }
        value.update(extra)
        path.write_text(json.dumps(value), encoding="utf-8")
        return path

    def test_empty_devices_allowed_and_path_defaults_into_data_dir(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cfg = load_config(str(self.write_config(root)))
            self.assertTrue(cfg.auto_enroll)
            self.assertEqual(cfg.devices, {})
            self.assertEqual(cfg.devices_path, str(root / "devices.json"))

    def test_persisted_devices_survive_restart(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            path = self.write_config(root)
            (root / "devices.json").write_text(
                json.dumps({"android-phone": DIGEST}), encoding="utf-8"
            )
            cfg = load_config(str(path))
            self.assertEqual(cfg.devices, {"android-phone": DIGEST})

    def test_invalid_persisted_file_fails_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            path = self.write_config(root)
            (root / "devices.json").write_text("[]", encoding="utf-8")
            with self.assertRaises(ConfigError):
                load_config(str(path))

    def test_auto_enroll_off_still_requires_a_device(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            path = self.write_config(root, auto_enroll=False)
            with self.assertRaises(ConfigError):
                load_config(str(path))


class AutoEnrollIngressTests(unittest.TestCase):
    def post(self, server, device="android-phone", token=TOKEN):
        connection = http.client.HTTPConnection(*server.server_address, timeout=5)
        connection.request(
            "POST",
            "/v1/batches",
            json.dumps(batch(device)).encode(),
            {
                "Authorization": "Bearer " + token,
                "X-AW-Device": device,
                "Content-Type": "application/json",
            },
        )
        response = connection.getresponse()
        status, body = response.status, json.loads(response.read())
        connection.close()
        return status, body

    def test_first_upload_enrolls_and_survives_restart(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            devices = root / "devices.json"

            auth = DeviceAuth({}, auto_enroll=True, devices_path=devices)
            server = make_server(("127.0.0.1", 0), Ledger(root / "ledger.sqlite"), auth)
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                status, body = self.post(server)
                self.assertEqual(status, 200)
                self.assertTrue(body["received"])
            finally:
                server.shutdown()
                server.server_close()
                thread.join()

            stored = json.loads(devices.read_text())
            self.assertEqual(stored["android-phone"]["sha256"], DIGEST)

            restarted = DeviceAuth({}, auto_enroll=True, devices_path=devices)
            server = make_server(("127.0.0.1", 0), Ledger(root / "ledger-2.sqlite"), restarted)
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                status, body = self.post(server)
                self.assertEqual(status, 200)
                self.assertTrue(body["received"])
                self.assertEqual(self.post(server, token="x" * 40)[0], 401)
            finally:
                server.shutdown()
                server.server_close()
                thread.join()


if __name__ == "__main__":
    unittest.main()
