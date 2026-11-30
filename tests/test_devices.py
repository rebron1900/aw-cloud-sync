"""Device API keys: issue, revoke, persistence, and the auto_enroll escape hatch.

Run with ``pytest tests/test_devices.py``.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import tempfile
import unittest

from aw_cloud_sync.receiver import DeviceAuth

TOKEN = "t" * 48


def bearer(token: str) -> str:
    return f"Bearer {token}"


class IssueTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = Path(self.tmp.name) / "devices.json"

    def tearDown(self):
        self.tmp.cleanup()

    def test_issued_token_authenticates_and_only_the_hash_is_stored(self):
        auth = DeviceAuth({}, devices_path=self.path, allow_empty=True)
        token = auth.issue("laptop")
        self.assertGreaterEqual(len(token), 32)
        self.assertTrue(auth.authenticate("laptop", bearer(token)))
        self.assertFalse(auth.authenticate("laptop", bearer("x" * 48)))
        raw = self.path.read_text(encoding="utf-8")
        self.assertNotIn(token, raw)
        stored = json.loads(raw)["laptop"]["sha256"]
        self.assertEqual(stored, hashlib.sha256(token.encode()).hexdigest())
        self.assertEqual(os.stat(self.path).st_mode & 0o777, 0o600)

    def test_an_issued_key_survives_a_restart_with_auto_enroll_off(self):
        auth = DeviceAuth({}, devices_path=self.path, allow_empty=True)
        token = auth.issue("laptop")
        again = DeviceAuth({}, auto_enroll=False, devices_path=self.path)
        self.assertTrue(again.authenticate("laptop", bearer(token)))

    def test_revoke_stops_the_key(self):
        auth = DeviceAuth({}, devices_path=self.path, allow_empty=True)
        token = auth.issue("laptop")
        self.assertTrue(auth.revoke("laptop"))
        self.assertFalse(auth.authenticate("laptop", bearer(token)))
        self.assertFalse(auth.revoke("laptop"))

    def test_the_config_map_is_immutable(self):
        auth = DeviceAuth({"pc": hashlib.sha256(TOKEN.encode()).hexdigest()},
                          devices_path=self.path, allow_empty=True)
        with self.assertRaises(ValueError):
            auth.issue("pc")
        with self.assertRaises(ValueError):
            auth.revoke("pc")
        self.assertEqual(auth.listing(),
                         [{"device": "pc", "source": "config", "created": None}])

    def test_a_fresh_server_refuses_to_start_without_any_key(self):
        with self.assertRaises(ValueError):
            DeviceAuth({}, devices_path=self.path)

    def test_an_unknown_device_is_rejected_when_auto_enroll_is_off(self):
        DeviceAuth({}, devices_path=self.path, allow_empty=True).issue("laptop")
        auth = DeviceAuth({}, auto_enroll=False, devices_path=self.path)
        self.assertFalse(auth.authenticate("stranger", bearer("s" * 48)))

    def test_auto_enroll_still_accepts_a_long_token_but_records_it(self):
        auth = DeviceAuth({}, auto_enroll=True, devices_path=self.path)
        self.assertTrue(auth.authenticate("phone", bearer("p" * 48)))
        self.assertIn("phone", json.loads(self.path.read_text(encoding="utf-8")))
        self.assertEqual(auth.listing()[0]["source"], "issued")

    def test_the_old_flat_file_format_still_loads(self):
        self.path.write_text(json.dumps(
            {"laptop": hashlib.sha256(TOKEN.encode()).hexdigest()}), encoding="utf-8")
        auth = DeviceAuth({}, devices_path=self.path)
        self.assertTrue(auth.authenticate("laptop", bearer(TOKEN)))


if __name__ == "__main__":
    unittest.main()
