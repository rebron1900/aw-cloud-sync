"""独立审计：设备认证（DeviceAuth）的真实断言。

查询字符串与请求体都不携带设备身份，身份只来自 ``X-AW-Device`` 与
``Authorization: Bearer``；配置只存 SHA-256 摘要。

运行：PYTHONPATH=src python3 -m unittest tests.test_audit_auth -v
"""
from __future__ import annotations

import hashlib
import unittest

from aw_cloud_sync.receiver import DeviceAuth

TOKEN = "a" * 40
DIGEST = hashlib.sha256(TOKEN.encode()).hexdigest()


class AuthenticationTests(unittest.TestCase):
    def setUp(self):
        self.auth = DeviceAuth({"pc-a": DIGEST, "pc-b": hashlib.sha256(b"b" * 40).hexdigest()})

    def test_correct_token_for_the_named_device_only(self):
        self.assertTrue(self.auth.authenticate("pc-a", "Bearer " + TOKEN))
        self.assertFalse(self.auth.authenticate("pc-b", "Bearer " + TOKEN))
        self.assertFalse(self.auth.authenticate("pc-a", "Bearer " + "b" * 40))

    def test_unknown_device_never_authenticates(self):
        for device in ("pc-c", "", "PC-A", "pc-a "):
            with self.subTest(device=device):
                self.assertFalse(self.auth.authenticate(device, "Bearer " + TOKEN))

    def test_missing_or_malformed_authorization_never_authenticates(self):
        for header in ("", TOKEN, "Token " + TOKEN, "Bearer" + TOKEN,
                       "Bearer ", "Bearer  " + TOKEN, "Bearer " + TOKEN + " "):
            with self.subTest(header=header):
                self.assertFalse(self.auth.authenticate("pc-a", header))

    def test_all_zero_digest_cannot_be_satisfied(self):
        zero = DeviceAuth({"pc-a": "0" * 64})
        for token in ("\x00" * 32, "0" * 32, "0" * 64, ""):
            with self.subTest(token=token[:4]):
                self.assertFalse(zero.authenticate("pc-a", "Bearer " + token))

    def test_auth_scheme_is_case_insensitive_per_rfc7235(self):
        """QA-04 (P3，已修)：auth-scheme 大小写不敏感，形状错误仍然拒绝。

        RFC 7235 规定 auth-scheme 不区分大小写。旧实现只认 ``Bearer `` 精确前缀，
        合法客户端发 ``bearer <token>`` 一律 401。修复后按单个 SP 切分并比较 scheme。
        """
        for header in ("bearer " + TOKEN, "BEARER " + TOKEN):
            with self.subTest(header=header[:6]):
                self.assertTrue(self.auth.authenticate("pc-a", header))

    def test_minimum_token_length_is_a_documented_constraint(self):
        """文档型（P3）：摘要正确但 token 短于 32 字符仍然 401。

        ``len(token) >= 32`` 是硬校验，配置端必须使用长 token；短 token 无法登录。
        """
        short = "s" * 20
        auth = DeviceAuth({"pc-a": hashlib.sha256(short.encode()).hexdigest()})
        self.assertFalse(auth.authenticate("pc-a", "Bearer " + short))

    def test_configuration_rejects_empty_or_malformed_digests(self):
        with self.assertRaises(ValueError):
            DeviceAuth({})
        for digest in ("", "z" * 64, "A" * 63, "A" * 65, "A" * 64 + "0", None, b"A" * 64):
            with self.subTest(digest=str(digest)[:8]):
                with self.assertRaises(ValueError):
                    DeviceAuth({"pc-a": digest})

    def test_configuration_rejects_invalid_device_names(self):
        for device in ("", "has space", "x" * 161, "中文", None):
            with self.subTest(device=device):
                with self.assertRaises(ValueError):
                    DeviceAuth({device: DIGEST})

    def test_uppercase_hex_digest_is_accepted(self):
        auth = DeviceAuth({"pc-a": DIGEST.upper()})
        self.assertTrue(auth.authenticate("pc-a", "Bearer " + TOKEN))


if __name__ == "__main__":
    unittest.main()
