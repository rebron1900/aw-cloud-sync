"""独立审计：服务配置边界与单实例约束。

不接触真实 ActivityWatch、不监听公网、不下发任何配置；只用临时目录。

运行：PYTHONPATH=src python3 -m unittest tests.test_audit_service -v
"""
from __future__ import annotations

import contextlib
import hashlib
import io
import json
from pathlib import Path
import tempfile
import unittest

from aw_cloud_sync.projection import ProcessLock, ProjectionError
from aw_cloud_sync.service import ConfigError, cmd_digest_token, cmd_status, cmd_sync, load_config

DIGEST = hashlib.sha256(b"t" * 40).hexdigest()


class ConfigBase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.data = self.root / "data"
        self.data.mkdir()

    def tearDown(self):
        self.tmp.cleanup()

    def config(self, **overrides):
        value = {
            "listen": "127.0.0.1:8443",
            "data_dir": str(self.data),
            "devices": {"pc-a": DIGEST},
            "aw": {"url": "http://127.0.0.1:1"},
        }
        value.update(overrides)
        path = self.root / "config.json"
        path.write_text(json.dumps(value))
        return load_config(str(path))


class ConfigValidationTests(ConfigBase):
    def test_loopback_plaintext_is_allowed(self):
        cfg = self.config()
        self.assertEqual(cfg.bind, ("127.0.0.1", 8443))
        self.assertFalse(cfg.allow_plaintext)

    def test_plaintext_on_a_non_loopback_bind_is_refused(self):
        with self.assertRaises(ConfigError):
            self.config(listen="0.0.0.0:8443")
        cfg = self.config(listen="0.0.0.0:8443", allow_plaintext=True)
        self.assertTrue(cfg.allow_plaintext)

    def test_tls_requires_cert_and_key_together(self):
        with self.assertRaises(ConfigError):
            self.config(tls={"cert": "/tmp/x.pem"})
        with self.assertRaises(ConfigError):
            self.config(tls={"key": "/tmp/x.pem"})

    def test_unknown_keys_are_refused(self):
        for overrides in ({"extra": 1}, {"aw": {"url": "http://127.0.0.1:1", "nope": 1}},
                          {"tls": {"cert": "/a", "key": "/b", "nope": 1}}):
            with self.subTest(overrides=overrides):
                with self.assertRaises(ConfigError):
                    self.config(**overrides)

    def test_device_credentials_must_be_64_hex(self):
        for digest in ("", "a" * 63, "z" * 64, 123):
            with self.subTest(digest=digest):
                with self.assertRaises(ConfigError):
                    self.config(devices={"pc-a": digest})
        with self.assertRaises(ConfigError):
            self.config(devices={})

    def test_batch_and_interval_bounds(self):
        for overrides in ({"batch": 0}, {"batch": 2001}, {"batch": True},
                          {"sync_interval": 0.1}, {"reconcile_interval": 30}):
            with self.subTest(overrides=overrides):
                with self.assertRaises(ConfigError):
                    self.config(**overrides)

    def test_listen_must_be_host_colon_port(self):
        # 0 是有意允许的临时端口（测试/一次性工具），其余越界与非法值必须拒绝。
        self.assertEqual(self.config(listen="127.0.0.1:0").bind, ("127.0.0.1", 0))
        for listen in ("8443", "127.0.0.1:70000", "127.0.0.1:abc", "127.0.0.1:-1"):
            with self.subTest(listen=listen):
                with self.assertRaises(ConfigError):
                    self.config(listen=listen)

    def test_aw_url_is_only_validated_later(self):
        """文档型（P3）：``aw.url`` 在配置阶段不校验，只有构建客户端时才报错。

        结果是 ``serve`` 启动阶段才失败，而不是配置校验阶段。
        """
        cfg = self.config(aw={"url": "ftp://example"})
        self.assertEqual(cfg.aw["url"], "ftp://example")
        from aw_cloud_sync.service import aw_client
        with self.assertRaises(ValueError):
            aw_client(cfg)


class SingleInstanceTests(ConfigBase):
    def test_status_command_respects_the_projector_lock(self):
        cfg = self.config()
        with ProcessLock(cfg.lock_path):
            with contextlib.redirect_stdout(io.StringIO()):
                with self.assertRaises(ProjectionError):
                    cmd_status(cfg)

    def test_one_shot_sync_must_also_respect_the_projector_lock(self):
        """QA-07 (P2，已修)：一次性 ``sync`` 必须与服务互斥。

        ``serve``/``reconcile``/``status`` 都取 ``ProcessLock``，旧 ``cmd_sync`` 不取；
        服务运行时执行 ``service sync`` 会出现第二个投影进程并发分配 cloud id
        并写 AW。修复后 ``cmd_sync`` 在同一个锁上失败（ProjectionError），不排队。
        """
        cfg = self.config()
        with ProcessLock(cfg.lock_path):
            with contextlib.redirect_stdout(io.StringIO()):
                with self.assertRaises(ProjectionError):
                    cmd_sync(cfg)


class ServeWiringTests(unittest.TestCase):
    """``serve`` 定时对账的接线：自动路径不得带 repair 写权限。

    行为层已在 ``test_audit_projection.SafeReconcileTests`` 实测；这里只钉住接线，
    防止有人把 ``serve`` 的周期重新接回 ``repair=True``。
    """

    def test_the_automatic_reconcile_pass_is_wired_to_safe_mode(self):
        import ast
        import inspect
        from aw_cloud_sync import service

        tree = ast.parse(inspect.getsource(service.serve))
        calls = [node for node in ast.walk(tree)
                 if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                 and node.func.attr == "reconcile"]
        self.assertEqual(len(calls), 1, ast.dump(tree)[:200])
        keywords = {keyword.arg: ast.unparse(keyword.value) for keyword in calls[0].keywords}
        self.assertEqual(keywords, {"repair": "False", "recover_missing": "True"})


class CommandTests(unittest.TestCase):
    def test_digest_token_refuses_short_secrets(self):
        import sys
        original = sys.stdin
        try:
            sys.stdin = io.StringIO("short\n")
            with contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(cmd_digest_token(), 2)
            sys.stdin = io.StringIO("t" * 40 + "\n")
            buffer = io.StringIO()
            with contextlib.redirect_stdout(buffer):
                self.assertEqual(cmd_digest_token(), 0)
            self.assertEqual(buffer.getvalue().strip(), DIGEST)
        finally:
            sys.stdin = original


if __name__ == "__main__":
    unittest.main()
