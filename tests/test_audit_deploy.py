"""独立审计：部署资产的静态一致性（不是容器验收）。

本机没有 Docker，无法 `docker compose config` 或实际起容器；这里只做**可判定的
一致性断言**：Dockerfile 的 COPY 源存在、compose 的每个变量在示例环境文件里有
说明、secrets 路径与接收端配置一致、uid 与 chown 一致、AW 不发布端口。

任何需要真实 Docker/NAS 的结论都不在本文件内。

运行：PYTHONPATH=src python3 -m unittest tests.test_audit_deploy -v
"""
from __future__ import annotations

import json
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
COMPOSE = ROOT / "compose.yaml"
DOCKERFILE = ROOT / "Dockerfile"
ENV_EXAMPLE = ROOT / "deploy" / "production.env.example"
RECEIVER_EXAMPLE = ROOT / "deploy" / "receiver.example.json"


@unittest.skipUnless(COMPOSE.exists() and DOCKERFILE.exists(),
                     "部署资产尚未落地（compose.yaml/Dockerfile 不存在）")
class DeployAssetTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.compose = COMPOSE.read_text(encoding="utf-8")
        cls.dockerfile = DOCKERFILE.read_text(encoding="utf-8")
        cls.env_example = ENV_EXAMPLE.read_text(encoding="utf-8") if ENV_EXAMPLE.exists() else ""

    def test_dockerfile_copy_sources_exist(self):
        for source in re.findall(r"^COPY\s+(\S+)", self.dockerfile, re.MULTILINE):
            with self.subTest(source=source):
                self.assertTrue((ROOT / source).exists(), f"Dockerfile COPY {source} 不存在")

    def test_every_compose_variable_is_documented_in_the_env_example(self):
        """QA-09 (P3，已修)：compose 用到的变量必须在示例环境文件里有名字。

        旧实现 ``AWCS_IMAGE`` 未出现在 ``deploy/production.env.example``，运维无法
        从示例得知可固定接收端镜像标签。修复后变量已列入；本断言不检查取值。
        """
        used = set(re.findall(r"\$\{([A-Z0-9_]+)(?::[-?][^}]*)?\}", self.compose))
        documented = set(re.findall(r"^([A-Z0-9_]+)=", self.env_example, re.MULTILINE))
        missing = used - documented - {"COMPOSE_PROJECT_NAME"}
        self.assertEqual(missing, set(), f"compose 使用但示例环境文件未列出：{sorted(missing)}")

    def test_secret_paths_match_the_receiver_configuration(self):
        config = json.loads(RECEIVER_EXAMPLE.read_text(encoding="utf-8"))
        self.assertIn(f'file: ${{AWCS_CONFIG_FILE:?', self.compose)
        self.assertEqual(config["tls"]["cert"], "/run/secrets/awcs_tls_cert")
        self.assertEqual(config["tls"]["key"], "/run/secrets/awcs_tls_key")
        self.assertIn("awcs_tls_cert:", self.compose)
        self.assertIn("awcs_tls_key:", self.compose)
        for name in ("awcs_tls_cert", "awcs_tls_key", "awcs_config"):
            with self.subTest(secret=name):
                self.assertIn(f"- {name}", self.compose)

    def test_container_uids_match_the_permission_service(self):
        self.assertIn("USER 10002:10002", self.dockerfile)
        self.assertIn("chown -R 10002:10002 /data", self.compose)
        self.assertIn("chown -R 10001:10001 /aw", self.compose)
        self.assertIn('user: "10001:10001"', self.compose)

    def test_activitywatch_is_not_published_and_sits_on_an_internal_network(self):
        aw_block = self.compose.split("  aw:", 1)[1].split("\n  receiver:", 1)[0]
        self.assertNotIn("ports:", aw_block)
        self.assertIn("      - internal", aw_block)
        self.assertIn("internal:\n    internal: true", self.compose)

    def test_no_floating_latest_tags(self):
        self.assertNotIn(":latest", self.compose)
        self.assertNotIn(":latest", self.dockerfile)

    def test_receiver_runs_read_only_with_tmpfs_and_drops_privileges(self):
        receiver_block = self.compose.split("  receiver:", 1)[1]
        self.assertIn("read_only: true", receiver_block)
        self.assertIn("/tmp", receiver_block)
        self.assertIn("no-new-privileges:true", receiver_block)

    def test_healthcheck_probes_the_healthz_path(self):
        probe = (ROOT / "deploy" / "healthcheck.py").read_text(encoding="utf-8")
        self.assertIn("/healthz", probe)
        self.assertIn("AWCS_LISTEN", probe)
        self.assertIn("HEALTHCHECK", self.dockerfile)

    def test_aw_image_reference_is_explicit_and_pinned(self):
        """文档型（P3）：默认 `aw-server-rust:6fd29025` 是本地标签，不是可拉取引用。

        `docker compose up` 只有在拉取阶段才会失败，不是 fail-fast；README 要求先用
        `deploy/build-aw-image.sh` 构建。终验必须显式设置 `AW_SERVER_IMAGE`。
        """
        match = re.search(r"AW_SERVER_IMAGE:-([^}]+)", self.compose)
        self.assertIsNotNone(match)
        self.assertNotIn("/", match.group(1))   # 无 registry 前缀
        self.assertIn("build-aw-image.sh", self.env_example)


if __name__ == "__main__":
    unittest.main()
