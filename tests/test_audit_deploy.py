"""独立审计：部署资产的静态一致性（不是容器验收）。

本机没有 Docker，无法 `docker compose config` 或实际起容器；这里只做**可判定的
一致性断言**：Dockerfile 的 COPY 源存在、compose 的每个变量在示例环境文件里有
说明、secrets 路径与接收端配置一致、uid 与 chown 一致、只跑一个 serve-r5 进程。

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
            if source.startswith("--from="):
                continue
            with self.subTest(source=source):
                self.assertTrue((ROOT / source).exists(), f"Dockerfile COPY {source} 不存在")

    def test_every_compose_variable_is_documented_in_the_env_example(self):
        used = set(re.findall(r"\$\{([A-Z0-9_]+)(?::[-?][^}]*)?\}", self.compose))
        documented = set(re.findall(r"^([A-Z0-9_]+)=", self.env_example, re.MULTILINE))
        missing = used - documented - {"COMPOSE_PROJECT_NAME"}
        self.assertEqual(missing, set(), f"compose 使用但示例环境文件未列出：{sorted(missing)}")

    def test_secret_paths_match_the_receiver_configuration(self):
        config = json.loads(RECEIVER_EXAMPLE.read_text(encoding="utf-8"))
        self.assertIn("api", config)
        self.assertEqual(config["data_dir"], "/var/lib/aw-cloud-sync")
        self.assertEqual(config["api"]["ledger"], "/var/lib/aw-cloud-sync/ledger.sqlite")
        self.assertEqual(config["api"]["store"], "/var/lib/aw-cloud-sync/projection.duckdb")
        self.assertIn("file: ${AWCS_CONFIG_FILE:?", self.compose)
        self.assertIn("- awcs_config", self.compose)

    def test_container_uids_match_the_permission_service(self):
        self.assertIn("USER 10002:10002", self.dockerfile)
        self.assertIn("chown -R 10002:10002 /data", self.compose)

    def test_no_second_activitywatch_service(self):
        """r5 的投影是 DuckDB，读接口由本进程提供：compose 里不该再有 AW 服务。"""
        self.assertNotIn("\n  aw:", self.compose)
        self.assertNotIn("aw-server-rust", self.compose)
        self.assertNotIn("AW_SERVER_IMAGE", self.compose)

    def test_the_container_runs_serve_r5_and_exposes_both_ports(self):
        self.assertIn('CMD ["serve-r5"]', self.dockerfile)
        self.assertIn("EXPOSE 8443 5602", self.dockerfile)
        self.assertIn('}:8443"', self.compose)
        self.assertIn('}:5602"', self.compose)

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


if __name__ == "__main__":
    unittest.main()
