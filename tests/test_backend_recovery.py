"""后端缺陷修复的确定性回归测试（QA-01 / QA-03 / QA-05 / QA-06 / QA-07 / QA-08 / QA-09）。

与 ``tests/test_audit_*.py`` 的区别：审计用例以 ``expectedFailure`` 固化缺陷复现，
这里正面断言修复后的契约，因此它们必须一直通过，不靠“预期失败”计数。

用内存假 AW 复刻 aw-server-rust 6fd29025 的相关语义（单一全局 id 空间、
``INSERT OR REPLACE``、304 建桶、``GET /events/<id>`` 404），只喂合成数据；
不连接真实 ActivityWatch，不读写真实数据目录。

运行：``PYTHONPATH=src python3 -m unittest tests.test_backend_recovery -v``
"""
from __future__ import annotations

import copy
import hashlib
import io
import json
import os
from contextlib import redirect_stdout, redirect_stderr
from pathlib import Path
import re
import shutil
import sqlite3
import tempfile
import threading
import unittest
import unittest.mock

from aw_cloud_sync import cli
from aw_cloud_sync.ledger import Ledger, backup_database, checkpoint_database
from aw_cloud_sync.projection import (ProcessLock, ProjectionError, Projector, Store,
                                      duration_ns, timestamp_ns)
from aw_cloud_sync import service
from aw_cloud_sync.service import cmd_backup, load_config

DIGEST = hashlib.sha256(b"t" * 40).hexdigest()
ROOT = Path(__file__).resolve().parents[1]


def make_batch(*, device_bucket="aw-watcher-window_h", host="h", event_id=123,
               revision=1, batch_id="b1", epoch="epoch-1", duration=10,
               timestamp="2026-11-19T09:00:00Z", data=None):
    return {"protocol": 1, "epoch": epoch, "batch_id": batch_id, "buckets": [{
        "id": device_bucket,
        "metadata": {"type": "currentwindow", "client": "aw-watcher-window",
                     "hostname": host},
        "events": [{"id": event_id, "revision": revision, "event": {
            "timestamp": timestamp, "duration": duration,
            "data": data if data is not None else {"app": "editor", "title": "synthetic"},
        }}],
    }]}


class FakeAw:
    """内存 AW：一个全局 id 空间，写入即 REPLACE。"""

    def __init__(self):
        self.buckets: dict[str, dict] = {}
        self.events: dict[int, tuple[str, dict]] = {}
        self.writes = 0

    def list_buckets(self):
        return {name: dict(bucket["metadata"]) for name, bucket in self.buckets.items()}

    def event_count(self, bucket):
        return sum(1 for name, _ in self.events.values() if name == bucket)

    def create_bucket(self, bucket, metadata, data):
        if bucket in self.buckets:
            return "existing"
        self.buckets[bucket] = {"metadata": dict(metadata), "data": data}
        return "created"

    def get_bucket(self, bucket):
        entry = self.buckets.get(bucket)
        return dict(entry["metadata"]) if entry else None

    def insert_events(self, bucket, events):
        self.writes += 1
        stored = []
        for event in events:
            payload = {"timestamp": event["timestamp"], "duration": event["duration"],
                       "data": copy.deepcopy(event["data"])}
            event_id = int(event["id"])
            self.events.pop(event_id, None)     # INSERT OR REPLACE，可跨 bucket 搬移
            self.events[event_id] = (bucket, payload)
            stored.append({"id": event_id, **copy.deepcopy(payload)})
        return stored

    def get_event(self, bucket, event_id):
        entry = self.events.get(int(event_id))
        if entry is None or entry[0] != bucket:
            return None
        return {"id": int(event_id), **copy.deepcopy(entry[1])}

    def events_in(self, bucket, start_ns, end_ns):
        result = []
        for event_id, (name, payload) in self.events.items():
            if name != bucket:
                continue
            start = timestamp_ns(payload["timestamp"])
            end = start + duration_ns(payload["duration"])
            if start < end_ns and end > start_ns:
                result.append({"id": event_id, **copy.deepcopy(payload)})
        return result

    def all_events(self, bucket):
        return [{"id": event_id, **copy.deepcopy(payload)}
                for event_id, (name, payload) in self.events.items() if name == bucket]

    def plant(self, bucket, event_id, payload):
        self.buckets.setdefault(bucket, {"metadata": {}, "data": {}})
        self.events[int(event_id)] = (bucket, copy.deepcopy(payload))


class TempDirCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.addCleanup(self.tmp.cleanup)


# --------------------------------------------------------------------------
# QA-01：WAL 切换不得把锁竞争变成崩溃
# --------------------------------------------------------------------------

class WalSwitchTests(TempDirCase):
    def test_open_succeeds_while_another_connection_holds_a_write_transaction(self):
        fresh = self.root / "fresh.sqlite"
        blocker = sqlite3.connect(fresh, timeout=5)
        try:
            blocker.execute("PRAGMA journal_mode=DELETE")
            blocker.execute("CREATE TABLE IF NOT EXISTS t(x)")
            blocker.commit()
            blocker.execute("BEGIN IMMEDIATE")
            blocker.execute("INSERT INTO t VALUES(1)")
            ledger = Ledger(fresh)          # 修复前：立即 database is locked
            self.assertIsInstance(ledger, Ledger)
        finally:
            blocker.rollback()
            blocker.close()
        # 锁释放后真正的操作自行补齐 schema 并可用。
        ledger.accept("pc-a", make_batch())
        self.assertEqual(len(ledger.snapshot()), 1)

    def test_open_retries_the_journal_switch_instead_of_raising(self):
        path = self.root / "switch.sqlite"
        holder = sqlite3.connect(path, timeout=5)
        try:
            self.assertEqual(holder.execute("PRAGMA journal_mode=DELETE").fetchone()[0].lower(),
                             "delete")
            holder.execute("CREATE TABLE IF NOT EXISTS t(x)")
            holder.commit()
            holder.execute("BEGIN IMMEDIATE")
            Ledger(path)
            self.assertEqual(holder.execute("PRAGMA journal_mode").fetchone()[0].lower(), "delete")
        finally:
            holder.rollback()
            holder.close()
        Ledger(path).accept("pc-a", make_batch())
        probe = sqlite3.connect(path, timeout=5)
        try:
            self.assertEqual(probe.execute("PRAGMA journal_mode").fetchone()[0].lower(), "wal")
        finally:
            probe.close()

    def test_concurrent_first_creation_never_raises(self):
        for round_index in range(20):
            path = self.root / f"race-{round_index}.sqlite"
            errors: list[BaseException] = []

            def build():
                try:
                    Ledger(path).accept("pc-a", make_batch(batch_id=f"r{round_index}"))
                except BaseException as exc:      # noqa: BLE001 - the assertion is the point
                    errors.append(exc)

            threads = [threading.Thread(target=build) for _ in range(2)]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join(timeout=60)
            self.assertEqual(errors, [], f"round {round_index}: {errors!r}")
            self.assertEqual(len(Ledger(path).snapshot()), 1)

    def test_store_shares_the_same_behaviour(self):
        path = self.root / "projection.sqlite"
        holder = sqlite3.connect(path, timeout=5)
        try:
            holder.execute("PRAGMA journal_mode=DELETE")
            holder.execute("CREATE TABLE IF NOT EXISTS t(x)")
            holder.commit()
            holder.execute("BEGIN IMMEDIATE")
            self.assertIsInstance(Store(path), Store)
        finally:
            holder.rollback()
            holder.close()


# --------------------------------------------------------------------------
# QA-03：在线 checkpoint / backup 可验证；单个主文件仅在空阅时自洽
# --------------------------------------------------------------------------

class BackupTests(TempDirCase):
    def test_an_idle_checkpoint_leaves_one_self_contained_file(self):
        """Quiescent case only: a TRUNCATE checkpoint then a file copy.

        This holds when nothing pins the WAL. With a live reader it does not;
        :meth:`test_a_long_reader_keeps_the_wal_and_only_the_backup_api_is_complete`
        pins the opposite case, so no claim of “single main file is always a
        backup” survives from here.
        """
        path = self.root / "ledger.sqlite"
        ledger = Ledger(path)
        ledger.accept("pc-a", make_batch(batch_id="u1"))
        ledger.accept("pc-a", make_batch(batch_id="u2", event_id=456))
        wal = Path(str(path) + "-wal")
        self.assertTrue(not wal.exists() or wal.stat().st_size == 0, "WAL 应已被截断")
        copy = self.root / "copy.sqlite"
        shutil.copyfile(path, copy)
        self.assertEqual(len(Ledger(copy).snapshot()), 2)

    def test_backup_run_is_atomic_and_verified(self):
        path = self.root / "ledger.sqlite"
        ledger = Ledger(path)
        ledger.accept("pc-a", make_batch(batch_id="u1"))
        target = self.root / "snapshot" / "ledger.sqlite"
        detail = ledger.backup(target)
        self.assertEqual(detail["integrity"], "ok")
        self.assertEqual(detail["counts"]["events"], 1)
        self.assertEqual(detail["counts"]["batches"], 1)
        self.assertEqual(len(Ledger(target).snapshot()), 1)
        self.assertTrue(not Path(str(target) + "-wal").exists(),
                        "备份必须是单文件，不依赖 -wal 边车")

    def test_backup_refuses_to_overwrite_an_existing_copy(self):
        path = self.root / "ledger.sqlite"
        Ledger(path).accept("pc-a", make_batch())
        target = self.root / "keep.sqlite"
        target.write_bytes(b"operators copy")
        with self.assertRaises(FileExistsError):
            backup_database(path, target)
        self.assertEqual(target.read_bytes(), b"operators copy")

    def test_checkpoint_reports_frames_instead_of_raising(self):
        path = self.root / "ledger.sqlite"
        Ledger(path).accept("pc-a", make_batch())
        detail = checkpoint_database(path, "TRUNCATE")
        self.assertEqual(detail["mode"], "TRUNCATE")
        self.assertIn("checkpointed", detail)
        with self.assertRaises(ValueError):
            checkpoint_database(path, "TRUNCATE; DROP TABLE events")

    def test_a_long_reader_keeps_the_wal_and_only_the_backup_api_is_complete(self):
        """The main file is not a backup while a reader pins the WAL (QA-03)."""
        path = self.root / "ledger.sqlite"
        ledger = Ledger(path)
        ledger.accept("pc-a", make_batch(batch_id="u1"))
        reader = sqlite3.connect(path, timeout=5, isolation_level=None)
        try:
            reader.execute("BEGIN")
            reader.execute("SELECT COUNT(*) FROM events").fetchone()  # pin the snapshot
            ledger.accept("pc-a", make_batch(batch_id="u2", event_id=456))
            detail = checkpoint_database(path, "TRUNCATE")
            self.assertTrue(detail["busy"], detail)
            wal = Path(str(path) + "-wal")
            self.assertTrue(wal.exists() and wal.stat().st_size > 0,
                            "a busy checkpoint must leave the frames in the WAL")
            # A file-level copy of the main database is now incomplete.
            main_only = self.root / "main-only.sqlite"
            shutil.copyfile(path, main_only)
            self.assertEqual(len(Ledger(main_only).snapshot()), 1)
            # The backup API is a consistent online snapshot: both rows.
            target = self.root / "online" / "ledger.sqlite"
            copy = backup_database(path, target)
            self.assertEqual(copy["integrity"], "ok")
            self.assertEqual(copy["counts"]["events"], 2)
            self.assertEqual(len(Ledger(target).snapshot()), 2)
        finally:
            reader.execute("ROLLBACK")
            reader.close()

    def test_destination_is_claimed_atomically_against_a_racing_creator(self):
        """Refusing to overwrite is one O_EXCL create, not a check then a create."""
        path = self.root / "ledger.sqlite"
        Ledger(path).accept("pc-a", make_batch())
        target = self.root / "raced.sqlite"
        real_open = os.open

        def racing_open(name, flags, mode=0o777):
            if str(name) == str(target) and not Path(target).exists():
                Path(target).write_bytes(b"someone elses copy")
            return real_open(name, flags, mode)

        with unittest.mock.patch.object(os, "open", racing_open):
            with self.assertRaises(FileExistsError):
                backup_database(path, target)
        self.assertEqual(target.read_bytes(), b"someone elses copy")


# --------------------------------------------------------------------------
# QA-05 / QA-06：投影 attempted 判定必须按内容，而不是按本地标志
# --------------------------------------------------------------------------

class ProjectionCase(TempDirCase):
    def setUp(self):
        super().setUp()
        self.ledger = Ledger(self.root / "ledger.sqlite")
        self.store = Store(self.root / "projection.sqlite")
        self.aw = FakeAw()
        self.projector = Projector(self.ledger, self.store, self.aw, batch=200,
                                   clock=lambda: 0.0)

    def accept(self, **kwargs):
        return self.ledger.accept("pc-a", make_batch(**kwargs))

    def sync(self):
        return self.projector.sync()

    def cloud_rows(self):
        with self.store.connect() as db:
            return [dict(row) for row in db.execute("SELECT * FROM cloud_events")]

    def bucket_of(self, row):
        return self.store.bucket_row(row["device"], row["epoch"], row["bucket"])["cloud_bucket"]


class AttemptedOwnershipTests(ProjectionCase):
    def test_crash_before_mark_attempted_recovers_to_applied(self):
        self.accept()
        self.sync()
        row, = self.cloud_rows()
        # 崩溃点：AW 已写入、本地 applied/attempted 都未落库。
        with self.store.connect() as db:
            db.execute("UPDATE cloud_events SET applied_revision=0, attempted=0")
        result = self.sync()
        self.assertEqual(result["applied"], 1, result)
        self.assertEqual(result["blocked"], 0, result)
        self.assertEqual(self.store.buckets("blocked"), [])
        self.assertEqual(len(self.aw.events), 1)

    def test_foreign_row_at_reserved_id_is_never_overwritten(self):
        self.accept()
        self.sync()
        row, = self.cloud_rows()
        foreign = {"timestamp": "2026-11-19T10:00:00Z", "duration": 60,
                   "data": {"app": "someone-elses-data"}}
        self.aw.plant(self.bucket_of(row), row["cloud_id"], foreign)
        with self.store.connect() as db:      # attempted 仍为 1：修复前会放行覆盖
            db.execute("UPDATE cloud_events SET applied_revision=0")
            self.assertEqual(db.execute("SELECT attempted FROM cloud_events").fetchone()[0], 1)
        result = self.sync()
        self.assertEqual(result["blocked"], 1, result)
        self.assertEqual(result["applied"], 0, result)
        self.assertEqual(self.aw.get_event(self.bucket_of(row), row["cloud_id"])["data"],
                         foreign["data"])
        self.assertEqual([b["cloud_bucket"] for b in self.store.buckets("blocked")],
                         [self.bucket_of(row)])

    def test_foreign_row_is_not_trusted_by_a_recorded_shape_it_never_had(self):
        self.accept()
        self.sync()
        row, = self.cloud_rows()
        self.aw.plant(self.bucket_of(row), row["cloud_id"],
                      {"timestamp": "2026-11-19T09:00:00Z", "duration": 10,
                       "data": {"app": "editor", "title": "synthetic-but-other"}})
        with self.store.connect() as db:
            db.execute("UPDATE cloud_events SET applied_revision=0")
        self.assertEqual(self.sync()["blocked"], 1)

    def test_own_newer_revision_may_replace_the_row_we_wrote(self):
        self.accept()
        self.sync()
        row, = self.cloud_rows()
        self.accept(revision=2, duration=30, batch_id="b2")
        result = self.sync()
        self.assertEqual(result["applied"], 1, result)
        self.assertEqual(result["blocked"], 0, result)
        stored = self.aw.get_event(self.bucket_of(row), row["cloud_id"])
        self.assertEqual(stored["duration"], 30)
        self.assertEqual(len(self.aw.events), 1)

    def test_explicit_repair_restores_drift_at_our_own_id(self):
        self.accept()
        self.sync()
        row, = self.cloud_rows()
        # 云端被篡改：id 仍属于本投影，内容漂移 → 显式对账修复应当回写账本状态。
        self.aw.plant(self.bucket_of(row), row["cloud_id"],
                      {"timestamp": "2026-11-19T09:00:00Z", "duration": 10,
                       "data": {"app": "tampered"}})
        report = self.projector.reconcile(repair=True)
        self.assertEqual(report["missing"], 0)
        self.assertEqual(report["mismatched"], 1, report)
        self.assertEqual(report["repaired"], 1, report)
        self.assertEqual(self.aw.get_event(self.bucket_of(row), row["cloud_id"])["data"]["app"],
                         "editor")

    def test_automatic_sync_keeps_failing_closed_after_drift(self):
        self.accept()
        self.sync()
        row, = self.cloud_rows()
        self.aw.plant(self.bucket_of(row), row["cloud_id"],
                      {"timestamp": "2026-11-19T09:00:00Z", "duration": 10,
                       "data": {"app": "tampered"}})
        with self.store.connect() as db:
            db.execute("UPDATE cloud_events SET applied_revision=0")
        self.assertEqual(self.sync()["blocked"], 1,
                         "自动 sync 不允许因为历史写入记录就覆盖漂移行")


# --------------------------------------------------------------------------
# QA-07 / QA-08 / CLI / QA-09
# --------------------------------------------------------------------------

class ServiceCase(TempDirCase):
    def config(self, **overrides):
        value = {
            "listen": "127.0.0.1:8443",
            "data_dir": str(self.root / "data"),
            "devices": {"pc-a": DIGEST},
            "aw": {"url": "http://127.0.0.1:1"},
        }
        value.update(overrides)
        (self.root / "data").mkdir(exist_ok=True)
        path = self.root / "config.json"
        path.write_text(json.dumps(value))
        self.path = path
        return load_config(str(path))


class SingleInstanceTests(ServiceCase):
    def test_one_shot_sync_is_excluded_by_the_projector_lock(self):
        cfg = self.config()
        with ProcessLock(cfg.lock_path):
            with self.assertRaises(ProjectionError):
                with redirect_stdout(io.StringIO()):
                    service.cmd_sync(cfg)
            with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                self.assertEqual(service.main(["sync", "--config", str(self.path)]), 3)

    def test_backup_is_not_blocked_by_the_projector_lock(self):
        cfg = self.config()
        Ledger(cfg.ledger_path).accept("pc-a", make_batch())
        target = self.root / "online-backup"
        with ProcessLock(cfg.lock_path):
            with redirect_stdout(io.StringIO()) as buffer:
                self.assertEqual(cmd_backup(cfg, str(target)), 0)
        report = json.loads(buffer.getvalue())
        self.assertTrue(report["ok"], report)
        self.assertEqual(report["databases"][0]["counts"]["events"], 1)


class OnlineBackupTests(ServiceCase):
    """``cmd_backup`` verification must not compare two different instants."""

    def backup(self, cfg, name):
        target = self.root / name
        with redirect_stdout(io.StringIO()) as buffer:
            code = cmd_backup(cfg, str(target))
        return code, json.loads(buffer.getvalue()), target

    @staticmethod
    def entry(report, name="ledger.sqlite"):
        return {Path(item["source"]).name: item for item in report["databases"]}[name]

    def test_verified_while_a_writer_keeps_committing(self):
        cfg = self.config()
        ledger = Ledger(cfg.ledger_path)
        Store(cfg.projection_path)
        ledger.accept("pc-a", make_batch(batch_id="seed"))
        before = service._counts(cfg.ledger_path)
        stop = threading.Event()

        def writer():
            index = 0
            while not stop.is_set():
                index += 1
                try:
                    ledger.accept("pc-a", make_batch(batch_id=f"w{index}",
                                                     event_id=1000 + index))
                except sqlite3.Error:
                    pass

        thread = threading.Thread(target=writer, daemon=True)
        thread.start()
        try:
            code, report, target = self.backup(cfg, "concurrent")
        finally:
            stop.set()
            thread.join(timeout=30)
        self.assertEqual(code, 0, report)
        entry = self.entry(report)
        self.assertTrue(entry["verified"], entry)
        self.assertEqual(entry["integrity"], "ok")
        after = service._counts(cfg.ledger_path)
        self.assertGreaterEqual(entry["counts"]["events"], before["events"])
        self.assertLessEqual(entry["counts"]["events"], after["events"])
        self.assertEqual(len(Ledger(target / "ledger.sqlite").snapshot()),
                         entry["counts"]["events"])

    def test_a_count_that_moves_after_the_copy_is_not_a_failure(self):
        cfg = self.config()
        Ledger(cfg.ledger_path).accept("pc-a", make_batch())
        Store(cfg.projection_path)
        real = service._counts
        calls = {"ledger": 0}

        def drifting(path):
            value = real(path)
            if Path(path).name == "ledger.sqlite":
                calls["ledger"] += 1
                if calls["ledger"] == 2:      # the post-copy source read
                    return {name: count + 1 for name, count in value.items()}
            return value

        with unittest.mock.patch.object(service, "_counts", drifting):
            code, report, _target = self.backup(cfg, "moving")
        self.assertEqual(code, 0, report)
        entry = self.entry(report)
        self.assertTrue(entry["verified"], entry)
        self.assertIn("events", entry["concurrent_tables"])
        self.assertEqual(entry["mismatched_tables"], {})


class FeedPruningTests(TempDirCase):
    def test_consumed_changes_are_pruned_and_never_resurrected(self):
        root = self.root
        ledger = Ledger(root / "ledger.sqlite")
        store = Store(root / "projection.sqlite")
        projector = Projector(ledger, store, FakeAw(), batch=50, clock=lambda: 0.0)
        for index in range(3):
            ledger.accept("pc-a", make_batch(batch_id=f"p{index}", revision=index + 1,
                                             duration=index + 1))
        projector.ingest()
        self.assertEqual(ledger.stats()["changes"], 0)
        # 重新打开账本不能把已消费的行“播种”回来（那会让投影重复消费）。
        self.assertEqual(Ledger(root / "ledger.sqlite").stats()["changes"], 0)
        self.assertEqual(len(store.pending(10)), 1)


class CliTests(ServiceCase):
    def test_console_script_target_exists_and_is_callable(self):
        pyproject = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
        target = re.search(r'aw-cloud-sync\s*=\s*"([^"]+)"', pyproject)
        self.assertIsNotNone(target, "pyproject 未声明 aw-cloud-sync 入口")
        module_name, function_name = target.group(1).split(":")
        module = __import__(module_name, fromlist=["__name__"])
        self.assertTrue(callable(getattr(module, function_name)))

    def test_cli_version_and_help_exit_zero(self):
        with redirect_stdout(io.StringIO()) as buffer:
            self.assertEqual(cli.main(["--version"]), 0)
        self.assertIn("aw-cloud-sync", buffer.getvalue())
        with redirect_stdout(io.StringIO()) as buffer:
            with self.assertRaises(SystemExit) as raised:
                cli.main(["--help"])
        self.assertEqual(raised.exception.code, 0)
        self.assertIn("backup", buffer.getvalue())

    def test_unknown_command_is_a_usage_error(self):
        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit) as raised:
                cli.main(["frobnicate"])
        self.assertEqual(raised.exception.code, 2)

    def test_cli_backup_writes_a_verified_copy(self):
        cfg = self.config()
        ledger = Ledger(cfg.ledger_path)
        ledger.accept("pc-a", make_batch())
        Store(cfg.projection_path)
        target = self.root / "cli-backup"
        with redirect_stdout(io.StringIO()) as buffer:
            self.assertEqual(cli.main(["--config", str(self.path), "backup",
                                       "--out", str(target)]), 0)
        report = json.loads(buffer.getvalue())
        self.assertTrue(report["ok"], report)
        by_name = {Path(entry["source"]).name: entry for entry in report["databases"]}
        self.assertTrue(by_name["ledger.sqlite"]["verified"], by_name)
        self.assertEqual(by_name["ledger.sqlite"]["counts"]["events"], 1)
        digest = hashlib.sha256((target / "ledger.sqlite").read_bytes()).hexdigest()
        self.assertEqual(by_name["ledger.sqlite"]["sha256"], digest)

    def test_cli_checkpoint_exits_zero_on_a_clean_directory(self):
        cfg = self.config()
        Ledger(cfg.ledger_path).accept("pc-a", make_batch())
        with redirect_stdout(io.StringIO()) as buffer:
            self.assertEqual(cli.main(["--config", str(self.path), "checkpoint"]), 0)
        report = json.loads(buffer.getvalue())
        self.assertTrue(report["ok"], report)
        self.assertEqual([item["present"] for item in report["databases"]], [True, False])

    def test_config_errors_exit_two(self):
        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            self.assertEqual(cli.main(["--config", str(self.root / "missing.json"),
                                       "backup"]), 2)


# --------------------------------------------------------------------------
# QA-04：auth-scheme 大小写不敏感（RFC 7235），形状错误仍然拒绝
# --------------------------------------------------------------------------

class AuthorizationParseTests(TempDirCase):
    def setUp(self):
        super().setUp()
        from aw_cloud_sync.receiver import DeviceAuth
        self.token = "t" * 40
        self.auth = DeviceAuth({"pc-a": hashlib.sha256(self.token.encode()).hexdigest()})

    def test_scheme_is_case_insensitive(self):
        for scheme in ("Bearer", "bearer", "BEARER", "bEaReR"):
            with self.subTest(scheme=scheme):
                self.assertTrue(self.auth.authenticate("pc-a", scheme + " " + self.token))

    def test_malformed_shapes_are_still_refused(self):
        for header in ("", self.token, "Bearer" + self.token, "Bearer ",
                       "Bearer  " + self.token, "Bearer " + self.token + " ",
                       "Token " + self.token, "Bearer\t" + self.token):
            with self.subTest(header=header[:9]):
                self.assertFalse(self.auth.authenticate("pc-a", header))

    def test_token_length_floor_still_applies(self):
        from aw_cloud_sync.receiver import DeviceAuth
        short = "s" * 31
        auth = DeviceAuth({"pc-a": hashlib.sha256(short.encode()).hexdigest()})
        self.assertFalse(auth.authenticate("pc-a", "Bearer " + short))


class DocumentationTests(unittest.TestCase):
    def test_env_example_documents_every_compose_variable(self):
        compose = (ROOT / "compose.yaml").read_text(encoding="utf-8")
        example = (ROOT / "deploy" / "production.env.example").read_text(encoding="utf-8")
        used = set(re.findall(r"\$\{([A-Z0-9_]+)(?::[-?][^}]*)?\}", compose))
        documented = set(re.findall(r"^([A-Z0-9_]+)=", example, re.MULTILINE))
        self.assertEqual(used - documented - {"COMPOSE_PROJECT_NAME"}, set())

    def test_receiver_image_variable_is_explained(self):
        example = (ROOT / "deploy" / "production.env.example").read_text(encoding="utf-8")
        self.assertIn("AWCS_IMAGE=", example)
        self.assertIn("AWCS_IMAGE", (ROOT / "compose.yaml").read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
