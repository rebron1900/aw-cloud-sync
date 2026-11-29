"""独立审计：持久账本（ledger）的提交、并发、恢复与投影契约。

只读审查被测代码，不修改 src/。断言分两类：
  * 通过断言 —— 记录当前可达的正确行为；原 ``expectedFailure`` 缺陷（本文件 QA-02/03，
    投影侧 QA-05/06）修复后均已转为普通回归，套件必须全绿，不再允许
    expected failure / unexpected success；
  * 文档型断言 —— 固化一个有风险但当前“按设计”的行为，防止它悄悄变化。
编号见 docs/qa-audit-20261119.md。

运行：PYTHONPATH=src python3 -m unittest tests.test_audit_ledger -v
"""
from __future__ import annotations

import contextlib
import copy
import json
import os
from pathlib import Path
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import threading
import unittest

from aw_cloud_sync.ledger import Conflict, Ledger, canonical

SRC = str(Path(__file__).resolve().parents[1] / "src")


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


def batch_with(eid=123, revision=1, batch_id="b1", epoch="db-generation-1", duration=10):
    value = batch(revision=revision, duration=duration, batch_id=batch_id)
    value["epoch"] = epoch
    value["buckets"][0]["events"][0]["id"] = eid
    return value


class IsolationMixin:
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        self.path = self.dir / "receiver.sqlite"
        self.ledger = Ledger(self.path)

    def tearDown(self):
        self.tmp.cleanup()


class DurabilityTests(IsolationMixin, unittest.TestCase):
    """ACK 必须等价于“已落入 SQLite 且可被新进程读到”。"""

    def test_ack_is_visible_to_a_separate_process(self):
        result = self.ledger.accept("pc-a", batch())
        self.assertEqual((result["received"], result["duplicate"]), (True, False))
        code = (
            "import json,sqlite3,sys;"
            "db=sqlite3.connect(sys.argv[1]);"
            "print(json.dumps(db.execute('select count(*) from events').fetchone()[0]));"
            "print(json.dumps(db.execute('select count(*) from batches').fetchone()[0]))"
        )
        done = subprocess.run([sys.executable, "-c", code, str(self.path)],
                              capture_output=True, text=True, timeout=60)
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(done.stdout.split(), ["1", "1"])

    def test_no_ack_when_commit_never_happens(self):
        """事务提交失败必须向上抛出，绝不能返回 received=True。"""
        ledger_path = self.path

        @contextlib.contextmanager
        def broken_connect():
            db = sqlite3.connect(ledger_path, timeout=30)
            db.row_factory = sqlite3.Row
            try:
                yield db
            finally:
                db.close()
                raise sqlite3.OperationalError("synthetic commit failure")

        self.ledger.connect = broken_connect
        with self.assertRaises(sqlite3.OperationalError):
            self.ledger.accept("pc-a", batch())
        self.assertEqual(Ledger(ledger_path).snapshot(), [])

    def test_crash_inside_transaction_leaves_no_partial_state(self):
        """子进程在 BEGIN IMMEDIATE 中 os._exit：必须回滚且库仍完整。"""
        child = self.dir / "crash.py"
        child.write_text(f"""
import os, sqlite3
db = sqlite3.connect({str(self.path)!r}, timeout=30)
db.execute("PRAGMA journal_mode=WAL")
db.execute("BEGIN IMMEDIATE")
db.execute("INSERT INTO events(device,epoch,bucket,event_id,revision,payload,digest)"
           " VALUES('pc-a','crash','b','999',1,'{{}}','x')")
os._exit(9)
""")
        done = subprocess.run([sys.executable, str(child)], capture_output=True, timeout=60)
        self.assertEqual(done.returncode, 9)
        self.assertEqual([row for row in self.ledger.snapshot() if row["event_id"] == "999"], [])
        db = sqlite3.connect(self.path)
        try:
            self.assertEqual(db.execute("PRAGMA integrity_check").fetchone()[0], "ok")
        finally:
            db.close()

    def test_wal_and_full_sync_are_configured(self):
        db = sqlite3.connect(self.path)
        try:
            self.assertEqual(db.execute("PRAGMA journal_mode").fetchone()[0].lower(), "wal")
            db.execute("PRAGMA synchronous")
        finally:
            db.close()
        with self.ledger.connect() as conn:
            self.assertEqual(conn.execute("PRAGMA synchronous").fetchone()[0], 2)  # FULL


class ConcurrencyTests(IsolationMixin, unittest.TestCase):
    def test_same_batch_id_concurrently_acknowledges_exactly_one_original(self):
        results, lock = [], threading.Lock()

        def worker():
            try:
                outcome = Ledger(self.path).accept("pc-a", batch())
            except Exception as exc:  # 记录而非吞掉
                outcome = f"{type(exc).__name__}: {exc}"
            with lock:
                results.append(outcome)

        threads = [threading.Thread(target=worker) for _ in range(8)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        originals = [r for r in results if isinstance(r, dict) and not r["duplicate"]]
        self.assertEqual(len(originals), 1, results)
        self.assertEqual(len(self.ledger.snapshot()), 1)

    def test_concurrent_revisions_converge_to_the_highest(self):
        def worker(revision):
            Ledger(self.path).accept("pc-a", batch_with(
                eid=7, revision=revision, batch_id=f"rev-{revision}", duration=revision))

        threads = [threading.Thread(target=worker, args=(r,)) for r in (3, 1, 6, 2, 5, 4, 8, 7)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        row, = self.ledger.snapshot()
        self.assertEqual(row["revision"], 8)
        self.assertIn('"duration":8', row["payload"])

    def test_concurrent_distinct_batches_are_all_committed(self):
        errors, lock = [], threading.Lock()

        def worker(index):
            try:
                ledger = Ledger(self.path)
                for j in range(4):
                    ledger.accept("pc-a", batch_with(eid=index * 10 + j, batch_id=f"c-{index}-{j}"))
            except Exception as exc:
                with lock:
                    errors.append(f"{type(exc).__name__}: {exc}")

        threads = [threading.Thread(target=worker, args=(i,)) for i in range(16)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(errors, [])
        self.assertEqual(len(self.ledger.snapshot()), 64)

    def test_open_must_not_fail_while_another_writer_holds_a_transaction(self):
        """QA-01 (P2，已修)：打开账本不得把锁竞争升级成崩溃。

        旧实现每次 ``connect()`` 都执行 ``PRAGMA journal_mode=WAL``；另一连接持写
        事务时该语句返回 SQLITE_LOCKED（busy_timeout 不重试），构造直接抛
        ``database is locked``，接收端 ``serve`` 启动即崩溃。

        修复：模式切换有界重试 + 失败时保留当前模式（文件头已记录 WAL，稳态打开
        不再切换）；schema 只在 ``sqlite_master`` 缺表时创建。断言保持原样：构造必须
        在持锁期间成功，且真正写入仍可用。
        """
        fresh = self.dir / "fresh.sqlite"
        blocker = sqlite3.connect(fresh, timeout=5)
        try:
            blocker.execute("PRAGMA journal_mode=DELETE")
            blocker.execute("CREATE TABLE IF NOT EXISTS t(x)")
            blocker.commit()
            blocker.execute("BEGIN IMMEDIATE")
            blocker.execute("INSERT INTO t VALUES(1)")
            ledger = Ledger(fresh)          # 旧实现 0.00s 内抛 OperationalError
        finally:
            blocker.rollback()
            blocker.close()
        # 构造不再崩溃；真正读写会在锁释放后成功。
        # （未初始化的库在别人持写锁时首个操作仍会 fail closed 抛
        # "database is locked" —— 这是正确的 503 语义，不是 ACK。）
        # 锁释放后同一个对象必须能正常接收，且库仍是 WAL + FULL。
        self.assertEqual(ledger.accept("pc-a", batch_with(eid=1, batch_id="after"))["received"],
                         True)
        db = sqlite3.connect(fresh)
        try:
            self.assertEqual(db.execute("PRAGMA journal_mode").fetchone()[0].lower(), "wal")
        finally:
            db.close()

    def test_main_file_copy_loses_acked_rows_while_a_reader_pins_the_wal(self):
        """QA-03 (P2) 的确定性反例：只拷主库文件不是备份。

        读者持有读事务（旧快照）时 SQLite 不能把其快照之后的帧折回主库，
        ``wal_checkpoint(TRUNCATE)`` 返回 busy。此时已 ACK 的第 2 行只在 ``-wal`` 中，
        只拷 ``receiver.sqlite`` 的“备份”得到 1 行——恢复演练会丢已 ACK 数据。

        这个反例必须保留：无竞争的静态文件复制成功**不能**推广成在线备份可靠。
        """
        self.ledger.accept("pc-a", batch_with(eid=1, batch_id="u1"))
        holder = sqlite3.connect(self.path, timeout=5, isolation_level=None)
        try:
            holder.execute("PRAGMA journal_mode=WAL")
            holder.execute("BEGIN")
            holder.execute("SELECT COUNT(*) FROM events").fetchone()   # 固定旧快照
            self.ledger.accept("pc-a", batch_with(eid=2, batch_id="u2"))
            self.assertEqual(len(self.ledger.snapshot()), 2)
            # PASSIVE 不阻塞读者；checkpointed=0 说明读者快照之后的帧（含第 2 行）
            # 一帧也没能折回主库。TRUNCATE 变体在同样条件下会阻塞到 busy_timeout
            # 再报 busy，结论相同。
            checkpoint = self.ledger.checkpoint("PASSIVE")
            self.assertGreater(checkpoint["log_frames"], 0, checkpoint)
            self.assertEqual(checkpoint["checkpointed"], 0, checkpoint)
            # TRUNCATE 在同样的读者钉住下只能报 busy（用短 busy_timeout，不阻塞）：
            # 这正是运维以为“拷完主库就行”时丢行的原因。
            probe = sqlite3.connect(self.path, timeout=0.2)
            try:
                probe.execute("PRAGMA busy_timeout=200")
                busy, frames, folded = probe.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()
            finally:
                probe.close()
            self.assertEqual((busy, folded), (1, 0), (busy, frames, folded))
            copy_path = self.dir / "copy.sqlite"
            shutil.copyfile(self.path, copy_path)
            copied = [row["event_id"] for row in Ledger(copy_path).snapshot()]
            self.assertEqual(copied, ["1"])                  # 第 2 行丢失
        finally:
            holder.rollback()
            holder.close()

    def test_online_backup_api_returns_every_acked_row(self):
        """QA-03 (P2，已修)：在线副本必须走 SQLite backup API。

        同一“读者钉住 WAL”的条件下，``Ledger.backup()`` 仍必须复制出全部已 ACK 行，
        并且副本自洽（integrity_check=ok、无 ``-wal`` 依赖）。
        """
        self.ledger.accept("pc-a", batch_with(eid=1, batch_id="u1"))
        holder = sqlite3.connect(self.path, timeout=5, isolation_level=None)
        try:
            holder.execute("PRAGMA journal_mode=WAL")
            holder.execute("BEGIN")
            holder.execute("SELECT COUNT(*) FROM events").fetchone()
            self.ledger.accept("pc-a", batch_with(eid=2, batch_id="u2"))
            destination = self.dir / "backup.sqlite"
            report = self.ledger.backup(destination)
            self.assertEqual(report["integrity"], "ok")
            self.assertEqual(report["counts"]["events"], 2)
            self.assertEqual([row["event_id"] for row in Ledger(destination).snapshot()], ["1", "2"])
            self.assertFalse(Path(str(destination) + "-wal").exists())
        finally:
            holder.rollback()
            holder.close()


class IdempotencyTests(IsolationMixin, unittest.TestCase):
    def test_identical_retry_with_reordered_arrays_is_still_a_duplicate(self):
        """QA-02（P2，**已修**）：批次身份按语义内容判定，与数组顺序无关。

        网络超时后发送端会重建同一批次（事件顺序可能不同）；同一 ``batch_id``
        必须仍判 ``duplicate=True``，且不重复写事件、不新增变更流、不新增批次行。
        规范化只排序协议里无顺序语义的数组，任何内容变化仍必须是 409。
        """
        first = batch_with(eid=123, batch_id="same")
        second_event = copy.deepcopy(first["buckets"][0]["events"][0])
        second_event["id"] = 456
        first["buckets"][0]["events"].append(second_event)
        self.assertFalse(self.ledger.accept("pc-a", first)["duplicate"])
        self.assertEqual((len(self.ledger.snapshot()), self.ledger.latest_seq()), (2, 2))

        retried = copy.deepcopy(first)
        retried["buckets"][0]["events"].reverse()
        self.assertTrue(self.ledger.accept("pc-a", retried)["duplicate"])

        # 重复 ACK 不写库：事件、变更流、批次行都不增加。
        self.assertEqual((len(self.ledger.snapshot()), self.ledger.latest_seq()), (2, 2))
        with self.ledger.connect() as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM batches").fetchone()[0], 1)

        # 重排之后再改内容仍是冲突：规范化没有吞掉差异。
        changed = copy.deepcopy(retried)
        changed["buckets"][0]["events"][0]["event"]["duration"] = 99
        with self.assertRaises(Conflict):
            self.ledger.accept("pc-a", changed)

    def test_identical_retry_with_reordered_buckets_is_still_a_duplicate(self):
        """QA-02：桶数组顺序同样不构成批次身份。"""
        first = batch_with(eid=123, batch_id="two-buckets")
        other = copy.deepcopy(first["buckets"][0])
        other["id"] = "aw-watcher-afk_same-host"
        other["metadata"] = {"type": "afkstatus", "client": "aw-watcher-afk",
                             "hostname": "same-host"}
        other["events"][0]["id"] = 456
        first["buckets"].append(other)
        self.assertFalse(self.ledger.accept("pc-a", first)["duplicate"])

        retried = copy.deepcopy(first)
        retried["buckets"].reverse()
        retried["buckets"][0]["events"].reverse()
        self.assertTrue(self.ledger.accept("pc-a", retried)["duplicate"])
        self.assertEqual((len(self.ledger.snapshot()), self.ledger.latest_seq()), (2, 2))

    def test_reordered_retry_after_reopen_is_still_a_duplicate(self):
        """QA-02：进程重启后摘要来自 SQLite，重排重发仍判重复。"""
        first = batch_with(eid=123, batch_id="after-restart")
        self.assertFalse(self.ledger.accept("pc-a", first)["duplicate"])

        reopened = Ledger(self.path)                 # 新实例、新连接、新事务
        retried = copy.deepcopy(first)
        retried["buckets"][0]["events"].reverse()
        self.assertTrue(reopened.accept("pc-a", retried)["duplicate"])
        self.assertEqual(len(reopened.snapshot()), 1)

    def test_reuse_of_batch_id_with_different_content_is_a_conflict(self):
        self.ledger.accept("pc-a", batch())
        with self.assertRaises(Conflict):
            self.ledger.accept("pc-a", batch(revision=2, duration=99))
        self.assertEqual(self.ledger.snapshot()[0]["revision"], 1)

    def test_late_old_batch_never_downgrades(self):
        self.ledger.accept("pc-a", batch_with(eid=5, revision=2, batch_id="new", duration=50))
        result = self.ledger.accept("pc-a", batch_with(eid=5, revision=1, batch_id="old", duration=10))
        self.assertTrue(result["received"])
        row, = self.ledger.snapshot()
        self.assertEqual(row["revision"], 2)

    def test_same_revision_different_payload_is_a_conflict(self):
        self.ledger.accept("pc-a", batch_with(eid=5, revision=1, batch_id="a", duration=10))
        with self.assertRaises(Conflict):
            self.ledger.accept("pc-a", batch_with(eid=5, revision=1, batch_id="b", duration=99))


class ProjectionContractTests(IsolationMixin, unittest.TestCase):
    def test_payload_never_carries_a_source_event_id(self):
        """AW 的 ``events.id`` 是跨 bucket 的全局 AUTOINCREMENT；若把源 ID 当 AW ID
        写入，``INSERT OR REPLACE`` 会覆盖/搬移另一个 bucket 的行。"""
        self.ledger.accept("pc-a", batch())
        row, = self.ledger.snapshot()
        self.assertNotIn("id", json.loads(row["payload"]))
        self.assertIsNone(row["cloud_id"])
        self.assertEqual(row["applied_revision"], 0)

    def test_epoch_rotation_duplicates_the_logical_event_without_a_supersede_link(self):
        """文档型：元数据变更被迫轮换 epoch，同一逻辑事件在账本中出现两行，
        且没有 ``superseded_by``/``cloud_id`` 关联——投影必须去重，否则云端翻倍。"""
        self.ledger.accept("pc-a", batch_with(eid=1, batch_id="g1", epoch="gen-1"))
        self.ledger.accept("pc-a", batch_with(eid=1, batch_id="g2", epoch="gen-2"))
        rows = self.ledger.snapshot()
        self.assertEqual(len(rows), 2)
        self.assertEqual({row["cloud_id"] for row in rows}, {None})

    def test_metadata_change_forces_epoch_rotation(self):
        self.ledger.accept("pc-a", batch_with(batch_id="m1", epoch="gen-1"))
        changed = batch_with(batch_id="m2", epoch="gen-1")
        changed["buckets"][0]["metadata"]["hostname"] = "other-host"
        with self.assertRaises(Conflict) as caught:
            self.ledger.accept("pc-a", changed)
        self.assertIn("rotate source epoch", str(caught.exception))

    def test_snapshot_orders_event_ids_as_text(self):
        """文档型：``event_id`` 列为 TEXT，快照顺序是字典序而非时间序/数值序。
        投影若依赖该顺序输出到 AW，会得到 1,10,2,9。"""
        for eid in (2, 10, 1, 9):
            self.ledger.accept("pc-a", batch_with(eid=eid, batch_id=f"s{eid}"))
        self.assertEqual([row["event_id"] for row in self.ledger.snapshot()],
                         ["1", "10", "2", "9"])

    def test_devices_epochs_and_buckets_are_isolated(self):
        self.ledger.accept("pc-a", batch_with(batch_id="a"))
        self.ledger.accept("pc-b", batch_with(batch_id="a"))
        self.ledger.accept("pc-a", batch_with(batch_id="c", epoch="gen-2"))
        rows = self.ledger.snapshot()
        self.assertEqual(len(rows), 3)
        self.assertEqual({(r["device"], r["epoch"]) for r in rows},
                         {("pc-a", "db-generation-1"), ("pc-b", "db-generation-1"),
                          ("pc-a", "gen-2")})

    def test_cross_device_cloud_ids_are_not_assigned_by_the_ledger(self):
        self.ledger.accept("pc-a", batch())
        self.ledger.accept("pc-b", batch())
        self.assertEqual([row["cloud_id"] for row in self.ledger.snapshot()], [None, None])


class SchemaTests(IsolationMixin, unittest.TestCase):
    def test_revision_and_event_id_constraints_are_enforced_by_sqlite(self):
        db = sqlite3.connect(self.path)
        try:
            with self.assertRaises(sqlite3.IntegrityError):
                db.execute("INSERT INTO events(device,epoch,bucket,event_id,revision,payload,digest)"
                           " VALUES('d','e','b','1',0,'{}','x')")
        finally:
            db.close()

    def test_canonical_form_is_key_order_insensitive(self):
        left = {"b": 1, "a": [1, {"y": 2, "x": 1}]}
        right = {"a": [1, {"x": 1, "y": 2}], "b": 1}
        self.assertEqual(canonical(left), canonical(right))


if __name__ == "__main__":
    unittest.main()
