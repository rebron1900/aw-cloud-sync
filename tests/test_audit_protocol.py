"""独立审计：v1 协议边界的真实断言。

对照 ActivityWatch aw-server-rust ``aw-datastore/src/datastore.rs``
(6fd29025) 的存储约束：``events.id`` 为 i64 AUTOINCREMENT，
``starttime/endtime`` 为 i64 纳秒，``event_nanos`` 要求 timestamp 与
timestamp+duration 都落在 i64 内（实际可表示范围 1677–2262）。

运行：PYTHONPATH=src python3 -m unittest tests.test_audit_protocol -v
"""
from __future__ import annotations

import copy
import json
import unittest

from aw_cloud_sync.protocol import (InvalidBatch, MAX_BODY, MAX_EVENTS,
                                    MAX_INTEGER, validate_batch)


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


class EventIdentityTests(unittest.TestCase):
    def test_source_event_id_matches_sqlite_i64_range(self):
        for event_id in (0, 1, MAX_INTEGER):
            with self.subTest(event_id=event_id):
                value = copy.deepcopy(batch())
                value["buckets"][0]["events"][0]["id"] = event_id
                self.assertIs(validate_batch(value), value)
        for event_id in (-1, MAX_INTEGER + 1, 1.5, "1", True):
            with self.subTest(event_id=event_id):
                value = copy.deepcopy(batch())
                value["buckets"][0]["events"][0]["id"] = event_id
                with self.assertRaises(InvalidBatch):
                    validate_batch(value)

    def test_revision_is_positive_i64(self):
        for revision in (1, MAX_INTEGER):
            value = copy.deepcopy(batch())
            value["buckets"][0]["events"][0]["revision"] = revision
            validate_batch(value)
        for revision in (0, -1, MAX_INTEGER + 1, True, "1"):
            value = copy.deepcopy(batch())
            value["buckets"][0]["events"][0]["revision"] = revision
            with self.assertRaises(InvalidBatch):
                validate_batch(value)

    def test_same_event_id_may_repeat_across_buckets_but_not_within_one(self):
        value = copy.deepcopy(batch())
        second_bucket = copy.deepcopy(value["buckets"][0])
        second_bucket["id"] = "aw-watcher-afk_same-host"
        second_bucket["metadata"]["client"] = "aw-watcher-afk"
        second_bucket["metadata"]["type"] = "afkstatus"
        value["buckets"].append(second_bucket)
        validate_batch(value)  # 跨 bucket 同名 ID 合法

        duplicate = copy.deepcopy(batch())
        duplicate["buckets"][0]["events"].append(
            copy.deepcopy(duplicate["buckets"][0]["events"][0]))
        with self.assertRaises(InvalidBatch):
            validate_batch(duplicate)


class TimestampRangeTests(unittest.TestCase):
    """我们的窗口 [1970,2200] 严格窄于 AW 的 [1677,2262]，因此不会溢出 AW 的 i64 纳秒。"""

    def event_at(self, timestamp, duration=0):
        value = copy.deepcopy(batch())
        value["buckets"][0]["events"][0]["event"]["timestamp"] = timestamp
        value["buckets"][0]["events"][0]["event"]["duration"] = duration
        return value

    def test_accepts_epoch_and_upper_bound(self):
        for timestamp in ("1970-01-01T00:00:00Z", "2200-12-31T23:59:59Z",
                          "2026-11-19T09:00:00+08:00", "2026-11-19T09:00:00.123456Z"):
            with self.subTest(timestamp=timestamp):
                validate_batch(self.event_at(timestamp))

    def test_rejects_out_of_window_and_naive_timestamps(self):
        for timestamp in ("1969-12-31T23:59:59Z", "2201-01-01T00:00:00Z",
                          "2026-11-19T09:00:00", "2026-11-19", "", "x" * 41):
            with self.subTest(timestamp=timestamp):
                with self.assertRaises(InvalidBatch):
                    validate_batch(self.event_at(timestamp))

    def test_rejects_end_time_beyond_i64_nanoseconds(self):
        # 2200 年 + 1e12 秒 的结束时间远超 i64 纳秒上限
        with self.assertRaises(InvalidBatch):
            validate_batch(self.event_at("2200-12-31T23:59:59Z", 10**12))

    def test_nanosecond_duration_is_accepted(self):
        validate_batch(self.event_at("2026-11-19T09:00:00Z", 1e-9))

    def test_rejects_negative_nonfinite_and_boolean_duration(self):
        for duration in (-1, -0.5, float("nan"), float("inf"), True, "10", None):
            with self.subTest(duration=duration):
                with self.assertRaises(InvalidBatch):
                    validate_batch(self.event_at("2026-11-19T09:00:00Z", duration))


class EnvelopeShapeTests(unittest.TestCase):
    def test_extra_or_missing_fields_are_rejected(self):
        cases = []
        extra_envelope = copy.deepcopy(batch())
        extra_envelope["buckets"][0]["events"][0]["deleted"] = True
        cases.append(extra_envelope)
        extra_metadata = copy.deepcopy(batch())
        extra_metadata["buckets"][0]["metadata"]["created"] = "2026-11-19T00:00:00Z"
        cases.append(extra_metadata)
        extra_batch = copy.deepcopy(batch())
        extra_batch["device"] = "pc-a"          # 设备只能来自认证头
        cases.append(extra_batch)
        missing = copy.deepcopy(batch())
        del missing["buckets"][0]["metadata"]["hostname"]
        cases.append(missing)
        for value in cases:
            with self.subTest(value=list(value)):
                with self.assertRaises(InvalidBatch):
                    validate_batch(value)

    def test_protocol_must_be_exactly_integer_one(self):
        for protocol in (True, "1", 1.0, 2, 0):
            value = copy.deepcopy(batch())
            value["protocol"] = protocol
            with self.subTest(protocol=protocol):
                with self.assertRaises(InvalidBatch):
                    validate_batch(value)

    def test_identifiers_are_bounded_and_restricted(self):
        for field in ("epoch", "batch_id"):
            for bad in ("", "x" * 161, "has space", "slash/", "中文", None):
                value = copy.deepcopy(batch())
                value[field] = bad
                with self.subTest(field=field, bad=bad):
                    with self.assertRaises(InvalidBatch):
                        validate_batch(value)
        value = copy.deepcopy(batch())
        value["buckets"][0]["id"] = "a" * 161
        with self.assertRaises(InvalidBatch):
            validate_batch(value)

    def test_metadata_values_are_bounded_strings(self):
        value = copy.deepcopy(batch())
        value["buckets"][0]["metadata"]["hostname"] = ""
        with self.assertRaises(InvalidBatch):
            validate_batch(value)
        value["buckets"][0]["metadata"]["hostname"] = "h" * 257
        with self.assertRaises(InvalidBatch):
            validate_batch(value)

    def test_bucket_and_event_count_limits(self):
        many_buckets = copy.deepcopy(batch())
        template = many_buckets["buckets"][0]
        many_buckets["buckets"] = []
        for index in range(101):
            bucket = copy.deepcopy(template)
            bucket["id"] = f"bucket-{index}"
            many_buckets["buckets"].append(bucket)
        with self.assertRaises(InvalidBatch):
            validate_batch(many_buckets)

        many_events = copy.deepcopy(batch())
        event = many_events["buckets"][0]["events"][0]
        many_events["buckets"][0]["events"] = []
        for index in range(MAX_EVENTS + 1):
            item = copy.deepcopy(event)
            item["id"] = index
            many_events["buckets"][0]["events"].append(item)
        with self.assertRaises(InvalidBatch):
            validate_batch(many_events)

    def test_empty_bucket_list_is_rejected(self):
        value = copy.deepcopy(batch())
        value["buckets"] = []
        with self.assertRaises(InvalidBatch):
            validate_batch(value)


class PayloadTests(unittest.TestCase):
    def test_reserved_key_is_rejected_at_top_level_only(self):
        """文档型（P3）：``_aw_cloud_sync`` 只检查 data 顶层，嵌套同名键可通过。"""
        value = copy.deepcopy(batch())
        value["buckets"][0]["events"][0]["event"]["data"] = {"_aw_cloud_sync": {"x": 1}}
        with self.assertRaises(InvalidBatch):
            validate_batch(value)

        nested = copy.deepcopy(batch())
        nested["buckets"][0]["events"][0]["event"]["data"] = {"outer": {"_aw_cloud_sync": 1}}
        validate_batch(nested)  # 当前接受——若投影会读取嵌套键，需收紧

    def test_non_finite_and_non_object_data_are_rejected(self):
        for data in ({"x": float("nan")}, {"x": [float("inf")]}, [], "x", 1, None):
            value = copy.deepcopy(batch())
            value["buckets"][0]["events"][0]["event"]["data"] = data
            with self.subTest(data=data):
                with self.assertRaises(InvalidBatch):
                    validate_batch(value)

    def test_body_size_limit_is_enforced_after_canonicalisation(self):
        value = copy.deepcopy(batch())
        value["buckets"][0]["events"][0]["event"]["data"] = {"blob": "x" * MAX_BODY}
        with self.assertRaises(InvalidBatch):
            validate_batch(value)

    def test_validate_is_read_only(self):
        value = copy.deepcopy(batch())
        snapshot = json.dumps(value, sort_keys=True)
        validate_batch(value)
        self.assertEqual(json.dumps(value, sort_keys=True), snapshot)


if __name__ == "__main__":
    unittest.main()
