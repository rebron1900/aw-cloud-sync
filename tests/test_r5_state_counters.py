"""The numbers ``/healthz`` shows must not contradict the store's own counts.

The case that motivated this: a clean rebuild writes every row, and the
dashboard then showed ``applied_events: 0`` beside ``store.events: 172189`` and
``backlog_rows: 0`` — three numbers that cannot all be true, and the first one
reads as "nothing was applied".
"""
import unittest

from aw_cloud_sync.service import R5State


class RebuildCountersTests(unittest.TestCase):
    def test_a_rebuild_credits_the_rows_it_wrote(self):
        state = R5State("/tmp/projection.duckdb", "/tmp/ledger.sqlite")
        state.rebuilding = True
        state.record_rebuild({"pages": 172, "events": 171_151, "complete": True})
        self.assertFalse(state.rebuilding)
        self.assertEqual(state.rebuild_pages, 172)
        self.assertEqual(state.applied_events, 171_151)
        self.assertIsNone(state.rebuild_reason)

    def test_a_second_page_counts_on_top(self):
        state = R5State("/tmp/projection.duckdb", "/tmp/ledger.sqlite")
        state.record_rebuild({"pages": 1, "events": 1_000, "complete": False})
        state.record_rebuild({"pages": 1, "events": 500, "complete": True})
        self.assertEqual(state.applied_events, 1_500)

    def test_backlog_is_the_larger_of_the_two_readings(self):
        state = R5State("/tmp/projection.duckdb", "/tmp/ledger.sqlite")
        state.record_rebuild({"pages": 1, "events": 900, "complete": True})
        state.applied_seq = 900  # the rebuild stores the feed head it scanned to
        state.ledger_seq = 1_000
        state.ledger_events = 900
        state.store_events = 900
        body = state.snapshot()
        self.assertEqual(body["applied_events"], 900)
        self.assertEqual(body["backlog_rows"], 100)
        self.assertEqual(body["backlog"], {"feed_rows": 100, "row_gap": 0})

        state.ledger_events = 1_000
        state.ledger_seq = 900
        state.store_events = 900
        state.applied_seq = 900
        body = state.snapshot()
        self.assertEqual(body["backlog_rows"], 100)
        self.assertEqual(body["backlog"], {"feed_rows": 0, "row_gap": 100})


if __name__ == "__main__":
    unittest.main()
