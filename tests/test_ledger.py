import copy
import tempfile
import unittest
from pathlib import Path

from aw_cloud_sync.ledger import (
    Conflict, Ledger, batch_digest, legacy_batch_digest,
)
from aw_cloud_sync.protocol import InvalidBatch


def batch(revision=1, duration=10, batch_id="batch-1"):
    return {"protocol": 1, "epoch": "db-generation-1", "batch_id": batch_id, "buckets": [{
        "id": "aw-watcher-window_same-host", "metadata": {
            "type": "currentwindow", "client": "aw-watcher-window", "hostname": "same-host"
        }, "events": [{"id": 123, "revision": revision, "event": {
            "timestamp": "2026-11-19T09:00:00Z", "duration": duration,
            "data": {"app": "editor", "title": "synthetic test"}
        }}]
    }]}


def two_event_batch(duration=10, batch_id="batch-multi"):
    value = batch(duration=duration, batch_id=batch_id)
    second = copy.deepcopy(value["buckets"][0]["events"][0])
    second["id"] = 456
    second["event"]["data"]["title"] = "synthetic second"
    value["buckets"][0]["events"].append(second)
    return value


def two_bucket_batch(batch_id="batch-buckets"):
    value = batch(batch_id=batch_id)
    other = copy.deepcopy(value["buckets"][0])
    other["id"] = "aw-watcher-afk_same-host"
    other["metadata"]["type"] = "afkstatus"
    other["metadata"]["client"] = "aw-watcher-afk"
    other["events"][0]["id"] = 789
    value["buckets"].append(other)
    return value


class LedgerTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = Path(self.tmp.name) / "receiver.sqlite"
        self.ledger = Ledger(self.path)

    def tearDown(self):
        self.tmp.cleanup()

    def test_ack_survives_reopen_and_duplicate(self):
        self.assertTrue(self.ledger.accept("pc-a", batch())["received"])
        reopened = Ledger(self.path)
        self.assertTrue(reopened.accept("pc-a", batch())["duplicate"])
        self.assertEqual(len(reopened.snapshot()), 1)

    def test_devices_and_epochs_do_not_share_identity(self):
        self.ledger.accept("pc-a", batch())
        self.ledger.accept("pc-b", batch())
        replacement = batch()
        replacement["epoch"] = "db-generation-2"
        self.ledger.accept("pc-a", replacement)
        self.assertEqual(len(self.ledger.snapshot()), 3)

    def test_tail_update_and_late_old_batch(self):
        self.ledger.accept("pc-a", batch())
        self.ledger.accept("pc-a", batch(2, 50, "batch-2"))
        self.ledger.accept("pc-a", batch(1, 10, "late-old"))
        row, = self.ledger.snapshot()
        self.assertEqual(row["revision"], 2)
        self.assertIn('"duration":50', row["payload"])

    def test_batch_id_conflict(self):
        self.ledger.accept("pc-a", batch())
        with self.assertRaises(Conflict):
            self.ledger.accept("pc-a", batch(2, 50))
        self.assertEqual(self.ledger.snapshot()[0]["revision"], 1)

    def test_revision_conflict_rolls_back_whole_batch(self):
        self.ledger.accept("pc-a", batch())
        bad = batch(1, 99, "new-batch")
        another = copy.deepcopy(bad["buckets"][0]["events"][0])
        another["id"] = 456
        bad["buckets"][0]["events"].insert(0, another)
        with self.assertRaises(Conflict):
            self.ledger.accept("pc-a", bad)
        self.assertEqual(len(self.ledger.snapshot()), 1)


class BatchIdentityTests(unittest.TestCase):
    """QA-02: batch identity is semantic content, not array order."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = Path(self.tmp.name) / "receiver.sqlite"
        self.ledger = Ledger(self.path)

    def tearDown(self):
        self.tmp.cleanup()

    def legacy_row(self, value, device="pc-a"):
        """Seed the state a pre-QA-02 receiver left behind: an order-sensitive digest."""
        with self.ledger.connect() as db:
            db.execute("INSERT INTO batches(device, epoch, batch_id, digest)"
                       " VALUES (?, ?, ?, ?)", (
                device, value["epoch"], value["batch_id"], legacy_batch_digest(value)))

    def stored_digest(self, device="pc-a"):
        with self.ledger.connect() as db:
            return db.execute("SELECT digest FROM batches WHERE device=?", (device,)).fetchone()["digest"]

    def stored_normalized(self, device="pc-a"):
        with self.ledger.connect() as db:
            row = db.execute(
                "SELECT normalized_digest FROM batch_identities WHERE device=?", (device,)
            ).fetchone()
            return row["normalized_digest"] if row else None

    # -- the defect -------------------------------------------------------

    def test_reordered_events_for_the_same_batch_id_is_a_duplicate(self):
        first = two_event_batch()
        self.assertFalse(self.ledger.accept("pc-a", first)["duplicate"])

        reopened = Ledger(self.path)  # same ACK after a restart/reconnect
        retried = copy.deepcopy(first)
        retried["buckets"][0]["events"].reverse()
        self.assertTrue(reopened.accept("pc-a", retried)["duplicate"])

        self.assertEqual([row["event_id"] for row in reopened.snapshot()], ["123", "456"])
        # A duplicate ACK writes nothing: no extra change-feed rows either.
        self.assertEqual(len(reopened.changes_after(0, 100)), 2)
        self.assertEqual(reopened.latest_seq(), 2)

    def test_reordered_buckets_for_the_same_batch_id_is_a_duplicate(self):
        first = two_bucket_batch()
        self.assertFalse(self.ledger.accept("pc-a", first)["duplicate"])

        retried = copy.deepcopy(first)
        retried["buckets"].reverse()
        self.assertTrue(self.ledger.accept("pc-a", retried)["duplicate"])
        self.assertEqual(len(self.ledger.snapshot()), 2)

    def test_reordering_everything_at_once_is_still_a_duplicate(self):
        first = two_bucket_batch()
        first["buckets"][1]["events"].append(copy.deepcopy(first["buckets"][1]["events"][0]))
        first["buckets"][1]["events"][1]["id"] = 790
        self.ledger.accept("pc-a", first)

        retried = copy.deepcopy(first)
        for bucket in retried["buckets"]:
            bucket["events"].reverse()
        retried["buckets"].reverse()
        self.assertTrue(self.ledger.accept("pc-a", retried)["duplicate"])

    # -- the change must still be visible ---------------------------------

    def test_changed_content_after_reordering_is_a_conflict(self):
        first = two_event_batch()
        self.ledger.accept("pc-a", first)

        mutations = {
            "duration": lambda b: b["buckets"][0]["events"][0]["event"].__setitem__("duration", 99),
            "data": lambda b: b["buckets"][0]["events"][1]["event"]["data"].__setitem__("title", "changed"),
            "revision": lambda b: b["buckets"][0]["events"][0].__setitem__("revision", 2),
            "metadata": lambda b: b["buckets"][0]["metadata"].__setitem__("hostname", "other-host"),
            "dropped_event": lambda b: b["buckets"][0]["events"].pop(),
        }
        for name, mutate in mutations.items():
            with self.subTest(mutation=name):
                retried = copy.deepcopy(first)
                retried["buckets"][0]["events"].reverse()
                mutate(retried)
                with self.assertRaises(Conflict):
                    self.ledger.accept("pc-a", retried)
        self.assertEqual(len(self.ledger.snapshot()), 2)

    def test_digest_ignores_order_but_not_content(self):
        first = two_event_batch()
        reordered = copy.deepcopy(first)
        reordered["buckets"][0]["events"].reverse()
        self.assertEqual(batch_digest(first), batch_digest(reordered))
        self.assertNotEqual(legacy_batch_digest(first), legacy_batch_digest(reordered))

        changed = copy.deepcopy(reordered)
        changed["buckets"][0]["events"][0]["event"]["duration"] = 11
        self.assertNotEqual(batch_digest(first), batch_digest(changed))

    def test_new_batches_record_legacy_and_normalised_digests(self):
        value = two_event_batch()
        value["buckets"][0]["events"].reverse()  # first send, order not sorted
        self.ledger.accept("pc-a", value)
        # The authoritative column keeps its pre-QA-02, order-sensitive meaning...
        self.assertEqual(self.stored_digest(), legacy_batch_digest(value))
        # ...and the order-insensitive view lives beside it.
        self.assertEqual(self.stored_normalized(), batch_digest(value))
        self.assertEqual(len(self.stored_digest()), 64)
        self.assertNotEqual(self.stored_digest(), self.stored_normalized())

        # A retry in the other order is the same batch, whichever order came first.
        retried = copy.deepcopy(value)
        retried["buckets"][0]["events"].reverse()
        self.assertTrue(self.ledger.accept("pc-a", retried)["duplicate"])

    # -- duplicate IDs stay a hard rejection ------------------------------

    def test_duplicate_event_ids_are_rejected_even_when_identical(self):
        value = batch()
        value["buckets"][0]["events"].append(copy.deepcopy(value["buckets"][0]["events"][0]))
        with self.assertRaises(InvalidBatch):
            self.ledger.accept("pc-a", value)
        self.assertEqual(self.ledger.stats()["events"], 0)

    def test_duplicate_event_ids_are_rejected_even_when_reordered_apart(self):
        value = two_event_batch()
        value["buckets"][0]["events"].reverse()
        value["buckets"][0]["events"].append(copy.deepcopy(value["buckets"][0]["events"][1]))
        with self.assertRaises(InvalidBatch):
            self.ledger.accept("pc-a", value)

    def test_duplicate_bucket_ids_are_rejected(self):
        value = batch()
        value["buckets"].append(copy.deepcopy(value["buckets"][0]))
        with self.assertRaises(InvalidBatch):
            self.ledger.accept("pc-a", value)

    # -- rows acknowledged before the fix ---------------------------------

    def test_legacy_batch_identical_replay_is_a_duplicate_and_indexes_the_row(self):
        value = two_event_batch()
        legacy = legacy_batch_digest(value)
        self.legacy_row(value)
        self.assertIsNone(self.stored_normalized())

        self.assertTrue(self.ledger.accept("pc-a", value)["duplicate"])
        self.assertEqual(self.stored_normalized(), batch_digest(value))
        self.assertEqual(self.stored_digest(), legacy)  # authoritative column untouched

        retried = copy.deepcopy(value)
        retried["buckets"][0]["events"].reverse()
        self.assertTrue(Ledger(self.path).accept("pc-a", retried)["duplicate"])

    def test_legacy_batch_reordered_without_an_exact_replay_still_conflicts(self):
        value = two_event_batch()
        self.legacy_row(value)
        legacy = legacy_batch_digest(value)
        retried = copy.deepcopy(value)
        retried["buckets"][0]["events"].reverse()
        with self.assertRaises(Conflict):
            self.ledger.accept("pc-a", retried)
        # The old digest is neither ignored nor replaced on a guess.
        self.assertEqual(self.stored_digest(), legacy)
        self.assertIsNone(self.stored_normalized())

    def test_dropping_the_identity_index_falls_back_to_the_legacy_digest(self):
        """Rollback path: without the additive table the receiver behaves exactly
        as before QA-02 (byte-identical replay only), and an exact replay rebuilds
        the index without touching the authoritative ``batches`` row."""
        value = two_event_batch()
        self.ledger.accept("pc-a", value)
        with self.ledger.connect() as db:
            db.execute("DROP TABLE batch_identities")

        reopened = Ledger(self.path)  # recreates only the missing table
        self.assertIsNone(self.stored_normalized())
        reordered = copy.deepcopy(value)
        reordered["buckets"][0]["events"].reverse()
        with self.assertRaises(Conflict):
            reopened.accept("pc-a", reordered)
        self.assertTrue(reopened.accept("pc-a", value)["duplicate"])
        self.assertEqual(self.stored_normalized(), batch_digest(value))
        self.assertEqual(len(reopened.changes_after(0, 100)), 2)

    def test_upgrading_a_pre_qa02_file_does_not_reseed_the_change_feed(self):
        """An existing 4-table file with a fully pruned feed must gain only the
        additive index table — re-running SCHEMA_SQL would resurrect consumed rows.
        """
        value = two_event_batch()
        self.ledger.accept("pc-a", value)
        with self.ledger.connect() as db:
            db.execute("DROP TABLE batch_identities")
            db.execute("DELETE FROM changes")  # what the projection consumer leaves

        reopened = Ledger(self.path)
        self.assertEqual(reopened.latest_seq(), 0)
        self.assertEqual(reopened.stats()["changes"], 0)
        # The pre-index batch is still recognised byte for byte, and gets indexed.
        self.assertTrue(reopened.accept("pc-a", value)["duplicate"])
        self.assertEqual(self.stored_normalized(), batch_digest(value))
        self.assertEqual(reopened.stats()["changes"], 0)

    def test_legacy_batch_never_accepts_changed_content(self):
        value = two_event_batch()
        self.legacy_row(value)
        changed = copy.deepcopy(value)
        changed["buckets"][0]["events"][0]["event"]["duration"] = 99
        with self.assertRaises(Conflict):
            self.ledger.accept("pc-a", changed)
        self.assertEqual(self.ledger.stats()["events"], 0)

    def test_legacy_upgrade_does_not_apply_the_batch_again(self):
        value = two_event_batch()
        self.legacy_row(value)
        result = self.ledger.accept("pc-a", value)
        self.assertEqual(result, {"batch_id": value["batch_id"], "received": True, "duplicate": True})
        self.assertEqual(self.ledger.stats()["events"], 0)


if __name__ == "__main__":
    unittest.main()
