"""Durable desired-state ledger. ACK means committed here, NOT durable in AW.

Keep the latest complete event indefinitely: AW is a rebuildable projection.
A sender must serialize batches per device/epoch and persist monotonic revisions.

Durability notes:

* ``journal_mode`` is stored in the database header, so it is switched once in
  the life of a file and never inside an ACK path. SQLite answers SQLITE_LOCKED
  immediately when another connection holds a write transaction (the busy
  handler does not run for that pragma), so the switch is retried briefly and,
  if the lock outlasts that, the current mode is kept: ``synchronous=FULL`` with
  explicit ``BEGIN IMMEDIATE`` transactions is still crash-safe and the switch
  is retried on the next open. This is QA-01: it used to abort ``serve`` on
  startup and every maintenance connection.
* The schema is created only when ``sqlite_master`` says a table is missing, so
  an ordinary open never takes a writer lock.
* Every write transaction is followed by a bounded ``wal_checkpoint(TRUNCATE)``
  attempt that never blocks an ACK. It is only an attempt: a reader holding an
  older snapshot makes the checkpoint report ``busy`` and leaves committed
  frames in ``-wal``, so the main database file alone is **not** guaranteed to
  contain every acknowledged row. Copying the main file by hand can therefore
  lose an ACKed row; a live backup must go through :func:`backup_database`,
  which drives SQLite's own backup API.

Batch identity (QA-02): ``buckets`` and ``events`` carry no order in the
protocol (duplicate bucket IDs and duplicate event IDs are rejected outright),
so a retry that only reorders arrays must still be the same batch. The
authoritative ``batches.digest`` column keeps its original order-sensitive
meaning — an older binary can read the file unchanged — and the order-insensitive
digest lives in the additive ``batch_identities`` table as a rebuildable index.
Rows written before QA-02 have no index row: they are compared with the legacy
algorithm and gain an index row the first time the exact same bytes are
replayed. Dropping ``batch_identities`` therefore degrades to the pre-QA-02
behaviour instead of corrupting anything. It is created by a separate additive
step so upgrading an existing file never re-runs the change-feed seed. See
:func:`_batch_identity_matches`.
"""
from __future__ import annotations

from contextlib import contextmanager
import hashlib
import json
import math
import os
from pathlib import Path
import re
import sqlite3
import time
from typing import Any

BUSY_TIMEOUT_MS = 30_000
JOURNAL_RETRIES = 6
JOURNAL_RETRY_DELAY = 0.05
SCHEMA_RETRIES = 6
SCHEMA_RETRY_DELAY = 0.05
SCHEMA_BUSY_TIMEOUT_MS = 250
CHECKPOINT_MODES = ("PASSIVE", "FULL", "RESTART", "TRUNCATE")

LEDGER_TABLES = ("events", "batches", "buckets", "changes")

# QA-02 index, created by its own additive step. Adding it to SCHEMA_SQL would
# make an upgraded 4-table file look "incomplete" and re-run that whole script,
# which includes the change-feed seed — that seed must never run a second time
# (it would resurrect rows the projection already consumed).
BATCH_IDENTITY_TABLES = ("batch_identities",)
BATCH_IDENTITY_SQL = """
    CREATE TABLE IF NOT EXISTS batch_identities (
        device TEXT NOT NULL, epoch TEXT NOT NULL, batch_id TEXT NOT NULL,
        normalized_digest TEXT NOT NULL,
        PRIMARY KEY(device, epoch, batch_id)
    );
"""

# r4.7: device settings are latest-value-wins (no revisions, no history), so
# they live in their own table with their own additive schema step. Adding them
# to SCHEMA_SQL would re-run the change-feed seed whenever the table is missing,
# and that seed must never run a second time.
SETTINGS_TABLES = ("device_settings",)
SETTINGS_SQL = """
    CREATE TABLE IF NOT EXISTS device_settings (
        device TEXT NOT NULL,
        key TEXT NOT NULL,
        digest TEXT NOT NULL,
        payload TEXT NOT NULL,
        updated_ns INTEGER NOT NULL,
        PRIMARY KEY(device, key)
    );
"""

# r5.0 S3: the change feed has exactly one consumer now, so that consumer
# prunes it. The watermark lives in the ledger, in the same transaction as the
# delete, because the projection has to tell two identical-looking states apart:
# "rows I already applied and pruned myself" (nothing is missing) and "rows some
# other consumer pruned above my cursor" (my projection is behind and cannot
# catch up while the other writer keeps deleting).
FEED_PRUNE_TABLES = ("feed_prunes",)
FEED_PRUNE_SQL = """
    CREATE TABLE IF NOT EXISTS feed_prunes (
        consumer TEXT PRIMARY KEY,
        through_seq INTEGER NOT NULL,
        updated_ns INTEGER NOT NULL
    );
"""

# r5.0 S2: a reset deletes desired state, so the deletion has to live in the
# ledger (the only truth a rebuild has) and every deleted key keeps a tombstone
# there. A tombstone is what stops a replayed page or a rebuild from putting the
# row back. Both tables are additive: an older build ignores them.
RESET_TABLES = ("resets", "reset_tombstones")
RESET_SQL = """
    CREATE TABLE IF NOT EXISTS resets (
        reset_id INTEGER PRIMARY KEY AUTOINCREMENT,
        created_ns INTEGER NOT NULL,
        actor TEXT NOT NULL,
        reason TEXT NOT NULL,
        bucket TEXT,
        start_ns INTEGER,
        end_ns INTEGER,
        events_deleted INTEGER NOT NULL,
        counts TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS reset_tombstones (
        device TEXT NOT NULL, epoch TEXT NOT NULL,
        bucket TEXT NOT NULL, event_id TEXT NOT NULL,
        revision INTEGER NOT NULL,
        reset_id INTEGER NOT NULL,
        PRIMARY KEY(device, epoch, bucket, event_id)
    );
    CREATE INDEX IF NOT EXISTS reset_tombstones_reset
        ON reset_tombstones(reset_id);
"""

SCHEMA_SQL = """
    CREATE TABLE IF NOT EXISTS events (
        device TEXT NOT NULL, epoch TEXT NOT NULL,
        bucket TEXT NOT NULL, event_id TEXT NOT NULL,
        revision INTEGER NOT NULL CHECK(revision > 0),
        payload TEXT NOT NULL, digest TEXT NOT NULL,
        applied_revision INTEGER NOT NULL DEFAULT 0,
        priority INTEGER NOT NULL DEFAULT 0,
        cloud_id INTEGER UNIQUE,
        PRIMARY KEY(device, epoch, bucket, event_id)
    );
    CREATE TABLE IF NOT EXISTS batches (
        device TEXT NOT NULL, epoch TEXT NOT NULL,
        batch_id TEXT NOT NULL, digest TEXT NOT NULL,
        priority INTEGER NOT NULL DEFAULT 0,
        PRIMARY KEY(device, epoch, batch_id)
    );
    CREATE TABLE IF NOT EXISTS buckets (
        device TEXT NOT NULL, epoch TEXT NOT NULL, bucket TEXT NOT NULL,
        metadata TEXT NOT NULL,
        PRIMARY KEY(device, epoch, bucket)
    );
    CREATE TABLE IF NOT EXISTS changes (
        seq INTEGER PRIMARY KEY AUTOINCREMENT,
        device TEXT NOT NULL, epoch TEXT NOT NULL,
        bucket TEXT NOT NULL, event_id TEXT NOT NULL,
        revision INTEGER NOT NULL,
        priority INTEGER NOT NULL DEFAULT 0
    );
    CREATE INDEX IF NOT EXISTS changes_key
        ON changes(device, epoch, bucket, event_id);
    -- r4.6: the two traffic classes are consumed with independent cursors, so a
    -- history backlog in the feed cannot sit ahead of a realtime change.
    CREATE INDEX IF NOT EXISTS changes_priority
        ON changes(priority, seq);
    -- Seed the change feed for rows written before this table existed. This is
    -- part of schema creation on purpose: re-running it after the projection
    -- consumer pruned the feed would resurrect already-consumed rows.
    INSERT INTO changes(device, epoch, bucket, event_id, revision)
    SELECT device, epoch, bucket, event_id, revision FROM events
    WHERE NOT EXISTS (SELECT 1 FROM changes);
"""


def canonical(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False)


# --------------------------------------------------------------------------
# Event bounds, for scoping a reset to a time window
# --------------------------------------------------------------------------
# A reset window is expressed in the same nanoseconds the read API returns, and
# it has the same "overlap" meaning as ``/events``: an event that starts before
# the window and ends inside it is in it. The ledger does not store bounds, so
# they are derived from the payload here; this mirrors ``projection.event_bounds``
# and ``duckstore.event_bounds`` without importing either (the ledger must not
# depend on the projection, and duckdb is optional).

_NS = 1_000_000_000
_TIMESTAMP = re.compile(
    r"(\d{4})-(\d{2})-(\d{2})[Tt ](\d{2}):(\d{2}):(\d{2})"
    r"(?:\.(\d{1,9}))?(Z|z|[+-]\d{2}:?\d{2})\Z"
)
_MONTH_DAYS = (31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31)


def _days_from_civil(year: int, month: int, day: int) -> int:
    year -= month <= 2
    era = (year if year >= 0 else year - 399) // 400
    year_of_era = year - era * 400
    day_of_year = (153 * (month + (-3 if month > 2 else 9)) + 2) // 5 + day - 1
    day_of_era = (year_of_era * 365 + year_of_era // 4 - year_of_era // 100
                  + day_of_year)
    return era * 146097 + day_of_era - 719468


def _timestamp_ns(text: str) -> int:
    match = _TIMESTAMP.match(text)
    if not match:
        raise ValueError("timestamp outside the supported RFC3339 subset")
    year, month, day, hour, minute, second = (int(match.group(i)) for i in range(1, 7))
    fraction = (match.group(7) or "").ljust(9, "0")
    zone = match.group(8)
    leap = month == 2 and (year % 4 == 0 and (year % 100 != 0 or year % 400 == 0))
    if (year < 1 or not 1 <= month <= 12
            or not 1 <= day <= _MONTH_DAYS[month - 1] + (1 if leap else 0)
            or hour > 23 or minute > 59 or second > 59):
        raise ValueError("timestamp is not a valid instant")
    seconds = (_days_from_civil(year, month, day) * 86400
               + hour * 3600 + minute * 60 + second)
    if zone not in ("Z", "z"):
        sign = 1 if zone[0] == "+" else -1
        body = zone[1:].replace(":", "")
        hours, minutes = int(body[:2]), int(body[2:])
        if hours > 23 or minutes > 59:
            raise ValueError("invalid UTC offset")
        seconds -= sign * (hours * 3600 + minutes * 60)
    return seconds * _NS + int(fraction)


def event_bounds(payload: str) -> tuple[int, int]:
    """``(start_ns, end_ns)`` of a stored payload, as the read API reports them."""
    try:
        event = json.loads(payload)
        start = _timestamp_ns(event["timestamp"])
        duration = event["duration"]
        if isinstance(duration, bool) or not isinstance(duration, (int, float)):
            raise ValueError("duration is not a number")
        seconds = float(duration)
        if not math.isfinite(seconds) or seconds < 0:
            raise ValueError("duration is negative or not finite")
    except (KeyError, TypeError, ValueError):
        raise ValueError("stored payload is not a valid event") from None
    return start, start + math.floor(seconds * _NS + 0.5)


def _overlaps(bounds: tuple[int, int], start_ns: int | None,
              end_ns: int | None) -> bool:
    """The read API's window rule: ``end > start`` at both edges."""
    event_start, event_end = bounds
    if start_ns is not None and event_end <= start_ns:
        return False
    if end_ns is not None and event_start >= end_ns:
        return False
    return True


# --------------------------------------------------------------------------
# Batch identity
# --------------------------------------------------------------------------

def normalize_batch(batch: dict) -> dict:
    """Order-normalised view of a validated batch.

    Only array positions the protocol leaves semantically free are sorted:
    buckets by ID and events by source event ID. Both key sets are unique inside
    a validated batch (``validate_batch`` rejects duplicates), so the sort is a
    total order and cannot merge or drop entries. Everything else — metadata,
    revisions, timestamps and ``event.data`` — is kept as sent, so any content
    change still produces a different digest.
    """
    return {
        "protocol": batch["protocol"],
        "epoch": batch["epoch"],
        "batch_id": batch["batch_id"],
        "buckets": [
            {
                "id": bucket["id"],
                "metadata": bucket["metadata"],
                "events": sorted(bucket["events"], key=lambda item: item["id"]),
            }
            for bucket in sorted(batch["buckets"], key=lambda bucket: bucket["id"])
        ],
    }


def batch_digest(batch: dict) -> str:
    """Order-insensitive digest of the semantic content of a validated batch."""
    body = canonical(normalize_batch(batch))
    return hashlib.sha256(body.encode()).hexdigest()


def legacy_batch_digest(batch: dict) -> str:
    """Pre-QA-02 digest: canonical JSON of the batch exactly as sent.

    This is what ``batches.digest`` has always held and still holds, so a file
    written by the current build stays readable by an older one.
    """
    return hashlib.sha256(canonical(batch).encode()).hexdigest()


def _batch_identity_matches(stored_legacy: str, stored_normalized: str | None,
                            batch: dict, normalized_digest: str) -> tuple[bool, bool]:
    """Compare the stored identity of a batch ID with the incoming batch.

    Returns ``(matches, index_row)``. When the normalised index row exists it is
    authoritative: a reordered retry matches it, any content change does not.

    Without an index row (a batch acknowledged before QA-02, or a restored file
    where the additive table is absent) only the legacy digest can be checked,
    and it only proves a byte-identical replay. That case returns ``True, True``
    so the caller can index the row; a reordered replay of a still-unindexed
    batch keeps the pre-upgrade 409 rather than being accepted on a guess.
    """
    if stored_normalized is not None:
        return stored_normalized == normalized_digest, False
    if stored_legacy == legacy_batch_digest(batch):
        return True, True
    return False, False


# --------------------------------------------------------------------------
# SQLite locking helpers shared with projection.py
# --------------------------------------------------------------------------

def is_locked(exc: sqlite3.OperationalError) -> bool:
    text = str(exc).lower()
    return "locked" in text or "busy" in text


def read_journal_mode(db: sqlite3.Connection) -> str:
    row = db.execute("PRAGMA journal_mode").fetchone()
    return str(row[0]).lower() if row else ""


def ensure_journal_mode(db: sqlite3.Connection) -> str:
    """Switch to WAL once per file, without turning lock contention into a crash.

    A mode change needs an exclusive lock and SQLite does not consult the busy
    handler for it, so a concurrent writer makes the pragma fail instantly. Here
    that is a short bounded retry; if the lock outlasts it the current mode is
    kept and no error is raised, because a rollback-journal database with
    ``synchronous=FULL`` is still durable and the switch is retried next time.
    """
    mode = read_journal_mode(db)
    for attempt in range(JOURNAL_RETRIES):
        if mode == "wal":
            return mode
        try:
            db.execute("PRAGMA journal_mode=WAL")
        except sqlite3.OperationalError as exc:
            if not is_locked(exc):
                raise
            if attempt + 1 == JOURNAL_RETRIES:
                break
            time.sleep(JOURNAL_RETRY_DELAY * (2 ** attempt))
        mode = read_journal_mode(db)
    return mode


def schema_present(db: sqlite3.Connection, tables: tuple[str, ...]) -> bool:
    placeholders = ",".join("?" * len(tables))
    row = db.execute(
        f"SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name IN ({placeholders})",
        tables,
    ).fetchone()
    return bool(row) and row[0] == len(tables)


def ensure_columns(db: sqlite3.Connection, columns: tuple[tuple[str, str, str], ...],
                   *, strict: bool = True) -> bool:
    """Add columns to tables that predate them (``(table, column, declaration)``).

    A file written by an older build keeps its old shape: ``CREATE TABLE IF NOT
    EXISTS`` never evolves an existing table. Every added column has a default,
    so an upgraded file reads old rows as realtime and old batches as priority 0
    without a data migration. Idempotent: one ``PRAGMA table_info`` per table on
    an already migrated file, and a no-op otherwise.
    """
    try:
        for table, column, declaration in columns:
            present = {row[1] for row in db.execute(f"PRAGMA table_info({table})")}
            if not present:
                return False  # table itself is absent; schema creation owns that
            if column in present:
                continue
            db.execute(f"ALTER TABLE {table} ADD COLUMN {column} {declaration}")
        return True
    except sqlite3.OperationalError as exc:
        if is_locked(exc):
            return False
        raise


def ensure_schema(db: sqlite3.Connection, tables: tuple[str, ...], sql: str,
                  *, strict: bool = True) -> bool:
    """Create the schema only when a table is missing.

    Returns True when the schema is known to be in place. ``strict=False`` keeps
    a constructor usable while another process holds the write lock (the schema
    is then created by the next real operation); ``strict=True`` re-raises the
    original "database is locked" so the caller can answer 503 instead of
    acknowledging into a missing schema.
    """
    if schema_present(db, tables):
        return True
    db.execute(f"PRAGMA busy_timeout={SCHEMA_BUSY_TIMEOUT_MS}")
    try:
        for attempt in range(SCHEMA_RETRIES):
            try:
                db.executescript(sql)
                return True
            except sqlite3.OperationalError as exc:
                if not is_locked(exc):
                    raise
                if schema_present(db, tables):  # another process won the race
                    return True
                if attempt + 1 == SCHEMA_RETRIES:
                    if strict:
                        raise
                    return False
                time.sleep(SCHEMA_RETRY_DELAY * (attempt + 1))
        return schema_present(db, tables)
    finally:
        db.execute(f"PRAGMA busy_timeout={BUSY_TIMEOUT_MS}")


def checkpoint_database(path: str | Path, mode: str = "TRUNCATE") -> dict:
    """Fold the write-ahead log back into the main file.

    ``TRUNCATE`` asks SQLite to leave a zero-length ``-wal``, which only happens
    when no reader is holding an older snapshot. A reader that is mid-snapshot
    makes the checkpoint report ``busy`` (and leaves committed frames in the
    WAL) instead of raising; that is not corruption, and it is why a file-level
    copy of the main database is not a backup. Use :func:`backup_database` for a
    copy that is correct while the database is being written.
    """
    mode = mode.upper()
    if mode not in CHECKPOINT_MODES:
        raise ValueError("checkpoint mode must be one of " + ", ".join(CHECKPOINT_MODES))
    db = sqlite3.connect(str(path), timeout=BUSY_TIMEOUT_MS / 1000)
    try:
        busy, log_frames, checkpointed = db.execute(f"PRAGMA wal_checkpoint({mode})").fetchone()
    finally:
        db.close()
    return {"path": str(path), "mode": mode, "busy": bool(busy),
            "log_frames": int(log_frames), "checkpointed": int(checkpointed)}


def backup_database(source: str | Path, destination: str | Path) -> dict:
    """One consistent online copy via SQLite's backup API.

    Copying files by hand races a live writer and misses rows still in ``-wal``;
    the backup API copies pages under a read transaction and includes committed
    WAL content, so the copy is a snapshot of one instant even while writers
    commit.

    The destination is claimed with ``O_CREAT|O_EXCL``: refusing to overwrite is
    then one atomic operation instead of an existence check followed by a
    create that another process can win. A copy that fails half way is removed,
    so a partial file never looks like a good backup.
    """
    source, destination = str(source), str(destination)
    if not os.path.exists(source):
        raise FileNotFoundError(source)
    Path(destination).parent.mkdir(parents=True, exist_ok=True)
    handle = os.open(destination, os.O_CREAT | os.O_EXCL | os.O_RDWR, 0o600)
    os.close(handle)
    src = dst = None
    try:
        src = sqlite3.connect(source, timeout=BUSY_TIMEOUT_MS / 1000)
        dst = sqlite3.connect(destination)
        src.backup(dst)
        # A copy on its own is one file: no -wal/-shm sidecars required.
        dst.execute("PRAGMA journal_mode=DELETE")
        check = dst.execute("PRAGMA integrity_check").fetchone()
        integrity = str(check[0]) if check else "unknown"
        tables = [row[0] for row in dst.execute(
            "SELECT name FROM sqlite_master WHERE type='table'"
            " AND name NOT LIKE 'sqlite_%' ORDER BY name")]
        counts = {name: dst.execute(f'SELECT COUNT(*) FROM "{name}"').fetchone()[0]
                  for name in tables}
    except BaseException:
        _discard_partial(destination)
        raise
    finally:
        if dst is not None:
            dst.close()
        if src is not None:
            src.close()
    return {"source": source, "destination": destination,
            "integrity": integrity, "tables": tables, "counts": counts,
            "bytes": os.path.getsize(destination)}


def _discard_partial(destination: str) -> None:
    """Remove a copy this function created but could not finish."""
    for suffix in ("", "-wal", "-shm"):
        try:
            os.unlink(destination + suffix)
        except OSError:
            pass


# r4.6: priority travels with the desired state and with the change feed, so the
# projection can serve realtime rows before historical ones.
LEDGER_COLUMNS = (
    ("events", "priority", "INTEGER NOT NULL DEFAULT 0"),
    ("batches", "priority", "INTEGER NOT NULL DEFAULT 0"),
    ("changes", "priority", "INTEGER NOT NULL DEFAULT 0"),
)


def _ensure_feed_index(db: sqlite3.Connection) -> None:
    """Add the (priority, seq) feed index to a file written before r4.6.

    One sqlite_master read when it is already there; a plain index creation once
    otherwise. A concurrent writer makes it report locked instead of failing: the
    index is an optimisation, the per-class ordering is correct without it.
    """
    if db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='changes'").fetchone() is None:
        return  # a fresh file: schema creation owns the index
    row = db.execute(
        "SELECT 1 FROM sqlite_master WHERE type='index' AND name='changes_priority'"
    ).fetchone()
    if row is not None:
        return
    try:
        db.execute("CREATE INDEX IF NOT EXISTS changes_priority ON changes(priority, seq)")
    except sqlite3.OperationalError as exc:
        if not is_locked(exc):
            raise


class Conflict(ValueError):
    """A revision was reused for different contents."""


# --------------------------------------------------------------------------
# Reset reads that work on a read-only connection
# --------------------------------------------------------------------------
# A projection that has to catch up on resets reads them from a ``query_only``
# connection: opening the ledger read-write just to look would switch journal
# modes and create tables, which a preview and a startup must not do.

def read_resets_after(db, cursor: int, limit: int = 100) -> list[int]:
    """Reset ids newer than ``cursor``, oldest first."""
    try:
        rows = db.execute(
            "SELECT reset_id FROM resets WHERE reset_id > ? ORDER BY reset_id LIMIT ?",
            (int(cursor), int(limit))).fetchall()
    except sqlite3.OperationalError:
        return []  # a ledger written before resets existed
    return [int(row[0]) for row in rows]


def read_reset_keys(db, reset_id: int, chunk: int = 1000):
    """Yield the keys one reset tombstoned, a chunk at a time."""
    try:
        cursor = db.execute(
            "SELECT device, epoch, bucket, event_id FROM reset_tombstones"
            " WHERE reset_id=? ORDER BY device, epoch, bucket, event_id",
            (int(reset_id),))
    except sqlite3.OperationalError:
        return
    while True:
        rows = cursor.fetchmany(max(1, int(chunk)))
        if not rows:
            return
        yield [(row[0], row[1], row[2], row[3]) for row in rows]


def read_feed_pruned(db, consumer: str) -> int:
    """The highest feed sequence this consumer says it pruned (0 if none).

    Read through a ``query_only`` connection: the projection asks this on every
    pass, and asking must never write.
    """
    try:
        row = db.execute(
            "SELECT through_seq FROM feed_prunes WHERE consumer=?",
            (str(consumer),)).fetchone()
    except sqlite3.OperationalError:
        return 0  # a ledger written before feed_prunes existed
    return int(row[0]) if row is not None else 0


def feed_tail(db) -> int:
    """The highest sequence **ever assigned** to the change feed.

    ``changes.seq`` is ``AUTOINCREMENT``, so ``sqlite_sequence`` keeps the last
    value after every row has been pruned. Comparing a cursor with ``MAX(seq)``
    alone reads a pruned feed as "everything above the cursor was deleted", which
    turns a healthy prune into a full rebuild.
    """
    try:
        row = db.execute(
            "SELECT seq FROM sqlite_sequence WHERE name='changes'").fetchone()
        if row is not None:
            return int(row[0])
    except sqlite3.Error:
        pass
    return int(db.execute(
        "SELECT COALESCE(MAX(seq), 0) FROM changes").fetchone()[0])


def read_feed_gap(db, cursor_seq: int, consumer: str) -> dict:
    """What the feed can still tell us about the range ``(cursor, tail]``.

    ``row_gap`` counts assigned sequence numbers in that range that are absent
    from ``changes``; ``gap_pruned_by_us`` is the part this consumer pruned
    itself (recorded in the same transaction as the delete); ``unexplained_gap``
    is what is left — rows another writer consumed and deleted, which must never
    be read as "a prune is normal".
    """
    lowest, head = (int(value) for value in db.execute(
        "SELECT COALESCE(MIN(seq), 0), COALESCE(MAX(seq), 0) FROM changes").fetchone())
    surviving = int(db.execute("SELECT COUNT(*) FROM changes WHERE seq > ?",
                               (int(cursor_seq),)).fetchone()[0])
    return _gap_numbers(lowest, head, feed_tail(db), cursor_seq, surviving,
                        read_feed_pruned(db, consumer))


def _gap_numbers(lowest: int, head: int, tail: int, cursor_seq: int,
                 surviving_above: int, pruned_through: int) -> dict:
    """The gap arithmetic, kept in one place so tests can pin it exactly."""
    row_gap = max(0, (tail - cursor_seq) - surviving_above) if tail > cursor_seq else 0
    ours = max(0, min(pruned_through, tail) - cursor_seq)
    return {"lowest_seq": lowest, "head_seq": head, "tail_seq": tail,
            "surviving_above": surviving_above, "pruned_through": pruned_through,
            "row_gap": row_gap, "gap_pruned_by_us": min(ours, row_gap),
            "unexplained_gap": max(0, row_gap - ours)}


def read_reset_count(db, bucket: str | None, start_ns: int | None,
                     end_ns: int | None) -> tuple[int, dict]:
    """How many ledger rows a scope covers, without writing anything.

    Same window rule as :meth:`Ledger.reset_scope`; a whole bucket or the whole
    ledger is a plain ``COUNT(*)`` and a window pays one payload parse per row,
    which is what makes a preview honest instead of an estimate.
    """
    where = "" if bucket is None else " WHERE bucket=?"
    args: tuple = () if bucket is None else (bucket,)
    try:
        if start_ns is None and end_ns is None:
            rows = db.execute("SELECT bucket, COUNT(*) FROM events" + where
                              + " GROUP BY bucket", args).fetchall()
            return sum(int(row[1]) for row in rows), {row[0]: int(row[1]) for row in rows}
        rows = db.execute("SELECT bucket, payload FROM events" + where, args).fetchall()
    except sqlite3.OperationalError:
        return 0, {}
    counts: dict = {}
    total = 0
    for row in rows:
        try:
            bounds = event_bounds(row[1])
        except ValueError:
            continue
        if _overlaps(bounds, start_ns, end_ns):
            counts[row[0]] = counts.get(row[0], 0) + 1
            total += 1
    return total, counts


def check_reset_scope(*, bucket: str | None = None, start_ns: int | None = None,
                      end_ns: int | None = None, reason: str = "", actor: str = "",
                      confirm: str | None = None) -> tuple:
    """Validate a reset scope and return it normalised.

    Shared by the ledger (which refuses to act) and the store/HTTP layer (which
    refuses before touching anything), so the rule is written once: a window is
    integer nanoseconds with ``end >= start``, a scope carries who and why, and
    a whole-ledger reset needs ``confirm="ALL"``.
    """
    if bucket is not None and (not isinstance(bucket, str) or not bucket):
        raise ValueError("bucket must be a non-empty string or None")
    for value, name in ((start_ns, "start_ns"), (end_ns, "end_ns")):
        if value is not None and (isinstance(value, bool) or not isinstance(value, int)):
            raise ValueError(f"{name} must be an integer nanosecond timestamp or None")
    if start_ns is not None and end_ns is not None and end_ns < start_ns:
        raise ValueError("end_ns must not be before start_ns")
    if not isinstance(reason, str) or not reason.strip():
        raise ValueError("reason is required")
    if not isinstance(actor, str) or not actor.strip():
        raise ValueError("actor is required")
    if bucket is None and confirm != "ALL":
        raise ValueError('a whole-ledger reset requires confirm="ALL"')
    return bucket, start_ns, end_ns, reason.strip(), actor.strip()


class Ledger:
    def __init__(self, path: str | Path):
        self.path = str(path)
        Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        # Tombstones per bucket are read once per reset generation: a batch of
        # 200 events must not cost 200 point look-ups on a ledger that has never
        # been reset, and a reset must not be able to slip past a stale cache.
        self._tomb_cache: dict[tuple[str, str, str], dict[str, int]] = {}
        self._tomb_generation = -1
        # Non-strict: a maintenance tool or another instance may hold the write
        # lock right now. Each real operation retries the schema open.
        with self.connect(strict=False):
            pass

    @contextmanager
    def connect(self, *, strict: bool = True):
        db = sqlite3.connect(self.path, timeout=BUSY_TIMEOUT_MS / 1000)
        try:
            db.row_factory = sqlite3.Row
            ensure_journal_mode(db)
            db.execute("PRAGMA synchronous=FULL")
            ensure_schema(db, LEDGER_TABLES, SCHEMA_SQL, strict=strict)
            # Additive, idempotent and a no-op (one sqlite_master query) once
            # present, so an ordinary open still never takes a writer lock.
            ensure_schema(db, BATCH_IDENTITY_TABLES, BATCH_IDENTITY_SQL, strict=strict)
            ensure_schema(db, SETTINGS_TABLES, SETTINGS_SQL, strict=strict)
            ensure_schema(db, RESET_TABLES, RESET_SQL, strict=strict)
            ensure_schema(db, FEED_PRUNE_TABLES, FEED_PRUNE_SQL, strict=strict)
            ensure_columns(db, LEDGER_COLUMNS, strict=strict)
            _ensure_feed_index(db)
            with db:
                yield db
        finally:
            # After a commit the WAL may still hold the newest rows; a bounded
            # checkpoint attempt usually folds them back, but a long read
            # transaction keeps it busy and leaves them in -wal. The wait is
            # bounded and a busy result is not an error: it must never make a
            # writer wait out the full busy_timeout, and ``backup_database``
            # remains the only correct way to copy a live database.
            try:
                if db.total_changes:
                    db.execute("PRAGMA busy_timeout=250")
                    db.execute("PRAGMA wal_checkpoint(TRUNCATE)")
            except sqlite3.Error:
                pass
            db.close()

    def accept(self, device: str, batch: dict) -> dict:
        """Device comes from authentication, not the body.

        One SQLite transaction includes desired state AND batch deduplication.
        Exceptions roll back the whole batch; no partial ACKs.
        """
        from .protocol import identifier, validate_batch

        identifier(device, "device")
        validate_batch(batch)
        epoch, batch_id = batch["epoch"], batch["batch_id"]
        priority = batch.get("priority", 0)
        # ``batches.digest`` keeps the pre-QA-02 meaning; the normalized index is
        # additive and rebuildable, so an older build can still read this file.
        legacy_digest = legacy_batch_digest(batch)
        normalized_digest = batch_digest(batch)
        with self.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            # R3/R4: a key that was reset must not come back, and the sender has
            # to be told how far it may move instead of retrying forever.
            reset_skipped = 0
            advance_to_ns: int | None = None
            previous = db.execute(
                """SELECT batches.digest AS digest,
                          batch_identities.normalized_digest AS normalized
                     FROM batches LEFT JOIN batch_identities
                       ON batch_identities.device = batches.device
                      AND batch_identities.epoch = batches.epoch
                      AND batch_identities.batch_id = batches.batch_id
                    WHERE batches.device=? AND batches.epoch=? AND batches.batch_id=?""",
                (device, epoch, batch_id),
            ).fetchone()
            if previous:
                matches, index_row = _batch_identity_matches(
                    previous["digest"], previous["normalized"], batch, normalized_digest)
                if not matches:
                    raise Conflict("batch ID reused with different contents")
                if index_row:
                    # Pre-QA-02 row replayed byte for byte: record the
                    # order-insensitive digest so later reordered retries match.
                    db.execute(
                        "INSERT OR REPLACE INTO batch_identities VALUES (?, ?, ?, ?)",
                        (device, epoch, batch_id, normalized_digest),
                    )
                return {"batch_id": batch_id, "received": True, "duplicate": True}
            for bucket in batch["buckets"]:
                key = (device, epoch, bucket["id"])
                metadata = canonical(bucket["metadata"])
                old_meta = db.execute(
                    "SELECT metadata FROM buckets WHERE device=? AND epoch=? AND bucket=?", key
                ).fetchone()
                if old_meta and old_meta["metadata"] != metadata:
                    raise Conflict("bucket metadata changed; rotate source epoch")
                db.execute("INSERT OR IGNORE INTO buckets VALUES (?, ?, ?, ?)", (*key, metadata))
                tombstones = self._tombstones(db, *key)
                for item in bucket["events"]:
                    event_key = (*key, str(item["id"]))
                    revision = item["revision"]
                    payload = canonical(item["event"])
                    event_digest = hashlib.sha256(payload.encode()).hexdigest()
                    reset_at = tombstones.get(event_key[3])
                    if reset_at is not None and revision <= reset_at:
                        reset_skipped += 1
                        event_end = event_bounds(payload)[1]
                        if advance_to_ns is None or event_end > advance_to_ns:
                            advance_to_ns = event_end
                        continue
                    old = db.execute(
                        "SELECT revision, digest FROM events WHERE device=? AND epoch=? AND bucket=? AND event_id=?",
                        event_key,
                    ).fetchone()
                    if old and revision == old["revision"] and event_digest != old["digest"]:
                        raise Conflict("event revision reused with different contents")
                    if old and revision <= old["revision"]:
                        continue
                    db.execute("""
                        INSERT INTO events(device, epoch, bucket, event_id, revision, payload,
                                           digest, priority)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                        ON CONFLICT(device, epoch, bucket, event_id) DO UPDATE SET
                            revision=excluded.revision, payload=excluded.payload,
                            digest=excluded.digest,
                            priority=CASE WHEN events.priority < excluded.priority
                                          THEN events.priority ELSE excluded.priority END
                    """, (*event_key, revision, payload, event_digest, priority))
                    # Change feed for the projection consumer: same transaction as the ACK.
                    db.execute(
                        "INSERT INTO changes(device, epoch, bucket, event_id, revision, priority)"
                        " VALUES (?, ?, ?, ?, ?, ?)",
                        (*event_key, revision, priority),
                    )
            db.execute("INSERT INTO batches(device, epoch, batch_id, digest, priority)"
                       " VALUES (?, ?, ?, ?, ?)",
                       (device, epoch, batch_id, legacy_digest, priority))
            db.execute("INSERT INTO batch_identities VALUES (?, ?, ?, ?)",
                       (device, epoch, batch_id, normalized_digest))
        result = {"batch_id": batch_id, "received": True, "duplicate": False}
        if reset_skipped:
            # ``advance_to_ns`` is the newest end of the refused events: a sender
            # that moves its watermark there loses nothing, because everything
            # up to that instant was deleted on purpose.
            result.update({"reset_skipped": reset_skipped,
                           "advance_to_ns": advance_to_ns})
        return result

    # -- r5.0 S2: reset ---------------------------------------------------
    def _tombstones(self, db, device: str, epoch: str, bucket: str) -> dict[str, int]:
        """``{event_id: revision_at_reset}`` for one bucket, cached per generation.

        Reading the whole tombstone set of a bucket once per reset generation is
        what keeps the ACK path cheap: a ledger that was never reset costs one
        ``MAX(reset_id)`` look-up per batch, not one point look-up per event.
        A reset commits under our own ``BEGIN IMMEDIATE`` or after it, so the
        cache can never miss one that is visible to this transaction.
        """
        generation = int(db.execute(
            "SELECT COALESCE(MAX(reset_id), 0) FROM resets").fetchone()[0])
        if generation != self._tomb_generation:
            self._tomb_cache.clear()
            self._tomb_generation = generation
        key = (device, epoch, bucket)
        cached = self._tomb_cache.get(key)
        if cached is None:
            cached = {row[0]: int(row[1]) for row in db.execute(
                "SELECT event_id, revision FROM reset_tombstones"
                " WHERE device=? AND epoch=? AND bucket=?", key)}
            self._tomb_cache[key] = cached
        return cached

    def reset_scope(self, *, bucket: str | None = None, start_ns: int | None = None,
                    end_ns: int | None = None, reason: str = "", actor: str = "",
                    confirm: str | None = None) -> dict:
        """Delete desired state for a scope and tombstone every deleted key.

        One transaction: the audit row, one tombstone per key, the ``events``
        rows and their change-feed entries. That order matters — the ledger is
        the only truth a rebuild has, so a rebuild after this sees nothing to
        put back, and :meth:`accept` refuses a replay of the same key.

        ``bucket=None`` is the whole ledger and needs ``confirm="ALL"``. A
        window has the same overlap meaning as the read API. A key whose
        revision was reset is refused only up to that revision: a genuinely
        newer revision is new data and is stored (and tombstoned again if it is
        reset later).
        """
        bucket, start_ns, end_ns, reason, actor = check_reset_scope(
            bucket=bucket, start_ns=start_ns, end_ns=end_ns, reason=reason,
            actor=actor, confirm=confirm)
        window = start_ns is not None or end_ns is not None
        where = "" if bucket is None else " WHERE bucket=?"
        args: tuple = () if bucket is None else (bucket,)
        created_ns = time.time_ns()
        with self.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            if window:
                rows = db.execute(
                    "SELECT device, epoch, bucket, event_id, revision, payload"
                    " FROM events" + where, args).fetchall()
                selected = [row for row in rows
                            if _overlaps(event_bounds(row["payload"]), start_ns, end_ns)]
                counts: dict = {}
                for row in selected:
                    counts[row["bucket"]] = counts.get(row["bucket"], 0) + 1
                deleted = len(selected)
                reset_id = self._insert_reset(db, created_ns, actor, reason, bucket,
                                              start_ns, end_ns, deleted, counts)
                db.executemany(
                    "INSERT INTO reset_tombstones(device, epoch, bucket, event_id,"
                    " revision, reset_id) VALUES (?, ?, ?, ?, ?, ?)"
                    " ON CONFLICT(device, epoch, bucket, event_id) DO UPDATE SET"
                    " revision=MAX(reset_tombstones.revision, excluded.revision),"
                    " reset_id=excluded.reset_id",
                    [(row["device"], row["epoch"], row["bucket"], row["event_id"],
                      int(row["revision"]), reset_id) for row in selected])
                db.executemany(
                    "DELETE FROM events WHERE device=? AND epoch=? AND bucket=?"
                    " AND event_id=?",
                    [(row["device"], row["epoch"], row["bucket"], row["event_id"])
                     for row in selected])
                db.executemany(
                    "DELETE FROM changes WHERE device=? AND epoch=? AND bucket=?"
                    " AND event_id=?",
                    [(row["device"], row["epoch"], row["bucket"], row["event_id"])
                     for row in selected])
            else:
                counts = {row[0]: int(row[1]) for row in db.execute(
                    "SELECT bucket, COUNT(*) FROM events" + where
                    + " GROUP BY bucket", args)}
                deleted = sum(counts.values())
                reset_id = self._insert_reset(db, created_ns, actor, reason, bucket,
                                              start_ns, end_ns, deleted, counts)
                # ``WHERE 1`` is what lets an upsert follow an INSERT…SELECT in
                # SQLite; the conflict clause keeps the newest revision seen.
                db.execute(
                    "INSERT INTO reset_tombstones(device, epoch, bucket, event_id,"
                    " revision, reset_id) SELECT device, epoch, bucket, event_id,"
                    " revision, ? FROM events" + (where or " WHERE 1")
                    + " ON CONFLICT(device, epoch, bucket, event_id) DO UPDATE SET"
                    " revision=MAX(reset_tombstones.revision, excluded.revision),"
                    " reset_id=excluded.reset_id", (reset_id, *args))
                db.execute("DELETE FROM changes" + where, args)
                db.execute("DELETE FROM events" + where, args)
        # A reset changed what every cached tombstone set means.
        self._tomb_generation = -1
        return {"reset_id": reset_id, "deleted": deleted, "buckets": counts,
                "bucket": bucket, "start_ns": start_ns, "end_ns": end_ns,
                "created_ns": created_ns, "actor": actor, "reason": reason}

    def _insert_reset(self, db, created_ns: int, actor: str, reason: str,
                      bucket: str | None, start_ns: int | None, end_ns: int | None,
                      deleted: int, counts: dict) -> int:
        cursor = db.execute(
            "INSERT INTO resets(created_ns, actor, reason, bucket, start_ns, end_ns,"
            " events_deleted, counts) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (created_ns, actor, reason, bucket, start_ns, end_ns, deleted,
             canonical(counts)))
        return int(cursor.lastrowid)

    def resets(self, limit: int = 50) -> list[dict]:
        """The audit trail, newest first; ``counts`` is the per-bucket JSON."""
        with self.connect(strict=False) as db:
            rows = db.execute(
                "SELECT * FROM resets ORDER BY reset_id DESC LIMIT ?", (int(limit),))
            return [dict(row) for row in rows]

    def reset(self, reset_id: int) -> dict | None:
        with self.connect(strict=False) as db:
            row = db.execute("SELECT * FROM resets WHERE reset_id=?",
                             (int(reset_id),)).fetchone()
            return dict(row) if row else None

    def reset_keys(self, reset_id: int, chunk: int = 1000):
        """Yield the keys one reset tombstoned, a chunk at a time.

        A whole-ledger reset can be millions of keys; a caller that has to delete
        the same rows from a projection should never need them all in memory.
        """
        with self.connect(strict=False) as db:
            yield from read_reset_keys(db, reset_id, chunk)

    def tombstone(self, device: str, epoch: str, bucket: str,
                  event_id: str) -> int | None:
        """The revision a key was reset at, or ``None`` if it was never reset."""
        with self.connect(strict=False) as db:
            row = db.execute(
                "SELECT revision FROM reset_tombstones WHERE device=? AND epoch=?"
                " AND bucket=? AND event_id=?",
                (device, epoch, bucket, event_id)).fetchone()
            return int(row[0]) if row else None

    def snapshot(self) -> list[dict]:
        with self.connect() as db:
            return [dict(row) for row in db.execute("SELECT * FROM events ORDER BY device, epoch, bucket, event_id")]

    def changes_after(self, seq: int, limit: int,
                      *, priority: int | None = None) -> list[dict]:
        """Feed rows after ``seq``, optionally of one traffic class only.

        Without ``priority`` the feed is read in sequence order (every class);
        with it, each class has its own monotone cursor, which is what lets the
        projector serve realtime changes while a history import fills the feed.
        """
        sql = "SELECT * FROM changes WHERE seq > ?"
        args: list = [seq]
        if priority is not None:
            sql += " AND priority = ?"
            args.append(int(priority))
        sql += " ORDER BY seq LIMIT ?"
        args.append(limit)
        with self.connect() as db:
            return [dict(row) for row in db.execute(sql, args)]

    # -- r4.7: device settings (latest value wins) -------------------------
    def accept_settings(self, device: str, settings: dict) -> dict:
        """Store the newest snapshot per key. Identical content is not re-counted.

        No revisions and no history: a settings value has no ordering, and the
        target is meant to be rebuilt from whatever the newest snapshot says.
        """
        stamp = time.time_ns()
        stored = 0
        with self.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            for key, value in settings.items():
                payload = canonical(value)
                digest = hashlib.sha256(payload.encode("utf-8")).hexdigest()
                row = db.execute(
                    "SELECT digest FROM device_settings WHERE device=? AND key=?",
                    (device, key)).fetchone()
                if row is not None and row["digest"] == digest:
                    continue
                db.execute(
                    "INSERT INTO device_settings(device, key, digest, payload, updated_ns)"
                    " VALUES (?, ?, ?, ?, ?)"
                    " ON CONFLICT(device, key) DO UPDATE SET digest=excluded.digest,"
                    " payload=excluded.payload, updated_ns=excluded.updated_ns",
                    (device, key, digest, payload, stamp))
                stored += 1
        return {"settings": len(settings), "settings_stored": stored}

    def device_settings(self, device: str | None = None) -> list[dict]:
        """Newest snapshot per (device, key); the projector's input."""
        with self.connect(strict=False) as db:
            if device is None:
                rows = db.execute(
                    "SELECT * FROM device_settings ORDER BY device, key")
            else:
                rows = db.execute(
                    "SELECT * FROM device_settings WHERE device=? ORDER BY key", (device,))
            return [dict(row) for row in rows]

    def latest_seq(self) -> int:
        with self.connect() as db:
            row = db.execute("SELECT COALESCE(MAX(seq), 0) AS seq FROM changes").fetchone()
            return int(row["seq"])

    def fetch(self, device: str, epoch: str, bucket: str, event_id: str) -> dict | None:
        with self.connect() as db:
            row = db.execute(
                "SELECT * FROM events WHERE device=? AND epoch=? AND bucket=? AND event_id=?",
                (device, epoch, bucket, event_id),
            ).fetchone()
            return dict(row) if row else None

    def fetch_many(self, keys) -> dict[tuple[str, str, str, str], dict]:
        """Fetch several desired-state rows in one connection.

        ``ingest`` reads up to a page of changes per pass; one connection per row
        was the other half of the slow path. Ids are chunked so the statement
        stays inside SQLite's bound-parameter limit.
        """
        wanted: dict[tuple[str, str, str], list[str]] = {}
        for device, epoch, bucket, event_id in keys:
            wanted.setdefault((device, epoch, bucket), []).append(event_id)
        found: dict[tuple[str, str, str, str], dict] = {}
        with self.connect() as db:
            for (device, epoch, bucket), ids in wanted.items():
                for offset in range(0, len(ids), 400):
                    chunk = ids[offset:offset + 400]
                    placeholders = ",".join("?" * len(chunk))
                    rows = db.execute(
                        "SELECT * FROM events WHERE device=? AND epoch=? AND bucket=?"
                        f" AND event_id IN ({placeholders})",
                        (device, epoch, bucket, *chunk),
                    )
                    for row in rows:
                        found[(device, epoch, bucket, row["event_id"])] = dict(row)
        return found

    def bucket_metadata(self, device: str, epoch: str, bucket: str) -> dict | None:
        with self.connect() as db:
            row = db.execute(
                "SELECT metadata FROM buckets WHERE device=? AND epoch=? AND bucket=?",
                (device, epoch, bucket),
            ).fetchone()
            return json.loads(row["metadata"]) if row else None

    def prune_changes(self, before_seq: int, *, priority: int | None = None) -> int:
        """Drop change-feed rows a projection consumer has already read.

        With ``priority`` only that class is pruned, up to its own cursor: the
        other class may legitimately sit behind a different, lower sequence.
        """
        sql = "DELETE FROM changes WHERE seq <= ?"
        args: list = [before_seq]
        if priority is not None:
            sql += " AND priority = ?"
            args.append(int(priority))
        with self.connect() as db:
            cursor = db.execute(sql, args)
        return cursor.rowcount

    # -- r5.0 S3: the sole consumer prunes its own feed ---------------------
    def prune_feed(self, consumer: str, through_seq: int, *, keep: int = 0) -> dict:
        """Delete feed rows this consumer has already applied, atomically.

        ``through_seq`` is a committed cursor, so every row at or below it has
        been read. The watermark row is written in the *same* SQLite transaction
        as the delete: after a crash, a gap in the feed is either provably ours
        (recorded here) or someone else's, and the projection treats those two
        very differently (see :func:`read_feed_gap`).

        ``keep`` is the troubleshooting floor: that many recent sequences stay,
        so an operator can still see the feed around a live cursor, and so a
        resumed cursor never lands before the oldest surviving row.
        """
        if not isinstance(consumer, str) or not consumer:
            raise ValueError("consumer must be a non-empty name")
        if isinstance(through_seq, bool) or not isinstance(through_seq, int):
            raise ValueError("through_seq must be an integer")
        keep = max(0, int(keep))
        limit = max(0, int(through_seq) - keep)
        if limit <= 0:
            return {"consumer": consumer, "kept_from": limit, "deleted": 0,
                    "through_seq": limit}
        with self.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            # Delete the prefix at or below ``limit`` and record that we did, in
            # one transaction: a crash cannot leave rows gone with no owner.
            cursor = db.execute("DELETE FROM changes WHERE seq <= ?", (limit,))
            deleted = max(0, int(cursor.rowcount or 0))
            db.execute(
                "INSERT INTO feed_prunes(consumer, through_seq, updated_ns)"
                " VALUES (?, ?, ?)"
                " ON CONFLICT(consumer) DO UPDATE SET"
                " through_seq=MAX(feed_prunes.through_seq, excluded.through_seq),"
                " updated_ns=excluded.updated_ns",
                (consumer, limit, time.time_ns()))
        return {"consumer": consumer, "kept_from": limit, "deleted": deleted,
                "through_seq": limit}

    def feed_pruned_through(self, consumer: str) -> int:
        with self.connect(strict=False) as db:
            return read_feed_pruned(db, consumer)

    def feed_gap(self, cursor_seq: int, consumer: str) -> dict:
        """Gap arithmetic for a cursor, readable without writing."""
        with self.connect(strict=False) as db:
            return read_feed_gap(db, cursor_seq, consumer)

    def checkpoint(self, mode: str = "TRUNCATE") -> dict:
        return checkpoint_database(self.path, mode)

    def backup(self, destination: str | Path) -> dict:
        return backup_database(self.path, destination)

    def stats(self) -> dict:
        with self.connect() as db:
            return {
                "events": db.execute("SELECT COUNT(*) AS n FROM events").fetchone()["n"],
                "buckets": db.execute("SELECT COUNT(*) AS n FROM buckets").fetchone()["n"],
                "changes": db.execute("SELECT COUNT(*) AS n FROM changes").fetchone()["n"],
            }
