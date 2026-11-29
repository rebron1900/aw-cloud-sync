"""DuckDB latest projection of the receiver ledger (r5.0, stage S1).

The ledger (:mod:`aw_cloud_sync.ledger`) is the only truth for what a device
acknowledged: ``events`` keeps one *latest* row per
``(device, epoch, bucket, event_id)`` with ``revision``, ``payload`` and
``digest``. It is not a revision journal, so a projection of it can only ever be
the latest state — and that is what this store is. Two consequences are
deliberate and must not be papered over:

* **There is no revision history to rebuild.** ``events`` is overwritten in
  place and the change feed (``changes``) carries no payload, so a revision the
  ledger has already advanced past cannot be recovered from it by any reader,
  this one included. Reported by :meth:`DuckStore.rebuild_from_ledger` as
  ``"revisions_available": "latest only"``.
* **The change feed is prunable.** ``changes`` rows are deleted by whoever
  consumes them, so the incremental path (:meth:`DuckStore.sync_from_ledger`)
  can find the feed reset under its cursor. It reports ``feed_reset`` instead of
  silently skipping rows; a full rebuild is then the answer.

Storage model
-------------

One DuckDB file, three tables:

``cloud_events``
    The latest projection. Primary key ``(device, epoch, bucket, event_id)``; an
    upsert overwrites only when the incoming ``revision`` is strictly greater
    (``ON CONFLICT ... DO UPDATE ... WHERE excluded.revision >
    cloud_events.revision``), so replays, out-of-order pages and a resumed
    rebuild all converge instead of regressing. ``start_ns``/``end_ns`` are the
    AW bounds derived from the payload, ``data`` is the payload's ``data``
    object as canonical JSON, and ``payload``/``digest`` are kept verbatim so a
    later writer can reproduce the ledger's bytes without re-deriving them.
    ``priority`` keeps the smallest value seen across revisions, like the
    ledger's own row.
``cloud_buckets``
    Bucket metadata per ``(device, epoch, bucket)``. Metadata is immutable for a
    key, mirroring the ledger: a change is a rotated epoch, not an update, and
    is refused.
``ingest_state``
    Small key/value book holding the feed cursor and the rebuild cursor, each
    written in the same transaction as the rows it describes.

Concurrency
-----------

Exactly one writer thread owns the write connection. Callers submit rows and the
thread coalesces whatever is queued into one micro-batch (bounded by
``batch_rows`` and by ``linger_ms``) and commits it in one transaction. A caller
that blocks for its own receipt does not spend the linger window: it gains
nothing from a batch that has not arrived, so it folds in only what is already
queued. ``linger_ms`` is therefore what a streaming producer (``wait=False``)
uses to coalesce, not a tail added to every synchronous page. Readers get their
own cursor through :meth:`DuckStore.reader`, so a read never waits behind a
batch and a batch never waits behind a read.

Write shapes
------------

A page is committed by trying the cheap shape first and only falling back when
the page really touches a stored key. The first shape appends the page through
the DuckDB appender inside the same transaction: a page of new keys — the steady
state of a live device — cannot conflict and cannot advance a revision, so the
primary key itself is the test, and the appender costs about a quarter of a
``INSERT … SELECT`` over bound arrays. If any key already exists DuckDB raises
the primary-key constraint at the append, the transaction rolls back untouched
and the guarded shape runs: the page is staged joined to the stored row, refused
if it reuses a revision with different contents, and then upserted with the
revision guard. Both shapes return the same receipt and commit the same durable
transaction; a page is never half written.

The appender buffers rows until it is flushed, and that buffer is not covered by
``COMMIT`` on its own, so the writer flushes it *inside* the transaction before
committing: a receipt only exists once the rows survive a hard kill. The
appender is owned by the writer thread, which is why only that thread appends;
a page written from another thread (nothing does today) goes through
``INSERT … SELECT`` and detects a stored key the same way, from the constraint.

Crash safety
------------

DuckDB's write-ahead log already makes a committed transaction durable. On top
of it the store guarantees what a cursor needs:

* the feed cursor and the rebuild cursor commit *with* their rows, so a crash
  can never move a cursor past data that was not stored;
* :meth:`DuckStore.checkpoint` folds the WAL into the file on demand, and the
  writer does it once the WAL passes ``checkpoint_bytes``. A ``.duckdb`` file
  copied without its ``.duckdb.wal`` is only complete after a checkpoint, so use
  :func:`copy_store`, which checkpoints first.

Ledger write-back
-----------------

Rebuilding is useless at 5.7M rows if every rebuild also re-queues the rows for
the AW projector, so :func:`advance_applied` moves ``events.applied_revision``
forward for exactly the rows this store durably committed. It is guarded by
``AND revision = ?``: a row whose revision moved while the page was in flight
keeps its old ``applied_revision`` and is picked up next time instead of being
acknowledged for contents nobody stored. It is never called before the DuckDB
commit, and never by :meth:`DuckStore.sync_from_ledger`, where the newest
revisions are precisely the ones that have not been projected yet.
"""
from __future__ import annotations

from collections import deque
from contextlib import contextmanager
from dataclasses import dataclass
import hashlib
import json
import math
import os
from pathlib import Path
import queue
import re
import sqlite3
import threading
import time
from typing import Any, Callable, Iterable, Iterator, Sequence

import duckdb

from .ledger import (Ledger, check_reset_scope, feed_tail, read_feed_gap,
                     read_reset_count, read_reset_keys, read_resets_after)

SCHEMA_VERSION = 1
MEMORY_LIMIT = "2GB"
THREADS = 2
DEFAULT_BATCH_ROWS = 2_000
DEFAULT_LINGER_MS = 25
DEFAULT_CHECKPOINT_BYTES = 256 * 1024 * 1024
DEFAULT_CHECKPOINT_BATCHES = 256
#: How many committed pages may pass before ``rows_applied``/``batches_applied``
#: are written again. The counters are progress, not a cursor: they may lag, and
#: they are always exact after :meth:`DuckStore.flush`, a checkpoint or a close.
#: Each write is a second durable commit, so the default trades a staler progress
#: number for fewer fsyncs on the ingest path.
DEFAULT_COUNTER_BATCHES = 32
#: The public read surface is a UI/verification API, not an export: a window read
#: is capped so that one call cannot page the whole table into memory.
MAX_READ_ROWS = 50_000
#: The name this projection prunes the change feed under. One consumer, one
#: watermark: a gap in the feed is either provably ours or someone else's.
FEED_CONSUMER = "r5"
#: Sequences kept below the cursor when pruning, so an operator can still see the
#: feed around a live cursor (and a resumed cursor never lands before the oldest
#: surviving row).
DEFAULT_FEED_KEEP = 1_000
NS = 1_000_000_000
BUSY_TIMEOUT_MS = 30_000

KEY_COLUMNS = ("device", "epoch", "bucket", "event_id")
EVENT_COLUMNS = (
    "device", "epoch", "bucket", "event_id", "revision",
    "start_ns", "end_ns", "payload", "digest", "data", "data_digest",
    "priority", "updated_ns",
)
BUCKET_COLUMNS = ("device", "epoch", "bucket", "metadata", "digest", "updated_ns")
#: The only keys allowed in ``ingest_state``: a small book, not a scratch space.
STATE_KEYS = ("schema_version", "source_seq", "rebuild_cursor", "rebuild_source",
              "rebuild_completed_ns", "rows_applied", "batches_applied",
              # r5.0 S2: where the truth lives, and how far resets have been
              # applied to this projection (the catch-up cursor).
              "ledger_path", "reset_cursor",
              # r5.0 S3: a feed hole this projection skipped. It is durable on
              # purpose — once the cursor is past the hole the next process could
              # no longer see it, and a projection that quietly claims to be
              # complete is the failure this key exists to prevent.
              "feed_gap_from", "feed_gap_to", "feed_gap_rows",
              "feed_gap_because")

EVENTS_SQL = """
    CREATE TABLE IF NOT EXISTS cloud_events (
        device TEXT NOT NULL, epoch TEXT NOT NULL,
        bucket TEXT NOT NULL, event_id TEXT NOT NULL,
        revision BIGINT NOT NULL CHECK (revision > 0),
        start_ns BIGINT NOT NULL,
        end_ns BIGINT NOT NULL,
        payload TEXT NOT NULL,
        digest TEXT NOT NULL,
        data TEXT NOT NULL,
        data_digest TEXT NOT NULL,
        priority BIGINT NOT NULL DEFAULT 0,
        updated_ns BIGINT NOT NULL,
        PRIMARY KEY (device, epoch, bucket, event_id)
    );
"""

BUCKETS_SQL = """
    CREATE TABLE IF NOT EXISTS cloud_buckets (
        device TEXT NOT NULL, epoch TEXT NOT NULL, bucket TEXT NOT NULL,
        metadata TEXT NOT NULL,
        digest TEXT NOT NULL,
        updated_ns BIGINT NOT NULL,
        PRIMARY KEY (device, epoch, bucket)
    );
"""

STATE_SQL = """
    CREATE TABLE IF NOT EXISTS ingest_state (
        key TEXT PRIMARY KEY,
        value TEXT NOT NULL
    );
"""

INDEX_SQL = """
    CREATE INDEX IF NOT EXISTS cloud_events_window
        ON cloud_events(device, epoch, bucket, start_ns, end_ns);
    CREATE INDEX IF NOT EXISTS cloud_events_revision
        ON cloud_events(device, epoch, bucket, revision);
"""

STAGING_EVENTS = "_stg_events"
STAGING_BUCKETS = "_stg_buckets"

#: Created once per connection and emptied per batch: a ``CREATE OR REPLACE``
#: inside every batch pays a catalog write on the hot path for no benefit.
#: Only the key, the incoming revision/digest and the stored pair are staged —
#: the payload goes straight from the bound arrays into ``cloud_events``, so it
#: is not copied through a temporary table as well.
_STAGING_EVENTS_SQL = f"""
    CREATE TEMP TABLE IF NOT EXISTS {STAGING_EVENTS} (
        device TEXT, epoch TEXT, bucket TEXT, event_id TEXT,
        revision BIGINT, digest TEXT,
        old_revision BIGINT, old_digest TEXT
    );
"""

_STAGING_BUCKETS_SQL = f"""
    CREATE TEMP TABLE IF NOT EXISTS {STAGING_BUCKETS} (
        device TEXT, epoch TEXT, bucket TEXT,
        metadata TEXT, digest TEXT, updated_ns BIGINT
    );
"""

EVENT_TYPES = ("TEXT", "TEXT", "TEXT", "TEXT", "BIGINT", "BIGINT", "BIGINT",
               "TEXT", "TEXT", "TEXT", "TEXT", "BIGINT", "BIGINT")
BUCKET_TYPES = ("TEXT", "TEXT", "TEXT", "TEXT", "TEXT", "BIGINT")

KEY_COLUMN_TYPES = ("TEXT", "TEXT", "TEXT", "TEXT", "BIGINT", "TEXT")
#: Key plus the incoming revision/digest: what the preflight needs, nothing else.
STAGED_COLUMNS = ("device", "epoch", "bucket", "event_id", "revision", "digest")

#: The page is bound once; one row per column, planned once.
_EVENT_SOURCE_SQL = ("SELECT " + ", ".join(
    f"unnest(?::{kind}[]) AS {column}"
    for column, kind in zip(EVENT_COLUMNS, EVENT_TYPES)))

_UPSERT_EVENTS_SQL = f"""
    INSERT INTO cloud_events ({', '.join(EVENT_COLUMNS)})
    SELECT {', '.join(EVENT_COLUMNS)} FROM ({_EVENT_SOURCE_SQL})
    ON CONFLICT (device, epoch, bucket, event_id) DO UPDATE SET
        revision = excluded.revision,
        start_ns = excluded.start_ns,
        end_ns = excluded.end_ns,
        payload = excluded.payload,
        digest = excluded.digest,
        data = excluded.data,
        data_digest = excluded.data_digest,
        priority = LEAST(cloud_events.priority, excluded.priority),
        updated_ns = excluded.updated_ns
    WHERE excluded.revision > cloud_events.revision
"""

#: Append used when the writer thread cannot use the appender (another thread
#: owns the write connection for this page). A stored key raises DuckDB's
#: primary-key constraint here exactly as it does at an appender append, so the
#: shape decision is the same.
_INSERT_EVENTS_SQL = f"""
    INSERT INTO cloud_events ({', '.join(EVENT_COLUMNS)})
    SELECT {', '.join(EVENT_COLUMNS)} FROM ({_EVENT_SOURCE_SQL})
"""

#: The page is loaded already joined to the stored row, so conflicts, new keys
#: and advanced revisions are one aggregate over 200 staging rows.
#: ``count(*) FILTER`` over a join was measured 15x slower in DuckDB 2.0.1
#: (26 ms vs 1.7 ms at 60 k rows), so the join happens in the load instead.
_CHECK_EVENTS_SQL = f"""
    SELECT
      count(*) FILTER (WHERE old_revision IS NOT NULL
                         AND revision = old_revision AND digest <> old_digest),
      count(*) FILTER (WHERE old_revision IS NULL),
      count(*) FILTER (WHERE old_revision IS NOT NULL AND revision > old_revision)
    FROM {STAGING_EVENTS}
"""

#: Staging load: the key page joined to the stored row in one statement, so
#: conflicts, new keys and advanced revisions become one aggregate over it.
#: ``count(*) FILTER`` over a join was measured 15x slower in DuckDB 2.0.1
#: (26 ms vs 1.7 ms at 60 k rows), so the join happens here instead.
_LOAD_EVENTS_SQL = f"""
    INSERT INTO {STAGING_EVENTS} (device, epoch, bucket, event_id, revision, digest,
                                  old_revision, old_digest)
    SELECT s.device, s.epoch, s.bucket, s.event_id, s.revision, s.digest,
           c.revision, c.digest
    FROM (SELECT {', '.join(f'unnest(?::{kind}[]) AS {column}'
                             for column, kind in zip(STAGED_COLUMNS, KEY_COLUMN_TYPES))}) s
    LEFT JOIN cloud_events c
      ON c.device = s.device AND c.epoch = s.epoch
     AND c.bucket = s.bucket AND c.event_id = s.event_id
"""

_LOAD_BUCKETS_SQL = f"""
    INSERT INTO {STAGING_BUCKETS} ({', '.join(BUCKET_COLUMNS)})
    SELECT {', '.join(f'unnest(?::{kind}[]) AS {column}'
                      for column, kind in zip(BUCKET_COLUMNS, BUCKET_TYPES))}
"""

_UPSERT_BUCKETS_SQL = f"""
    INSERT INTO cloud_buckets (device, epoch, bucket, metadata, digest, updated_ns)
    SELECT device, epoch, bucket, metadata, digest, updated_ns FROM {STAGING_BUCKETS}
    ON CONFLICT (device, epoch, bucket) DO UPDATE SET
        metadata = excluded.metadata,
        digest = excluded.digest,
        updated_ns = excluded.updated_ns
    WHERE cloud_buckets.digest <> excluded.digest
"""

_CONFLICT_BUCKETS_SQL = f"""
    SELECT count(*) FROM {STAGING_BUCKETS} s JOIN cloud_buckets c
      ON c.device = s.device AND c.epoch = s.epoch AND c.bucket = s.bucket
    WHERE s.digest <> c.digest
"""

#: DuckDB raises this for a re-inserted primary key; the message is what
#: separates it from a CHECK/NOT NULL violation, which is a caller bug.
_DUPLICATE_KEY_MARKER = "Duplicate key"


class _DuplicateKeys(Exception):
    """The page touched a stored key: roll back and take the guarded shape."""


def _delete_event_keys(cur, keys) -> int:
    """Delete exact event keys from the projection; stays inside SQLite's bound-
    parameter habits by chunking per (device, epoch, bucket) group."""
    groups: dict[tuple[str, str, str], list[str]] = {}
    for device, epoch, bucket, event_id in keys:
        groups.setdefault((device, epoch, bucket), []).append(event_id)
    removed = 0
    for (device, epoch, bucket), ids in groups.items():
        for offset in range(0, len(ids), 400):
            chunk = ids[offset:offset + 400]
            holders = ",".join("?" for _ in chunk)
            cursor = cur.execute(
                "DELETE FROM cloud_events WHERE device=? AND epoch=? AND bucket=?"
                f" AND event_id IN ({holders})", [device, epoch, bucket, *chunk])
            removed += max(0, int(getattr(cursor, "rowcount", 0) or 0))
    return removed


_TIMESTAMP = re.compile(
    r"(\d{4})-(\d{2})-(\d{2})[Tt ](\d{2}):(\d{2}):(\d{2})"
    r"(?:\.(\d{1,9}))?(Z|z|[+-]\d{2}:?\d{2})\Z"
)


# --------------------------------------------------------------------------
# errors
# --------------------------------------------------------------------------

class DuckStoreError(RuntimeError):
    """Anything this store refuses to do, with the reason in the message."""


class RevisionConflict(DuckStoreError, ValueError):
    """A revision was reused for different contents under one event key.

    The ledger refuses this at ACK time (:class:`aw_cloud_sync.ledger.Conflict`),
    so seeing it here means a damaged source or two sources sharing a key. The
    whole batch is rolled back: a store never keeps half of a contradictory page.
    """


class MetadataConflict(DuckStoreError, ValueError):
    """Bucket metadata changed for a key that is supposed to be immutable."""


class BadEvent(DuckStoreError, ValueError):
    """A payload that cannot be expressed as AW bounds."""


class SourceUnavailable(DuckStoreError):
    """The ledger could not be opened for reading."""


@dataclass(frozen=True)
class ResetScope:
    """What a reset covers: a bucket or everything, and an optional window.

    The window has the read API's overlap meaning (``end_ns > start_ns`` at both
    edges), so a reset and ``/events`` never disagree about what "in the window"
    means. ``None`` for all three is the whole store, which a caller may only ask
    for with ``confirm="ALL"``.
    """

    bucket: str | None = None
    start_ns: int | None = None
    end_ns: int | None = None
    reason: str = ""


# --------------------------------------------------------------------------
# read-argument guards
# --------------------------------------------------------------------------

def _read_text(value, name: str) -> str:
    """A read key must be the text the writer stored, not something it coerces to."""
    if not isinstance(value, str) or not value:
        raise DuckStoreError(f"{name} must be a non-empty string")
    return value


def _read_window(start_ns, end_ns) -> tuple[int, int]:
    """Nanosecond bounds as integers; a reversed or non-numeric window is a bug."""
    values = []
    for value, name in ((start_ns, "start_ns"), (end_ns, "end_ns")):
        if isinstance(value, bool) or not isinstance(value, int):
            raise DuckStoreError(f"{name} must be an integer nanosecond timestamp")
        values.append(int(value))
    return values[0], values[1]


def _read_limit(limit) -> int:
    """``-1`` or a positive row cap; anything above the cap is clamped, not refused."""
    if isinstance(limit, bool) or not isinstance(limit, int) or limit < -1:
        raise DuckStoreError("limit must be -1 or a non-negative integer")
    if limit == -1 or limit > MAX_READ_ROWS:
        return MAX_READ_ROWS
    return int(limit)


def _scope_shape(scope) -> tuple[str | None, int | None, int | None]:
    """Shape of a read-only preview: a bucket or a window, but no confirm/reason.

    A preview is the one call that may look at a whole-store wipe before anyone
    has decided to do it, so it checks the parts that could raise later (types,
    window order) and leaves the authorisation rule to :func:`ledger.check_reset_scope`.
    """
    bucket = getattr(scope, "bucket", None)
    start_ns = getattr(scope, "start_ns", None)
    end_ns = getattr(scope, "end_ns", None)
    if bucket is not None and (not isinstance(bucket, str) or not bucket):
        raise DuckStoreError("bucket must be a non-empty string or None")
    for value, name in ((start_ns, "start_ns"), (end_ns, "end_ns")):
        if value is not None and (isinstance(value, bool) or not isinstance(value, int)):
            raise DuckStoreError(f"{name} must be an integer nanosecond timestamp or None")
    if start_ns is not None and end_ns is not None and end_ns < start_ns:
        raise DuckStoreError("end_ns must not be before start_ns")
    return bucket, start_ns, end_ns


# --------------------------------------------------------------------------
# canonical JSON and wire helpers (equivalent to ledger/projection)
# --------------------------------------------------------------------------

def canonical(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True,
                      separators=(",", ":"), allow_nan=False)


_MONTH_DAYS = (31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31)


def _days_from_civil(year: int, month: int, day: int) -> int:
    """Days since 1970-01-01 in the proleptic Gregorian calendar.

    The same arithmetic :class:`datetime` does, without building an object or
    going through a float: this runs once per event on the ingest path.
    """
    year -= month <= 2
    era = (year if year >= 0 else year - 399) // 400
    year_of_era = year - era * 400
    day_of_year = (153 * (month + (-3 if month > 2 else 9)) + 2) // 5 + day - 1
    day_of_era = (year_of_era * 365 + year_of_era // 4 - year_of_era // 100
                  + day_of_year)
    return era * 146097 + day_of_era - 719468


def timestamp_ns(text: str) -> int:
    """Parse RFC3339 into integer nanoseconds without float rounding."""
    match = _TIMESTAMP.match(text)
    if not match:
        raise BadEvent("timestamp outside the supported RFC3339 subset")
    year, month, day, hour, minute, second = (int(match.group(i)) for i in range(1, 7))
    fraction = (match.group(7) or "").ljust(9, "0")
    zone = match.group(8)
    leap = month == 2 and (year % 4 == 0 and (year % 100 != 0 or year % 400 == 0))
    if (year < 1 or not 1 <= month <= 12
            or not 1 <= day <= _MONTH_DAYS[month - 1] + (1 if leap else 0)
            or hour > 23 or minute > 59 or second > 59):
        raise BadEvent("timestamp is not a valid instant")
    seconds = (_days_from_civil(year, month, day) * 86400
               + hour * 3600 + minute * 60 + second)
    if zone not in ("Z", "z"):
        sign = 1 if zone[0] == "+" else -1
        body = zone[1:].replace(":", "")
        hours, minutes = int(body[:2]), int(body[2:])
        if hours > 23 or minutes > 59:
            raise BadEvent("invalid UTC offset")
        seconds -= sign * (hours * 3600 + minutes * 60)
    return seconds * NS + int(fraction)


def duration_ns(value) -> int:
    """Mirror ``seconds_to_nanos`` from aw-models (round half away from zero)."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise BadEvent("duration is not a number")
    seconds = float(value)
    if not math.isfinite(seconds) or seconds < 0:
        raise BadEvent("duration is negative or not finite")
    nano = math.floor(seconds * NS + 0.5)
    if nano > 2**63 - 1:
        raise BadEvent("duration exceeds signed 64-bit nanoseconds")
    return nano


def event_bounds(payload: str) -> tuple[int, int]:
    """Return ``(start_ns, end_ns)`` for a ledger payload, as AW will store it."""
    try:
        event = json.loads(payload)
        start = timestamp_ns(event["timestamp"])
        end = start + duration_ns(event["duration"])
    except (ValueError, KeyError, TypeError):
        raise BadEvent("stored payload is not a valid event") from None
    if not -(2**63) <= end <= 2**63 - 1:
        raise BadEvent("event end exceeds the AW 1677-2262 range")
    return start, end


def data_digest(data) -> str:
    return hashlib.sha256(canonical(data).encode("utf-8")).hexdigest()


# --------------------------------------------------------------------------
# rows
# --------------------------------------------------------------------------

def _required_text(row: dict, name: str) -> str:
    value = row.get(name)
    if not isinstance(value, str) or not value:
        raise DuckStoreError(f"row is missing a non-empty {name}")
    return value


def normalise_event(row: dict, *, updated_ns: int | None = None) -> tuple:
    """One ledger ``events`` row (or an equivalent dict) as a staging tuple.

    The payload arrives as the ledger stores it, canonical JSON text; a dict is
    accepted for callers without a ledger and canonicalised here, so ``payload``
    and ``digest`` mean the same thing on both paths.
    """
    device = _required_text(row, "device")
    epoch = _required_text(row, "epoch")
    bucket = _required_text(row, "bucket")
    raw_id = row.get("event_id") if row.get("event_id") is not None else row.get("id")
    event_id = "" if raw_id is None else str(raw_id)
    if not event_id:
        raise DuckStoreError("row is missing event_id")
    revision = row.get("revision")
    if isinstance(revision, bool) or not isinstance(revision, int) or revision <= 0:
        raise DuckStoreError("row revision must be a positive integer")
    raw = row.get("payload")
    if isinstance(raw, dict):
        payload = canonical(raw)
    elif isinstance(raw, str) and raw:
        payload = raw
    else:
        raise DuckStoreError("row is missing payload")
    try:
        event = json.loads(payload)
    except ValueError:
        raise BadEvent("payload is not JSON") from None
    if not isinstance(event, dict):
        raise BadEvent("payload is not a JSON object")
    # Bounds from the object already parsed: ``event_bounds`` would parse the
    # same text a second time for every row on the hottest path.
    try:
        start = timestamp_ns(event["timestamp"])
        end = start + duration_ns(event["duration"])
    except (KeyError, TypeError, ValueError):
        raise BadEvent("stored payload is not a valid event") from None
    if not -(2**63) <= end <= 2**63 - 1:
        raise BadEvent("event end exceeds the AW 1677-2262 range")
    data = canonical(event.get("data") or {})
    digest = row.get("digest")
    if not isinstance(digest, str) or not digest:
        digest = hashlib.sha256(payload.encode("utf-8")).hexdigest()
    priority = int(row.get("priority") or 0)
    return (device, epoch, bucket, event_id, int(revision), start, end, payload,
            digest, data, hashlib.sha256(data.encode("utf-8")).hexdigest(), priority,
            int(updated_ns if updated_ns is not None else time.time_ns()))


def normalise_bucket(row: dict, *, updated_ns: int | None = None) -> tuple:
    device = _required_text(row, "device")
    epoch = _required_text(row, "epoch")
    bucket = _required_text(row, "bucket")
    raw = row.get("metadata")
    if isinstance(raw, str):
        try:
            metadata = canonical(json.loads(raw))
        except ValueError:
            raise BadEvent("bucket metadata is not JSON") from None
    elif isinstance(raw, dict):
        metadata = canonical(raw)
    else:
        raise DuckStoreError("row is missing metadata")
    return (device, epoch, bucket, metadata,
            hashlib.sha256(metadata.encode("utf-8")).hexdigest(),
            int(updated_ns if updated_ns is not None else time.time_ns()))


def _dedupe_events(rows: Iterable[tuple]) -> list[tuple]:
    """One row per key, keeping the highest revision.

    DuckDB applies only the first matching ``ON CONFLICT`` target inside a single
    statement and silently drops the rest, so a duplicated key in one batch would
    otherwise keep the wrong revision. The same revision with a different digest
    is a conflict, exactly as the ledger decides it at ACK time.
    """
    kept: dict[tuple, tuple] = {}
    for row in rows:
        key = row[:4]
        previous = kept.get(key)
        if previous is None:
            kept[key] = row
            continue
        if row[4] == previous[4]:
            if row[8] != previous[8]:
                raise RevisionConflict(
                    f"revision {row[4]} reused with different contents for {key}")
            continue
        kept[key] = row if row[4] > previous[4] else previous
    return list(kept.values())


# --------------------------------------------------------------------------
# ledger: read-only source, guarded applied_revision write-back
# --------------------------------------------------------------------------

def open_ledger(path: str | Path, *, timeout_ms: int = BUSY_TIMEOUT_MS) -> sqlite3.Connection:
    """Open the ledger for reading without taking a writer lock.

    ``mode=ro`` is the honest way to read another component's truth. A ledger
    whose directory cannot host the ``-shm`` sidecar (a read-only copy) refuses
    that, so the fallback opens read-write and pins ``query_only``: either way
    this connection cannot write, which is the property that matters.
    """
    path = str(path)
    if not os.path.exists(path):
        raise SourceUnavailable(f"ledger not found: {path}")
    db = None
    try:
        db = sqlite3.connect(f"file:{path}?mode=ro", uri=True, timeout=timeout_ms / 1000)
        db.execute("SELECT 1 FROM sqlite_master LIMIT 1")
    except sqlite3.Error as ro_error:
        if db is not None:
            db.close()
        try:
            db = sqlite3.connect(path, timeout=timeout_ms / 1000)
            db.execute("SELECT 1 FROM sqlite_master LIMIT 1")
        except sqlite3.Error as rw_error:
            raise SourceUnavailable(
                f"cannot read ledger {path}: {ro_error}; {rw_error}") from None
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA query_only=ON")
    db.execute(f"PRAGMA busy_timeout={timeout_ms}")
    return db


def advance_applied(ledger_path: str | Path, keys: Iterable[Sequence],
                    *, timeout_ms: int = BUSY_TIMEOUT_MS) -> dict:
    """Move ``events.applied_revision`` forward for rows that are now durable.

    ``keys`` are ``(device, epoch, bucket, event_id, revision)`` tuples and
    ``revision`` is the revision the store actually committed. The guard is the
    point: ``AND revision = ?`` leaves a row that moved on between the read and
    this write alone (counted as ``skipped``) instead of marking it applied for
    contents nobody stored. ``applied_revision`` only moves forward, so a delayed
    page cannot undo a newer one. A caller that is not certain the store committed
    must not call this at all.

    Only the existing column is written, in one ``BEGIN IMMEDIATE`` transaction,
    with the ledger's own busy timeout. The schema is untouched.
    """
    wanted = [(str(k[0]), str(k[1]), str(k[2]), str(k[3]), int(k[4])) for k in keys]
    if not wanted:
        return {"candidates": 0, "advanced": 0, "skipped": 0}
    db = sqlite3.connect(str(ledger_path), timeout=timeout_ms / 1000)
    try:
        db.execute(f"PRAGMA busy_timeout={timeout_ms}")
        db.execute("BEGIN IMMEDIATE")
        cursor = db.executemany(
            """UPDATE events SET applied_revision = MAX(applied_revision, ?)
                WHERE device=? AND epoch=? AND bucket=? AND event_id=? AND revision=?""",
            [(revision, device, epoch, bucket, event_id, revision)
             for device, epoch, bucket, event_id, revision in wanted])
        advanced = int(cursor.rowcount if cursor.rowcount is not None else 0)
        db.execute("COMMIT")
    except BaseException:
        try:
            db.execute("ROLLBACK")
        except sqlite3.Error:
            pass
        raise
    finally:
        db.close()
    return {"candidates": len(wanted), "advanced": advanced,
            "skipped": len(wanted) - advanced}


def copy_store(store: "DuckStore", destination: str | Path) -> dict:
    """Checkpoint, then copy the ``.duckdb`` file: a copy with the WAL folded in."""
    store.checkpoint()
    source = store.db_path
    destination = str(destination)
    Path(destination).parent.mkdir(parents=True, exist_ok=True)
    handle = os.open(destination, os.O_CREAT | os.O_EXCL | os.O_RDWR, 0o600)
    os.close(handle)
    with open(source, "rb") as src, open(destination, "wb") as dst:
        while True:
            chunk = src.read(4 << 20)
            if not chunk:
                break
            dst.write(chunk)
    return {"source": source, "destination": destination,
            "bytes": os.path.getsize(destination)}


# --------------------------------------------------------------------------
# writer thread
# --------------------------------------------------------------------------

class _Job:
    """One unit of work for the writer, with its own completion handshake."""

    __slots__ = ("kind", "rows", "state", "result", "error", "done", "sync")

    def __init__(self, kind: str, rows: Any = None, state: dict | None = None,
                 *, sync: bool = False):
        self.kind = kind
        self.rows = rows
        self.state = state
        #: A caller is blocked on this job. It gains nothing from waiting for
        #: companions that have not arrived, so it never spends the linger.
        self.sync = sync
        self.result: dict | None = None
        self.error: BaseException | None = None
        self.done = threading.Event()


_BATCHED = ("events", "buckets")


class _Writer(threading.Thread):
    """One thread, one write connection, micro-batches coalesced from the queue."""

    def __init__(self, store: "DuckStore"):
        super().__init__(name="duckstore-writer", daemon=True)
        self._store = store
        self._queue: queue.Queue = queue.Queue()
        self._linger = max(0.0, store.linger_ms / 1000)
        self._pending: deque = deque()
        self._batches = 0
        self._rows = 0
        self._since_checkpoint = 0
        self._since_counters = 0
        self._written_counters = (0, 0)
        self.error: BaseException | None = None

    # -- submission ------------------------------------------------------
    def submit(self, job: _Job, *, wait: bool = True) -> _Job:
        self._queue.put(job)
        if wait:
            job.done.wait()
            if job.error is not None:
                raise job.error
        return job

    def stop(self) -> None:
        _STOP.done.clear()
        self._queue.put(_STOP)
        _STOP.done.wait(timeout=120)

    # -- loop ------------------------------------------------------------
    def run(self) -> None:
        while True:
            try:
                job = self._pending.popleft()
            except IndexError:
                job = self._queue.get()
            if job is _STOP:
                self._flush_counters()
                job.done.set()
                return
            try:
                group, deferred = self._coalesce(job)
                for item in reversed(deferred):
                    self._pending.appendleft(item)
                self._execute(group)
            except BaseException as exc:
                self.error = exc
                job.error = exc
                job.done.set()

    def _coalesce(self, job: _Job) -> tuple[list[_Job], list[_Job]]:
        """Collect same-kind queued jobs into one batch, up to ``batch_rows``.

        The linger window is spent only while the batch is still filling and only
        for the time that is left; a busy producer never pays it, and an idle one
        is not kept waiting longer than it promised. A job of another kind (a
        checkpoint, a state write) is deferred, never folded in.
        """
        group = [job]
        deferred: list[_Job] = []
        if job.kind not in _BATCHED:
            return group, deferred
        rows = len(job.rows or ())
        deadline = time.monotonic() + self._linger
        while rows < self._store.batch_rows:
            if job.sync:
                # The caller is waiting on this commit: fold in only what is
                # already queued, never idle for a batch that may not come.
                try:
                    item = self._queue.get_nowait()
                except queue.Empty:
                    break
            else:
                remaining = deadline - time.monotonic()
                try:
                    item = self._queue.get(timeout=remaining) if remaining > 0 \
                        else self._queue.get_nowait()
                except queue.Empty:
                    break
            if item is _STOP or item.kind != job.kind:
                deferred.append(item)
                break
            group.append(item)
            rows += len(item.rows or ())
        return group, deferred

    def _execute(self, group: list[_Job]) -> None:
        kind = group[0].kind
        store = self._store
        if kind == "events":
            rows = [row for job in group for row in (job.rows or ())]
            state = {"set": {}, "delete": []}
            for job in group:
                if job.state:
                    state["set"].update(job.state.get("set") or {})
                    state["delete"].extend(job.state.get("delete") or [])
            result = store._write_events(rows, state=state)
            self._batches += 1
            self._rows += len(rows)
            self._since_checkpoint += 1
            self._since_counters += 1
            for job in group:
                job.result = dict(result)
                job.done.set()
            # Housekeeping after the waiters are released: neither the progress
            # counters nor a CHECKPOINT are part of a caller's commit latency.
            self._after_commit()
        elif kind == "buckets":
            rows = [row for job in group for row in (job.rows or ())]
            result = store._write_buckets(rows)
            for job in group:
                job.result = dict(result)
                job.done.set()
        elif kind == "state":
            for job in group:
                store._apply_state(job.state or {})
                job.result = {"ok": True}
                job.done.set()
        elif kind == "checkpoint":
            self._flush_counters()
            result = store._checkpoint()
            self._since_checkpoint = 0
            for job in group:
                job.result = dict(result)
                job.done.set()
        elif kind == "reset":
            result = store._write_reset(group[0].state["reset_id"])
            for job in group:
                job.result = dict(result)
                job.done.set()
        elif kind == "flush":
            self._flush_counters()
            result = {"batches": self._batches, "rows": self._rows}
            for job in group:
                job.result = dict(result)
                job.done.set()
        else:  # pragma: no cover - the kinds above are the closed set
            for job in group:
                job.error = DuckStoreError(f"unknown job kind {kind!r}")
                job.done.set()

    def _after_commit(self) -> None:
        if self._since_counters >= self._store.counter_batches:
            self._flush_counters()
        self._maybe_checkpoint()

    def _flush_counters(self) -> None:
        """Write the progress counters if they moved, on the housekeeping path."""
        totals = (self._rows, self._batches)
        if totals == self._written_counters:
            return
        try:
            self._store._write_counters({"rows_applied": totals[0],
                                         "batches_applied": totals[1]})
        except DuckStoreError:
            # Progress, not a cursor: the next page tries again and the totals
            # are absolute, so a failure here cannot lose or double a count.
            return
        self._written_counters = totals
        self._since_counters = 0

    def _maybe_checkpoint(self) -> None:
        store = self._store
        wal = store.wal_bytes()
        due = (wal >= store.checkpoint_bytes) or (
            store.checkpoint_batches and self._since_checkpoint >= store.checkpoint_batches)
        if not due:
            return
        try:
            store._checkpoint()
            self._since_checkpoint = 0
        except DuckStoreError:
            # Housekeeping only: the WAL is already durable, and the next attempt
            # can succeed. It must not fail the batch the caller waits on.
            pass


_STOP = _Job("stop")


# --------------------------------------------------------------------------
# the store
# --------------------------------------------------------------------------

class DuckStore:
    """DuckDB latest projection: one writer thread, cheap reader cursors."""

    def __init__(self, path: str | Path, *, memory_limit: str = MEMORY_LIMIT,
                 threads: int = THREADS, batch_rows: int = DEFAULT_BATCH_ROWS,
                 linger_ms: int = DEFAULT_LINGER_MS,
                 checkpoint_bytes: int = DEFAULT_CHECKPOINT_BYTES,
                 checkpoint_batches: int = DEFAULT_CHECKPOINT_BATCHES,
                 counter_batches: int = DEFAULT_COUNTER_BATCHES,
                 ledger_path: str | Path | None = None,
                 checkpoint_on_close: bool = True):
        if batch_rows < 1:
            raise ValueError("batch_rows must be at least 1")
        if counter_batches < 1:
            raise ValueError("counter_batches must be at least 1")
        self.db_path = str(path)
        Path(self.db_path).parent.mkdir(parents=True, exist_ok=True)
        self.memory_limit = memory_limit
        self.threads = int(threads)
        self.batch_rows = int(batch_rows)
        self.linger_ms = int(linger_ms)
        self.checkpoint_bytes = int(checkpoint_bytes)
        self.checkpoint_batches = int(checkpoint_batches)
        self.counter_batches = int(counter_batches)
        self.checkpoint_on_close = bool(checkpoint_on_close)
        self._state_sql: dict[int, str] = {}
        self._appender = None
        self._closed = False
        #: Serialises the *source* side (a rebuild/sync pass) against a reset's
        #: ledger commit + projection purge. The writer thread never takes it, so
        #: a pass waiting on its own committed page cannot deadlock with a purge.
        self._source_lock = threading.RLock()
        self._db = duckdb.connect(self.db_path)
        try:
            self._db.execute(f"PRAGMA memory_limit='{memory_limit}'")
            self._db.execute(f"PRAGMA threads={self.threads}")
            # DuckDB's own 16 MiB WAL threshold checkpoints inside the COMMIT that
            # crosses it, so that one caller pays the fold. Our writer checkpoints
            # after releasing the waiter; aligning the threshold to ours keeps the
            # housekeeping on that path instead of inside a receipt.
            self._db.execute(
                f"PRAGMA wal_autocheckpoint='{int(self.checkpoint_bytes)}B'")
        except duckdb.Error:  # a build without those settings still stores
            pass
        self._db.execute(EVENTS_SQL + BUCKETS_SQL + STATE_SQL + INDEX_SQL)
        self._db.execute(_STAGING_EVENTS_SQL + _STAGING_BUCKETS_SQL)
        self._write_state_direct({"schema_version": SCHEMA_VERSION})
        # The progress counters are moved with one UPDATE on this row pair; seed
        # them once so that UPDATE always has a row to hit.
        self._write_state_direct({"rows_applied": 0, "batches_applied": 0})
        # The projection is rebuildable, the ledger is not: a reset needs to
        # write its tombstones there, so the path travels with the store.
        self._ledger_path = str(ledger_path) if ledger_path else None
        if self._ledger_path:
            self._write_state_direct({"ledger_path": self._ledger_path},
                                     overwrite=True)
        self._writer = _Writer(self)
        self._appender = self._open_appender()
        self._writer.start()
        self._resume_resets()

    def _open_appender(self):
        """The writer thread's appender, or ``None`` if this build has none.

        An appender belongs to the connection and is not safe to share between
        threads, so it is created once and only ever used by the writer thread.
        """
        try:
            return self._db.appender("cloud_events")
        except (AttributeError, duckdb.Error):  # pragma: no cover - exotic builds
            return None

    # -- lifecycle -------------------------------------------------------
    @property
    def closed(self) -> bool:
        return self._closed

    def __enter__(self) -> "DuckStore":
        return self

    def __exit__(self, *exc_info) -> None:
        self.close()

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        try:
            self._writer.stop()
            if self.checkpoint_on_close:
                try:
                    self._checkpoint()
                except DuckStoreError:
                    pass
        finally:
            self._db.close()

    def wal_bytes(self) -> int:
        try:
            return os.path.getsize(self.db_path + ".wal")
        except OSError:
            return 0

    def file_bytes(self) -> int:
        try:
            return os.path.getsize(self.db_path)
        except OSError:
            return 0

    # -- writing ---------------------------------------------------------
    def apply_events(self, rows: Iterable[dict], *, wait: bool = True,
                     state: dict | None = None) -> dict:
        """Upsert ledger-shaped event rows; the highest revision per key wins.

        ``wait=False`` queues the rows and returns ``{"queued": n}``: the mode a
        producer uses while streaming pages, with :meth:`flush` for the receipt.
        ``state`` is committed in the same transaction as the rows.
        """
        prepared = _dedupe_events(normalise_event(row) for row in rows)
        if not prepared:
            return {"rows": 0, "inserted": 0, "advanced": 0, "unchanged": 0, "queued": 0}
        return self._submit_events(prepared, wait=wait, state=state)

    def apply_buckets(self, rows: Iterable[dict], *, wait: bool = True) -> dict:
        prepared = [normalise_bucket(row) for row in rows]
        if not prepared:
            return {"buckets": 0}
        job = self._writer.submit(_Job("buckets", prepared, sync=wait), wait=False)
        if not wait:
            return {"queued": len(prepared)}
        job.done.wait()
        if job.error is not None:
            raise job.error
        return dict(job.result or {})

    def sync_buckets_from_ledger(self, ledger_path: str | Path) -> dict:
        """Copy bucket metadata the projection does not have yet.

        :meth:`sync_from_ledger` carries event rows only. A bucket whose metadata
        never lands here still shows up in ``/buckets`` while it has events, but a
        reset that empties it would make it vanish — and ``bucket_keys()`` could
        no longer prove it ever existed (r5.0 S2 relies on metadata surviving a
        reset). Metadata is immutable per key, so the ledger's ``buckets`` table
        is the whole answer; it is small, and it is read only when the counts
        disagree.
        """
        db = open_ledger(str(ledger_path))
        try:
            rows = [dict(row) for row in db.execute(
                "SELECT device, epoch, bucket, metadata FROM buckets")]
        finally:
            db.close()
        known = int(self.stats().get("buckets") or 0)
        if len(rows) <= known:
            return {"buckets": 0, "known": known, "source": len(rows)}
        written = self.apply_buckets(rows).get("buckets", 0)
        return {"buckets": written, "known": known, "source": len(rows)}

    def _submit_events(self, prepared: list[tuple], *, wait: bool,
                       state: dict | None = None) -> dict:
        for key in (state or {}).get("set", {}):
            if key not in STATE_KEYS:
                raise DuckStoreError(f"unknown ingest_state key {key!r}")
        for key in (state or {}).get("delete", []):
            if key not in STATE_KEYS:
                raise DuckStoreError(f"unknown ingest_state key {key!r}")
        job = self._writer.submit(_Job("events", prepared, state=state, sync=wait),
                                   wait=False)
        if not wait:
            return {"queued": len(prepared), "rows": len(prepared)}
        job.done.wait()
        if job.error is not None:
            raise job.error
        return dict(job.result or {})

    def flush(self) -> dict:
        """Wait for everything submitted so far to be committed."""
        return dict(self._writer.submit(_Job("flush")).result or {})

    def checkpoint(self) -> dict:
        """Fold the WAL into the file, serialised behind any batch in flight."""
        if self._closed:
            raise DuckStoreError("store is closed")
        return dict(self._writer.submit(_Job("checkpoint")).result or {})

    def set_state(self, *, set_values: dict | None = None,
                  delete_keys: Sequence[str] = ()) -> dict:
        """Write ``ingest_state`` entries through the writer thread."""
        job = _Job("state", state={"set": dict(set_values or {}),
                                   "delete": list(delete_keys)})
        return dict(self._writer.submit(job).result or {})

    # -- SQL the writer thread runs --------------------------------------
    @contextmanager
    def _transaction(self):
        self._db.execute("BEGIN TRANSACTION")
        try:
            yield self._db
            self._db.execute("COMMIT")
        except BaseException:
            try:
                self._db.execute("ROLLBACK")
            except duckdb.Error:
                pass
            raise

    def _write_events(self, rows: list[tuple], *, state: dict | None = None) -> dict:
        """Commit one page in a single transaction, after deciding its shape.

        The cheap shape is tried first: append every row through the appender and
        let the primary key refuse the page if any key is already stored. A page
        of new keys therefore costs one append, one flush and one commit, with no
        probe statement and no staging. Only a page that really touches a stored
        row pays for the guarded shape: roll back, stage the page joined to the
        stored row, refuse a reused revision, then upsert with the revision
        guard. Both shapes commit the same durable transaction.
        """
        if not rows:
            return {"rows": 0, "inserted": 0, "advanced": 0, "unchanged": 0}
        by_column = [[row[index] for row in rows]
                     for index in range(len(EVENT_COLUMNS))]
        try:
            inserted, advanced = self._append_page(rows, by_column, state=state)
        except _DuplicateKeys:
            inserted, advanced = self._upsert_page(by_column, state=state)
        return {"rows": len(rows), "inserted": inserted, "advanced": advanced,
                "unchanged": len(rows) - inserted - advanced}

    def _append_page(self, rows: list[tuple], by_column: list[list], *,
                     state: dict | None) -> tuple[int, int]:
        """All-new page: append, flush the appender, commit. A stored key refuses."""
        with self._transaction() as cur:
            try:
                self._append_rows(rows, by_column)
            except duckdb.Error as exc:
                # A stored key is refused by the primary key itself, at the
                # appender's flush or at the ``INSERT … SELECT``. Any other
                # constraint/type error is a caller bug and must surface.
                if _DUPLICATE_KEY_MARKER not in str(exc):
                    raise
                raise _DuplicateKeys() from None
            self._write_state_in_txn(cur, state)
        return len(rows), 0

    def _append_rows(self, rows: list[tuple], by_column: list[list]) -> None:
        """Append through the writer's appender, or ``INSERT … SELECT`` elsewhere.

        The appender buffers rows and only folds them into the transaction when
        flushed, and that buffer is not covered by ``COMMIT`` alone, so the flush
        happens here, inside the transaction, before it commits.
        """
        appender = self._appender
        if appender is not None and threading.current_thread() is self._writer:
            try:
                appender.append_rows([list(row) for row in rows])
            except AttributeError:  # pragma: no cover - older duckdb builds
                for row in rows:
                    appender.append_row(*row)
            appender.flush()
            return
        self._db.execute(_INSERT_EVENTS_SQL, by_column)

    def _upsert_page(self, by_column: list[list], *,
                     state: dict | None) -> tuple[int, int]:
        """Guarded page: the revision rules, for a page that touched a stored key."""
        with self._transaction() as cur:
            cur.execute(f"DELETE FROM {STAGING_EVENTS}")
            cur.execute(_LOAD_EVENTS_SQL,
                        [by_column[EVENT_COLUMNS.index(name)]
                         for name in STAGED_COLUMNS])
            conflicts, inserted, advanced = (
                int(value) for value in cur.execute(_CHECK_EVENTS_SQL).fetchone())
            if conflicts:
                raise RevisionConflict(
                    f"{conflicts} event(s) reuse a revision with different contents")
            cur.execute(_UPSERT_EVENTS_SQL, by_column)
            self._write_state_in_txn(cur, state)
        return inserted, advanced

    def _write_state_in_txn(self, cur, state: dict | None) -> None:
        """The producer's bookkeeping commits with the rows it describes."""
        if not state:
            return
        self._update_state(cur, state.get("set") or {})
        for key in state.get("delete") or ():
            cur.execute("DELETE FROM ingest_state WHERE key=?", [key])

    def _write_counters(self, values: dict) -> None:
        """Move the progress counters in their own transaction.

        They are housekeeping, not a cursor: they are written by the writer after
        a batch's waiters are released, so their commit never sits in a caller's
        page latency, and they may lag a few pages behind (see
        ``counter_batches``). They are always exact after :meth:`flush`.
        """
        with self._transaction() as cur:
            self._update_counters(cur, values)

    # -- reset: delete desired state, and keep it deleted ------------------
    def attach_ledger(self, path: str | Path) -> None:
        """Remember where the truth lives.

        A reset has to write tombstones into the ledger (the projection is
        rebuildable, the ledger is not), so the store needs the path. It is
        persisted in ``ingest_state`` and comes back on the next open.
        """
        if self._closed:
            raise DuckStoreError("store is closed")
        if not os.path.exists(str(path)):
            raise SourceUnavailable(f"ledger not found: {path}")
        self.set_state(set_values={"ledger_path": str(path)})
        self._ledger_path = str(path)

    def _ledger_for_reset(self) -> str:
        path = self._ledger_path or self.state().get("ledger_path")
        if not path:
            raise DuckStoreError(
                "this projection has no ledger attached: pass ledger_path=... or "
                "rebuild/sync it once; a reset must tombstone the ledger, not just "
                "this rebuildable projection")
        if not os.path.exists(str(path)):
            raise SourceUnavailable(f"ledger not found: {path}")
        self._ledger_path = str(path)
        return self._ledger_path

    def _remember_ledger(self, ledger_path: str) -> None:
        """Adopt the ledger a rebuild/sync reads from, then catch up on resets.

        Persisted because a reset needs the path after a restart, and a rebuild
        is the moment the projection learns where its truth lives.
        """
        self._ledger_path = str(ledger_path)
        if self.state().get("ledger_path") != self._ledger_path:
            self.set_state(set_values={"ledger_path": self._ledger_path})
        self._resume_resets()

    def _resume_resets(self) -> None:
        """Apply resets that committed while this projection was away.

        ``reset_cursor`` is the highest reset this projection has removed rows
        for. A crash between the ledger commit and the delete leaves rows behind;
        the next open, reset, rebuild or sync catches them up from the tombstones
        (read-only: this never writes to the ledger).
        """
        path = self._ledger_path or self.state().get("ledger_path")
        if not path:
            return
        cursor = int(self.state().get("reset_cursor") or 0)
        try:
            db = open_ledger(path)
        except SourceUnavailable:
            return
        try:
            pending = read_resets_after(db, cursor)
        finally:
            db.close()
        if not pending:
            return
        self._ledger_path = str(path)
        for reset_id in pending:
            self._purge_reset(reset_id)

    def _purge_reset(self, reset_id: int) -> dict:
        """Delete one reset's keys from the projection, through the writer."""
        job = self._writer.submit(_Job("reset", state={"reset_id": int(reset_id)}))
        return dict(job.result or {})

    def _write_reset(self, reset_id: int) -> dict:
        """Projection half of a reset: one transaction, keys streamed from the ledger.

        A reset deletes the affected ``changes`` rows. The cursor is **not** moved
        back to the surviving ``MAX(seq)``: those deleted rows may sit above it
        (already applied — moving back would only re-read nothing) or below it
        (rows that must never be applied; a rebuild would skip them because the
        tombstones are in the ledger). The one case that needs a clamp is a cursor
        past every sequence ever assigned (a restored/replaced ledger), where the
        projection cannot be trusted to resume; the caller rebuilds on the next
        gap check instead.
        """
        path = self._ledger_for_reset()
        db = open_ledger(path)
        removed = 0
        try:
            tail = feed_tail(db)
            cursor = int(self.state().get("source_seq") or 0)
            with self._transaction() as cur:
                for chunk in read_reset_keys(db, reset_id):
                    removed += _delete_event_keys(cur, chunk)
                state = {"reset_cursor": str(int(reset_id))}
                if cursor > tail:
                    state["source_seq"] = str(tail)
                self._update_state(cur, state)
        finally:
            db.close()
        return {"reset_id": int(reset_id), "projection_removed": removed,
                "tail_seq": tail,
                "source_seq_clamped_to": tail if cursor > tail else None}

    def reset_scope(self, scope: ResetScope, *, actor: str = "",
                    dry_run: bool = False, confirm: str | None = None) -> dict:
        """Serialised entry point; see :meth:`_reset_scope`.

        ``dry_run`` touches nothing, so it does not need the lock.
        """
        if dry_run:
            return self._reset_scope(scope, actor=actor, dry_run=True, confirm=confirm)
        with self._source_lock:
            return self._reset_scope(scope, actor=actor, dry_run=False, confirm=confirm)

    def _reset_scope(self, scope: ResetScope, *, actor: str = "",
                     dry_run: bool = False, confirm: str | None = None) -> dict:
        """Delete a scope of events and make the deletion stick.

        The ledger transaction goes first: it removes the desired state, writes
        the audit row and one tombstone per key. Only then are the same keys
        deleted from this projection — through the writer, never on a second
        connection — so a rebuild, a replayed page or a restart cannot bring the
        rows back. ``dry_run`` reads both sides and writes nothing at all.
        """
        if not isinstance(scope, ResetScope):
            raise DuckStoreError("scope must be a ResetScope")
        bucket, start_ns, end_ns, reason, actor = check_reset_scope(
            bucket=scope.bucket, start_ns=scope.start_ns, end_ns=scope.end_ns,
            reason=scope.reason, actor=actor, confirm=confirm)
        if dry_run:
            preview = self.reader().reset_preview(scope)
            return {"deleted": preview["events"], "buckets": preview["buckets"],
                    "dry_run": True, "tombstone_id": None,
                    "projection_rows": preview["projection_rows"],
                    "scope": preview["scope"]}
        ledger = Ledger(self._ledger_for_reset())
        self._resume_resets()  # an older reset's delete may still be owed
        result = ledger.reset_scope(bucket=bucket, start_ns=start_ns, end_ns=end_ns,
                                    reason=reason, actor=actor, confirm=confirm)
        purged = self._purge_reset(result["reset_id"])
        return {"deleted": result["deleted"], "buckets": result["buckets"],
                "dry_run": False, "tombstone_id": result["reset_id"],
                "projection_removed": purged["projection_removed"],
                "scope": {"bucket": bucket, "start_ns": start_ns, "end_ns": end_ns}}


    def _write_buckets(self, rows: list[tuple]) -> dict:
        if not rows:
            return {"buckets": 0, "inserted": 0, "unchanged": 0}
        with self._transaction() as cur:
            cur.execute(f"DELETE FROM {STAGING_BUCKETS}")
            cur.execute(_LOAD_BUCKETS_SQL,
                        [[row[index] for row in rows]
                         for index in range(len(BUCKET_COLUMNS))])
            conflicts = int(cur.execute(_CONFLICT_BUCKETS_SQL).fetchone()[0])
            if conflicts:
                raise MetadataConflict(
                    "bucket metadata changed for an existing bucket; rotate the source epoch")
            before = int(cur.execute("SELECT count(*) FROM cloud_buckets").fetchone()[0])
            cur.execute(_UPSERT_BUCKETS_SQL)
            after = int(cur.execute("SELECT count(*) FROM cloud_buckets").fetchone()[0])
        return {"buckets": len(rows), "inserted": after - before,
                "unchanged": len(rows) - (after - before)}

    def _apply_state(self, state: dict) -> None:
        values = dict(state.get("set") or {})
        deletes = list(state.get("delete") or ())
        for key in list(values) + deletes:
            if key not in STATE_KEYS:
                raise DuckStoreError(f"unknown ingest_state key {key!r}")
        if not values and not deletes:
            return
        with self._transaction() as cur:
            self._update_state(cur, values)
            for key in deletes:
                cur.execute("DELETE FROM ingest_state WHERE key=?", [key])

    def _update_counters(self, cur, values: dict) -> None:
        """Move the two progress counters with one UPDATE.

        A 2-row ``INSERT … ON CONFLICT DO UPDATE`` into ``ingest_state`` costs
        ~3.5 ms of statement overhead, an ``UPDATE`` on the same rows ~0.9 ms.
        The rows are seeded in :meth:`__init__`; if anything removed one, the
        UPDATE misses it (``rowcount``), and this falls back to the generic
        upsert so the booking is never silently lost.
        """
        names = list(values)
        sql = self._state_sql.get(len(names))
        if sql is None:
            cases = " ".join("WHEN ? THEN ?" for _ in names)
            holders = ",".join("?" for _ in names)
            sql = (f"UPDATE ingest_state SET value = CASE key {cases} END"
                   f" WHERE key IN ({holders})")
            self._state_sql[len(names)] = sql
        cursor = cur.execute(sql, [item for name in names for item in (name, str(values[name]))]
                             + names)
        if cursor.rowcount != len(names):
            self._update_state(cur, values)

    def _update_state(self, cur, values: dict) -> None:
        if not values:
            return
        pairs = list(values.items())
        sql = self._state_sql.get(-len(pairs))
        if sql is None:
            sql = ("INSERT INTO ingest_state(key, value) VALUES "
                   + ",".join("(?,?)" for _ in pairs)
                   + " ON CONFLICT(key) DO UPDATE SET value=excluded.value")
            self._state_sql[-len(pairs)] = sql
        cur.execute(sql, [item for key_, value in pairs for item in (key_, str(value))])

    def _write_state_direct(self, values: dict, *, overwrite: bool = False) -> None:
        """Write state on the calling thread: only valid before the writer starts."""
        for key in values:
            if key not in STATE_KEYS:
                raise DuckStoreError(f"unknown ingest_state key {key!r}")
        sql = ("INSERT INTO ingest_state(key, value) VALUES (?, ?)"
               + (" ON CONFLICT(key) DO UPDATE SET value=excluded.value" if overwrite
                  else " ON CONFLICT(key) DO NOTHING"))
        self._db.executemany(sql, [(k, str(v)) for k, v in values.items()])

    def _checkpoint(self) -> dict:
        before = self.wal_bytes()
        started = time.monotonic()
        try:
            self._db.execute("CHECKPOINT")
        except duckdb.Error as exc:
            raise DuckStoreError(f"checkpoint failed: {exc}") from None
        return {"wal_before": before, "wal_after": self.wal_bytes(),
                "file_bytes": self.file_bytes(),
                "duration_ms": round((time.monotonic() - started) * 1000, 1)}

    # -- state and stats -------------------------------------------------
    def state(self) -> dict:
        with self._reader_cursor() as cur:
            return {row[0]: row[1] for row in cur.execute(
                "SELECT key, value FROM ingest_state").fetchall()}

    def stats(self) -> dict:
        with self._reader_cursor() as cur:
            events, buckets = cur.execute(
                "SELECT (SELECT count(*) FROM cloud_events),"
                " (SELECT count(*) FROM cloud_buckets)").fetchone()
            state = {row[0]: row[1] for row in cur.execute(
                "SELECT key, value FROM ingest_state").fetchall()}
            threads, limit = cur.execute(
                "SELECT current_setting('threads'), current_setting('memory_limit')"
            ).fetchone()
        return {"events": int(events), "buckets": int(buckets), "state": state,
                "threads": int(threads), "memory_limit": str(limit),
                "file_bytes": self.file_bytes(), "wal_bytes": self.wal_bytes(),
                "writer": {"batches": self._writer._batches,
                           "rows": self._writer._rows}}

    @contextmanager
    def _reader_cursor(self):
        cur = self._db.cursor()
        try:
            yield cur
        finally:
            cur.close()

    # -- public read surface (one short-lived reader per call) -----------
    def bucket_events(self, device: str, epoch: str, bucket: str,
                      start_ns: int, end_ns: int,
                      limit: int = -1) -> list[dict]:
        """Events of one bucket overlapping a window; see :meth:`DuckReader.bucket_events`."""
        with self.reader() as reader:
            return reader.bucket_events(device, epoch, bucket, start_ns, end_ns, limit)

    def top_app(self, start_ns: int, end_ns: int, n: int) -> list[dict]:
        """Top apps by duration in a window; see :meth:`DuckReader.top_app`."""
        with self.reader() as reader:
            return reader.top_app(start_ns, end_ns, n)

    def count_window(self, start_ns: int, end_ns: int,
                     bucket: str | None = None) -> int:
        """Events overlapping a window; see :meth:`DuckReader.count_window`."""
        with self.reader() as reader:
            return reader.count_window(start_ns, end_ns, bucket)

    def buckets(self) -> list[dict]:
        """Bucket list; see :meth:`DuckReader.buckets`."""
        with self.reader() as reader:
            return reader.buckets()

    def bucket_keys(self, bucket: str) -> list[tuple[str, str]]:
        """``(device, epoch)`` pairs of a bucket; see :meth:`DuckReader.bucket_keys`."""
        with self.reader() as reader:
            return reader.bucket_keys(bucket)

    def reset_preview(self, scope: ResetScope) -> dict:
        """What a reset would delete; see :meth:`DuckReader.reset_preview`."""
        with self.reader() as reader:
            return reader.reset_preview(scope)

    def reader(self) -> "DuckReader":
        """A reader with its own cursor: reads never queue behind the writer."""
        if self._closed:
            raise DuckStoreError("store is closed")
        return DuckReader(self)

    # -- source: full rebuild --------------------------------------------
    def rebuild_from_ledger(self, ledger_path: str | Path, **kwargs) -> dict:
        """Serialised entry point; see :meth:`_rebuild_from_ledger`."""
        with self._source_lock:
            return self._rebuild_from_ledger(ledger_path, **kwargs)

    def _rebuild_from_ledger(self, ledger_path: str | Path, *,
                            batch_rows: int = 1000,
                            advance: Callable[[str, list], dict] | bool | None = None,
                            resume: bool = True,
                            limit: int | None = None,
                            checkpoint_pages: int = 0,
                            progress: Callable[[dict], None] | None = None,
                            settle_passes: int = 2,
                            feed_keep: int = DEFAULT_FEED_KEEP,
                            checkpoint: bool = True,
                            verify: bool = True) -> dict:
        """Stream the ledger's latest rows into the store, page by page.

        Only ``events`` (latest) and ``buckets`` are read: the ledger kept no
        revision history, so that is the whole of what can be rebuilt. The scan
        is keyset-paginated over the primary key instead of one long read
        transaction, so a rebuild never pins a live ledger's WAL. It is therefore
        convergent rather than a snapshot: a row written during the rebuild is
        picked up by the next page, by a second rebuild, or by an incremental
        sync.

        ``advance`` runs **after** each page commits and receives the exact
        ``(device, epoch, bucket, event_id, revision)`` rows that were stored, so
        ``applied_revision`` never runs ahead of durable data. ``True`` means
        :func:`advance_applied`, ``None`` (default) skips it, a callable is used
        as-is.

        ``resume=True`` continues from the ``rebuild_cursor`` this store wrote
        with each committed page, which turns a killed rebuild into a restart
        instead of a redo.

        **Settling (r5.0 S3).** A keyset scan of ``events`` can miss a row whose
        key sorts behind the scan cursor while the scan runs, and its feed entry
        is exactly what a settling pass can still see. So the scan only writes a
        *safe lower bound* for ``source_seq`` (the feed tail captured before it
        started); the incremental cursor is then advanced by feed passes until
        ``settle_passes`` consecutive passes read nothing and the feed tail did not
        move. Only then does ``source_seq`` equal the tail at the end of the scan,
        which is what makes the next projection pass quiet instead of a gap.

        **A completed rebuild ends with a fold and a check (r5.0 S3.1).** Two
        things used to be left to ``close()`` and to trust:

        * the WAL. A DuckDB read-only connection, and anyone who copies the
          ``.duckdb`` file on its own, sees only the last checkpointed state —
          which after a 885-page rebuild is whatever the 768th-page housekeeping
          checkpoint left, i.e. a *complete* rebuild that looks truncated
          (153 600 of 176 949 rows, window bucket cut at its 6 026 301st id).
          So a rebuild that reached the end folds the WAL once (``checkpoint``).
        * the progress counters. ``rows_applied`` moves on the housekeeping path
          and lags by up to ``counter_batches`` pages; a caller that reads them
          right after a rebuild saw 172 800 of 176 949. So the rebuild ends with
          :meth:`flush`, which is documented to make them exact.

        ``verify`` then compares the projection's own ``count(*)`` with the rows
        the scan read (and with the ledger when it did not grow meanwhile) and
        raises :class:`DuckStoreError` when they disagree. ``complete=True`` must
        mean "every row the scan read is stored", not "the loop ended".
        """
        ledger_path = str(ledger_path)
        started = time.monotonic()
        self._remember_ledger(ledger_path)
        state = self.state()
        cursor: tuple | None = None
        if resume and state.get("rebuild_cursor"):
            if state.get("rebuild_source") not in (None, ledger_path):
                raise DuckStoreError(
                    "a rebuild from another ledger is in progress;"
                    " resume it or rebuild with resume=False")
            try:
                cursor = tuple(json.loads(state["rebuild_cursor"]))
            except (ValueError, TypeError):
                cursor = None
        policy = advance_applied if advance is True else (
            advance if callable(advance) else None)
        db = open_ledger(ledger_path)
        ledger_total = int(db.execute("SELECT count(*) FROM events").fetchone()[0])
        pages = events = bucket_rows = 0
        advance_totals = {"candidates": 0, "advanced": 0, "skipped": 0}
        finished = False
        starting_state = self.state()
        try:
            # Everything with a feed sequence up to this point belongs to rows the
            # scan below will read, so the incremental cursor can start here
            # instead of replaying 5.7M change rows for nothing. Rows acknowledged
            # during the scan stay in the feed and are picked up by a sync.
            #
            # ``feed_tail`` matters when the feed is empty (every change already
            # pruned): the next insert gets a sequence far above ``MAX(seq)``, and
            # a cursor left at 0 would read that as a pruned feed on the next pass
            # and rebuild 171k rows for one event. The tail captured *before* the
            # scan is the safe bound: rows assigned later stay in the feed.
            feed_head = max(
                int(db.execute(
                    "SELECT COALESCE(MAX(seq), 0) FROM changes").fetchone()[0]),
                feed_tail(db))
            if cursor is None:
                bucket_rows = self._rebuild_buckets(db, batch_rows=batch_rows)
                self.set_state(set_values={"rebuild_source": ledger_path},
                               delete_keys=("rebuild_cursor",))
            while limit is None or events < limit:
                rows = self._read_page(db, cursor, batch_rows)
                if not rows:
                    finished = True
                    break
                prepared = [normalise_event(row) for row in rows]
                page_cursor = [rows[-1]["device"], rows[-1]["epoch"],
                               rows[-1]["bucket"], rows[-1]["event_id"]]
                self._submit_events(
                    prepared, wait=True,
                    state={"set": {"rebuild_cursor": canonical(page_cursor)}})
                events += len(prepared)
                pages += 1
                cursor = tuple(page_cursor)
                if policy is not None:
                    receipt = policy(ledger_path, [
                        (row[0], row[1], row[2], row[3], row[4]) for row in prepared])
                    for key in advance_totals:
                        advance_totals[key] += int((receipt or {}).get(key) or 0)
                if checkpoint_pages and pages % checkpoint_pages == 0:
                    self.checkpoint()
                if progress is not None:
                    progress({"pages": pages, "events": events,
                              "last_key": page_cursor,
                              "elapsed_s": round(time.monotonic() - started, 2)})
        finally:
            db.close()
        settle = {"passes": 0, "settled": False, "tail_seq": None,
                  "applied": 0, "gap": None}
        fold: dict = {}
        counters: dict = {}
        verification: dict | None = None
        if finished:
            # A safe lower bound first: every row above it is still in the feed,
            # so a crash during settling cannot lose anything.
            self.set_state(
                set_values={"rebuild_completed_ns": time.time_ns(),
                            "source_seq": max(feed_head,
                                              int(starting_state.get("source_seq") or 0))},
                delete_keys=("rebuild_cursor", "rebuild_source",
                             # the scan covered every key, so any skipped hole is
                             # filled by these same pages.
                             "feed_gap_from", "feed_gap_to", "feed_gap_rows",
                             "feed_gap_because"))
            settle = self._settle(ledger_path, batch_rows=batch_rows,
                                 settle_passes=max(1, int(settle_passes)),
                                 feed_keep=feed_keep)
            # Fold the WAL into the main file, then make the counters exact: a
            # completed rebuild must look complete to a reader that can only see
            # ``.duckdb``, and to a caller that only reads ``rows_applied``.
            self.flush()
            if checkpoint:
                try:
                    fold = self.checkpoint()
                except DuckStoreError as exc:  # housekeeping cannot lose a row
                    fold = {"error": str(exc)}
            counters = self.state()
            counters = {key: counters.get(key) for key in
                        ("rows_applied", "batches_applied")}
            if verify and limit is None:
                verification = self._verify_rebuild(ledger_path, events, ledger_total)
        return {"source": "events(latest)", "ledger": ledger_path,
                "pages": pages, "events": events, "buckets": bucket_rows,
                "advance": advance_totals, "complete": finished,
                "feed_tail_at_scan_end": settle["tail_seq"],
                "settle": settle,
                "checkpoint": fold,
                "counters": counters,
                "verified": verification,
                "last_key": list(cursor) if cursor else None,
                "duration_s": round(time.monotonic() - started, 2),
                "revisions_available": "latest only"}

    def _verify_rebuild(self, ledger_path: str, rows_read: int,
                        ledger_at_start: int) -> dict:
        """The post-condition ``complete=True`` claims, checked in the database.

        ``rows_read`` is what the scan says it read; the projection's own
        ``count(*)`` is what is actually stored. When the ledger did not grow
        while the rebuild ran, the two must also equal the ledger's row count
        exactly; a live ledger may legitimately be ahead (rows written after the
        scan), in which case only "nothing read was dropped" can be asserted.
        """
        reader = self.reader()
        try:
            total = int(reader._query("SELECT count(*) FROM cloud_events")[0][0])
            per_bucket = {str(bucket): int(count) for bucket, count in reader._query(
                "SELECT bucket, count(*) FROM cloud_events GROUP BY 1 ORDER BY 1")}
        finally:
            reader.close()
        db = open_ledger(ledger_path)
        try:
            ledger_now = int(db.execute("SELECT count(*) FROM events").fetchone()[0])
        finally:
            db.close()
        result = {"rows_read": rows_read, "projection": total,
                  "ledger_at_start": ledger_at_start, "ledger_at_end": ledger_now,
                  "buckets": per_bucket}
        if total < rows_read:
            raise DuckStoreError(
                f"rebuild read {rows_read} rows but stored {total}: "
                f"{rows_read - total} row(s) were not committed")
        if ledger_now == ledger_at_start and total != ledger_now:
            raise DuckStoreError(
                f"rebuild completed with {total} rows in the projection but the "
                f"ledger holds {ledger_now} (ledger did not change during the "
                f"rebuild)")
        return result

    def _settle(self, ledger_path: str, *, batch_rows: int, settle_passes: int,
                feed_keep: int) -> dict:
        """Drain the feed until it is quiet, so the cursor lands on the real tail.

        Quiet means: the pass applied no rows *and* the highest sequence ever
        assigned did not move while it ran. Two quiet passes in a row are the
        condition, and each pass is cheap because the rebuild already wrote every
        row: a settling pass normally reads nothing.

        A gap that only a rebuild could fix ends the settling and is reported in
        ``gap`` — settling is not allowed to spin on another consumer's prunes.
        """
        db = open_ledger(ledger_path)
        try:
            quiet = 0
            applied = 0
            passes = 0
            tail_at_settle = None
            gap = None
            # Two quiet passes, plus a little room for a live feed that keeps
            # delivering while we drain it; never an unbounded loop.
            while quiet < settle_passes and passes < settle_passes + 4:
                before = feed_tail(db)
                result = self._sync_from_ledger(
                    ledger_path, batch_rows=batch_rows, max_pages=None,
                    advance=None, feed_keep=feed_keep, prune=True)
                passes += 1
                applied += int(result.get("pages") or 0)
                if result.get("feed_reset"):
                    gap = {key: result.get(key) for key in
                           ("reason", "action", "row_gap", "unexplained_gap",
                            "cursor_seq", "head_seq", "tail_seq")}
                    break
                after = feed_tail(db)
                tail_at_settle = int(result.get("cursor_seq") or 0)
                quiet = quiet + 1 if (not result.get("pages") and after == before) else 0
            return {"passes": passes, "settled": gap is None and quiet >= settle_passes,
                    "tail_seq": tail_at_settle, "applied": applied, "gap": gap}
        finally:
            db.close()

    def _rebuild_buckets(self, db: sqlite3.Connection, *, batch_rows: int) -> int:
        rows = [dict(row) for row in db.execute(
            "SELECT device, epoch, bucket, metadata FROM buckets"
            " ORDER BY device, epoch, bucket")]
        written = 0
        step = max(1, batch_rows)
        for offset in range(0, len(rows), step):
            written += self.apply_buckets(rows[offset:offset + step]).get("buckets", 0)
        return written

    def _read_page(self, db: sqlite3.Connection, cursor: tuple | None,
                   batch_rows: int) -> list[dict]:
        base = ("SELECT device, epoch, bucket, event_id, revision, payload,"
                " digest, priority FROM events")
        if cursor is None:
            sql = base + " ORDER BY device, epoch, bucket, event_id LIMIT ?"
            args: tuple = (batch_rows,)
        else:
            sql = base + (" WHERE (device, epoch, bucket, event_id) > (?,?,?,?)"
                          " ORDER BY device, epoch, bucket, event_id LIMIT ?")
            args = (*cursor, batch_rows)
        return [dict(row) for row in db.execute(sql, args)]

    # -- source: incremental ---------------------------------------------
    def sync_from_ledger(self, ledger_path: str | Path, **kwargs) -> dict:
        """Serialised entry point; see :meth:`_sync_from_ledger`."""
        with self._source_lock:
            return self._sync_from_ledger(ledger_path, **kwargs)

    def _sync_from_ledger(self, ledger_path: str | Path, *,
                         batch_rows: int = 1000,
                         max_pages: int | None = None,
                         advance: Callable[[str, list], dict] | bool | None = None,
                         progress: Callable[[dict], None] | None = None,
                         timings: list[dict] | None = None,
                         feed_keep: int = DEFAULT_FEED_KEEP,
                         prune: bool = True) -> dict:
        """Apply the ledger's change feed from the stored cursor.

        A feed row is only a pointer: the payload is read from ``events`` in the
        same page, so what lands here is the latest revision, not the one the feed
        happened to record. The cursor commits with the rows.

        After the last page commits, the rows at or below the cursor (minus
        ``feed_keep``) are pruned from the feed, in one ledger transaction that
        also records the watermark: this process is the feed's only consumer, so
        nobody else would ever delete them.

        A gap in the feed is reported, not silently skipped, and it is classified
        because the two cases need different answers. Either way the rows that do
        survive above the cursor are applied first: a gap is a hole in the past,
        not a reason to stop serving new data.

        * ``action="rebuild"`` — the cursor is past the tail (the ledger was
          replaced), there is a hole at the bottom of a live feed, or part of
          ``(cursor, tail]`` is missing and cannot be shown to be ours. A rebuild
          on the ledger's own rows fixes all three.
        * ``action="stalled"`` — the feed is empty *and* everything above the
          cursor was pruned by someone else. Rebuilding cannot converge while
          that writer keeps deleting (it would rebuild forever), so the rows that
          still exist are applied, the gap is reported, and the caller stops
          rebuilding. ``r5`` cannot be exact next to a second consumer; that is a
          switchover, not a retry.

        ``timings`` is an optional sink for one record per committed page
        (``events``, ``ms``, ``seq``, ``max_revision``, ``inserted``,
        ``advanced``). ``ms`` is the store's own apply latency: submit, coalesce,
        commit, waiter released — the number an operator reads as "apply p95".
        """
        ledger_path = str(ledger_path)
        started = time.monotonic()
        self._remember_ledger(ledger_path)
        policy = advance_applied if advance is True else (
            advance if callable(advance) else None)
        db = open_ledger(ledger_path)
        pages = events = missing = 0
        advance_totals = {"candidates": 0, "advanced": 0, "skipped": 0}
        cursor_seq = int(self.state().get("source_seq") or 0)
        pruned = None
        try:
            gap = read_feed_gap(db, cursor_seq, self._feed_consumer())
            lowest, head, tail = (gap["lowest_seq"], gap["head_seq"],
                                  gap["tail_seq"])
            reason = action = None
            if cursor_seq > tail:
                reason, action = "cursor-beyond-tail", "rebuild"
            elif head == 0 and cursor_seq < tail:
                # The feed is empty while a higher sequence number exists: every
                # row above our cursor was consumed and deleted. Ours are the
                # ones we pruned ourselves; anything else is another writer.
                if gap["unexplained_gap"] > 0:
                    reason, action = "foreign-prune", "stalled"
            elif lowest > cursor_seq + 1:
                reason, action = "hole", "rebuild"
            elif gap["unexplained_gap"] > 0 and head > 0:
                reason, action = "partial-hole", "rebuild"
            if reason is not None:
                # Durable before the skip: if this process dies here, the next one
                # still knows the projection is short of the ledger.
                self._record_feed_gap(gap, cursor_seq, reason=reason)
            while max_pages is None or pages < max_pages:
                rows = self._read_feed(db, cursor_seq, batch_rows)
                if not rows:
                    break
                prepared = []
                for row in rows:
                    if row["payload"] is None:
                        missing += 1
                        continue
                    prepared.append(normalise_event(row))
                cursor_seq = int(rows[-1]["seq"])
                page_started = time.monotonic()
                receipt = self._submit_events(
                    prepared, wait=True,
                    state={"set": {"source_seq": cursor_seq}})
                page_ms = (time.monotonic() - page_started) * 1000.0
                events += len(prepared)
                if timings is not None:
                    timings.append({
                        "events": len(prepared), "ms": round(page_ms, 3),
                        "seq": cursor_seq,
                        "max_revision": max((row[4] for row in prepared), default=0),
                        "inserted": int((receipt or {}).get("inserted") or 0),
                        "advanced": int((receipt or {}).get("advanced") or 0),
                        "queued": int((receipt or {}).get("queued") or 0),
                    })
                pages += 1
                if policy is not None and prepared:
                    receipt = policy(ledger_path, [
                        (row[0], row[1], row[2], row[3], row[4]) for row in prepared])
                    for key in advance_totals:
                        advance_totals[key] += int((receipt or {}).get(key) or 0)
                if progress is not None:
                    progress({"pages": pages, "events": events, "seq": cursor_seq,
                              "elapsed_s": round(time.monotonic() - started, 2)})
        finally:
            db.close()
        if prune and cursor_seq - max(0, int(feed_keep)) > gap["pruned_through"]:
            # Only after the cursor above is durable: a prune may never outrun the
            # rows it claims. A crash before this leaves rows behind, which is
            # harmless; a prune before the commit would have lost them.
            #
            # The condition is the point, not an optimisation: a rebuild leaves
            # the cursor at the tail with nothing left to read, so "only prune when
            # a page was applied" would keep the whole feed forever.
            pruned = self._prune_feed(ledger_path, cursor_seq, keep=feed_keep)
        return {"feed_reset": reason is not None,
                "reason": reason, "action": action,
                "lowest_seq": lowest, "head_seq": head, "tail_seq": tail,
                "cursor_seq": cursor_seq, "surviving_above": gap["surviving_above"],
                "row_gap": gap["row_gap"],
                "unexplained_gap": gap["unexplained_gap"],
                "pruned": pruned, "pages": pages, "events": events,
                "missing_source": missing, "advance": advance_totals,
                "duration_s": round(time.monotonic() - started, 2)}

    def _record_feed_gap(self, gap: dict, cursor_seq: int, *, reason: str) -> None:
        """Remember, durably, that a range of the feed was skipped.

        Only a rebuild makes the projection complete again, so the record also
        carries the range: an operator (or the next start) can decide to rebuild
        without re-deriving it from a feed that no longer holds those rows.
        """
        self.set_state(set_values={
            "feed_gap_from": str(int(cursor_seq) + 1),
            "feed_gap_to": str(int(gap["tail_seq"])),
            "feed_gap_rows": str(int(gap["unexplained_gap"])),
            "feed_gap_because": reason,
        })

    def feed_gap(self) -> dict | None:
        """The durable "this projection skipped rows" record, or None."""
        state = self.state()
        rows = int(state.get("feed_gap_rows") or 0)
        if rows <= 0:
            return None
        return {"reason": state.get("feed_gap_because") or "persisted-hole",
                "action": "rebuild",
                "cursor_seq": max(0, int(state.get("feed_gap_from") or 0) - 1),
                "head_seq": int(state.get("feed_gap_to") or 0),
                "tail_seq": int(state.get("feed_gap_to") or 0),
                "row_gap": rows, "unexplained_gap": rows,
                "persisted": True}

    def _prune_feed(self, ledger_path: str, through_seq: int, *, keep: int) -> dict | None:
        """Best-effort feed prune: it is housekeeping, never a reason to fail.

        The cursor is already durable, so a failure here costs disk, not
        correctness; the next pass prunes the same prefix again.
        """
        try:
            result = Ledger(ledger_path).prune_feed(
                self._feed_consumer(), int(through_seq), keep=max(0, int(keep)))
            return {"deleted": int(result.get("deleted") or 0),
                    "kept_from": int(result.get("kept_from") or 0)}
        except (sqlite3.Error, ValueError) as exc:
            return {"error": type(exc).__name__}

    def _feed_consumer(self) -> str:
        """The name this projection prunes the feed under."""
        return FEED_CONSUMER

    def _read_feed(self, db: sqlite3.Connection, cursor_seq: int,
                   batch_rows: int) -> list[dict]:
        return [dict(row) for row in db.execute(
            """SELECT c.seq AS seq, c.device AS device, c.epoch AS epoch,
                      c.bucket AS bucket, c.event_id AS event_id,
                      e.revision AS revision, e.payload AS payload,
                      e.digest AS digest, e.priority AS priority,
                      c.priority AS feed_priority
                 FROM changes c
                 LEFT JOIN events e
                   ON e.device = c.device AND e.epoch = c.epoch
                  AND e.bucket = c.bucket AND e.event_id = c.event_id
                WHERE c.seq > ? ORDER BY c.seq LIMIT ?""",
            (cursor_seq, batch_rows))]


# --------------------------------------------------------------------------
# reader
# --------------------------------------------------------------------------

class DuckReader:
    """Independent read cursor over a :class:`DuckStore`.

    Its own DuckDB cursor and its own lock, with no statement shared with the
    writer: a long scan does not delay a commit and a commit does not invalidate
    a scan. The methods here are verification helpers (point lookups, counts,
    fingerprints) rather than the S2 query API.
    """

    def __init__(self, store: DuckStore):
        self._store = store
        self._cur = store._db.cursor()
        self._lock = threading.Lock()
        self._closed = False

    def __enter__(self) -> "DuckReader":
        return self

    def __exit__(self, *exc_info) -> None:
        self.close()

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        try:
            self._cur.close()
        except duckdb.Error:  # pragma: no cover - close is best effort
            pass

    def _query(self, sql: str, args: Sequence = ()) -> list[tuple]:
        if self._closed:
            raise DuckStoreError("reader is closed")
        with self._lock:
            return self._cur.execute(sql, list(args)).fetchall()

    def latest(self, device: str, epoch: str, bucket: str,
               event_id: str) -> dict | None:
        rows = self._query(
            "SELECT " + ", ".join(EVENT_COLUMNS) + " FROM cloud_events"
            " WHERE device=? AND epoch=? AND bucket=? AND event_id=?",
            (device, epoch, bucket, event_id))
        return dict(zip(EVENT_COLUMNS, rows[0])) if rows else None

    def bucket(self, device: str, epoch: str, bucket: str) -> dict | None:
        rows = self._query(
            "SELECT " + ", ".join(BUCKET_COLUMNS) + " FROM cloud_buckets"
            " WHERE device=? AND epoch=? AND bucket=?", (device, epoch, bucket))
        return dict(zip(BUCKET_COLUMNS, rows[0])) if rows else None

    def counts(self) -> dict:
        events, buckets = self._query(
            "SELECT (SELECT count(*) FROM cloud_events),"
            " (SELECT count(*) FROM cloud_buckets)")[0]
        return {"events": int(events), "buckets": int(buckets)}

    def revisions(self, device: str, epoch: str, bucket: str) -> dict:
        """``{event_id: revision}`` for one bucket: a cheap convergence probe."""
        rows = self._query(
            "SELECT event_id, revision FROM cloud_events"
            " WHERE device=? AND epoch=? AND bucket=?", (device, epoch, bucket))
        return {row[0]: int(row[1]) for row in rows}

    def buckets(self) -> list[dict]:
        """Every bucket that has metadata or events, with its device and epoch.

        A bucket ID alone does not carry the device and epoch a write or a reset
        needs, which is why this exists: ``[{"id", "device", "epoch", ...meta}]``
        where ``...meta`` are the bucket's own fields (type, client, hostname).
        ``bucket``/``created_ns`` are the same facts under the names a bucketed
        listing already used, so one caller's shape change does not ripple.
        """
        rows = self._query(
            "SELECT bucket, device, epoch, metadata, updated_ns FROM cloud_buckets"
            " ORDER BY bucket, device, epoch")
        out: list[dict] = []
        for bucket, device, epoch, metadata, updated_ns in rows:
            item: dict = {"id": str(bucket), "bucket": str(bucket),
                          "device": str(device), "epoch": str(epoch),
                          "metadata": metadata, "updated_ns": int(updated_ns),
                          "created_ns": int(updated_ns), "events": None}
            try:
                meta = json.loads(metadata) if metadata else {}
            except ValueError:
                meta = {}
            if isinstance(meta, dict):
                for key, value in meta.items():
                    item.setdefault(key, value)
            out.append(item)
        if out:
            return out
        # A projection filled before bucket metadata existed (the 3M baseline is
        # one): derive the list from the events instead of claiming "no buckets".
        rows = self._query(
            "SELECT bucket, device, epoch, min(start_ns), count(*) FROM cloud_events"
            " GROUP BY bucket, device, epoch ORDER BY bucket, device, epoch")
        return [{"id": str(bucket), "bucket": str(bucket), "device": str(device),
                 "epoch": str(epoch), "metadata": None, "updated_ns": int(first),
                 "created_ns": int(first), "events": int(count)}
                for bucket, device, epoch, first, count in rows]

    def bucket_keys(self, bucket: str) -> list[tuple[str, str]]:
        """``(device, epoch)`` pairs that ever held this bucket.

        Both the metadata and the events are consulted: a bucket whose events a
        reset deleted still exists, and a store written before metadata did still
        has events.
        """
        bucket = _read_text(bucket, "bucket")
        rows = self._query(
            "SELECT device, epoch FROM cloud_events WHERE bucket=?"
            " UNION SELECT device, epoch FROM cloud_buckets WHERE bucket=?"
            " ORDER BY 1, 2", (bucket, bucket))
        return [(str(row[0]), str(row[1])) for row in rows]

    def reset_preview(self, scope: "ResetScope") -> dict:
        """What a reset would delete, read from both sides and written nowhere.

        The ledger count is the one a real reset reports (it is the truth); the
        projection count tells an operator whether the two already agree.
        """
        bucket, start_ns, end_ns = _scope_shape(scope)
        store = self._store
        path = store._ledger_path or store.state().get("ledger_path")
        events, counts = 0, {}
        if path and os.path.exists(str(path)):
            db = open_ledger(path)
            try:
                events, counts = read_reset_count(db, bucket, start_ns, end_ns)
            finally:
                db.close()
        sql = "SELECT count(*) FROM cloud_events"
        clauses, args = [], []
        if bucket is not None:
            clauses.append("bucket=?")
            args.append(bucket)
        if start_ns is not None:
            clauses.append("end_ns > ?")
            args.append(start_ns)
        if end_ns is not None:
            clauses.append("start_ns < ?")
            args.append(end_ns)
        if clauses:
            sql += " WHERE " + " AND ".join(clauses)
        projection_rows = int(self._query(sql, args)[0][0])
        return {"events": int(events), "buckets": counts,
                "projection_rows": projection_rows,
                "scope": {"bucket": bucket, "start_ns": start_ns, "end_ns": end_ns}}

    # -- public read surface ---------------------------------------------
    #
    # Three window reads, the shape a UI or a verification tool needs. They are
    # read-only, they never touch the writer, and they are capped so that one
    # call cannot pull a whole table into a process.

    def bucket_events(self, device: str, epoch: str, bucket: str,
                      start_ns: int, end_ns: int,
                      limit: int = -1) -> list[dict]:
        """Events of one bucket that overlap ``[start_ns, end_ns)``.

        Overlap, not containment: an event that starts before the window and
        ends inside it is in it. Ordered by ``start_ns`` then ``event_id``.
        ``limit=-1`` means every row in the window, capped at
        :data:`MAX_READ_ROWS`; a larger ``limit`` is clamped to that cap.
        """
        device, epoch, bucket = _read_text(device, "device"), _read_text(epoch, "epoch"), \
            _read_text(bucket, "bucket")
        start_ns, end_ns = _read_window(start_ns, end_ns)
        limit = _read_limit(limit)
        if end_ns <= start_ns or limit == 0:
            return []
        rows = self._query(
            "SELECT " + ", ".join(EVENT_COLUMNS) + " FROM cloud_events"
            " WHERE device=? AND epoch=? AND bucket=?"
            " AND end_ns > ? AND start_ns < ?"
            " ORDER BY start_ns, event_id LIMIT ?",
            (device, epoch, bucket, start_ns, end_ns, limit))
        return [dict(zip(EVENT_COLUMNS, row)) for row in rows]

    def top_app(self, start_ns: int, end_ns: int, n: int) -> list[dict]:
        """Top ``n`` apps by summed event duration inside the window.

        An event counts when it overlaps the window; its whole duration counts,
        not just the part inside it, so the numbers are comparable with the query
        the acceptance harness measures. The key is ``data.app``; an event that
        carries no app falls back to its bucket name.
        """
        start_ns, end_ns = _read_window(start_ns, end_ns)
        if isinstance(n, bool) or not isinstance(n, int) or n < 1:
            raise DuckStoreError("n must be a positive integer")
        if end_ns <= start_ns:
            return []
        rows = self._query(
            "SELECT coalesce(json_extract_string(data, '$.app'), bucket) AS app,"
            " sum(end_ns - start_ns) / 1e9 AS duration_s, count(*) AS events"
            " FROM cloud_events WHERE end_ns > ? AND start_ns < ?"
            " GROUP BY 1 ORDER BY duration_s DESC, app LIMIT ?",
            (start_ns, end_ns, min(int(n), MAX_READ_ROWS)))
        return [{"app": row[0], "duration_s": float(row[1] or 0.0),
                 "events": int(row[2])} for row in rows]

    def count_window(self, start_ns: int, end_ns: int,
                     bucket: str | None = None) -> int:
        """How many events overlap ``[start_ns, end_ns)``.

        ``bucket=None`` (the default) counts the whole projection; a bucket name
        narrows it to that bucket across every ``(device, epoch)`` that ever held
        it, which is the same scope :meth:`bucket_keys` describes. The keyword
        form ``count_window(bucket=..., start_ns=..., end_ns=...)`` is the r5.0
        S3 contract; the positional ``(start_ns, end_ns)`` form is what every
        existing caller already uses and is kept unchanged.
        """
        start_ns, end_ns = _read_window(start_ns, end_ns)
        if end_ns <= start_ns:
            return 0
        if bucket is None:
            return int(self._query(
                "SELECT count(*) FROM cloud_events WHERE end_ns > ? AND start_ns < ?",
                (start_ns, end_ns))[0][0])
        bucket = _read_text(bucket, "bucket")
        return int(self._query(
            "SELECT count(*) FROM cloud_events"
            " WHERE bucket=? AND end_ns > ? AND start_ns < ?",
            (bucket, start_ns, end_ns))[0][0])

    # -- r5.0 UI v1 additions (read-only, additive) ------------------------

    def event_bounds(self) -> tuple[int, int]:
        """``(min(start_ns), max(end_ns))`` over the projection, ``(0, 0)`` if empty."""
        row = self._query(
            "SELECT coalesce(min(start_ns), 0), coalesce(max(end_ns), 0)"
            " FROM cloud_events")[0]
        return int(row[0]), int(row[1])

    def bucket_summary(self) -> list[dict]:
        """Every bucket with its event count and its first/last instant.

        One aggregate over ``cloud_events`` plus the existing bucket listing, so
        a bucket that exists but currently has no events still appears (with
        zeros) instead of vanishing from the UI's settings page.
        """
        stats = {str(row[0]): (int(row[1]), int(row[2] or 0), int(row[3] or 0))
                 for row in self._query(
                     "SELECT bucket, count(*), min(start_ns), max(end_ns)"
                     " FROM cloud_events GROUP BY 1")}
        out: list[dict] = []
        for row in self.buckets():
            bucket = str(row.get("id") or "")
            if not bucket:
                continue
            events, first_ns, last_ns = stats.get(bucket, (0, 0, 0))
            item = dict(row)
            item.update({"id": bucket, "events": events,
                         "first_ns": first_ns, "last_ns": last_ns})
            out.append(item)
        return out

    def iter_bucket_events(self, device: str, epoch: str, bucket: str,
                           start_ns: int, end_ns: int,
                           page: int = 5_000) -> Iterator[dict]:
        """Stream one bucket's window in keyset pages, with no row cap.

        :meth:`bucket_events` clamps to :data:`MAX_READ_ROWS` because it is a UI
        read; AWQL has its own 200 000-event guard and must see the real rows, so
        it pages instead of silently truncating. Ordered by ``start_ns`` then
        ``event_id``, the same order the export uses.
        """
        device, epoch = _read_text(device, "device"), _read_text(epoch, "epoch")
        bucket = _read_text(bucket, "bucket")
        start_ns, end_ns = _read_window(start_ns, end_ns)
        if isinstance(page, bool) or not isinstance(page, int) or page < 1:
            raise DuckStoreError("page must be a positive integer")
        if end_ns <= start_ns:
            return
        cursor: tuple[int, str] | None = None
        while True:
            where = ["device=?", "epoch=?", "bucket=?",
                     "end_ns > ?", "start_ns < ?"]
            args: list = [device, epoch, bucket, start_ns, end_ns]
            if cursor is not None:
                where.append("(start_ns > ? OR (start_ns = ? AND event_id > ?))")
                args.extend([cursor[0], cursor[0], cursor[1]])
            args.append(page)
            rows = self._query(
                "SELECT " + ", ".join(EVENT_COLUMNS) + " FROM cloud_events"
                " WHERE " + " AND ".join(where) +
                " ORDER BY start_ns, event_id LIMIT ?", args)
            if not rows:
                return
            for row in rows:
                yield dict(zip(EVENT_COLUMNS, row))
            if len(rows) < page:
                return
            cursor = (int(rows[-1][EVENT_COLUMNS.index("start_ns")]),
                      str(rows[-1][EVENT_COLUMNS.index("event_id")]))

    def fingerprint(self) -> str:
        """Hash of ``(key, revision, digest)`` in key order.

        Two stores built by different paths (rebuild, sync, replay) must produce
        the same string; that is what "converged" means here, and it is cheap
        enough to assert in a test or a restart check.
        """
        if self._closed:
            raise DuckStoreError("reader is closed")
        digest = hashlib.sha256()
        with self._lock:
            rows = self._cur.execute(
                "SELECT device, epoch, bucket, event_id, revision, digest"
                " FROM cloud_events ORDER BY device, epoch, bucket, event_id")
            while True:
                chunk = rows.fetchmany(10_000)
                if not chunk:
                    break
                for row in chunk:
                    digest.update("\x1f".join(map(str, row)).encode("utf-8"))
                    digest.update(b"\n")
        return digest.hexdigest()

    def bucket_fingerprint(self) -> str:
        if self._closed:
            raise DuckStoreError("reader is closed")
        with self._lock:
            rows = self._cur.execute(
                "SELECT device, epoch, bucket, digest FROM cloud_buckets"
                " ORDER BY device, epoch, bucket").fetchall()
        digest = hashlib.sha256()
        for device, epoch, bucket, meta_digest in rows:
            digest.update(f"{device}\x1f{epoch}\x1f{bucket}\x1f{meta_digest}\n".encode())
        return digest.hexdigest()
