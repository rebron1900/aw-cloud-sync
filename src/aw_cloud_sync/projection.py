"""Project the durable ledger onto an unmodified ActivityWatch server.

AW semantics this module relies on, read from aw-server-rust at commit
6fd29025a63ae2a81e2d3ea84672463dff5215f8:

* ``aw-datastore/src/datastore.rs`` ``insert_events`` runs
  ``INSERT OR REPLACE INTO events(bucketrow, id, starttime, endtime, data)``
  with ``event.id`` verbatim, so a client-supplied id either creates that row
  (fresh id) or **replaces** an existing one (same id, possibly in another
  bucket, because ``events.id`` is a single global SQLite rowid space).
* ``aw-models/src/event.rs`` documents that same warning on ``Event::id``.
* ``aw-datastore/src/datastore.rs`` ``parse_event_row`` stores start/end as
  signed 64-bit nanoseconds and ``duration`` is ``endtime - starttime``;
  fractional seconds are rounded with ``f64::round`` (half away from zero).
* ``aw-server/src/endpoints/bucket.rs``: creating an existing bucket answers
  **304**; ``GET /buckets/<id>/events`` clips returned events to the query
  window; ``GET /buckets/<id>/events/<event_id>`` answers 404 when absent;
  ``/events/count`` returns a plain integer.
* An HTTP 200 from ``POST /events`` proves the datastore worker accepted the
  write, not that it is durable. The upload ACK never depends on this module,
  and this module never reports an event as applied without reading it back.

Consequences, all enforced here rather than assumed:

1. Cloud ids live in a reserved, self-allocated range far above any id AW
   assigns itself, and each id is pinned to one source event in SQLite before
   the first write. A retry therefore reuses the id and is idempotent.
2. A foreign row at that id would be destroyed by ``INSERT OR REPLACE``, so
   the row is read first and a mismatch blocks the bucket (fail closed).
3. Devices, source epochs and source buckets never share a cloud bucket.
4. A bucket AW no longer has answers 404 on every one of its routes. That is
   an absent bucket, not drift, and it is settled before any event is read;
   rebuilding it is allowed only from metadata the ledger recorded and only
   when every reserved id it needs is provably free in AW's whole id space.
"""
from __future__ import annotations

from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import heapq
import json
import math
import os
from pathlib import Path
import re
import sqlite3
import threading
import time

try:  # POSIX only; Windows uses msvcrt inside ProcessLock
    import fcntl
except ImportError:  # pragma: no cover - Windows
    fcntl = None
from urllib import error as urlerror
from urllib import parse as urlparse
from urllib import request as urlrequest

from .ledger import canonical, ensure_columns, ensure_journal_mode, ensure_schema
from .protocol import SETTINGS_ORDER, setting_problem

#: Traffic classes, mirroring ``client.PRIORITY_*`` and ``protocol``: 0 is the
#: live sender's work, 1 is the history importer's. The projection queue serves
#: 0 first, and (r4.6) the ledger change feed is consumed per class as well.
PRIORITY_REALTIME = 0
PRIORITY_HISTORY = 1

#: AW assigns event ids from SQLite's global rowid counter, starting at 1.
#: Everything at or above this base belongs to this projector.
RESERVED_BASE = 1 << 40
RESERVED_END = 1 << 62
CANDIDATE_SPAN = RESERVED_END - RESERVED_BASE
PROBE_LIMIT = 4096
#: Remembered write shapes per cloud id. A newer revision of the same event
#: replaces the row we wrote, so the previous shape has to stay recognisable as
#: ours; a bounded history is enough for that without unbounded growth.
WRITE_HISTORY = 32

NS = 1_000_000_000
MAX_RESPONSE = 64 * 1024 * 1024
RECONCILE_WINDOW_NS = 30 * 24 * 3600 * NS
MAX_FULL_SCAN = 20_000
#: r4.7.5: rows one AW read may carry in the segmented fallback. 5.74M rows sit
#: inside a single 9-day span in the real archive, so a time window alone bounds
#: nothing: a slice whose rows exceed this is bisected until every read (and so
#: every ledger slice) stays this size. A slice that cannot be cut any further,
#: or one where rows still open from earlier slices already fill it, is never
#: read at all: the bucket is reported unverified and blocked instead of the
#: archive being loaded in one response.
MAX_SEGMENT_ROWS = MAX_FULL_SCAN
#: r4.7.5: ids per SQL statement, so no ``IN`` list can outgrow SQLite's variable
#: limit now that a slice may hand over a whole read's worth of ids.
SEGMENT_SQL_BATCH = 500
#: Direct per-id lookups a single reconciliation pass will issue to prove a row
#: missing. Beyond this an empty bucket still proves it (AW's own row count),
#: anything else is left unverified and blocked rather than guessed.
MAX_RECONCILE_PROBES = 1_000
#: r4.7.5: rows one fallback pass keeps as repair candidates. Counts stay exact;
#: only the rows held for the write are capped, so a bucket that lost millions of
#: rows cannot be materialised in memory again (the 5.74M-row OOM of r4.7.4).
MAX_SEGMENT_PROBLEMS = MAX_RECONCILE_PROBES
#: Per-id lookups a single write may fall back to when the datastore's echo is
#: missing. Above this the batch is left as retry instead of stalling the queue.
VERIFY_LOOKUPS = 25
#: Cloud ids one bucket may have before the ownership map (one listing per pass)
#: is replaced by per-id lookups. The map is what makes a 100k-event import fast;
#: beyond this the memory is not worth it and the slow path is still correct.
IDMAP_LIMIT = 200_000
#: One projection pass writes until this many seconds have passed (kept under the
#: default 5 s sync interval) or this many events have been handed to AW.
DEFAULT_PASS_SECONDS = 4.0
DEFAULT_PASS_EVENTS = 20_000

_TIMESTAMP = re.compile(
    r"(\d{4})-(\d{2})-(\d{2})[Tt ](\d{2}):(\d{2}):(\d{2})"
    r"(?:\.(\d{1,9}))?(Z|z|[+-]\d{2}:?\d{2})\Z"
)


class ProjectionError(RuntimeError):
    """A failure that stops projection for one bucket or event."""


class Unprojectable(ProjectionError):
    """The source event cannot be represented exactly by the AW wire format."""


class AwError(RuntimeError):
    def __init__(self, message: str, *, retryable: bool, status: int | None = None):
        super().__init__(message)
        self.retryable = retryable
        self.status = status


class AwBucketMissing(AwError):
    """AW answered 404 on a bucket route: the bucket itself is gone.

    Deliberately a separate type. A datastore that lost its database answers
    this for every bucket, and only this answer may be read as "the bucket is
    absent". An unreachable or unauthorised AW raises a plain :class:`AwError`
    instead, so recovery can never be triggered by a network or auth failure.
    """

    def __init__(self, bucket: str):
        super().__init__("AW bucket is missing", retryable=False, status=404)
        self.bucket = bucket


# --------------------------------------------------------------------------
# wire-format helpers
# --------------------------------------------------------------------------

def timestamp_ns(text: str) -> int:
    """Parse RFC3339 into integer nanoseconds without float rounding."""
    match = _TIMESTAMP.match(text)
    if not match:
        raise Unprojectable("timestamp outside the supported RFC3339 subset")
    year, month, day, hour, minute, second = (int(match.group(i)) for i in range(1, 7))
    fraction = (match.group(7) or "").ljust(9, "0")
    zone = match.group(8)
    try:
        moment = datetime(year, month, day, hour, minute, second, tzinfo=timezone.utc)
    except ValueError:
        raise Unprojectable("timestamp is not a valid instant") from None
    seconds = int(moment.timestamp())
    if zone not in ("Z", "z"):
        sign = 1 if zone[0] == "+" else -1
        body = zone[1:].replace(":", "")
        hours, minutes = int(body[:2]), int(body[2:])
        if hours > 23 or minutes > 59:
            raise Unprojectable("invalid UTC offset")
        seconds -= sign * (hours * 3600 + minutes * 60)
    return seconds * NS + int(fraction)


def iso_from_ns(ns: int) -> str:
    seconds, fraction = divmod(ns, NS)
    moment = datetime.fromtimestamp(seconds, timezone.utc)
    text = moment.strftime("%Y-%m-%dT%H:%M:%S")
    if fraction:
        text += "." + f"{fraction:09d}".rstrip("0")
    return text + "Z"


def duration_ns(value) -> int:
    """Mirror ``seconds_to_nanos`` from aw-models (round half away from zero)."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise Unprojectable("duration is not a number")
    seconds = float(value)
    if not math.isfinite(seconds) or seconds < 0:
        raise Unprojectable("duration is negative or not finite")
    nano = math.floor(seconds * NS + 0.5)
    if nano > 2**63 - 1:
        raise Unprojectable("duration exceeds signed 64-bit nanoseconds")
    return nano


def event_bounds(payload: str) -> tuple[int, int]:
    """Return (start_ns, end_ns) for a ledger payload, as AW will store it."""
    try:
        event = json.loads(payload)
        start = timestamp_ns(event["timestamp"])
        end = start + duration_ns(event["duration"])
    except (ValueError, KeyError, TypeError):
        raise Unprojectable("stored payload is not a valid event") from None
    if not -(2**63) <= end <= 2**63 - 1:
        raise Unprojectable("event end exceeds the AW 1677-2262 range")
    return start, end


def duration_wire(nano: int):
    """Pick int seconds when exact, else the shortest float AW rounds back to."""
    if nano % NS == 0:
        return nano // NS
    seconds = nano / NS
    if duration_ns(seconds) != nano:
        raise Unprojectable("duration does not survive the AW f64 wire format")
    return seconds


def data_digest(data) -> str:
    encoded = json.dumps(data, ensure_ascii=False, sort_keys=True,
                         separators=(",", ":"), allow_nan=False)
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()


def cloud_bucket_name(device: str, epoch: str, bucket: str) -> str:
    """Deterministic, injective, URL-safe AW bucket id for one source bucket."""
    def clean(value: str) -> str:
        mapped = re.sub(r"[^A-Za-z0-9_.:-]", "_", value)[:96]
        return mapped.strip(".") or "_"

    triple = f"{device}\x1f{epoch}\x1f{bucket}".encode("utf-8")
    suffix = hashlib.sha256(triple).hexdigest()[:12]
    return f"acs.{clean(device)}.{clean(epoch)}.{clean(bucket)}~{suffix}"


# --------------------------------------------------------------------------
# AW HTTP client
# --------------------------------------------------------------------------

class _NoRedirect(urlrequest.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: D401
        raise AwError("AW answered with an unexpected redirect", retryable=False, status=code)


class AwClient:
    """Minimal, strict client for the read/write endpoints used for projection.

    One connection is kept open and reused: a fresh TCP connection per request
    was the largest single cost in the old per-event path (a write, then a
    read-back per event), and a keep-alive socket removes the handshake and the
    delayed-ACK stall from every one of them. Any protocol or socket error drops
    the connection, so the next call starts a clean one instead of cascading.
    """

    def __init__(self, base_url: str, token: str | None = None, timeout: float = 10.0,
                 ca_file: str | None = None, max_response: int = MAX_RESPONSE):
        parsed = urlparse.urlsplit(base_url)
        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            raise ValueError("AW URL must be an absolute http(s) URL")
        if parsed.query or parsed.fragment or parsed.username or parsed.password:
            raise ValueError("AW URL must not carry credentials, a query or a fragment")
        self.base_url = base_url.rstrip("/")
        self.token = token
        self.timeout = timeout
        self.max_response = max_response
        # r4.7.3: how many response bytes this client has read, so a reconcile
        # pass can report its real cost instead of an estimate.
        self.bytes_read = 0
        self._scheme = parsed.scheme
        self._host = parsed.hostname
        self._port = parsed.port
        self._prefix = parsed.path.rstrip("/")
        self._ssl = None
        if parsed.scheme == "https":
            self._ssl = __import__("ssl").create_default_context(cafile=ca_file)
        self._conn = None
        # Re-entrant: a failed request closes the connection from inside the lock.
        self._lock = __import__("threading").RLock()

    # -- transport ---------------------------------------------------------
    def close(self) -> None:
        with self._lock:
            if self._conn is not None:
                try:
                    self._conn.close()
                except Exception:
                    pass
                self._conn = None

    def _connection(self):
        if self._conn is None:
            import http.client
            if self._scheme == "https":
                self._conn = http.client.HTTPSConnection(
                    self._host, self._port, timeout=self.timeout, context=self._ssl)
            else:
                self._conn = http.client.HTTPConnection(
                    self._host, self._port, timeout=self.timeout)
        return self._conn

    def _request(self, method: str, path: str, body: bytes | None = None) -> tuple[int, bytes]:
        import http.client
        headers = {"Accept": "application/json"}
        if body is not None:
            headers["Content-Type"] = "application/json"
        if self.token:
            headers["Authorization"] = "Bearer " + self.token
        target = (self._prefix or "") + path
        with self._lock:
            conn = self._connection()
            try:
                conn.request(method, target, body=body, headers=headers)
                response = conn.getresponse()
                status = response.status
                data = self._read(response)
                # A response the server may not keep alive must not be reused.
                if response.will_close or status >= 400 and status not in (404, 304):
                    self.close()
            except http.client.HTTPException as exc:
                self.close()
                raise AwError(f"AW sent a malformed response ({type(exc).__name__})",
                              retryable=True) from None
            except AwError:
                self.close()
                raise
            except (OSError, ValueError) as exc:
                self.close()
                if isinstance(exc, ValueError):
                    raise AwError("AW request is malformed", retryable=False) from None
                raise AwError(f"AW is unreachable ({type(exc).__name__})", retryable=True) from None
        # Expected negative answers that callers interpret themselves:
        # 304 = bucket already exists, 404 = bucket/event absent.
        if status in (304, 404):
            return status, data
        if status in (301, 302, 303, 307, 308):
            raise AwError("AW answered with an unexpected redirect",
                          retryable=False, status=status)
        if status >= 400:
            retryable = status >= 500 or status in (408, 429)
            raise AwError(f"AW returned {status}", retryable=retryable, status=status)
        return status, data

    def _read(self, response) -> bytes:
        declared = response.getheader("Content-Length")
        if declared is not None:
            try:
                if int(declared) > self.max_response:
                    raise AwError("AW response is too large", retryable=False)
            except ValueError:
                raise AwError("AW sent an invalid Content-Length", retryable=False) from None
        data = response.read(self.max_response + 1)
        if len(data) > self.max_response:
            raise AwError("AW response is too large", retryable=False)
        self.bytes_read += len(data)
        return data

    def _json(self, method: str, path: str, body: bytes | None = None):
        status, raw = self._request(method, path, body)
        if not raw:
            return status, None
        try:
            return status, json.loads(raw, object_pairs_hook=_unique_object,
                                      parse_constant=_reject_constant)
        except (ValueError, UnicodeError):
            raise AwError("AW sent invalid JSON", retryable=False) from None

    # -- endpoints ---------------------------------------------------------
    @staticmethod
    def _bucket_path(bucket: str, suffix: str = "") -> str:
        return "/api/0/buckets/" + urlparse.quote(bucket, safe="") + suffix

    def list_buckets(self) -> dict:
        status, body = self._json("GET", "/api/0/buckets")
        if status != 200 or not isinstance(body, dict):
            raise AwError(f"AW bucket list returned {status}", retryable=status >= 500)
        return body

    def bucket_count(self) -> int:
        return sum(self.event_count(name) for name in self.list_buckets())

    def event_count(self, bucket: str) -> int:
        status, body = self._json("GET", self._bucket_path(bucket, "/events/count"))
        if status == 404:
            raise AwBucketMissing(bucket)
        if status != 200 or isinstance(body, bool) or not isinstance(body, int):
            raise AwError(f"AW event count returned {status}", retryable=status >= 500)
        return body

    def create_bucket(self, bucket: str, metadata: dict, data: dict) -> str:
        body = json.dumps({
            "id": bucket,
            "type": metadata["type"],
            "client": metadata["client"],
            "hostname": metadata["hostname"],
            "data": data,
        }, ensure_ascii=False).encode("utf-8")
        status, _ = self._json("POST", self._bucket_path(bucket), body)
        # 304 = the bucket already exists (datastore BucketAlreadyExists).
        if status not in (200, 201, 204, 304):
            raise AwError(f"AW bucket create returned {status}",
                          retryable=status >= 500, status=status)
        return "existing" if status == 304 else "created"

    def get_bucket(self, bucket: str) -> dict | None:
        status, body = self._json("GET", self._bucket_path(bucket))
        if status == 404:
            return None
        if status != 200 or not isinstance(body, dict):
            raise AwError(f"AW bucket read returned {status}", retryable=status >= 500)
        return body

    def insert_events(self, bucket: str, events: list[dict]) -> list[dict]:
        body = json.dumps(events, ensure_ascii=False).encode("utf-8")
        status, result = self._json("POST", self._bucket_path(bucket, "/events"), body)
        if status == 404:
            raise AwBucketMissing(bucket)
        if status != 200 or not isinstance(result, list):
            raise AwError(f"AW event insert returned {status}",
                          retryable=status >= 500, status=status)
        return result

    def get_event(self, bucket: str, event_id: int) -> dict | None:
        status, body = self._json(
            "GET", self._bucket_path(bucket, "/events/" + str(int(event_id))))
        if status == 404:
            return None
        if status != 200 or not isinstance(body, dict):
            raise AwError(f"AW event read returned {status}", retryable=status >= 500)
        return body

    def events_in(self, bucket: str, start_ns: int, end_ns: int) -> list[dict]:
        query = urlparse.urlencode({"start": iso_from_ns(start_ns), "end": iso_from_ns(end_ns)})
        status, body = self._json("GET", self._bucket_path(bucket, "/events?" + query))
        if status == 404:
            raise AwBucketMissing(bucket)
        if status != 200 or not isinstance(body, list):
            raise AwError(f"AW event query returned {status}", retryable=status >= 500)
        return body

    def all_events(self, bucket: str) -> list[dict]:
        status, body = self._json("GET", self._bucket_path(bucket, "/events"))
        if status == 404:
            raise AwBucketMissing(bucket)
        if status != 200 or not isinstance(body, list):
            raise AwError(f"AW event list returned {status}", retryable=status >= 500)
        return body

    def edge_events(self, bucket: str, start_ns: int, end_ns: int,
                    limit: int = 50) -> list[dict]:
        """Rows overlapping one row's own interval (r4.7.3).

        The frozen-segment check must not page over history, so it asks for the
        interval of the one row it is verifying. The datastore answers with the
        handful of rows covering that stretch, not the whole span.
        """
        query = urlparse.urlencode({"start": iso_from_ns(start_ns),
                                    "end": iso_from_ns(max(start_ns, end_ns)),
                                    "limit": str(limit)})
        status, body = self._json("GET", self._bucket_path(bucket, "/events?" + query))
        if status == 404:
            raise AwBucketMissing(bucket)
        if status != 200 or not isinstance(body, list):
            raise AwError(f"AW event read returned {status}", retryable=status >= 500)
        return body

    # -- r4.7 settings ------------------------------------------------------
    def get_setting(self, key: str):
        """One settings value, or ``None`` when the datastore has none."""
        status, body = self._json("GET", "/api/0/settings/" + urlparse.quote(key, safe=""))
        if status == 404:
            return None
        if status != 200:
            raise AwError(f"AW settings read returned {status}", retryable=status >= 500)
        return body

    def set_setting(self, key: str, value) -> None:
        body = json.dumps(value, ensure_ascii=False).encode("utf-8")
        status, _ = self._json("POST", "/api/0/settings/" + urlparse.quote(key, safe=""), body)
        if status not in (200, 201, 204):
            raise AwError(f"AW settings write returned {status}",
                          retryable=status >= 500, status=status)


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON key")
        result[key] = value
    return result


def _reject_constant(_value):
    raise ValueError("non-finite number")


# --------------------------------------------------------------------------
# projection state (separate SQLite file: ACK path never waits on AW)
# --------------------------------------------------------------------------

STORE_TABLES = ("cloud_buckets", "cloud_events", "meta", "cloud_writes",
                "settings_state")

STORE_SQL = """
                CREATE TABLE IF NOT EXISTS cloud_buckets (
                    device TEXT NOT NULL, epoch TEXT NOT NULL, bucket TEXT NOT NULL,
                    cloud_bucket TEXT NOT NULL UNIQUE,
                    metadata TEXT NOT NULL, digest TEXT NOT NULL,
                    state TEXT NOT NULL DEFAULT 'active',
                    reason TEXT NOT NULL DEFAULT '',
                    ready INTEGER NOT NULL DEFAULT 0,
                    -- r4.7.3: rows at or before this instant are history that
                    -- will never change again; reconciliation checks them with
                    -- three cheap probes instead of a full scan.
                    frozen_through_ns INTEGER,
                    -- r4.7.4: the two boundary rows captured when the watermark
                    -- was set, so a pass never has to order 5.7M rows to find
                    -- them.
                    frozen_probe TEXT NOT NULL DEFAULT '',
                    PRIMARY KEY(device, epoch, bucket)
                );
                CREATE TABLE IF NOT EXISTS cloud_events (
                    device TEXT NOT NULL, epoch TEXT NOT NULL,
                    bucket TEXT NOT NULL, event_id TEXT NOT NULL,
                    cloud_id INTEGER NOT NULL UNIQUE,
                    revision INTEGER NOT NULL CHECK(revision > 0),
                    payload TEXT NOT NULL,
                    digest TEXT NOT NULL,
                    data_digest TEXT NOT NULL,
                    start_ns INTEGER NOT NULL,
                    end_ns INTEGER NOT NULL,
                    priority INTEGER NOT NULL DEFAULT 0,
                    attempted INTEGER NOT NULL DEFAULT 0,
                    applied_revision INTEGER NOT NULL DEFAULT 0,
                    verified_ns INTEGER,
                    reason TEXT NOT NULL DEFAULT '',
                    PRIMARY KEY(device, epoch, bucket, event_id)
                );
                CREATE INDEX IF NOT EXISTS cloud_events_pending
                    ON cloud_events(bucket, applied_revision, revision);
                CREATE INDEX IF NOT EXISTS cloud_events_order
                    ON cloud_events(priority, start_ns, cloud_id);
                CREATE TABLE IF NOT EXISTS meta (
                    key TEXT PRIMARY KEY, value TEXT NOT NULL
                );
                -- Every shape this projector has ever written at a cloud id.
                -- Ownership is decided by content, never by a local flag: a
                -- flag alone let an ``attempted`` row overwrite foreign data
                -- (QA-06), while a crash between the AW write and the flag
                -- blocked a bucket that was already correct (QA-05).
                CREATE TABLE IF NOT EXISTS cloud_writes (
                    cloud_id INTEGER NOT NULL,
                    start_ns INTEGER NOT NULL, end_ns INTEGER NOT NULL,
                    data_digest TEXT NOT NULL,
                    stamp_ns INTEGER NOT NULL,
                    PRIMARY KEY(cloud_id, start_ns, end_ns, data_digest)
                );
                -- r4.7: the last settings snapshot this projector wrote, so a
                -- datastore that normalises a value is not rewritten in a loop.
                CREATE TABLE IF NOT EXISTS settings_state (
                    device TEXT NOT NULL, key TEXT NOT NULL,
                    digest TEXT NOT NULL,
                    written_digest TEXT NOT NULL DEFAULT '',
                    echo_payload TEXT NOT NULL DEFAULT '',
                    written_ns INTEGER NOT NULL DEFAULT 0,
                    error TEXT NOT NULL DEFAULT '',
                    PRIMARY KEY(device, key)
                );
"""


# r4.6: cloud_events carries the traffic class its latest revision arrived in.
#: r4.7.3: the frozen-segment probes read the first start and the last end of a
#: bucket. Without these two indexes each probe is a full scan of the bucket, so
#: a 5.7M-row archive costs seconds per pass; with them it is an index seek. They
#: are built once (idempotent) and are additive: an older build ignores them.
STORE_INDEXES = ("cloud_events_frozen_cover",)
STORE_INDEX_SQL = """
    CREATE INDEX IF NOT EXISTS cloud_events_frozen_cover
        ON cloud_events(device, epoch, bucket, applied_revision, revision,
                        start_ns, end_ns);
    DROP INDEX IF EXISTS cloud_events_frozen_start;
    DROP INDEX IF EXISTS cloud_events_frozen_end;
"""

#: r4.7.5: the segmented fallback reads one time window at a time. Without an
#: index on the window start each window is a full bucket scan (240 of them on a
#: 5.7M-row archive); with it every window is one range seek. Built on the first
#: segmented fallback only, so a bucket that never needs one never pays for it.
SEGMENT_INDEX = "cloud_events_segment"
SEGMENT_INDEX_SQL = """
    CREATE INDEX IF NOT EXISTS cloud_events_segment
        ON cloud_events(device, epoch, bucket, start_ns, end_ns);
"""


def _ensure_frozen_indexes(db, *, strict: bool = True) -> None:
    present = {row[0] for row in db.execute(
        "SELECT name FROM sqlite_master WHERE type='index' AND name = ?",
        STORE_INDEXES)}
    if len(present) == len(STORE_INDEXES):
        return
    for attempt in range(6):
        try:
            db.executescript(STORE_INDEX_SQL)
            return
        except sqlite3.OperationalError:
            if attempt + 1 == 6:
                if strict:
                    raise
                return
            time.sleep(0.05 * (attempt + 1))


STORE_COLUMNS = (
    ("cloud_events", "priority", "INTEGER NOT NULL DEFAULT 0"),
    # r4.7.2: what the datastore actually returned after our write. Drift is now
    # decided by comparing the target with this echo, not by a time window.
    ("settings_state", "echo_payload", "TEXT NOT NULL DEFAULT ''"),
    # r4.7.3: additive, nullable; an older build simply ignores it.
    ("cloud_buckets", "frozen_through_ns", "INTEGER"),
    # r4.7.4: boundary-row snapshot for the frozen check.
    ("cloud_buckets", "frozen_probe", "TEXT NOT NULL DEFAULT ''"),
)


class Store:
    def __init__(self, path: str | Path):
        self.path = str(path)
        Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        # Non-strict for the same reason as the ledger: another maintenance
        # connection may hold the write lock right now. Every real operation
        # re-checks the schema and fails closed if it is still missing.
        with self.connect(strict=False) as _db:
            pass

    @contextmanager
    def connect(self, *, strict: bool = True):
        db = sqlite3.connect(self.path, timeout=30)
        try:
            db.row_factory = sqlite3.Row
            ensure_journal_mode(db)
            db.execute("PRAGMA synchronous=FULL")
            ensure_schema(db, STORE_TABLES, STORE_SQL, strict=strict)
            ensure_columns(db, STORE_COLUMNS, strict=strict)
            _ensure_frozen_indexes(db, strict=strict)
            with db:
                yield db
        finally:
            db.close()

    # -- buckets -----------------------------------------------------------
    def bucket_row(self, device: str, epoch: str, bucket: str) -> dict | None:
        with self.connect() as db:
            row = db.execute(
                "SELECT * FROM cloud_buckets WHERE device=? AND epoch=? AND bucket=?",
                (device, epoch, bucket),
            ).fetchone()
            return dict(row) if row else None

    def ensure_bucket(self, device: str, epoch: str, bucket: str, metadata: dict) -> dict:
        name = cloud_bucket_name(device, epoch, bucket)
        digest = hashlib.sha256(json.dumps(metadata, sort_keys=True).encode()).hexdigest()
        with self.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute(
                "SELECT * FROM cloud_buckets WHERE device=? AND epoch=? AND bucket=?",
                (device, epoch, bucket),
            ).fetchone()
            if row is None:
                try:
                    db.execute(
                        "INSERT INTO cloud_buckets(device, epoch, bucket, cloud_bucket, metadata, digest)"
                        " VALUES (?, ?, ?, ?, ?, ?)",
                        (device, epoch, bucket, name,
                         json.dumps(metadata, sort_keys=True), digest),
                    )
                except sqlite3.IntegrityError:
                    raise ProjectionError("cloud bucket name collision") from None
            elif row["digest"] != digest or row["cloud_bucket"] != name:
                raise ProjectionError("source bucket metadata changed; rotate the epoch")
            return dict(db.execute(
                "SELECT * FROM cloud_buckets WHERE device=? AND epoch=? AND bucket=?",
                (device, epoch, bucket)).fetchone())

    def pin_events(self, rows: list[dict]) -> int:
        """Pin many events in ONE transaction.

        ``pin_event`` opens a connection per row; at import scale that alone
        capped ingestion near 100 events/s while the write path sat idle. The
        allocation rules are identical -- candidate id, probe, reuse an existing
        cloud id, upsert the revision -- only the transaction boundary moved.
        """
        if not rows:
            return 0
        done = 0
        with self.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            for row in rows:
                db.execute("""
                    INSERT INTO cloud_events(device, epoch, bucket, event_id, cloud_id, revision,
                                             payload, digest, data_digest, start_ns, end_ns,
                                             priority, reason)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(device, epoch, bucket, event_id) DO UPDATE SET
                        revision=excluded.revision, payload=excluded.payload,
                        digest=excluded.digest, data_digest=excluded.data_digest,
                        start_ns=excluded.start_ns, end_ns=excluded.end_ns, reason='',
                        priority=CASE WHEN cloud_events.priority < excluded.priority
                                      THEN cloud_events.priority ELSE excluded.priority END
                """, (row["device"], row["epoch"], row["bucket"], row["event_id"],
                      self._allocate(db, row), row["revision"], row["payload"],
                      row["digest"], row["data_digest"], row["start_ns"], row["end_ns"],
                      int(row.get("priority") or 0), row.get("reason") or ""))
                done += 1
        return done

    def _allocate(self, db: sqlite3.Connection, row: dict) -> int:
        candidate = self._candidate(row["device"], row["epoch"], row["bucket"],
                                    row["event_id"])
        existing = db.execute(
            "SELECT cloud_id FROM cloud_events WHERE device=? AND epoch=? AND bucket=? AND event_id=?",
            (row["device"], row["epoch"], row["bucket"], row["event_id"]),
        ).fetchone()
        if existing:
            return int(existing["cloud_id"])
        for offset in range(PROBE_LIMIT):
            probe = candidate + offset
            if probe >= RESERVED_END:
                probe = RESERVED_BASE + (probe - RESERVED_END)
            if db.execute("SELECT 1 FROM cloud_events WHERE cloud_id=?", (probe,)).fetchone():
                continue
            return probe
        raise ProjectionError("no free reserved cloud id in range")

    def buckets(self, state: str | None = None) -> list[dict]:
        with self.connect() as db:
            if state:
                rows = db.execute("SELECT * FROM cloud_buckets WHERE state=? ORDER BY cloud_bucket",
                                  (state,))
            else:
                rows = db.execute("SELECT * FROM cloud_buckets ORDER BY cloud_bucket")
            return [dict(row) for row in rows]

    def set_bucket_state(self, device: str, epoch: str, bucket: str, state: str, reason: str = ""):
        with self.connect() as db:
            db.execute(
                "UPDATE cloud_buckets SET state=?, reason=? WHERE device=? AND epoch=? AND bucket=?",
                (state, reason, device, epoch, bucket),
            )

    # -- r4.7.3 frozen watermark -------------------------------------------
    def bucket_named(self, cloud_bucket: str) -> dict | None:
        with self.connect() as db:
            row = db.execute(
                "SELECT * FROM cloud_buckets WHERE cloud_bucket=?", (cloud_bucket,)
            ).fetchone()
            return dict(row) if row else None

    def set_frozen(self, device: str, epoch: str, bucket: str,
                   through_ns: int | None) -> int:
        """Set (or clear) the frozen watermark; returns how many rows changed.

        The two boundary rows are captured here, once: the reconcile pass then
        never has to order the bucket to find them (r4.7.4 — on 5.7M rows that
        ordering was 14.5 s per pass).
        """
        with self.connect() as db:
            probe = ""
            if through_ns is not None:
                first = db.execute(
                    "SELECT cloud_id, start_ns, end_ns, data_digest FROM cloud_events"
                    " WHERE device=? AND epoch=? AND bucket=? AND applied_revision >= revision"
                    " ORDER BY start_ns, cloud_id LIMIT 1",
                    (device, epoch, bucket)).fetchone()
                last = db.execute(
                    "SELECT cloud_id, start_ns, end_ns, data_digest FROM cloud_events"
                    " WHERE device=? AND epoch=? AND bucket=? AND applied_revision >= revision"
                    " AND end_ns <= ? ORDER BY end_ns DESC, cloud_id DESC LIMIT 1",
                    (device, epoch, bucket, through_ns)).fetchone()
                if first is not None:
                    probe = canonical({"first": dict(first),
                                       "last": dict(last) if last is not None else None})
            cursor = db.execute(
                "UPDATE cloud_buckets SET frozen_through_ns=?, frozen_probe=?"
                " WHERE device=? AND epoch=? AND bucket=?",
                (through_ns, probe, device, epoch, bucket),
            )
            return cursor.rowcount

    # -- r4.7 settings -----------------------------------------------------
    def setting_state(self, device: str, key: str) -> dict | None:
        with self.connect() as db:
            row = db.execute(
                "SELECT * FROM settings_state WHERE device=? AND key=?", (device, key)
            ).fetchone()
            return dict(row) if row else None

    def note_setting(self, device: str, key: str, digest: str, *,
                     written: bool, error: str = "", echo_payload: str | None = None) -> None:
        """Remember the snapshot we hold, and what the datastore echoed back.

        ``echo_payload`` is the canonical value read back immediately after a
        successful write. It is what distinguishes "AW normalised our value"
        from "somebody changed the target": the next pass compares the live
        value with the echo, so a real change is rewritten at once instead of
        waiting out a grace window (r4.7.2).
        """
        stamp = time.time_ns() if written else 0
        with self.connect() as db:
            db.execute(
                "INSERT INTO settings_state(device, key, digest, written_digest,"
                " echo_payload, written_ns, error) VALUES (?, ?, ?, ?, ?, ?, ?)"
                " ON CONFLICT(device, key) DO UPDATE SET digest=excluded.digest,"
                " written_digest=CASE WHEN excluded.written_ns > 0"
                "   THEN excluded.digest ELSE settings_state.written_digest END,"
                " echo_payload=CASE WHEN excluded.echo_payload != ''"
                "   THEN excluded.echo_payload ELSE settings_state.echo_payload END,"
                " written_ns=CASE WHEN excluded.written_ns > 0"
                "   THEN excluded.written_ns ELSE settings_state.written_ns END,"
                " error=excluded.error",
                (device, key, digest, digest if written else "",
                 echo_payload or "", stamp, error))

    def settings_summary(self) -> dict:
        with self.connect() as db:
            rows = db.execute("SELECT * FROM settings_state").fetchall()
        return {"keys": len(rows),
                "errors": len([row for row in rows if row["error"]])}

    # -- events ------------------------------------------------------------
    @staticmethod
    def _candidate(device: str, epoch: str, bucket: str, event_id: str) -> int:
        base = hashlib.sha256(
            f"{device}\x1f{epoch}\x1f{bucket}\x1f{event_id}".encode("utf-8")).digest()
        return RESERVED_BASE + int.from_bytes(base[:8], "big") % CANDIDATE_SPAN

    def pin_event(self, device: str, epoch: str, bucket: str, row: dict) -> int:
        """Atomically allocate/reuse the id and store the event revision.

        One transaction, so two projectors (a live service and a one-shot
        ``sync``) can never allocate the same id for different events.
        """
        candidate = self._candidate(device, epoch, bucket, row["event_id"])
        with self.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            existing = db.execute(
                "SELECT cloud_id FROM cloud_events WHERE device=? AND epoch=? AND bucket=? AND event_id=?",
                (device, epoch, bucket, row["event_id"]),
            ).fetchone()
            if existing:
                cloud_id = int(existing["cloud_id"])
            else:
                cloud_id = None
                for offset in range(PROBE_LIMIT):
                    probe = candidate + offset
                    if probe >= RESERVED_END:
                        probe = RESERVED_BASE + (probe - RESERVED_END)
                    if db.execute("SELECT 1 FROM cloud_events WHERE cloud_id=?", (probe,)).fetchone():
                        continue
                    cloud_id = probe
                    break
                if cloud_id is None:
                    raise ProjectionError("no free reserved cloud id in range")
            db.execute("""
                INSERT INTO cloud_events(device, epoch, bucket, event_id, cloud_id, revision,
                                         payload, digest, data_digest, start_ns, end_ns, priority, reason)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, '')
                ON CONFLICT(device, epoch, bucket, event_id) DO UPDATE SET
                    revision=excluded.revision, payload=excluded.payload,
                    digest=excluded.digest, data_digest=excluded.data_digest,
                    start_ns=excluded.start_ns, end_ns=excluded.end_ns, reason='',
                    priority=CASE WHEN cloud_events.priority < excluded.priority
                                  THEN cloud_events.priority ELSE excluded.priority END
            """, (device, epoch, bucket, row["event_id"], cloud_id, row["revision"],
                  row["payload"], row["digest"], row["data_digest"],
                  row["start_ns"], row["end_ns"], int(row.get("priority") or 0)))
            return cloud_id

    def event(self, device: str, epoch: str, bucket: str, event_id: str) -> dict | None:
        with self.connect() as db:
            row = db.execute(
                "SELECT * FROM cloud_events WHERE device=? AND epoch=? AND bucket=? AND event_id=?",
                (device, epoch, bucket, event_id),
            ).fetchone()
            return dict(row) if row else None

    def events_for(self, device: str, epoch: str, bucket: str) -> list[dict]:
        with self.connect() as db:
            rows = db.execute(
                "SELECT * FROM cloud_events WHERE device=? AND epoch=? AND bucket=?"
                " ORDER BY start_ns, cloud_id",
                (device, epoch, bucket),
            )
            return [dict(row) for row in rows]

    # -- r4.7.3 frozen segment ---------------------------------------------
    def frozen_stats(self, device: str, epoch: str, bucket: str,
                     frozen_ns: int, probe: str = "") -> dict:
        """Counts and the two boundary rows, without materialising the bucket.

        One aggregate scan (COUNT + MIN/MAX in a single pass, no sort) plus two
        row lookups: the cost is a scan of the bucket's row count, never the
        cost of sending 5.7M rows to the datastore or loading them in Python.
        """
        where = "device=? AND epoch=? AND bucket=?"
        with self.connect() as db:
            row = db.execute(
                "SELECT COUNT(*) AS n,"
                " SUM(CASE WHEN applied_revision < revision THEN 1 ELSE 0 END) AS awaiting,"
                " MIN(CASE WHEN applied_revision >= revision THEN start_ns END) AS first_start,"
                " MAX(CASE WHEN applied_revision >= revision AND end_ns <= ?"
                "     THEN end_ns END) AS last_end"
                f" FROM cloud_events WHERE {where}",
                (frozen_ns, device, epoch, bucket)).fetchone()
            captured = {}
            if probe:
                try:
                    captured = json.loads(probe)
                except ValueError:
                    captured = {}
            if captured.get("first"):
                return {"total": int(row["n"]), "awaiting": int(row["awaiting"] or 0),
                        "first": captured["first"], "last": captured.get("last")}
            first = None
            if row["first_start"] is not None:
                first = db.execute(
                    f"SELECT * FROM cloud_events WHERE {where}"
                    " AND applied_revision >= revision AND start_ns = ?"
                    " ORDER BY cloud_id LIMIT 1",
                    (device, epoch, bucket, int(row["first_start"]))).fetchone()
            last = None
            if row["last_end"] is not None:
                last = db.execute(
                    f"SELECT * FROM cloud_events WHERE {where}"
                    " AND applied_revision >= revision AND end_ns = ? AND end_ns <= ?"
                    " ORDER BY cloud_id DESC LIMIT 1",
                    (device, epoch, bucket, int(row["last_end"]),
                     frozen_ns)).fetchone()
        return {"total": int(row["n"]), "awaiting": int(row["awaiting"] or 0),
                "first": dict(first) if first else None,
                "last": dict(last) if last else None}

    def live_rows(self, device: str, epoch: str, bucket: str,
                  frozen_ns: int) -> list[dict]:
        """Rows after the watermark: the only ones a frozen pass still scans."""
        with self.connect() as db:
            rows = db.execute(
                "SELECT * FROM cloud_events WHERE device=? AND epoch=? AND bucket=?"
                " AND end_ns > ? ORDER BY start_ns, cloud_id",
                (device, epoch, bucket, frozen_ns)).fetchall()
            return [dict(row) for row in rows]

    # -- r4.7.5 segmented fallback -----------------------------------------
    def bounds(self, device: str, epoch: str, bucket: str) -> tuple[int, int] | None:
        """First start and last end of the bucket, without reading its rows."""
        with self.connect() as db:
            row = db.execute(
                "SELECT MIN(start_ns) AS lo, MAX(end_ns) AS hi FROM cloud_events"
                " WHERE device=? AND epoch=? AND bucket=?",
                (device, epoch, bucket)).fetchone()
        if row is None or row["lo"] is None:
            return None
        return int(row["lo"]), max(int(row["hi"]), int(row["lo"]))

    def segment_rows(self, device: str, epoch: str, bucket: str, lo_ns: int,
                     hi_ns: int, *, inclusive_hi: bool = False) -> list[dict]:
        """Ledger rows that *start* inside one reconciliation window.

        Bounds the read to one window, so a pass never materialises the bucket.
        A row belongs to the window its start falls in and is read exactly once
        no matter how far it stretches past that window; the clipped comparison
        the whole-bucket scan already uses settles those.

        Only the columns a comparison needs come back: the payload and digest
        strings are the bulk of a row, and a pass over 200k rows per window would
        carry them for nothing. The handful of rows a pass keeps as repair
        candidates is re-read whole by :meth:`full_rows`.
        """
        op = "<=" if inclusive_hi else "<"
        with self.connect() as db:
            rows = db.execute(
                "SELECT cloud_id, revision, applied_revision, start_ns, end_ns,"
                " data_digest FROM cloud_events"
                " WHERE device=? AND epoch=? AND bucket=?"
                f" AND start_ns >= ? AND start_ns {op} ?"
                " ORDER BY start_ns, cloud_id",
                (device, epoch, bucket, lo_ns, hi_ns)).fetchall()
            return [dict(row) for row in rows]

    def count_starting(self, device: str, epoch: str, bucket: str, lo_ns: int,
                       hi_ns: int, *, inclusive_hi: bool = False) -> int:
        """Rows that start inside a range. One index count, no rows loaded."""
        op = "<=" if inclusive_hi else "<"
        with self.connect() as db:
            row = db.execute(
                "SELECT COUNT(*) AS n FROM cloud_events"
                " WHERE device=? AND epoch=? AND bucket=?"
                f" AND start_ns >= ? AND start_ns {op} ?",
                (device, epoch, bucket, lo_ns, hi_ns)).fetchone()
        return int(row["n"] or 0)

    def full_rows(self, rows: list[dict]) -> list[dict]:
        """The same rows with every column: a repair write needs the payload.

        The stored ``cloud_id`` value is passed back exactly as read. The
        acceptance archive holds ids written by a build whose allocation
        overflowed: 5.35M of its 5.85M rows carry a cloud_id stored as REAL above
        2^63. ``int()`` on one of those produces a Python integer that SQLite
        cannot bind (OverflowError), so a pass that had already *found* the drift
        crashed instead of reporting it. Binding the value the column returned
        keeps both kinds working: an INTEGER id binds as an integer, a REAL id as
        its own float, and integer/float keys of equal value compare equal in
        Python, so the lookup still pairs each row with its own copy.
        """
        ids = [row["cloud_id"] for row in rows]
        if not ids:
            return []
        found: dict = {}
        with self.connect() as db:
            for start in range(0, len(ids), SEGMENT_SQL_BATCH):
                chunk = ids[start:start + SEGMENT_SQL_BATCH]
                marks = ",".join("?" * len(chunk))
                for row in db.execute(
                        f"SELECT * FROM cloud_events WHERE cloud_id IN ({marks})", chunk):
                    found[row["cloud_id"]] = dict(row)
        return [found.get(row["cloud_id"], row) for row in rows]

    def ensure_segment_index(self) -> None:
        """Build :data:`SEGMENT_INDEX` once, on the first segmented fallback.

        A read-only store (the archive acceptance harness opens the real file
        with ``mode=ro``) cannot add an index. The pass then leans on the
        existing ``cloud_events_frozen_cover`` index: slower per slice, same
        proof, so a read-only database is not an error.
        """
        with self.connect() as db:
            present = db.execute(
                "SELECT name FROM sqlite_master WHERE type='index' AND name=?",
                (SEGMENT_INDEX,)).fetchone()
            if present:
                return
        for attempt in range(6):
            try:
                with self.connect() as db:
                    db.executescript(SEGMENT_INDEX_SQL)
                return
            except sqlite3.OperationalError as exc:
                if "readonly" in str(exc).lower():
                    return
                if attempt + 1 == 6:
                    raise
                time.sleep(0.05 * (attempt + 1))

    def pending(self, limit: int) -> list[dict]:
        """Rows waiting to be written, realtime before history.

        ``priority`` is part of the order, not a hint: while an import is queuing
        history, a fresh event still lands in the first batch the projector takes.
        Within one class the order is by event start so adjacent events share a
        bucket group and one HTTP write.
        """
        with self.connect() as db:
            rows = db.execute("""
                SELECT * FROM cloud_events
                WHERE applied_revision < revision AND reason = ''
                ORDER BY priority, start_ns, cloud_id LIMIT ?
            """, (limit,))
            return [dict(row) for row in rows]

    def note_writes(self, entries) -> None:
        """Record write-ahead shapes for a whole batch in one transaction.

        One connection per row meant ~600 fsyncs per 200-event batch, which is
        what kept the projection near 30 events/s even after the HTTP work was
        batched. The shape semantics are unchanged.
        """
        if not entries:
            return
        with self.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            stamp = time.time_ns()
            for cloud_id, start_ns, end_ns, data_digest in entries:
                db.execute(
                    "INSERT OR REPLACE INTO cloud_writes(cloud_id, start_ns, end_ns, "
                    "data_digest, stamp_ns) VALUES (?, ?, ?, ?, ?)",
                    (cloud_id, start_ns, end_ns, data_digest, stamp))
                db.execute(
                    "DELETE FROM cloud_writes WHERE cloud_id=? AND rowid NOT IN ("
                    " SELECT rowid FROM cloud_writes WHERE cloud_id=?"
                    " ORDER BY stamp_ns DESC, rowid DESC LIMIT ?)",
                    (cloud_id, cloud_id, WRITE_HISTORY))

    def mark_attempted_many(self, cloud_ids) -> None:
        if not cloud_ids:
            return
        with self.connect() as db:
            db.executemany("UPDATE cloud_events SET attempted=1 WHERE cloud_id=?",
                           [(cloud_id,) for cloud_id in cloud_ids])

    def mark_applied_many(self, pairs) -> None:
        """Mark many rows applied in one transaction (``(cloud_id, revision)``)."""
        if not pairs:
            return
        stamp = time.time_ns()
        with self.connect() as db:
            db.executemany(
                "UPDATE cloud_events SET applied_revision=?, verified_ns=?"
                " WHERE cloud_id=? AND revision>=?",
                [(revision, stamp, cloud_id, revision) for cloud_id, revision in pairs])

    def mark_attempted(self, cloud_id: int) -> None:
        with self.connect() as db:
            db.execute("UPDATE cloud_events SET attempted=1 WHERE cloud_id=?", (cloud_id,))

    def note_write(self, cloud_id: int, start_ns: int, end_ns: int, data_digest: str) -> None:
        """Record the shape about to be written *before* the AW request.

        Write-ahead: a crash between the POST and the read-back leaves a row in
        AW that this table already claims, so the retry recognises it as ours
        instead of blocking the bucket. Foreign content never matches, because
        only this projector ever records here.
        """
        with self.connect() as db:
            db.execute(
                "INSERT OR REPLACE INTO cloud_writes(cloud_id, start_ns, end_ns, data_digest, stamp_ns)"
                " VALUES (?, ?, ?, ?, ?)",
                (cloud_id, start_ns, end_ns, data_digest, time.time_ns()))
            db.execute(
                "DELETE FROM cloud_writes WHERE cloud_id=? AND rowid NOT IN ("
                " SELECT rowid FROM cloud_writes WHERE cloud_id=?"
                " ORDER BY stamp_ns DESC, rowid DESC LIMIT ?)",
                (cloud_id, cloud_id, WRITE_HISTORY))

    def write_history(self, cloud_ids: list[int]) -> dict[int, set[tuple[int, int, str]]]:
        """Shapes this projector has written at each of those cloud ids.

        Ids are bound as the ledger returned them: see :meth:`full_rows` for why
        a REAL cloud_id must never be cast to a Python integer before it is used.
        """
        ids = list(cloud_ids)
        if not ids:
            return {}
        placeholders = ",".join("?" * len(ids))
        with self.connect() as db:
            rows = db.execute(
                f"SELECT cloud_id, start_ns, end_ns, data_digest FROM cloud_writes"
                f" WHERE cloud_id IN ({placeholders})", ids)
            history: dict[int, set[tuple[int, int, str]]] = {}
            for row in rows:
                history.setdefault(row["cloud_id"], set()).add(
                    (int(row["start_ns"]), int(row["end_ns"]), row["data_digest"]))
            return history

    def mark_applied(self, cloud_id: int, revision: int) -> None:
        with self.connect() as db:
            db.execute("""
                UPDATE cloud_events SET applied_revision=?, verified_ns=?
                WHERE cloud_id=? AND revision>=?
            """, (revision, time.time_ns(), cloud_id, revision))

    def mark_reason(self, cloud_id: int, reason: str) -> None:
        with self.connect() as db:
            db.execute("UPDATE cloud_events SET reason=? WHERE cloud_id=?", (reason, cloud_id))

    def clear_reason(self, cloud_id: int) -> None:
        with self.connect() as db:
            db.execute("UPDATE cloud_events SET reason='' WHERE cloud_id=?", (cloud_id,))

    def counts(self) -> dict:
        with self.connect() as db:
            row = db.execute("""
                SELECT COUNT(*) AS total,
                       SUM(CASE WHEN applied_revision >= revision THEN 1 ELSE 0 END) AS applied,
                       SUM(CASE WHEN applied_revision < revision THEN 1 ELSE 0 END) AS pending,
                       SUM(CASE WHEN reason != '' THEN 1 ELSE 0 END) AS blocked
                FROM cloud_events
            """).fetchone()
            return {key: int(row[key] or 0) for key in ("total", "applied", "pending", "blocked")}

    # -- cursor ------------------------------------------------------------
    def cursor(self) -> int:
        with self.connect() as db:
            row = db.execute("SELECT value FROM meta WHERE key='ledger_seq'").fetchone()
            return int(row["value"]) if row else 0

    def set_cursor(self, seq: int) -> None:
        with self.connect() as db:
            db.execute(
                "INSERT INTO meta(key, value) VALUES ('ledger_seq', ?)"
                " ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                (str(seq),),
            )

    def realtime_cursor(self) -> int:
        """Feed cursor of the realtime class (r4.6).

        A file written before two-class consumption has no such key; the single
        legacy cursor then covers both classes, so it is the safe starting point
        (re-reading a consumed page is idempotent, skipping one is not).
        """
        with self.connect() as db:
            row = db.execute("SELECT value FROM meta WHERE key='ledger_rt_seq'").fetchone()
            if row is None:
                return self.cursor()
            return int(row["value"])

    def set_realtime_cursor(self, seq: int) -> None:
        with self.connect() as db:
            db.execute(
                "INSERT INTO meta(key, value) VALUES ('ledger_rt_seq', ?)"
                " ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                (str(seq),),
            )

    def consumed_seq(self) -> int:
        """Highest sequence any class has consumed (for backlog reporting)."""
        return max(self.cursor(), self.realtime_cursor())


# --------------------------------------------------------------------------
# projector
# --------------------------------------------------------------------------

@dataclass
class PushResult:
    applied: int = 0
    retry: int = 0
    blocked: int = 0
    skipped: int = 0
    error: str | None = None


class Projector:
    def __init__(self, ledger, store: Store, client: AwClient, *, batch: int = 200,
                 clock=time.time):
        self.ledger = ledger
        self.store = store
        self.client = client
        self.batch = batch
        self.clock = clock
        self._lock = threading.Lock()
        self._guarded_at = float("-inf")
        # id -> shape of the rows AW already holds, per cloud bucket. Built once
        # from one listing, maintained from our own successful writes, dropped
        # whenever the connection or a write fails. It replaces one GET per event
        # (the old preflight), which was the dominant cost of the slow projector.
        self._idmaps: dict[str, dict | bool] = {}

    def _id_map(self, name: str):
        """Ownership snapshot for one cloud bucket: ``{id: shape}`` or False.

        ``False`` means the bucket is too large to hold a map for; the caller
        then falls back to a per-id lookup, which is slower but identical in
        meaning. A foreign row that appears *during* a pass is outside this
        snapshot: it is caught by reconciliation, and the old per-request check
        had the same window between its GET and the POST.
        """
        cached = self._idmaps.get(name)
        if cached is not None:
            return cached
        count = self.client.event_count(name)
        if count > IDMAP_LIMIT:
            self._idmaps[name] = False
            return False
        mapping: dict[int, tuple] = {}
        for event in self.client.all_events(name):
            shape = _event_shape(event)
            if shape is not None and isinstance(event.get("id"), int):
                mapping[int(event["id"])] = shape
        self._idmaps[name] = mapping
        return mapping

    def _remember(self, name: str, cloud_id: int, shape: tuple) -> None:
        mapping = self._idmaps.get(name)
        if isinstance(mapping, dict):
            mapping[int(cloud_id)] = shape

    # -- ingestion ---------------------------------------------------------
    def ingest(self, limit: int = 5_000) -> int:
        """Move ledger change-feed rows into the projection state.

        Each event's id allocation and revision write are one transaction, so a
        crash cannot leave an id pinned to a row that never got written; the
        change-feed cursor is durable enough because ingestion is idempotent.

        r4.6: the feed is consumed per traffic class, realtime first. A single
        sequence cursor could only ever be fed in arrival order, so a 100k-row
        history backlog delayed every fresh change behind it; each class now has
        its own monotone cursor and its own prune boundary.
        """
        budget = limit
        # Never let a large realtime page fill the whole budget: history keeps at
        # least a quarter of it whenever it has work, so an import cannot stall
        # behind a stream of fresh events (and realtime is not measurably delayed
        # by a quarter of one 5,000-row page).
        reserved = max(1, limit // 4) if limit > 1 else 0
        realtime = self.ledger.changes_after(
            self.store.realtime_cursor(), max(1, limit - reserved),
            priority=PRIORITY_REALTIME)
        budget -= len(realtime)
        history = (self.ledger.changes_after(self.store.cursor(), budget,
                                            priority=PRIORITY_HISTORY)
                   if budget > 0 else [])
        changes = realtime + history
        if not changes:
            return 0
        keys: list[tuple[str, str, str, str]] = []
        seen: set[tuple[str, str, str, str]] = set()
        for change in changes:
            key = (change["device"], change["epoch"], change["bucket"], change["event_id"])
            if key not in seen:
                seen.add(key)
                keys.append(key)
        # One query for the whole page, one declaration per bucket, one
        # transaction for every id: the per-row version capped ingestion at
        # roughly 100 events/s and left the (now fast) write path starved.
        sources = self.ledger.fetch_many(keys)
        prepared: list[dict] = []
        declared: set[tuple[str, str, str]] = set()
        for device, epoch, bucket, event_id in keys:
            source = sources.get((device, epoch, bucket, event_id))
            if source is None:
                continue
            if (device, epoch, bucket) not in declared:
                metadata = self.ledger.bucket_metadata(device, epoch, bucket)
                if metadata is None:
                    raise ProjectionError("ledger has an event without bucket metadata")
                self.store.ensure_bucket(device, epoch, bucket, metadata)
                declared.add((device, epoch, bucket))
            row = {
                "event_id": event_id, "revision": source["revision"],
                "payload": source["payload"], "digest": source["digest"],
                "data_digest": "", "start_ns": 0, "end_ns": 0,
                "priority": int(source.get("priority") or 0),
                "device": device, "epoch": epoch, "bucket": bucket,
            }
            try:
                start_ns, end_ns = event_bounds(source["payload"])
                data = json.loads(source["payload"])["data"]
                row.update({"start_ns": start_ns, "end_ns": end_ns,
                            "data_digest": data_digest(data)})
            except (Unprojectable, ValueError) as exc:
                row["reason"] = f"unprojectable: {exc}"
            prepared.append(row)
        self.store.pin_events(prepared)
        # Both a class cursor and its feed rows move together: the projection
        # state now holds everything up to here, so the consumed rows cannot be
        # replayed and must not grow without bound (QA-08). Pruning is per class
        # because the other class's cursor may legitimately sit lower.
        if realtime:
            seq = realtime[-1]["seq"]
            self.store.set_realtime_cursor(seq)
            self.ledger.prune_changes(seq, priority=PRIORITY_REALTIME)
        if history:
            seq = history[-1]["seq"]
            self.store.set_cursor(seq)
            self.ledger.prune_changes(seq, priority=PRIORITY_HISTORY)
        return len(changes)

    # -- guard -------------------------------------------------------------
    def guard(self) -> dict:
        """Refuse to project if AW's own id space could reach the reserved range.

        ``events.id`` is one global SQLite rowid space, so the highest AW id
        never exceeds the total number of rows across all buckets.
        """
        total = 0
        buckets = self.client.list_buckets()
        for name in buckets:
            total += self.client.event_count(name)
        if total >= RESERVED_BASE:
            raise ProjectionError(
                f"AW already holds {total} events; reserved id range would collide")
        return {"aw_events": total, "reserved_base": RESERVED_BASE, "ok": True}

    # -- push --------------------------------------------------------------
    def sync(self, limit: int | None = None, *, seconds: float | None = None) -> dict:
        """One ingestion + write pass, bounded by a wall-clock budget.

        The pass no longer stops after one ``batch``-sized group: it keeps taking
        the next group until the deadline or ``limit`` events. That is what turns
        a fast datastore into fast projection -- previously the worker could only
        ever write one group per ``sync_interval``, which capped throughput at
        ``batch / interval`` no matter how fast AW answered.

        ``seconds`` defaults to a little under the configured interval so passes
        never overlap; a one-shot ``sync`` passes a larger budget.
        """
        with self._lock:
            result = {"ingested": 0, "applied": 0, "retry": 0, "blocked": 0,
                      "skipped": 0, "buckets": {}, "error": None}
            # Ownership is re-established once per pass: a foreign row that
            # appears between passes must be seen before we write over its id
            # (QA-06). Within one pass ours are remembered as we go.
            self._idmaps.clear()
            try:
                # Ingest first: projection intent is AW-independent, so an
                # unreachable AW must not delay or block the durable ledger.
                result["ingested"] = self.ingest()
                if self.clock() - self._guarded_at > 600:
                    try:
                        self.guard()
                    except (AwError, ProjectionError) as exc:
                        # Fail closed: never write while AW's id space is suspect.
                        result["error"] = str(exc)
                        return result
                    self._guarded_at = self.clock()
                deadline = self.clock() + (DEFAULT_PASS_SECONDS if seconds is None
                                           else max(0.0, seconds))
                cap = limit if limit is not None else DEFAULT_PASS_EVENTS
                pushed_events = 0
                while pushed_events < cap and self.clock() < deadline:
                    rows = self.store.pending(min(self.batch, cap - pushed_events))
                    if not rows:
                        break
                    pushed = self._push(rows)
                    result["applied"] += pushed.applied
                    result["retry"] += pushed.retry
                    result["blocked"] += pushed.blocked
                    result["skipped"] += pushed.skipped
                    if pushed.error:
                        result["error"] = pushed.error
                    pushed_events += max(1, len(rows))
                    if pushed.applied == 0 and pushed.blocked == 0:
                        break
            except AwError as exc:
                self._idmaps.clear()
                result["error"] = str(exc)
            except ProjectionError as exc:
                self._idmaps.clear()
                result["error"] = str(exc)
            return result

    def _groups(self, rows: list[dict]) -> dict[tuple[str, str, str], list[dict]]:
        groups: dict[tuple[str, str, str], list[dict]] = {}
        for row in rows:
            groups.setdefault((row["device"], row["epoch"], row["bucket"]), []).append(row)
        return groups

    def _push(self, rows: list[dict]) -> PushResult:
        outcome = PushResult()
        for (device, epoch, bucket), group in self._groups(rows).items():
            cloud = self.store.bucket_row(device, epoch, bucket)
            if cloud is None or cloud["state"] != "active":
                outcome.skipped += len(group)
                continue
            try:
                self._prepare_bucket(device, epoch, bucket, cloud)
                self._send_bucket(cloud["cloud_bucket"], group, outcome)
            except AwBucketMissing as exc:
                # The bucket vanished under a live worker. Retrying into a
                # missing bucket cannot succeed, and only reconciliation may
                # rebuild it (from ledger metadata and proven-free ids), so the
                # bucket is blocked and the failure is reported, not hidden.
                self.store.set_bucket_state(device, epoch, bucket, "blocked",
                                            "cloud bucket missing; awaiting reconciliation")
                outcome.retry += len(group)
                outcome.error = str(exc)
            except AwError as exc:
                outcome.retry += len(group)
                outcome.error = str(exc)
            except ProjectionError as exc:
                self.store.set_bucket_state(device, epoch, bucket, "blocked", str(exc))
                outcome.blocked += len(group)
                outcome.error = str(exc)
        return outcome

    def _prepare_bucket(self, device, epoch, bucket, cloud) -> None:
        """Create the cloud bucket once, and verify it if AW says it exists."""
        if cloud["ready"]:
            return
        metadata = json.loads(cloud["metadata"])
        name = cloud["cloud_bucket"]
        created = self.client.create_bucket(name, metadata, {
            "aw_cloud_sync": {"device": device, "epoch": epoch,
                              "source_bucket": bucket},
        })
        if created == "existing":
            existing = self.client.get_bucket(name)
            if not existing or any(existing.get(field) != metadata[field]
                                   for field in ("type", "client", "hostname")):
                raise ProjectionError(
                    "cloud bucket already exists with different metadata")
        with self.store.connect() as db:
            db.execute("UPDATE cloud_buckets SET ready=1 WHERE device=? AND epoch=? AND bucket=?",
                       (device, epoch, bucket))

    def _send_bucket(self, name: str, group: list[dict], outcome: PushResult,
                     *, repair_ids: set[int] | None = None) -> bool:
        sends, failures = [], 0
        for row in group:
            try:
                event = json.loads(row["payload"])
                body = {
                    "id": row["cloud_id"],
                    "timestamp": iso_from_ns(row["start_ns"]),
                    "duration": duration_wire(row["end_ns"] - row["start_ns"]),
                    "data": event["data"],
                }
            except (Unprojectable, ValueError, KeyError) as exc:
                self.store.mark_reason(row["cloud_id"], f"unprojectable: {exc}")
                outcome.blocked += 1
                failures += 1
                continue
            sends.append((row, body))
        if not sends:
            return False
        if not self._preflight(name, sends, outcome, repair_ids=repair_ids):
            return False
        # Record the attempt before the write: after a crash between the POST
        # and verification, the retry must recognise the row at that id as its
        # own earlier write rather than as foreign data. The shape is recorded
        # write-ahead, so the check does not depend on this flag surviving.
        self.store.note_writes([(row["cloud_id"], row["start_ns"], row["end_ns"],
                                 row["data_digest"]) for row, _body in sends])
        self.store.mark_attempted_many([row["cloud_id"] for row, _body in sends])
        stored = self.client.insert_events(name, [body for _, body in sends])
        verified = self._verify(name, sends, stored)
        applied = []
        for row, body in sends:
            if row["cloud_id"] in verified:
                applied.append((row["cloud_id"], row["revision"]))
                self._remember(name, row["cloud_id"], _row_shape(row))
            else:
                outcome.retry += 1
        self.store.mark_applied_many(applied)
        outcome.applied += len(applied)
        return True

    def _preflight(self, name: str, sends, outcome: PushResult,
                   *, repair_ids: set[int] | None = None) -> bool:
        """A reserved id is only written over a row this projector wrote itself.

        Ownership is decided by content, not by the local ``attempted`` flag:

        * nothing at that id -> safe first write;
        * a row whose shape equals this very revision -> our own earlier write
          (a crash before verification); rewriting it is idempotent;
        * a row whose shape is one we recorded at that id -> our own older
          revision of the same event; replacing it is the intended update;
        * anything else -> foreign data at a reserved id, which ``INSERT OR
          REPLACE`` would destroy. Block the bucket and keep the row (QA-06).

        ``repair_ids`` is the one exception, and only for an explicitly requested
        repair: reconciliation has already established that the id is pinned to
        this store's event and that its current content is drift to be restored
        from the ledger. Automatic ``sync`` never passes it, so a background
        pass cannot overwrite data it cannot prove it wrote.
        """
        trusted = repair_ids or set()
        wanted = {row["cloud_id"]: _row_shape(row) for row, _body in sends}
        history = self.store.write_history(list(wanted))
        mapping = self._id_map(name)
        untrusted = [cid for cid in wanted
                     if cid not in trusted and cid not in history]
        if len(untrusted) == 1 and mapping is not False:
            # One lookup is cheaper than listing a whole bucket.
            existing = self.client.get_event(name, untrusted[0])
            seen_single = _event_shape(existing) if existing is not None else None
            if isinstance(mapping, dict):
                if seen_single is None:
                    mapping.pop(untrusted[0], None)
                else:
                    mapping[untrusted[0]] = seen_single
        for cloud_id, shape in wanted.items():
            if cloud_id in trusted:
                continue
            if mapping is False:
                existing = self.client.get_event(name, cloud_id)
                seen = _event_shape(existing) if existing is not None else None
            else:
                seen = mapping.get(cloud_id)
            if seen is None:
                continue  # nothing at that id: a safe first write
            if seen == shape or seen in history.get(cloud_id, ()):
                continue  # our own earlier write, or our own older revision
            self.store.mark_reason(cloud_id, "cloud id collision with existing AW data")
            self.store.set_bucket_state(sends[0][0]["device"], sends[0][0]["epoch"],
                                        sends[0][0]["bucket"],
                                        "blocked", "cloud id collision")
            outcome.blocked += 1
            return False
        return True

    def _verify(self, name: str, sends, stored=None) -> set[int]:
        """Read the batch back; only rows the datastore returns count as applied.

        The response body is *not* trusted as proof: a datastore that answers 200
        and stores nothing is exactly the failure this check exists for. The read
        is bounded to the batch's own time window, which is narrow because the
        queue is ordered by start time; ids missing from it fall back to a bounded
        number of single lookups.
        """
        expected = {row["cloud_id"]: row for row, _ in sends}
        verified: set[int] = set()
        try:
            window = self.client.events_in(
                name, min(r["start_ns"] for r, _ in sends), max(r["end_ns"] for r, _ in sends))
        except AwError:
            window = []
        for event in window:
            cloud_id = event.get("id")
            row = expected.get(cloud_id)
            if row is not None and _same_event(event, row):
                verified.add(cloud_id)
        missing = [cid for cid in expected if cid not in verified]
        for cloud_id in missing[:VERIFY_LOOKUPS]:
            try:
                single = self.client.get_event(name, cloud_id)
            except AwError:
                break
            if single is not None and _same_event(single, expected[cloud_id]):
                verified.add(cloud_id)
        return verified

    # -- reconciliation ----------------------------------------------------
    def reconcile(self, repair: bool = False, limit: int | None = None, *,
                  recover_missing: bool = False, deep: bool = False) -> dict:
        """Compare the projection state with AW. Default: report only.

        Three distinct modes, because a background pass must never be able to
        overwrite data it cannot prove it wrote:

        * ``repair=False, recover_missing=False`` (default): compare and block
          the affected buckets. No write reaches AW.
        * ``repair=False, recover_missing=True`` (the ``serve`` worker): re-send
          only rows a direct ``GET /events/<id>`` proved absent, so the write is
          a first write that destroys nothing. ``mismatched`` and ``foreign``
          always block; they are never touched here.
        * ``repair=True`` (operator ``reconcile --repair``): also rewrite rows
          that exist at a reserved id but drifted from the ledger. That is
          destructive by design and stays an explicit, manual decision.

        A bucket absent from AW (a datastore that lost its database answers
        404 on every bucket route) is rebuilt only in the two writable modes,
        and only through ``_recreate_bucket``'s proof. Report mode records the
        loss and blocks without writing.
        """
        mode = "repair" if repair else ("safe" if recover_missing else "report")
        with self._lock:
            report = {"buckets": {}, "missing": 0, "mismatched": 0, "foreign": 0,
                      "repaired": 0, "recovered": 0, "rebuilt": 0, "mode": mode,
                      "blocked": [], "error": None, "guard": None,
                      "frozen_ok": 0, "scanned": 0, "read_bytes": 0}
            try:
                report["guard"] = self.guard()
            except (AwError, ProjectionError) as exc:
                report["error"] = str(exc)
                report["guard"] = {"ok": False, "error": str(exc)}
                return report
            cloud_buckets = {row["cloud_bucket"]: row for row in self.store.buckets()}
            read_before = int(getattr(self.client, "bytes_read", 0) or 0)
            for name, cloud in sorted(cloud_buckets.items()):
                try:
                    detail = self._reconcile_bucket(cloud, mode, limit, deep=deep)
                except AwError as exc:
                    report["error"] = str(exc)
                    detail = {"error": str(exc), "retryable": exc.retryable}
                report["buckets"][name] = detail
                for key in ("missing", "mismatched", "foreign", "repaired", "recovered",
                            "rebuilt"):
                    report[key] += detail.get(key, 0)
                drift = (detail.get("missing", 0) + detail.get("mismatched", 0)
                         + detail.get("foreign", 0) + detail.get("unverified", 0))
                resolved = detail.get("repaired", 0) + detail.get("recovered", 0)
                if drift > resolved:
                    report["blocked"].append(name)
                if detail.get("frozen_ok"):
                    report["frozen_ok"] += 1
                if detail.get("scanned") or detail.get("frozen_fallback"):
                    report["scanned"] += 1
            report["read_bytes"] = (int(getattr(self.client, "bytes_read", 0) or 0)
                                    - read_before)
            return report

    def _reconcile_bucket(self, cloud: dict, mode: str, limit: int | None,
                          *, deep: bool = False) -> dict:
        device, epoch, bucket = cloud["device"], cloud["epoch"], cloud["bucket"]
        name = cloud["cloud_bucket"]
        detail = {"expected": 0, "missing": 0, "mismatched": 0,
                  "foreign": 0, "repaired": 0, "recovered": 0, "mode": mode}
        # r4.7.3: rows at or before the bucket's frozen watermark are history
        # that will never change again. They are checked with a row count and two
        # boundary reads (never paged, listed or fetched row by row), then
        # dropped from the scan, so a 5.74M-row archive costs a handful of
        # requests instead of ~500 MB per pass. Any disagreement falls back to
        # the full scan below with the same proof chain; nothing here weakens the
        # "never overwrite what we cannot prove we wrote" rule.
        frozen = 0 if deep else int(cloud.get("frozen_through_ns") or 0)
        detail["frozen_through_ns"] = frozen or None
        # A wiped AW answers 404 for every bucket route. That is an absent
        # bucket, not drift, so it is settled before any frozen probe: the
        # watermark never hides a missing datastore.
        if self.client.get_bucket(name) is None:
            expected = {row["cloud_id"]: row
                        for row in self.store.events_for(device, epoch, bucket)}
            detail["expected"] = len(expected)
            detail["bucket_missing"] = True
            detail["missing"] = len(expected)
            if not expected:
                return detail
            if mode == "report":
                detail["blocked"] = True
                self.store.set_bucket_state(device, epoch, bucket, "blocked",
                                            "cloud bucket missing (report mode)")
                return detail
            if not self._recreate_bucket(cloud, list(expected.values())):
                detail["blocked"] = True
                return detail
            detail["rebuilt"] = 1
            budget = len(expected) if limit is None else min(len(expected), limit)
            fixed = self._repair(list(expected.values())[:budget], trusted=False)
            detail["recovered"] = fixed
            if fixed < len(expected):
                self.store.set_bucket_state(device, epoch, bucket, "blocked",
                                            "recovery incomplete after bucket rebuild")
            else:
                self.store.set_bucket_state(device, epoch, bucket, "active", "")
            return detail
        expected = None
        if frozen:
            probe = cloud.get("frozen_probe") or ""
            if not probe:
                # r4.7.4: a watermark written by r4.7.3 has no captured boundary
                # rows. Capture them once here (the slow ordering happens once per
                # bucket after the upgrade) instead of on every pass.
                self.store.set_frozen(device, epoch, bucket, frozen)
                cloud = self.store.bucket_row(device, epoch, bucket) or cloud
                probe = cloud.get("frozen_probe") or ""
            stats = self.store.frozen_stats(device, epoch, bucket, frozen, probe)
            detail["expected"] = stats["total"]
            if stats["total"]:
                verdict = self._frozen_stats_check(name, stats)
                if verdict is True:
                    live = self.store.live_rows(device, epoch, bucket, frozen)
                    detail["frozen_ok"] = True
                    detail["frozen_rows"] = stats["total"] - len(live)
                    detail["live_rows"] = len(live)
                    if not live:
                        self.store.set_bucket_state(device, epoch, bucket, "active", "")
                        return detail
                    expected = {row["cloud_id"]: row for row in live}
                else:
                    detail["frozen_fallback"] = verdict
                    detail["scanned"] = True
                    if int(stats.get("total") or 0) > MAX_FULL_SCAN:
                        # r4.7.5: a failed probe on a large archive must not send
                        # the whole bucket through ``events_for``. It is re-checked
                        # in real time segments instead, with the same proofs.
                        return self._scan_segments(cloud, mode, limit, detail, stats)
        if expected is None:
            expected = {row["cloud_id"]: row
                        for row in self.store.events_for(device, epoch, bucket)}
            detail["expected"] = len(expected)
        if not expected:
            return detail
        # One nanosecond of headroom on both ends: a row sitting exactly on the
        # global boundary would be returned clipped to it, so a change beyond
        # that boundary could never be observed.
        start = min(row["start_ns"] for row in expected.values()) - 1
        end = max(max(row["end_ns"], row["start_ns"]) for row in expected.values()) + 1
        window = RECONCILE_WINDOW_NS
        span = max(end - start, 1)
        windows = max(1, min(240, math.ceil(span / window)))
        step = math.ceil(span / windows)
        seen: dict[int, tuple[dict, int, int, bool]] = {}
        for index in range(windows):
            lo = start + index * step
            hi = min(end, lo + step) if index < windows - 1 else end
            if hi < lo:
                continue
            for event in self.client.events_in(name, lo, hi):
                cloud_id = event.get("id")
                row = expected.get(cloud_id)
                if row is None:
                    continue
                # A window that fully contains the ledger row returns it
                # unclipped; prefer that copy over a clipped one.
                inside = row["start_ns"] >= lo and row["end_ns"] <= hi
                previous = seen.get(cloud_id)
                if previous is None or (inside and not previous[3]):
                    seen[cloud_id] = (event, lo, hi, inside)
        missing_rows: list[dict] = []
        mismatched_ids: set[int] = set()
        pending_seen: list[tuple[int, dict, dict, int, int]] = []
        unverified = 0
        # Rows whose latest revision has not been written yet (the source event
        # is still growing, or the projector simply has not reached them) are
        # not comparable: the ledger holds a newer payload than AW can possibly
        # hold. Judging them is what blocked every bucket that carries a
        # "current event" (r4.6.1). They are reported as ``awaiting`` and left
        # to the queue; only rows the ledger claims are durably applied are
        # checked for loss or drift.
        settled = {cloud_id: row for cloud_id, row in expected.items()
                   if int(row.get("applied_revision") or 0) >= int(row["revision"])}
        awaiting = len(expected) - len(settled)
        # A windowed query clips rows near its bounds, so presence must be
        # settled by a direct lookup that can answer 404 for that exact id.
        present = set(seen)
        absent = [(cloud_id, row) for cloud_id, row in expected.items()
                  if cloud_id not in present]
        clipped = [cloud_id for cloud_id, (_event, _lo, _hi, inside) in seen.items()
                   if not inside]
        total = self.client.event_count(name)
        probed_all = len(absent) <= MAX_RECONCILE_PROBES
        if not probed_all:
            if total == 0:
                # AW reports no rows at all, so every reserved id is free.
                # Only the settled rows are a loss; awaiting rows were simply
                # never written.
                missing_rows = [row for cloud_id, row in absent
                                if cloud_id in settled]
            else:
                # Too many lookups to prove anything this pass: block instead
                # of calling thousands of rows missing on a window artefact.
                # Awaiting rows carry no claim, so they cannot be the reason.
                unverified = len([1 for cloud_id, _row in absent if cloud_id in settled])
        else:
            for cloud_id, row in absent:
                event = self.client.get_event(name, cloud_id)
                if event is None:
                    if cloud_id in settled:
                        missing_rows.append(row)
                    continue
                present.add(cloud_id)
                if cloud_id in settled:
                    if not _same_event(event, row):
                        mismatched_ids.add(cloud_id)
                else:
                    pending_seen.append((cloud_id, row, event, 0, 0))
        # A row the window clipped has a shortened shape, so compare it by id
        # where the budget allows: the datastore answers that one unclipped and
        # a tampered row inside the window is still caught exactly. Only when
        # the clipped set is too large does the window copy have to stand in.
        probed_clipped: set[int] = set()
        if probed_all:
            budget_left = MAX_RECONCILE_PROBES - len(absent)
            for cloud_id in clipped[:max(0, budget_left)]:
                probed_clipped.add(cloud_id)
            for cloud_id in probed_clipped:
                row = expected[cloud_id]
                event = self.client.get_event(name, cloud_id)
                if event is None:
                    continue
                if cloud_id in settled:
                    if not _same_event(event, row):
                        mismatched_ids.add(cloud_id)
                else:
                    pending_seen.append((cloud_id, row, event, 0, 0))
        for cloud_id, (event, lo, hi, _inside) in seen.items():
            if cloud_id in probed_clipped:
                continue
            row = expected[cloud_id]
            if cloud_id in settled:
                if not _same_event_in_window(event, row, lo, hi):
                    mismatched_ids.add(cloud_id)
            else:
                pending_seen.append((cloud_id, row, event, lo, hi))
        if pending_seen:
            # An unwritten revision is not comparable to the row AW holds, but
            # a row that is neither the latest payload nor one of our own
            # recorded write shapes is not our older revision either: it is
            # foreign data squatting on a reserved id, and it must still block.
            history = self.store.write_history([item[0] for item in pending_seen])
            for cloud_id, row, event, lo, hi in pending_seen:
                shape = _event_shape(event)
                if shape is None:
                    mismatched_ids.add(cloud_id)
                    continue
                known = history.get(cloud_id, ())
                if shape == _row_shape(row) or shape in known:
                    continue
                if lo == hi == 0:
                    # Probed by id: the datastore returns the row unclipped.
                    mismatched_ids.add(cloud_id)
                    continue
                if shape == _clip_shape(_row_shape(row), lo, hi):
                    continue
                if any(shape == _clip_shape(item, lo, hi) for item in known):
                    continue
                mismatched_ids.add(cloud_id)
        mismatched_rows = [expected[cloud_id] for cloud_id in sorted(mismatched_ids)]
        if detail.get("frozen_ok"):
            # The frozen rows were never listed, so they are not in ``present``:
            # counting the whole bucket against the live segment reported every
            # frozen row as foreign, blocked the bucket and stopped its sync
            # (r4.7.3 regression, seen on a real 48k-row bucket). The frozen
            # segment is accounted for by the count band, so the foreign count is
            # arithmetic over the live segment only -- and the whole-bucket
            # listing below must not run either.
            detail["foreign"] = max(0, total - len(present)
                                    - int(detail.get("frozen_rows") or 0))
        elif probed_all and total > len(present):
            # Only meaningful once every expected id was either seen or probed:
            # an unprobed row would be counted as foreign.
            detail["foreign"] = total - len(present)
            if total <= MAX_FULL_SCAN:
                known = {event.get("id") for event in self.client.all_events(name)}
                detail["foreign"] = len([i for i in known if i not in expected])
        # Drift this pass cannot settle by itself: a row that is not ours, or
        # candidates too many to probe. Mismatched rows are *not* part of it in
        # repair mode: they are exactly what ``--repair`` rewrites, so counting
        # them here re-blocked the bucket right after a successful repair.
        return self._settle_reconcile(
            device, epoch, bucket, mode, limit, detail,
            missing_rows=missing_rows, mismatched_rows=mismatched_rows,
            unverified=unverified, awaiting=awaiting,
            foreign=int(detail.get("foreign") or 0))

    def _settle_reconcile(self, device: str, epoch: str, bucket: str, mode: str,
                          limit: int | None, detail: dict, *,
                          missing_rows: list[dict], mismatched_rows: list[dict],
                          unverified: int, awaiting: int, foreign: int,
                          missing_total: int | None = None,
                          mismatched_total: int | None = None) -> dict:
        """Record the findings and apply the mode's action.

        Shared by the whole-bucket scan and the r4.7.5 segment scan, so both
        reach the same verdict through the same proofs: the counts may be larger
        than the rows kept as repair candidates, and an incomplete repair still
        blocks the bucket.
        """
        missing_count = len(missing_rows) if missing_total is None else missing_total
        mismatched_count = (len(mismatched_rows) if mismatched_total is None
                            else mismatched_total)
        detail["missing"] = missing_count
        detail["mismatched"] = mismatched_count
        detail["awaiting"] = awaiting
        detail["foreign"] = foreign
        if unverified:
            detail["unverified"] = unverified
        # Drift this pass cannot settle by itself: a row that is not ours, or
        # candidates too many to probe. Mismatched rows are *not* part of it in
        # repair mode: they are exactly what ``--repair`` rewrites, so counting
        # them here re-blocked the bucket right after a successful repair.
        unsettleable = bool(foreign or unverified)
        ambiguous = bool(mismatched_count or unsettleable)
        if mode == "repair":
            problems = missing_rows + mismatched_rows
            if missing_count + mismatched_count:
                budget = len(problems) if limit is None else min(len(problems), limit)
                fixed = self._repair(problems[:budget], trusted=True)
                detail["repaired"] = fixed
                if fixed < missing_count + mismatched_count:
                    self.store.set_bucket_state(device, epoch, bucket, "blocked",
                                                "reconciliation drift unresolved")
                elif unsettleable:
                    self.store.set_bucket_state(
                        device, epoch, bucket, "blocked",
                        detail.get("segment_bound") or "foreign events present")
                else:
                    self.store.set_bucket_state(device, epoch, bucket, "active", "")
            elif unsettleable:
                self.store.set_bucket_state(
                    device, epoch, bucket, "blocked",
                    detail.get("segment_bound") or "foreign events present")
            else:
                self.store.set_bucket_state(device, epoch, bucket, "active", "")
        elif mode == "safe" and missing_count and not ambiguous:
            # AW lost rows (a crash): the ids are provably empty, so re-sending
            # them is a first write. No ``repair_ids`` are passed, which leaves
            # the ownership check in ``_preflight`` fully in force.
            budget = missing_count if limit is None else min(missing_count, limit)
            fixed = self._repair(missing_rows[:budget], trusted=False)
            detail["recovered"] = fixed
            if fixed < missing_count:
                self.store.set_bucket_state(device, epoch, bucket, "blocked",
                                            "recovery incomplete")
            else:
                self.store.set_bucket_state(device, epoch, bucket, "active", "")
        elif ambiguous:
            detail["blocked"] = True
            if detail.get("segment_bound"):
                reason = detail["segment_bound"]
            elif foreign:
                reason = "foreign events present"
            elif unverified:
                reason = "too many missing candidates to verify"
            else:
                reason = "reconciliation drift requires an explicit repair"
            self.store.set_bucket_state(device, epoch, bucket, "blocked", reason)
        elif missing_count:
            detail["blocked"] = True
            self.store.set_bucket_state(device, epoch, bucket, "blocked",
                                        "reconciliation drift detected")
        else:
            self.store.set_bucket_state(device, epoch, bucket, "active", "")
        return detail

    def _scan_segments(self, cloud: dict, mode: str, limit: int | None,
                       detail: dict, stats: dict) -> dict:
        """r4.7.5: re-check a frozen bucket one real time window at a time.

        The frozen probe failed, so the bucket has to be compared again -- but a
        5.74M-row archive cannot be materialised: r4.7.4 built ``expected`` from
        every row and then every id landed in ``seen``/``absent``/``missing`` and
        the process was killed. Here the bucket is walked in the same windows the
        AW reads already use, at most 30 days each, and a window whose rows exceed
        :data:`MAX_SEGMENT_ROWS` is bisected until one read carries at most that
        many rows: the real archive holds 5.74M rows inside 9 days, so a time
        window alone bounds nothing. A slice that cannot be cut any further, or
        one where rows still open from earlier slices already fill it, is not
        read at all: ``segment_bound`` is recorded and the bucket is reported
        unverified, so the failure is a block, never a load. A slice loads only
        its own ledger rows, compares them against that slice's events and keeps
        nothing but counters plus a bounded set of repair candidates.

        Every row is read once, in the slice its start falls in, and judged with
        the whole-bucket proofs: a windowed copy the datastore clipped is settled
        by a by-id read while the probe budget lasts, an absent id by the same
        read, and an unwritten revision against the recorded write shapes. The
        verdict is taken once, after the last slice: ``safe`` must not send a row
        it later finds it should not have, and a global mismatch or a foreign row
        still blocks before anything is written.
        """
        device, epoch, bucket = cloud["device"], cloud["epoch"], cloud["bucket"]
        name = cloud["cloud_bucket"]
        total = self.client.event_count(name)
        expected_total = int(stats.get("total") or 0)
        detail["expected"] = expected_total
        awaiting = int(stats.get("awaiting") or 0)
        keep = max(MAX_SEGMENT_PROBLEMS, limit or 0)
        missing_rows: list[dict] = []
        mismatched_rows: list[dict] = []
        counts = {"missing": 0, "mismatched": 0}
        present = covered = unverified = unprobed = 0
        probes = MAX_RECONCILE_PROBES

        def lost(row: dict) -> None:
            counts["missing"] += 1
            if len(missing_rows) < keep:
                missing_rows.append(row)

        def drifted(row: dict) -> None:
            counts["mismatched"] += 1
            if len(mismatched_rows) < keep:
                mismatched_rows.append(row)

        bounds = self.store.bounds(device, epoch, bucket)
        windows = 0
        start = end = step = 0
        if bounds is not None and expected_total:
            self.store.ensure_segment_index()
            start = int(bounds[0]) - 1
            end = max(int(bounds[1]), int(bounds[0])) + 1
            span = max(end - start, 1)
            windows = max(1, min(240, math.ceil(span / RECONCILE_WINDOW_NS)))
            step = math.ceil(span / windows)
        detail["segments"] = windows
        # Time windows are only the starting point: a slice holding more rows than
        # one read may carry is bisected until it does not, and a slice that still
        # does not fit is not read at all -- the bucket is reported unverified
        # instead of the archive being materialised. Rows are visited in time
        # order, and a row that started in an earlier slice is counted while it is
        # still open: the datastore returns every row overlapping the window, so
        # overlapping long events are part of the same bound, not extra.
        ranges = []
        for index in reversed(range(windows)):
            lo = start + index * step
            hi = end if index == windows - 1 else min(end, lo + step)
            if hi >= lo:
                ranges.append((lo, hi, index == windows - 1))
        open_ends: list[int] = []
        reads = 0
        bounded = True
        while ranges:
            lo, hi, inclusive = ranges.pop()
            while open_ends and open_ends[0] < lo:
                heapq.heappop(open_ends)
            # Room for one row past ``hi``: the datastore also returns a row that
            # starts exactly on the upper bound, and it must not be a surprise.
            rows_here = self.store.count_starting(device, epoch, bucket, lo, hi,
                                                 inclusive_hi=True)
            if not rows_here:
                continue
            if rows_here + len(open_ends) > MAX_SEGMENT_ROWS:
                if hi - lo > 1:
                    mid = lo + (hi - lo) // 2
                    ranges.append((mid, hi, inclusive))
                    ranges.append((lo, mid, False))
                    continue
                detail["segment_bound"] = (
                    "slice of %d ns needs a %d-row read (cap %d) and cannot be "
                    "cut further" % (hi - lo, rows_here + len(open_ends),
                                     MAX_SEGMENT_ROWS))
                bounded = False
                break
            events = self.client.events_in(name, lo, hi)
            reads += 1
            if len(events) > MAX_SEGMENT_ROWS:
                # The datastore holds more rows over this slice than the ledger
                # accounts for. Cutting again would only repeat the same size
                # read (the rows overlap it either way), so the pass stops
                # unverified rather than holding the answer.
                detail["segment_bound"] = (
                    "one read over %d ns returned %d rows (cap %d)"
                    % (hi - lo, len(events), MAX_SEGMENT_ROWS))
                bounded = False
                break
            rows = self.store.segment_rows(device, epoch, bucket, lo, hi,
                                           inclusive_hi=inclusive)
            covered += len(rows)
            for row in rows:
                heapq.heappush(open_ends, int(row["end_ns"]))
            if not rows:
                continue
            by_id: dict[int, dict] = {}
            for event in events:
                by_id.setdefault(event.get("id"), event)
            pending: list[tuple[int, dict, dict, int, int]] = []
            for row in rows:
                cloud_id = row["cloud_id"]
                settled = (int(row.get("applied_revision") or 0)
                           >= int(row["revision"]))
                event = by_id.get(cloud_id)
                if event is None:
                    if total == 0:
                        # AW reports no rows at all, so every reserved id is free
                        # and only a settled row is a loss.
                        if settled:
                            lost(row)
                        continue
                    if probes <= 0:
                        unprobed += 1
                        if settled:
                            unverified += 1
                        continue
                    probes -= 1
                    event = self.client.get_event(name, cloud_id)
                    if event is None:
                        if settled:
                            lost(row)
                        continue
                    present += 1
                    if not settled:
                        pending.append((cloud_id, row, event, 0, 0))
                    elif not _same_event(event, row):
                        drifted(row)
                    continue
                present += 1
                if not settled:
                    pending.append((cloud_id, row, event, lo, hi))
                    continue
                if row["end_ns"] <= hi:
                    # The slice holds this row whole: compare it unclipped.
                    if not _same_event_in_window(event, row, lo, hi):
                        drifted(row)
                elif probes > 0:
                    # A clipped copy hides the part cut away past ``hi``, so read
                    # the row by id while the budget lasts.
                    probes -= 1
                    probe = self.client.get_event(name, cloud_id)
                    if probe is None:
                        if not _same_event_in_window(event, row, lo, hi):
                            drifted(row)
                    elif not _same_event(probe, row):
                        drifted(row)
                elif not _same_event_in_window(event, row, lo, hi):
                    drifted(row)
            if pending:
                history: dict[int, set[tuple[int, int, str]]] = {}
                for at in range(0, len(pending), SEGMENT_SQL_BATCH):
                    chunk = pending[at:at + SEGMENT_SQL_BATCH]
                    history.update(self.store.write_history(
                        [item[0] for item in chunk]))
                for cloud_id, row, event, plo, phi in pending:
                    # An unwritten revision is not comparable to the row AW holds,
                    # but a row that is neither the latest payload nor one of our
                    # own recorded write shapes is foreign data squatting on a
                    # reserved id, and it must still block.
                    shape = _event_shape(event)
                    if shape is None:
                        drifted(row)
                        continue
                    known = history.get(cloud_id, ())
                    if shape == _row_shape(row) or shape in known:
                        continue
                    if plo == phi == 0:
                        drifted(row)
                        continue
                    if shape == _clip_shape(_row_shape(row), plo, phi):
                        continue
                    if any(shape == _clip_shape(item, plo, phi) for item in known):
                        continue
                    drifted(row)
        detail["reads"] = reads
        gap = expected_total - covered
        if gap:
            # Every row starts inside exactly one slice; a shortfall means the
            # read missed rows (or the pass stopped early), so the bucket is not
            # proven clean.
            detail["segment_gap"] = gap
            unverified += abs(gap)
        foreign = 0
        if bounded and not unprobed and not gap and total > present:
            foreign = total - present
        return self._settle_reconcile(
            device, epoch, bucket, mode, limit, detail,
            missing_rows=self.store.full_rows(missing_rows),
            mismatched_rows=self.store.full_rows(mismatched_rows),
            unverified=unverified, awaiting=awaiting, foreign=foreign,
            missing_total=counts["missing"], mismatched_total=counts["mismatched"])

    def _aw_event_ids(self) -> set[int] | None:
        """Every event id AW currently holds, or ``None`` when not provable.

        ``events.id`` is one global rowid space, so a reserved id this bucket
        needs could still be held by a row in another bucket; proving the ids
        free therefore means enumerating AW's ids, not just this bucket's.
        """
        present: set[int] = set()
        for name in self.client.list_buckets():
            count = self.client.event_count(name)
            if count <= 0:
                continue
            if len(present) + count > MAX_FULL_SCAN:
                return None
            for event in self.client.all_events(name):
                event_id = event.get("id")
                if isinstance(event_id, bool) or not isinstance(event_id, int):
                    return None
                present.add(event_id)
        return present

    def _recreate_bucket(self, cloud: dict, rows: list[dict]) -> bool:
        """Rebuild one cloud bucket AW lost, or refuse and block the bucket.

        A create is safe only when both facts are proven, never assumed:

        * the metadata equals the one the ledger recorded for this source
          bucket, so a bucket is never rebuilt from local memory or from a
          copy whose metadata drifted;
        * every reserved id those rows need is absent from AW's whole id
          space, because ``INSERT OR REPLACE`` would destroy a row that
          holds one of them.

        Anything unproven records a reason, blocks the bucket and returns
        ``False``; the caller reports it and writes nothing.
        """
        device, epoch, bucket = cloud["device"], cloud["epoch"], cloud["bucket"]
        name = cloud["cloud_bucket"]
        try:
            stored = json.loads(cloud["metadata"])
        except (TypeError, ValueError):
            stored = None
        ledger_metadata = self.ledger.bucket_metadata(device, epoch, bucket)
        if ledger_metadata is None or stored != ledger_metadata:
            self.store.set_bucket_state(
                device, epoch, bucket, "blocked",
                "cloud bucket metadata cannot be proven from the ledger")
            return False
        held = self._aw_event_ids()
        if held is None:
            self.store.set_bucket_state(
                device, epoch, bucket, "blocked",
                "too many AW events to prove the reserved ids free")
            return False
        clash = sorted({int(row["cloud_id"]) for row in rows} & held)
        if clash:
            self.store.set_bucket_state(
                device, epoch, bucket, "blocked",
                f"reserved id {clash[0]} is held by another AW row")
            return False
        created = self.client.create_bucket(name, ledger_metadata, {
            "aw_cloud_sync": {"device": device, "epoch": epoch,
                              "source_bucket": bucket},
        })
        if created == "existing":
            # Another writer created it between the read and this create.
            existing = self.client.get_bucket(name)
            if not existing or any(existing.get(field) != ledger_metadata[field]
                                   for field in ("type", "client", "hostname")):
                self.store.set_bucket_state(
                    device, epoch, bucket, "blocked",
                    "cloud bucket exists with different metadata")
                return False
        with self.store.connect() as db:
            db.execute("UPDATE cloud_buckets SET ready=1"
                       " WHERE device=? AND epoch=? AND bucket=?",
                       (device, epoch, bucket))
        return True

    def _repair(self, rows: list[dict], *, trusted: bool) -> int:
        """Re-send rows from the ledger.

        ``trusted`` is the operator's explicit ``--repair``: it lets the write
        replace content that already exists at the reserved id. The automatic
        path passes ``trusted=False``, so ``_preflight`` still refuses to
        overwrite anything it cannot prove this projector wrote.
        """
        fixed = 0
        for row in rows:
            with self.store.connect() as db:
                db.execute("UPDATE cloud_events SET applied_revision=0 WHERE cloud_id=?",
                           (row["cloud_id"],))
            row["applied_revision"] = 0
        groups = self._groups(rows)
        for (device, epoch, bucket), group in groups.items():
            cloud = self.store.bucket_row(device, epoch, bucket)
            outcome = PushResult()
            try:
                self._prepare_bucket(device, epoch, bucket, cloud)
                self._send_bucket(cloud["cloud_bucket"], group, outcome,
                                  repair_ids=({row["cloud_id"] for row in group}
                                              if trusted else None))
            except (AwError, ProjectionError):
                continue
            fixed += outcome.applied
        return fixed

    # -- r4.7 device settings ----------------------------------------------
    #: A value the datastore presents differently right after we wrote it is not
    #: rewritten again inside this window (normalisation, not drift).
    #: r4.7.2: no time-based grace. Drift is decided by comparing the live
    #: value with the echo the datastore returned after our own write, so a
    #: tampered or wiped target is repaired on the next pass (<= one interval).

    def sync_settings(self) -> dict:
        """Project the newest settings snapshot per device onto ActivityWatch.

        Settings are a separate, latest-value channel: no revisions, no history.
        The target's current value is read every pass, so a rebuilt/wiped
        datastore is filled again automatically. Nothing here can fail the event
        projection: the caller records the error and the event path is separate.
        """
        result = {"checked": 0, "written": 0, "unchanged": 0, "skipped": 0,
                  "error": None, "keys": {}}
        try:
            rows = self.ledger.device_settings()
        except Exception as exc:  # a ledger problem is reported, never raised
            result["error"] = f"settings unavailable ({type(exc).__name__})"
            return result
        # A set has to exist before it can be activated, and ``classes`` is what
        # the Activity page renders: write in the documented order.
        rank = {key: index for index, key in enumerate(SETTINGS_ORDER)}
        rows.sort(key=lambda row: (rank.get(row["key"], len(rank)),
                                   row["device"], row["key"]))
        for row in rows:
            key, device = row["key"], row["device"]
            result["checked"] += 1
            try:
                value = json.loads(row["payload"])
            except (ValueError, TypeError):
                result["skipped"] += 1
                result["error"] = f"settings {key}: stored payload is not JSON"
                continue
            problem = setting_problem(key, value)
            if problem:
                # Never overwrite the target with something unusable; the last
                # good value stays and the reason is visible on the health page.
                result["skipped"] += 1
                result["keys"][key] = problem
                result["error"] = f"settings {key}: {problem}"
                try:
                    self.store.note_setting(device, key, row["digest"],
                                            written=False, error=problem)
                except Exception:
                    pass
                continue
            try:
                current = self.client.get_setting(key)
            except AwError as exc:
                result["error"] = f"settings {key}: {exc}"
                continue
            if current is not None and canonical(current) == row["payload"]:
                result["unchanged"] += 1
                try:
                    self.store.note_setting(device, key, row["digest"], written=False)
                except Exception:
                    pass
                continue
            state = {}
            try:
                state = self.store.setting_state(device, key) or {}
            except Exception:
                state = {}
            if current is not None and state.get("written_digest") == row["digest"]:
                echo = state.get("echo_payload") or ""
                if echo and canonical(current) == echo:
                    # This very snapshot was written, and the datastore still
                    # returns exactly what it returned then: normalisation, not
                    # drift. Anything else (including a wipe) is rewritten now.
                    result["unchanged"] += 1
                    continue
            try:
                self.client.set_setting(key, value)
            except AwError as exc:
                result["error"] = f"settings {key} write failed: {exc}"
                try:
                    self.store.note_setting(device, key, row["digest"],
                                            written=False, error=str(exc))
                except Exception:
                    pass
                continue
            result["written"] += 1
            echo_payload = self._setting_echo(key, row["payload"])
            try:
                self.store.note_setting(device, key, row["digest"], written=True,
                                        echo_payload=echo_payload)
            except Exception:
                pass
        return result

    def _setting_echo(self, key: str, sent_payload: str) -> str:
        """Canonical value the datastore holds right after our write.

        If the read-back fails we keep what we sent: the write was accepted, so
        assuming it stuck means the next rewrite happens on a real change
        instead of on a failed probe.
        """
        try:
            stored = self.client.get_setting(key)
        except AwError:
            return sent_payload
        if stored is None:
            return sent_payload
        return canonical(stored)

    # -- r4.7.3 frozen watermark -------------------------------------------
    def _frozen_stats_check(self, name: str, stats: dict):
        """Count band plus the two boundary rows; True or a reason string.

        Uses only ``event_count`` and two window reads over the boundary rows'
        own intervals: the cost does not grow with the size of the archive.
        """
        total = self.client.event_count(name)
        low = stats["total"] - stats["awaiting"]
        if not low <= total <= stats["total"]:
            return f"count {total} outside [{low}, {stats['total']}]"
        first, last = stats.get("first"), stats.get("last")
        if first is not None and not self._edge_matches(name, first):
            return "first row differs"
        if last is not None and last is not first and not self._edge_matches(name, last):
            return "last row differs"
        return True

    def _edge_matches(self, name: str, row: dict) -> bool:
        """Read just this row's interval and compare it exactly.

        The window listing is positional and bounded, so a row whose interval is
        busy can fall outside it: on the real archive the 5.74M-row bucket's last
        frozen row overlaps 306 rows and ranks 193rd, so it is never in the 50
        returned and every pass read "last row differs" and paid a 240-second
        fallback. Missing from that listing is not evidence of drift, so the row
        is then read by id -- one small request, only when the listing did not
        settle it, and the by-id copy is unclipped so it is compared with the
        exact shape rather than with a clipped one. A failed or absent read still
        answers "no", which keeps the conservative fallback.
        """
        start_ns, end_ns = int(row["start_ns"]), int(row["end_ns"])
        try:
            events = self.client.edge_events(name, start_ns, end_ns)
        except AwError:
            return False
        for event in events:
            if event.get("id") == row["cloud_id"]:
                return _same_event_in_window(event, row, start_ns, max(start_ns, end_ns))
        try:
            event = self.client.get_event(name, row["cloud_id"])
        except AwError:
            return False
        return event is not None and _same_event(event, row)

    # -- status ------------------------------------------------------------
    def status(self) -> dict:
        counts = self.store.counts()
        blocked = [row["cloud_bucket"] for row in self.store.buckets("blocked")]
        try:
            settings = self.store.settings_summary()
        except Exception:
            settings = {"keys": 0, "errors": 0}
        return {"events": counts, "buckets": len(self.store.buckets()),
                "blocked": blocked, "settings": settings}


def _event_shape(event: dict) -> tuple[int, int, str] | None:
    """The comparable shape of an AW row: start, end and data digest."""
    try:
        start = timestamp_ns(event["timestamp"])
        end = start + duration_ns(event["duration"])
        return (start, end, data_digest(event["data"]))
    except (KeyError, TypeError, Unprojectable, ValueError):
        return None


def _row_shape(row: dict) -> tuple[int, int, str]:
    return (int(row["start_ns"]), int(row["end_ns"]), row["data_digest"])


def _same_event(event: dict, row: dict) -> bool:
    """Compare an AW event to the pinned projection row, exactly in nanoseconds."""
    try:
        if isinstance(event.get("id"), bool) or event.get("id") != row["cloud_id"]:
            return False
        start = timestamp_ns(event["timestamp"])
        end = start + duration_ns(event["duration"])
        return (start == row["start_ns"] and end == row["end_ns"]
                and data_digest(event["data"]) == row["data_digest"])
    except (KeyError, TypeError, Unprojectable, ValueError):
        return False


def _clip_shape(shape: tuple[int, int, str], lo: int, hi: int):
    """The shape a window query returns for a pinned row, clipped to [lo, hi]."""
    start, end, digest = shape
    if end < lo or start > hi:
        return None
    return (max(start, lo), min(end, hi), digest)


def _same_event_in_window(event: dict, row: dict, lo: int, hi: int) -> bool:
    """Compare a row returned inside [lo, hi] with the pinned projection row.

    ``GET /events?start&end`` clips: a row that starts before the window comes
    back with ``timestamp == lo`` and its duration shortened, and one that ends
    after it comes back with ``end == hi``. Comparing that clipped copy with the
    unclipped ledger row reported every long event straddling a window boundary
    as drift — the afk bucket (hours-long rows, 32,658 of them) blocked itself
    on 21 rows and never cleared (2026-11-25).

    So a window read is accepted when it equals either the real row or its exact
    clipped form. Both are pinned to this id and the data digest must still
    match, so a tampered row is still reported: only the part that the window
    provably cut away is ignored, and every row is also read unclipped in the
    window that contains it whenever such a window exists.
    """
    if _same_event(event, row):
        return True
    try:
        if isinstance(event.get("id"), bool) or event.get("id") != row["cloud_id"]:
            return False
        start = timestamp_ns(event["timestamp"])
        end = start + duration_ns(event["duration"])
        digest = data_digest(event["data"])
    except (KeyError, TypeError, Unprojectable, ValueError):
        return False
    return (start, end, digest) == _clip_shape(_row_shape(row), lo, hi)


class ProcessLock:
    """One projector per data directory, so two replicas cannot interleave.

    POSIX uses ``flock``; Windows uses ``msvcrt.locking`` on the first byte, which
    is what the service already relies on for the device lock. Without the
    fallback the module refuses to even import there (``projection.py`` used a
    top-level ``import fcntl``), which read as "the receiver does not work on
    Windows" rather than "the receiver is not supported there".
    """

    def __init__(self, path: str | Path):
        self.path = str(path)
        self._handle = None
        self._windows = os.name == "nt"

    def _lock(self, handle, *, unlock: bool = False) -> None:
        if self._windows:  # pragma: no cover - exercised on Windows only
            import msvcrt
            handle.seek(0)
            msvcrt.locking(handle.fileno(),
                           msvcrt.LK_UNLCK if unlock else msvcrt.LK_NBLCK, 1)
        else:
            fcntl.flock(handle.fileno(),
                        fcntl.LOCK_UN if unlock else fcntl.LOCK_EX | fcntl.LOCK_NB)

    def __enter__(self):
        Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        self._handle = open(self.path, "a+")
        try:
            self._lock(self._handle)
        except OSError:
            self._handle.close()
            self._handle = None
            raise ProjectionError("another projector holds the data directory lock")
        return self

    def __exit__(self, *_exc):
        if self._handle is not None:
            try:
                self._lock(self._handle, unlock=True)
            finally:
                self._handle.close()
                self._handle = None
        return False
