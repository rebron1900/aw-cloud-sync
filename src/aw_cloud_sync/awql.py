"""AWQL (query2) over the DuckDB projection, read-only.

ActivityWatch's own query language ships as ``aw-core`` (``aw_query`` +
``aw_datastore`` + ``aw_transform``, MPL-2.0). Re-implementing the parser and
its ~40 functions would be a fork with a different bug set, so this module adds
only the one piece ``aw-core`` cannot supply: an ``AbstractStorage`` whose
``get_events`` reads the r5 projection through :class:`~aw_cloud_sync.duckstore.DuckReader`.

Three properties matter here:

* **Read-only.** Every write method raises :class:`StorageReadOnly`; nothing in
  an AWQL program can reach the ledger, the projection or a bucket.
* **One bucket id, many rows.** The projection keys events by
  ``(device, epoch, bucket)``; a bucket id can exist under two devices (a
  re-installed watcher, an imported epoch). ``get_events`` merges them and sorts
  by ``start_ns``, which is what a query assumes.
* **Bounded.** A period reads at most :data:`MAX_PERIOD_EVENTS` source events and
  runs at most :data:`MAX_PERIOD_SECONDS` wall clock. Exceeding either raises
  :class:`QueryTooLarge` *before* a partial answer can be returned.

``aw-core`` is optional at import time: a deployment without it answers 501 for
``POST /api/0/query/`` instead of failing to start.
"""
from __future__ import annotations

import time
from datetime import datetime, timedelta, timezone
from typing import Any, Iterable, Sequence

#: Source events one timeperiod may read. 200 000 is ~1.3x the busiest day of
#: the 3 M-row baseline, so a legitimate activity query fits and a whole-store
#: scan does not.
MAX_PERIOD_EVENTS = 200_000
#: Wall clock one timeperiod may take.
MAX_PERIOD_SECONDS = 20.0
#: Timeperiods per request; aw-webui sends one.
MAX_PERIODS = 64
#: Page size while streaming one bucket out of the projection.
PAGE = 5_000

NS = 1_000_000_000
UTC = timezone.utc


class QueryFailed(Exception):
    """A program the engine refused (syntax, unknown variable, bad function)."""

    def __init__(self, kind: str, message: str):
        super().__init__(message)
        self.kind = kind
        self.message = message


class QueryTooLarge(QueryFailed):
    """A period that would read too much or run too long."""


class StorageReadOnly(QueryFailed):
    """A program that tried to write."""

    def __init__(self, message: str = "the projection is read-only for AWQL"):
        super().__init__("StorageReadOnly", message)


class QueryUnavailable(QueryFailed):
    """``aw-core`` is not installed in this deployment."""

    def __init__(self, message: str = "AWQL is not installed on this server"):
        super().__init__("QueryUnavailable", message)


# --------------------------------------------------------------------------
# time
# --------------------------------------------------------------------------


def _parse_instant(text: str) -> datetime:
    """An RFC 3339 instant with an offset, or ``QueryFailed``."""
    if not isinstance(text, str) or not text.strip():
        raise QueryFailed("QueryParseException", "timeperiod must be start/end")
    value = text.strip()
    if value.endswith(("z", "Z")):
        value = value[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        raise QueryFailed("QueryParseException",
                          f"invalid instant: {text}") from None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    return parsed.astimezone(UTC)


def parse_period(text: str) -> tuple[datetime, datetime]:
    """``"start/end"`` -> two aware UTC datetimes (the aw-server Python shape)."""
    if not isinstance(text, str) or text.count("/") != 1:
        raise QueryFailed("QueryParseException",
                          f"timeperiod must be start/end: {text!r}")
    start_text, end_text = text.split("/")
    start, end = _parse_instant(start_text), _parse_instant(end_text)
    if end <= start:
        raise QueryFailed("QueryParseException", "timeperiod end must be after start")
    return start, end


def to_ns(moment: datetime) -> int:
    delta = moment.astimezone(UTC) - datetime(1970, 1, 1, tzinfo=UTC)
    return (delta.days * 86_400 + delta.seconds) * NS + delta.microseconds * 1_000


# --------------------------------------------------------------------------
# serialisation
# --------------------------------------------------------------------------


def serialize(value: Any) -> Any:
    """A query result as JSON: events as ``{timestamp, duration, data}``.

    ``Event`` is a ``dict`` subclass, so it is tested first; ``duration`` is a
    ``timedelta`` and becomes float seconds, which is what the contract and every
    AW client expect.
    """
    from aw_core.models import Event

    if isinstance(value, Event):
        return {"timestamp": value.timestamp.astimezone(UTC).isoformat(),
                "duration": value.duration.total_seconds(),
                "data": serialize(value.data)}
    if isinstance(value, dict):
        return {str(key): serialize(item) for key, item in value.items()}
    if isinstance(value, (list, tuple, set)):
        return [serialize(item) for item in value]
    if isinstance(value, datetime):
        return value.astimezone(UTC).isoformat()
    if isinstance(value, timedelta):
        return value.total_seconds()
    return value


# --------------------------------------------------------------------------
# the read-only storage adapter
# --------------------------------------------------------------------------


def _storage_class():
    from aw_datastore.storages.abstract import AbstractStorage

    class DuckStorage(AbstractStorage):
        """``AbstractStorage`` over :class:`DuckReader`; writes are refused."""

        sid = "aw-cloud-sync-duckdb-readonly"

        def __init__(self, reader, testing: bool = False, *,
                     deadline: float | None = None,
                     max_events: int = MAX_PERIOD_EVENTS):
            self.testing = bool(testing)
            self._reader = reader
            self._deadline = deadline
            self._max_events = max_events
            self.events_read = 0

        # -- reads -----------------------------------------------------
        def buckets(self) -> dict[str, dict]:
            return {row["id"]: self.get_metadata(row["id"])
                    for row in self._reader.bucket_summary() if row.get("id")}

        def get_metadata(self, bucket_id: str) -> dict:
            for row in self._reader.bucket_summary():
                if row.get("id") != bucket_id:
                    continue
                meta = {"type": str(row.get("type") or ""),
                        "client": str(row.get("client") or ""),
                        "hostname": str(row.get("hostname") or ""),
                        "created": _iso(row.get("first_ns"))}
                data = row.get("data")
                if isinstance(data, dict):
                    meta["data"] = data
                return meta
            raise KeyError(bucket_id)

        def get_event(self, bucket_id: str, event_id: int):
            from aw_core.models import Event

            for device, epoch in self._reader.bucket_keys(bucket_id):
                for row in self._reader.iter_bucket_events(
                        device, epoch, bucket_id, -(2 ** 62), 2 ** 62 - 1):
                    if str(row.get("event_id")) == str(event_id):
                        return self._event(row)
            return None

        def get_events(self, bucket_id: str, limit: int,
                       starttime: datetime | None = None,
                       endtime: datetime | None = None):
            keys = self._reader.bucket_keys(bucket_id)
            if not keys:
                raise KeyError(bucket_id)
            lo = to_ns(starttime) if starttime is not None else -(2 ** 62)
            hi = to_ns(endtime) if endtime is not None else 2 ** 62 - 1
            rows: list[Any] = []
            for device, epoch in keys:
                for row in self._reader.iter_bucket_events(
                        device, epoch, bucket_id, lo, hi, PAGE):
                    self.events_read += 1
                    if self.events_read > self._max_events:
                        raise QueryTooLarge(
                            "QueryTooLarge",
                            f"timeperiod reads more than {self._max_events} source events")
                    if self.events_read % 512 == 0:
                        self._check_deadline()
                    rows.append(self._event(row))
            self._check_deadline()
            rows.sort(key=lambda event: event.timestamp)
            if limit is not None and limit >= 0:
                # AW's storages return the newest ``limit`` events.
                rows = rows[-limit:] if limit else []
            return rows

        def get_eventcount(self, bucket_id: str,
                           starttime: datetime | None = None,
                           endtime: datetime | None = None) -> int:
            lo = to_ns(starttime) if starttime is not None else -(2 ** 62)
            hi = to_ns(endtime) if endtime is not None else 2 ** 62 - 1
            return int(self._reader.count_window(lo, hi, bucket=bucket_id))

        # -- writes ----------------------------------------------------
        def create_bucket(self, *args, **kwargs):
            raise StorageReadOnly()

        def update_bucket(self, *args, **kwargs):
            raise StorageReadOnly()

        def delete_bucket(self, *args, **kwargs):
            raise StorageReadOnly()

        def insert_one(self, *args, **kwargs):
            raise StorageReadOnly()

        def delete(self, *args, **kwargs):
            raise StorageReadOnly()

        def replace(self, *args, **kwargs):
            raise StorageReadOnly()

        def replace_last(self, *args, **kwargs):
            raise StorageReadOnly()

        # -- helpers ---------------------------------------------------
        def _check_deadline(self) -> None:
            if self._deadline is not None and time.monotonic() > self._deadline:
                raise QueryTooLarge(
                    "QueryTooLarge",
                    f"timeperiod runs longer than {MAX_PERIOD_SECONDS:g} s")

        @staticmethod
        def _event(row):
            from aw_core.models import Event

            start_ns = int(row["start_ns"])
            end_ns = int(row["end_ns"])
            data = row.get("data")
            if isinstance(data, str) and data:
                import json

                try:
                    parsed = json.loads(data)
                except ValueError:
                    parsed = None
                data = parsed if isinstance(parsed, dict) else {}
            elif not isinstance(data, dict):
                data = {}
            event = Event(id=str(row.get("event_id") or ""),
                          timestamp=_dt(start_ns),
                          duration=timedelta(seconds=max(0, end_ns - start_ns) / NS),
                          data=data)
            return event

    return DuckStorage


def _dt(ns: int) -> datetime:
    return datetime(1970, 1, 1, tzinfo=UTC) + timedelta(microseconds=int(ns) // 1_000)


def _iso(ns) -> str | None:
    if not isinstance(ns, int) or ns <= 0:
        return None
    return _dt(ns).isoformat()


# --------------------------------------------------------------------------
# running a program
# --------------------------------------------------------------------------


def run_query(reader, statements: Sequence[str] | str,
              timeperiods: Sequence[str], *, name: str = "ad-hoc",
              max_events: int = MAX_PERIOD_EVENTS,
              max_seconds: float = MAX_PERIOD_SECONDS) -> list[Any]:
    """Run one AWQL program once per timeperiod; ``[result, ...]``.

    ``reader`` is a ``DuckReader`` (or anything with ``bucket_keys``,
    ``bucket_summary``, ``iter_bucket_events`` and ``count_window``). The
    datastore is built per period so the guards' counters start at zero and one
    oversized period cannot exhaust the budget of the next.
    """
    try:
        from aw_datastore import Datastore
        from aw_query import query as run_program
        from aw_query.exceptions import QueryException
    except ImportError as exc:  # pragma: no cover - depends on the install
        raise QueryUnavailable(f"AWQL is not installed: {exc.name}") from None

    text = statements if isinstance(statements, str) else "\n".join(statements)
    if not isinstance(text, str) or not text.strip():
        raise QueryFailed("QueryParseException", "query is empty")
    if not timeperiods:
        raise QueryFailed("QueryParseException", "timeperiods is empty")
    if len(timeperiods) > MAX_PERIODS:
        raise QueryFailed("QueryParseException",
                          f"at most {MAX_PERIODS} timeperiods per request")

    storage_class = _storage_class()
    results: list[Any] = []
    for period in timeperiods:
        start, end = parse_period(period)
        deadline = time.monotonic() + max_seconds
        datastore = Datastore(
            lambda testing=False, **kwargs: storage_class(
                reader, testing=testing, deadline=deadline, max_events=max_events))
        try:
            result = run_program(name, text, start, end, datastore)
        except (QueryTooLarge, StorageReadOnly, QueryUnavailable):
            raise
        except QueryException as exc:
            raise QueryFailed(type(exc).__name__, str(exc)) from None
        if time.monotonic() > deadline:
            raise QueryTooLarge("QueryTooLarge",
                                f"timeperiod runs longer than {max_seconds:g} s")
        results.append(serialize(result))
    return results
