"""Read-only REST forwarding in front of the cloud ActivityWatch server (r4.8).

The ingress receiver owns authenticated *upload*. This module is the opposite
direction and must never be able to widen it: a reader token can only reach a
small, fixed set of AW read endpoints, it is hashed separately from the device
credentials, and it can never POST events or settings.

Threat model, in the order the checks run:

* An unauthenticated caller learns only 401.
* An authenticated caller that asks for anything outside the allow-list learns
  403 -- including every ``/v1`` upload route, so this proxy can be placed in
  front of the receiver without shadowing device uploads.
* A reader may be scoped to a bucket allow-list and/or to a history floor. Any
  endpoint whose answer cannot be *proved* to stay inside that scope is
  refused instead of being filtered heuristically; in particular no attempt is
  made to understand an AW query or an export document.
* Paths are matched as exact segment lists after rejecting percent-encoding,
  backslashes, empty, ``.`` and ``..`` segments, so a prefix test can never be
  fooled by ``/api/0/buckets/../export`` or ``%2e%2e``.
* Upstream credentials are the configured AW token; the caller's
  ``Authorization`` header is never forwarded.

Output is forwarded with ``http.client``: gzip/br bodies are passed through
undecoded, exports are streamed (never buffered), and hop-by-hop headers --
including the ones named by ``Connection`` -- are dropped. Every handled
request produces exactly one audit line::

    reader=<id> METHOD <path> status=<code> ms=<ms> bytes=<bytes>

The path in that line is the normalised path only. Query strings, request
bodies and filter contents never enter it.
"""
from __future__ import annotations

from collections import deque
from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import hmac
import http.client
import json
import logging
import re
import ssl
import threading
import time
from typing import Mapping
from urllib.parse import unquote, urlencode, urlsplit

LOG = logging.getLogger("aw_cloud_sync.read_proxy")

#: One ``POST /api/0/query/`` document. Queries are opaque to this module.
MAX_QUERY_BODY = 256 * 1024
#: ``/buckets/<id>/events`` without ``limit`` asks for this many rows ...
DEFAULT_EVENTS_LIMIT = 1000
#: ... and a caller may not ask for more than this.
MAX_EVENTS_LIMIT = 10000
#: Whole-request budget for the two expensive routes (query, export).
REQUEST_DEADLINE = 30.0
#: Rolling per-reader budget for query/export.
RATE_WINDOW = 60.0
RATE_MAX = 30
#: Buffered bucket-list / error bodies are small; refuse anything larger.
MAX_BUFFER = 4 * 1024 * 1024

_IDENTIFIER = re.compile(r"[A-Za-z0-9_.:-]{1,160}\Z")
_READER_NAME = re.compile(r"[A-Za-z0-9_.:-]{1,64}\Z")
_QUERY_KEY = re.compile(r"[A-Za-z0-9_.-]{1,64}\Z")
_LIMIT = re.compile(r"[0-9]{1,6}\Z")
_HEX64 = re.compile(r"[0-9a-fA-F]{64}\Z")
_EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)

#: Sentinel: a credential that is valid for upload but has no read right.
_DEVICE_DENIED = object()

HOP_BY_HOP = frozenset({
    "connection", "keep-alive", "proxy-authenticate", "proxy-authorization",
    "te", "trailer", "transfer-encoding", "upgrade",
})
#: Never echoed back, whatever the upstream says.
_STRIP_RESPONSE = HOP_BY_HOP | {"set-cookie", "server", "cache-control", "content-length"}


def _nano(text: str) -> int | None:
    """Parse an RFC 3339 instant the way AW does, or ``None``."""
    if not isinstance(text, str) or not 8 <= len(text) <= 40:
        return None
    stamp = text[:-1] + "+00:00" if text[-1:] in ("z", "Z") else text
    try:
        parsed = datetime.fromisoformat(stamp)
    except (TypeError, ValueError):
        return None
    if parsed.tzinfo is None:
        return None
    delta = parsed.astimezone(timezone.utc) - _EPOCH
    return (delta.days * 86400 + delta.seconds) * 1_000_000_000 + delta.microseconds * 1000


def _digest(value, label: str) -> bytes:
    if isinstance(value, bytes):
        if len(value) != 32:
            raise ValueError(f"invalid {label} digest")
        return value
    if not isinstance(value, str) or not _HEX64.fullmatch(value):
        raise ValueError(f"invalid {label} digest")
    return bytes.fromhex(value)


@dataclass(frozen=True)
class _Reader:
    name: str
    digest: bytes
    #: ``None`` = every bucket; otherwise an exact allow-list.
    buckets: frozenset[str] | None
    #: Oldest instant this reader may read, in AW nanoseconds.
    since_ns: int | None

    def allows(self, bucket: str) -> bool:
        return self.buckets is None or bucket in self.buckets

    @property
    def global_scope(self) -> bool:
        return self.buckets is None


@dataclass(frozen=True)
class _Route:
    kind: str
    bucket: str | None = None
    key: str | None = None


@dataclass(frozen=True)
class _Plan:
    route: _Route
    upstream_path: str
    upstream_query: str
    head: bool
    expensive: bool
    buffered: bool


class _Refused(Exception):
    def __init__(self, status: int, reason: str):
        super().__init__(reason)
        self.status = status
        self.reason = reason


def _normalise_path(raw: str) -> tuple[str, list[str]] | None:
    """Split a request target path into exact segments, or reject it.

    Percent-encoding is rejected outright rather than decoded: the bucket and
    setting names this project writes are already plain identifiers, and a
    policy that has to guess between one and two rounds of decoding is the
    classic way to get ``/buckets/..%2f..%2fexport`` past a prefix check.
    """
    if not isinstance(raw, str) or not raw.startswith("/") or len(raw) > 2048:
        return None
    if "%" in raw or "\\" in raw:
        return None
    if any(ord(char) < 0x21 or ord(char) == 0x7F for char in raw):
        return None
    path = raw[:-1] if raw.endswith("/") and raw != "/" else raw
    segments = path.split("/")[1:]
    if not segments or any(part in ("", ".", "..") for part in segments):
        return None
    return path, segments


def _match_route(segments: list[str]) -> _Route | None:
    if len(segments) < 3 or segments[0] != "api" or segments[1] != "0":
        return None
    rest = segments[2:]
    if rest == ["buckets"]:
        return _Route("buckets")
    if rest == ["export"]:
        return _Route("export-all")
    if rest == ["info"]:
        return _Route("info")
    if rest == ["settings"]:
        return _Route("settings")
    if rest == ["query"]:
        return _Route("query")
    if rest and rest[0] == "settings" and len(rest) == 2:
        key = rest[1]
        return _Route("setting", key=key) if _IDENTIFIER.fullmatch(key) else None
    if not rest or rest[0] != "buckets" or len(rest) < 2:
        return None
    bucket = rest[1]
    if not _IDENTIFIER.fullmatch(bucket):
        return None
    if len(rest) == 2:
        return _Route("bucket", bucket=bucket)
    if len(rest) == 3 and rest[2] == "events":
        return _Route("events", bucket=bucket)
    if len(rest) == 3 and rest[2] == "export":
        return _Route("export-bucket", bucket=bucket)
    if len(rest) == 4 and rest[2] == "events" and rest[3] == "count":
        return _Route("bucket-count", bucket=bucket)
    return None


def _query_values(raw: str) -> dict[str, list[str]] | None:
    """Strict ``k=v`` parsing: no empty parts, no encoded keys, single decode."""
    if not raw:
        return {}
    values: dict[str, list[str]] = {}
    for part in raw.split("&"):
        if not part or "=" not in part:
            return None
        key, _, raw_value = part.partition("=")
        if not _QUERY_KEY.fullmatch(key) or "%" in key:
            return None
        if len(raw_value) > 1024:
            return None
        try:
            value = unquote(raw_value, encoding="utf-8", errors="strict")
        except (UnicodeDecodeError, ValueError):
            return None
        # A single decode that still contains "%" means double encoding.
        if "%" in value or len(value) > 512:
            return None
        if any(ord(char) < 0x20 or ord(char) == 0x7F for char in value):
            return None
        values.setdefault(key, []).append(value)
    return values


class ReadProxy:
    """Dispatch AW read requests for authenticated readers.

    ``readers`` maps a name to either a 64-hex SHA-256 digest or a mapping::

        {"token_sha256": "<64 hex>",
         "buckets": ["aw-watcher-window_host"],   # optional allow-list
         "since_ns": 1_700_000_000_000_000_000}   # optional history floor

    ``devices`` is the receiver's SHA-256 device map (a plain mapping or a
    ``DeviceAuth``). Device tokens are refused as readers unless
    ``allow_device_tokens_read`` is set, and then only for reads -- uploads
    still go through the receiver's own device check.

    ``handle`` returns ``True`` once it has answered. ``False`` is reserved for
    the disabled state (no readers configured), where the caller keeps its old
    routing.
    """

    def __init__(self, readers, devices, aw, allow_device_tokens_read: bool = False,
                 read_concurrency: int = 8, *, request_deadline: float = REQUEST_DEADLINE,
                 rate_max: int = RATE_MAX, max_query_body: int = MAX_QUERY_BODY):
        if not isinstance(readers, Mapping):
            raise ValueError("readers must be a mapping")
        if type(read_concurrency) is not int or read_concurrency < 1:
            raise ValueError("read_concurrency must be a positive integer")
        if not isinstance(request_deadline, (int, float)) or request_deadline <= 0:
            raise ValueError("request_deadline must be positive")
        if type(rate_max) is not int or rate_max < 1:
            raise ValueError("rate_max must be a positive integer")
        if type(max_query_body) is not int or max_query_body < 1:
            raise ValueError("max_query_body must be a positive integer")

        parsed: dict[str, _Reader] = {}
        seen: dict[bytes, str] = {}
        for name, spec in readers.items():
            if not isinstance(name, str) or not _READER_NAME.fullmatch(name):
                raise ValueError("invalid reader name")
            if isinstance(spec, str):
                spec = {"token_sha256": spec}
            if not isinstance(spec, Mapping):
                raise ValueError(f"invalid reader {name!r}")
            unknown = set(spec) - {"token_sha256", "buckets", "since_ns"}
            if unknown:
                raise ValueError(f"unknown reader keys: {sorted(unknown)}")
            digest = _digest(spec.get("token_sha256"), "reader")
            if digest in seen:
                raise ValueError(f"reader {name!r} shares a digest with {seen[digest]!r}")
            seen[digest] = name
            buckets = spec.get("buckets")
            if buckets is not None:
                if not isinstance(buckets, (list, tuple, set, frozenset)):
                    raise ValueError(f"reader {name!r} buckets must be a list")
                for bucket in buckets:
                    if not isinstance(bucket, str) or not _IDENTIFIER.fullmatch(bucket):
                        raise ValueError(f"reader {name!r} has an invalid bucket")
                buckets = frozenset(buckets)
            since = spec.get("since_ns")
            if since is not None and (type(since) is not int or since < 0):
                raise ValueError(f"reader {name!r} since_ns must be a non-negative integer")
            parsed[name] = _Reader(name, digest, buckets, since)

        if isinstance(devices, Mapping):
            device_items = devices.items()
        elif hasattr(devices, "devices"):
            device_items = devices.devices.items()
        else:
            raise ValueError("devices must be a mapping or a DeviceAuth")
        device_map: dict[str, bytes] = {}
        for name, value in device_items:
            if not isinstance(name, str) or not _IDENTIFIER.fullmatch(name):
                raise ValueError("invalid device name")
            device_map[name] = _digest(value, "device")

        if not isinstance(aw, Mapping):
            raise ValueError("aw must be a mapping")
        parts = urlsplit(str(aw.get("url") or ""))
        if parts.scheme not in ("http", "https") or not parts.hostname:
            raise ValueError("aw.url must be http(s)://host[:port][/prefix]")
        token = aw.get("token")
        if token is not None and not isinstance(token, str):
            raise ValueError("aw.token must be a string")
        ca_file = aw.get("ca_file")
        if ca_file is not None and not isinstance(ca_file, str):
            raise ValueError("aw.ca_file must be a string")
        timeout = aw.get("timeout", 10.0)
        if not isinstance(timeout, (int, float)) or timeout <= 0:
            raise ValueError("aw.timeout must be positive")

        self._readers = tuple(parsed.values())
        self._devices = device_map
        self._allow_device_read = bool(allow_device_tokens_read)
        self._aw_scheme = parts.scheme
        self._aw_host = parts.hostname
        self._aw_port = parts.port
        self._aw_prefix = parts.path.rstrip("/")
        self._aw_token = token or None
        self._aw_ca = ca_file
        self._aw_timeout = float(timeout)
        self._request_deadline = float(request_deadline)
        self._rate_max = rate_max
        self._max_query_body = max_query_body
        self._read_concurrency = read_concurrency
        self._slots = threading.BoundedSemaphore(read_concurrency)
        self._lock = threading.Lock()
        self._counts = {"requests": 0, "throttled": 0, "denied": 0}
        self._expensive: dict[str, dict] = {
            reader.name: {"inflight": 0, "starts": deque()} for reader in self._readers
        }
        self._last_error: str | None = None
        self._tls: ssl.SSLContext | None = None
        self._tls_lock = threading.Lock()

    # -- public surface ----------------------------------------------------
    @property
    def enabled(self) -> bool:
        """A configured reader is the only thing that turns this proxy on."""
        return bool(self._readers)

    def snapshot(self) -> dict:
        with self._lock:
            counts = dict(self._counts)
            error = self._last_error
        return {"requests": counts["requests"], "throttled": counts["throttled"],
                "denied": counts["denied"], "last_error": error}

    def is_reader(self, handler) -> bool:
        """Recognise reader credentials without reclassifying device uploads."""
        matched = self._authenticate(handler)
        return self.enabled and any(matched is reader for reader in self._readers)

    def handle(self, handler) -> bool:
        if not self.enabled:
            return False
        started = time.monotonic()
        context: dict = {"reader": None, "path": "-"}
        status, written = 500, 0
        method = (getattr(handler, "command", "") or "").upper()
        try:
            status, written = self._dispatch(handler, started, context)
        except _Refused as refusal:
            status = refusal.status
            try:
                written = self._fail(handler, refusal.status, refusal.reason,
                                     method == "HEAD")
            except Exception:  # noqa: BLE001 - client is gone or head already sent
                written = 0
        except Exception:  # noqa: BLE001 - a proxy bug must not kill the server
            status = 500
            self._note("internal", context.get("reader"), context.get("path") or "-")
            try:
                written = self._fail(handler, 500, "proxy error", method == "HEAD")
            except Exception:  # noqa: BLE001
                written = 0
        finally:
            elapsed = int((time.monotonic() - started) * 1000)
            with self._lock:
                self._counts["requests"] += 1
                if status in (401, 403):
                    self._counts["denied"] += 1
                if status == 429:
                    self._counts["throttled"] += 1
            viewer = context.get("reader")
            # One line, no query string, no body, no filter contents.
            LOG.info("reader=%s %s %s status=%d ms=%d bytes=%d",
                     viewer.name if viewer is not None else "-", method or "-",
                     context.get("path") or "-", status, elapsed, written)
        return True

    # -- dispatch ----------------------------------------------------------
    def _dispatch(self, handler, started: float, context: dict) -> tuple[int, int]:
        raw_target = getattr(handler, "path", "") or ""
        if not isinstance(raw_target, str) or "#" in raw_target:
            raise _Refused(403, "bad request target")
        raw_path, _, raw_query = raw_target.partition("?")
        split = _normalise_path(raw_path)
        if split is None:
            raise _Refused(403, "path not allowed")
        path, segments = split
        context["path"] = path
        route = _match_route(segments)
        method = (getattr(handler, "command", "") or "").upper()

        reader = self._authenticate(handler)
        if reader is _DEVICE_DENIED:
            # A real device credential is authenticated but not authorised to
            # read: 403, and nothing is forwarded upstream.
            raise _Refused(403, "device token cannot read")
        if reader is None:
            raise _Refused(401, "unauthorized")
        context["reader"] = reader
        head = method == "HEAD"

        if route is None:
            self._note("path", reader, path)
            raise _Refused(403, "path not allowed")
        if route.kind == "query":
            if method != "POST":
                raise _Refused(403, "method not allowed")
        elif method not in ("GET", "HEAD"):
            raise _Refused(403, "method not allowed")

        plan = self._plan(reader, route, raw_query, path, head)
        body = self._read_body(handler) if route.kind == "query" else None
        if not self._slots.acquire(blocking=False):
            raise _Refused(429, "too many concurrent reads")
        entered = False
        connection = None
        try:
            if plan.expensive:
                if not self._enter_expensive(reader.name):
                    raise _Refused(429, "reader rate limit")
                entered = True
            deadline = started + self._request_deadline if plan.expensive else None
            connection = self._connect(deadline)
            headers = {"Accept": "*/*", "Accept-Encoding": "identity",
                       "Connection": "close"}
            if body is not None:
                headers["Content-Type"] = "application/json"
            if self._aw_token:
                headers["Authorization"] = "Bearer " + self._aw_token
            target = self._aw_prefix + plan.upstream_path
            if plan.upstream_query:
                target += "?" + plan.upstream_query
            try:
                connection.request(method, target, body=body, headers=headers)
                self._arm(connection, deadline)
                response = connection.getresponse()
            except (TimeoutError, OSError) as exc:
                timed_out = isinstance(exc, TimeoutError)
                self._note("timeout" if timed_out else "unreachable", reader, path)
                raise _Refused(504 if timed_out else 502,
                               "upstream timeout" if timed_out else "upstream unavailable")
            except http.client.HTTPException:
                self._note("protocol", reader, path)
                raise _Refused(502, "upstream unavailable")
            return self._relay(handler, connection, response, plan, reader, deadline)
        finally:
            if entered:
                self._exit_expensive(reader.name)
            self._slots.release()
            if connection is not None:
                try:
                    connection.close()
                except Exception:  # noqa: BLE001
                    pass

    def _plan(self, reader: _Reader, route: _Route, raw_query: str, path: str,
              head: bool) -> _Plan:
        expensive = route.kind in ("query", "export-bucket", "export-all")
        query = raw_query
        buffered = route.kind == "buckets" and not reader.global_scope

        if route.kind == "events":
            if route.bucket and not reader.allows(route.bucket):
                raise _Refused(403, "bucket not allowed")
            query = self._events_query(reader, raw_query)
        elif route.kind == "bucket-count":
            if route.bucket and not reader.allows(route.bucket):
                raise _Refused(403, "bucket not allowed")
            if reader.since_ns is not None:
                raise _Refused(403, "history window cannot be proved")
            query = self._count_query(reader, raw_query)
        elif route.kind == "bucket":
            if route.bucket and not reader.allows(route.bucket):
                raise _Refused(403, "bucket not allowed")
            if raw_query:
                raise _Refused(403, "query not allowed")
        elif route.kind == "export-bucket":
            if route.bucket and not reader.allows(route.bucket):
                raise _Refused(403, "bucket not allowed")
            if reader.since_ns is not None:
                raise _Refused(403, "history window cannot be proved")
            if raw_query:
                raise _Refused(403, "query not allowed")
        elif route.kind == "export-all":
            if reader.since_ns is not None or not reader.global_scope:
                raise _Refused(403, "global export cannot be scoped")
            if raw_query:
                raise _Refused(403, "query not allowed")
        elif route.kind == "query":
            if reader.since_ns is not None or not reader.global_scope:
                raise _Refused(403, "query cannot be scoped")
            if raw_query:
                raise _Refused(403, "query not allowed")
        elif route.kind in ("info", "buckets"):
            if raw_query:
                raise _Refused(403, "query not allowed")
        elif route.kind in ("settings", "setting"):
            if not reader.global_scope:
                raise _Refused(403, "settings cannot be scoped")
            if raw_query:
                raise _Refused(403, "query not allowed")
        else:  # pragma: no cover - table and planner stay in sync
            raise _Refused(403, "path not allowed")

        upstream_path = "/api/0/query/" if route.kind == "query" else path
        return _Plan(route, upstream_path, query, head, expensive, buffered)

    def _events_query(self, reader: _Reader, raw_query: str) -> str:
        values = _query_values(raw_query)
        if values is None:
            raise _Refused(403, "malformed query")
        unknown = set(values) - {"start", "end", "limit"}
        if unknown:
            raise _Refused(403, "query parameter not allowed")
        if any(len(items) != 1 for items in values.values()):
            raise _Refused(403, "duplicate query parameter")

        built: list[tuple[str, str]] = []
        start_ns = None
        for key in ("start", "end"):
            if key in values:
                parsed = _nano(values[key][0])
                if parsed is None:
                    raise _Refused(403, "invalid time window")
                if key == "start":
                    start_ns = parsed
                built.append((key, values[key][0]))
        if reader.since_ns is not None:
            # Only an explicit, provable floor is acceptable: no implicit
            # "everything", no window that starts before the reader's limit.
            if start_ns is None or start_ns < reader.since_ns:
                raise _Refused(403, "history window cannot be proved")
        if "limit" in values:
            limit = values["limit"][0]
            if not _LIMIT.fullmatch(limit) or not 1 <= int(limit) <= MAX_EVENTS_LIMIT:
                raise _Refused(403, "invalid limit")
            built.append(("limit", limit))
        else:
            built.append(("limit", str(DEFAULT_EVENTS_LIMIT)))
        return urlencode(built)

    def _count_query(self, reader: _Reader, raw_query: str) -> str:
        values = _query_values(raw_query)
        if values is None:
            raise _Refused(403, "malformed query")
        if set(values) - {"start", "end"}:
            raise _Refused(403, "query parameter not allowed")
        if any(len(items) != 1 for items in values.values()):
            raise _Refused(403, "duplicate query parameter")
        for key in ("start", "end"):
            if key in values and _nano(values[key][0]) is None:
                raise _Refused(403, "invalid time window")
        return urlencode([(key, values[key][0])
                          for key in ("start", "end") if key in values])

    def _read_body(self, handler) -> bytes:
        if handler.headers.get_all("Transfer-Encoding"):
            raise _Refused(411, "one Content-Length required")
        lengths = handler.headers.get_all("Content-Length") or []
        if len(lengths) != 1:
            raise _Refused(411, "one Content-Length required")
        try:
            length = int(lengths[0])
        except (TypeError, ValueError):
            raise _Refused(400, "invalid body size") from None
        if not 0 < length <= self._max_query_body:
            raise _Refused(413, "invalid body size")
        content_type = (handler.headers.get("Content-Type") or "").split(";")[0].strip()
        if content_type.lower() != "application/json":
            raise _Refused(415, "application/json required")
        raw = handler.rfile.read(length)
        if len(raw) != length:
            raise _Refused(400, "incomplete body")
        return raw

    # -- authentication ----------------------------------------------------
    def _authenticate(self, handler):
        values = handler.headers.get_all("Authorization") or []
        if len(values) != 1 or not isinstance(values[0], str):
            return None
        parts = values[0].split(" ")
        if len(parts) != 2 or parts[0].lower() != "bearer":
            return None
        token = parts[1]
        if not token or len(token) > 512 or any(char.isspace() for char in token):
            return None
        digest = hashlib.sha256(token.encode("utf-8")).digest()
        # Walk every configured credential so the comparison count does not
        # depend on which reader (or whether any) matched.
        matched: _Reader | None = None
        for reader in self._readers:
            if hmac.compare_digest(digest, reader.digest) and matched is None:
                matched = reader
        if matched is not None:
            return matched
        device: str | None = None
        for name, expected in self._devices.items():
            if hmac.compare_digest(digest, expected) and device is None:
                device = name
        if device is None:
            return None
        if not self._allow_device_read:
            return _DEVICE_DENIED
        return _Reader(device, self._devices[device], None, None)

    # -- concurrency and rates ---------------------------------------------
    def _enter_expensive(self, name: str) -> bool:
        now = time.monotonic()
        with self._lock:
            state = self._expensive.setdefault(name, {"inflight": 0, "starts": deque()})
            starts = state["starts"]
            while starts and now - starts[0] >= RATE_WINDOW:
                starts.popleft()
            if state["inflight"] >= 1 or len(starts) >= self._rate_max:
                return False
            state["inflight"] += 1
            starts.append(now)
            return True

    def _exit_expensive(self, name: str) -> None:
        with self._lock:
            state = self._expensive[name]
            if state["inflight"] > 0:
                state["inflight"] -= 1

    def _note(self, kind: str, reader: _Reader | None, path: str) -> None:
        with self._lock:
            name = reader.name if reader is not None else "-"
            self._last_error = f"{kind} reader={name} path={path}"

    # -- upstream ----------------------------------------------------------
    def _connect(self, deadline: float | None):
        timeout = self._aw_timeout
        if deadline is not None:
            timeout = min(timeout, max(0.001, deadline - time.monotonic()))
        if self._aw_scheme == "https":
            with self._tls_lock:
                if self._tls is None:
                    self._tls = ssl.create_default_context(cafile=self._aw_ca)
                context = self._tls
            return http.client.HTTPSConnection(self._aw_host, self._aw_port,
                                               timeout=timeout, context=context)
        return http.client.HTTPConnection(self._aw_host, self._aw_port, timeout=timeout)

    @staticmethod
    def _arm(connection, deadline: float | None) -> None:
        if deadline is None or connection.sock is None:
            return
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("deadline expired")
        connection.sock.settimeout(remaining)

    # -- response ----------------------------------------------------------
    def _relay(self, handler, connection, response, plan: _Plan,
               reader: _Reader, deadline: float | None) -> tuple[int, int]:
        status = response.status
        drop = set(_STRIP_RESPONSE)
        connection_header = response.getheader("Connection") or ""
        drop.update(part.strip().lower() for part in connection_header.split(",")
                    if part.strip())
        headers = [(key, value) for key, value in response.getheaders()
                   if key.lower() not in drop]
        declared = response.getheader("Content-Length")

        if plan.buffered:
            if plan.head:
                # The body is not read for HEAD, so the filtered list length is
                # unknowable for a scoped reader: omit it rather than lie.
                length = None
                if status == 200 and reader.global_scope and declared is not None:
                    try:
                        length = int(declared)
                    except ValueError:
                        length = None
                self._begin(handler, status, headers, length)
                try:
                    response.close()
                except Exception:  # noqa: BLE001
                    pass
                return status, 0
            if status == 200 and (response.getheader("Content-Encoding") or "identity").lower() != "identity":
                self._note("upstream-encoding", reader, plan.upstream_path)
                raise _Refused(502, "upstream ignored identity encoding for scoped bucket list")
            raw = self._read_buffered(response, connection, deadline, reader, plan)
            payload = raw
            if status == 200 and not reader.global_scope:
                payload = self._filter_buckets(raw, reader, plan)
                headers = [(k, v) for k, v in headers
                           if k.lower() not in ("content-encoding", "etag")]
            self._begin(handler, status, headers, len(payload))
            try:
                self._write(handler, payload)
            except OSError:  # client vanished after the headers went out
                return status, 0
            return status, len(payload)

        length = None
        if plan.head and declared is not None:
            try:
                length = int(declared)
            except ValueError:
                length = None
        self._begin(handler, status, headers, length)
        if plan.head:
            try:
                response.close()
            except Exception:  # noqa: BLE001
                pass
            return status, 0

        written = 0
        try:
            while True:
                if deadline is not None:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        self._note("stream-timeout", reader, plan.upstream_path)
                        break
                    if connection.sock is not None:
                        connection.sock.settimeout(max(0.001, remaining))
                chunk = response.read(65536)
                if not chunk:
                    break
                written += self._write(handler, chunk)
        except (TimeoutError, OSError, http.client.HTTPException):
            # Headers are already on the wire: the only honest signal left is
            # a closed connection, and the audit line records the truncation.
            self._note("stream-timeout", reader, plan.upstream_path)
        finally:
            try:
                response.close()
            except Exception:  # noqa: BLE001
                pass
        return status, written

    def _read_buffered(self, response, connection, deadline: float | None,
                       reader: _Reader, plan: _Plan) -> bytes:
        if deadline is not None and connection.sock is not None:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                self._note("upstream-timeout", reader, plan.upstream_path)
                raise _Refused(504, "upstream timeout")
            connection.sock.settimeout(max(0.001, remaining))
        try:
            payload = response.read(MAX_BUFFER + 1)
        except (TimeoutError, OSError) as exc:
            timed_out = isinstance(exc, TimeoutError)
            self._note("upstream-timeout" if timed_out else "upstream-unreachable",
                       reader, plan.upstream_path)
            raise _Refused(504 if timed_out else 502,
                           "upstream timeout" if timed_out else "upstream unavailable")
        except http.client.HTTPException:
            self._note("upstream-protocol", reader, plan.upstream_path)
            raise _Refused(502, "upstream unavailable")
        if len(payload) > MAX_BUFFER:
            self._note("upstream-too-large", reader, plan.upstream_path)
            raise _Refused(502, "upstream response too large")
        return payload

    def _filter_buckets(self, raw: bytes, reader: _Reader, plan: _Plan) -> bytes:
        try:
            body = json.loads(raw.decode("utf-8")) if raw else {}
        except (ValueError, UnicodeDecodeError):
            self._note("upstream-json", reader, plan.upstream_path)
            raise _Refused(502, "upstream unavailable") from None
        if not isinstance(body, dict):
            self._note("upstream-json", reader, plan.upstream_path)
            raise _Refused(502, "upstream unavailable")
        filtered = {key: value for key, value in body.items() if reader.allows(key)}
        return json.dumps(filtered, ensure_ascii=False,
                          separators=(",", ":")).encode("utf-8")

    # -- wire helpers ------------------------------------------------------
    def _begin(self, handler, status: int, headers, length: int | None) -> None:
        handler.send_response_only(status)
        for key, value in headers:
            handler.send_header(key, value)
        handler.send_header("Cache-Control", "no-store")
        handler.send_header("X-Content-Type-Options", "nosniff")
        if length is not None:
            handler.send_header("Content-Length", str(length))
        handler.send_header("Connection", "close")
        handler.end_headers()
        handler.close_connection = True

    def _write(self, handler, payload: bytes) -> int:
        if not payload:
            return 0
        handler.wfile.write(payload)
        return len(payload)

    def _fail(self, handler, status: int, message: str, head: bool) -> int:
        payload = json.dumps({"error": message}).encode("utf-8")
        self._begin(handler, status, [("Content-Type", "application/json")], len(payload))
        if head:
            return 0
        try:
            return self._write(handler, payload)
        except OSError:
            return 0
