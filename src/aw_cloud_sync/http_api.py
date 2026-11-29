"""r5.0 read API: an AW-compatible HTTP surface over the DuckDB projection.

The receiver owns authenticated *upload*; r4.8's :mod:`read_proxy` forwards a
narrow read subset to a live ActivityWatch; this module is the third thing: it
answers the same read paths **from the local projection**, so a client can read
the cloud without a second ActivityWatch behind it.

Paths (exactly the r4.8 allow-list, so a client cannot tell the two apart)::

    GET  /api/0/info
    GET  /api/0/settings
    GET  /api/0/settings/<key>
    GET  /api/0/buckets
    GET  /api/0/buckets/<id>
    GET  /api/0/buckets/<id>/events?start=&end=&limit=
    GET  /api/0/buckets/<id>/events/count?start=&end=
    GET  /api/0/buckets/<id>/export
    GET  /api/0/export
    GET  /api/0/top?start=&end=&limit=   ranked applications and window titles
    POST /api/0/query/                    -> 501, lists what is supported
    POST /api/0/reset                     -> the one write (admin + CSRF)
    GET  /summary                         the read-only summary page (HTML)

Plus the human session routes, which have no AW equivalent::

    POST /api/0/auth/login      {"username": ..., "password": ...}
    POST /api/0/auth/logout     CSRF required
    GET  /api/0/auth/session

Decisions this module makes, and why:

* **Writes are refused unconditionally, with one exception.** Every ``POST``/
  ``PUT``/``DELETE``/``PATCH`` outside ``/auth``, ``/query/`` and ``/reset`` is
  a 403 with its own audit line, before authentication is even attempted: the
  answer does not depend on who is calling, and a caller that learns nothing
  else still learns that this server does not write. ``/query/`` is the one 501:
  no AWQL interpreter exists here, and pretending otherwise would be a lie in
  the response body.
* **``POST /api/0/reset`` is the only write**, because deleting a scope is what
  r5.0 was asked for. It takes an administrator session and that session's CSRF
  token; a reader token gets the same 403 body every other write gets, so a
  machine token cannot even discover that this path would have worked. A scope
  that fails validation is a 400 that provably touched nothing, and a store
  failure is a 5xx -- never a 200 that claims rows are gone.
* **The window is an overlap test**: `end_ns > start` and `start_ns < end`,
  exactly what r5.0's `DuckReader.bucket_events` means by a window. An event
  that began before `start` and was still running inside it belongs to it.
  Rows come back ordered by `start_ns` then `event_id`, so paging is stable.
* ``limit=-1`` means "everything in the window", capped at
  :data:`MAX_EVENTS` (50 000). A capped or short answer says so in
  ``X-AW-Truncated``, and ``X-AW-Limit``/``X-AW-Returned`` carry the numbers,
  because a body that silently stops is the classic way a dashboard lies.
* **Rankings are computed by the store, not by the page.** ``/api/0/top``
  aggregates both dimensions in one window; a browser could not: ``/events``
  stops at 50 000 rows, and a day of the 3 M baseline already holds 86 401, so
  a client-side Top-N would rank a prefix of the day and label it the day.
* **A reader token is read-only, and its scope is proved, not guessed.** A
  bucket allow-list is enforced per path; a history floor refuses any request
  whose window starts before it, and refuses export/query/count outright
  because their answer cannot be proved to stay inside the floor. A human
  session has the whole read space.
* **Nothing is proxied.** The projection is read through ``DuckStore.reader()``
  on its own cursor, so a long export does not queue behind the writer and a
  write does not invalidate a scan.

Audit: exactly one line per request, on ``aw_cloud_sync.http_api.audit``::

    reader=admin method=GET path=/api/0/buckets status=200 ms=3 bytes=812 kind=read truncated=false
    reader=admin method=POST path=/api/0/reset status=200 ms=15 bytes=74 kind=reset truncated=false actor=admin bucket=aw-watcher-window_pc-1 start_ns=* end_ns=* reason=retention counts=aw-watcher-window_pc-1:4 deleted=4 dry_run=false tombstone=1

The path is the normalised path only: no query string, no body, no filter
contents, and never a token, a cookie or a digest.

Operator commands (same module, like ``digest-token`` on the receiver)::

    python -m aw_cloud_sync.http_api hash-password   # stdin -> stored digest
    python -m aw_cloud_sync.http_api serve --config /etc/aw-cloud-sync/http-api.json
    python -m aw_cloud_sync.http_api unlock --config ... [--client ADDR]

``unlock`` edits the ``0600`` lockout mirror next to the projection; a running
server notices the bumped revision and reloads before the next login, so a
locked-out administrator is cleared without a restart.
"""
from __future__ import annotations

import argparse
import csv
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import io
import json
import logging
import mimetypes
import os
import re
import socket
import ssl
import sys
import threading
import time
from typing import Iterable, Iterator, Mapping
from urllib.parse import quote, unquote_plus

from .auth import (
    AdminAuth, AuthConfigError, CSRF_HEADER, ReaderAuth, ReaderScope,
    SESSION_COOKIE, bearer_token, cookie_header, expired_cookie, hash_password,
    iso_from_ns, parse_cookies, unlock_file,
)
from . import awql
from .read_proxy import RATE_MAX, RATE_WINDOW, _IDENTIFIER, _nano, _normalise_path, _query_values

LOG = logging.getLogger("aw_cloud_sync.http_api")
AUDIT = logging.getLogger("aw_cloud_sync.http_api.audit")

#: ``limit=-1`` means "the whole window", up to this many rows.
MAX_EVENTS = 50_000
DEFAULT_EVENTS = 1_000
#: ``/api/0/top`` returns ranked *entries*, not rows: ten is a summary, a
#: thousand is already a debug dump, and the aggregate is one scan either way.
TOP_DEFAULT = 10
TOP_MAX = 1_000
#: ``/api/1/*`` page caps (contract §1).
V1_LIMIT_DEFAULT = 100
V1_LIMIT_MAX = 500
V1_TOP_MAX = 12
#: Hourly points in one timeseries answer; 1000 hours is six weeks, more than
#: any chart the UI draws and enough to keep one response small.
V1_MAX_BUCKETS = 1_000
#: Raw ``data`` larger than this is omitted from ``/api/1/events`` (§6).
V1_DATA_BYTES = 2_048
#: Query bodies are a program plus timeperiods, never a payload.
MAX_QUERY_BODY = 256 * 1024
#: The ``version`` ``/api/1/meta`` reports; the build string stays in ``/api/0``.
API_V1_VERSION = "r5.0"

#: Rows per keyset page while streaming an export.
EXPORT_PAGE = 5_000
READ_CONCURRENCY = 8
#: Login bodies are two short strings; anything larger is not a login.
MAX_LOGIN_BODY = 4 * 1024
#: A reset body is one scope object; the reason is capped at 500 characters.
MAX_RESET_BODY = 8 * 1024
#: The windows the summary page offers: name -> seconds back from now.
#: ``None`` means "since local midnight"; ``-1`` means "no lower bound", which a
#: projection whose newest data is not today (an imported or replayed store) needs
#: or every page is empty for a reason that has nothing to do with the data.
SUMMARY_RANGES: dict[str, int | None] = {"today": None, "4h": 4 * 3600,
                                         "24h": 24 * 3600, "all": -1}
#: How much of the per-bucket count detail an audit line carries.
AUDIT_COUNTS_MAX = 300
#: One export at a time: it is the only unbounded response on this server.
EXPORT_SLOTS = 1

VERSION = "aw-cloud-sync/r5.0"
LOOPBACK = {"127.0.0.1", "::1", "localhost"}

_WRITE_METHODS = frozenset({"POST", "PUT", "DELETE", "PATCH", "OPTIONS", "TRACE", "CONNECT"})
_LIMIT = re.compile(r"-1|[0-9]{1,6}\Z")
_DIGITS = re.compile(r"[0-9]{1,19}\Z")

#: What ``POST /api/0/query/`` says it does not do, and what a client may use.
QUERY_UNSUPPORTED = {
    "error": "query not implemented",
    "detail": "AWQL is not interpreted by aw-cloud-sync; no query ran",
    "supported": [
        "GET /api/0/info",
        "GET /api/0/settings",
        "GET /api/0/settings/<key>",
        "GET /api/0/buckets",
        "GET /api/0/buckets/<id>",
        "GET /api/0/buckets/<id>/events",
        "GET /api/0/buckets/<id>/events/count",
        "GET /api/0/buckets/<id>/export",
        "GET /api/0/export",
        "GET /api/0/top",
        "GET /summary (HTML)",
    ],
}

_SETTINGS_KEYS = (
    "classes", "category_sets", "views", "alerts", "active_set_ids", "theme",
    "startOfDay", "startOfWeek", "durationDefault", "showYearly", "useColorFallback",
)


#: The spellings Windows actually records, kept as their own keys so the mapping
#: reads the way a person recognises it. Lookup is case-insensitive anyway
#: (:meth:`V1Queries.kind`), so both cases resolve to the same kind.
_CASE_ALIASES = {
    "Code.exe": "development", "WindowsTerminal.exe": "development",
    "WeChat.exe": "communication", "WXWork.exe": "communication",
    "Telegram.exe": "communication", "Weixin.exe": "communication",
    "Chrome.exe": "browsing", "Explorer.exe": "system",
    "Taskmgr.exe": "system", "Obsidian.exe": "work",
}


#: Default app -> kind mapping, used when no ``categories.json`` is configured.
#: Keys are compared case-insensitively against ``data.app``; a value is a key of
#: ``kinds``. ``kinds`` maps a kind to the semantic colour a UI may use.
DEFAULT_CATEGORIES = {
    "kinds": {
        "work": "productive", "development": "productive",
        "communication": "neutral", "browsing": "neutral",
        "media": "distracting", "social": "distracting",
        "games": "distracting", "system": "neutral", "other": "neutral",
    },
    "apps": {
        # editors, IDEs, terminals
        "code.exe": "development", "code - insiders.exe": "development",
        "cursor.exe": "development", "devenv.exe": "development",
        "pycharm64.exe": "development", "idea64.exe": "development",
        "webstorm64.exe": "development", "sublime_text.exe": "development",
        "notepad++.exe": "development", "goland64.exe": "development",
        "windowsterminal.exe": "development", "wt.exe": "development",
        "powershell.exe": "development", "pwsh.exe": "development",
        "cmd.exe": "development", "conhost.exe": "development",
        "ubuntu.exe": "development", "wsl.exe": "development",
        "alacritty.exe": "development", "wezterm-gui.exe": "development",
        "mintty.exe": "development", "code": "development",
        "gnome-terminal": "development", "konsole": "development",
        "alacritty": "development", "kitty": "development", "xterm": "development",
        # browsers
        "chrome.exe": "browsing", "msedge.exe": "browsing",
        "firefox.exe": "browsing", "brave.exe": "browsing",
        "opera.exe": "browsing", "vivaldi.exe": "browsing",
        "centbrowser.exe": "browsing", "chromium.exe": "browsing",
        "google-chrome": "browsing", "chromium": "browsing",
        "firefox": "browsing", "safari": "browsing",
        # chat and meetings
        "wechat.exe": "communication", "weixin.exe": "communication",
        "wxwork.exe": "communication", "qq.exe": "communication",
        "dingtalk.exe": "communication", "feishu.exe": "communication",
        "lark.exe": "communication", "telegram.exe": "communication",
        "telegram-desktop": "communication", "discord.exe": "communication",
        "slack.exe": "communication", "teams.exe": "communication",
        "ms-teams.exe": "communication", "zoom.exe": "communication",
        "skype.exe": "communication", "thunderbird.exe": "communication",
        # documents and notes
        "winword.exe": "work", "excel.exe": "work", "powerpnt.exe": "work",
        "onenote.exe": "work", "outlook.exe": "work",
        "obsidian.exe": "work", "notion.exe": "work", "typora.exe": "work",
        "acrord32.exe": "work", "sumatrapdf.exe": "work",
        "wps.exe": "work", "et.exe": "work", "wpp.exe": "work",
        # media
        "spotify.exe": "media", "vlc.exe": "media", "mpv.exe": "media",
        "potplayermini64.exe": "media", "musicbee.exe": "media",
        "foobar2000.exe": "media", "wmplayer.exe": "media",
        # games
        "steam.exe": "games", "steamwebhelper.exe": "games",
        "epicgameslauncher.exe": "games",
        # the desktop itself
        "explorer.exe": "system", "searchapp.exe": "system",
        "shellexperiencehost.exe": "system", "startmenuexperiencehost.exe": "system",
        "dwm.exe": "system", "taskmgr.exe": "system",
        "finder": "system", "nautilus": "system", "dolphin": "system",
        # the same applications under the spelling the OS records
        **_CASE_ALIASES,
    },
}

#: The kind an unmapped application is counted under in ``group=category``.
UNCATEGORISED = "uncategorized"

#: The semantic colour of each category kind; ``aw-webui`` uses ``data.color``
#: for the category charts and falls back to grey without it.
KIND_COLORS = {"productive": "#2f9e44", "neutral": "#4c6ef5",
               "distracting": "#e8590c"}


def category_rule(apps: Iterable[str]) -> dict:
    """One anchored, case-insensitive regex matching any of ``apps``.

    ``aw-webui`` compiles the rule with ``RegExp(regex, ignore_case ? 'i' : '')``
    and calls ``test()`` on the app name, so the pattern is a substring match: the
    anchors keep ``code.exe`` from also matching ``vscode.exe``.
    """
    names = sorted({str(app) for app in apps if app})
    return {"type": "regex",
            "regex": r"(?:^|[\\/])(?:" + "|".join(re.escape(name) for name in names) + r")$",
            "ignore_case": True}


def category_classes(categories: Mapping) -> list[dict]:
    """The configured app mapping as ``aw-webui`` category objects.

    The shape is what the served bundle reads (``dist/js/index.*.js``): the
    settings key ``classes`` holds ``[{name: [...], rule: {...}, data: {...}}]``,
    and ``cleanCategory`` keeps those three fields. The class name is the kind
    key this project already uses (browsing, communication, work, ...).
    """
    kinds = categories.get("kinds") or {}
    by_kind: dict[str, list[str]] = {}
    for app, kind in (categories.get("apps") or {}).items():
        by_kind.setdefault(str(kind), []).append(str(app))
    out = []
    for kind in sorted(by_kind):
        out.append({"name": [kind],
                    "rule": category_rule(by_kind[kind]),
                    "data": {"color": KIND_COLORS.get(str(kinds.get(kind, "")),
                                                       "#4c6ef5")}})
    return out

def _iso_local(ns: int, tz_offset_min: int) -> str:
    """One instant as ISO-8601 in the caller's offset (display fields, §1)."""
    moment = datetime(1970, 1, 1, tzinfo=timezone.utc) + timedelta(
        microseconds=int(ns) // 1_000)
    return moment.astimezone(timezone(timedelta(minutes=tz_offset_min))).isoformat()


def _local_date(ns: int, tz_offset_min: int) -> str:
    """The local calendar day of one instant, ``YYYY-MM-DD``."""
    return _iso_local(ns, tz_offset_min)[:10]


def load_categories(path: str | None = None) -> dict:
    """The configured mapping, or the built-in one; never an exception at boot.

    A malformed file is a deployment mistake, not a reason to refuse to serve:
    the built-in mapping is used and the problem is logged once.
    """
    if not path:
        return {key: dict(value) for key, value in DEFAULT_CATEGORIES.items()}
    try:
        with open(path, "r", encoding="utf-8") as handle:
            raw = json.load(handle)
    except OSError as exc:
        LOG.warning("cannot read categories_path %s: %s", path, exc.strerror)
        return {key: dict(value) for key, value in DEFAULT_CATEGORIES.items()}
    except ValueError:
        LOG.warning("categories_path is not JSON: %s", path)
        return {key: dict(value) for key, value in DEFAULT_CATEGORIES.items()}
    return normalise_categories(raw)


def normalise_categories(raw) -> dict:
    """``{"kinds": {kind: semantic}, "apps": {app: kind}}`` with strings only."""
    if not isinstance(raw, Mapping):
        LOG.warning("categories must be an object; using the built-in mapping")
        return {key: dict(value) for key, value in DEFAULT_CATEGORIES.items()}
    kinds = raw.get("kinds")
    apps = raw.get("apps")
    kinds = {str(k): str(v) for k, v in kinds.items()} if isinstance(kinds, Mapping) else {}
    apps = {str(k): str(v) for k, v in apps.items()} if isinstance(apps, Mapping) else {}
    return {"kinds": kinds, "apps": apps}


class Refused(Exception):
    """A request this server answers without touching the store."""

    def __init__(self, status: int, message, headers: Iterable[tuple[str, str]] = (),
                 *, body: dict | None = None):
        super().__init__(message)
        self.status = status
        self.message = message
        self.headers = list(headers)
        #: An exact response body, when the contract names its fields (an AWQL
        #: error carries ``type`` and ``message``; ``{"error": ...}`` would not).
        self.body = body


@dataclass(frozen=True)
class ResetScope:
    """The scope of one reset, structurally identical to the store's own.

    r5.0 §1 defines ``duckstore.ResetScope``; that class is used whenever it
    exists. This copy exists so the HTTP layer can be built and tested against a
    store that has not been upgraded yet, and so both sides cannot disagree
    about what a field means: ``bucket=None`` is every bucket, ``end_ns`` is
    exclusive, and the window has the same overlap meaning as ``/events``.
    """

    bucket: str | None
    start_ns: int | None
    end_ns: int | None
    reason: str


def _scope_type():
    """The store's scope type when it has landed, this module's otherwise."""
    from . import duckstore

    return getattr(duckstore, "ResetScope", ResetScope)


# --------------------------------------------------------------------------
# routing
# --------------------------------------------------------------------------


@dataclass(frozen=True)
class Route:
    kind: str
    bucket: str | None = None
    key: str | None = None


def route_for(segments: list[str]) -> Route | None:
    """Exact segment match; the allow-list is the r4.8 one plus the auth routes."""
    if len(segments) < 3 or segments[0] != "api" or segments[1] != "0":
        return None
    rest = segments[2:]
    if rest == ["info"]:
        return Route("info")
    if rest == ["settings"]:
        return Route("settings")
    if rest == ["buckets"]:
        return Route("buckets")
    if rest == ["export"]:
        return Route("export-all")
    if rest == ["query"]:
        return Route("query")
    if rest == ["reset"]:
        return Route("reset")
    if rest == ["top"]:
        return Route("top")
    if len(rest) == 2 and rest[0] == "auth":
        if rest[1] in ("login", "logout", "session"):
            return Route("auth-" + rest[1])
        return None
    if len(rest) == 2 and rest[0] == "settings":
        return Route("setting", key=rest[1]) if _IDENTIFIER.fullmatch(rest[1]) else None
    if not rest or rest[0] != "buckets" or len(rest) < 2:
        return None
    bucket = rest[1]
    if not _IDENTIFIER.fullmatch(bucket):
        return None
    if len(rest) == 2:
        return Route("bucket", bucket=bucket)
    if len(rest) == 3 and rest[2] == "events":
        return Route("events", bucket=bucket)
    if len(rest) == 3 and rest[2] == "export":
        return Route("export-bucket", bucket=bucket)
    if len(rest) == 4 and rest[2] == "events" and rest[3] == "count":
        return Route("bucket-count", bucket=bucket)
    return None


#: The ``/api/1/*`` surface: exactly six GET routes (contract §2-§7).
V1_ROUTES = frozenset({"meta", "report", "timeseries", "summary", "events",
                       "export.csv"})


def route_v1_for(segments: list[str]) -> Route | None:
    """``/api/1/<name>``; one segment, no nesting, no trailing parts."""
    if len(segments) != 3 or segments[0] != "api" or segments[1] != "1":
        return None
    if segments[2] not in V1_ROUTES:
        return None
    return Route("v1-" + segments[2])


# --------------------------------------------------------------------------
# store access
# --------------------------------------------------------------------------


def _split_bucket(bucket: str) -> tuple[str, str]:
    """``aw-watcher-window_pc-1`` -> ``("aw-watcher-window", "pc-1")``."""
    name, sep, host = bucket.rpartition("_")
    return (name, host) if sep and name and host else (bucket, "")


#: The AW bucket type of the window watcher: the only bucket whose events carry
#: both ``data.app`` and ``data.title``.
WINDOW_BUCKET_TYPE = "currentwindow"
#: Bucket-id prefix, for a projection whose bucket metadata predates r5.0 (the
#: 3 M baseline has no ``cloud_buckets`` rows at all).
WINDOW_BUCKET_PREFIX = "aw-watcher-window"


def window_bucket_ids(rows) -> list[str]:
    """The buckets a Top Applications / Top Titles ranking may read.

    Type first -- that is what ActivityWatch records and what survives a rename
    -- then the bucket-id prefix for a projection rebuilt from events alone, and
    nothing at all when neither matches. An empty ranking is honest; ranking the
    afk bucket's six-hour rows as if they were an application is not.
    """
    typed = [str(row.get("id")) for row in rows
             if str(row.get("type") or "") == WINDOW_BUCKET_TYPE
             and row.get("id")]
    if typed:
        return sorted(set(typed))
    named = [str(row.get("id")) for row in rows
             if str(row.get("id") or "").startswith(WINDOW_BUCKET_PREFIX)]
    return sorted(set(named))


#: The AW bucket types that mean "the user was away". ActivityWatch records
#: ``afkstatus``; older builds used ``afk``, and both are accepted here.
AFK_BUCKET_TYPES = frozenset({"afk", "afkstatus"})
AFK_BUCKET_PREFIX = "aw-watcher-afk"


def afk_bucket_ids(rows) -> list[str]:
    """The buckets whose ``data.status`` says whether the user was away."""
    typed = [str(row.get("id")) for row in rows
             if str(row.get("type") or "") in AFK_BUCKET_TYPES and row.get("id")]
    if typed:
        return sorted(set(typed))
    named = [str(row.get("id")) for row in rows
             if str(row.get("id") or "").startswith(AFK_BUCKET_PREFIX)]
    return sorted(set(named))


def host_of(row: Mapping) -> str:
    """The host a bucket belongs to: its metadata first, then the id suffix."""
    host = row.get("hostname")
    if isinstance(host, str) and host:
        return host
    return _split_bucket(str(row.get("id") or ""))[1]


def aw_event(row: Mapping) -> dict:
    """One stored row as the event object AW clients expect."""
    start_ns = int(row["start_ns"])
    end_ns = int(row["end_ns"])
    event: dict = {}
    raw = row.get("payload")
    if isinstance(raw, str) and raw:
        try:
            parsed = json.loads(raw)
        except ValueError:
            parsed = None
        if isinstance(parsed, dict):
            event = parsed
    timestamp = event.get("timestamp")
    if not isinstance(timestamp, str):
        timestamp = iso_from_ns(start_ns)
    duration = event.get("duration")
    if isinstance(duration, bool) or not isinstance(duration, (int, float)):
        duration = max(0, end_ns - start_ns) / 1_000_000_000
    data = event.get("data")
    if not isinstance(data, dict):
        data = {}
    event_id: object = str(row.get("event_id") or "")
    if _DIGITS.fullmatch(str(event_id)):
        event_id = int(str(event_id))
    return {"id": event_id, "timestamp": timestamp,
            "duration": duration, "data": data}


def _event_id(value) -> str:
    text = "" if value is None else str(value)
    return text if _DIGITS.fullmatch(text) else json.dumps(text)


def event_json(row: Mapping) -> str:
    """One event as JSON text, without re-encoding a payload already stored as JSON.

    ``payload`` is the ledger's canonical event object, so the only thing an
    export has to add is ``id``. Re-parsing and re-dumping it for every one of
    200 000 rows cost about ten seconds per bucket in the 3 M run; splicing the
    text costs nothing and produces the same document.
    """
    payload = row.get("payload")
    ident = _event_id(row.get("event_id"))
    if isinstance(payload, str):
        text = payload.strip()
        if len(text) >= 2 and text[0] == "{" and text[-1] == "}":
            inner = text[1:-1].strip()
            if not inner:
                return '{"id":' + ident + "}"
            return '{"id":' + ident + "," + inner + "}"
    return json.dumps(aw_event(row), ensure_ascii=False, default=str)


class DuckReads:
    """The only place that reads the projection.

    Every lookup goes through the store's public reader API -- ``buckets()``,
    ``bucket_keys()``, ``bucket_events()``, ``counts()`` -- so this module never
    names a table. Two statements remain, both documented where they are:
    :meth:`page` streams an export (the public API has no keyset cursor) and
    :meth:`count` fills ``/events/count`` (the public ``count_window`` is global,
    not per bucket).
    """

    def __init__(self, reader):
        self._reader = reader

    def close(self) -> None:
        close = getattr(self._reader, "close", None)
        if callable(close):
            close()

    # -- events ------------------------------------------------------------
    def keys(self, bucket: str) -> list[tuple[str, str]]:
        """``(device, epoch)`` pairs that ever held this bucket, from the store."""
        return [(str(device), str(epoch))
                for device, epoch in self._reader.bucket_keys(bucket)]

    def events(self, bucket: str, start: int | None, end: int | None,
               limit: int) -> tuple[list[dict], bool]:
        """``(rows, truncated)`` for one bucket, at most ``limit`` rows.

        ``limit`` is already capped by the caller, so one extra row is asked
        for and then dropped: that is what tells a full page from a short one
        without a second count. When the cap itself is reached the extra row is
        clamped away by the store, and an existence probe answers instead.
        """
        keys = self.keys(bucket)
        if not keys:
            return [], False
        lo = start if start is not None else -2**62
        hi = end if end is not None else 2**62 - 1
        rows: list[dict] = []
        for device, epoch in keys:
            rows.extend(self._coerce(
                self._reader.bucket_events(device, epoch, bucket, lo, hi, limit + 1)))
        rows.sort(key=lambda row: (int(row["start_ns"]), str(row["event_id"])))
        return self._cut(bucket, start, end, rows[:limit + 1], limit)

    def _cut(self, bucket: str, start: int | None, end: int | None,
             rows: list[dict], limit: int) -> tuple[list[dict], bool]:
        if len(rows) > limit:
            return rows[:limit], True
        if len(rows) < limit or limit < 1:
            return rows[:limit], False
        # Exactly a full page: the only honest way to know whether more exists
        # is to look for one row after the last one.
        last = rows[-1]
        probe = self.page(bucket, start, end,
                          (int(last["start_ns"]), str(last["event_id"])), 1)
        return rows[:limit], bool(probe)

    def page(self, bucket: str, start: int | None, end: int | None,
             after: tuple[int, str] | None, limit: int) -> list[dict]:
        """One keyset page, in ``(start_ns, event_id)`` order.

        This is the export's only statement, kept because the public read API
        returns a whole window and has no cursor: paging through it would either
        skip zero-duration events or repeat a page, and a 3 M-row export cannot
        be buffered. It selects exactly the four columns the event JSON needs.
        """
        where = ["bucket = ?"]
        args: list = [bucket]
        if start is not None:
            where.append("start_ns >= ?")
            args.append(start)
        if end is not None:
            where.append("start_ns <= ?")
            args.append(end)
        if after is not None:
            where.append("(start_ns > ? OR (start_ns = ? AND event_id > ?))")
            args.extend([after[0], after[0], after[1]])
        args.append(limit)
        rows = self._reader._query(
            "SELECT event_id, start_ns, end_ns, payload FROM cloud_events"
            " WHERE " + " AND ".join(where) +
            " ORDER BY start_ns, event_id LIMIT ?", args)
        return [{"event_id": row[0], "start_ns": int(row[1]),
                 "end_ns": int(row[2]), "payload": row[3]} for row in rows]

    def top_field(self, field: str, buckets: list[str], start: int, end: int,
                  n: int) -> list[dict]:
        """Top ``n`` values of ``data.<field>`` over ``buckets``, by duration.

        Two things this cannot borrow from ``DuckReader.top_app``:

        * it has no bucket filter, and only the window watcher's events carry an
          application name. Aggregating every bucket and falling back to the
          bucket name when ``data.app`` is missing puts ``aw-watcher-afk_<host>``
          at the top of a Top Applications list (each afk row can span hours) --
          seen on the real preview, 2026-11-27;
        * it coalesces to the bucket name instead of dropping the row.

        So a row here must *have* the field: no value, no row. ``field`` is a
        whitelist (``app`` or ``title``) and never reaches the SQL as text.

        TODO(r5.x): delete this once ``DuckReader.top_field(field, buckets,
        start_ns, end_ns, n)`` exists; the aggregation belongs to the store.
        """
        column = {"app": "app", "title": "title"}[field]
        where = ["end_ns > ?", "start_ns < ?"]
        args: list = [start, end]
        if not buckets:
            return []
        where.append("bucket IN (" + ",".join("?" * len(buckets)) + ")")
        args.extend(buckets)
        args.append(n)
        rows = self._reader._query(
            "SELECT name, duration_s, events FROM ("
            "SELECT json_extract_string(data, '$." + column + "') AS name,"
            " sum(end_ns - start_ns) / 1e9 AS duration_s, count(*) AS events"
            " FROM cloud_events WHERE " + " AND ".join(where) +
            " GROUP BY 1) WHERE name IS NOT NULL AND name <> ''"
            " ORDER BY duration_s DESC, name LIMIT ?", args)
        return [{column: str(row[0]), "duration_s": float(row[1] or 0.0),
                 "events": int(row[2])} for row in rows]

    def count(self, bucket: str, start: int | None, end: int | None) -> int:
        """Rows in one bucket's window, i.e. the same scope :meth:`events` returns.

        ``DuckReader.count_window(start_ns, end_ns)`` is global: it has no bucket
        argument, so it cannot answer this route. Kept as one statement until the
        store offers a bucket-scoped window count.
        """
        where = ["bucket = ?"]
        args: list = [bucket]
        if start is not None:
            where.append("end_ns > ?")
            args.append(start)
        if end is not None:
            where.append("start_ns < ?")
            args.append(end)
        rows = self._reader._query(
            "SELECT count(*) FROM cloud_events WHERE " + " AND ".join(where), args)
        return int(rows[0][0]) if rows else 0

    def _coerce(self, rows) -> list[dict]:
        """Accept the backend's rows as mappings; anything else is ignored."""
        out = []
        for row in rows or ():
            if isinstance(row, Mapping) and {"start_ns", "end_ns"} <= set(row):
                event_id = row.get("event_id", row.get("id"))
                out.append({"event_id": "" if event_id is None else str(event_id),
                            "start_ns": int(row["start_ns"]), "end_ns": int(row["end_ns"]),
                            "payload": row.get("payload")})
        return out

    # -- buckets -----------------------------------------------------------
    def bucket_rows(self) -> list[dict]:
        """The store's own bucket list: ``[{"id", "device", "epoch", ...meta}]``."""
        return list(self._reader.buckets())

    def exists(self, bucket: str) -> bool:
        """A bucket exists while it has metadata or events, even if reset emptied it."""
        return bool(self._reader.bucket_keys(bucket))

    def counts(self) -> dict:
        return self._reader.counts()

    def queries(self, categories: Mapping, hosts: Mapping | None = None) -> "V1Queries":
        """The ``/api/1`` aggregator over this same reader cursor."""
        return V1Queries(self._reader, categories, hosts)

    def raw(self):
        """The underlying ``DuckReader``, for the AWQL storage adapter."""
        return self._reader

    def first_epoch(self) -> str | None:
        for row in self.bucket_rows():
            epoch = row.get("epoch")
            if isinstance(epoch, str) and epoch:
                return epoch
        return None

    def event_bounds(self) -> tuple[int, int]:
        """``(min(start_ns), max(end_ns))`` over the projection."""
        return self._reader.event_bounds()

    def bucket_summary(self) -> list[dict]:
        """Every bucket with its event count and first/last instant."""
        return self._reader.bucket_summary()


#: How each report group is named in SQL. ``category`` and ``host`` are derived
#: from ``app`` and ``bucket`` in Python, because their mapping is configuration,
#: not data.
_GROUP_EXPR = {"app": "json_extract_string(data, '$.app')",
               "title": "json_extract_string(data, '$.title')",
               "bucket": "bucket"}
_GROUP_SORTS = {"duration_desc", "duration_asc", "events_desc", "name_asc"}
_GROUP_NAMES = frozenset({"app", "title", "bucket", "category", "host"})
#: interval -> (seconds, alignment seconds). A week starts on Monday local time;
#: 1970-01-01 was a Thursday, hence the three-day shift.
_INTERVALS = {"hour": (3_600, 0), "day": (86_400, 0), "week": (604_800, 3 * 86_400)}
_TS_GROUPS = frozenset({"app", "category", "bucket"})


def _v1_where(expr: str, buckets: list[str], start: int, end: int,
              q: str = "", *, require_value: bool = False):
    """One ``WHERE`` for every v1 aggregate; ``(None, None)`` means no rows.

    The window is overlap based (§1): an event crossing a boundary belongs to it
    and its whole duration counts, the same rule ``/api/0/top`` uses.
    """
    if not buckets:
        return None, None
    where = ["end_ns > ?", "start_ns < ?"]
    args: list = [start, end]
    where.append("bucket IN (" + ",".join("?" * len(buckets)) + ")")
    args.extend(buckets)
    if require_value:
        where.append(f"({expr}) IS NOT NULL AND ({expr}) <> ''")
    if q:
        where.append(f"contains(lower({expr}), lower(?))")
        args.append(q)
    return " AND ".join(where), args


def _sort_items(items: list[dict], sort: str) -> list[dict]:
    """Stable ordering: the requested key, then ``key`` ascending (§3)."""
    if sort == "duration_asc":
        return sorted(items, key=lambda row: (row["duration_s"], row["key"]))
    if sort == "events_desc":
        return sorted(items, key=lambda row: (-row["events"], row["key"]))
    if sort == "name_asc":
        return sorted(items, key=lambda row: (row["key"].casefold(), row["key"]))
    return sorted(items, key=lambda row: (-row["duration_s"], row["key"]))


class V1Queries:
    """SQL aggregation behind ``/api/1/*``.

    Everything a page shows is summed in DuckDB, never in Python over paged
    events: ``/api/1/report`` on a 24 h window has to answer in 300 ms, which a
    row-by-row read cannot do. Python only reshapes the (small) grouped result:
    sorting, share, category mapping, and the two groups whose key is a
    configured name rather than a stored value.
    """

    def __init__(self, reader, categories: Mapping, host_of_bucket: Mapping | None = None):
        self._reader = reader
        self.categories = dict(categories)
        self._kinds = {str(key).casefold(): str(value)
                       for key, value in (self.categories.get("apps") or {}).items()}
        self._hosts = dict(host_of_bucket or {})

    def _q(self, sql: str, args=()):
        return self._reader._query(sql, args)

    # -- categories --------------------------------------------------------
    def kind(self, app) -> str | None:
        if not app:
            return None
        return self._kinds.get(str(app).casefold())

    # -- grouped rows ------------------------------------------------------
    def _group_rows(self, group: str, buckets: list[str], start: int, end: int,
                    q: str = "") -> list[dict]:
        expr = _GROUP_EXPR[group]
        where, args = _v1_where(expr, buckets, start, end, q,
                                require_value=group in ("app", "title"))
        if where is None:
            return []
        rows = self._q(
            "SELECT " + expr + " AS key, sum(end_ns - start_ns) AS dur_ns,"
            " count(*) AS events, min(start_ns) AS first_ns, max(end_ns) AS last_ns"
            " FROM cloud_events WHERE " + where + " GROUP BY 1", args)
        out: list[dict] = []
        for key, dur_ns, events, first_ns, last_ns in rows:
            if key is None or str(key) == "":
                continue
            out.append({"key": str(key), "label": str(key),
                        "duration_s": float(dur_ns or 0) / 1e9,
                        "events": int(events),
                        "first_ns": int(first_ns or 0), "last_ns": int(last_ns or 0),
                        "first": iso_from_ns(int(first_ns or 0)),
                        "last": iso_from_ns(int(last_ns or 0)),
                        "category": self.kind(key) if group == "app" else None})
        return out

    @staticmethod
    def _merge(target: dict, key: str, rows: Iterable[dict]) -> None:
        slot = target.setdefault(key, {"key": key, "label": key,
                                       "duration_s": 0.0, "events": 0,
                                       "first_ns": 0, "last_ns": 0,
                                       "category": None})
        for row in rows:
            slot["duration_s"] += row["duration_s"]
            slot["events"] += row["events"]
            first, last = row["first_ns"], row["last_ns"]
            slot["first_ns"] = first if not slot["first_ns"] else min(slot["first_ns"], first)
            slot["last_ns"] = max(slot["last_ns"], last)

    def rows(self, group: str, buckets: list[str], start: int, end: int,
             q: str = "") -> list[dict]:
        """Every row of one report group, unpaged and unsorted."""
        if group in ("app", "title", "bucket"):
            items = self._group_rows(group, buckets, start, end, q)
        elif group == "category":
            merged: dict[str, dict] = {}
            for row in self._group_rows("app", buckets, start, end, ""):
                kind = self.kind(row["key"]) or UNCATEGORISED
                if q and q.casefold() not in kind.casefold():
                    continue
                self._merge(merged, kind, [row])
            items = list(merged.values())
            for item in items:
                item["category"] = item["key"]
        else:  # host
            merged = {}
            for row in self._group_rows("bucket", buckets, start, end, ""):
                host = self._hosts.get(row["key"], _split_bucket(row["key"])[1])
                if q and q.casefold() not in host.casefold():
                    continue
                self._merge(merged, host, [row])
            items = list(merged.values())
        for item in items:
            item["first"] = iso_from_ns(item["first_ns"])
            item["last"] = iso_from_ns(item["last_ns"])
        return items

    def report(self, group: str, buckets: list[str], start: int, end: int,
               q: str = "", sort: str = "duration_desc",
               limit: int = V1_LIMIT_DEFAULT, offset: int = 0) -> dict:
        items = self.rows(group, buckets, start, end, q)
        total_dur = sum(item["duration_s"] for item in items)
        total_events = sum(item["events"] for item in items)
        for item in items:
            item["share"] = (item["duration_s"] / total_dur) if total_dur else 0.0
        ordered = _sort_items(items, sort)
        page = ordered[offset:offset + limit]
        return {"total": {"duration_s": total_dur, "events": total_events},
                "rows": [_public_row(item) for item in page],
                "truncated": offset + len(page) < len(ordered)}

    # -- timeseries --------------------------------------------------------
    def timeseries(self, group: str, buckets: list[str], start: int, end: int,
                   interval: str, top: int, tz_offset_min: int,
                   q: str = "") -> dict:
        step_s, align_s = _INTERVALS[interval]
        step_ns = step_s * 1_000_000_000
        off_ns = tz_offset_min * 60 * 1_000_000_000 + align_s * 1_000_000_000

        def slot(ns: int) -> int:
            return (int(ns) + off_ns) // step_ns

        first, last = slot(start), slot(max(start, end - 1))
        count = last - first + 1
        if count < 1:
            count = 1
        if count > V1_MAX_BUCKETS:
            raise Refused(400, "range too long for this interval")

        expr = _GROUP_EXPR["bucket" if group == "bucket" else "app"]
        where, args = _v1_where(expr, buckets, start, end, q if group != "category" else "",
                                require_value=group != "bucket")
        values: dict[str, list[float]] = {}
        if where is not None:
            rows = self._q(
                "SELECT " + expr + " AS key,"
                " CAST(floor((start_ns + ?) / ?) AS BIGINT) AS slot,"
                " sum(end_ns - start_ns) AS dur_ns"
                " FROM cloud_events WHERE " + where + " GROUP BY 1, 2",
                [off_ns, step_ns] + args)
            for key, index, dur_ns in rows:
                if key is None or str(key) == "":
                    continue
                name = str(key) if group != "category" else \
                    (self.kind(key) or UNCATEGORISED)
                if group == "category" and q and q.casefold() not in name.casefold():
                    continue
                series = values.setdefault(name, [0.0] * count)
                at = int(index) - first
                if 0 <= at < count:
                    series[at] += float(dur_ns or 0) / 1e9

        order = sorted(values, key=lambda name: (-sum(values[name]), name))
        kept, rest = order[:top], order[top:]
        other = [0.0] * count
        for name in rest:
            for index, value in enumerate(values[name]):
                other[index] += value
        total = [0.0] * count
        for name in kept:
            for index, value in enumerate(values[name]):
                total[index] += value
        for index, value in enumerate(other):
            total[index] += value

        zone = timezone(timedelta(minutes=tz_offset_min))
        labels = []
        for index in range(count):
            local_ns = (first + index) * step_ns - off_ns
            labels.append(datetime.fromtimestamp(local_ns / 1e9, tz=zone).isoformat())
        return {"interval": interval, "buckets": labels,
                "series": [{"key": name, "values": values[name]} for name in kept],
                "other": {"key": "other", "values": other},
                "total": {"values": total}}

    # -- summary -----------------------------------------------------------
    def summary(self, buckets: list[str], afk: list[str], start: int, end: int,
                tz_offset_min: int) -> dict:
        step_ns = 86_400 * 1_000_000_000
        off_ns = tz_offset_min * 60 * 1_000_000_000
        where, args = _v1_where("bucket", buckets, start, end)
        totals = {"recorded_s": 0.0, "events": 0, "apps": 0, "titles": 0}
        hours = [0.0] * 24
        days: dict[int, float] = {}
        hosts: dict[str, float] = {}
        if where is not None:
            row = self._q(
                "SELECT count(*), sum(end_ns - start_ns),"
                " count(DISTINCT json_extract_string(data, '$.app')),"
                " count(DISTINCT json_extract_string(data, '$.title'))"
                " FROM cloud_events WHERE " + where, args)[0]
            totals = {"recorded_s": float(row[1] or 0) / 1e9, "events": int(row[0]),
                      "apps": int(row[2] or 0), "titles": int(row[3] or 0)}
            rows = self._q(
                "SELECT bucket,"
                " CAST(floor((start_ns + ?) / ?) AS BIGINT) % 24 AS hour,"
                " CAST(floor((start_ns + ?) / ?) AS BIGINT) AS day,"
                " sum(end_ns - start_ns) AS dur_ns"
                " FROM cloud_events WHERE " + where + " GROUP BY 1, 2, 3",
                [off_ns, 3_600 * 1_000_000_000, off_ns, step_ns] + args)
            for bucket, hour, day, dur_ns in rows:
                seconds = float(dur_ns or 0) / 1e9
                hours[int(hour) % 24] += seconds
                days[int(day)] = days.get(int(day), 0.0) + seconds
                host = self._hosts.get(str(bucket), _split_bucket(str(bucket))[1])
                hosts[host] = hosts.get(host, 0.0) + seconds

        afk_s = 0.0
        afk_where, afk_args = _v1_where("bucket", afk, start, end)
        if afk_where is not None:
            afk_where += " AND coalesce(json_extract_string(data, '$.status'), 'afk') = 'afk'"
            afk_s = float(self._q(
                "SELECT sum(end_ns - start_ns) FROM cloud_events WHERE " + afk_where,
                afk_args)[0][0] or 0) / 1e9

        apps = self._group_rows("app", buckets, start, end, "")
        app_total = sum(item["duration_s"] for item in apps)
        for item in apps:
            item["share"] = (item["duration_s"] / app_total) if app_total else 0.0
        top_apps = [_public_row(item) for item in
                    _sort_items(apps, "duration_desc")[:10]]
        categories: dict[str, float] = {}
        for item in apps:
            kind = self.kind(item["key"]) or UNCATEGORISED
            categories[kind] = categories.get(kind, 0.0) + item["duration_s"]

        titles = self._group_rows("title", buckets, start, end, "")
        title_total = sum(item["duration_s"] for item in titles)
        for item in titles:
            item["share"] = (item["duration_s"] / title_total) if title_total else 0.0
        top_titles = [_public_row(item) for item in
                      _sort_items(titles, "duration_desc")[:10]]

        zone = timezone(timedelta(minutes=tz_offset_min))
        first_day = (start + off_ns) // step_ns
        last_day = (max(start, end - 1) + off_ns) // step_ns
        day_rows = []
        for index in range(int(first_day), int(last_day) + 1):
            label = datetime.fromtimestamp((index * step_ns - off_ns) / 1e9,
                                           tz=zone).date().isoformat()
            day_rows.append({"date": label, "duration_s": days.get(index, 0.0)})

        return {"totals": {"recorded_s": totals["recorded_s"],
                            "afk_s": afk_s,
                            "active_s": max(0.0, totals["recorded_s"] - afk_s),
                            "events": totals["events"], "apps": totals["apps"],
                            "titles": totals["titles"]},
                "top_apps": top_apps, "top_titles": top_titles,
                "categories": [{"key": key, "duration_s": value,
                                "share": (value / app_total) if app_total else 0.0}
                               for key, value in sorted(categories.items(),
                                                        key=lambda pair: (-pair[1], pair[0]))],
                "hours": [{"hour": hour, "duration_s": hours[hour]}
                          for hour in range(24)],
                "days": day_rows,
                "hosts": [{"host": host, "duration_s": value}
                          for host, value in sorted(hosts.items(),
                                                    key=lambda pair: (-pair[1], pair[0]))]}

    # -- raw events --------------------------------------------------------
    def events(self, buckets: list[str], start: int, end: int, q: str,
               sort: str, limit: int, offset: int) -> dict:
        if not buckets:
            return {"items": [], "truncated": False}
        where = ["end_ns > ?", "start_ns < ?"]
        args: list = [start, end]
        where.append("bucket IN (" + ",".join("?" * len(buckets)) + ")")
        args.extend(buckets)
        if q:
            where.append(
                "(contains(lower(coalesce(json_extract_string(data, '$.app'), '')), lower(?))"
                " OR contains(lower(coalesce(json_extract_string(data, '$.title'), '')), lower(?)))")
            args.extend([q, q])
        direction = "ASC" if sort == "start_asc" else "DESC"
        args.extend([limit + 1, offset])
        rows = self._q(
            "SELECT bucket, event_id, start_ns, end_ns, data FROM cloud_events"
            " WHERE " + " AND ".join(where) +
            f" ORDER BY start_ns {direction}, event_id {direction} LIMIT ? OFFSET ?",
            args)
        truncated = len(rows) > limit
        items = []
        for bucket, event_id, start_ns, end_ns, data in rows[:limit]:
            parsed: dict = {}
            if isinstance(data, str) and data:
                try:
                    loaded = json.loads(data)
                except ValueError:
                    loaded = None
                if isinstance(loaded, dict):
                    parsed = loaded
            item = {"bucket": str(bucket), "event_id": str(event_id),
                    "start": iso_from_ns(int(start_ns)),
                    "end": iso_from_ns(int(end_ns)),
                    "duration_s": max(0, int(end_ns) - int(start_ns)) / 1e9,
                    "app": parsed.get("app") if isinstance(parsed.get("app"), str) else None,
                    "title": parsed.get("title") if isinstance(parsed.get("title"), str) else None,
                    "data": parsed}
            if len(json.dumps(parsed, ensure_ascii=False)) > V1_DATA_BYTES:
                item["data"] = {}
                item["data_omitted"] = True
            items.append(item)
        return {"items": items, "truncated": truncated}


def _public_row(item: Mapping) -> dict:
    """The wire shape of one ranked row (§3): no internal nanosecond fields."""
    return {"key": item["key"], "label": item["label"],
            "duration_s": item["duration_s"], "events": item["events"],
            "share": item.get("share", 0.0),
            "first": item["first"], "last": item["last"],
            "category": item.get("category")}


class ReadApi:
    """The read model: shapes and scoping, with no HTTP in it."""

    def __init__(self, store, *, settings: Mapping | None = None,
                 hostname: str | None = None, version: str = VERSION,
                 max_events: int = MAX_EVENTS, default_events: int = DEFAULT_EVENTS,
                 categories: Mapping | None = None,
                 categories_path: str | None = None,
                 awql_max_events: int = awql.MAX_PERIOD_EVENTS,
                 awql_max_seconds: float = awql.MAX_PERIOD_SECONDS):
        if not callable(getattr(store, "reader", None)):
            raise ValueError("store must provide reader()")
        self._store = store
        self._settings = dict(settings or {})
        self._hostname = hostname or socket.gethostname() or "aw-cloud-sync"
        self.version = version
        #: The app -> kind mapping ``/api/1`` reports. A configured file wins;
        #: the built-in table is used otherwise so ``meta`` always has one.
        self.categories = (normalise_categories(categories) if categories is not None
                           else load_categories(categories_path))
        #: ``/api/0/settings`` answers what aw-webui reads as ``classes``, plus the
        #: ``[name, rule]`` pairs the AWQL ``categorize`` function takes. Both are
        #: derived from :attr:`categories` and are read-only.
        self.category_classes = category_classes(self.categories)
        #: AWQL guards (§8). Constructor arguments, not constants, so a test can
        #: prove the refusal without materialising 200 000 rows.
        self.awql_max_events = int(awql_max_events)
        self.awql_max_seconds = float(awql_max_seconds)
        if type(max_events) is not int or not 1 <= max_events <= 1_000_000:
            raise ValueError("max_events must be 1..1000000")
        if type(default_events) is not int or not 1 <= default_events <= max_events:
            raise ValueError("default_events must be 1..max_events")
        self.max_events = max_events
        self.default_events = default_events

    # -- helpers -----------------------------------------------------------
    def reads(self) -> DuckReads:
        return DuckReads(self._store.reader())

    def counts(self) -> dict:
        reads = self.reads()
        try:
            return reads.counts()
        finally:
            reads.close()

    def info(self) -> dict:
        reads = self.reads()
        try:
            epoch = reads.first_epoch()
        finally:
            reads.close()
        return {"hostname": self._hostname, "version": self.version,
                "device_id": epoch or "", "testing": False}

    def settings_view(self) -> dict:
        """The configuration plus the read-only category mapping.

        aw-webui's store copies every key of this answer into its state, and
        JSON-parses ``classes``/``views``; the Activity page's category charts
        only fill in when ``classes`` is there, which is why it is always
        answered rather than left to a settings file.
        """
        payload = dict(self._settings)
        payload.setdefault("classes", self.category_classes)
        payload.setdefault("categories", [[item["name"], item["rule"]]
                                          for item in self.category_classes])
        return payload

    def settings(self, key: str | None = None):
        if key is None:
            return self.settings_view()
        return self.settings_view().get(key)

    # -- buckets -----------------------------------------------------------
    def buckets(self, scope: ReaderScope) -> dict:
        """AW's bucket mapping, from the store's own list.

        One bucket id can exist under two ``(device, epoch)`` pairs; AW keys this
        by id, so the row that carries metadata wins and the other is folded in.
        """
        reads = self.reads()
        try:
            rows = reads.bucket_rows()
        finally:
            reads.close()
        chosen: dict[str, Mapping] = {}
        for row in rows:
            bucket = str(row.get("id") or "")
            if not bucket or not scope.allows(bucket):
                continue
            current = chosen.get(bucket)
            if current is None or (not current.get("metadata") and row.get("metadata")):
                chosen[bucket] = row
        return {bucket: self._bucket_doc(row) for bucket, row in chosen.items()}

    def bucket(self, scope: ReaderScope, bucket: str) -> dict | None:
        if not scope.allows(bucket):
            raise Refused(403, "bucket not allowed")
        reads = self.reads()
        try:
            rows = [row for row in reads.bucket_rows()
                    if str(row.get("id") or "") == bucket]
        finally:
            reads.close()
        if not rows:
            return None
        return self._bucket_doc(next((row for row in rows if row.get("metadata")), rows[0]))

    def _bucket_doc(self, row: Mapping) -> dict:
        """One store bucket row (id/device/epoch/metadata/updated_ns) as AW's doc."""
        bucket = str(row.get("id") or "")
        meta: dict = {}
        raw = row.get("metadata")
        if isinstance(raw, str) and raw:
            try:
                parsed = json.loads(raw)
            except ValueError:
                parsed = None
            if isinstance(parsed, dict):
                meta = parsed
        kind, host = _split_bucket(bucket)
        updated = row.get("updated_ns")
        created = iso_from_ns(int(updated)) if isinstance(updated, int) \
            and not isinstance(updated, bool) else None
        data = row.get("data") if isinstance(row.get("data"), dict) else meta.get("data")
        doc = {
            "id": bucket,
            "type": str(row.get("type") or meta.get("type") or kind),
            "client": str(row.get("client") or meta.get("client") or kind),
            "hostname": str(row.get("hostname") or meta.get("hostname") or host),
            # ``created`` is the best fact the projection has: the first event
            # for a bucket derived from events, the metadata write otherwise.
            "created": created,
            # ``last_updated`` is not optional for a real client: aw-webui
            # decides "this bucket has no events" and its recency marker from
            # this field alone (``Buckets.vue``), and sorts hosts by it. The
            # projection keeps one timestamp, so the same instant answers both
            # questions -- omitting the field made every bucket read "无事件".
            "last_updated": created,
            "data": data if isinstance(data, dict) else {},
        }
        events = row.get("events")
        if isinstance(events, int) and not isinstance(events, bool):
            doc["events"] = events
        return doc

    def exists(self, bucket: str) -> bool:
        reads = self.reads()
        try:
            return reads.exists(bucket)
        finally:
            reads.close()

    # -- events ------------------------------------------------------------
    def events(self, scope: ReaderScope, bucket: str, start: int | None,
               end: int | None, limit: int) -> tuple[list[dict], bool]:
        """``(events, truncated)`` for one bucket; never more than ``max_events``."""
        if not scope.allows(bucket):
            raise Refused(403, "bucket not allowed")
        if scope.since_ns is not None and (start is None or start < scope.since_ns):
            raise Refused(403, "history window cannot be proved")
        reads = self.reads()
        try:
            if not reads.exists(bucket):
                raise Refused(404, "bucket not found")
            rows, truncated = reads.events(bucket, start, end, limit)
        finally:
            reads.close()
        return [aw_event(row) for row in rows], truncated

    def iter_events(self, scope: ReaderScope, bucket: str, start: int | None,
                    end: int | None, page: int = EXPORT_PAGE) -> Iterator[dict]:
        """Stream one bucket in keyset pages, for an export that never buffers."""
        for row in self._iter_rows(scope, bucket, start, end, page):
            yield aw_event(row)

    def iter_event_json(self, scope: ReaderScope, bucket: str, start: int | None,
                        end: int | None, page: int = EXPORT_PAGE) -> Iterator[str]:
        """The same stream as text, for a 3 M-row export that must stay fast."""
        for row in self._iter_rows(scope, bucket, start, end, page):
            yield event_json(row)

    def _iter_rows(self, scope: ReaderScope, bucket: str, start: int | None,
                   end: int | None, page: int) -> Iterator[dict]:
        if not scope.allows(bucket):
            raise Refused(403, "bucket not allowed")
        if scope.since_ns is not None:
            raise Refused(403, "history window cannot be proved")
        reads = self.reads()
        try:
            cursor: tuple[int, str] | None = None
            while True:
                rows = reads.page(bucket, start, end, cursor, page)
                if not rows:
                    break
                for row in rows:
                    yield row
                last = rows[-1]
                cursor = (int(last["start_ns"]), str(last["event_id"]))
                if len(rows) < page:
                    break
        finally:
            reads.close()

    def count(self, scope: ReaderScope, bucket: str, start: int | None,
              end: int | None) -> int:
        if not scope.allows(bucket):
            raise Refused(403, "bucket not allowed")
        if scope.since_ns is not None:
            raise Refused(403, "history window cannot be proved")
        reads = self.reads()
        try:
            if not reads.exists(bucket):
                raise Refused(404, "bucket not found")
            return reads.count(bucket, start, end)
        finally:
            reads.close()

    # -- ranked summary ----------------------------------------------------
    def top(self, scope: ReaderScope, start: int | None, end: int | None,
            limit: int) -> dict:
        """Top applications and top window titles for one window.

        Aggregated here, in the store, and never in the browser: ``/events``
        caps at 50 000 rows, so a client-side Top-N over a day of a 3 M-row
        project would rank the first 50 000 events of that day and present the
        result as the day's ranking. A 24 h window on the 3 M baseline already
        holds 86 401 events, so that mistake is not hypothetical.

        Both lists come from one window by construction; an all-bucket aggregate
        cannot be proved to stay inside a bucket allow-list or a history floor,
        so a scoped reader is refused rather than answered with a subset.

        Only the window watcher's buckets are ranked. An afk or input bucket has
        no ``data.app``, and falling back to the bucket name would put
        ``aw-watcher-afk_<host>`` (one multi-hour row) above every real
        application -- which is exactly what the first live preview showed.
        """
        if not scope.global_scope:
            raise Refused(403, "top cannot be scoped to buckets")
        if scope.since_ns is not None and (start is None or start < scope.since_ns):
            raise Refused(403, "history window cannot be proved")
        lo = start if start is not None else -2**62
        hi = end if end is not None else 2**62 - 1
        reads = self.reads()
        try:
            window_buckets = window_bucket_ids(reads.bucket_rows())
            apps = reads.top_field("app", window_buckets, lo, hi, limit)
            titles = reads.top_field("title", window_buckets, lo, hi, limit)
        finally:
            reads.close()
        return {"start": iso_from_ns(start) if start is not None else None,
                "end": iso_from_ns(end) if end is not None else None,
                "start_ns": start, "end_ns": end, "limit": limit,
                "window_buckets": window_buckets,
                "apps": apps, "titles": titles}

    # -- /api/1: the UI's own read model ----------------------------------
    #
    # Six routes, one contract (docs/release-r5-0-0-20261126/r5-ui-v1-contract-20261127.md
    # §2-§7). Every aggregate is one SQL statement in ``V1Queries``; this layer
    # only parses parameters, resolves what a caller may see, and shapes the
    # envelope.

    def _v1_scope(self, reads: DuckReads, scope: ReaderScope,
                  values: Mapping[str, list[str]]) -> tuple[list[str], dict[str, str], str]:
        """``(bucket ids, bucket -> host, scope label)`` for one request.

        A reader token may only see its own buckets: an explicit bucket outside
        them is 403, while ``window``/``all`` is narrowed rather than refused
        (that is what "scoped reader" means). ``bucket=`` narrows further, and
        ``host=`` narrows to one machine.
        """
        rows = reads.bucket_rows()
        all_ids = sorted({str(row.get("id")) for row in rows if row.get("id")})
        hosts = {str(row.get("id")): host_of(row) for row in rows if row.get("id")}
        label = _v1_one(values, "scope", "window") or "window"
        if label == "window":
            requested = window_bucket_ids(rows)
        elif label == "all":
            requested = all_ids
        else:
            if not _IDENTIFIER.fullmatch(label):
                raise Refused(400, "invalid scope")
            if not scope.allows(label):
                raise Refused(403, "bucket not allowed")
            if label not in all_ids:
                raise Refused(404, "bucket not found")
            requested = [label]

        extras = list(values.get("bucket") or ())
        for bucket in extras:
            if not _IDENTIFIER.fullmatch(bucket):
                raise Refused(400, "invalid bucket")
            if not scope.allows(bucket):
                raise Refused(403, "bucket not allowed")
            if bucket not in all_ids:
                raise Refused(404, "bucket not found")
        if extras:
            wanted = set(extras)
            requested = [bucket for bucket in requested if bucket in wanted]

        if scope.buckets is not None:
            requested = [bucket for bucket in requested if bucket in scope.buckets]

        host = _v1_one(values, "host")
        if host is not None:
            if not host or len(host) > 160 or any(ord(char) < 0x20 for char in host):
                raise Refused(400, "invalid host")
            requested = [bucket for bucket in requested if hosts.get(bucket) == host]
        return requested, hosts, label

    def _v1_window(self, reads: DuckReads, scope: ReaderScope,
                   values: Mapping[str, list[str]]) -> tuple[int, int]:
        """The requested window, defaulted to the projection's own range."""
        start = _v1_instant(values, "start")
        end = _v1_instant(values, "end")
        if start is None or end is None:
            lo, hi = reads.event_bounds()
            if hi <= lo:
                lo, hi = 0, 1
            start = lo if start is None else start
            end = hi if end is None else end
        if end <= start:
            raise Refused(400, "invalid time window")
        if scope.since_ns is not None and start < scope.since_ns:
            raise Refused(403, "history window cannot be proved")
        return start, end

    def v1_meta(self, scope: ReaderScope) -> dict:
        reads = self.reads()
        try:
            rows = reads.bucket_rows()
            summary = reads.bucket_summary()
        finally:
            reads.close()
        chosen = [row for row in summary if scope.allows(str(row.get("id")))]
        buckets = [{"id": str(row.get("id")),
                    "type": str(row.get("type") or _split_bucket(str(row.get("id")))[0]),
                    "hostname": host_of(row),
                    "events": int(row.get("events") or 0),
                    "first_ns": int(row.get("first_ns") or 0),
                    "last_ns": int(row.get("last_ns") or 0)}
                   for row in chosen if row.get("id")]
        buckets.sort(key=lambda item: (-item["last_ns"], item["id"]))
        first = min((item["first_ns"] for item in buckets if item["first_ns"]), default=0)
        last = max((item["last_ns"] for item in buckets), default=0)
        hosts = sorted({item["hostname"] for item in buckets if item["hostname"]})
        if not hosts:
            hosts = sorted({host_of(row) for row in rows if row.get("id")})
        return {"version": API_V1_VERSION,
                "now": datetime.now(timezone.utc).isoformat(),
                "hosts": hosts,
                "range": {"first_ns": first, "last_ns": last},
                "buckets": buckets,
                "categories": self.categories}

    def v1_report(self, scope: ReaderScope, raw_query: str) -> dict:
        values = _v1_values(raw_query, {"start", "end", "group", "scope", "bucket",
                                        "q", "host", "sort", "limit", "offset"},
                            multi=("bucket",))
        group = _v1_one(values, "group", "app")
        if group not in _GROUP_NAMES:
            raise Refused(400, "invalid group")
        sort = _v1_one(values, "sort", "duration_desc")
        if sort not in _GROUP_SORTS:
            raise Refused(400, "invalid sort")
        limit = _v1_int(values, "limit", V1_LIMIT_DEFAULT, 1, V1_LIMIT_MAX)
        offset = _v1_int(values, "offset", 0, 0, 1_000_000)
        q = _v1_one(values, "q", "") or ""
        reads = self.reads()
        try:
            start, end = self._v1_window(reads, scope, values)
            buckets, hosts, label = self._v1_scope(reads, scope, values)
            payload = reads.queries(self.categories, hosts).report(
                group, buckets, start, end, q, sort, limit, offset)
        finally:
            reads.close()
        return {"start": iso_from_ns(start), "end": iso_from_ns(end),
                "group": group, "scope": label,
                "total": payload["total"], "rows": payload["rows"],
                "limit": limit, "offset": offset, "truncated": payload["truncated"]}

    def v1_timeseries(self, scope: ReaderScope, raw_query: str) -> dict:
        values = _v1_values(raw_query, {"start", "end", "interval", "group", "top",
                                        "scope", "tz_offset_min", "q"})
        interval = _v1_one(values, "interval", "hour")
        if interval not in _INTERVALS:
            raise Refused(400, "invalid interval")
        group = _v1_one(values, "group", "app")
        if group not in _TS_GROUPS:
            raise Refused(400, "invalid group")
        top = _v1_int(values, "top", 8, 1, V1_TOP_MAX)
        tz_offset = _v1_int(values, "tz_offset_min", 480, -1_440, 1_440)
        q = _v1_one(values, "q", "") or ""
        reads = self.reads()
        try:
            start, end = self._v1_window(reads, scope, values)
            buckets, hosts, _label = self._v1_scope(reads, scope, values)
            payload = reads.queries(self.categories, hosts).timeseries(
                group, buckets, start, end, interval, top, tz_offset, q)
        finally:
            reads.close()
        return payload

    def v1_summary(self, scope: ReaderScope, raw_query: str) -> dict:
        values = _v1_values(raw_query, {"start", "end", "tz_offset_min", "host"})
        tz_offset = _v1_int(values, "tz_offset_min", 480, -1_440, 1_440)
        reads = self.reads()
        try:
            start, end = self._v1_window(reads, scope, values)
            buckets, hosts, _label = self._v1_scope(
                reads, scope, {**values, "scope": ["window"]})
            afk = afk_bucket_ids(reads.bucket_rows())
            if scope.buckets is not None:
                afk = [bucket for bucket in afk if bucket in scope.buckets]
            payload = reads.queries(self.categories, hosts).summary(
                buckets, afk, start, end, tz_offset)
        finally:
            reads.close()
        # §5 has ``tz_offset_min``, so the display range is the caller's local
        # time; the aggregate itself stays keyed on the same instants.
        return {"range": {"start": _iso_local(start, tz_offset),
                          "end": _iso_local(end, tz_offset)}, **payload}

    def v1_events(self, scope: ReaderScope, raw_query: str) -> dict:
        values = _v1_values(raw_query, {"start", "end", "bucket", "q", "scope",
                                        "sort", "limit", "offset"}, multi=("bucket",))
        sort = _v1_one(values, "sort", "start_desc")
        if sort not in ("start_desc", "start_asc"):
            raise Refused(400, "invalid sort")
        limit = _v1_int(values, "limit", V1_LIMIT_DEFAULT, 1, V1_LIMIT_MAX)
        offset = _v1_int(values, "offset", 0, 0, 1_000_000)
        q = _v1_one(values, "q", "") or ""
        reads = self.reads()
        try:
            start, end = self._v1_window(reads, scope, values)
            buckets, hosts, _label = self._v1_scope(reads, scope, values)
            payload = reads.queries(self.categories, hosts).events(
                buckets, start, end, q, sort, limit, offset)
        finally:
            reads.close()
        return {"items": payload["items"], "limit": limit, "offset": offset,
                "truncated": payload["truncated"]}

    def v1_export(self, scope: ReaderScope, raw_query: str) -> dict:
        """The same rows as ``report``, for a CSV body the caller streams.

        ``limit`` is optional here and means "the whole filtered set" when
        absent: a CSV that silently stops at the first page of a ranking is a
        wrong answer, not a small one.
        """
        values = _v1_values(raw_query, {"start", "end", "group", "scope", "bucket",
                                        "q", "host", "sort", "limit", "offset",
                                        "tz_offset_min"},
                            multi=("bucket",))
        group = _v1_one(values, "group", "app")
        if group not in _GROUP_NAMES:
            raise Refused(400, "invalid group")
        sort = _v1_one(values, "sort", "duration_desc")
        if sort not in _GROUP_SORTS:
            raise Refused(400, "invalid sort")
        limit = _v1_int(values, "limit", 0, 0, V1_LIMIT_MAX)
        offset = _v1_int(values, "offset", 0, 0, 1_000_000)
        tz_offset = _v1_int(values, "tz_offset_min", 480, -1_440, 1_440)
        q = _v1_one(values, "q", "") or ""
        reads = self.reads()
        try:
            start, end = self._v1_window(reads, scope, values)
            buckets, hosts, _label = self._v1_scope(reads, scope, values)
            queries = reads.queries(self.categories, hosts)
            items = queries.rows(group, buckets, start, end, q)
        finally:
            reads.close()
        total = sum(item["duration_s"] for item in items)
        for item in items:
            item["share"] = (item["duration_s"] / total) if total else 0.0
        ordered = _sort_items(items, sort)[offset:]
        if limit:
            ordered = ordered[:limit]
        # The filename is a *local* day range: a day that ends at 00:00 next day
        # must still read ``2026-11-20_2026-11-20``, not ``..19_..20``.
        stamp = (f"{_local_date(start, tz_offset)}_{_local_date(max(start, end - 1), tz_offset)}")
        filename = f"report-{group}-{stamp}.csv"
        return {"rows": [_public_row(item) for item in ordered],
                "filename": filename}

    # -- the one write -----------------------------------------------------
    def awql(self, scope: ReaderScope, doc: Mapping) -> list:
        """Run one AWQL program per timeperiod (contract §8).

        The body is aw-server Python's: ``{"query": [str, ...], "timeperiods":
        ["start/end", ...]}``. Only an administrator session reaches this; the
        handler has already refused a reader token.
        """
        if not scope.human:
            raise Refused(403, "reader tokens cannot query")
        if not isinstance(doc, Mapping):
            raise Refused(400, "query body must be an object")
        unknown = set(doc) - {"query", "timeperiods"}
        if unknown:
            raise Refused(400, f"unexpected query field: {sorted(unknown)[0]}")
        statements = doc.get("query")
        if isinstance(statements, str):
            statements = [statements]
        if (not isinstance(statements, list) or not statements
                or not all(isinstance(item, str) for item in statements)):
            raise Refused(400, "query must be a non-empty list of strings")
        if sum(len(item) for item in statements) > 64 * 1024:
            raise Refused(400, "query is too long")
        periods = doc.get("timeperiods")
        if (not isinstance(periods, list) or not periods
                or not all(isinstance(item, str) for item in periods)):
            raise Refused(400, "timeperiods must be a non-empty list of strings")
        reads = self.reads()
        try:
            return awql.run_query(reads.raw(), statements, periods,
                                  max_events=self.awql_max_events,
                                  max_seconds=self.awql_max_seconds)
        finally:
            reads.close()

    # -- the one write -----------------------------------------------------
    def reset(self, *, actor: str, bucket: str | None, start_ns: int | None,
              end_ns: int | None, reason: str, dry_run: bool,
              confirm: str | None) -> dict:
        """Delete one scope from the projection, through the store.

        r5.0 §1 owns this: ``DuckStore.reset_scope(ResetScope, actor=...,
        dry_run=..., confirm=...)`` decides what a reset means (tombstones, the
        ledger hand-off, the audit row). This class only validates the scope and
        normalises the answer, so no SQL for a write ever lives here.

        A store that predates the reset API answers 501: an older build must not
        report success for a delete it cannot perform.
        """
        reset_scope = getattr(self._store, "reset_scope", None)
        if not callable(reset_scope):
            raise Refused(501, "reset is not available in this build")
        result = reset_scope(_scope_type()(bucket=bucket, start_ns=start_ns,
                                           end_ns=end_ns, reason=reason),
                             actor=actor, dry_run=dry_run, confirm=confirm)
        deleted = result.get("deleted") if isinstance(result, dict) else None
        if type(deleted) is not int or deleted < 0:
            raise RuntimeError("store returned an invalid reset result")
        buckets = result.get("buckets")
        if buckets is None:
            buckets = {}
        if not isinstance(buckets, dict):
            raise RuntimeError("store returned invalid reset bucket counts")
        return {"deleted": deleted, "buckets": buckets,
                "dry_run": bool(result.get("dry_run", dry_run)),
                "tombstone_id": result.get("tombstone_id")}


class _Stream:
    """Buffered writer for an export body.

    ``BaseHTTPRequestHandler.wfile`` is unbuffered: one ``write`` is one
    ``send`` syscall. 1 M events would be 1 M syscalls, so text is collected to
    ~64 KiB before it goes out. ``written`` is the byte count for the audit
    line, counted after UTF-8 encoding rather than guessed from ``len(text)``.
    """

    def __init__(self, write, limit: int = 65536):
        self._write = write
        self._limit = limit
        self._parts: list[str] = []
        self._size = 0
        self.written = 0

    def write(self, text: str) -> None:
        if not text:
            return
        self._parts.append(text)
        self._size += len(text)
        if self._size >= self._limit:
            self.flush()

    def flush(self) -> None:
        if not self._parts:
            return
        payload = "".join(self._parts).encode("utf-8")
        self._parts.clear()
        self._size = 0
        self._write(payload)
        self.written += len(payload)


# --------------------------------------------------------------------------
# HTTP
# --------------------------------------------------------------------------


def _window(raw_query: str, *, limit_allowed: bool, default_limit: int,
            max_limit: int) -> tuple[int | None, int | None, int, bool]:
    """Parse ``start``/``end``/``limit``; returns ``(start, end, limit, capped)``."""
    values = _query_values(raw_query)
    if values is None:
        raise Refused(400, "malformed query")
    allowed = {"start", "end", "limit"} if limit_allowed else {"start", "end"}
    if set(values) - allowed:
        raise Refused(400, "query parameter not allowed")
    if any(len(items) != 1 for items in values.values()):
        raise Refused(400, "duplicate query parameter")
    window: dict[str, int | None] = {"start": None, "end": None}
    for key in ("start", "end"):
        if key in values:
            parsed = _nano(values[key][0])
            if parsed is None:
                raise Refused(400, "invalid time window")
            window[key] = parsed
    if window["start"] is not None and window["end"] is not None \
            and window["start"] > window["end"]:
        raise Refused(400, "invalid time window")
    limit, capped = default_limit, False
    if limit_allowed and "limit" in values:
        text = values["limit"][0]
        if not _LIMIT.fullmatch(text):
            raise Refused(400, "invalid limit")
        limit = int(text)
        if limit == -1:
            limit = max_limit
        elif limit == 0:
            raise Refused(400, "invalid limit")
        elif limit > max_limit:
            limit, capped = max_limit, True
    return window["start"], window["end"], limit, capped


def _v1_values(raw_query: str, allowed: set[str],
               multi: tuple[str, ...] = ()) -> dict[str, list[str]]:
    """Strict ``k=v`` parsing for ``/api/1``: unknown keys are 400, not ignored."""
    values = _query_values(raw_query)
    if values is None:
        raise Refused(400, "malformed query")
    unknown = set(values) - set(allowed)
    if unknown:
        raise Refused(400, f"unknown query parameter: {sorted(unknown)[0]}")
    for key, items in values.items():
        if len(items) != 1 and key not in multi:
            raise Refused(400, "duplicate query parameter")
    return values


def _v1_one(values: Mapping[str, list[str]], key: str, default: str | None = None):
    items = values.get(key)
    return items[0] if items else default


def _v1_instant(values: Mapping[str, list[str]], key: str) -> int | None:
    """A nanosecond integer or an RFC 3339 instant, as the contract allows."""
    text = _v1_one(values, key)
    if text is None:
        return None
    if _DIGITS.fullmatch(text):
        return int(text)
    parsed = _nano(text)
    if parsed is None:
        raise Refused(400, f"invalid {key}")
    return parsed


def _v1_int(values: Mapping[str, list[str]], key: str, default: int,
            low: int, high: int) -> int:
    text = _v1_one(values, key)
    if text is None:
        return default
    if not re.fullmatch(r"-?[0-9]{1,9}", text):
        raise Refused(400, f"invalid {key}")
    value = int(text)
    if not low <= value <= high:
        raise Refused(400, f"invalid {key}")
    return value


def _rate_allowed(state: dict, now: float, limit: int) -> bool:
    """Rolling-window budget, the same shape as the r4.8 shell's."""
    starts = state.setdefault("starts", [])
    while starts and now - starts[0] >= RATE_WINDOW:
        starts.pop(0)
    if len(starts) >= limit:
        return False
    starts.append(now)
    return True


#: Fields a reset request may carry; anything else is a typo, not an option.
RESET_FIELDS = frozenset({"bucket", "start_ns", "end_ns", "reason",
                          "dry_run", "confirm"})


def reset_request(doc) -> dict:
    """Validate a ``POST /api/0/reset`` body, or refuse it with 400.

    Every check here is a *scope* check, so it runs before the store is touched:
    a request that fails validation must leave the projection byte-identical.
    """
    if not isinstance(doc, dict):
        raise Refused(400, "reset body must be an object")
    unknown = set(doc) - RESET_FIELDS
    if unknown:
        raise Refused(400, f"unexpected reset field: {sorted(unknown)[0]}")

    bucket = doc.get("bucket")
    if bucket is not None and (not isinstance(bucket, str)
                              or not _IDENTIFIER.fullmatch(bucket)):
        raise Refused(400, "invalid bucket")

    bounds: dict[str, int | None] = {"start_ns": None, "end_ns": None}
    for key in ("start_ns", "end_ns"):
        value = doc.get(key)
        if value is None:
            continue
        if type(value) is not int or not -(2**63) <= value <= 2**63 - 1:
            raise Refused(400, f"invalid {key}")
        bounds[key] = value
    if bounds["start_ns"] is not None and bounds["end_ns"] is not None \
            and bounds["start_ns"] > bounds["end_ns"]:
        raise Refused(400, "invalid window")

    reason = doc.get("reason")
    if not isinstance(reason, str):
        raise Refused(400, "reason is required")
    reason = reason.strip()
    if not 1 <= len(reason) <= 500:
        raise Refused(400, "reason must be 1..500 characters")
    if any(ord(char) < 0x20 or ord(char) == 0x7F for char in reason):
        raise Refused(400, "reason must be one line")

    dry_run = doc.get("dry_run", False)
    if type(dry_run) is not bool:
        raise Refused(400, "dry_run must be a boolean")

    confirm = doc.get("confirm")
    if confirm is not None and confirm != "ALL":
        raise Refused(400, 'confirm must be "ALL" or absent')
    if bucket is None and confirm != "ALL":
        # The store refuses this too (r5.0 R7); refusing here keeps the error
        # a 400 that provably wrote nothing.
        raise Refused(400, 'a global reset requires confirm="ALL"')

    return {"bucket": bucket, "start_ns": bounds["start_ns"],
            "end_ns": bounds["end_ns"], "reason": reason,
            "dry_run": dry_run, "confirm": confirm}


def _audit_scope(bucket, start_ns, end_ns, reason) -> str:
    """One-line scope summary for the audit record (no newlines, bounded)."""
    text = f"bucket={bucket or '*'}"
    text += f" start_ns={start_ns if start_ns is not None else '*'}"
    text += f" end_ns={end_ns if end_ns is not None else '*'}"
    if reason:
        shown = reason if len(reason) <= 120 else reason[:117] + "..."
        text += f" reason={shown}"
    return text


def _audit_counts(counts: dict) -> str:
    """``bucket=n,bucket=n`` for the audit line, truncated to one field."""
    parts = [f"{name}:{int(count)}" for name, count in sorted(counts.items())]
    text = "counts=" + (",".join(parts) if parts else "-")
    if len(text) <= AUDIT_COUNTS_MAX:
        return text
    return text[:AUDIT_COUNTS_MAX - 12] + f"(+{len(parts)} buckets)"


#: There used to be an "Activity needs AWQL" notice injected into the aw-webui
#: shell, because ``POST /api/0/query/`` answered 501 and that page could never
#: load. The query surface is real now (see ``awql.py``), so the shell is served
#: exactly as built: no injected style, no injected script, no extra route.


def make_server(address: tuple[str, int], api: ReadApi, admin: AdminAuth,
                readers: ReaderAuth | None = None, *, read_concurrency: int = READ_CONCURRENCY,
                secure_cookies: bool = False, ssl_context: ssl.SSLContext | None = None,
                export_rate: int = RATE_MAX, static_root: str | None = None,
                ui_v1_root: str | None = None, clock=time.time):
    """Build the read API server. ``serve_forever`` is the caller's business.

    ``static_root`` is the built aw-webui ``dist``; when given, a GET or HEAD
    outside ``/api/`` is answered from it, so one process is both the API and
    the page the browser opens (the embedded AW server did the same). Paths
    are resolved under the real root and never escape it.

    ``ui_v1_root`` is this project's own interface. When it holds an
    ``index.html`` it owns exactly two path spaces -- ``/`` and
    ``/assets/v1/<name>`` -- so the aw-webui pages on every other path keep
    working. A root without ``index.html`` is ignored rather than served as a
    half-built UI.
    """
    if type(read_concurrency) is not int or read_concurrency < 1:
        raise ValueError("read_concurrency must be a positive integer")
    if type(export_rate) is not int or export_rate < 1:
        raise ValueError("export_rate must be a positive integer")
    readers = readers or ReaderAuth()
    root = os.path.realpath(static_root) if static_root else None
    if root is not None and not os.path.isdir(root):
        raise ValueError(f"static_root is not a directory: {static_root}")
    ui_root = None
    if ui_v1_root:
        candidate_ui = os.path.realpath(ui_v1_root)
        if os.path.isfile(os.path.join(candidate_ui, "index.html")):
            ui_root = candidate_ui
        else:
            LOG.warning("ui_v1_root has no index.html, serving aw-webui only: %s",
                        ui_v1_root)
    slots = threading.BoundedSemaphore(read_concurrency)
    exports = threading.BoundedSemaphore(EXPORT_SLOTS)
    #: One destructive write at a time: a second reset is refused, not queued.
    resets = threading.BoundedSemaphore(1)
    rate_lock = threading.Lock()
    rates: dict[str, dict] = {}

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        server_version = "aw-cloud-sync"
        sys_version = ""

        def setup(self):
            super().setup()
            self.connection.settimeout(30)
            self.request_started = time.monotonic()
            # Once a status line is on the wire, a second one would corrupt the
            # body instead of reporting the failure: see _serve.
            self._sent = False
            self._body_read = False

        def log_message(self, *_args):
            # Access logging is the audit line in _serve, never this hook:
            # this one would print the raw target including the query string.
            pass

        # -- plumbing ------------------------------------------------------
        def _pay(self, status: int, body, *, extra=(), head: bool | None = None) -> int:
            payload = json.dumps(body, ensure_ascii=False, default=str).encode("utf-8")
            head = (self.command == "HEAD") if head is None else head
            self.send_response_only(status)
            self.send_header("Content-Type", "application/json")
            for name, value in extra:
                self.send_header(name, value)
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Content-Length", str(len(payload)))
            self.send_header("Connection", "close")
            self.end_headers()
            self._sent = True
            self.close_connection = True
            if head:
                return 0
            try:
                self.wfile.write(payload)
            except OSError:
                return 0
            return len(payload)

        def _stream_begin(self, extra=(), content_type: str = "application/json") -> None:
            # No Content-Length: an export can be hundreds of megabytes and must
            # not be buffered. Close ends the body, which is why Connection is
            # always close on this server.
            self.send_response_only(200)
            self.send_header("Content-Type", content_type)
            for name, value in extra:
                self.send_header(name, value)
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Connection", "close")
            self.end_headers()
            self._sent = True
            self.close_connection = True

        # -- entry points --------------------------------------------------
        def do_GET(self):
            self._serve()

        def do_HEAD(self):
            self._serve()

        def do_POST(self):
            self._serve()

        do_PUT = do_DELETE = do_PATCH = do_OPTIONS = do_TRACE = do_CONNECT = do_POST

        def _fail(self, status: int, body, extra=()) -> int:
            """Answer with an error, unless the status line has already gone out.

            A stream that breaks halfway cannot report a new status without
            writing a second status line into the body; the honest signal left
            is to close the connection, which the audit line records.
            """
            if self._sent:
                self.close_connection = True
                return 0
            self._drain_body()
            try:
                return self._pay(status, body, extra=extra)
            except OSError:
                return 0

        def _drain_body(self, limit: int = 64 * 1024) -> None:
            """Consume an unread request body before answering.

            A refusal answers before the body is parsed (that is the point: a
            refused write must not be read as an instruction). Closing a socket
            that still holds unread bytes sends a reset, so the caller would see
            a transport error instead of the 403 it is owed. Bounded on purpose:
            a huge body is closed, not read.
            """
            if self._body_read or not self.command:
                return
            lengths = self.headers.get_all("Content-Length") or []
            if len(lengths) != 1 or self.headers.get_all("Transfer-Encoding"):
                return
            try:
                length = int(lengths[0])
            except (TypeError, ValueError):
                return
            if not 0 < length <= limit:
                return
            try:
                self.rfile.read(length)
            except OSError:
                pass
            self._body_read = True

        def _serve(self):
            context = {"reader": "-", "path": "-", "kind": "read",
                       "truncated": False, "extra": ()}
            status, written = 500, 0
            try:
                status, written = self._dispatch(context)
            except Refused as refusal:
                status = refusal.status
                written = self._fail(
                    refusal.status,
                    refusal.body if refusal.body is not None
                    else {"error": refusal.message},
                    extra=refusal.headers)
            except (TimeoutError, socket.timeout):
                status = 408
                written = self._fail(408, {"error": "request timeout"})
            except Exception:  # noqa: BLE001 - a bug here must not kill the server
                LOG.exception("unhandled error serving %s %s",
                              self.command, context.get("path"))
                status = 500
                written = self._fail(500, {"error": "internal error"})
            finally:
                elapsed = int((time.monotonic() - self.request_started) * 1000)
                extra = "".join(f" {item}" for item in context.get("extra") or ())
                AUDIT.info(
                    "reader=%s method=%s path=%s status=%d ms=%d bytes=%d kind=%s"
                    " truncated=%s%s",
                    context["reader"], self.command or "-", context["path"] or "-",
                    status, elapsed, written, context["kind"],
                    "true" if context["truncated"] else "false", extra)

        # -- the human door --------------------------------------------------
        #: aw-webui has no login form of its own: it was written against an AW
        #: server that trusts whoever can reach the port. With a session cookie
        #: this server can be the same thing for a signed-in human, so the one
        #: thing missing is a page that turns the admin password into that
        #: cookie. Two paths, no JavaScript, no assets.
        def _login_page(self, context: dict) -> tuple[int, int]:
            context["kind"] = "auth"
            context["path"] = "/login"
            target = self._next_path()
            token = self._cookie_token()
            if token and admin.session(token) is not None:
                return self._redirect(target)
            return self._html(200, self._login_html(next_path=target))

        def _next_path(self) -> str:
            """Where to go after signing in; only a same-origin path is accepted."""
            _path, _, query = (self.path or "").partition("?")
            values = _query_values(query) or {}
            candidate = (values.get("next") or [""])[0]
            return _safe_next(candidate)

        def _login_submit(self, context: dict) -> tuple[int, int]:
            context["kind"] = "auth"
            context["path"] = "/login"
            fields = self._form_body()
            client = self.client_address[0] if self.client_address else "unknown"
            target = _safe_next(fields.get("next") or "/")
            result = admin.login(fields.get("password"),
                                 username=fields.get("username") or admin.username,
                                 client=client)
            context["reader"] = f"admin:{client}" if result.ok else "-"
            if result.ok:
                cookie = cookie_header(result.token, ttl=admin.session_ttl,
                                      secure=secure_cookies)
                # 303 so a refresh does not resubmit the password.
                return self._redirect(target, cookies=[cookie])
            context["extra"] = (f"client={client}", f"reason={result.reason}",
                                f"delay_ms={int(result.delay * 1000)}")
            if result.reason == "locked":
                message = ("Too many failed attempts. Try again in "
                           f"{int((result.retry_after or admin.lockout) / 60)} minutes.")
                return self._html(423, self._login_html(message, next_path=target))
            return self._html(401, self._login_html("Wrong user name or password.",
                                                    next_path=target))

        def _logout_submit(self) -> tuple[int, int]:
            token = self._cookie_token()
            if token:
                admin.logout(token)
            return self._redirect("/login", cookies=[expired_cookie()])

        def _login_html(self, message: str = "", next_path: str = "/") -> bytes:
            notice = (f'<p class="notice">{_html_escape(message)}</p>'
                      if message else "")
            hidden = (f'<input type=hidden name=next value="{_html_escape(next_path)}">'
                      if next_path and next_path != "/" else "")
            return (
                "<!doctype html><html lang=en><head><meta charset=utf-8>"
                "<meta name=viewport content=\"width=device-width,initial-scale=1\">"
                "<title>ActivityWatch \u00b7 sign in</title><style>"
                "body{margin:0;min-height:100vh;display:flex;align-items:center;"
                "justify-content:center;background:#f5f5f7;color:#1d1d1f;"
                "font:16px/1.5 system-ui,-apple-system,'Segoe UI',sans-serif}"
                "form{background:#fff;padding:32px;border-radius:14px;width:320px;"
                "box-shadow:0 8px 30px rgba(0,0,0,.08)}h1{font-size:19px;margin:0 0 18px}"
                "label{display:block;font-size:13px;color:#6e6e73;margin:12px 0 4px}"
                "input{width:100%;box-sizing:border-box;padding:9px 11px;font-size:15px;"
                "border:1px solid #d2d2d7;border-radius:8px}"
                "button{margin-top:20px;width:100%;padding:10px;font-size:15px;"
                "border:0;border-radius:8px;background:#0071e3;color:#fff;cursor:pointer}"
                ".notice{margin:0 0 14px;padding:8px 10px;border-radius:8px;"
                "background:#fff2f4;color:#b3261e;font-size:14px}"
                ".alt{margin:16px 0 0;text-align:center;font-size:13px}"
                ".alt a{color:#0071e3;text-decoration:none}"
                "</style></head><body><form method=post action=/login>"
                "<h1>ActivityWatch</h1>" + notice + hidden +
                "<label for=u>User</label><input id=u name=username value=admin "
                "autocomplete=username autocapitalize=none>"
                "<label for=p>Password</label><input id=p name=password type=password "
                "autocomplete=current-password autofocus>"
                "<button type=submit>Sign in</button></form>"
                "<p class=alt><a href=\"/summary\">只读摘要 / Read-only summary</a></p>"
                "</body></html>"
            ).encode("utf-8")

        def _page(self, status: int, payload: bytes, *, no_store: bool = False
                  ) -> tuple[int, int]:
            """One HTML document, with the headers a page needs (not an asset)."""
            self.send_response_only(status)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Cache-Control", "no-store" if no_store else "public, max-age=300")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Content-Length", str(len(payload)))
            self.send_header("Connection", "close")
            self.end_headers()
            self._sent = True
            self.close_connection = True
            if (self.command or "").upper() == "HEAD":
                return (status, 0)
            try:
                self.wfile.write(payload)
            except OSError:
                return (status, 0)
            return (status, len(payload))

        def _html(self, status: int, payload: bytes) -> tuple[int, int]:
            self.send_response_only(status)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Content-Security-Policy",
                             "default-src 'none'; style-src 'unsafe-inline'; "
                             "form-action 'self'; frame-ancestors 'none'")
            self.send_header("Content-Length", str(len(payload)))
            self.send_header("Connection", "close")
            self.end_headers()
            self._sent = True
            self.close_connection = True
            if (self.command or "").upper() == "HEAD":
                return (status, 0)
            try:
                self.wfile.write(payload)
            except OSError:
                return (status, 0)
            return (status, len(payload))

        def _redirect(self, location: str, cookies=()) -> tuple[int, int]:
            self.send_response_only(303)
            self.send_header("Location", location)
            for cookie in cookies:
                self.send_header("Set-Cookie", cookie)
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", "0")
            self.send_header("Connection", "close")
            self.end_headers()
            self._sent = True
            self.close_connection = True
            return (303, 0)

        # -- the summary page ------------------------------------------------
        #: aw-webui's own activity page needs AWQL (``POST /api/0/query/``), which
        #: this server answers with a 501 by contract. Rather than fork its router
        #: or hand out an endpoint that pretends to speak AWQL, the two rankings
        #: it shows most often get a page of their own: same origin, same session
        #: cookie, no JavaScript, no assets. Kept out of the static root because a
        #: file dropped in a built ``dist`` disappears on the next build.
        def _summary_range(self) -> str:
            _path, _, query = (self.path or "").partition("?")
            values = _query_values(query) or {}
            name = (values.get("range") or ["today"])[0]
            if name not in SUMMARY_RANGES:
                raise Refused(400, "unknown range")
            return name

        def _summary_page(self, context: dict) -> tuple[int, int]:
            context["kind"] = "page"
            context["path"] = "/summary"
            token = self._cookie_token()
            session = admin.session(token) if token else None
            if session is None:
                if root is not None:
                    return self._redirect("/login?next=" + quote(
                        self.path or "/summary", safe="/?=&"))
                raise Refused(401, "unauthorized")
            context["reader"] = session.name
            name = self._summary_range()
            now_ns = time.time_ns()
            back = SUMMARY_RANGES[name]
            if back is None:
                midnight = datetime.now().astimezone().replace(
                    hour=0, minute=0, second=0, microsecond=0)
                start_ns = int(midnight.timestamp() * 1_000_000_000)
            elif back < 0:
                start_ns = None
            else:
                start_ns = now_ns - back * 1_000_000_000
            scope = ReaderScope(session.name, None, None, human=True, csrf=session.csrf)
            payload = api.top(scope, start_ns, now_ns, TOP_DEFAULT)
            context["extra"] = (f"range={name}", f"apps={len(payload['apps'])}",
                                f"titles={len(payload['titles'])}")
            return self._html(200, self._summary_html(name, payload, start_ns, now_ns))

        def _summary_html(self, name: str, payload: dict, start_ns: int | None,
                          end_ns: int) -> bytes:
            until = datetime.fromtimestamp(end_ns / 1e9).astimezone()
            if start_ns is None:
                local, zone = None, (until.tzname() or "local")
            else:
                local = datetime.fromtimestamp(start_ns / 1e9).astimezone()
                zone = local.tzname() or "local"
            labels = {"today": ("今天", "Today, since midnight"),
                      "4h": ("最近 4 小时", "Last 4 hours"),
                      "24h": ("最近 24 小时", "Last 24 hours"),
                      "all": ("全部", "Everything in this projection")}
            title, subtitle = labels[name]

            def chips() -> str:
                out = []
                for key, (label, _sub) in labels.items():
                    current = key == name
                    out.append(
                        f'<a class="chip{" on" if current else ""}"'
                        f' href="/summary?range={key}"'
                        f'{" aria-current=page" if current else ""}>{label}</a>')
                return "".join(out)

            def table(items: list[dict], key: str, empty: str) -> str:
                if not items:
                    return f'<p class=empty>{_html_escape(empty)}</p>'
                biggest = max(item["duration_s"] for item in items) or 1.0
                rows = []
                for item in items:
                    width = max(1, int(round(100 * item["duration_s"] / biggest)))
                    rows.append(
                        "<tr><td class=name>" + _html_escape(item[key]) + "</td>"
                        f"<td class=num>{fmt_duration(item['duration_s'])}</td>"
                        f"<td class=num>{item['events']}</td>"
                        '<td class=bar><span style="width:' + str(width) + '%"></span></td></tr>')
                return ("<table><thead><tr><th>名称</th><th>时长</th><th>事件</th>"
                        "<th class=bar>占比</th></tr></thead><tbody>" + "".join(rows)
                        + "</tbody></table>")

            window = (f"{local.strftime('%Y-%m-%d %H:%M')} → "
                      f"{until.strftime('%H:%M')} {zone}") if local else (
                          f"全部 → {until.strftime('%Y-%m-%d %H:%M')} {zone}")
            body = (
                "<!doctype html><html lang=zh-CN><head><meta charset=utf-8>"
                "<meta name=viewport content=\"width=device-width,initial-scale=1\">"
                f"<title>{_html_escape(title)} · 摘要</title><style>"
                "*{box-sizing:border-box}body{margin:0;background:#f5f5f7;color:#1d1d1f;"
                "font:15px/1.5 system-ui,-apple-system,'Segoe UI','PingFang SC',sans-serif}"
                "header{padding:22px 24px 6px;max-width:1080px;margin:0 auto}"
                "h1{font-size:22px;margin:0 0 2px}.sub{color:#6e6e73;font-size:13px;margin:0}"
                ".chips{display:flex;gap:8px;margin:16px 0 0;flex-wrap:wrap}"
                ".chip{padding:6px 13px;border-radius:999px;background:#fff;color:#1d1d1f;"
                "text-decoration:none;font-size:13px;border:1px solid #e3e3e8}"
                ".chip.on{background:#0071e3;border-color:#0071e3;color:#fff}"
                "main{max-width:1080px;margin:0 auto;padding:16px 24px 40px;display:grid;"
                "grid-template-columns:repeat(auto-fit,minmax(380px,1fr));gap:18px}"
                "section{background:#fff;border-radius:14px;padding:18px 20px;"
                "box-shadow:0 2px 14px rgba(0,0,0,.05)}"
                "h2{font-size:15px;margin:0 0 12px;color:#1d1d1f}"
                "table{width:100%;border-collapse:collapse;font-size:13.5px;"
                "table-layout:fixed}"
                "th{text-align:left;font-weight:500;color:#86868b;padding:0 0 6px;"
                "font-size:12px;text-transform:uppercase;letter-spacing:.03em}"
                "td{padding:6px 0;border-top:1px solid #f0f0f2;vertical-align:middle}"
                "th:nth-child(2),td:nth-child(2){width:84px}"
                "th:nth-child(3),td:nth-child(3){width:92px;padding-left:16px}"
                "td:nth-child(3){color:#86868b;font-size:12.5px}"
                "th.bar,td.bar{width:96px}"
                "td.name{overflow:hidden;text-overflow:ellipsis;"
                "white-space:nowrap;padding-right:10px}"
                "td.num{text-align:right;font-variant-numeric:tabular-nums;"
                "white-space:nowrap;padding-left:10px}"
                "td.bar{padding-left:12px}"
                "td.bar span{display:block;height:7px;border-radius:4px;background:#0071e3;"
                "opacity:.75;min-width:3px}"
                ".empty{color:#86868b;font-size:13px;margin:6px 0 2px}"
                "footer{max-width:1080px;margin:0 auto;padding:0 24px 30px;color:#86868b;"
                "font-size:12px;display:flex;gap:16px;flex-wrap:wrap;align-items:center}"
                "footer a{color:#0071e3;text-decoration:none}"
                "footer form{margin:0}footer button{background:none;border:0;padding:0;"
                "color:#0071e3;font:inherit;cursor:pointer}"
                "</style></head><body><header>"
                f"<h1>{_html_escape(title)}</h1>"
                f"<p class=sub>{_html_escape(subtitle)} · {_html_escape(window)}</p>"
                f"<nav class=chips>{chips()}</nav></header><main>"
                "<section><h2>Top Applications</h2>"
                + table(payload["apps"], "app", "该窗口内没有应用事件。")
                + "</section><section><h2>Top Window Titles</h2>"
                + table(payload["titles"], "title", "该窗口内没有窗口标题。")
                + "</section></main><footer>"
                f"<span>{_html_escape(api._hostname)} · {_html_escape(api.version)}</span>"
                "<span>只读摘要 · 数据来自 /api/0/top · 条宽相对本列表最大值</span>"
                "<a href=\"/\">ActivityWatch 界面</a>"
                "<form method=post action=/logout><button>登出</button></form>"
                "</footer></body></html>"
            )
            return body.encode("utf-8")

        def _cookie_token(self) -> str | None:
            raw = self.headers.get("Cookie")
            for name, value in parse_cookies(raw or "").items():
                if name == SESSION_COOKIE:
                    return value
            return None

        def _form_body(self) -> dict:
            """``application/x-www-form-urlencoded`` only; bounded."""
            lengths = self.headers.get_all("Content-Length") or []
            if len(lengths) != 1 or self.headers.get_all("Transfer-Encoding"):
                raise Refused(411, "length required")
            try:
                length = int(lengths[0])
            except (TypeError, ValueError):
                raise Refused(400, "bad length") from None
            if not 0 < length <= MAX_LOGIN_BODY:
                raise Refused(400, "bad length")
            raw = self.rfile.read(length)
            self._body_read = True
            try:
                text = raw.decode("utf-8")
            except UnicodeDecodeError:
                raise Refused(400, "body must be utf-8") from None
            fields = {}
            for pair in text.split("&"):
                if not pair:
                    continue
                key, _, value = pair.partition("=")
                key = unquote_plus(key)
                if key not in ("username", "password", "next"):
                    raise Refused(400, "unexpected login field")
                fields[key] = unquote_plus(value)
            if "password" not in fields:
                raise Refused(400, "password required")
            return fields

        # -- static web UI --------------------------------------------------
        def _static(self, raw_path: str, context: dict) -> tuple[int, int]:
            """Answer one GET/HEAD from ``static_root``.

            A missing file with no suffix is a client-side route, so it gets the
            SPA shell (a deep link like ``/timeline`` must not 404); a missing
            ``.js`` stays a JSON 404.
            """
            context["kind"] = "static"
            context["path"] = raw_path or "/"
            if "%" in raw_path or "\\" in raw_path or "\x00" in raw_path:
                raise Refused(403, "path not allowed")
            # Two roots, chosen before resolution: the v1 UI owns exactly ``/``
            # and ``/assets/v1/``; every other path keeps its aw-webui meaning.
            base = root
            if ui_root is not None and raw_path in ("", "/"):
                base, relative = ui_root, "index.html"
            elif ui_root is not None and raw_path.startswith("/assets/v1/"):
                base, relative = ui_root, raw_path[len("/assets/v1/"):]
                if not relative or "/" in relative or relative in (".", ".."):
                    raise Refused(403, "path not allowed")
            elif raw_path in ("", "/"):
                relative = "index.html"
            else:
                relative = raw_path[1:]
                parts = relative.split("/")
                if any(part in ("", ".", "..") for part in parts):
                    raise Refused(403, "path not allowed")
            if base is None:
                raise Refused(404, "not found")
            candidate = os.path.realpath(os.path.join(base, relative))
            if candidate != base and not candidate.startswith(base + os.sep):
                raise Refused(403, "path not allowed")
            if os.path.isdir(candidate):
                candidate = os.path.join(candidate, "index.html")
            if not os.path.isfile(candidate):
                if "." in os.path.basename(candidate):
                    return (404, self._fail(404, {"error": "not found"}))
                candidate = os.path.join(base, "index.html")
                if not os.path.isfile(candidate):
                    return (404, self._fail(404, {"error": "not found"}))
            if candidate.endswith("index.html"):
                # aw-webui has no login of its own: served to a visitor without a
                # session it renders a blank page behind two 401s. Send them to
                # the door instead, and come back to where they were going.
                token = self._cookie_token()
                if not token or admin.session(token) is None:
                    return self._redirect(
                        "/login?next=" + quote(raw_path or "/", safe="/"))
            if candidate.endswith("index.html"):
                try:
                    with open(candidate, "rb") as handle:
                        shell = handle.read()
                except OSError:
                    return (404, self._fail(404, {"error": "not found"}))
                return self._page(200, shell, no_store=True)
            try:
                handle = open(candidate, "rb")
            except OSError:
                return (404, self._fail(404, {"error": "not found"}))
            with handle:
                length = os.fstat(handle.fileno()).st_size
                kind = mimetypes.guess_type(candidate)[0] or "application/octet-stream"
                if kind.startswith("text/") or kind in (
                        "application/javascript", "application/json",
                        "application/manifest+json"):
                    kind += "; charset=utf-8"
                self.send_response_only(200)
                self.send_header("Content-Type", kind)
                self.send_header("Content-Length", str(length))
                # The shell must never be cached (a new build has a new asset
                # hash); the hashed assets may be, briefly.
                self.send_header("Cache-Control",
                                 "no-store" if candidate.endswith("index.html")
                                 else "public, max-age=300")
                self.send_header("X-Content-Type-Options", "nosniff")
                self.send_header("Connection", "close")
                self.end_headers()
                self._sent = True
                self.close_connection = True
                if (self.command or "").upper() == "HEAD":
                    return 0
                written = 0
                try:
                    while True:
                        chunk = handle.read(64 * 1024)
                        if not chunk:
                            break
                        self.wfile.write(chunk)
                        written += len(chunk)
                except OSError:
                    return (200, written)
                return (200, written)

        # -- dispatch ------------------------------------------------------
        def _dispatch(self, context: dict) -> tuple[int, int]:
            raw = self.path or ""
            if not isinstance(raw, str) or "#" in raw:
                raise Refused(403, "path not allowed")
            raw_path, _, raw_query = raw.partition("?")
            method = (self.command or "").upper()
            if root is not None and raw_path in ("/login", "/logout"):
                if raw_path == "/login" and method in ("GET", "HEAD"):
                    return self._login_page(context)
                if raw_path == "/login" and method == "POST":
                    return self._login_submit(context)
                if raw_path == "/logout" and method == "POST":
                    return self._logout_submit()
                raise Refused(403, "method not allowed")
            if raw_path == "/summary":
                # The page needs no static root: it is rendered here, unlike the
                # built aw-webui bundle. Before ``_static`` on purpose -- the SPA
                # fallback would otherwise answer a typo'd /summary with index.
                if method in ("GET", "HEAD"):
                    return self._summary_page(context)
                raise Refused(403, "method not allowed")
            if root is not None and method in ("GET", "HEAD") \
                    and not raw_path.startswith("/api/"):
                return self._static(raw_path, context)
            split = _normalise_path(raw_path)
            if split is None:
                raise Refused(403, "path not allowed")
            path, segments = split
            context["path"] = path
            route = route_for(segments)
            if route is None:
                v1 = route_v1_for(segments)
                if v1 is not None:
                    # ``/api/1`` is read-only by contract: no POST, no write block.
                    if method not in ("GET", "HEAD"):
                        raise Refused(405, "method not allowed",
                                      [("Allow", "GET, HEAD")])
                    route = v1
            if route is None:
                raise Refused(403, "path not allowed")

            if route.kind == "auth-login":
                if method != "POST":
                    raise Refused(403, "method not allowed")
                context["kind"] = "auth"
                return self._login(context)
            if route.kind == "query":
                return self._query(context, method)
            if route.kind == "reset":
                # The only write this server performs. Every other write method
                # still falls into the blanket refusal below.
                return self._reset(context, method)
            if route.kind in ("auth-logout", "auth-session"):
                # Session routes are exempt from the write block: logging out is
                # the one POST a browser must be able to make, and it proves
                # itself with the CSRF token rather than a path allow-list.
                wanted = "POST" if route.kind == "auth-logout" else "GET"
                if method != wanted:
                    raise Refused(403, "method not allowed")
                scope, session_token = self._authenticate()
                if scope is None:
                    raise Refused(401, "unauthorized", [("WWW-Authenticate", "Bearer")])
                context["reader"] = scope.name
                context["kind"] = "auth"
                if route.kind == "auth-logout":
                    return self._logout(context, scope, session_token)
                return self._session_info(scope, session_token)
            if method in _WRITE_METHODS:
                # Before authentication on purpose: the refusal is policy, it
                # reveals nothing about the caller, and it is the same answer
                # for every credential this server can issue. The caller is
                # still identified for the audit line, when it can be -- a
                # session lookup and a digest compare, never a password hash.
                scope, _token = self._authenticate()
                context["reader"] = scope.name if scope is not None else "-"
                context["kind"] = "write-blocked"
                raise Refused(403, "write methods are disabled")

            scope, session_token = self._authenticate()
            if scope is None:
                raise Refused(401, "unauthorized", [("WWW-Authenticate", "Bearer")])
            context["reader"] = scope.name

            if not self._slot(slots):
                raise Refused(429, "too many concurrent reads")
            try:
                return self._read(route, scope, raw_query, context)
            finally:
                slots.release()

        # -- credentials ---------------------------------------------------
        def _authenticate(self) -> tuple[ReaderScope | None, str | None]:
            cookies = parse_cookies(self.headers.get("Cookie"))
            token = cookies.get(SESSION_COOKIE)
            if token:
                session = admin.session(token)
                if session is not None:
                    return ReaderScope(session.name, None, None, human=True,
                                       csrf=session.csrf), token
            values = self.headers.get_all("Authorization") or []
            if len(values) == 1:
                raw = bearer_token(values[0])
                if raw is not None:
                    matched = readers.authenticate(raw)
                    if matched is not None:
                        return matched, None
            return None, None

        @staticmethod
        def _slot(semaphore) -> bool:
            return semaphore.acquire(blocking=False)

        def _csrf_ok(self, scope: ReaderScope, token: str | None) -> bool:
            provided = self.headers.get(CSRF_HEADER)
            if not scope.human or token is None:
                return False
            values = self.headers.get_all(CSRF_HEADER) or []
            if len(values) != 1:
                return False
            return admin.check_csrf(token, provided)

        # -- auth routes ---------------------------------------------------
        def _body(self, limit: int) -> dict:
            if self.headers.get_all("Transfer-Encoding"):
                raise Refused(411, "one Content-Length required")
            lengths = self.headers.get_all("Content-Length") or []
            if len(lengths) != 1:
                raise Refused(411, "one Content-Length required")
            try:
                length = int(lengths[0])
            except (TypeError, ValueError):
                raise Refused(400, "invalid body size") from None
            if not 0 <= length <= limit:
                raise Refused(413, "invalid body size")
            if length == 0:
                raise Refused(400, "empty body")
            content_type = (self.headers.get("Content-Type") or "").split(";")[0].strip()
            if content_type.lower() != "application/json":
                raise Refused(415, "application/json required")
            raw = self.rfile.read(length)
            if len(raw) != length:
                raise Refused(400, "incomplete body")
            self._body_read = True
            try:
                doc = json.loads(raw)
            except (ValueError, UnicodeDecodeError):
                raise Refused(400, "invalid JSON") from None
            if not isinstance(doc, dict):
                raise Refused(400, "invalid JSON")
            return doc

        def _login(self, context: dict) -> tuple[int, int]:
            doc = self._body(MAX_LOGIN_BODY)
            if set(doc) - {"username", "password"}:
                raise Refused(400, "unexpected login field")
            client = self.client_address[0] if self.client_address else "unknown"
            result = admin.login(doc.get("password"), username=doc.get("username"),
                                 client=client)
            if result.ok:
                extra = [("Set-Cookie", cookie_header(result.token,
                                                      ttl=admin.session_ttl,
                                                      secure=secure_cookies))]
                return 200, self._pay(200, {
                    "authenticated": True, "user": admin.username,
                    "csrf_token": result.csrf, "expires_in": admin.session_ttl,
                }, extra=extra)
            context["extra"] = (f"client={client}",
                                f"reason={result.reason}",
                                f"delay_ms={int(result.delay * 1000)}")
            if result.reason == "locked":
                raise Refused(423, "account locked; retry later",
                              [("Retry-After", str(result.retry_after or admin.lockout))])
            if result.reason == "bad request":
                raise Refused(400, "invalid credentials")
            raise Refused(401, "invalid credentials")

        def _logout(self, context: dict, scope: ReaderScope,
                    token: str | None) -> tuple[int, int]:
            if not scope.human:
                raise Refused(403, "only a session can log out")
            if not self._csrf_ok(scope, token):
                raise Refused(403, "CSRF token required")
            admin.logout(token)
            return 200, self._pay(200, {"authenticated": False},
                                  extra=[("Set-Cookie", expired_cookie())])

        def _session_info(self, scope: ReaderScope, token: str | None) -> tuple[int, int]:
            if not scope.human:
                return 200, self._pay(200, {"authenticated": True, "user": scope.name,
                                            "kind": "reader", "csrf_token": None})
            session = admin.session(token)
            if session is None:  # expired between the two calls
                raise Refused(401, "unauthorized")
            return 200, self._pay(200, {
                "authenticated": True, "user": session.name, "kind": "admin",
                "csrf_token": session.csrf,
                "expires_in": session.expires_in(admin.session_ttl, clock()),
            })

        def _query(self, context: dict, method: str) -> tuple[int, int]:
            """``POST /api/0/query/``: AWQL over the projection (contract §8).

            Read-only in effect and in enforcement: the storage adapter refuses
            every write, and a reader token is refused here exactly like
            ``/api/0/export``. No CSRF header is required -- aw-webui's activity
            page posts this from its own JavaScript and never sends one, and a
            read that changes nothing is not what CSRF protects.
            """
            if method != "POST":
                raise Refused(405, "method not allowed", [("Allow", "POST")])
            scope, _ = self._authenticate()
            if scope is None:
                raise Refused(401, "unauthorized", [("WWW-Authenticate", "Bearer")])
            context["reader"] = scope.name
            context["kind"] = "query"
            if not scope.human:
                raise Refused(403, "reader tokens cannot query")
            doc = self._body(MAX_QUERY_BODY)
            started = time.monotonic()
            if not self._slot(slots):
                raise Refused(429, "too many concurrent reads")
            try:
                result = api.awql(scope, doc)
            except awql.QueryFailed as failure:
                context["extra"] = (f"type={failure.kind}",)
                raise Refused(400, failure.message,
                              body={"type": failure.kind,
                                    "message": failure.message}) from None
            finally:
                slots.release()
            context["extra"] = (f"periods={len(result)}",
                                f"engine_ms={int((time.monotonic() - started) * 1000)}")
            return 200, self._pay(200, result)

        # -- /api/1 -------------------------------------------------------
        def _v1(self, name: str, scope: ReaderScope, raw_query: str,
                context: dict) -> tuple[int, int]:
            context["kind"] = "v1-" + name
            if name == "export.csv":
                return self._v1_export(scope, raw_query, context)
            if name == "meta":
                if raw_query:
                    raise Refused(400, "query not allowed")
                return 200, self._pay(200, api.v1_meta(scope))
            handler = {"report": api.v1_report, "timeseries": api.v1_timeseries,
                       "summary": api.v1_summary, "events": api.v1_events}[name]
            payload = handler(scope, raw_query)
            context["truncated"] = bool(payload.get("truncated"))
            return 200, self._pay(200, payload)

        def _v1_export(self, scope: ReaderScope, raw_query: str,
                       context: dict) -> tuple[int, int]:
            """``/api/1/export.csv``: streamed, never buffered (§7)."""
            payload = api.v1_export(scope, raw_query)
            context["kind"] = "v1-export"
            context["extra"] = (f"rows={len(payload['rows'])}",)
            stream = _Stream(self.wfile.write)
            self._stream_begin(
                content_type="text/csv; charset=utf-8",
                extra=[("Content-Disposition",
                        f'attachment; filename="{payload["filename"]}"')])
            if self.command == "HEAD":
                return 200, 0
            buffer = io.StringIO()
            writer = csv.writer(buffer, lineterminator="\r\n",
                                quoting=csv.QUOTE_MINIMAL)
            try:
                writer.writerow(["key", "duration_s", "events", "share", "category"])
                stream.write(buffer.getvalue())
                for row in payload["rows"]:
                    buffer.seek(0)
                    buffer.truncate(0)
                    writer.writerow([row["key"], f"{row['duration_s']:.3f}",
                                     row["events"], f"{row['share']:.6f}",
                                     row["category"] or ""])
                    stream.write(buffer.getvalue())
                stream.flush()
            except (BrokenPipeError, ConnectionResetError):
                context["kind"] = "v1-export-aborted"
            except Exception:  # noqa: BLE001 - headers are out; only a close is left
                LOG.exception("v1 csv broke mid-stream reader=%s", scope.name)
                context["kind"] = "v1-export-aborted"
            return 200, stream.written

        # -- the one write -------------------------------------------------
        def _reset(self, context: dict, method: str) -> tuple[int, int]:
            """``POST /api/0/reset``: admin session + CSRF, or nothing.

            A reader token gets the same 403 body every other write gets, so a
            token holder cannot tell that this one path would have worked.
            """
            if method != "POST":
                raise Refused(403, "method not allowed")
            scope, session_token = self._authenticate()
            if scope is None:
                raise Refused(401, "unauthorized", [("WWW-Authenticate", "Bearer")])
            context["reader"] = scope.name
            if not scope.human:
                context["kind"] = "write-blocked"
                raise Refused(403, "write methods are disabled")
            context["kind"] = "reset"
            if not self._csrf_ok(scope, session_token):
                raise Refused(403, "CSRF token required")

            request = reset_request(self._body(MAX_RESET_BODY))
            context["extra"] = (
                f"actor={scope.name}",
                _audit_scope(request["bucket"], request["start_ns"],
                             request["end_ns"], request["reason"]),
                f"dry_run={'true' if request['dry_run'] else 'false'}",
            )
            if not resets.acquire(blocking=False):
                raise Refused(429, "a reset is already running")
            try:
                result = api.reset(actor=scope.name, **request)
            except Refused:
                raise
            except ValueError as exc:
                # The store refuses a scope it cannot honour (r5.0 R7/R8).
                raise Refused(400, str(exc) or "invalid reset scope") from None
            except Exception:  # noqa: BLE001 - never let a failure look like success
                LOG.exception("reset failed actor=%s bucket=%s", scope.name,
                              request["bucket"])
                raise Refused(500, "reset failed") from None
            finally:
                resets.release()

            counts = result["buckets"]
            context["extra"] = (
                f"actor={scope.name}",
                _audit_scope(request["bucket"], request["start_ns"],
                             request["end_ns"], request["reason"]),
                _audit_counts(counts),
                f"deleted={result['deleted']}",
                f"dry_run={'true' if result['dry_run'] else 'false'}",
                f"tombstone={result['tombstone_id']}",
            )
            return 200, self._pay(200, {
                "deleted": result["deleted"],
                "buckets": counts,
                "dry_run": result["dry_run"],
            })

        # -- read routes ---------------------------------------------------
        def _read(self, route: Route, scope: ReaderScope, raw_query: str,
                  context: dict) -> tuple[int, int]:
            if route.kind.startswith("v1-"):
                return self._v1(route.kind[3:], scope, raw_query, context)
            if route.kind == "info":
                self._no_query(raw_query)
                return 200, self._pay(200, api.info())
            if route.kind in ("settings", "setting"):
                if not scope.global_scope:
                    raise Refused(403, "settings cannot be scoped")
                self._no_query(raw_query)
                if route.kind == "settings":
                    return 200, self._pay(200, api.settings())
                value = api.settings(route.key)
                if value is None:
                    raise Refused(404, "setting not found")
                return 200, self._pay(200, value)
            if route.kind == "buckets":
                self._no_query(raw_query)
                return 200, self._pay(200, api.buckets(scope))
            if route.kind == "top":
                start, end, limit, capped = _window(
                    raw_query, limit_allowed=True,
                    default_limit=TOP_DEFAULT, max_limit=TOP_MAX)
                payload = api.top(scope, start, end, limit)
                context["extra"] = (
                    f"start={payload['start'] or '*'}",
                    f"end={payload['end'] or '*'}",
                    f"n={limit}",
                    f"apps={len(payload['apps'])}",
                    f"titles={len(payload['titles'])}",
                    f"capped={'true' if capped else 'false'}",
                )
                return 200, self._pay(200, payload)
            if route.kind == "bucket":
                self._no_query(raw_query)
                doc = api.bucket(scope, route.bucket)
                if doc is None:
                    raise Refused(404, "bucket not found")
                return 200, self._pay(200, doc)
            if route.kind == "events":
                start, end, limit, capped = _window(
                    raw_query, limit_allowed=True,
                    default_limit=api.default_events, max_limit=api.max_events)
                rows, truncated = api.events(scope, route.bucket, start, end, limit)
                truncated = truncated or capped
                context["truncated"] = truncated
                return 200, self._pay(200, rows, extra=[
                    ("X-AW-Limit", str(limit)),
                    ("X-AW-Returned", str(len(rows))),
                    ("X-AW-Truncated", "true" if truncated else "false"),
                ])
            if route.kind == "bucket-count":
                start, end, _limit, _capped = _window(
                    raw_query, limit_allowed=False,
                    default_limit=api.default_events, max_limit=api.max_events)
                return 200, self._pay(200, api.count(scope, route.bucket, start, end))
            if route.kind == "export-bucket":
                self._no_query(raw_query)
                if not scope.allows(route.bucket):
                    raise Refused(403, "bucket not allowed")
                if scope.since_ns is not None:
                    raise Refused(403, "history window cannot be proved")
                docs = {route.bucket: api.bucket(scope, route.bucket)}
                if docs[route.bucket] is None:
                    raise Refused(404, "bucket not found")
                return self._export(scope, [route.bucket], docs, context)
            if route.kind == "export-all":
                self._no_query(raw_query)
                if not scope.global_scope or scope.since_ns is not None:
                    raise Refused(403, "global export cannot be scoped")
                docs = api.buckets(scope)
                return self._export(scope, list(docs), docs, context)
            raise Refused(403, "path not allowed")

        @staticmethod
        def _no_query(raw_query: str) -> None:
            if raw_query:
                raise Refused(400, "query not allowed")

        # -- export --------------------------------------------------------
        def _export(self, scope: ReaderScope, bucket_ids: list[str],
                    docs: dict, context: dict) -> tuple[int, int]:
            who = scope.name
            with rate_lock:
                state = rates.setdefault(who, {})
                if not _rate_allowed(state, clock(), export_rate):
                    raise Refused(429, "reader rate limit")
            if not exports.acquire(blocking=False):
                raise Refused(429, "an export is already running")
            context["kind"] = "export"
            stream = _Stream(self.wfile.write)
            try:
                self._stream_begin()
                if self.command == "HEAD":
                    return 200, 0
                stream.write('{"buckets":{')
                first = True
                for bucket in bucket_ids:
                    doc = docs.get(bucket)
                    if doc is None:
                        continue
                    meta = dict(doc)
                    meta.pop("events", None)
                    if not first:
                        stream.write(",")
                    first = False
                    stream.write(json.dumps(bucket, ensure_ascii=False) + ":")
                    stream.write(json.dumps(meta, ensure_ascii=False)[:-1]
                                 + ',"events":[')
                    prefix = ""
                    for text in api.iter_event_json(scope, bucket, None, None):
                        stream.write(prefix)
                        stream.write(text)
                        prefix = ","
                    stream.write("]}")
                stream.write("}}")
                stream.flush()
            except (BrokenPipeError, ConnectionResetError):
                # Not covered by an automated test: closing a socket mid-stream
                # cannot be produced reliably from the same process, and a fake
                # writer would only test the fake. The branch exists so a client
                # that walks away does not turn into a 500 or a second status
                # line; the audit line records kind=export-aborted.
                context["kind"] = "export-aborted"
            except Exception:  # noqa: BLE001 - headers are out; only a close is left
                LOG.exception("export broke mid-stream reader=%s", scope.name)
                context["kind"] = "export-aborted"
            finally:
                exports.release()
            return 200, stream.written

    class Server(ThreadingHTTPServer):
        daemon_threads = True
        block_on_close = False
        request_queue_size = 32

    server = Server(address, Handler)
    server.api = api
    server.admin = admin
    server.readers = readers
    if ssl_context is not None:
        server.socket = ssl_context.wrap_socket(server.socket, server_side=True)
    return server


# --------------------------------------------------------------------------
# configuration and CLI
# --------------------------------------------------------------------------

TOP_LEVEL = {"listen", "store", "admin_password_hash", "admin_username", "readers",
             "settings_path", "session_ttl", "read_concurrency", "secure_cookies",
             "tls", "hostname", "max_events", "export_rate", "lockout_path",
             "sessions_path", "ledger_path", "webui_dist", "webui_v1",
             "categories_path"}


#: This project's own UI: ``<repo>/webui-v1``, found from the package location
#: so a copied deployment keeps working without extra configuration.
def default_ui_v1() -> str:
    here = os.path.dirname(os.path.abspath(__file__))
    return os.path.realpath(os.path.join(here, "..", "..", "webui-v1"))

DEFAULT_CONFIG = "/etc/aw-cloud-sync/http-api.json"


def _safe_next(value: str) -> str:
    """A same-origin path, or ``/``; never a scheme, host or ``//``."""
    if not isinstance(value, str) or not value.startswith("/"):
        return "/"
    if value.startswith("//") or "\\" in value or ":" in value:
        return "/"
    if any(ord(char) < 0x20 or ord(char) == 0x7F for char in value):
        return "/"
    return value


def _html_escape(text: str) -> str:
    return (str(text).replace("&", "&amp;").replace("<", "&lt;")
            .replace(">", "&gt;").replace('"', "&quot;"))


def fmt_duration(seconds: float) -> str:
    """``1h 05m`` / ``12m 03s`` / ``7s`` -- what a person reads, not 3903.4."""
    total = int(round(max(0.0, float(seconds or 0.0))))
    hours, rest = divmod(total, 3600)
    minutes, secs = divmod(rest, 60)
    if hours:
        return f"{hours}h {minutes:02d}m"
    if minutes:
        return f"{minutes}m {secs:02d}s"
    return f"{secs}s"


def default_lockout_path(store: str) -> str:
    """Where the per-source counters are mirrored when the config names none."""
    return store + ".lockout.json"


def default_sessions_path(store: str) -> str:
    """Where live sessions are mirrored so a restart keeps them."""
    return store + ".sessions.json"


def lockout_path_from_config(path: str) -> str:
    """Read only ``lockout_path`` (falling back to ``store``) from a config.

    ``unlock`` must work on a server whose admin hash or store is unreadable to
    the operator's shell, so this never validates the rest of the file.
    """
    try:
        with open(path, "r", encoding="utf-8") as handle:
            raw = json.load(handle)
    except OSError as exc:
        raise AuthConfigError(f"cannot read {path}: {exc.strerror}") from None
    except ValueError:
        raise AuthConfigError(f"{path} is not JSON") from None
    if not isinstance(raw, dict):
        raise AuthConfigError("config must be a JSON object")
    value = raw.get("lockout_path")
    if value is None:
        store = raw.get("store")
        if isinstance(store, str) and store:
            return default_lockout_path(store)
        raise AuthConfigError("config has no lockout_path and no store")
    if not isinstance(value, str) or not value:
        raise AuthConfigError("lockout_path must be a non-empty string")
    return value


@dataclass
class ApiConfig:
    listen: str = "127.0.0.1:8080"
    store: str = ""
    admin_password_hash: str = ""
    admin_username: str = "admin"
    readers: dict | None = None
    settings_path: str | None = None
    session_ttl: int = 7 * 24 * 3600
    read_concurrency: int = READ_CONCURRENCY
    secure_cookies: bool = False
    tls: dict | None = None
    hostname: str | None = None
    max_events: int = MAX_EVENTS
    export_rate: int = RATE_MAX
    #: Mirror of the per-source login counters; ``unlock`` edits this file.
    lockout_path: str | None = None
    #: Mirror of live sessions; keeps a browser signed in across restarts.
    sessions_path: str | None = None
    #: The ledger a reset must tombstone; without it ``reset`` answers 5xx.
    ledger_path: str | None = None
    #: Built aw-webui ``dist``; when set the same port also serves the pages.
    webui_dist: str | None = None
    #: This project's UI directory; ``/`` and ``/assets/v1/`` only.
    webui_v1: str | None = None
    #: Optional ``{"kinds": {...}, "apps": {...}}`` mapping for ``/api/1``.
    categories_path: str | None = None

    def bind(self) -> tuple[str, int]:
        host, sep, port = self.listen.rpartition(":")
        if not sep or not host:
            raise AuthConfigError("listen must be host:port")
        try:
            return host, int(port)
        except ValueError:
            raise AuthConfigError("listen must be host:port") from None


def load_config(path: str) -> ApiConfig:
    try:
        with open(path, "r", encoding="utf-8") as handle:
            raw = json.load(handle)
    except OSError as exc:
        raise AuthConfigError(f"cannot read {path}: {exc.strerror}") from None
    except ValueError:
        raise AuthConfigError(f"{path} is not JSON") from None
    if not isinstance(raw, dict):
        raise AuthConfigError("config must be a JSON object")
    unknown = set(raw) - TOP_LEVEL
    if unknown:
        raise AuthConfigError(f"unknown config keys: {sorted(unknown)}")
    cfg = ApiConfig(**raw)
    if not isinstance(cfg.store, str) or not cfg.store:
        raise AuthConfigError("store is required")
    if not isinstance(cfg.admin_password_hash, str) or not cfg.admin_password_hash:
        raise AuthConfigError("admin_password_hash is required (use hash-password)")
    if not isinstance(cfg.listen, str):
        raise AuthConfigError("listen must be a string")
    host, _port = cfg.bind()
    if cfg.tls is None and host not in LOOPBACK:
        raise AuthConfigError(
            "plaintext is only allowed on a loopback bind; configure tls or listen=127.0.0.1:port")
    if cfg.tls is not None:
        if not isinstance(cfg.tls, dict) or set(cfg.tls) != {"cert", "key"}:
            raise AuthConfigError('tls must be {"cert": ..., "key": ...}')
    return cfg


def build_server(cfg: ApiConfig):
    """Open the store and build the server; the caller closes ``server.store``."""
    from .duckstore import DuckStore

    settings = None
    if cfg.settings_path:
        try:
            with open(cfg.settings_path, "r", encoding="utf-8") as handle:
                settings = json.load(handle)
        except OSError as exc:
            raise AuthConfigError(f"cannot read settings: {exc.strerror}") from None
        except ValueError:
            raise AuthConfigError("settings file is not JSON") from None
        if not isinstance(settings, dict):
            raise AuthConfigError("settings must be a JSON object")
        unknown = set(settings) - set(_SETTINGS_KEYS)
        if unknown:
            raise AuthConfigError(f"unknown settings keys: {sorted(unknown)}")

    store = DuckStore(cfg.store, ledger_path=cfg.ledger_path)
    api = ReadApi(store, settings=settings, hostname=cfg.hostname,
                  max_events=cfg.max_events,
                  categories_path=cfg.categories_path)
    admin = AdminAuth(cfg.admin_password_hash, username=cfg.admin_username,
                      session_ttl=cfg.session_ttl,
                      lockout_path=cfg.lockout_path or default_lockout_path(cfg.store),
                      sessions_path=(cfg.sessions_path
                                     or default_sessions_path(cfg.store)))
    readers = ReaderAuth(cfg.readers)
    context = None
    if cfg.tls is not None:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(cfg.tls["cert"], cfg.tls["key"])
    server = make_server(cfg.bind(), api, admin, readers,
                         read_concurrency=cfg.read_concurrency,
                         secure_cookies=cfg.secure_cookies or context is not None,
                         ssl_context=context, export_rate=cfg.export_rate,
                         static_root=cfg.webui_dist,
                         # ``/`` belongs to aw-webui unless a v1 UI is configured
                         # explicitly; the v1 mount stays available for a skin.
                         ui_v1_root=cfg.webui_v1)
    server.store = store
    return server


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        prog="aw-cloud-sync-http-api",
        description="ActivityWatch-compatible read API over the DuckDB projection")
    sub = parser.add_subparsers(dest="command", required=True)
    serve_parser = sub.add_parser("serve", help="serve the read API")
    serve_parser.add_argument("--config", default=DEFAULT_CONFIG)
    sub.add_parser("hash-password", help="hash a password read from stdin")
    unlock_parser = sub.add_parser(
        "unlock", help="clear login failure counters (no restart needed)")
    unlock_parser.add_argument("--config", default=DEFAULT_CONFIG,
                               help="config to take lockout_path from")
    unlock_parser.add_argument("--lockout", default=None,
                               help="the lockout file itself, overriding the config")
    unlock_parser.add_argument("--client", default=None,
                               help="only this client address; default: every source")
    args = parser.parse_args(argv)

    logging.basicConfig(level=logging.INFO,
                        format="%(asctime)s %(levelname)s %(name)s %(message)s")

    if args.command == "hash-password":
        password = sys.stdin.readline().rstrip("\n")
        try:
            print(hash_password(password))
        except AuthConfigError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        return 0

    if args.command == "unlock":
        try:
            path = args.lockout or lockout_path_from_config(args.config)
            removed = unlock_file(path, client=args.client)
        except AuthConfigError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        scope = f"client {args.client}" if args.client else "every source"
        print(f"unlocked {removed} ({scope}) in {path}")
        return 0

    try:
        cfg = load_config(args.config)
    except AuthConfigError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    server = build_server(cfg)
    host, port = cfg.bind()
    LOG.info("read API on %s:%d store=%s readers=%d", host, port, cfg.store,
             len(server.readers.scopes()))
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
        server.store.close()
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
