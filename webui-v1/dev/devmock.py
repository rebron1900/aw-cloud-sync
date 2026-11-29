#!/usr/bin/env python3
"""Dev-only mock of the frozen ``/api/1`` contract (r5.0 UI v1).

Not part of the served UI: ``webui-v1`` is mounted flat at ``/assets/v1/<name>``
and ``/`` -> ``index.html``, so this file is never reachable over HTTP. It exists
so the six pages can be built and measured against *real* projection data
before the backend's ``/api/1`` implementation lands; once it does, the UI needs
no change because both speak the contract in
``docs/release-r5-0-0-20261126/r5-ui-v1-contract-20261127.md``.

Usage::

    .venv/bin/python webui-v1/dev/devmock.py \
        --db ~/.local/share/aw-cloud-sync/projection.duckdb --port 5610 \
        --password <admin password>

It lives in ``webui-v1/dev/`` on purpose: the mount serves ``webui-v1`` flat at
``/assets/v1/<name>`` and refuses sub-directories, so nothing here is reachable
over HTTP.

It serves, from ``webui-v1/``: ``/`` -> index.html, ``/assets/v1/<name>`` ->
``<name>`` (flat), ``/login``, ``/logout``, and the read-only ``/api/1/*``
routes: meta, report, timeseries, summary, events, export.csv.
"""
from __future__ import annotations

import argparse
import csv
import io
import json
import os
import secrets
import sys
import threading
import time
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, quote, urlparse

import duckdb

HERE = os.path.dirname(os.path.abspath(__file__))
DEFAULT_LIMIT = 100
MAX_LIMIT = 500
DATA_CAP = 2048
CATEGORY_FILE = os.path.join(HERE, "dev-mock.json")

#: Fallback mapping used only when ``dev-mock.json`` is absent. The real mapping
#: is what ``/api/1/meta`` reports; this is a stand-in for local development.
FALLBACK_CATEGORIES = {
    "kinds": {"work": "productive", "browsing": "neutral", "chat": "neutral",
              "media": "distracting", "other": "neutral", "uncategorized": "neutral"},
    "apps": {
        "chrome.exe": "browsing", "cent browser": "browsing", "msedge.exe": "browsing",
        "code.exe": "work", "tabby.exe": "work", "openmausbot.exe": "work",
        "et.exe": "work", "wps.exe": "work", "winword.exe": "work",
        "excel.exe": "work", "powerpnt.exe": "work", "obsidian.exe": "work",
        "notepad++.exe": "work", "hydee.exe": "work",
        "weixin.exe": "chat", "wxwork.exe": "chat", "telegram.exe": "chat",
        "discord.exe": "chat", "slack.exe": "chat",
        "vlc.exe": "media", "potplayermini64.exe": "media", "spotify.exe": "media",
        "explorer.exe": "other", "linger.exe": "other", "utools.exe": "other",
    },
}

SESSIONS: dict[str, float] = {}
SESSION_TTL = 8 * 3600


# --------------------------------------------------------------------------- #
# time helpers
# --------------------------------------------------------------------------- #
def offset(tz_min: int) -> timezone:
    return timezone(timedelta(minutes=tz_min))


def iso(ns: int, tz_min: int) -> str:
    dt = datetime.fromtimestamp(ns / 1e9, offset(tz_min))
    return dt.isoformat(timespec="seconds")


def iso_local_floor(ns: int, tz_min: int, unit: str) -> str:
    dt = datetime.fromtimestamp(ns / 1e9, offset(tz_min))
    if unit == "hour":
        dt = dt.replace(minute=0, second=0, microsecond=0)
    elif unit == "day":
        dt = dt.replace(hour=0, minute=0, second=0, microsecond=0)
    elif unit == "week":
        dt = dt.replace(hour=0, minute=0, second=0, microsecond=0) - timedelta(
            days=dt.weekday())
    return dt.isoformat(timespec="seconds")


def parse_time(value: str | None, default: int | None = None) -> int | None:
    """Contract: ns integer or ISO-8601."""
    if value is None or value == "":
        return default
    text = value.strip()
    try:
        return int(text)
    except ValueError:
        pass
    dt = datetime.fromisoformat(text.replace("Z", "+00:00"))
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return int(dt.timestamp() * 1e9)


# --------------------------------------------------------------------------- #
# data access
# --------------------------------------------------------------------------- #
class DevData:
    def __init__(self, db_path: str):
        self.db_path = os.path.realpath(os.path.expanduser(db_path))
        self.lock = threading.Lock()
        self.con = duckdb.connect(self.db_path, read_only=True)
        self.categories = self._load_categories()
        self.buckets_sql = "(SELECT DISTINCT bucket, metadata FROM cloud_buckets)"
        self.buckets = self._buckets()
        span = self.con.execute(
            "SELECT min(start_ns), max(end_ns) FROM cloud_events").fetchone()
        self.first_ns, self.last_ns = (span[0] or 0), (span[1] or 0)

    def _load_categories(self) -> dict:
        for path in (CATEGORY_FILE,):
            try:
                with open(path, "r", encoding="utf-8") as handle:
                    raw = json.load(handle)
                if isinstance(raw, dict) and "apps" in raw:
                    return {"kinds": raw.get("kinds", {}),
                            "apps": {k.lower(): v for k, v in raw["apps"].items()}}
            except (OSError, ValueError):
                continue
        return {"kinds": FALLBACK_CATEGORIES["kinds"],
                "apps": dict(FALLBACK_CATEGORIES["apps"])}

    def _buckets(self) -> list[dict]:
        rows = self.con.execute(f"""
            SELECT b.bucket, b.metadata,
                   (SELECT count(*) FROM cloud_events e WHERE e.bucket = b.bucket),
                   (SELECT min(start_ns) FROM cloud_events e WHERE e.bucket = b.bucket),
                   (SELECT max(end_ns) FROM cloud_events e WHERE e.bucket = b.bucket)
            FROM {self.buckets_sql} b ORDER BY 5 DESC NULLS LAST""").fetchall()
        out = []
        for bucket, meta_raw, events, first_ns, last_ns in rows:
            try:
                meta = json.loads(meta_raw or "{}")
            except ValueError:
                meta = {}
            out.append({"id": bucket, "type": meta.get("type") or "",
                        "hostname": meta.get("hostname") or "",
                        "events": int(events or 0),
                        "first_ns": int(first_ns or 0), "last_ns": int(last_ns or 0)})
        return out

    # -- scoping ---------------------------------------------------------- #
    def host_of(self, bucket: str) -> str:
        for row in self.buckets:
            if row["id"] == bucket:
                return row["hostname"]
        return ""

    def scope_where(self, scope: str, host: str, buckets: list[str]) -> tuple[str, list]:
        clauses, params = [], []
        if scope == "window":
            clauses.append("(json_extract_string(b.metadata,'$.type')='currentwindow'"
                           " OR e.bucket LIKE 'aw-watcher-window%')")
        elif scope != "all":
            clauses.append("e.bucket = ?")
            params.append(scope)
        if buckets:
            marks = ",".join("?" for _ in buckets)
            clauses.append(f"e.bucket IN ({marks})")
            params.extend(buckets)
        if host:
            clauses.append("json_extract_string(b.metadata,'$.hostname') = ?")
            params.append(host)
        return (" AND ".join(clauses) if clauses else "1=1"), params

    def category_of(self, key: str) -> str | None:
        if key is None:
            return None
        value = self.categories["apps"].get(str(key).lower())
        return value

    # -- rows ------------------------------------------------------------- #
    def group_expr(self, group: str) -> str:
        if group == "app":
            return "json_extract_string(e.payload,'$.data.app')"
        if group == "title":
            return "json_extract_string(e.payload,'$.data.title')"
        if group == "bucket":
            return "e.bucket"
        if group == "host":
            return "json_extract_string(b.metadata,'$.hostname')"
        if group == "category":
            return "json_extract_string(e.payload,'$.data.app')"  # re-bucketed in python
        raise ValueError("bad group")

    def report(self, *, start: int, end: int, group: str = "app", scope: str = "window",
               buckets: list[str] | None = None, q: str = "", host: str = "",
               sort: str = "duration_desc", limit: int = DEFAULT_LIMIT,
               offset: int = 0) -> dict:
        buckets = buckets or []
        where, params = self.scope_where(scope, host, buckets)
        expr = self.group_expr(group)
        need_value = group in ("app", "title")
        sql = f"""
            SELECT {expr} AS key, sum((e.end_ns - e.start_ns)/1e9) AS dur,
                   count(*) AS n, min(e.start_ns) AS first_ns, max(e.end_ns) AS last_ns
            FROM cloud_events e
            LEFT JOIN {self.buckets_sql} b ON b.bucket = e.bucket
            WHERE e.end_ns > ? AND e.start_ns < ? AND {where}
              AND {expr} IS NOT NULL AND {expr} <> ''
            GROUP BY 1"""
        args = [start, end] + params
        if q:
            sql += " HAVING lower(cast(key AS VARCHAR)) LIKE ?"
            args.append(f"%{q.lower()}%")
        with self.lock:
            rows = self.con.execute(sql, args).fetchall()

        total_dur = sum(r[1] or 0 for r in rows)
        total_events = sum(r[2] or 0 for r in rows)
        items = []
        for key, dur, n, first_ns, last_ns in rows:
            items.append({"key": key, "label": key, "duration_s": float(dur or 0),
                          "events": int(n or 0),
                          "first_ns": int(first_ns or 0), "last_ns": int(last_ns or 0)})
        if group == "category":
            merged: dict[str, dict] = {}
            for item in items:
                cat = self.category_of(item["key"]) or "uncategorized"
                slot = merged.setdefault(cat, {"key": cat, "label": cat, "duration_s": 0.0,
                                               "events": 0, "first_ns": 0, "last_ns": 0})
                slot["duration_s"] += item["duration_s"]
                slot["events"] += item["events"]
                slot["first_ns"] = min(slot["first_ns"] or item["first_ns"], item["first_ns"])
                slot["last_ns"] = max(slot["last_ns"], item["last_ns"])
            items = list(merged.values())
            total_dur = sum(i["duration_s"] for i in items)
            total_events = sum(i["events"] for i in items)
        for item in items:
            item["share"] = (item["duration_s"] / total_dur) if total_dur else 0.0
            item["category"] = (self.category_of(item["key"]) if group == "app"
                                else ("uncategorized" if group == "category" else None))

        keys = {"duration_desc": lambda i: (-i["duration_s"], str(i["key"])),
                "duration_asc": lambda i: (i["duration_s"], str(i["key"])),
                "events_desc": lambda i: (-i["events"], str(i["key"])),
                "name_asc": lambda i: str(i["key"]).lower()}
        items.sort(key=keys.get(sort, keys["duration_desc"]))
        page = items[offset:offset + limit]
        tz = 480
        out_rows = [{"key": i["key"], "label": i["label"],
                     "duration_s": round(i["duration_s"], 3), "events": i["events"],
                     "share": round(i["share"], 6),
                     "first": iso(i["first_ns"], tz), "last": iso(i["last_ns"], tz),
                     "category": i["category"]} for i in page]
        return {"start": iso(start, tz), "end": iso(end, tz), "group": group,
                "scope": scope, "total": {"duration_s": round(total_dur, 3),
                                          "events": total_events},
                "rows": out_rows, "limit": limit, "offset": offset,
                "truncated": offset + len(page) < len(items),
                "_all": len(items)}

    def timeseries(self, *, start: int, end: int, interval: str = "hour",
                   group: str = "app", top: int = 8, scope: str = "window",
                   tz_min: int = 480, q: str = "", host: str = "") -> dict:
        where, params = self.scope_where(scope, host, [])
        expr = "e.bucket" if group == "bucket" else self.group_expr(group)
        sql = f"""
            SELECT {expr} AS key,
                   CAST(floor((e.start_ns + ?) / ?) AS BIGINT) AS slot,
                   sum((e.end_ns - e.start_ns)/1e9) AS dur,
                   min(e.start_ns) AS first_ns
            FROM cloud_events e
            LEFT JOIN {self.buckets_sql} b ON b.bucket = e.bucket
            WHERE e.end_ns > ? AND e.start_ns < ? AND {where}
              AND {expr} IS NOT NULL AND {expr} <> ''
            GROUP BY 1, 2"""
        unit_ns = {"hour": 3_600_000_000_000, "day": 86_400_000_000_000,
                   "week": 604_800_000_000_000}[interval]
        shift = tz_min * 60_000_000_000
        args = [shift, unit_ns, start, end] + params
        with self.lock:
            rows = self.con.execute(sql, args).fetchall()
        if q:
            needle = q.lower()
            rows = [r for r in rows if needle in str(r[0]).lower()]

        slot_set = {r[1] for r in rows}
        # every slot in the range, so empty intervals are 0.0
        first = int((start + shift) // unit_ns)
        last = int((end + shift) // unit_ns)
        slots = list(range(first, last + 1))
        labels = [iso_local_floor(s * unit_ns - shift, tz_min, interval) for s in slots]
        index = {s: i for i, s in enumerate(slots)}

        per_key: dict[str, list[float]] = {}
        key_first: dict[str, int] = {}
        for key, slot, dur, first_ns in rows:
            series = per_key.setdefault(key, [0.0] * len(slots))
            series[index[slot]] += float(dur or 0)
            key_first[key] = min(key_first.get(key, first_ns), first_ns)
        if group == "category":
            merged: dict[str, list[float]] = {}
            for key, series in per_key.items():
                cat = self.category_of(key) or "uncategorized"
                slot = merged.setdefault(cat, [0.0] * len(slots))
                for i, value in enumerate(series):
                    slot[i] += value
            per_key = merged

        ranked = sorted(per_key.items(), key=lambda kv: (-sum(kv[1]), str(kv[0])))
        keep = ranked[:max(1, min(12, top))]
        rest = ranked[len(keep):]
        other = [sum(column) for column in zip(*[s for _, s in rest])] if rest \
            else [0.0] * len(slots)
        total = [sum(column) for column in zip(*[s for _, s in ranked])] if ranked \
            else [0.0] * len(slots)
        return {"interval": interval, "buckets": labels,
                "series": [{"key": k, "values": [round(v, 3) for v in s]} for k, s in keep],
                "other": {"key": "other", "values": [round(v, 3) for v in other]},
                "total": {"values": [round(v, 3) for v in total]}}

    def summary(self, *, start: int, end: int, tz_min: int = 480, host: str = "") -> dict:
        where, params = self.scope_where("window", host, [])
        sql = f"""
            SELECT sum((e.end_ns - e.start_ns)/1e9), count(*),
                   count(DISTINCT json_extract_string(e.payload,'$.data.app')),
                   count(DISTINCT json_extract_string(e.payload,'$.data.title'))
            FROM cloud_events e
            LEFT JOIN {self.buckets_sql} b ON b.bucket = e.bucket
            WHERE e.end_ns > ? AND e.start_ns < ? AND {where}"""
        afk_sql = f"""
            SELECT sum((e.end_ns - e.start_ns)/1e9) FROM cloud_events e
            LEFT JOIN {self.buckets_sql} b ON b.bucket = e.bucket
            WHERE e.end_ns > ? AND e.start_ns < ?
              AND (json_extract_string(b.metadata,'$.type')='afkstatus'
                   OR e.bucket LIKE 'aw-watcher-afk%')
              AND coalesce(json_extract_string(e.payload,'$.data.status'),'afk') = 'afk'"""
        hours_sql = f"""
            SELECT CAST(floor((e.start_ns + ?) % 86400000000000 / 3600000000000) AS INT) h,
                   sum((e.end_ns - e.start_ns)/1e9)
            FROM cloud_events e
            LEFT JOIN {self.buckets_sql} b ON b.bucket = e.bucket
            WHERE e.end_ns > ? AND e.start_ns < ? AND {where}
            GROUP BY 1"""
        days_sql = f"""
            SELECT CAST(floor((e.start_ns + ?) / 86400000000000) AS BIGINT) d,
                   sum((e.end_ns - e.start_ns)/1e9)
            FROM cloud_events e
            LEFT JOIN {self.buckets_sql} b ON b.bucket = e.bucket
            WHERE e.end_ns > ? AND e.start_ns < ? AND {where}
            GROUP BY 1"""
        hosts_sql = f"""
            SELECT json_extract_string(b.metadata,'$.hostname') h,
                   sum((e.end_ns - e.start_ns)/1e9)
            FROM cloud_events e
            LEFT JOIN {self.buckets_sql} b ON b.bucket = e.bucket
            WHERE e.end_ns > ? AND e.start_ns < ? AND {where}
            GROUP BY 1"""
        shift = tz_min * 60_000_000_000
        with self.lock:
            recorded, events, apps, titles = self.con.execute(
                sql, [start, end] + params).fetchone()
            afk = self.con.execute(afk_sql, [start, end] + params).fetchone()[0]
            hour_rows = self.con.execute(hours_sql, [shift, start, end] + params).fetchall()
            day_rows = self.con.execute(days_sql, [shift, start, end] + params).fetchall()
            host_rows = self.con.execute(hosts_sql, [start, end] + params).fetchall()

        recorded = float(recorded or 0)
        afk = float(afk or 0)
        hour_map = {int(h): float(v or 0) for h, v in hour_rows}
        day_map = {int(d): float(v or 0) for d, v in day_rows}

        first_day = (start + shift) // 86_400_000_000_000
        last_day = ((end - 1 + shift) // 86_400_000_000_000) if end > start else first_day
        days = []
        for slot in range(int(first_day), int(last_day) + 1):
            date = datetime.fromtimestamp((slot * 86_400_000_000_000 - shift) / 1e9,
                                          offset(tz_min)).date().isoformat()
            days.append({"date": date, "duration_s": round(day_map.get(slot, 0.0), 3)})

        top_apps = self.report(start=start, end=end, group="app", host=host, limit=10)["rows"]
        top_titles = self.report(start=start, end=end, group="title", host=host, limit=10)["rows"]
        cats = self.report(start=start, end=end, group="category", host=host, limit=50)
        return {"range": {"start": iso(start, tz_min), "end": iso(end, tz_min)},
                "totals": {"recorded_s": round(recorded, 3), "afk_s": round(afk, 3),
                           "active_s": round(max(0.0, recorded - afk), 3),
                           "events": int(events or 0), "apps": int(apps or 0),
                           "titles": int(titles or 0)},
                "top_apps": top_apps, "top_titles": top_titles,
                "categories": [{"key": c["key"], "duration_s": c["duration_s"],
                                "share": c["share"]} for c in cats["rows"]],
                "hours": [{"hour": h, "duration_s": round(hour_map.get(h, 0.0), 3)}
                          for h in range(24)],
                "days": days,
                "hosts": [{"host": h or "", "duration_s": round(float(v or 0), 3)}
                          for h, v in host_rows]}

    def events(self, *, start: int, end: int, buckets: list[str] | None = None,
               q: str = "", scope: str = "window", sort: str = "start_desc",
               limit: int = DEFAULT_LIMIT, offset: int = 0, tz_min: int = 480) -> dict:
        where, params = self.scope_where(scope, "", buckets or [])
        sql = f"""
            SELECT e.bucket, e.event_id, e.start_ns, e.end_ns, e.payload
            FROM cloud_events e
            LEFT JOIN {self.buckets_sql} b ON b.bucket = e.bucket
            WHERE e.end_ns > ? AND e.start_ns < ? AND {where}"""
        args = [start, end] + params
        if q:
            sql += (" AND (lower(coalesce(json_extract_string(e.payload,'$.data.app'),'')) LIKE ?"
                    " OR lower(coalesce(json_extract_string(e.payload,'$.data.title'),'')) LIKE ?)")
            args.extend([f"%{q.lower()}%", f"%{q.lower()}%"])
        order = "e.start_ns ASC, e.event_id ASC" if sort == "start_asc" \
            else "e.start_ns DESC, e.event_id DESC"
        count_sql = f"SELECT count(*) FROM ({sql}) t"
        with self.lock:
            total = self.con.execute(count_sql, args).fetchone()[0]
            rows = self.con.execute(f"{sql} ORDER BY {order} LIMIT ? OFFSET ?",
                                    args + [limit, offset]).fetchall()
        items = []
        for bucket, event_id, start_ns, end_ns, payload in rows:
            try:
                body = json.loads(payload or "{}")
            except ValueError:
                body = {}
            data = body.get("data") or {}
            encoded = json.dumps(data, ensure_ascii=False)
            item = {"bucket": bucket, "event_id": str(event_id),
                    "start": iso(int(start_ns), tz_min), "end": iso(int(end_ns), tz_min),
                    "duration_s": round((int(end_ns) - int(start_ns)) / 1e9, 3),
                    "app": data.get("app"), "title": data.get("title")}
            if len(encoded.encode("utf-8")) > DATA_CAP:
                item["data"] = {}
                item["data_omitted"] = True
            else:
                item["data"] = data
            items.append(item)
        return {"items": items, "limit": limit, "offset": offset,
                "truncated": offset + len(items) < int(total or 0), "_total": int(total or 0)}

    def meta(self) -> dict:
        return {"version": "r5.0", "now": datetime.now(timezone.utc).isoformat(),
                "hosts": sorted({b["hostname"] for b in self.buckets if b["hostname"]}),
                "range": {"first_ns": self.first_ns, "last_ns": self.last_ns},
                "buckets": self.buckets, "categories": self.categories}


# --------------------------------------------------------------------------- #
# HTTP
# --------------------------------------------------------------------------- #
class Handler(BaseHTTPRequestHandler):
    server_version = "awcs-devmock/1.0"
    data: DevData = None
    password: str = "admin"
    quiet: bool = False

    def log_message(self, fmt, *args):
        if not self.quiet:
            sys.stderr.write("%s %s\n" % (self.address_string(), fmt % args))

    # -- helpers ---------------------------------------------------------- #
    def send_json(self, payload, status=200):
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def send_bytes(self, body: bytes, content_type: str, status=200, extra=()):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        for key, value in extra:
            self.send_header(key, value)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def signed_in(self) -> bool:
        raw = self.headers.get("Cookie") or ""
        for part in raw.split(";"):
            name, _, value = part.strip().partition("=")
            if name == "awcs_session" and value in SESSIONS:
                return SESSIONS[value] > time.time()
        return False

    def query(self) -> dict[str, list[str]]:
        return parse_qs(urlparse(self.path).query, keep_blank_values=True)

    def one(self, name: str, default: str = "") -> str:
        return (self.query().get(name) or [default])[0]

    # -- routes ----------------------------------------------------------- #
    def do_HEAD(self):
        self.do_GET()

    def do_GET(self):
        path = urlparse(self.path).path
        if path in ("/login", "/logout"):
            if path == "/logout":
                return self.redirect("/login")
            return self.login_page()
        if not self.signed_in():
            if path == "/" or not path.startswith("/api/"):
                return self.redirect("/login?next=" + quote(path or "/", safe="/"))
            return self.send_json({"error": "unauthorized"}, 401)
        if path == "/" or path == "":
            return self.static("index.html")
        if path.startswith("/assets/v1/"):
            name = path[len("/assets/v1/"):]
            if not name or "/" in name or name in (".", ".."):
                return self.send_json({"error": "not found"}, 403)
            return self.static(name)
        if path == "/api/1/meta":
            return self.send_json(self.data.meta())
        if path == "/api/1/report":
            return self.api_report()
        if path == "/api/1/timeseries":
            return self.api_timeseries()
        if path == "/api/1/summary":
            return self.api_summary()
        if path == "/api/1/events":
            return self.api_events()
        if path == "/api/1/export.csv":
            return self.api_export()
        return self.send_json({"error": "not found"}, 404)

    def do_POST(self):
        path = urlparse(self.path).path
        if path == "/login":
            length = int(self.headers.get("Content-Length") or 0)
            raw = self.rfile.read(min(length, 4096)).decode("utf-8", "replace")
            fields = {k: v[0] for k, v in parse_qs(raw).items()}
            if fields.get("password") == self.password:
                token = secrets.token_urlsafe(24)
                SESSIONS[token] = time.time() + SESSION_TTL
                nxt = fields.get("next") or "/"
                if not nxt.startswith("/") or nxt.startswith("//"):
                    nxt = "/"
                return self.redirect(nxt, cookie=token)
            return self.login_page("密码不正确")
        if path == "/logout":
            return self.redirect("/login")
        return self.send_json({"error": "method not allowed"}, 405)

    def redirect(self, location, cookie=None):
        self.send_response(303)
        self.send_header("Location", location)
        if cookie:
            self.send_header("Set-Cookie",
                             f"awcs_session={cookie}; Path=/; HttpOnly; SameSite=Lax")
        self.send_header("Content-Length", "0")
        self.end_headers()

    def login_page(self, message=""):
        notice = f"<p class=bad>{message}</p>" if message else ""
        body = f"""<!doctype html><html lang=zh-CN><meta charset=utf-8>
<title>ActivityWatch · 登录</title>
<style>body{{margin:0;min-height:100vh;display:grid;place-items:center;
background:#f6f7f9;color:#1b1f26;font:14px/1.5 system-ui,sans-serif}}
form{{background:#fff;border:1px solid #e6e8ec;border-radius:10px;padding:28px;width:300px}}
h1{{font-size:16px;margin:0 0 4px}}.bad{{color:#c02a2a;font-size:13px}}
p.sub{{color:#6b7280;font-size:13px;margin:0 0 18px}}
label{{display:block;font-size:12px;color:#6b7280;margin:12px 0 4px}}
input{{width:100%;box-sizing:border-box;padding:8px 10px;font:inherit;
border:1px solid #d5d9e0;border-radius:6px}}
button{{margin-top:18px;width:100%;padding:9px;font:inherit;font-weight:600;
border:0;border-radius:6px;background:#3b5bdb;color:#fff;cursor:pointer}}
</style><form method=post action=/login><h1>ActivityWatch Cloud</h1>
<p class=sub>开发用 mock，仅本机。</p>{notice}
<label for=u>用户名</label><input id=u name=username value=admin autocomplete=username>
<label for=p>密码</label><input id=p name=password type=password autocomplete=current-password autofocus>
<button type=submit>登录</button></form></html>"""
        self.send_bytes(body.encode("utf-8"), "text/html; charset=utf-8")

    def static(self, name):
        path = os.path.realpath(os.path.join(HERE, name))
        if not path.startswith(HERE + os.sep) or not os.path.isfile(path):
            return self.send_json({"error": "not found"}, 404)
        guess = {".html": "text/html; charset=utf-8", ".css": "text/css; charset=utf-8",
                 ".js": "text/javascript; charset=utf-8", ".svg": "image/svg+xml",
                 ".json": "application/json; charset=utf-8"}
        with open(path, "rb") as handle:
            body = handle.read()
        self.send_bytes(body, guess.get(os.path.splitext(name)[1], "application/octet-stream"))

    # -- api -------------------------------------------------------------- #
    def api_report(self):
        start = parse_time(self.one("start"), self.data.first_ns)
        end = parse_time(self.one("end"), int(time.time() * 1e9))
        limit = max(1, min(MAX_LIMIT, int(self.one("limit", str(DEFAULT_LIMIT)) or 100)))
        offset = max(0, int(self.one("offset", "0") or 0))
        payload = self.data.report(
            start=start, end=end, group=self.one("group", "app") or "app",
            scope=self.one("scope", "window") or "window",
            buckets=self.query().get("bucket") or [], q=self.one("q"),
            host=self.one("host"), sort=self.one("sort", "duration_desc"),
            limit=limit, offset=offset)
        return self.send_json(payload)

    def api_timeseries(self):
        start = parse_time(self.one("start"), self.data.first_ns)
        end = parse_time(self.one("end"), int(time.time() * 1e9))
        payload = self.data.timeseries(
            start=start, end=end, interval=self.one("interval", "hour") or "hour",
            group=self.one("group", "app") or "app",
            top=int(self.one("top", "8") or 8),
            scope=self.one("scope", "window") or "window",
            tz_min=int(self.one("tz_offset_min", "480") or 480), q=self.one("q"),
            host=self.one("host"))
        return self.send_json(payload)

    def api_summary(self):
        start = parse_time(self.one("start"), self.data.first_ns)
        end = parse_time(self.one("end"), int(time.time() * 1e9))
        payload = self.data.summary(
            start=start, end=end,
            tz_min=int(self.one("tz_offset_min", "480") or 480), host=self.one("host"))
        return self.send_json(payload)

    def api_events(self):
        start = parse_time(self.one("start"), self.data.first_ns)
        end = parse_time(self.one("end"), int(time.time() * 1e9))
        limit = max(1, min(MAX_LIMIT, int(self.one("limit", "50") or 50)))
        offset = max(0, int(self.one("offset", "0") or 0))
        payload = self.data.events(
            start=start, end=end, buckets=self.query().get("bucket") or [],
            q=self.one("q"), scope=self.one("scope", "window") or "window",
            sort=self.one("sort", "start_desc") or "start_desc",
            limit=limit, offset=offset,
            tz_min=int(self.one("tz_offset_min", "480") or 480))
        return self.send_json(payload)

    def api_export(self):
        start = parse_time(self.one("start"), self.data.first_ns)
        end = parse_time(self.one("end"), int(time.time() * 1e9))
        group = self.one("group", "app") or "app"
        payload = self.data.report(
            start=start, end=end, group=group,
            scope=self.one("scope", "window") or "window",
            buckets=self.query().get("bucket") or [], q=self.one("q"),
            host=self.one("host"), sort=self.one("sort", "duration_desc"),
            limit=MAX_LIMIT, offset=0)
        buffer = io.StringIO()
        writer = csv.writer(buffer, lineterminator="\r\n")
        writer.writerow(["key", "duration_s", "events", "share", "category"])
        for row in payload["rows"]:
            writer.writerow([row["key"], row["duration_s"], row["events"],
                             f"{row['share']:.6f}", row["category"] or ""])
        name = f"report-{group}-{payload['start'][:10]}-{payload['end'][:10]}.csv"
        self.send_bytes(buffer.getvalue().encode("utf-8"), "text/csv; charset=utf-8",
                        extra=[("Content-Disposition", f'attachment; filename="{name}"')])


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db", default="~/.local/share/aw-cloud-sync/projection.duckdb")
    parser.add_argument("--port", type=int, default=5610)
    parser.add_argument("--bind", default="127.0.0.1")
    parser.add_argument("--password", default=os.environ.get("DEV_MOCK_PASSWORD", "dev"))
    parser.add_argument("--quiet", action="store_true")
    args = parser.parse_args(argv)

    Handler.data = DevData(args.db)
    Handler.password = args.password
    Handler.quiet = args.quiet
    server = ThreadingHTTPServer((args.bind, args.port), Handler)
    server.daemon_threads = True
    print(f"devmock: http://{args.bind}:{args.port}/  db={Handler.data.db_path}  "
          f"{len(Handler.data.buckets)} buckets", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
