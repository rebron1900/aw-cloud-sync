"""Service entry point: authenticated ingress + decoupled AW projector.

Run as ``python3 -m aw_cloud_sync.service <command>``. Commands::

    serve          run the receiver and the AW projection workers (r4.x)
    serve-r5       run ingress, the ledger-to-DuckDB projection and the read API
                   in one process, over one DuckStore write connection
    sync           push everything currently pending, then exit
    reconcile      compare the ledger projection with AW (report-only by default;
                   ``--repair`` rewrites drifted rows explicitly)
    status         print counts without touching AW
    serve-api      serve the read/reset API over an existing projection
    digest-token   hash a device token read from stdin (for the device map)

Exit codes: 0 success, 2 configuration or blocked state, 3 AW unreachable or
otherwise retryable, 1 unexpected failure.

The receiver acknowledges only after SQLite has committed (see ledger.py).
AW is a rebuildable projection; its HTTP success is never treated as durable.
"""
from __future__ import annotations

import argparse
from collections import deque
from dataclasses import dataclass, field
from datetime import datetime, timezone
import hashlib
import json
import logging
import math
import os
from pathlib import Path
import select
import signal
import sqlite3
import ssl
import sys
import threading
import time

from .ledger import Ledger, backup_database, checkpoint_database
from .protocol import identifier
from .projection import (AwClient, ProcessLock, ProjectionError, Projector, Store,
                         Unprojectable, timestamp_ns)
from .receiver import DeviceAuth, make_server
from .read_proxy import ReadProxy

LOG = logging.getLogger("aw_cloud_sync.service")

LOOPBACK = {"127.0.0.1", "::1", "localhost"}
DEFAULT_CONFIG = "/etc/aw-cloud-sync/config.json"
TOP_LEVEL = {"listen", "data_dir", "allow_plaintext", "devices", "auto_enroll",
             "devices_path", "aw", "tls",
             "sync_interval", "reconcile_interval", "settings_interval", "batch",
             "readers", "allow_device_tokens_read", "read_concurrency", "api"}
AW_KEYS = {"url", "token", "ca_file", "timeout"}
TLS_KEYS = {"cert", "key", "client_ca"}
#: The read/reset API section. It names the DuckDB store and the ledger the two
#: processes share; everything else is passed to ``http_api`` unchanged.
API_KEYS = {"listen", "store", "ledger", "admin_password_hash", "admin_username",
            "readers", "settings_path", "tls", "session_ttl", "read_concurrency",
            "secure_cookies", "hostname", "max_events", "export_rate", "webui_dist",
            "webui_v1", "categories_path", "feed_keep", "rebuild_cooldown_s",
            "rebuild_limit", "sessions_path"}


class ConfigError(ValueError):
    pass


@dataclass
class Config:
    listen: str = "127.0.0.1:8443"
    data_dir: str = "/var/lib/aw-cloud-sync"
    allow_plaintext: bool = False
    devices: dict = field(default_factory=dict)
    auto_enroll: bool = False
    devices_path: str | None = None
    readers: dict = field(default_factory=dict)
    allow_device_tokens_read: bool = False
    read_concurrency: int = 8
    aw: dict = field(default_factory=dict)
    tls: dict = field(default_factory=dict)
    sync_interval: float = 5.0
    reconcile_interval: float = 21600.0
    settings_interval: float = 5.0
    batch: int = 200
    api: dict = field(default_factory=dict)

    @property
    def bind(self) -> tuple[str, int]:
        host, _, port = self.listen.rpartition(":")
        if not host:
            raise ConfigError("listen must be host:port")
        # 0 selects an ephemeral port (tests and one-shot tooling).
        if port.isdigit() and 0 <= int(port) <= 65535:
            return host.strip("[]"), int(port)
        raise ConfigError("listen port must be 0..65535")

    @property
    def ledger_path(self) -> str:
        return str(Path(self.data_dir) / "ledger.sqlite")

    @property
    def projection_path(self) -> str:
        return str(Path(self.data_dir) / "projection.sqlite")

    @property
    def lock_path(self) -> str:
        return str(Path(self.data_dir) / "projector.lock")

    @property
    def api_store_path(self) -> str:
        """The DuckDB projection the API reads; the ingest side writes this file."""
        return str(self.api.get("store") or Path(self.data_dir) / "projection.duckdb")

    @property
    def api_ledger_path(self) -> str:
        """The ledger both processes share; a reset tombstones it."""
        return str(self.api.get("ledger") or self.ledger_path)

    @property
    def api_bind(self) -> tuple[str, int]:
        """The read API's socket; ``_validate_api`` already checked the shape."""
        host, _, port = str(self.api["listen"]).rpartition(":")
        return host.strip("[]"), int(port)

    @property
    def r5_lock_path(self) -> str:
        """The r5 runtime's own lock: it never writes AW, so it must not take
        ``projector.lock`` (a switchover drill runs both on one ledger)."""
        return str(Path(self.data_dir) / "r5.lock")


def _load_json(path: Path) -> dict:
    try:
        with open(path, "r", encoding="utf-8") as handle:
            value = json.load(handle)
    except OSError as exc:
        raise ConfigError(f"cannot read configuration: {exc.strerror}") from None
    except ValueError:
        raise ConfigError("configuration is not valid JSON") from None
    if not isinstance(value, dict):
        raise ConfigError("configuration must be a JSON object")
    unknown = set(value) - TOP_LEVEL
    if unknown:
        raise ConfigError(f"unknown configuration keys: {sorted(unknown)}")
    return value


def _number(env, name, value, minimum):
    if isinstance(value, str):
        try:
            value = float(value)
        except ValueError:
            raise ConfigError(f"{name} must be a number") from None
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ConfigError(f"{name} must be a number")
    if value < minimum:
        raise ConfigError(f"{name} must be >= {minimum}")
    return float(value)


def load_config(path: str | None = None, env: dict | None = None) -> Config:
    """Merge the JSON file with AWCS_* environment overrides (env wins)."""
    env = dict(os.environ if env is None else env)
    config_path = path or env.get("AWCS_CONFIG") or DEFAULT_CONFIG
    raw: dict = {}
    if os.path.exists(config_path):
        raw = _load_json(Path(config_path))
    elif path or env.get("AWCS_CONFIG"):
        raise ConfigError(f"configuration file not found: {config_path}")

    cfg = Config(
        listen=raw.get("listen", Config.listen),
        data_dir=raw.get("data_dir", Config.data_dir),
        allow_plaintext=raw.get("allow_plaintext", False),
        devices=dict(raw.get("devices") or {}),
        auto_enroll=raw.get("auto_enroll", False),
        devices_path=raw.get("devices_path"),
        readers=raw.get("readers", {}),
        allow_device_tokens_read=raw.get("allow_device_tokens_read", False),
        read_concurrency=raw.get("read_concurrency", 8),
        aw=dict(raw.get("aw") or {}),
        tls=dict(raw.get("tls") or {}),
        sync_interval=raw.get("sync_interval", Config.sync_interval),
        reconcile_interval=raw.get("reconcile_interval", Config.reconcile_interval),
        settings_interval=raw.get("settings_interval", Config.settings_interval),
        batch=raw.get("batch", Config.batch),
        api=dict(raw.get("api") or {}),
    )
    if "AWCS_LISTEN" in env:
        cfg.listen = env["AWCS_LISTEN"]
    if "AWCS_DATA_DIR" in env:
        cfg.data_dir = env["AWCS_DATA_DIR"]
    if "AWCS_DEVICES" in env:
        try:
            cfg.devices = json.loads(env["AWCS_DEVICES"])
        except ValueError:
            raise ConfigError("AWCS_DEVICES must be a JSON object") from None
    if "AWCS_AUTO_ENROLL" in env:
        cfg.auto_enroll = env["AWCS_AUTO_ENROLL"].lower() in ("1", "true", "yes")
    if "AWCS_AW_URL" in env:
        cfg.aw["url"] = env["AWCS_AW_URL"]
    if "AWCS_AW_TOKEN" in env:
        cfg.aw["token"] = env["AWCS_AW_TOKEN"]
    if "AWCS_AW_CA_FILE" in env:
        cfg.aw["ca_file"] = env["AWCS_AW_CA_FILE"]
    if "AWCS_SYNC_INTERVAL" in env:
        cfg.sync_interval = env["AWCS_SYNC_INTERVAL"]
    if "AWCS_RECONCILE_INTERVAL" in env:
        cfg.reconcile_interval = env["AWCS_RECONCILE_INTERVAL"]
    if "AWCS_SETTINGS_INTERVAL" in env:
        cfg.settings_interval = env["AWCS_SETTINGS_INTERVAL"]
    if "AWCS_BATCH" in env:
        cfg.batch = env["AWCS_BATCH"]
    if "AWCS_ALLOW_PLAINTEXT" in env:
        cfg.allow_plaintext = env["AWCS_ALLOW_PLAINTEXT"].lower() in ("1", "true", "yes")
    if "AWCS_TLS_CERT" in env:
        cfg.tls["cert"] = env["AWCS_TLS_CERT"]
    if "AWCS_TLS_KEY" in env:
        cfg.tls["key"] = env["AWCS_TLS_KEY"]
    if "AWCS_TLS_CLIENT_CA" in env:
        cfg.tls["client_ca"] = env["AWCS_TLS_CLIENT_CA"]
    if "AWCS_API_LISTEN" in env:
        cfg.api["listen"] = env["AWCS_API_LISTEN"]
    if "AWCS_API_STORE" in env:
        cfg.api["store"] = env["AWCS_API_STORE"]
    if "AWCS_API_LEDGER" in env:
        cfg.api["ledger"] = env["AWCS_API_LEDGER"]
    return _validate(cfg)


def _validate_api(cfg: Config, api: dict) -> dict:
    """Check what this file owns, then let ``http_api`` check the rest.

    The API shares the ingest side's DuckDB file and ledger, so the two paths
    are resolved here (``data_dir`` defaults) rather than repeated in a second
    configuration file. The section is optional: a deployment without the read
    API keeps validating exactly as before.
    """
    unknown = set(api) - API_KEYS
    if unknown:
        raise ConfigError(f"unknown api keys: {sorted(unknown)}")
    listen = api.get("listen", "127.0.0.1:8080")
    if not isinstance(listen, str):
        raise ConfigError("api.listen must be a string")
    host, sep, port = listen.rpartition(":")
    if not sep or not host:
        raise ConfigError("api.listen must be host:port")
    if not port.isdigit() or not 0 <= int(port) <= 65535:
        raise ConfigError("api.listen port must be 0..65535")
    tls = api.get("tls")
    if tls is None and host.strip("[]") not in LOOPBACK:
        raise ConfigError(
            "api plaintext is only allowed on a loopback bind; configure api.tls")
    if tls is not None and (not isinstance(tls, dict) or set(tls) != {"cert", "key"}):
        raise ConfigError('api.tls must be {"cert": ..., "key": ...}')
    digest = api.get("admin_password_hash")
    if not isinstance(digest, str) or not digest:
        raise ConfigError("api.admin_password_hash is required (use hash-password)")
    for name in ("store", "ledger"):
        value = api.get(name)
        if value is not None and (not isinstance(value, str) or not value):
            raise ConfigError(f"api.{name} must be a path")
    api = dict(api)
    api.setdefault("listen", listen)
    api.setdefault("store", cfg.api_store_path)
    api.setdefault("ledger", cfg.api_ledger_path)
    for name in ("store", "ledger"):
        Path(api[name]).parent.mkdir(parents=True, exist_ok=True)
    # Feed ownership knobs: how many sequences stay for troubleshooting, and how
    # eagerly a misjudged gap may trigger a rebuild of the whole projection.
    for name, minimum in (("feed_keep", 0), ("rebuild_cooldown_s", 0),
                          ("rebuild_limit", 1)):
        if name not in api:
            continue
        value = api[name]
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            raise ConfigError(f"api.{name} must be a number")
        if value < minimum:
            raise ConfigError(f"api.{name} must be >= {minimum}")
        api[name] = int(value) if name != "rebuild_cooldown_s" else float(value)
    return api


def _load_enrolled_devices(cfg: Config) -> None:
    try:
        raw = Path(cfg.devices_path).read_text(encoding="utf-8")
    except FileNotFoundError:
        return
    except OSError as exc:
        raise ConfigError(f"cannot read enrolled devices: {exc.strerror}") from None
    try:
        value = json.loads(raw)
    except ValueError:
        raise ConfigError("enrolled devices file is not valid JSON") from None
    if not isinstance(value, dict):
        raise ConfigError("enrolled devices file must be a JSON object")
    for device, digest in value.items():
        if device in cfg.devices:
            continue
        cfg.devices[device] = digest


def _validate(cfg: Config) -> Config:
    cfg.bind  # raises on a bad listen value
    if cfg.api:
        cfg.api = _validate_api(cfg, cfg.api)
    if not isinstance(cfg.data_dir, str) or not cfg.data_dir:
        raise ConfigError("data_dir must be a non-empty path")
    if not isinstance(cfg.auto_enroll, bool):
        raise ConfigError("auto_enroll must be boolean")
    if cfg.devices_path is not None and (not isinstance(cfg.devices_path, str) or not cfg.devices_path):
        raise ConfigError("devices_path must be a non-empty path")
    if cfg.auto_enroll:
        if cfg.devices_path is None:
            cfg.devices_path = str(Path(cfg.data_dir) / "devices.json")
        _load_enrolled_devices(cfg)
    if not cfg.devices and not cfg.auto_enroll:
        raise ConfigError("at least one device credential is required")
    for device, digest in cfg.devices.items():
        try:
            identifier(device, "device")
        except ValueError as exc:
            raise ConfigError(str(exc)) from None
        if not isinstance(digest, str) or len(digest) != 64:
            raise ConfigError(f"device {device} needs a 64-character token digest")
        try:
            bytes.fromhex(digest)
        except ValueError:
            raise ConfigError(f"device {device} has a non-hex token digest") from None
    unknown = set(cfg.aw) - AW_KEYS
    if unknown:
        raise ConfigError(f"unknown aw keys: {sorted(unknown)}")
    cfg.aw.setdefault("url", "http://127.0.0.1:5600")
    cfg.aw.setdefault("token", None)
    cfg.aw.setdefault("ca_file", None)
    cfg.aw["timeout"] = _number(cfg.aw, "aw.timeout", cfg.aw.get("timeout", 10), 0.1)
    if not isinstance(cfg.allow_device_tokens_read, bool):
        raise ConfigError("allow_device_tokens_read must be boolean")
    if isinstance(cfg.read_concurrency, bool) or not isinstance(cfg.read_concurrency, int) or cfg.read_concurrency < 1:
        raise ConfigError("read_concurrency must be a positive integer")
    try:
        # Disabled reads retain the existing AW URL validation at client startup.
        proxy_aw = cfg.aw if cfg.readers else {**cfg.aw, "url": "http://127.0.0.1:5600"}
        ReadProxy(cfg.readers, cfg.devices, proxy_aw, cfg.allow_device_tokens_read, cfg.read_concurrency)
    except (ValueError, TypeError) as exc:
        raise ConfigError(f"invalid read proxy configuration: {exc}") from None
    if not isinstance(cfg.aw["url"], str):
        raise ConfigError("aw.url must be a string")
    unknown = set(cfg.tls) - TLS_KEYS
    if unknown:
        raise ConfigError(f"unknown tls keys: {sorted(unknown)}")
    for key in TLS_KEYS:
        cfg.tls.setdefault(key, None)
    if bool(cfg.tls["cert"]) != bool(cfg.tls["key"]):
        raise ConfigError("tls.cert and tls.key must be set together")
    cfg.sync_interval = _number(cfg, "sync_interval", cfg.sync_interval, 0.2)
    cfg.reconcile_interval = _number(cfg, "reconcile_interval", cfg.reconcile_interval, 60)
    # r4.7: settings are a latest-value channel; polling them a few seconds apart
    # keeps "change here, visible there" under a minute without touching the
    # event interval.
    cfg.settings_interval = _number(cfg, "settings_interval", cfg.settings_interval, 5)
    if isinstance(cfg.batch, bool) or not isinstance(cfg.batch, int) or not 1 <= cfg.batch <= 2000:
        raise ConfigError("batch must be an integer 1..2000")
    if not cfg.tls["cert"]:
        host, _ = cfg.bind
        if host not in LOOPBACK and not cfg.allow_plaintext:
            raise ConfigError(
                "refusing plaintext ingress on a non-loopback address; "
                "configure tls.cert/tls.key or set allow_plaintext=true")
    return cfg


def build_tls(cfg: Config) -> ssl.SSLContext | None:
    if not cfg.tls["cert"]:
        return None
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    try:
        context.load_cert_chain(cfg.tls["cert"], cfg.tls["key"])
        if cfg.tls["client_ca"]:
            context.load_verify_locations(cfg.tls["client_ca"])
            context.verify_mode = ssl.CERT_REQUIRED
    except (OSError, ssl.SSLError) as exc:
        raise ConfigError(f"cannot load TLS material: {type(exc).__name__}") from None
    return context


def device_auth(cfg: Config) -> DeviceAuth:
    return DeviceAuth(cfg.devices, auto_enroll=cfg.auto_enroll, devices_path=cfg.devices_path)


def aw_client(cfg: Config) -> AwClient:
    return AwClient(cfg.aw["url"], token=cfg.aw["token"] or None,
                    timeout=cfg.aw["timeout"], ca_file=cfg.aw["ca_file"] or None)


def build_projector(cfg: Config):
    ledger = Ledger(cfg.ledger_path)
    store = Store(cfg.projection_path)
    return ledger, store, Projector(ledger, store, aw_client(cfg), batch=cfg.batch)


# --------------------------------------------------------------------------
# workers
# --------------------------------------------------------------------------

class State:
    """Health snapshot: counts and error categories, never activity content."""

    def __init__(self):
        self._lock = threading.Lock()
        self.last_sync_at: str | None = None
        self.last_reconcile_at: str | None = None
        self.last_error: str | None = None
        # r4.7: the settings channel has its own health, and its error is the
        # fallback for ``last_error`` so a rejected setting is still visible.
        self.last_settings_at: str | None = None
        self.last_settings_error: str | None = None
        self.settings: dict = {}
        # r4.7.3: the last reconcile pass, so /healthz can be read directly.
        self.reconcile: dict = {}
        self.aw: str = "unknown"

    def record(self, *, error: str | None = None, aw: str | None = None,
               synced: bool = False, reconciled: bool = False,
               recovered: bool = False) -> None:
        """Update the health snapshot.

        ``recovered`` clears a stale error: a successful pass after a failure
        must not keep reporting the failure forever, which is what made
        ``last_error`` say "AW is unreachable" long after it was reachable again.
        """
        with self._lock:
            stamp = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            if synced:
                self.last_sync_at = stamp
            if reconciled:
                self.last_reconcile_at = stamp
            if error is not None:
                self.last_error = error[:200]
            elif recovered:
                self.last_error = None
            if aw is not None:
                self.aw = aw

    def record_settings(self, result: dict) -> None:
        """Settings outcome; never touches the event sync's own error."""
        with self._lock:
            stamp = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            error = result.get("error")
            self.last_settings_at = stamp
            self.last_settings_error = error[:200] if isinstance(error, str) else None
            self.settings = {
                "checked": result.get("checked", 0),
                "written": result.get("written", 0),
                "unchanged": result.get("unchanged", 0),
                "skipped": result.get("skipped", 0),
                "last_at": stamp,
                "error": self.last_settings_error,
            }

    def record_reconcile(self, report: dict) -> None:
        """Counters from the last reconcile pass (r4.7.3)."""
        with self._lock:
            stamp = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            self.reconcile = {
                "frozen_ok": int(report.get("frozen_ok") or 0),
                "scanned": int(report.get("scanned") or 0),
                "repaired": int(report.get("repaired") or 0),
                "read_bytes": int(report.get("read_bytes") or 0),
                "blocked": len(report.get("blocked") or []),
                "at": stamp,
            }

    def snapshot(self, store: Store) -> dict:
        with self._lock:
            state = {
                "last_sync_at": self.last_sync_at,
                "last_reconcile_at": self.last_reconcile_at,
                "last_error": self.last_error or self.last_settings_error,
                "aw": self.aw,
                "settings": dict(self.settings),
                "reconcile": dict(self.reconcile),
            }
        try:
            counts = store.counts()
            state["events"] = counts
            state["blocked_buckets"] = len(store.buckets("blocked"))
        except Exception:  # a broken status read must not break ingress health
            state["events"] = None
        return state


class Worker(threading.Thread):
    def __init__(self, name: str, stop: threading.Event, interval: float, action,
                 *, first_delay: float = 0.0):
        super().__init__(name=name, daemon=True)
        self.stop = stop
        self.interval = interval
        self.action = action
        self.first_delay = first_delay

    def run(self) -> None:
        if self.stop.wait(self.first_delay):
            return
        while not self.stop.is_set():
            try:
                self.action()
            except Exception as exc:  # keep the loop alive; record the category
                LOG.warning("%s failed: %s", self.name, type(exc).__name__)
            if self.stop.wait(self.interval):
                return


def serve(cfg: Config, stop: threading.Event | None = None,
          ready=None) -> int:
    """Run ingress plus the projection workers until ``stop`` is set.

    ``ready`` is a ``threading.Event`` that is set once the socket is bound, or
    a callable that receives the bound server object.
    """
    stop = stop or threading.Event()
    ledger, store, projector = build_projector(cfg)
    state = State()
    status = lambda: state.snapshot(store)  # noqa: E731
    proxy = ReadProxy(cfg.readers, cfg.devices, cfg.aw, cfg.allow_device_tokens_read,
                      cfg.read_concurrency)
    server = make_server(cfg.bind, ledger, device_auth(cfg), status=status,
                         ssl_context=build_tls(cfg), read_proxy=proxy)
    server.timeout = 0.5

    def sync_action():
        # A pass may write for most of the interval (r4.6 drains until a budget
        # instead of one group per tick); leaving a second of slack keeps passes
        # from overlapping on a slow datastore.
        result = projector.sync(seconds=max(0.5, cfg.sync_interval - 1.0))
        error = result.get("error")
        state.record(error=error, aw="unreachable" if error else "ok", synced=True,
                     recovered=not error)
        if error:
            LOG.info("projection deferred: %s", error)
        else:
            LOG.debug("projection: ingested=%s applied=%s retry=%s blocked=%s",
                      result.get("ingested"), result.get("applied"),
                      result.get("retry"), result.get("blocked"))

    def settings_action():
        # r4.7: settings are their own, fast, latest-value channel. They run on
        # their own interval so a category change reaches the target in seconds
        # even though the event cycle is a minute long, and nothing here can
        # fail the event path.
        try:
            result = projector.sync_settings()
        except Exception as exc:  # reported, never raised
            result = {"error": type(exc).__name__}
        state.record_settings(result)
        if result.get("written") or result.get("skipped") or result.get("error"):
            LOG.info("settings: written=%s unchanged=%s skipped=%s%s",
                     result.get("written", 0), result.get("unchanged", 0),
                     result.get("skipped", 0),
                     f" ({result['error']})" if result.get("error") else "")

    def reconcile_action():
        # The automatic pass is not allowed to overwrite anything: drift
        # (a row at a reserved id whose content differs, or a foreign row)
        # blocks the bucket and stays blocked until an operator decides. The
        # only write it may make is re-sending rows a direct lookup proved
        # absent from AW, which is what an AW crash leaves behind.
        #
        # It also must not run while the queue is still catching up: every row
        # not yet written looks "missing" to a comparison pass, and a large
        # import would be blocked by its own backlog (r4.6, seen on a 30k
        # import: 29k pending rows read as 29k missing candidates).
        try:
            counts = store.counts()
            # ``pending`` counts blocked rows too (they keep applied<revision on
            # purpose), and a blocked bucket must not disable reconciliation for
            # every other bucket: only rows still *making progress* gate the pass.
            waiting = max(0, counts.get("pending", 0) - counts.get("blocked", 0))
            consumed = store.consumed_seq()
            if not waiting and ledger.latest_seq() > consumed:
                waiting = max(1, ledger.latest_seq() - consumed)
        except Exception:
            waiting = 0
        if waiting:
            LOG.info("reconciliation skipped: %d event(s) still being projected", waiting)
            return
        report = projector.reconcile(repair=False, recover_missing=True)
        error = report.get("error")
        state.record(error=error, reconciled=True,
                     aw="unreachable" if error else "ok", recovered=not error)
        state.record_reconcile(report)
        LOG.info("reconcile: frozen_ok=%s scanned=%s repaired=%s read_bytes=%s",
                 report.get("frozen_ok", 0), report.get("scanned", 0),
                 report.get("repaired", 0), report.get("read_bytes", 0))
        if report.get("blocked"):
            LOG.warning("reconciliation left %d bucket(s) blocked (needs reconcile --repair)",
                        len(report["blocked"]))

    sync_worker = Worker("sync", stop, cfg.sync_interval, sync_action)
    settings_worker = Worker("settings", stop, cfg.settings_interval, settings_action,
                             first_delay=min(5.0, cfg.settings_interval))
    reconcile_worker = Worker("reconcile", stop, cfg.reconcile_interval, reconcile_action,
                              first_delay=min(30.0, cfg.reconcile_interval))
    with ProcessLock(cfg.lock_path):
        sync_worker.start()
        settings_worker.start()
        reconcile_worker.start()
        if ready is not None:
            if callable(ready):
                ready(server)
            else:
                ready.set()
        LOG.info("ingress listening on %s:%s (tls=%s)",
                 *server.server_address[:2], bool(cfg.tls["cert"]))
        try:
            while not stop.is_set():
                server.handle_request()
        finally:
            stop.set()
            server.server_close()
            sync_worker.join(timeout=5)
            settings_worker.join(timeout=5)
            reconcile_worker.join(timeout=5)
    return 0


# --------------------------------------------------------------------------
# commands
# --------------------------------------------------------------------------

def api_config(cfg: Config):
    """The ``http_api`` configuration this process serves from ``api``.

    Built from the same file the ingest side uses: one DuckDB projection, one
    ledger, one place to say where they are. Nothing here writes; the store the
    server opens is the only connection this process has.
    """
    from .http_api import ApiConfig

    api = cfg.api
    return ApiConfig(
        listen=api["listen"],
        store=api["store"],
        admin_password_hash=api["admin_password_hash"],
        admin_username=api.get("admin_username", "admin"),
        readers=api.get("readers"),
        settings_path=api.get("settings_path"),
        session_ttl=int(api.get("session_ttl", 7 * 24 * 3600)),
        read_concurrency=int(api.get("read_concurrency", cfg.read_concurrency)),
        secure_cookies=bool(api.get("secure_cookies", False)),
        tls=api.get("tls"),
        hostname=api.get("hostname"),
        max_events=int(api.get("max_events", 50_000)),
        export_rate=int(api.get("export_rate", 4)),
    )


def serve_api(cfg: Config, stop: threading.Event | None = None,
              ready=None) -> int:
    """Serve the read API over the shared projection, with reset wired in.

    Single writer: the server owns the one ``DuckStore`` (one DuckDB connection
    plus its writer thread). Reads use reader cursors, and a reset goes through
    that same writer queue — this process never opens a second write connection,
    and DuckDB itself refuses a second writer on the file.

    ``ready`` is an event or a callable receiving the bound server, as in
    :func:`serve`.
    """
    if not cfg.api:
        raise ConfigError("the api section is required for serve-api")
    from .http_api import build_server

    server = build_server(api_config(cfg))
    stop = stop or threading.Event()
    server.timeout = 0.5
    try:
        store = server.store
        store.attach_ledger(cfg.api_ledger_path)
        server.reset_store = store
        if ready is not None:
            if callable(ready):
                ready(server)
            else:
                ready.set()
        LOG.info("read+reset API listening on %s:%s store=%s ledger=%s",
                 *server.server_address[:2], cfg.api_store_path, cfg.api_ledger_path)
        while not stop.is_set():
            server.handle_request()
    finally:
        server.server_close()
        store = getattr(server, "store", None)
        if store is not None:
            store.close()
    return 0


def cmd_serve_api(cfg: Config) -> int:
    stop = threading.Event()
    for signum in (signal.SIGTERM, signal.SIGINT):
        signal.signal(signum, lambda *_: stop.set())
    return serve_api(cfg, stop=stop)


# --------------------------------------------------------------------------
# r5.0 S3: the DuckDB runtime — ingress, ledger, projection and API in one process
# --------------------------------------------------------------------------
#
# Why a separate command (``serve-r5``) and not ``serve --store duckdb``:
# ``serve`` *is* the r4.x contract (AW projector, projector.lock, reconcile and
# settings workers). A flag would make one command own two mutually exclusive
# backends and leave three questions unanswered on every start: is AW still
# written, which lock is held, and which cursor means "applied". ``serve-r5``
# answers them by construction: it never constructs an ``AwClient``, it takes its
# own lock so a switchover drill can run beside production, and its only cursor
# is the one that commits with the DuckDB rows.
#
# The resume cursor is the ledger change feed's ``seq``, stored as
# ``ingest_state.source_seq`` and committed in the *same* DuckDB transaction as
# the rows it describes. ``events.applied_revision`` is deliberately not used:
# that column is the AW projector's marker, and a second consumer moving it would
# make the r4.x projector skip rows it never wrote to AW.

R5_APPLY_WINDOW = 512
R5_COUNT_TTL = 1.0


def _p95(values) -> float | None:
    """Nearest-rank p95; ``None`` with no samples, never a made-up zero."""
    if not values:
        return None
    ordered = sorted(values)
    index = max(0, min(len(ordered) - 1, math.ceil(0.95 * len(ordered)) - 1))
    return round(ordered[index], 3)


class R5State:
    """Health of the r5 runtime: lag, apply latency, progress. Never raises.

    Every value here is either a durable fact read from the store's
    ``ingest_state`` or a measurement this process took. Nothing contains
    activity content: counts, latencies and sequence numbers only.
    """

    def __init__(self, store_path: str, ledger_path: str):
        self._lock = threading.Lock()
        self._refresh = threading.Lock()
        self.store_path = store_path
        self.ledger_path = ledger_path
        self._apply_ms: deque = deque(maxlen=R5_APPLY_WINDOW)
        self.applied_seq = 0
        self.applied_revision = 0
        self.applied_events = 0
        self.pages = 0
        self.last_apply_at: str | None = None
        self.last_error: str | None = None
        self.catching_up = True
        self.rebuilding = False
        self.rebuild_reason: str | None = None
        self.rebuild_pages = 0
        self.feed_resets = 0
        self.feed_gap: dict | None = None
        self.rebuilds = 0
        self.rebuilds_suppressed = 0
        self.rebuild_suppressed_reason: str | None = None
        self.ledger_events = 0
        self.ledger_seq = 0
        self.store_events = 0
        self.store_buckets = 0
        self.file_bytes = 0
        self.wal_bytes = 0
        self._counted_at = 0.0

    @staticmethod
    def _stamp() -> str:
        return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    def record_page(self, timing: dict) -> None:
        with self._lock:
            self._apply_ms.append(float(timing.get("ms") or 0.0))
            self.pages += 1
            self.applied_events += int(timing.get("events") or 0)
            self.applied_revision = max(self.applied_revision,
                                        int(timing.get("max_revision") or 0))
            self.last_apply_at = self._stamp()

    def record_sync(self, result: dict, timings=None) -> None:
        for timing in timings or ():
            self.record_page(timing)
        with self._lock:
            self.applied_seq = max(self.applied_seq, int(result.get("cursor_seq") or 0))
            self.ledger_seq = max(self.ledger_seq, int(result.get("head_seq") or 0))
            if not result.get("feed_reset"):
                self.last_error = None

    def record_feed_reset(self, result: dict | None = None) -> None:
        with self._lock:
            self.feed_resets += 1
            if result:
                self.feed_gap = {key: result.get(key) for key in
                                 ("reason", "action", "row_gap", "unexplained_gap",
                                  "cursor_seq", "head_seq", "tail_seq")}

    def record_rebuild(self, result: dict) -> None:
        # A rebuild writes rows into the projection exactly as the change feed
        # does, so it counts them: a dashboard reading ``applied_events`` after a
        # clean rebuild used to see 0 next to ``store.events`` = 172k, which
        # reads as "nothing applied". ``applied_seq`` is advanced by the rebuild
        # itself (it stores the feed head it scanned to).
        with self._lock:
            self.rebuilding = False
            self.rebuild_pages = int(result.get("pages") or 0)
            self.applied_events += int(result.get("events") or 0)
            if result.get("complete"):
                self.rebuild_reason = None

    def record_counts(self, store, ledger_stats: dict | None = None) -> None:
        """Refresh the cached counters; the worker calls it, healthz may too.

        Store counts are cheap and refreshed on the healthz TTL; the ledger's
        ``COUNT(*)`` is not cheap on a 5.7M file, so it is passed in only by the
        worker on its own, slower cadence.
        """
        if not self._refresh.acquire(blocking=False):
            return
        try:
            stats = store.stats()
            with self._lock:
                self.store_events = int(stats.get("events") or 0)
                self.store_buckets = int(stats.get("buckets") or 0)
                self.file_bytes = int(stats.get("file_bytes") or 0)
                self.wal_bytes = int(stats.get("wal_bytes") or 0)
                self.applied_seq = max(self.applied_seq,
                                       int((stats.get("state") or {})
                                           .get("source_seq") or 0))
                if ledger_stats is not None:
                    self.ledger_events = int(ledger_stats.get("events") or 0)
                self._counted_at = time.monotonic()
        except Exception:  # a broken status read must not break ingress health
            return
        finally:
            self._refresh.release()

    def record_error(self, exc: BaseException | str) -> None:
        message = exc if isinstance(exc, str) else type(exc).__name__
        with self._lock:
            self.last_error = message[:200]

    def snapshot(self, store=None, ledger_seq=None) -> dict:
        """The ``/healthz`` body for this runtime. Never raises.

        ``ledger_seq`` is an optional zero-argument callable returning the
        ledger's ``MAX(seq)`` (an indexed lookup, cheap enough per poll). It is
        what makes ``feed_rows`` honest the instant the process starts, before
        the worker has taken its first pass.
        """
        if store is not None and time.monotonic() - self._counted_at > R5_COUNT_TTL:
            self.record_counts(store)
        if callable(ledger_seq):
            try:
                head = int(ledger_seq())
            except Exception:
                head = None
            if head is not None:
                with self._lock:
                    self.ledger_seq = max(self.ledger_seq, head)
        with self._lock:
            samples = list(self._apply_ms)
            ledger_events, store_events = self.ledger_events, self.store_events
            body = {
                "mode": "r5-duckdb",
                "store": {"events": store_events, "buckets": self.store_buckets,
                          "file_bytes": self.file_bytes, "wal_bytes": self.wal_bytes},
                "ledger": {"events": ledger_events, "head_seq": self.ledger_seq},
                "applied_seq": self.applied_seq,
                "applied_revision": self.applied_revision,
                "applied_events": self.applied_events,
                "apply_p95_ms": _p95(samples),
                "apply_samples": len(samples),
                "apply_last_ms": round(samples[-1], 3) if samples else None,
                "last_apply_at": self.last_apply_at,
                "catching_up": self.catching_up,
                "rebuilding": self.rebuilding,
                "rebuild_reason": self.rebuild_reason,
                "rebuild_pages": self.rebuild_pages,
                "feed_resets": self.feed_resets,
                "feed_gap": self.feed_gap,
                "rebuilds": self.rebuilds,
                "rebuilds_suppressed": self.rebuilds_suppressed,
                "rebuild_suppressed_reason": self.rebuild_suppressed_reason,
                "last_error": self.last_error,
            }
        # Backlog is the larger of two independent readings, so neither a pruned
        # feed nor a reset that emptied the projection can hide work:
        #   feed_rows — change-feed rows past the durable cursor
        #   row_gap   — ledger events not represented in the store
        feed_rows = max(0, body["ledger"]["head_seq"] - body["applied_seq"])
        row_gap = max(0, ledger_events - store_events)
        body["backlog_rows"] = max(feed_rows, row_gap)
        body["backlog"] = {"feed_rows": feed_rows, "row_gap": row_gap}
        return body


class R5Projector:
    """Drive ledger → DuckStore, resuming by the cursor that commits with rows.

    A pass applies at most ``max_pages`` pages so metrics and ``stop`` stay
    responsive; the worker runs passes back to back until the feed is empty.

    The feed has exactly one consumer in the target deployment (this process,
    which also prunes it). A gap is still possible — a restored ledger, or a
    second consumer such as the r4.x projector on the same file — and the store
    classifies it. ``action="rebuild"`` is a gap a rebuild can fix; it is retried
    under a cooldown and a per-process limit so one misjudged gap cannot turn into
    the rebuild loop the parallel deployment produced. ``action="stalled"`` is the
    other case: the feed is empty and another writer pruned everything above our
    cursor. No rebuild can converge while that writer keeps deleting, so the gap
    is reported and left alone until the switchover leaves one consumer.
    """

    def __init__(self, store, ledger_path: str, state: R5State, *,
                 batch_rows: int = 1000, max_pages: int = 16,
                 feed_keep: int = 1_000,
                 rebuild_cooldown_s: float = 600.0,
                 rebuild_limit: int = 3):
        self.store = store
        self.ledger_path = str(ledger_path)
        self.state = state
        self.batch_rows = max(1, int(batch_rows))
        self.max_pages = max(1, int(max_pages))
        self.feed_keep = max(0, int(feed_keep))
        self.rebuild_cooldown_s = max(0.0, float(rebuild_cooldown_s))
        self.rebuild_limit = max(1, int(rebuild_limit))
        self._last_ledger_count = 0.0
        self.ledger_count_interval = 5.0
        self._last_rebuild_at: float | None = None
        self._rebuilds = 0
        self._last_gap_key: tuple | None = None

    def ledger_stats(self) -> dict:
        try:
            return Ledger(self.ledger_path).stats()
        except sqlite3.Error:
            return {}

    def _ledger_count(self, *, force: bool = False) -> dict | None:
        """``COUNT(*)`` on the ledger, at its own slower cadence.

        Three counts on a 5.7M-row SQLite file are too expensive to run on every
        0.2 s projection pass, and only the health display needs the event total;
        the resume cursor never reads this.
        """
        now = time.monotonic()
        if not force and now - self._last_ledger_count < self.ledger_count_interval:
            return None
        self._last_ledger_count = now
        return self.ledger_stats()

    def start(self) -> dict:
        """Catch up before the steady loop: resume an interrupted rebuild, then
        rebuild an empty store from a non-empty ledger, then drain the feed."""
        self.state.catching_up = True
        report: dict = {}
        try:
            persisted = self.store.state()
            stored = int(self.store.stats().get("events") or 0)
            ledger = self.ledger_stats()
            ledger_events = int(ledger.get("events") or 0)
            if persisted.get("rebuild_cursor"):
                report["rebuild"] = self.rebuild("resume-interrupted-rebuild")
            elif stored == 0 and ledger_events > 0:
                report["rebuild"] = self.rebuild("empty-store")
            else:
                report["buckets"] = self.store.sync_buckets_from_ledger(self.ledger_path)
            report["sync"] = self.tick()
        except Exception as exc:
            self.state.record_error(exc)
            LOG.warning("r5 catch-up failed: %s", type(exc).__name__)
        finally:
            self.state.catching_up = False
            self.state.record_counts(self.store, self.ledger_stats())
        return report

    def rebuild(self, reason: str) -> dict:
        LOG.info("r5 projection rebuild: %s", reason)
        self.state.rebuilding = True
        self.state.rebuild_reason = reason
        self._last_rebuild_at = time.monotonic()
        self._rebuilds += 1
        self.state.rebuilds = self._rebuilds
        try:
            result = self.store.rebuild_from_ledger(
                self.ledger_path, batch_rows=self.batch_rows,
                advance=None, resume=True, feed_keep=self.feed_keep)
        finally:
            self.state.rebuilding = False
        self.state.record_rebuild(result)
        settle = result.get("settle") or {}
        LOG.info("r5 projection rebuilt: pages=%s events=%s complete=%s"
                 " settled=%s settle_passes=%s feed_tail=%s",
                 result.get("pages"), result.get("events"),
                 result.get("complete"), settle.get("settled"),
                 settle.get("passes"), settle.get("tail_seq"))
        if settle.get("gap"):
            LOG.warning("r5 rebuild could not settle: %s", settle["gap"])
            self.state.record_feed_reset(settle["gap"])
        return result

    def _rebuild_allowed(self) -> tuple[bool, str | None]:
        """Cooldown and per-process limit: one bad judgement must not loop."""
        if self._rebuilds >= self.rebuild_limit:
            return False, "limit"
        if self._last_rebuild_at is not None:
            waited = time.monotonic() - self._last_rebuild_at
            if waited < self.rebuild_cooldown_s:
                return False, "cooldown"
        return True, None

    def tick(self) -> dict:
        timings: list[dict] = []
        result = self.store.sync_from_ledger(
            self.ledger_path, batch_rows=self.batch_rows,
            max_pages=self.max_pages, advance=None, timings=timings,
            feed_keep=self.feed_keep)
        self.state.record_sync(result, timings)
        report: dict = {"sync": result, "pages": len(timings)}
        gap = result if result.get("feed_reset") else self.store.feed_gap()
        if gap:
            # A gap recorded by an earlier pass or process is as real as a live
            # one: the projection is short of the ledger and only a rebuild fixes
            # it. It is surfaced through the same path so /healthz and the
            # cooldown/limit policy do not depend on who noticed it first.
            self.state.record_feed_reset(gap)
            action = gap.get("action") or "rebuild"
            # One warning per distinct gap, not one per 0.5 s tick: a stalled gap
            # is a standing condition an operator reads once.
            gap_key = (gap.get("reason"), action, gap.get("cursor_seq"),
                       gap.get("head_seq"), gap.get("tail_seq"))
            first_time = gap_key != self._last_gap_key
            if first_time:
                self._last_gap_key = gap_key
                LOG.warning("r5 change feed gap: reason=%s action=%s cursor=%s"
                            " head=%s tail=%s row_gap=%s unexplained=%s",
                            gap.get("reason"), action, gap.get("cursor_seq"),
                            gap.get("head_seq"), gap.get("tail_seq"),
                            gap.get("row_gap"), gap.get("unexplained_gap"))
            if action == "stalled":
                # Another writer owns the feed: a rebuild re-scans everything and
                # is then overtaken again (measured on the live ledger: rebuild →
                # pruned → rebuild). Report it and keep applying what survives.
                self.state.rebuilds_suppressed += 1
                self.state.rebuild_suppressed_reason = "foreign-prune"
                if first_time:
                    LOG.warning("r5 projection is behind by %s row(s) that another"
                                " consumer pruned; not rebuilding (single-consumer"
                                " switchover required)",
                                gap.get("unexplained_gap"))
            else:
                allowed, why = self._rebuild_allowed()
                if not allowed:
                    self.state.rebuilds_suppressed += 1
                    self.state.rebuild_suppressed_reason = why
                    if first_time:
                        LOG.warning("r5 rebuild suppressed (%s);"
                                    " the gap stays reported", why)
                else:
                    report["rebuild"] = self.rebuild("feed-reset")
                    timings_after: list[dict] = []
                    after = self.store.sync_from_ledger(
                        self.ledger_path, batch_rows=self.batch_rows,
                        max_pages=self.max_pages, advance=None,
                        timings=timings_after, feed_keep=self.feed_keep)
                    self.state.record_sync(after, timings_after)
                    report["sync_after_rebuild"] = after
                    report["pages"] += len(timings_after)
        else:
            # No live gap and none on record: the projection is whole again, and
            # /healthz must stop claiming otherwise.
            self.state.feed_gap = None
            self._last_gap_key = None
        try:
            report["buckets"] = self.store.sync_buckets_from_ledger(self.ledger_path)
        except Exception as exc:  # metadata is additive; never stop the event path
            self.state.record_error(exc)
            LOG.warning("r5 bucket metadata sync failed: %s", type(exc).__name__)
        self.state.record_counts(self.store, self._ledger_count())
        return report


def _r5_api_server(cfg: Config, store):
    """The read/reset API over *this* store, never a second one.

    ``http_api.build_server`` opens its own ``DuckStore``, and DuckDB refuses a
    second writer on one file, so this mirrors that construction while sharing
    the instance the projection worker writes through. That is the whole point
    of the single-process runtime: one write connection, one reset queue.
    """
    from .http_api import (AdminAuth, ReadApi, ReaderAuth, _SETTINGS_KEYS,
                           default_lockout_path, default_sessions_path,
                           make_server as make_read_server)

    api = cfg.api
    settings = None
    if api.get("settings_path"):
        try:
            with open(api["settings_path"], "r", encoding="utf-8") as handle:
                settings = json.load(handle)
        except OSError as exc:
            raise ConfigError(f"cannot read settings: {exc.strerror}") from None
        except ValueError:
            raise ConfigError("settings file is not JSON") from None
        if not isinstance(settings, dict):
            raise ConfigError("settings must be a JSON object")
        unknown = set(settings) - set(_SETTINGS_KEYS)
        if unknown:
            raise ConfigError(f"unknown settings keys: {sorted(unknown)}")

    read_api = ReadApi(store, settings=settings, hostname=api.get("hostname"),
                       max_events=int(api.get("max_events", 50_000)),
                       categories_path=api.get("categories_path"))
    admin = AdminAuth(api["admin_password_hash"],
                      username=api.get("admin_username", "admin"),
                      session_ttl=int(api.get("session_ttl", 7 * 24 * 3600)),
                      lockout_path=default_lockout_path(api["store"]),
                      sessions_path=(api.get("sessions_path")
                                     or default_sessions_path(api["store"])))
    readers = ReaderAuth(api.get("readers"))
    context = None
    tls = api.get("tls")
    if tls:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.load_cert_chain(tls["cert"], tls["key"])
    server = make_read_server(
        cfg.api_bind, read_api, admin, readers,
        read_concurrency=int(api.get("read_concurrency", cfg.read_concurrency)),
        secure_cookies=bool(api.get("secure_cookies", False)) or context is not None,
        ssl_context=context, export_rate=int(api.get("export_rate", 4)),
        # The built aw-webui, so this port is both the API and the page the
        # browser opens; without it the port only answers JSON.
        static_root=api.get("webui_dist"),
        # This project's own UI owns ``/`` and ``/assets/v1/``; the aw-webui
        # paths above stay reachable for the pages that still depend on them.
        ui_v1_root=api.get("webui_v1"))
    server.store = store
    return server


def serve_r5(cfg: Config, stop: threading.Event | None = None,
             ready=None) -> int:
    """Run ingress, the ledger→DuckDB projection and the read API in one process.

    One ``DuckStore`` (one DuckDB connection plus its writer thread) is shared by
    the projection worker and the API, so reads use reader cursors and a reset
    goes through the same writer queue. Nothing here writes AW: ``aw`` in the
    configuration is inert for this command.

    ``ready`` is set once both sockets are bound. It means *listening*, not
    *caught up*: ``/healthz`` carries ``projection.catching_up`` and
    ``projection.backlog_rows`` for the difference.
    """
    if not cfg.api:
        raise ConfigError("the api section is required for serve-r5")
    try:
        from .duckstore import DuckStore
    except ImportError as exc:  # duckdb is an optional runtime dependency
        raise ConfigError(f"serve-r5 needs the duckdb package: {exc}") from None

    stop = stop or threading.Event()
    store = DuckStore(cfg.api_store_path, ledger_path=cfg.api_ledger_path,
                      batch_rows=max(1, int(cfg.batch)))
    state = R5State(cfg.api_store_path, cfg.api_ledger_path)
    projector = R5Projector(store, cfg.api_ledger_path, state,
                            batch_rows=max(1, int(cfg.batch)),
                            feed_keep=int(cfg.api.get("feed_keep", 1_000)),
                            rebuild_cooldown_s=float(
                                cfg.api.get("rebuild_cooldown_s", 600)),
                            rebuild_limit=int(cfg.api.get("rebuild_limit", 3)))
    ledger = Ledger(cfg.api_ledger_path)
    ingress = make_server(cfg.bind, ledger, device_auth(cfg),
                          status=lambda: state.snapshot(store, ledger.latest_seq),
                          ssl_context=build_tls(cfg))
    api_server = _r5_api_server(cfg, store)
    #: The read API's bound server, so a harness/tool can read its real port when
    #: both listeners asked for ``:0``. Additive: nothing reads it in production.
    ingress.api_server = api_server
    ingress.timeout = 0.2
    api_server.timeout = 0.2

    def projection_action():
        if not started_once:
            # The first pass owns the catch-up (resume/rebuild/drain). Doing it
            # here rather than on the calling thread keeps /healthz answering
            # while a large rebuild runs; doing it before the steady ticks keeps
            # two passes off the same cursor at once.
            try:
                projector.start()
                started_once.append(True)
            except Exception as exc:  # retried on the next interval
                state.record_error(exc)
                LOG.warning("r5 catch-up failed: %s", type(exc).__name__)
            return
        try:
            report = projector.tick()
        except Exception as exc:
            state.record_error(exc)
            LOG.warning("r5 projection pass failed: %s", type(exc).__name__)
            return
        if report.get("pages"):
            LOG.debug("r5 projection: pages=%s events=%s seq=%s", report["pages"],
                      report["sync"].get("events"), report["sync"].get("cursor_seq"))

    started_once: list[bool] = []
    worker = Worker("r5-projection", stop, cfg.sync_interval, projection_action,
                    first_delay=0.0)
    servers = [ingress, api_server]

    try:
        with ProcessLock(cfg.r5_lock_path):
            worker.start()
            if ready is not None:
                if callable(ready):
                    ready(ingress)
                else:
                    ready.set()
            LOG.info("r5 runtime on ingress %s:%s api %s:%s store=%s",
                     *ingress.server_address[:2], *api_server.server_address[:2],
                     cfg.api_store_path)
            while not stop.is_set():
                ready_fds, _, _ = select.select(servers, [], [], 0.2)
                for server in ready_fds:
                    server.handle_request()
    finally:
        stop.set()
        for server in servers:
            try:
                server.server_close()
            except OSError:
                pass
        worker.join(timeout=10)
        store.close()
    return 0


def cmd_serve_r5(cfg: Config) -> int:
    stop = threading.Event()
    for signum in (signal.SIGTERM, signal.SIGINT):
        signal.signal(signum, lambda *_: stop.set())
    return serve_r5(cfg, stop=stop)


def cmd_sync(cfg: Config) -> int:
    # Same exclusive lock as serve/reconcile/status: a one-shot sync while the
    # service is running would be a second projector allocating cloud ids and
    # writing AW (QA-07). The lock raises ProjectionError instead of waiting.
    with ProcessLock(cfg.lock_path):
        _ledger, _store, projector = build_projector(cfg)
        result = projector.sync()
        result["settings"] = projector.sync_settings()
    print(json.dumps(result, sort_keys=True))
    if result.get("error"):
        return 3
    return 2 if result["blocked"] else 0


def cmd_reconcile(cfg: Config, repair: bool = False, deep: bool = False) -> int:
    """Report drift, or rewrite it with an explicit ``--repair``.

    The default touches nothing in AW: a one-shot command is not the background
    worker, and its output is what an operator reads before deciding. ``--deep``
    ignores the frozen watermarks and scans the whole bucket (the expensive
    check the watermark exists to avoid).
    """
    with ProcessLock(cfg.lock_path):
        _ledger, _store, projector = build_projector(cfg)
        report = projector.reconcile(repair=repair, deep=deep)
    print(json.dumps(report, sort_keys=True))
    if report.get("error"):
        return 3
    unresolved = (report.get("missing", 0) + report.get("mismatched", 0)
                  + report.get("foreign", 0) - report.get("repaired", 0)
                  - report.get("recovered", 0))
    return 2 if (report.get("blocked") or unresolved > 0) else 0


def _through_ns(text: str) -> int:
    """An RFC3339 instant as nanoseconds; the watermark's unit everywhere."""
    try:
        return timestamp_ns(text)
    except (Unprojectable, ValueError) as exc:
        raise ConfigError(f"--through must be an RFC3339 instant: {exc}") from None


def cmd_freeze(cfg: Config, through: str | None, buckets: list[str] | None = None,
               clear: bool = False) -> int:
    """Set or clear the frozen watermark (r4.7.3).

    Rows at or before the watermark are history that will never change again:
    reconciliation then checks them with a row count and two boundary reads
    instead of paging the whole span. The command takes no projector lock, so
    it is safe while ``serve`` runs; the worker reads the column every pass.
    """
    store = Store(cfg.projection_path)
    wanted = [name for name in (buckets or []) if name]
    rows = []
    if wanted:
        unknown = []
        for name in wanted:
            row = store.bucket_named(name)
            if row is None:
                unknown.append(name)
            else:
                rows.append(row)
        if unknown:
            print(json.dumps({"error": "unknown bucket", "unknown": unknown},
                             sort_keys=True))
            return 2
    else:
        rows = store.buckets()
    through_ns = None if clear else _through_ns(through or "")
    changed, unchanged = [], []
    for row in rows:
        current = row.get("frozen_through_ns")
        same = (current is None and through_ns is None) or (
            current is not None and through_ns is not None and int(current) == through_ns)
        if same:
            unchanged.append(row["cloud_bucket"])
            continue
        store.set_frozen(row["device"], row["epoch"], row["bucket"], through_ns)
        changed.append(row["cloud_bucket"])
    print(json.dumps({"buckets": len(rows), "changed": changed, "unchanged": unchanged,
                      "frozen_through": None if clear else through}, sort_keys=True))
    return 0


def cmd_unblock(cfg: Config, buckets: list[str] | None = None) -> int:
    """Clear the bucket state gate without touching AW or any event row.

    ``sync`` skips a bucket whose state is not ``active``, so a stale block
    stops that bucket's projection entirely. This command flips that one gate
    and reports what changed. It writes no AW row and takes no projector lock,
    so it is safe while ``serve`` runs: the per-row ownership preflight still
    refuses to overwrite a row this projector cannot prove it wrote, and the
    next reconciliation pass blocks again on real drift.
    """
    store = Store(cfg.projection_path)
    blocked = store.buckets("blocked")
    wanted = [name for name in (buckets or []) if name]
    chosen = [row for row in blocked
              if not wanted or row["cloud_bucket"] in wanted]
    names = {row["cloud_bucket"] for row in chosen}
    unknown = [name for name in wanted if name not in names]
    for row in chosen:
        store.set_bucket_state(row["device"], row["epoch"], row["bucket"],
                               "active", "")
    report = {"unblocked": [row["cloud_bucket"] for row in chosen],
              "unknown_or_not_blocked": unknown,
              "still_blocked": [row["cloud_bucket"] for row in store.buckets("blocked")],
              "blocked_rows_with_reason": store.counts().get("blocked", 0)}
    print(json.dumps(report, sort_keys=True))
    return 2 if unknown else 0


def cmd_status(cfg: Config) -> int:
    with ProcessLock(cfg.lock_path):
        _ledger, store, projector = build_projector(cfg)
        status = projector.status()
        status["ledger"] = Ledger(cfg.ledger_path).stats()
        try:
            guard = projector.guard()
            status["guard"] = guard
        except Exception as exc:
            status["guard"] = {"ok": False, "error": type(exc).__name__}
    print(json.dumps(status, sort_keys=True))
    return 0


def _databases(cfg: Config) -> list[str]:
    return [cfg.ledger_path, cfg.projection_path]


def cmd_checkpoint(cfg: Config, mode: str = "TRUNCATE") -> int:
    """Fold the WAL of every state database back into its main file.

    Safe while the service runs: a checkpoint acknowledges nothing and reports
    ``busy`` instead of failing when a reader is mid-snapshot.
    """
    report: dict = {"mode": mode.upper(), "databases": [], "ok": True}
    for path in _databases(cfg):
        if not os.path.exists(path):
            report["databases"].append({"path": path, "present": False})
            continue
        detail = checkpoint_database(path, mode)
        detail["present"] = True
        report["databases"].append(detail)
        if detail["busy"]:
            report["ok"] = False
    print(json.dumps(report, sort_keys=True))
    return 0 if report["ok"] else 2


def cmd_backup(cfg: Config, destination: str | None = None) -> int:
    """Consistent online backup of the ledger and the projection state.

    Uses SQLite's backup API, so the copy is one consistent instant even while
    the service writes: it holds every row committed at that instant, including
    rows still in ``-wal``. Copying the files by hand is not equivalent.

    Verification deliberately avoids comparing the copy with a source count
    read at a different moment, which reports a false failure whenever a writer
    commits in between. Instead it checks two things it can actually know:
    the copy passes ``integrity_check`` and holds the source's table set; and a
    table whose source count was identical before and after the copy was stable
    for the whole window, so the copy must match it. A table that changed while
    the copy ran is reported as ``concurrent`` and its equality is not asserted.
    """
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    target = destination or str(Path(cfg.data_dir) / f"backup-{stamp}")
    Path(target).mkdir(parents=True, exist_ok=True)
    report: dict = {"destination": target, "databases": [], "ok": True}
    for path in _databases(cfg):
        entry: dict = {"source": path, "present": os.path.exists(path)}
        if entry["present"]:
            copy = str(Path(target) / Path(path).name)
            try:
                before = _counts(path)
            except sqlite3.Error as exc:
                entry.update({"error": type(exc).__name__, "copied": False})
                report["ok"] = False
                report["databases"].append(entry)
                continue
            try:
                detail = backup_database(path, copy)
            except (OSError, sqlite3.Error) as exc:
                entry.update({"error": type(exc).__name__, "copied": False})
                report["ok"] = False
                report["databases"].append(entry)
                continue
            after = _counts(path)
            stable = {name: count for name, count in before.items()
                      if after.get(name) == count}
            concurrent = sorted(set(before) ^ set(after)
                                | {name for name in before
                                   if name in after and before[name] != after[name]})
            mismatched = {name: {"copy": detail["counts"].get(name), "source": count}
                          for name, count in stable.items()
                          if detail["counts"].get(name) != count}
            verified = (detail["integrity"] == "ok"
                        and sorted(detail["tables"]) == sorted(after)
                        and not mismatched)
            entry.update(detail)
            entry.update({
                "copied": True,
                "source_counts_before": before,
                "source_counts_after": after,
                "stable_tables": sorted(stable),
                "concurrent_tables": concurrent,
                "mismatched_tables": mismatched,
                "verified": verified,
            })
            if not verified:
                report["ok"] = False
            entry["sha256"] = _file_digest(copy)
        report["databases"].append(entry)
    print(json.dumps(report, sort_keys=True))
    return 0 if report["ok"] else 2


def _counts(path: str) -> dict:
    db = sqlite3.connect(f"file:{path}?mode=ro", uri=True, timeout=30)
    try:
        tables = [row[0] for row in db.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'"
            " ORDER BY name")]
        return {name: db.execute(f'SELECT COUNT(*) FROM "{name}"').fetchone()[0]
                for name in tables}
    finally:
        db.close()


def _file_digest(path: str) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def cmd_digest_token() -> int:
    token = sys.stdin.readline().rstrip("\r\n")
    if len(token) < 32:
        print("token must be at least 32 characters", file=sys.stderr)
        return 2
    print(hashlib.sha256(token.encode("utf-8")).hexdigest())
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="aw_cloud_sync.service",
                                     description="ActivityWatch cloud projection service "
                                                 "(durable ingress + rebuildable AW)")
    parser.add_argument("--config", default=None, help="path to the JSON configuration")
    sub = parser.add_subparsers(dest="command", required=True)
    for name, text in (("serve", "run ingress and projection workers"),
                       ("serve-r5", "run ingress, ledger-to-DuckDB projection and the "
                                     "read API in one process (one write connection)"),
                       ("serve-api", "serve the read API and reset over the shared projection"),
                       ("sync", "push pending events once"),
                       ("reconcile", "compare with AW (report-only unless --repair)"),
                       ("unblock", "clear a blocked bucket gate (no AW writes)"),
                       ("freeze", "stop re-scanning history up to an instant"),
                       ("unfreeze", "clear the frozen watermark"),
                       ("status", "print counts and the reserved-id guard"),
                       ("digest-token", "hash a device token read from stdin")):
        child = sub.add_parser(name, help=text)
        child.add_argument("--config", default=argparse.SUPPRESS,
                           help="path to the JSON configuration")
    sub.choices["reconcile"].add_argument(
        "--repair", action="store_true",
        help="rewrite rows that drifted at a reserved id (destructive, explicit)")
    sub.choices["reconcile"].add_argument(
        "--no-repair", dest="repair", action="store_false", help="report only (default)")
    sub.choices["unblock"].add_argument(
        "--bucket", action="append", default=[], metavar="NAME",
        help="cloud bucket name to unblock (default: every blocked bucket)")
    # r4.7.3: the frozen watermark. Default target is every bucket, so the
    # importer's "--through <to>" can be applied with one command.
    for name in ("freeze", "unfreeze"):
        sub.choices[name].add_argument(
            "--bucket", action="append", default=[], metavar="NAME",
            help="cloud bucket name (default: every bucket)")
    sub.choices["freeze"].add_argument(
        "--through", required=True, metavar="ISO",
        help="freeze history at or before this RFC3339 instant")
    sub.choices["reconcile"].add_argument(
        "--deep", action="store_true",
        help="ignore the frozen watermark and scan the whole bucket (expensive)")
    args = parser.parse_args(argv)
    config_path = getattr(args, "config", None)

    logging.basicConfig(level=logging.INFO,
                        format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    if args.command == "digest-token":
        return cmd_digest_token()
    try:
        cfg = load_config(config_path)
    except ConfigError as exc:
        print(f"configuration error: {exc}", file=sys.stderr)
        return 2
    try:
        if args.command == "serve":
            stop = threading.Event()
            for signum in (signal.SIGTERM, signal.SIGINT):
                signal.signal(signum, lambda *_: stop.set())
            return serve(cfg, stop=stop)
        if args.command == "serve-r5":
            return cmd_serve_r5(cfg)
        if args.command == "serve-api":
            return cmd_serve_api(cfg)
        if args.command == "sync":
            return cmd_sync(cfg)
        if args.command == "reconcile":
            return cmd_reconcile(cfg, repair=args.repair, deep=args.deep)
        if args.command == "freeze":
            return cmd_freeze(cfg, args.through, args.bucket)
        if args.command == "unfreeze":
            return cmd_freeze(cfg, None, args.bucket, clear=True)
        if args.command == "unblock":
            return cmd_unblock(cfg, args.bucket)
        return cmd_status(cfg)
    except ConfigError as exc:
        print(f"configuration error: {exc}", file=sys.stderr)
        return 2
    except ProjectionError as exc:
        print(f"projection error: {exc}", file=sys.stderr)
        return 3


if __name__ == "__main__":
    sys.exit(main())
