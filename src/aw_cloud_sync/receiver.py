"""Authenticated durable ingress. Deploy behind TLS; never expose AW publicly."""
from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import secrets
import socket
import threading

from .ledger import Conflict, Ledger, canonical
from .protocol import (
    InvalidBatch, MAX_BODY, identifier, validate_batch, validate_settings_envelope,
)


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise InvalidBatch('duplicate JSON key')
        result[key] = value
    return result


class DeviceAuth:
    """API keys: a token authorizes uploads; the device header namespaces data.

    A key is a standalone secret. It may be *bound* to one device id (then the
    ``X-AW-Device`` header must match) or free (any device id may use it). The
    device id itself is not a credential: it only decides which bucket namespace
    the events land in.

    Keys come from the configuration's ``devices`` map (operator-fixed, bound to
    that device) and from ``devices_path`` (issued at runtime). The file is
    loaded whether or not ``auto_enroll`` is on, so turning auto_enroll off
    keeps every issued key working.

    ``auto_enroll`` is deprecated: it accepts any 32+ character token and binds
    it to whatever device id it names. Never enable it on a public listener.
    """

    def __init__(self, devices: dict[str, str], *, auto_enroll: bool = False,
                 devices_path: str | Path | None = None, allow_empty: bool = False):
        self.auto_enroll = bool(auto_enroll)
        self.devices_path = Path(devices_path) if devices_path else None
        self._lock = threading.RLock()
        #: label -> {"digest": bytes, "device": str | None, "created": str | None,
        #:           "fixed": bool}
        self._entries: dict[str, dict] = {}
        for device, digest in (devices or {}).items():
            self._entries[device] = {
                "digest": self._parse_digest(device, digest),
                "device": device, "created": None, "fixed": True}
        self._load_file()
        if not self._entries and not self.auto_enroll and not allow_empty:
            raise ValueError("at least one API key is required")

    @staticmethod
    def _parse_digest(label, digest):
        identifier(label, "key label")
        if not isinstance(digest, str) or len(digest) != 64:
            raise ValueError("invalid token digest")
        try:
            return bytes.fromhex(digest)
        except ValueError:
            raise ValueError("invalid token digest") from None

    def _load_file(self):
        if self.devices_path is None:
            return
        try:
            raw = self.devices_path.read_text(encoding="utf-8")
        except FileNotFoundError:
            return
        except OSError as exc:
            raise ValueError(f"cannot read keys file: {exc.strerror}") from None
        try:
            value = json.loads(raw)
        except ValueError:
            raise ValueError("keys file is not valid JSON") from None
        if not isinstance(value, dict):
            raise ValueError("keys file must be an object")
        for label, entry in value.items():
            if label in self._entries:
                continue
            if isinstance(entry, str):              # very old flat format
                digest, created, bound = entry, None, label
            elif isinstance(entry, dict):
                digest = entry.get("sha256")
                created = entry.get("created")
                bound = entry.get("device", label)
            else:
                raise ValueError("keys file entry is not a digest")
            self._entries[label] = {
                "digest": self._parse_digest(label, digest),
                "device": bound, "created": str(created) if created else None,
                "fixed": False}

    def issue(self, label: str, device: str | None = None) -> str:
        """Create a key and return its token exactly once.

        ``device`` binds the key to one device id; without it the key is free.
        """
        identifier(label, "key label")
        if label in self._entries and self._entries[label]["fixed"]:
            raise ValueError("this label is fixed by the configuration file")
        if label in self._entries:
            raise ValueError("label already exists")
        if device is not None:
            identifier(device, "device")
        if self.devices_path is None:
            raise ValueError("devices_path is not configured, so a key cannot be stored")
        token = secrets.token_urlsafe(32)
        with self._lock:
            self._entries[label] = {
                "digest": hashlib.sha256(token.encode()).digest(),
                "device": device,
                "created": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "fixed": False}
            self._persist_locked()
        return token

    def revoke(self, label: str) -> bool:
        identifier(label, "key label")
        entry = self._entries.get(label)
        if entry is not None and entry["fixed"]:
            raise ValueError("this key is fixed by the configuration file")
        with self._lock:
            if label not in self._entries:
                return False
            del self._entries[label]
            self._persist_locked()
            return True

    @property
    def devices(self) -> dict[str, str]:
        """device id -> digest hex, for callers that still read the old shape."""
        with self._lock:
            return {entry["device"]: entry["digest"].hex()
                    for entry in self._entries.values()
                    if entry["device"] is not None}

    def listing(self) -> list[dict]:
        with self._lock:
            return [{"label": label,
                     "device": entry["device"],
                     "source": "config" if entry["fixed"] else "issued",
                     "created": entry["created"]}
                    for label, entry in sorted(self._entries.items())]

    def authenticate(self, device, authorization):
        # RFC 7235: the auth-scheme is case-insensitive, and exactly one SP
        # separates it from the token.
        parts = authorization.split(" ")
        token = parts[1] if len(parts) == 2 and parts[0].lower() == "bearer" else ""
        if len(token) < 32:
            return False
        actual = hashlib.sha256(token.encode()).digest()
        with self._lock:
            for entry in self._entries.values():
                if not hmac.compare_digest(actual, entry["digest"]):
                    continue
                bound = entry["device"]
                return bound is None or bound == device
            if not self.auto_enroll:
                return False
            if device in self._entries:
                # The id already owns a different key: never replace it.
                return False
            try:
                identifier(device, "device")
            except ValueError:
                return False
            self._entries[device] = {
                "digest": actual, "device": device,
                "created": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "fixed": False}
            self._persist_locked()
            return True

    def _persist_locked(self):
        if self.devices_path is None:
            return
        try:
            self.devices_path.parent.mkdir(parents=True, exist_ok=True)
            payload = {}
            for label, entry in self._entries.items():
                if entry["fixed"]:
                    continue
                item = {"sha256": entry["digest"].hex(), "device": entry["device"]}
                if entry["created"]:
                    item["created"] = entry["created"]
                payload[label] = item
            temporary = self.devices_path.with_name(self.devices_path.name + ".tmp")
            with open(temporary, "w", encoding="utf-8") as handle:
                json.dump(payload, handle, sort_keys=True, separators=(",", ":"))
                handle.flush()
                os.fsync(handle.fileno())
            os.chmod(temporary, 0o600)
            os.replace(temporary, self.devices_path)
        except OSError:
            pass


def make_server(address, ledger: Ledger, auth: DeviceAuth, status=None, ssl_context=None, read_proxy=None):
    """Build the ingress server.

    ``status`` is an optional zero-argument callable returning projection
    state for ``/healthz``; it must never raise. ``ssl_context`` wraps the
    listening socket for TLS. Plaintext is only acceptable on a loopback
    bind (enforced by the service configuration, not here).
    """

    class Handler(BaseHTTPRequestHandler):
        protocol_version = 'HTTP/1.1'

        def setup(self):
            super().setup()
            self.connection.settimeout(15)

        def log_message(self, *_args):
            # Neither request paths nor headers nor activity payloads enter logs.
            pass

        def respond(self, status, body):
            payload = canonical(body).encode('utf-8')
            self.send_response(status)
            self.send_header('Content-Type', 'application/json')
            self.send_header('Content-Length', str(len(payload)))
            self.send_header('Cache-Control', 'no-store')
            self.send_header('Connection', 'close')
            self.end_headers()
            if self.command != 'HEAD':
                self.wfile.write(payload)
            self.close_connection = True

        def do_GET(self):
            if self.path == '/healthz':
                body = {'receiver': 'ready', 'meaning': 'ingress only; not AW sync status'}
                if status is not None:
                    try:
                        body['projection'] = status()
                    except Exception:
                        body['projection'] = {'error': 'status unavailable'}
                if read_proxy is not None and read_proxy.enabled:
                    body['readers'] = read_proxy.snapshot()
                self.respond(200, body)
            elif not (read_proxy and read_proxy.handle(self)):
                self.respond(404, {'error': 'not found'})

        def do_HEAD(self):
            if self.path == '/healthz':
                self.do_GET()
                return
            if not (read_proxy and read_proxy.handle(self)):
                self.send_error(404)

        def _other_method(self):
            if not (read_proxy and read_proxy.handle(self)):
                self.send_error(501)

        do_PUT = do_DELETE = do_PATCH = do_OPTIONS = do_TRACE = do_CONNECT = _other_method

        def do_POST(self):
            if self.path not in ('/v1/batches', '/v1/settings'):
                if not (read_proxy and read_proxy.handle(self)):
                    self.respond(404, {'error': 'not found'})
                return
            device_headers = self.headers.get_all('X-AW-Device', [])
            auth_headers = self.headers.get_all('Authorization', [])
            if len(device_headers) != 1 or len(auth_headers) != 1 or not auth.authenticate(device_headers[0], auth_headers[0]):
                if read_proxy and read_proxy.is_reader(self) and read_proxy.handle(self):
                    return
                self.respond(401, {'error': 'unauthorized'})
                return
            lengths = self.headers.get_all('Content-Length', [])
            if self.headers.get('Transfer-Encoding') or len(lengths) != 1:
                self.respond(411, {'error': 'one Content-Length required'})
                return
            try:
                length = int(lengths[0])
                if not 0 < length <= MAX_BODY:
                    self.respond(413, {'error': 'invalid body size'})
                    return
                if self.headers.get_content_type() != 'application/json':
                    self.respond(415, {'error': 'application/json required'})
                    return
                raw = self.rfile.read(length)
                if len(raw) != length:
                    raise InvalidBatch('incomplete body')
                batch = json.loads(raw, object_pairs_hook=unique_object,
                                   parse_constant=lambda _: (_ for _ in ()).throw(InvalidBatch('non-finite number')))
                if self.path == '/v1/settings':
                    # The envelope only; semantics belong to the projector, which
                    # is the only place that may decide not to touch AW.
                    settings = validate_settings_envelope(batch)
                    result = ledger.accept_settings(device_headers[0], settings)
                else:
                    validate_batch(batch)
                    result = ledger.accept(device_headers[0], batch)
            except Conflict:
                self.respond(409, {'error': 'identity or revision conflict'})
            except (ValueError, UnicodeError, RecursionError):
                self.respond(400, {'error': 'invalid batch'})
            except (TimeoutError, socket.timeout):
                self.respond(408, {'error': 'body timeout'})
            except Exception:
                # A storage failure MUST NOT produce a durable ACK.
                self.respond(503, {'error': 'storage unavailable; retry same batch'})
            else:
                self.respond(200, {**result, 'state': 'durably_received', 'aw_applied': False})

    class Server(ThreadingHTTPServer):
        daemon_threads = True
        block_on_close = False
        request_queue_size = 32

    server = Server(address, Handler)
    if ssl_context is not None:
        server.socket = ssl_context.wrap_socket(server.socket, server_side=True)
    return server
