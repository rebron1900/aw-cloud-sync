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
    """Device API keys, keyed by the SHA-256 of the bearer token.

    Keys come from two places: the configuration's ``devices`` map (fixed by the
    operator) and ``devices_path`` (issued at runtime with ``device add``). The
    file is loaded whether or not ``auto_enroll`` is on, so turning auto_enroll
    off keeps every issued key working.

    ``auto_enroll`` is deprecated: it accepts any 32+ character token from an
    unknown device. Never enable it on a public listener.
    """

    def __init__(self, devices: dict[str, str], *, auto_enroll: bool = False,
                 devices_path: str | Path | None = None, allow_empty: bool = False):
        self.auto_enroll = bool(auto_enroll)
        self.devices_path = Path(devices_path) if devices_path else None
        self._lock = threading.RLock()
        self.devices: dict[str, bytes] = {}
        self._fixed: set[str] = set()
        self._created: dict[str, str] = {}
        for device, digest in (devices or {}).items():
            self.devices[device] = self._parse_digest(device, digest)
            self._fixed.add(device)
        self._load_file()
        if not self.devices and not self.auto_enroll and not allow_empty:
            raise ValueError('at least one device credential is required')

    @staticmethod
    def _parse_digest(device, digest):
        identifier(device, 'device')
        if not isinstance(digest, str) or len(digest) != 64:
            raise ValueError('invalid token digest')
        try:
            return bytes.fromhex(digest)
        except ValueError:
            raise ValueError('invalid token digest') from None

    def _load_file(self):
        if self.devices_path is None:
            return
        try:
            raw = self.devices_path.read_text(encoding='utf-8')
        except FileNotFoundError:
            return
        except OSError as exc:
            raise ValueError(f'cannot read devices file: {exc.strerror}') from None
        try:
            value = json.loads(raw)
        except ValueError:
            raise ValueError('devices file is not valid JSON') from None
        if not isinstance(value, dict):
            raise ValueError('devices file must be an object')
        for device, entry in value.items():
            if device in self.devices:
                continue
            if isinstance(entry, str):          # older flat format
                digest, created = entry, None
            elif isinstance(entry, dict):
                digest, created = entry.get('sha256'), entry.get('created')
            else:
                raise ValueError('devices file entry is not a digest')
            self.devices[device] = self._parse_digest(device, digest)
            if created:
                self._created[device] = str(created)

    def issue(self, device: str) -> str:
        """Create a key for ``device`` and return the token exactly once."""
        identifier(device, 'device')
        if device in self._fixed:
            raise ValueError('device is fixed by the configuration file')
        if self.devices_path is None:
            raise ValueError('devices_path is not configured, so a key cannot be stored')
        token = secrets.token_urlsafe(32)
        with self._lock:
            self.devices[device] = hashlib.sha256(token.encode()).digest()
            self._created[device] = datetime.now(timezone.utc).strftime(
                '%Y-%m-%dT%H:%M:%SZ')
            self._persist_locked()
        return token

    def revoke(self, device: str) -> bool:
        identifier(device, 'device')
        if device in self._fixed:
            raise ValueError('device is fixed by the configuration file')
        with self._lock:
            if device not in self.devices:
                return False
            del self.devices[device]
            self._created.pop(device, None)
            self._persist_locked()
            return True

    def listing(self) -> list[dict]:
        with self._lock:
            return [{'device': device,
                     'source': 'config' if device in self._fixed else 'issued',
                     'created': self._created.get(device)}
                    for device in sorted(self.devices)]

    def authenticate(self, device, authorization):
        # RFC 7235: the auth-scheme is case-insensitive, and exactly one SP
        # separates it from the token. Splitting instead of slicing a fixed
        # prefix keeps "Bearer", "Bearer  x", "Bearer x " and "Bearerx"
        # rejected while "bearer"/"BEARER" are accepted (QA-04).
        parts = authorization.split(" ")
        token = parts[1] if len(parts) == 2 and parts[0].lower() == "bearer" else ""
        actual = hashlib.sha256(token.encode()).digest()
        with self._lock:
            expected = self.devices.get(device)
            if expected is not None:
                return bool(hmac.compare_digest(actual, expected) and len(token) >= 32)
            if not self.auto_enroll or len(token) < 32:
                return False
            try:
                identifier(device, 'device')
            except ValueError:
                return False
            self.devices[device] = actual
            self._created[device] = datetime.now(timezone.utc).strftime(
                '%Y-%m-%dT%H:%M:%SZ')
            self._persist_locked()
            return True

    def _persist_locked(self):
        if self.devices_path is None:
            return
        try:
            self.devices_path.parent.mkdir(parents=True, exist_ok=True)
            payload = {}
            for device, digest in self.devices.items():
                if device in self._fixed:
                    continue
                entry = {'sha256': digest.hex()}
                if device in self._created:
                    entry['created'] = self._created[device]
                payload[device] = entry
            temporary = self.devices_path.with_name(self.devices_path.name + '.tmp')
            with open(temporary, 'w', encoding='utf-8') as handle:
                json.dump(payload, handle, sort_keys=True, separators=(',', ':'))
                handle.flush()
                os.fsync(handle.fileno())
            os.chmod(temporary, 0o600)
            os.replace(temporary, self.devices_path)
        except OSError:
            # The key still works in memory; the file is retried next change.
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
