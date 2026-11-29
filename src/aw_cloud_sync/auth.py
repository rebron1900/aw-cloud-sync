"""r5.0 authentication: one administrator, and read-only reader tokens.

Two independent credentials exist, and neither can become the other:

``AdminAuth``
    A single human administrator, proved by a password stored only as an
    scrypt digest (``hashlib.scrypt``, N=2^14, r=8, p=1, 32-byte key, 16-byte
    random salt). A successful login mints an opaque session token; the server
    keeps its SHA-256 digest, the browser keeps the token in an ``HttpOnly``
    cookie. The session slides: every accepted request moves its idle deadline
    ``SESSION_TTL`` (7 days) forward. Every session carries its own CSRF token,
    which a state-changing request must echo in ``X-CSRF-Token``.

    Failed logins are counted **per (account, client address)**, not globally:
    five consecutive failures from one source lock that source for ``LOCKOUT``
    (15 minutes) and leave every other source able to log in. That replaces the
    earlier global counter, which let anyone who could reach the port lock the
    administrator out by spending five wrong passwords. Each failure also keeps
    the connection open for a growing minimum delay (``FAILURE_DELAY``, doubled
    per failure, capped at ``MAX_FAILURE_DELAY``) so guessing is slow even from
    many sources. What remains: one source can still lock *itself* out for
    fifteen minutes, which is the intended cost of guessing.

    The counters live in memory and, when ``lockout_path`` is set, are mirrored
    to a small ``0600`` JSON file that the server re-reads when its mtime
    changes. That mirror exists so an operator can clear a lock with the
    ``unlock`` subcommand while the server keeps running.

``ReaderAuth``
    Machine tokens, never human ones. The rules are the r4.8 read shell's, and
    the cryptography is imported from it rather than copied: a reader is a
    64-hex SHA-256 digest of the token, optionally an exact bucket allow-list
    and optionally a history floor in AW nanoseconds. A reader token has no
    session, no CSRF token and no write right. :mod:`aw_cloud_sync.read_proxy`
    stays the only gate for the forwarding path; this module is the gate for
    the local read API, and both derive the same scope from the same digest.

Nothing here logs a token, a cookie value, a password or a digest: audit lines
name the account or reader, never the secret.
"""
from __future__ import annotations

import base64
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import json
import logging
import os
import secrets
import threading
import time
from typing import Mapping

from .read_proxy import _IDENTIFIER, _digest

LOG = logging.getLogger("aw_cloud_sync.auth")

#: Cookie carrying the session token. No ``Domain``, so it stays on this host.
SESSION_COOKIE = "awcs_session"
#: Header a state-changing request must echo the session's CSRF token in.
CSRF_HEADER = "X-CSRF-Token"

SESSION_TTL = 7 * 24 * 3600
MAX_FAILURES = 5
LOCKOUT = 15 * 60
MIN_PASSWORD = 8
MAX_PASSWORD = 1024
#: Bounded so an unused browser cannot grow the process forever.
MAX_SESSIONS = 64

#: Minimum time a failed login is held open, and its doubling cap. This is a
#: floor per attempt, not a queue: the thread sleeps and the next request gets
#: its own thread.
FAILURE_DELAY = 0.2
MAX_FAILURE_DELAY = 1.0
#: Per-source counters are bounded: a spoofed address cannot grow the file.
MAX_SOURCES = 4096
#: Format of the lockout mirror an operator may inspect with ``unlock``.
LOCKOUT_VERSION = 1
#: Format of the session mirror that survives a restart.
SESSION_VERSION = 1
#: How often a slid session is written back; a restart loses at most this much.
SESSION_SAVE_INTERVAL = 30.0

SCRYPT_N = 2**14
SCRYPT_R = 8
SCRYPT_P = 1
SCRYPT_DKLEN = 32
SALT_BYTES = 16
#: ``scrypt`` needs ``128 * N * r`` bytes; that is 16 MiB here, and asking for
#: it explicitly keeps a future default from turning login into an error.
SCRYPT_MAXMEM = 128 * SCRYPT_N * SCRYPT_R * 2

_PREFIX = "scrypt"
#: Verified against when no usable digest exists, so a malformed row costs the
#: same time as a wrong password instead of answering "no such user" instantly.
_DUMMY = f"{_PREFIX}${SCRYPT_N}${SCRYPT_R}${SCRYPT_P}$" + base64.b64encode(
    bytes(SALT_BYTES)).decode() + "$" + base64.b64encode(bytes(SCRYPT_DKLEN)).decode()


class AuthConfigError(ValueError):
    """A credential or session setting cannot be used as configured."""


def hash_password(password, *, salt: bytes | None = None) -> str:
    """The stored form of one password, salted on every call."""
    if not isinstance(password, str):
        raise AuthConfigError("password must be text")
    if not MIN_PASSWORD <= len(password) <= MAX_PASSWORD:
        raise AuthConfigError(
            f"password must be {MIN_PASSWORD}..{MAX_PASSWORD} characters")
    salt = secrets.token_bytes(SALT_BYTES) if salt is None else salt
    if not isinstance(salt, (bytes, bytearray)) or len(salt) != SALT_BYTES:
        raise AuthConfigError("salt must be 16 bytes")
    key = hashlib.scrypt(password.encode("utf-8"), salt=bytes(salt),
                         n=SCRYPT_N, r=SCRYPT_R, p=SCRYPT_P,
                         dklen=SCRYPT_DKLEN, maxmem=SCRYPT_MAXMEM)
    return "$".join((
        _PREFIX, str(SCRYPT_N), str(SCRYPT_R), str(SCRYPT_P),
        base64.b64encode(bytes(salt)).decode("ascii"),
        base64.b64encode(key).decode("ascii")))


def _parse(stored: str):
    """``(n, r, p, salt, key)`` or ``None`` when the digest is not usable."""
    if not isinstance(stored, str) or len(stored) > 512:
        return None
    parts = stored.split("$")
    if len(parts) != 6 or parts[0] != _PREFIX:
        return None
    try:
        n, r, p = int(parts[1]), int(parts[2]), int(parts[3])
        salt = base64.b64decode(parts[4], validate=True)
        key = base64.b64decode(parts[5], validate=True)
    except (ValueError, TypeError):
        return None
    # Parameters are read from the stored string so an operator can raise the
    # cost later, but only within a range that a login can still complete:
    # an attacker who can edit the file already owns the process.
    if not 2**12 <= n <= 2**18 or not 1 <= r <= 16 or not 1 <= p <= 4:
        return None
    if n & (n - 1) or len(salt) < 8 or not 16 <= len(key) <= 64:
        return None
    return n, r, p, salt, key


def verify_password(stored, password) -> bool:
    """Check one password against a stored digest, in constant time per byte.

    A missing, truncated or hand-edited digest verifies nothing and still pays
    a full scrypt round, so "no administrator configured" is not faster than a
    wrong password.
    """
    parsed = _parse(stored)
    usable = parsed is not None
    text = password if isinstance(password, str) else ""
    if len(text) > MAX_PASSWORD:
        text = text[:MAX_PASSWORD]
    if not usable:
        parsed = _parse(_DUMMY)
        text = text or "\x00"
    n, r, p, salt, key = parsed
    try:
        actual = hashlib.scrypt(text.encode("utf-8"), salt=salt, n=n, r=r, p=p,
                                dklen=len(key), maxmem=128 * n * r * 2)
    except (ValueError, MemoryError):
        return False
    return usable and hmac.compare_digest(actual, key)


def cookie_header(token: str, *, ttl: int = SESSION_TTL, secure: bool = False) -> str:
    """The ``Set-Cookie`` value for one session token."""
    if not isinstance(token, str) or not token or any(c in token for c in ';"\\ \r\n'):
        raise AuthConfigError("invalid session token")
    parts = [f"{SESSION_COOKIE}={token}", "Path=/", "HttpOnly",
             "SameSite=Lax", f"Max-Age={int(ttl)}"]
    if secure:
        parts.append("Secure")
    return "; ".join(parts)


def expired_cookie() -> str:
    return f"{SESSION_COOKIE}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0"


def parse_cookies(raw) -> dict[str, str]:
    """Strict ``k=v; k=v`` parsing; the first occurrence of a name wins."""
    out: dict[str, str] = {}
    if not isinstance(raw, str) or len(raw) > 8192:
        return out
    for part in raw.split(";"):
        name, sep, value = part.strip().partition("=")
        if not sep or not name or name in out:
            continue
        if len(value) > 512:
            continue
        out[name] = value
    return out


def _digest_token(token: str) -> bytes:
    return hashlib.sha256(token.encode("utf-8")).digest()


@dataclass(frozen=True)
class Session:
    """One live session as the server sees it. The raw token is not kept."""

    name: str
    csrf: str
    created: float
    seen: float

    def expires_in(self, ttl: int, now: float) -> int:
        return max(0, int(ttl - (now - self.seen)))


@dataclass(frozen=True)
class LoginResult:
    ok: bool
    #: ``"ok"``, ``"invalid"``, ``"locked"`` or ``"bad request"``.
    reason: str
    token: str | None = None
    csrf: str | None = None
    retry_after: int | None = None
    locked_until: float | None = None
    #: Seconds this attempt was deliberately held open, for the audit line.
    delay: float = 0.0


class LockoutFile:
    """The ``0600`` JSON mirror of the per-source failure counters.

    Shape::

        {"version": 1, "rev": 3, "updated": <unix>, "sources": {
            "<account>\u001f<client>": {"failures": 2, "locked_until": <unix>,
                                      "last": <unix>}}}

    ``rev`` is what the server compares: an operator's ``unlock`` bumps it, and
    the next login reloads. Comparing a number is deliberate -- an mtime can
    collide when two writes land in the same filesystem tick, and a missed
    reload would leave a lock the operator believes they cleared.

    The server never reads this file for correctness -- its memory is the
    authority for the process -- only to notice that an operator cleared a lock
    with ``unlock``. A missing, unreadable or corrupt file is therefore not an
    error at login time: it is treated as "no operator action".
    """

    def __init__(self, path: str):
        if not isinstance(path, str) or not path:
            raise AuthConfigError("lockout_path must be a non-empty string")
        self.path = path

    @staticmethod
    def key(account: str, client: str) -> str:
        return f"{account}\u001f{client}"

    def load(self) -> tuple[dict[str, dict], int]:
        """``(sources, rev)``; ``({}, 0)`` for anything unusable."""
        try:
            with open(self.path, "r", encoding="utf-8") as handle:
                document = json.load(handle)
        except (OSError, ValueError):
            return {}, 0
        if not isinstance(document, dict) or document.get("version") != LOCKOUT_VERSION:
            return {}, 0
        sources = document.get("sources")
        if not isinstance(sources, dict):
            return {}, 0
        rev = document.get("rev")
        rev = rev if type(rev) is int and 0 <= rev < 2**62 else 0
        clean: dict[str, dict] = {}
        for key, value in sources.items():
            if not isinstance(key, str) or len(key) > 300 or not isinstance(value, dict):
                continue
            failures = value.get("failures")
            locked = value.get("locked_until")
            last = value.get("last")
            if type(failures) is not int or not 0 <= failures <= 10_000:
                continue
            if type(locked) not in (int, float) or type(last) not in (int, float):
                continue
            clean[key] = {"failures": failures, "locked_until": float(locked),
                          "last": float(last)}
        return clean, rev

    def save(self, sources: Mapping, rev: int) -> None:
        payload = json.dumps({"version": LOCKOUT_VERSION, "rev": int(rev),
                              "updated": int(time.time()), "sources": sources},
                             ensure_ascii=True, sort_keys=True).encode("utf-8")
        temporary = f"{self.path}.tmp"
        try:
            descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(descriptor, "wb") as handle:
                handle.write(payload)
            os.replace(temporary, self.path)
        except OSError as exc:
            LOG.warning("cannot write lockout state %s: %s", self.path, exc.strerror)

    def stamp(self) -> tuple[int, int] | None:
        try:
            info = os.stat(self.path)
        except OSError:
            return None
        return (info.st_mtime_ns, info.st_size)


def unlock_file(path: str, *, client: str | None = None) -> int:
    """Clear counters in the mirror; returns how many entries were removed.

    ``client=None`` clears every source (the operator's "unlock everything"),
    otherwise only that client address. A running server notices the bumped
    ``rev`` and reloads before the next login attempt.
    """
    store = LockoutFile(path)
    sources, rev = store.load()
    if client is None:
        removed = len(sources)
        kept: dict[str, dict] = {}
    else:
        kept = {key: value for key, value in sources.items()
                if not key.endswith("\u001f" + client)}
        removed = len(sources) - len(kept)
    if removed or store.stamp() is not None:
        store.save(kept, rev + 1)
    return removed


class SessionFile:
    """The ``0600`` JSON mirror of live admin sessions.

    Sessions used to live only in memory, so restarting the service signed the
    administrator out even though the browser still held a valid cookie for the
    full ``session_ttl``. This mirror keeps the same table on disk so a restart
    resumes those sessions. It stores the SHA-256 digest of each token, never
    the token itself, so the file cannot be replayed as a cookie.

    Shape::

        {"version": 1, "updated": <unix>, "sessions": {
            "<sha256 hex>": {"name": str, "csrf": str,
                             "created": <unix>, "seen": <unix>}}}
    """

    def __init__(self, path: str):
        if not isinstance(path, str) or not path:
            raise AuthConfigError("sessions_path must be a non-empty string")
        self.path = path

    def load(self, *, now: float, ttl: int) -> dict[bytes, tuple[str, str, float, float]]:
        """Live sessions from the mirror; ``{}`` for anything unusable."""
        try:
            with open(self.path, "r", encoding="utf-8") as handle:
                document = json.load(handle)
        except (OSError, ValueError):
            return {}
        if not isinstance(document, dict) or document.get("version") != SESSION_VERSION:
            return {}
        rows = document.get("sessions")
        if not isinstance(rows, dict):
            return {}
        clean: dict[bytes, tuple[str, str, float, float]] = {}
        for key, value in rows.items():
            if not isinstance(key, str) or len(key) != 64 or not isinstance(value, dict):
                continue
            try:
                digest = bytes.fromhex(key)
            except ValueError:
                continue
            name, csrf = value.get("name"), value.get("csrf")
            created, seen = value.get("created"), value.get("seen")
            if not isinstance(name, str) or not 1 <= len(name) <= 64:
                continue
            if not isinstance(csrf, str) or not 8 <= len(csrf) <= 128:
                continue
            if type(created) not in (int, float) or type(seen) not in (int, float):
                continue
            if now - float(seen) > ttl:
                continue
            clean[digest] = (name, csrf, float(created), float(seen))
        if len(clean) > MAX_SESSIONS:
            keep = sorted(clean, key=lambda item: clean[item][3],
                          reverse=True)[:MAX_SESSIONS]
            clean = {item: clean[item] for item in keep}
        return clean

    def save(self, sessions: Mapping) -> None:
        rows = {key.hex(): {"name": value[0], "csrf": value[1],
                            "created": value[2], "seen": value[3]}
                for key, value in sessions.items()}
        payload = json.dumps({"version": SESSION_VERSION, "updated": int(time.time()),
                              "sessions": rows}, ensure_ascii=True,
                             sort_keys=True).encode("utf-8")
        temporary = f"{self.path}.tmp"
        try:
            descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(descriptor, "wb") as handle:
                handle.write(payload)
            os.replace(temporary, self.path)
        except OSError as exc:
            LOG.warning("cannot write sessions %s: %s", self.path, exc.strerror)


class AdminAuth:
    """The single administrator account, its sessions and its lockout.

    ``clock`` is injectable so the 7-day slide and the 15-minute lock can be
    tested without sleeping; ``sleep`` is injectable for the same reason, so a
    test can assert the failure delay without paying it.
    """

    def __init__(self, password_hash: str, *, username: str = "admin",
                 session_ttl: int = SESSION_TTL, max_failures: int = MAX_FAILURES,
                 lockout: int = LOCKOUT, clock=time.time, sleep=time.sleep,
                 failure_delay: float = FAILURE_DELAY,
                 max_failure_delay: float = MAX_FAILURE_DELAY,
                 lockout_path: str | None = None,
                 sessions_path: str | None = None):
        if _parse(password_hash) is None:
            raise AuthConfigError("password_hash is not an scrypt digest")
        if not isinstance(username, str) or not 1 <= len(username) <= 64:
            raise AuthConfigError("invalid username")
        if type(session_ttl) is not int or session_ttl < 60:
            raise AuthConfigError("session_ttl must be at least 60 seconds")
        if type(max_failures) is not int or max_failures < 1:
            raise AuthConfigError("max_failures must be positive")
        if type(lockout) is not int or lockout < 1:
            raise AuthConfigError("lockout must be positive")
        if not isinstance(failure_delay, (int, float)) or failure_delay < 0:
            raise AuthConfigError("failure_delay must be non-negative")
        if not callable(sleep) or not callable(clock):
            raise AuthConfigError("clock and sleep must be callable")
        self.username = username
        self._hash = password_hash
        self.session_ttl = session_ttl
        self.max_failures = max_failures
        self.lockout = lockout
        self._clock = clock
        self._sleep = sleep
        self.failure_delay = float(failure_delay)
        self.max_failure_delay = float(max(max_failure_delay, failure_delay))
        self._lock = threading.Lock()
        self._sessions: dict[bytes, tuple[str, str, float, float]] = {}
        #: ``"<account>\u001f<client>" -> {failures, locked_until, last}``.
        self._sources: dict[str, dict] = {}
        self._state = LockoutFile(lockout_path) if lockout_path else None
        if self._state is not None:
            self._sources, self._rev = self._state.load()
        else:
            self._sources, self._rev = {}, 0
        self._logins = 0
        self._rejected = 0
        #: A restart resumes the sessions the cookie still names.
        self._session_file = SessionFile(sessions_path) if sessions_path else None
        self._last_session_save = 0.0
        if self._session_file is not None:
            self._sessions = self._session_file.load(now=self._clock(),
                                                     ttl=self.session_ttl)

    # -- lockout -----------------------------------------------------------
    def _source_key(self, client: str | None) -> str:
        return LockoutFile.key(self.username, client or "unknown")

    def _reload(self) -> None:
        """Re-read the mirror when an operator changed it (``unlock``)."""
        if self._state is None:
            return
        sources, rev = self._state.load()
        if rev == self._rev:
            return
        self._sources = sources
        self._rev = rev
        LOG.info("lockout state reloaded from %s (rev %d)", self._state.path, rev)

    def _persist(self) -> None:
        if self._state is None:
            return
        self._rev += 1
        self._state.save(self._sources, self._rev)

    def _entry(self, key: str, now: float) -> dict:
        entry = self._sources.get(key)
        if entry is None:
            # Bounded: a spoofed source cannot enlarge the file for ever.
            if len(self._sources) >= MAX_SOURCES:
                oldest = min(self._sources, key=lambda item: self._sources[item]["last"])
                del self._sources[oldest]
            entry = self._sources[key] = {"failures": 0, "locked_until": 0.0, "last": now}
        return entry

    def lock_state(self, now: float | None = None, *, client: str | None = None) -> dict:
        """Lockout as one source sees it, or the strictest lock across sources."""
        now = self._clock() if now is None else now
        with self._lock:
            self._reload()
            if client is not None:
                entry = self._sources.get(self._source_key(client), {})
                remaining = max(0.0, float(entry.get("locked_until", 0.0)) - now)
                return {"locked": remaining > 0,
                        "retry_after": int(remaining + 0.999),
                        "failures": int(entry.get("failures", 0)),
                        "sources": 1 if entry else 0}
            remaining = max([0.0] + [max(0.0, float(entry["locked_until"]) - now)
                                     for entry in self._sources.values()])
            failures = max([0] + [int(entry["failures"]) for entry in self._sources.values()])
            return {"locked": remaining > 0,
                    "retry_after": int(remaining + 0.999),
                    "failures": failures,
                    "sources": len(self._sources)}

    def unlock(self, *, client: str | None = None) -> int:
        """Clear one source's counter and lock, or every source's."""
        with self._lock:
            self._reload()
            if client is None:
                removed = len(self._sources)
                self._sources = {}
            else:
                key = self._source_key(client)
                removed = 1 if self._sources.pop(key, None) is not None else 0
            if removed:
                self._persist()
            return removed

    def _delay_for(self, failures: int) -> float:
        if self.failure_delay <= 0:
            return 0.0
        return min(self.max_failure_delay,
                   self.failure_delay * (2 ** max(0, failures - 1)))

    # -- login -------------------------------------------------------------
    def login(self, password, *, username: str | None = None,
              now: float | None = None, client: str | None = None) -> LoginResult:
        """Check a username/password pair and mint a session on success.

        A failure is counted against ``(account, client)``. A username that does
        not match counts too: with a single account, rotating the name must not
        reset the counter for that source. ``client`` defaults to ``"unknown"``
        so a caller that cannot see the peer address still has one shared
        bucket rather than none.
        """
        now = self._clock() if now is None else now
        key = self._source_key(client)
        if not isinstance(password, str) or not password or len(password) > MAX_PASSWORD:
            with self._lock:
                self._rejected += 1
            return LoginResult(False, "bad request")

        with self._lock:
            self._reload()
            entry = self._entry(key, now)
            remaining = float(entry["locked_until"]) - now
            if remaining > 0:
                self._rejected += 1
                return LoginResult(False, "locked", retry_after=int(remaining + 0.999),
                                   locked_until=float(entry["locked_until"]))

        name_ok = username in (None, "") or (
            isinstance(username, str) and hmac.compare_digest(username, self.username))
        password_ok = verify_password(self._hash, password)

        with self._lock:
            if not (name_ok and password_ok):
                entry = self._entry(key, now)
                entry["failures"] = int(entry["failures"]) + 1
                entry["last"] = now
                self._rejected += 1
                delay = self._delay_for(entry["failures"])
                locked = False
                if entry["failures"] >= self.max_failures:
                    entry["failures"] = 0
                    entry["locked_until"] = now + self.lockout
                    locked = True
                    LOG.warning("login lockout for %ss on source %s after %d failures",
                                self.lockout, client or "unknown", self.max_failures)
                self._persist()
                result = (LoginResult(False, "locked", retry_after=self.lockout,
                                      locked_until=now + self.lockout, delay=delay)
                          if locked else LoginResult(False, "invalid", delay=delay))
            else:
                entry = self._entry(key, now)
                entry["failures"] = 0
                entry["locked_until"] = 0.0
                entry["last"] = now
                self._logins += 1
                token = secrets.token_urlsafe(32)
                csrf = secrets.token_urlsafe(24)
                self._remember(token, csrf, now)
                self._persist()
                return LoginResult(True, "ok", token=token, csrf=csrf)

        # The delay is applied outside the lock: it must hold this connection
        # open without stalling any other login or session check.
        if result.delay > 0:
            self._sleep(result.delay)
        return result

    def _remember(self, token: str, csrf: str, now: float) -> None:
        """Insert a session, pruning expired ones and the oldest over the cap."""
        digest = _digest_token(token)
        for key in [key for key, value in self._sessions.items()
                    if now - value[3] > self.session_ttl]:
            del self._sessions[key]
        while len(self._sessions) >= MAX_SESSIONS:
            oldest = min(self._sessions, key=lambda key: self._sessions[key][3])
            del self._sessions[oldest]
        self._sessions[digest] = (self.username, csrf, now, now)
        self._save_sessions(now, force=True)

    def _save_sessions(self, now: float, *, force: bool = False) -> None:
        """Write the table back; always called with the lock held."""
        if self._session_file is None:
            return
        if not force and now - self._last_session_save < SESSION_SAVE_INTERVAL:
            return
        self._last_session_save = now
        self._session_file.save(self._sessions)

    # -- session use -------------------------------------------------------
    def session(self, token, *, now: float | None = None) -> Session | None:
        """Validate a token and slide its idle deadline; ``None`` when stale."""
        if not isinstance(token, str) or not token or len(token) > 512:
            return None
        now = self._clock() if now is None else now
        digest = _digest_token(token)
        with self._lock:
            record = self._sessions.get(digest)
            if record is None:
                return None
            name, csrf, created, seen = record
            if now - seen > self.session_ttl:
                del self._sessions[digest]
                return None
            self._sessions[digest] = (name, csrf, created, now)
            self._save_sessions(now)
            return Session(name, csrf, created, now)

    def logout(self, token) -> bool:
        if not isinstance(token, str) or not token:
            return False
        with self._lock:
            removed = self._sessions.pop(_digest_token(token), None) is not None
            if removed:
                self._save_sessions(self._clock(), force=True)
            return removed

    def check_csrf(self, token, provided) -> bool:
        """Echo check for a state-changing request.

        Compared against the session's own CSRF token, never against a token
        read from the request's query string: a header cannot be set by a
        cross-site form.
        """
        if not isinstance(provided, str) or not 16 <= len(provided) <= 512:
            return False
        session = self.session(token)
        if session is None:
            return False
        return hmac.compare_digest(provided, session.csrf)

    def snapshot(self) -> dict:
        now = self._clock()
        with self._lock:
            live = sum(1 for value in self._sessions.values()
                       if now - value[3] <= self.session_ttl)
            locked = sum(1 for entry in self._sources.values()
                         if float(entry["locked_until"]) > now)
            return {"user": self.username, "sessions": live,
                    "sources": len(self._sources), "locked_sources": locked,
                    "logins": self._logins, "rejected": self._rejected,
                    "lockout_state": self._state.path if self._state else None}


@dataclass(frozen=True)
class ReaderScope:
    """What one authenticated caller may read.

    ``human`` is true only for an administrator session: a reader token is a
    machine credential and never gains a write, a query or a settings right.
    """

    name: str
    buckets: frozenset[str] | None = None
    since_ns: int | None = None
    human: bool = False
    csrf: str | None = field(default=None, compare=False, repr=False)

    def allows(self, bucket: str) -> bool:
        return self.buckets is None or bucket in self.buckets

    @property
    def global_scope(self) -> bool:
        return self.buckets is None


class ReaderAuth:
    """Reader tokens, under exactly the r4.8 rules.

    ``readers`` maps a name to a 64-hex digest, or to
    ``{"token_sha256": ..., "buckets": [...], "since_ns": ...}``. Digests are
    parsed by :func:`aw_cloud_sync.read_proxy._digest`, the same function the
    read shell uses, so a digest accepted here is accepted there and a typo is
    refused by both.
    """

    def __init__(self, readers: Mapping | None = None):
        if readers is None:
            readers = {}
        if not isinstance(readers, Mapping):
            raise AuthConfigError("readers must be a mapping")
        parsed: dict[str, ReaderScope] = {}
        seen: dict[bytes, str] = {}
        for name, spec in readers.items():
            if not isinstance(name, str) or not _IDENTIFIER.fullmatch(name):
                raise AuthConfigError("invalid reader name")
            if isinstance(spec, str):
                spec = {"token_sha256": spec}
            if not isinstance(spec, Mapping):
                raise AuthConfigError(f"invalid reader {name!r}")
            unknown = set(spec) - {"token_sha256", "buckets", "since_ns"}
            if unknown:
                raise AuthConfigError(f"unknown reader keys for {name!r}: {sorted(unknown)}")
            try:
                digest = _digest(spec.get("token_sha256"), "reader")
            except ValueError as exc:
                raise AuthConfigError(f"reader {name!r}: {exc}") from None
            if digest in seen:
                raise AuthConfigError(
                    f"reader {name!r} shares a digest with {seen[digest]!r}")
            seen[digest] = name
            buckets = spec.get("buckets")
            if buckets is not None:
                if not isinstance(buckets, (list, tuple, set, frozenset)) or not buckets:
                    raise AuthConfigError(f"reader {name!r} buckets must be a non-empty list")
                for bucket in buckets:
                    if not isinstance(bucket, str) or not _IDENTIFIER.fullmatch(bucket):
                        raise AuthConfigError(f"reader {name!r} has an invalid bucket")
                buckets = frozenset(buckets)
            since = spec.get("since_ns")
            if since is not None and (type(since) is not int or since < 0):
                raise AuthConfigError(
                    f"reader {name!r} since_ns must be a non-negative integer")
            parsed[name] = ReaderScope(name, buckets, since)
        self._scopes = tuple(parsed.values())
        self._spec = {scope.name: {
            "token_sha256": next(d.hex() for d, n in seen.items() if n == scope.name),
            "buckets": sorted(scope.buckets) if scope.buckets is not None else None,
            "since_ns": scope.since_ns} for scope in self._scopes}

    @property
    def enabled(self) -> bool:
        return bool(self._scopes)

    def scopes(self) -> tuple[ReaderScope, ...]:
        return self._scopes

    def spec(self) -> dict:
        """The mapping the r4.8 :class:`ReadProxy` takes, for the same readers."""
        return {name: {key: value for key, value in spec.items() if value is not None}
                for name, spec in self._spec.items()}

    def authenticate(self, token) -> ReaderScope | None:
        """Match a bearer token; every reader is compared, matched or not."""
        if not isinstance(token, str) or not token or len(token) > 512:
            return None
        if any(char.isspace() for char in token):
            return None
        digest = _digest_token(token)
        matched: ReaderScope | None = None
        for scope in self._scopes:
            expected = bytes.fromhex(self._spec[scope.name]["token_sha256"])
            if hmac.compare_digest(digest, expected) and matched is None:
                matched = scope
        return matched


def bearer_token(raw) -> str | None:
    """One ``Bearer <token>`` value from an ``Authorization`` line, or ``None``.

    The scheme is case-insensitive and exactly one space separates it from the
    token, matching the r4.8 read shell.
    """
    if not isinstance(raw, str) or not 1 <= len(raw) <= 520:
        return None
    parts = raw.split(" ")
    if len(parts) != 2 or parts[0].lower() != "bearer":
        return None
    return parts[1] or None


def iso_from_ns(ns: int) -> str:
    """AW-style RFC 3339 instant for one nanosecond stamp."""
    seconds, remainder = divmod(int(ns), 1_000_000_000)
    moment = datetime(1970, 1, 1, tzinfo=timezone.utc) + timedelta(
        seconds=seconds, microseconds=remainder // 1000)
    return moment.isoformat()
