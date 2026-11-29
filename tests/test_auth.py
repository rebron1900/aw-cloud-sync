"""r5.0 authentication: the admin password, its sessions and reader tokens.

Every clock here is injected: a 7-day slide and a 15-minute lock are asserted
without sleeping, and a session that is *nearly* stale is asserted to still
work, which is the whole point of a sliding window.
"""
import hashlib
import json
import os
import shutil
import stat
import tempfile
import unittest
from typing import Any

from aw_cloud_sync import auth as auth_module
from aw_cloud_sync.auth import (
    CSRF_HEADER, LOCKOUT, MAX_PASSWORD, MAX_SESSIONS, SESSION_COOKIE, SESSION_TTL,
    AdminAuth, AuthConfigError, LockoutFile, ReaderAuth, ReaderScope, bearer_token,
    cookie_header, expired_cookie, hash_password, iso_from_ns, parse_cookies,
    unlock_file, verify_password,
)
from aw_cloud_sync.read_proxy import ReadProxy

PASSWORD = "correct horse battery staple"
OTHER = "another password entirely"


class Clock:
    """A wall clock a test can move."""

    def __init__(self, now: float = 1_700_000_000.0):
        self.now = now

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


def admin(clock=None, **kwargs) -> AdminAuth:
    """An account whose clock and failure delay a test controls.

    ``sleep`` defaults to a no-op: the 200 ms/400 ms/... floor is a property of
    the delay values, which :class:`DelayTests` asserts directly, not something
    every lockout test should pay.
    """
    kwargs.setdefault("sleep", lambda _seconds: None)
    return AdminAuth(hash_password(PASSWORD), clock=clock or Clock(), **kwargs)


# --------------------------------------------------------------------------
# password digests
# --------------------------------------------------------------------------


class PasswordTests(unittest.TestCase):
    def test_round_trip(self):
        stored = hash_password(PASSWORD)
        self.assertTrue(stored.startswith("scrypt$16384$8$1$"))
        self.assertTrue(verify_password(stored, PASSWORD))

    def test_wrong_password_is_refused(self):
        self.assertFalse(verify_password(hash_password(PASSWORD), OTHER))

    def test_every_hash_is_salted(self):
        first, second = hash_password(PASSWORD), hash_password(PASSWORD)
        self.assertNotEqual(first, second)
        self.assertTrue(verify_password(first, PASSWORD))
        self.assertTrue(verify_password(second, PASSWORD))

    def test_a_short_password_is_not_hashed(self):
        with self.assertRaises(AuthConfigError):
            hash_password("short")
        with self.assertRaises(AuthConfigError):
            hash_password("")

    def test_a_non_text_password_is_not_hashed(self):
        with self.assertRaises(AuthConfigError):
            hash_password(b"bytes")
        with self.assertRaises(AuthConfigError):
            hash_password(None)

    def test_a_salt_of_the_wrong_size_is_refused(self):
        with self.assertRaises(AuthConfigError):
            hash_password(PASSWORD, salt=b"short")

    def test_malformed_digests_never_verify(self):
        good = hash_password(PASSWORD)
        parts = good.split("$")
        broken = [
            "", "not-a-digest", "$".join(parts[:5]),
            "$".join(["bcrypt"] + parts[1:]),
            "$".join(parts[:1] + ["0"] + parts[2:]),
            "$".join(parts[:4] + ["!!!", parts[5]]),
            "$".join(parts[:5] + ["AAAA"]),
            good + "$extra",
            None, 42, b"scrypt",
        ]
        for stored in broken:
            with self.subTest(stored=stored):
                self.assertFalse(verify_password(stored, PASSWORD))

    def test_a_hashable_password_over_the_limit_is_refused(self):
        self.assertFalse(verify_password(hash_password(PASSWORD), "x" * (MAX_PASSWORD + 1)))

    def test_a_non_text_password_never_verifies(self):
        stored = hash_password(PASSWORD)
        self.assertFalse(verify_password(stored, None))
        self.assertFalse(verify_password(stored, b"correct horse battery staple"))


# --------------------------------------------------------------------------
# sessions
# --------------------------------------------------------------------------


class SessionTests(unittest.TestCase):
    def setUp(self):
        self.clock = Clock()
        self.auth = admin(self.clock)

    def login(self, password=PASSWORD):
        result = self.auth.login(password)
        self.assertTrue(result.ok, result.reason)
        return result

    def test_login_mints_a_token_and_a_csrf_secret(self):
        result = self.login()
        self.assertGreaterEqual(len(result.token), 32)
        self.assertGreaterEqual(len(result.csrf), 16)
        self.assertNotEqual(result.token, result.csrf)

    def test_two_logins_get_different_tokens(self):
        self.assertNotEqual(self.login().token, self.login().token)

    def test_a_token_validates_and_carries_the_csrf_secret(self):
        result = self.login()
        session = self.auth.session(result.token)
        self.assertIsNotNone(session)
        self.assertEqual(session.name, "admin")
        self.assertEqual(session.csrf, result.csrf)

    def test_an_unknown_or_malformed_token_is_refused(self):
        self.login()
        for token in ("", "x", None, 12, "a" * 600):
            with self.subTest(token=token):
                self.assertIsNone(self.auth.session(token))

    def test_the_session_slides(self):
        token = self.login().token
        self.clock.advance(SESSION_TTL - 3600)
        self.assertIsNotNone(self.auth.session(token), "still inside the idle window")
        # The use above moved the deadline: another 6 days still works.
        self.clock.advance(SESSION_TTL - 3600)
        self.assertIsNotNone(self.auth.session(token), "the window slid forward")

    def test_an_idle_session_expires_after_seven_days(self):
        token = self.login().token
        self.clock.advance(SESSION_TTL + 1)
        self.assertIsNone(self.auth.session(token))
        self.clock.advance(SESSION_TTL + 1)
        self.assertIsNone(self.auth.session(token), "an expired session stays gone")

    def test_logout_invalidates_only_its_own_session(self):
        first, second = self.login(), self.login()
        self.assertTrue(self.auth.logout(first.token))
        self.assertIsNone(self.auth.session(first.token))
        self.assertIsNotNone(self.auth.session(second.token))
        self.assertFalse(self.auth.logout(first.token), "second logout is a no-op")

    def test_the_session_count_is_bounded(self):
        for _ in range(MAX_SESSIONS + 6):
            self.login()
            self.clock.advance(1)
        self.assertLessEqual(self.auth.snapshot()["sessions"], MAX_SESSIONS)

    def test_snapshot_reports_counts_without_secrets(self):
        self.login()
        snapshot = self.auth.snapshot()
        self.assertEqual(snapshot["user"], "admin")
        self.assertEqual(snapshot["sessions"], 1)
        self.assertEqual(snapshot["logins"], 1)
        text = repr(snapshot)
        self.assertNotIn(self.auth._hash, text)


# --------------------------------------------------------------------------
# lockout
# --------------------------------------------------------------------------


class LockoutTests(unittest.TestCase):
    def setUp(self):
        self.clock = Clock()
        self.auth = admin(self.clock)

    def fail(self, times=1):
        for _ in range(times):
            result = self.auth.login(OTHER)
            self.assertFalse(result.ok)

    def test_four_failures_then_success_clears_the_counter(self):
        self.fail(4)
        self.assertTrue(self.auth.login(PASSWORD).ok)
        self.fail(4)
        self.assertFalse(self.auth.lock_state()["locked"], "the counter restarted at zero")

    def test_five_consecutive_failures_lock_for_fifteen_minutes(self):
        self.fail(5)
        state = self.auth.lock_state()
        self.assertTrue(state["locked"])
        self.assertEqual(state["retry_after"], LOCKOUT)
        self.clock.advance(1)
        self.assertEqual(self.auth.lock_state()["retry_after"], LOCKOUT - 1)

    def test_the_correct_password_is_refused_while_locked(self):
        self.fail(5)
        result = self.auth.login(PASSWORD)
        self.assertFalse(result.ok)
        self.assertEqual(result.reason, "locked")
        self.assertEqual(result.retry_after, LOCKOUT)
        self.assertIsNone(result.token)

    def test_the_lock_expires(self):
        self.fail(5)
        self.clock.advance(LOCKOUT)
        self.assertFalse(self.auth.lock_state()["locked"])
        self.assertTrue(self.auth.login(PASSWORD).ok)

    def test_after_the_lock_expires_a_full_five_failures_are_needed_again(self):
        self.fail(5)
        self.clock.advance(LOCKOUT)
        self.fail(4)
        self.assertFalse(self.auth.lock_state()["locked"])
        self.fail()
        self.assertTrue(self.auth.lock_state()["locked"])

    def test_a_wrong_username_counts_as_a_failure(self):
        for _ in range(5):
            self.assertFalse(self.auth.login(PASSWORD, username="root").ok)
        self.assertTrue(self.auth.lock_state()["locked"])

    def test_the_configured_username_is_accepted(self):
        self.assertTrue(self.auth.login(PASSWORD, username="admin").ok)

    def test_an_empty_or_absent_password_is_a_bad_request_not_a_failure(self):
        for password in ("", None, 12):
            with self.subTest(password=password):
                result = self.auth.login(password)
                self.assertFalse(result.ok)
                self.assertEqual(result.reason, "bad request")
        self.assertFalse(self.auth.lock_state()["locked"])
        self.assertEqual(self.auth.lock_state()["failures"], 0)

    def test_a_refusal_never_echoes_the_password(self):
        result = self.auth.login(OTHER)
        self.assertNotIn(OTHER, repr(result))


# --------------------------------------------------------------------------
# per-source lockout
# --------------------------------------------------------------------------


class PerSourceLockoutTests(unittest.TestCase):
    """One source locking itself out must not lock anybody else out."""

    def setUp(self):
        self.clock = Clock()
        self.auth = admin(self.clock)

    def fail(self, client, times=1, password=OTHER):
        for _ in range(times):
            self.assertFalse(self.auth.login(password, client=client).ok)

    def test_a_locked_source_does_not_lock_another(self):
        self.fail("10.0.0.1", 5)
        self.assertTrue(self.auth.lock_state(client="10.0.0.1")["locked"])
        self.assertFalse(self.auth.lock_state(client="10.0.0.2")["locked"])
        self.assertTrue(self.auth.login(PASSWORD, client="10.0.0.2").ok)

    def test_failures_from_two_sources_do_not_add_up(self):
        self.fail("10.0.0.1", 3)
        self.fail("10.0.0.2", 3)
        self.assertFalse(self.auth.lock_state(client="10.0.0.1")["locked"])
        self.assertFalse(self.auth.lock_state(client="10.0.0.2")["locked"])
        self.assertEqual(self.auth.lock_state(client="10.0.0.1")["failures"], 3)

    def test_a_failure_counts_against_the_source_that_made_it(self):
        self.fail("10.0.0.1", 2)
        self.fail("10.0.0.2", 1)
        self.assertEqual(self.auth.lock_state(client="10.0.0.1")["failures"], 2)
        self.assertEqual(self.auth.lock_state(client="10.0.0.2")["failures"], 1)

    def test_a_success_clears_only_its_own_source(self):
        self.fail("10.0.0.1", 4)
        self.fail("10.0.0.2", 2)
        self.assertTrue(self.auth.login(PASSWORD, client="10.0.0.1").ok)
        self.assertEqual(self.auth.lock_state(client="10.0.0.1")["failures"], 0)
        self.assertEqual(self.auth.lock_state(client="10.0.0.2")["failures"], 2)

    def test_an_unknown_source_is_one_bucket_not_no_bucket(self):
        self.fail(None, 5)
        self.assertTrue(self.auth.lock_state()["locked"])
        # A caller whose address the server cannot see shares the "unknown"
        # bucket, but a real address is still free.
        self.assertTrue(self.auth.login(PASSWORD, client="10.0.0.9").ok)

    def test_rotating_the_username_does_not_reset_the_counter(self):
        for index in range(5):
            self.assertFalse(self.auth.login(PASSWORD, username=f"root{index}",
                                             client="10.0.0.3").ok)
        self.assertTrue(self.auth.lock_state(client="10.0.0.3")["locked"])

    def test_the_lock_expires_per_source(self):
        self.fail("10.0.0.1", 5)
        self.fail("10.0.0.2", 5)
        self.clock.advance(LOCKOUT)
        self.assertFalse(self.auth.lock_state(client="10.0.0.1")["locked"])
        self.assertTrue(self.auth.login(PASSWORD, client="10.0.0.1").ok)

    def test_the_number_of_sources_is_bounded(self):
        for index in range(6):
            self.fail(f"10.0.0.{index}", 1)
        self.assertEqual(self.auth.lock_state()["sources"], 6)
        self.assertLessEqual(self.auth.snapshot()["sources"], auth_module.MAX_SOURCES)


# --------------------------------------------------------------------------
# failure delay
# --------------------------------------------------------------------------


class DelayTests(unittest.TestCase):
    """The floor grows 200 ms -> 400 -> 800 -> 1 s and resets on success."""

    def setUp(self):
        self.clock = Clock()
        self.delays: list[float] = []
        self.auth = AdminAuth(hash_password(PASSWORD), clock=self.clock,
                              sleep=self.delays.append)

    def fail(self, client="10.0.0.1"):
        return self.auth.login(OTHER, client=client)

    def test_the_floor_doubles_from_two_hundred_milliseconds_to_one_second(self):
        observed = [self.fail().delay for _ in range(4)]
        self.assertEqual(observed, [0.2, 0.4, 0.8, 1.0])
        self.assertEqual(self.delays, [0.2, 0.4, 0.8, 1.0])

    def test_the_cap_holds_on_the_locking_failure(self):
        for _ in range(3):
            self.fail()
        fifth = [self.fail().delay, self.fail().delay]
        self.assertEqual(fifth, [1.0, 1.0])
        self.assertEqual(self.fail().reason, "locked")

    def test_a_locked_attempt_does_not_sleep_again(self):
        for _ in range(5):
            self.fail()
        slept = len(self.delays)
        self.assertEqual(self.fail().reason, "locked")
        self.assertEqual(len(self.delays), slept, "a locked source is not held open")

    def test_a_success_pays_nothing_and_resets_the_floor(self):
        self.fail()
        self.fail()
        self.assertEqual(self.auth.login(PASSWORD, client="10.0.0.1").delay, 0.0)
        self.assertEqual(len(self.delays), 2)
        self.assertEqual(self.fail().delay, 0.2)

    def test_a_bad_request_pays_nothing(self):
        result = self.auth.login("", client="10.0.0.1")
        self.assertEqual((result.reason, result.delay), ("bad request", 0.0))
        self.assertEqual(self.delays, [])

    def test_the_floor_is_configurable_and_can_be_off(self):
        quiet = AdminAuth(hash_password(PASSWORD), clock=Clock(), sleep=self.delays.append,
                          failure_delay=0)
        self.assertEqual(quiet.login(OTHER).delay, 0.0)
        self.assertEqual(self.delays, [])


# --------------------------------------------------------------------------
# unlock
# --------------------------------------------------------------------------


class UnlockTests(unittest.TestCase):
    def setUp(self):
        self.clock = Clock()
        self.auth = admin(self.clock)

    def lock(self, client):
        for _ in range(5):
            self.auth.login(OTHER, client=client)

    def test_unlocking_one_source_leaves_the_others(self):
        self.lock("10.0.0.1")
        self.lock("10.0.0.2")
        self.assertEqual(self.auth.unlock(client="10.0.0.1"), 1)
        self.assertFalse(self.auth.lock_state(client="10.0.0.1")["locked"])
        self.assertTrue(self.auth.lock_state(client="10.0.0.2")["locked"])
        self.assertTrue(self.auth.login(PASSWORD, client="10.0.0.1").ok)

    def test_unlocking_everything_returns_the_count(self):
        self.lock("10.0.0.1")
        self.lock("10.0.0.2")
        self.assertEqual(self.auth.unlock(), 2)
        self.assertEqual(self.auth.lock_state()["sources"], 0)
        self.assertTrue(self.auth.login(PASSWORD, client="10.0.0.1").ok)

    def test_unlocking_something_that_is_not_locked_is_a_no_op(self):
        self.assertEqual(self.auth.unlock(client="10.9.9.9"), 0)
        self.assertEqual(self.auth.unlock(), 0)

    def test_unlock_also_clears_a_partial_counter(self):
        for _ in range(3):
            self.auth.login(OTHER, client="10.0.0.1")
        self.assertEqual(self.auth.unlock(client="10.0.0.1"), 1)
        self.assertEqual(self.auth.lock_state(client="10.0.0.1")["failures"], 0)


# --------------------------------------------------------------------------
# the lockout mirror an operator can edit
# --------------------------------------------------------------------------


class LockoutFileTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.mkdtemp(prefix="awcs-lockout-")
        self.addCleanup(shutil.rmtree, self.directory, True)
        self.path = os.path.join(self.directory, "lockout.json")
        self.clock = Clock()

    def account(self, **kwargs):
        return AdminAuth(hash_password(PASSWORD), clock=self.clock,
                         sleep=lambda _s: None, lockout_path=self.path, **kwargs)

    def lock(self, auth, client="10.0.0.1"):
        for _ in range(5):
            auth.login(OTHER, client=client)

    def test_the_mirror_is_private_and_round_trips(self):
        auth = self.account()
        self.lock(auth)
        mode = stat.S_IMODE(os.stat(self.path).st_mode)
        self.assertEqual(mode, 0o600)
        sources, rev = LockoutFile(self.path).load()
        self.assertEqual(list(sources), [LockoutFile.key("admin", "10.0.0.1")])
        self.assertGreaterEqual(rev, 1)

    def test_a_restarted_server_keeps_the_counters(self):
        first = self.account()
        for _ in range(3):
            first.login(OTHER, client="10.0.0.1")
        second = self.account()
        self.assertEqual(second.lock_state(client="10.0.0.1")["failures"], 3)

    def test_an_operator_unlock_reaches_a_running_server(self):
        auth = self.account()
        self.lock(auth)
        self.assertTrue(auth.lock_state(client="10.0.0.1")["locked"])
        self.assertEqual(unlock_file(self.path, client="10.0.0.1"), 1)
        # The next login attempt reloads before it decides anything.
        self.assertTrue(auth.login(PASSWORD, client="10.0.0.1").ok)

    def test_unlock_file_clears_every_source_by_default(self):
        auth = self.account()
        self.lock(auth, "10.0.0.1")
        self.lock(auth, "10.0.0.2")
        self.assertEqual(unlock_file(self.path), 2)
        self.assertEqual(LockoutFile(self.path).load()[0], {})

    def test_a_corrupt_or_foreign_file_does_not_block_login(self):
        with open(self.path, "w", encoding="utf-8") as handle:
            handle.write("not json")
        auth = self.account()
        self.assertTrue(auth.login(PASSWORD, client="10.0.0.1").ok)
        self.assertEqual(auth.lock_state()["sources"], 1)
        with open(self.path, "w", encoding="utf-8") as handle:
            json.dump({"version": 99, "sources": {"x": {}}}, handle)
        self.assertTrue(self.account().login(PASSWORD, client="10.0.0.1").ok)

    def test_an_unwritable_location_does_not_block_login(self):
        auth = AdminAuth(hash_password(PASSWORD), clock=self.clock,
                         sleep=lambda _s: None,
                         lockout_path=os.path.join(self.directory, "missing", "x.json"))
        self.assertTrue(auth.login(PASSWORD, client="10.0.0.1").ok)
        self.assertFalse(auth.login(OTHER, client="10.0.0.1").ok)

    def test_an_invalid_lockout_path_is_refused(self):
        with self.assertRaises(AuthConfigError):
            AdminAuth(hash_password(PASSWORD), lockout_path=5)
        # ``None``/``""`` are not a path: that is the in-memory-only mode.
        for path in (None, ""):
            auth = AdminAuth(hash_password(PASSWORD), clock=self.clock,
                             sleep=lambda _s: None, lockout_path=path)
            self.assertIsNone(auth.snapshot()["lockout_state"])


# --------------------------------------------------------------------------
# CSRF
# --------------------------------------------------------------------------


class CsrfTests(unittest.TestCase):
    def setUp(self):
        self.clock = Clock()
        self.auth = admin(self.clock)

    def test_the_session_csrf_token_is_accepted(self):
        result = self.auth.login(PASSWORD)
        self.assertTrue(self.auth.check_csrf(result.token, result.csrf))

    def test_a_wrong_or_missing_token_is_refused(self):
        result = self.auth.login(PASSWORD)
        self.assertFalse(self.auth.check_csrf(result.token, "x" * 32))
        self.assertFalse(self.auth.check_csrf(result.token, None))
        self.assertFalse(self.auth.check_csrf(result.token, ""))
        self.assertFalse(self.auth.check_csrf(result.token, 42))

    def test_another_sessions_token_is_refused(self):
        first, second = self.auth.login(PASSWORD), self.auth.login(PASSWORD)
        self.assertFalse(self.auth.check_csrf(first.token, second.csrf))

    def test_a_stale_session_cannot_pass_csrf(self):
        result = self.auth.login(PASSWORD)
        self.clock.advance(SESSION_TTL + 1)
        self.assertFalse(self.auth.check_csrf(result.token, result.csrf))

    def test_the_header_name_is_the_documented_one(self):
        self.assertEqual(CSRF_HEADER, "X-CSRF-Token")


# --------------------------------------------------------------------------
# cookie helpers
# --------------------------------------------------------------------------


class CookieTests(unittest.TestCase):
    def test_the_session_cookie_is_http_only(self):
        header = cookie_header("token-value")
        self.assertTrue(header.startswith(f"{SESSION_COOKIE}=token-value"))
        self.assertIn("HttpOnly", header)
        self.assertIn("SameSite=Lax", header)
        self.assertIn("Path=/", header)
        self.assertIn(f"Max-Age={SESSION_TTL}", header)
        self.assertNotIn("Secure", header)

    def test_secure_and_short_lived_cookies(self):
        header = cookie_header("token-value", ttl=60, secure=True)
        self.assertIn("Secure", header)
        self.assertIn("Max-Age=60", header)

    def test_an_expired_cookie_has_no_value_and_no_lifetime(self):
        header = expired_cookie()
        self.assertTrue(header.startswith(f"{SESSION_COOKIE}=;"))
        self.assertIn("Max-Age=0", header)

    def test_an_unsafe_token_is_not_put_in_a_cookie(self):
        for token in ("a;b", "a b", "", None):
            with self.subTest(token=token):
                with self.assertRaises(AuthConfigError):
                    cookie_header(token)

    def test_cookies_parse_strictly(self):
        parsed = parse_cookies("a=1; b=2; a=3; novalue; =empty; c=")
        self.assertEqual(parsed, {"a": "1", "b": "2", "c": ""})
        self.assertEqual(parse_cookies(None), {})
        self.assertEqual(parse_cookies(""), {})


# --------------------------------------------------------------------------
# reader tokens
# --------------------------------------------------------------------------


def digest(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


class ReaderAuthTests(unittest.TestCase):
    def test_a_plain_digest_is_a_global_reader(self):
        readers = ReaderAuth({"laptop": digest("token-a")})
        scope = readers.authenticate("token-a")
        self.assertIsNotNone(scope)
        self.assertEqual(scope.name, "laptop")
        self.assertIsNone(scope.buckets)
        self.assertTrue(scope.global_scope)
        self.assertTrue(scope.allows("anything"))

    def test_a_scoped_reader_only_sees_its_buckets(self):
        readers = ReaderAuth({"dash": {
            "token_sha256": digest("token-b"),
            "buckets": ["aw-watcher-window_pc-1"], "since_ns": 1_700_000_000_000_000_000}})
        scope = readers.authenticate("token-b")
        self.assertEqual(scope.buckets, frozenset({"aw-watcher-window_pc-1"}))
        self.assertEqual(scope.since_ns, 1_700_000_000_000_000_000)
        self.assertFalse(scope.global_scope)
        self.assertTrue(scope.allows("aw-watcher-window_pc-1"))
        self.assertFalse(scope.allows("aw-watcher-afk_pc-1"))

    def test_a_wrong_or_absent_token_matches_nothing(self):
        readers = ReaderAuth({"laptop": digest("token-a")})
        for token in ("token-b", "", None, 7, "token a"):
            with self.subTest(token=token):
                self.assertIsNone(readers.authenticate(token))

    def test_a_reader_is_never_human(self):
        scope = ReaderAuth({"laptop": digest("token-a")}).authenticate("token-a")
        self.assertFalse(scope.human)
        self.assertIsNone(scope.csrf)

    def test_an_empty_mapping_is_disabled(self):
        readers = ReaderAuth()
        self.assertFalse(readers.enabled)
        self.assertIsNone(readers.authenticate("token"))

    def test_bad_configuration_is_refused_early(self):
        cases: list[Any] = [
            [("bad name!", digest("t"))],
            [("name", "not-a-digest")],
            [("name", {"token_sha256": digest("t"), "extra": 1})],
            [("name", {"token_sha256": digest("t"), "buckets": []})],
            [("name", {"token_sha256": digest("t"), "buckets": ["bad bucket"]})],
            [("name", {"token_sha256": digest("t"), "since_ns": -1})],
            [("name", {"token_sha256": digest("t"), "since_ns": True})],
            [("one", digest("x")), ("two", digest("x"))],
            [("name", {"buckets": ["b"]})],
        ]
        for readers in cases:
            with self.subTest(readers=readers):
                with self.assertRaises(AuthConfigError):
                    ReaderAuth(dict(readers))

    def test_a_non_mapping_is_refused(self):
        with self.assertRaises(AuthConfigError):
            ReaderAuth(["laptop"])

    def test_the_same_digest_works_in_both_surfaces(self):
        """The r4.8 proxy and this API must accept exactly the same reader."""
        spec = {"dash": {"token_sha256": digest("token-b"),
                         "buckets": ["aw-watcher-window_pc-1"]}}
        ours = ReaderAuth(spec).authenticate("token-b")
        proxy = ReadProxy(spec, {}, {"url": "http://127.0.0.1:1"})
        self.assertIn(ours.name, {reader.name for reader in proxy._readers})
        self.assertEqual(ours.buckets, frozenset({"aw-watcher-window_pc-1"}))

    def test_spec_round_trips_for_the_proxy(self):
        spec = {"dash": {"token_sha256": digest("token-b"),
                         "buckets": ["b_1"], "since_ns": 5}}
        self.assertEqual(ReaderAuth(spec).spec(), spec)

    def test_bearer_parsing(self):
        self.assertEqual(bearer_token("Bearer abc"), "abc")
        self.assertEqual(bearer_token("bearer abc"), "abc")
        self.assertEqual(bearer_token("BEARER abc"), "abc")
        for raw in ("Bearer  abc", "Bearer", "abc", "Basic abc", None, "Bearer ", 5):
            with self.subTest(raw=raw):
                self.assertIsNone(bearer_token(raw))


class ScopeTests(unittest.TestCase):
    def test_a_human_scope_reads_everything(self):
        scope = ReaderScope("admin", human=True, csrf="c" * 24)
        self.assertTrue(scope.global_scope)
        self.assertTrue(scope.allows("any_bucket"))
        self.assertTrue(scope.human)

    def test_instants_round_trip_to_rfc3339(self):
        self.assertEqual(iso_from_ns(1_700_000_000_000_000_000),
                         "2023-11-14T22:13:20+00:00")
        self.assertEqual(iso_from_ns(0), "1970-01-01T00:00:00+00:00")
        self.assertEqual(iso_from_ns(1_500_000), "1970-01-01T00:00:00.001500+00:00")


class SessionPersistenceTests(unittest.TestCase):
    """A restart must not sign the administrator out while the cookie is valid."""

    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="awcs-sessions-")
        self.path = os.path.join(self.dir, "sessions.json")
        self.lock = os.path.join(self.dir, "lockout.json")
        self.addCleanup(shutil.rmtree, self.dir, True)

    def open(self, clock):
        return AdminAuth(hash_password(PASSWORD), clock=clock, sleep=lambda _s: None,
                         lockout_path=self.lock, sessions_path=self.path)

    def test_a_session_survives_a_restart(self):
        clock = Clock()
        first = self.open(clock)
        result = first.login(PASSWORD, now=clock(), client="127.0.0.1")
        self.assertTrue(result.ok)
        second = self.open(clock)
        session = second.session(result.token, now=clock())
        self.assertIsNotNone(session)
        self.assertEqual(session.csrf, result.csrf)
        self.assertTrue(second.check_csrf(result.token, result.csrf, ))

    def test_the_token_itself_is_never_written(self):
        clock = Clock()
        auth = self.open(clock)
        result = auth.login(PASSWORD, now=clock(), client="127.0.0.1")
        with open(self.path, "rb") as handle:
            raw = handle.read()
        self.assertNotIn(result.token.encode("utf-8"), raw)
        self.assertIn(hashlib.sha256(result.token.encode("utf-8")).hexdigest().encode(), raw)

    def test_an_expired_session_is_not_resurrected(self):
        clock = Clock()
        auth = self.open(clock)
        result = auth.login(PASSWORD, now=clock(), client="127.0.0.1")
        clock.advance(SESSION_TTL + 1)
        self.assertIsNone(self.open(clock).session(result.token, now=clock()))

    def test_logout_is_persisted(self):
        clock = Clock()
        auth = self.open(clock)
        result = auth.login(PASSWORD, now=clock(), client="127.0.0.1")
        self.assertTrue(auth.logout(result.token))
        self.assertIsNone(self.open(clock).session(result.token, now=clock()))

    def test_a_corrupt_file_is_ignored_rather_than_fatal(self):
        clock = Clock()
        with open(self.path, "w", encoding="utf-8") as handle:
            handle.write("{not json")
        auth = self.open(clock)
        self.assertTrue(auth.login(PASSWORD, now=clock(), client="127.0.0.1").ok)

    def test_the_mirror_is_private(self):
        clock = Clock()
        self.open(clock).login(PASSWORD, now=clock(), client="127.0.0.1")
        self.assertEqual(stat.S_IMODE(os.stat(self.path).st_mode), 0o600)


if __name__ == "__main__":
    unittest.main()
