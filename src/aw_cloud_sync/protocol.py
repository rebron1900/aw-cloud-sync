"""Strict, bounded v1 upload protocol; source IDs never become AW IDs."""
from __future__ import annotations

from datetime import datetime
import math
import re

from .ledger import canonical

MAX_BODY = 2 * 1024 * 1024
MAX_EVENTS = 2000
MAX_INTEGER = 2**63 - 1
IDENTIFIER = re.compile(r"[A-Za-z0-9_.:-]{1,160}\Z")


class InvalidBatch(ValueError):
    pass


def identifier(value, label):
    if not isinstance(value, str) or not IDENTIFIER.fullmatch(value):
        raise InvalidBatch(f"invalid {label}")
    return value


def exact(value, fields, label):
    if not isinstance(value, dict) or set(value) != set(fields):
        raise InvalidBatch(f"invalid {label} fields")


def validate_batch(batch):
    if not isinstance(batch, dict):
        raise InvalidBatch('batch must be an object')
    # r4.6 adds an optional priority: 0 = realtime (default, and the only value an
    # older sender ever sends), 1 = historical import. It stays optional so that a
    # batch produced by r4.5 is still accepted byte for byte, and a receiver that
    # predates it keeps working for realtime traffic.
    priority = batch.get('priority', 0)
    if type(priority) is not int or priority not in (0, 1):
        raise InvalidBatch('invalid priority')
    exact({key: value for key, value in batch.items() if key != 'priority'},
          ('protocol', 'epoch', 'batch_id', 'buckets'), 'batch')
    if type(batch['protocol']) is not int or batch['protocol'] != 1:
        raise InvalidBatch('unsupported protocol')
    identifier(batch['epoch'], 'epoch')
    identifier(batch['batch_id'], 'batch ID')
    buckets = batch['buckets']
    if not isinstance(buckets, list) or not 1 <= len(buckets) <= 100:
        raise InvalidBatch('expected 1..100 buckets')
    seen_buckets, count = set(), 0
    for bucket in buckets:
        exact(bucket, ('id', 'metadata', 'events'), 'bucket')
        bid = identifier(bucket['id'], 'bucket ID')
        if bid in seen_buckets:
            raise InvalidBatch('duplicate bucket')
        seen_buckets.add(bid)
        meta = bucket['metadata']
        exact(meta, ('type', 'client', 'hostname'), 'metadata')
        for value in meta.values():
            if not isinstance(value, str) or not 1 <= len(value) <= 256:
                raise InvalidBatch('invalid metadata value')
        if not isinstance(bucket['events'], list):
            raise InvalidBatch('events must be an array')
        seen_events = set()
        for item in bucket['events']:
            count += 1
            if count > MAX_EVENTS:
                raise InvalidBatch('too many events')
            exact(item, ('id', 'revision', 'event'), 'event envelope')
            if type(item['id']) is not int or not 0 <= item['id'] <= MAX_INTEGER:
                raise InvalidBatch('invalid source event ID')
            if item['id'] in seen_events:
                raise InvalidBatch('duplicate event ID')
            seen_events.add(item['id'])
            if type(item['revision']) is not int or not 1 <= item['revision'] <= MAX_INTEGER:
                raise InvalidBatch('invalid revision')
            event = item['event']
            exact(event, ('timestamp', 'duration', 'data'), 'event')
            try:
                stamp = event['timestamp']
                if not isinstance(stamp, str) or len(stamp) > 40:
                    raise ValueError()
                parsed = datetime.fromisoformat(stamp.replace('Z', '+00:00'))
                if parsed.tzinfo is None or not 1970 <= parsed.year <= 2200:
                    raise ValueError()
                # Rust datastore stores nanoseconds in a signed 64-bit integer.
                duration = event['duration']
                if type(duration) not in (int, float) or not math.isfinite(duration) or duration < 0:
                    raise ValueError()
                if (parsed.timestamp() + duration) * 1e9 > MAX_INTEGER:
                    raise ValueError()
            except (ValueError, TypeError, OverflowError):
                raise InvalidBatch('invalid timestamp or duration') from None
            if not isinstance(event['data'], dict):
                raise InvalidBatch('event data must be an object')
            if '_aw_cloud_sync' in event['data']:
                raise InvalidBatch('reserved data key')
    try:
        if len(canonical(batch).encode('utf-8')) > MAX_BODY:
            raise InvalidBatch('batch too large')
    except (ValueError, RecursionError, UnicodeError):
        raise InvalidBatch('invalid JSON values') from None
    return batch


# --------------------------------------------------------------------------
# r4.7: device settings (a slow, latest-value channel next to the event stream)
# --------------------------------------------------------------------------
#
# Settings are not events: no revisions, no history, no ordering — only "the
# newest value wins". They travel on their own endpoint, so a receiver that
# predates r4.7 answers 404 and an older sender simply never sends them.
#
# The key list is a whitelist read from a real profile, not "all settings":
# ``newReleaseCheckData``, ``userSatisfactionPollData``, ``devmode``,
# ``requestTimeout``, ``landingpage`` (it embeds *this* host's bucket name),
# ``aw-notify`` (that module does not run on the target) and
# ``initialTimestamp`` (it would make the target claim coverage it has not got)
# stay local. A key that is not listed here is ignored, never copied: AW will
# add settings this build has never seen.
SETTINGS_ORDER = (
    # A category set has to exist before it can be activated, and ``classes`` is
    # what the Activity page renders, so the order here is the write order.
    "classes", "category_sets", "active_set_ids", "startOfDay", "startOfWeek",
    "views", "theme", "durationDefault", "showYearly", "useColorFallback", "alerts",
)
SETTINGS_KEYS = SETTINGS_ORDER
MAX_SETTINGS = len(SETTINGS_KEYS)
WEEKDAYS = ("Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday")
#: Rust's regex engine accepts Unicode classes (``\p{...}``) that Python's re
#: rejects, so those patterns are not compiled here (see ``_pattern_compiles``).
MAX_SAFE_PATTERN = re.compile(r"\\[pP]\{?[A-Za-z]")


def validate_settings_envelope(body) -> dict:
    """Check the wire envelope of ``POST /v1/settings`` (no semantics).

    The receiver only proves it can store the snapshot durably. Whether a value
    is usable is decided by the projector, which owns the "never overwrite the
    target with something invalid" rule.
    """
    exact(body, ('protocol', 'settings'), 'settings request')
    if type(body['protocol']) is not int or body['protocol'] != 1:
        raise InvalidBatch('unsupported protocol')
    settings = body['settings']
    if not isinstance(settings, dict) or not settings:
        raise InvalidBatch('settings must be a non-empty object')
    if len(settings) > MAX_SETTINGS:
        raise InvalidBatch('too many settings')
    for key in settings:
        identifier(key, 'setting key')
        if key not in SETTINGS_KEYS:
            raise InvalidBatch(f'unsupported setting {key!r}')
    try:
        size = len(canonical(settings).encode('utf-8'))
    except (ValueError, RecursionError, UnicodeError):
        raise InvalidBatch('invalid JSON values') from None
    if size > MAX_BODY:
        raise InvalidBatch('settings too large')
    return settings


def setting_problem(key: str, value) -> str | None:
    """Why this value must not reach the target, or ``None`` when it may.

    Deliberately structural: the target keeps its previous value when a rule
    cannot work, and the event stream never depends on this check.
    """
    if key == "classes":
        return _classes_problem(value)
    if key == "category_sets":
        if isinstance(value, list):
            # AW stores category sets as a list of {id, categories}; the mapping
            # form is accepted too for older shapes.
            if not value:
                return "category_sets must not be empty"
            for entry in value:
                if not isinstance(entry, dict):
                    return "category_sets entries must be objects"
            return None
        if not isinstance(value, dict) or not value:
            return "category_sets must be a non-empty object or list"
        for name, entry in value.items():
            if not isinstance(name, str) or not isinstance(entry, dict):
                return "category_sets entries must be objects keyed by name"
        return None
    if key == "active_set_ids":
        if not isinstance(value, list) or not value:
            return "active_set_ids must be a non-empty list"
        if any(not isinstance(item, str) or not item for item in value):
            return "active_set_ids must hold strings"
        return None
    if key == "startOfDay":
        if not isinstance(value, str):
            return "startOfDay must be a string"
        if not re.fullmatch(r"([01][0-9]|2[0-3]):[0-5][0-9]", value):
            return "startOfDay must be HH:MM"
        return None
    if key == "startOfWeek":
        if value not in WEEKDAYS:
            return "startOfWeek must be a weekday name"
        return None
    if key == "views":
        if not isinstance(value, list) or not value:
            return "views must be a non-empty list"
        if any(not isinstance(item, dict) for item in value):
            return "views entries must be objects"
        return None
    if key == "theme":
        if not isinstance(value, str) or not 1 <= len(value) <= 32:
            return "theme must be a short string"
        return None
    if key == "durationDefault":
        if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
            return "durationDefault must be a positive integer"
        return None
    if key in ("showYearly", "useColorFallback"):
        if not isinstance(value, bool):
            return f"{key} must be a boolean"
        return None
    if key == "alerts":
        if not isinstance(value, (list, dict)) or not value:
            return "alerts must be a non-empty list or object"
        return None
    return f"ignored setting {key!r}"


def _classes_problem(value) -> str | None:
    if isinstance(value, list):
        # AW's own UI accepts an empty mapping; an empty *set* is never a
        # category configuration, and copying it would wipe the target's view.
        if not value:
            return "classes must not be empty"
        if any(not isinstance(item, dict) for item in value):
            return "classes entries must be objects"
        return None
    if not isinstance(value, dict) or not value:
        return "classes must be a non-empty object (an empty set is not a category set)"
    for name, entry in value.items():
        if not isinstance(name, str) or not 1 <= len(name) <= 200:
            return "classes keys must be short strings"
        if not isinstance(entry, dict):
            return f"classes[{name!r}] must be an object"
        if "name" in entry and not isinstance(entry["name"], str):
            return f"classes[{name!r}].name must be a string"
        rule = entry.get("rule")
        if rule is None:
            continue
        if not isinstance(rule, dict):
            return f"classes[{name!r}].rule must be an object"
        if rule.get("type") not in ("regex", "none"):
            return f"classes[{name!r}].rule.type must be regex or none"
        pattern = rule.get("regex")
        if rule["type"] != "regex":
            continue
        if not isinstance(pattern, str) or not pattern:
            return f"classes[{name!r}].rule.regex must be a non-empty string"
        if not _pattern_compiles(pattern):
            return f"classes[{name!r}].rule.regex does not compile"
    return None


def _pattern_compiles(pattern: str) -> bool:
    try:
        re.compile(pattern)
    except re.error:
        return bool(MAX_SAFE_PATTERN.search(pattern))
    except (TypeError, OverflowError, RecursionError):
        return False
    return True
