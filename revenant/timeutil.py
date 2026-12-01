"""Timestamp helpers. Chromium stores most times as microseconds since 1601-01-01 UTC."""

from datetime import datetime, timedelta, timezone

UTC = timezone.utc
WEBKIT_EPOCH = datetime(1601, 1, 1, tzinfo=UTC)
_MIN_PLAUSIBLE = datetime(2000, 1, 1, tzinfo=UTC)


def webkit_to_dt(value):
    """Convert a Chromium/WebKit timestamp (us since 1601) to an aware datetime, or None."""
    try:
        value = int(value)
    except (TypeError, ValueError):
        return None
    if value <= 0:
        return None
    try:
        dt = WEBKIT_EPOCH + timedelta(microseconds=value)
    except (OverflowError, ValueError):
        return None
    return dt if plausible(dt) else None


def plausible(dt):
    if dt is None:
        return False
    return _MIN_PLAUSIBLE <= dt <= datetime.now(UTC) + timedelta(days=2)


def unix_to_dt(seconds):
    try:
        return datetime.fromtimestamp(float(seconds), UTC)
    except (TypeError, ValueError, OverflowError, OSError):
        return None


def fmt(dt):
    """Human readable local time, e.g. 2026-11-29 18:42:07 IST."""
    if dt is None:
        return ""
    return dt.astimezone().strftime("%Y-%m-%d %H:%M:%S %Z")


def iso(dt):
    return dt.astimezone(UTC).isoformat() if dt else None


def now_utc():
    return datetime.now(UTC)
