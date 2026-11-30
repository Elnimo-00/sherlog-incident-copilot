"""Timestamp helpers. All data uses UTC ISO-8601 with millisecond precision and a Z suffix."""

from __future__ import annotations

from datetime import UTC, datetime

# Every scenario covers the same 6-hour window so cases are comparable.
WINDOW_START = int(datetime(2026, 3, 14, 6, 0, 0, tzinfo=UTC).timestamp())
WINDOW_SECONDS = 6 * 3600
WINDOW_END = WINDOW_START + WINDOW_SECONDS
POST_SECONDS = 30 * 60  # recovered/degraded stream length after "now"
METRIC_STEP = 10


def iso(epoch: float) -> str:
    dt = datetime.fromtimestamp(epoch, tz=UTC)
    return dt.strftime("%Y-%m-%dT%H:%M:%S.") + f"{dt.microsecond // 1000:03d}Z"


def parse_ts(value: str | float | int) -> float:
    """Parse an ISO timestamp (with or without Z / millis) or pass through epoch seconds."""
    if isinstance(value, int | float):
        return float(value)
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    dt = datetime.fromisoformat(text)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=UTC)
    return dt.timestamp()


def short(epoch: float) -> str:
    """HH:MM:SS for human-facing timelines."""
    return datetime.fromtimestamp(epoch, tz=UTC).strftime("%H:%M:%S")
