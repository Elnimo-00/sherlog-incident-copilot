"""Secret and PII redaction. Applied when data is loaded, so nothing unredacted can reach
a prompt, a trace, the dashboard or a postmortem."""

from __future__ import annotations

import re
from dataclasses import dataclass, field

PATTERNS: tuple[tuple[str, re.Pattern[str], str], ...] = (
    (
        "bearer_token",
        re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{8,}"),
        "Bearer [REDACTED:token]",
    ),
    (
        "jwt",
        re.compile(r"\beyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}"),
        "[REDACTED:jwt]",
    ),
    ("api_key", re.compile(r"\b(?:sk|pk|rk)_(?:live|test)_[A-Za-z0-9]{12,}"), "[REDACTED:api_key]"),
    ("aws_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "[REDACTED:aws_key]"),
    (
        "key_value",
        re.compile(r"(?i)\b(api[_-]?key|secret|password|passwd|token)=([^\s,;\"']{6,})"),
        r"\1=[REDACTED:secret]",
    ),
    (
        "email",
        re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
        "[REDACTED:email]",
    ),
)


# Cheap pre-filter: almost no log line contains anything secret-shaped, so skip the full
# pattern set unless one of these substrings appears.
_TRIGGER = re.compile(r"(?i)bearer|eyJ|_live_|_test_|AKIA|@|api[_-]?key|secret|passw|token=")


@dataclass
class Redactor:
    counts: dict[str, int] = field(default_factory=dict)

    def __call__(self, text: str) -> str:
        if not text or not _TRIGGER.search(text):
            return text
        for name, pattern, repl in PATTERNS:
            text, n = pattern.subn(repl, text)
            if n:
                self.counts[name] = self.counts.get(name, 0) + n
        return text

    @property
    def total(self) -> int:
        return sum(self.counts.values())


def redact(text: str) -> str:
    return Redactor()(text)
