"""Drain-style log template mining (He et al., ICWS 2017), pure Python.

Lines are masked (numbers, hex ids, IPs, quoted strings), tokenised, and routed through a
fixed-depth prefix tree keyed by token count and leading tokens. Within a leaf, a line joins
the most similar cluster if similarity >= threshold, generalising differing tokens to `<*>`.
This turns 100k lines into a few dozen templates the model can actually reason about.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

WILDCARD = "<*>"
MASKS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"\[REDACTED:[a-z_]+\]"), "<REDACTED>"),
    (re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?\b"), "<IP>"),
    (re.compile(r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b"), "<UUID>"),
    (re.compile(r"\b\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z?\b"), "<TS>"),
    (re.compile(r"\b\d+(?:\.\d+)?(?=(?:ms|s|m|h|Mi|Gi|MiB|GiB|%)\b)"), "<NUM>"),
    (re.compile(r"\b(?:[a-z]+_)?[0-9a-f]*\d[0-9a-f]*\b(?=[^\w]|$)"), "<NUM>"),
    (re.compile(r'"[^"]*"'), '"<STR>"'),
)


def mask(text: str) -> str:
    for pattern, repl in MASKS:
        text = pattern.sub(repl, text)
    return text


@dataclass
class Cluster:
    id: int
    tokens: list[str]
    size: int = 0
    members: list[int] = field(default_factory=list)  # caller-supplied line ids

    @property
    def template(self) -> str:
        return " ".join(self.tokens)


class Drain:
    def __init__(self, depth: int = 4, sim_threshold: float = 0.5, max_children: int = 100) -> None:
        if depth < 3:
            raise ValueError("depth must be >= 3")
        self.depth = depth - 2  # levels of leading tokens below the length level
        self.sim_threshold = sim_threshold
        self.max_children = max_children
        self.root: dict[int, dict[str, object]] = {}
        self.clusters: list[Cluster] = []

    @staticmethod
    def _has_digit(tok: str) -> bool:
        return any(c.isdigit() for c in tok) or tok.startswith("<")

    def _leaf(self, tokens: list[str]) -> list[Cluster]:
        node: dict[str, object] = self.root.setdefault(len(tokens), {})
        for tok in tokens[: self.depth]:
            key = WILDCARD if self._has_digit(tok) else tok
            if key not in node:
                key = key if len(node) < self.max_children else WILDCARD
            child = node.setdefault(key, {})
            assert isinstance(child, dict)
            node = child
        leaf = node.setdefault("__clusters__", [])
        assert isinstance(leaf, list)
        return leaf

    @staticmethod
    def _similarity(template: list[str], tokens: list[str]) -> tuple[float, int]:
        same = params = 0
        for a, b in zip(template, tokens, strict=True):
            if a == WILDCARD:
                params += 1
            elif a == b:
                same += 1
        return same / len(tokens), params

    def add(self, line: str, line_id: int = -1) -> Cluster:
        tokens = mask(line).split() or ["<empty>"]
        leaf = self._leaf(tokens)
        best: Cluster | None = None
        best_key = (-1.0, -1)
        for c in leaf:
            key = self._similarity(c.tokens, tokens)
            if key > best_key:
                best, best_key = c, key
        if best is not None and best_key[0] >= self.sim_threshold:
            best.tokens = [
                a if a == b else WILDCARD for a, b in zip(best.tokens, tokens, strict=True)
            ]
        else:
            best = Cluster(len(self.clusters), tokens)
            self.clusters.append(best)
            leaf.append(best)
        best.size += 1
        if line_id >= 0:
            best.members.append(line_id)
        return best
