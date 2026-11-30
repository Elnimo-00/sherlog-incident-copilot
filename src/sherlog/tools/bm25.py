"""BM25 (Okapi) over the runbook corpus, pure Python."""

from __future__ import annotations

import math
import re
from collections import Counter
from dataclasses import dataclass
from pathlib import Path

TOKEN = re.compile(r"[a-z0-9]+")
STOP = frozenset(
    {
        "a",
        "an",
        "and",
        "are",
        "as",
        "at",
        "be",
        "by",
        "do",
        "for",
        "from",
        "if",
        "in",
        "is",
        "it",
        "its",
        "not",
        "of",
        "on",
        "or",
        "the",
        "to",
        "this",
        "that",
        "with",
        "when",
        "you",
        "your",
        "we",
        "our",
    }
)


def tokenize(text: str) -> list[str]:
    return [t for t in TOKEN.findall(text.lower().replace("_", " ")) if t not in STOP]


@dataclass(frozen=True)
class Doc:
    id: str
    title: str
    text: str


class BM25:
    def __init__(self, docs: list[Doc], k1: float = 1.5, b: float = 0.75) -> None:
        self.docs = docs
        self.k1, self.b = k1, b
        self.tf = [Counter(tokenize(d.title + " " + d.title + " " + d.text)) for d in docs]
        self.len = [sum(c.values()) for c in self.tf]
        self.avg = sum(self.len) / max(1, len(self.len))
        df: Counter[str] = Counter()
        for c in self.tf:
            df.update(c.keys())
        n = len(docs)
        self.idf = {t: math.log(1 + (n - f + 0.5) / (f + 0.5)) for t, f in df.items()}

    def scores(self, query: str) -> list[float]:
        q = tokenize(query)
        out = []
        for tf, dl in zip(self.tf, self.len, strict=True):
            s = 0.0
            for t in q:
                f = tf.get(t, 0)
                if f:
                    s += (
                        self.idf[t]
                        * f
                        * (self.k1 + 1)
                        / (f + self.k1 * (1 - self.b + self.b * dl / self.avg))
                    )
            out.append(s)
        return out

    def search(self, query: str, k: int = 3) -> list[tuple[Doc, float]]:
        scored = sorted(zip(self.docs, self.scores(query), strict=True), key=lambda x: -x[1])
        return [(d, round(s, 3)) for d, s in scored[:k] if s > 0]


def load_runbooks(directory: Path) -> list[Doc]:
    docs = []
    for p in sorted(directory.glob("*.md")):
        text = p.read_text()
        title = text.splitlines()[0].lstrip("# ").strip() if text else p.stem
        docs.append(Doc(p.stem, title, text))
    return docs
