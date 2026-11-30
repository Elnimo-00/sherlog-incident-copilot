"""Nested spans (run / node / llm / tool / action) written as JSONL.

One line per finished span: timings, parent id, and free-form attributes (token counts,
estimated cost, prompts, tool I/O). The HTML trace viewer and the eval runner read it.
"""

from __future__ import annotations

import json
import time
import uuid
from pathlib import Path
from types import TracebackType
from typing import Any

from sherlog.timeutil import iso

MAX_ATTR_CHARS = 20_000


def _clip(value: Any) -> Any:
    if isinstance(value, str) and len(value) > MAX_ATTR_CHARS:
        return value[:MAX_ATTR_CHARS] + f"... [{len(value) - MAX_ATTR_CHARS} chars clipped]"
    if isinstance(value, dict):
        return {k: _clip(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_clip(v) for v in value]
    return value


class Span:
    def __init__(self, tracer: Tracer, kind: str, name: str, attrs: dict[str, Any]) -> None:
        self.tracer = tracer
        self.kind = kind
        self.name = name
        self.attrs = dict(attrs)
        self.id = uuid.uuid4().hex[:12]
        self.parent_id: str | None = None
        self._t0 = 0.0
        self._wall = 0.0
        self._open = False

    def set(self, **attrs: Any) -> None:
        self.attrs.update(attrs)

    def __enter__(self) -> Span:
        self.parent_id = self.tracer.stack[-1].id if self.tracer.stack else None
        self.tracer.stack.append(self)
        self._t0 = time.perf_counter()
        self._wall = time.time()
        self._open = True
        return self

    def __exit__(
        self, et: type[BaseException] | None, ev: BaseException | None, tb: TracebackType | None
    ) -> None:
        if not self._open:
            return
        self._open = False
        if et is not None and "status" not in self.attrs:
            self.attrs["status"] = "error"
            self.attrs["error"] = f"{et.__name__}: {ev}"
        if self.tracer.stack and self.tracer.stack[-1] is self:
            self.tracer.stack.pop()
        elif self in self.tracer.stack:
            self.tracer.stack.remove(self)
        self.tracer.write(
            {
                "run_id": self.tracer.run_id,
                "span_id": self.id,
                "parent_id": self.parent_id,
                "kind": self.kind,
                "name": self.name,
                "start": iso(self._wall),
                "start_epoch": round(self._wall, 6),
                "duration_ms": round((time.perf_counter() - self._t0) * 1000, 3),
                "attrs": _clip(self.attrs),
            }
        )


class Tracer:
    def __init__(self, run_id: str, path: Path | None) -> None:
        self.run_id = run_id
        self.path = path
        self.stack: list[Span] = []
        self.records: list[dict[str, Any]] = []
        if path is not None:
            path.parent.mkdir(parents=True, exist_ok=True)

    def span(self, kind: str, name: str, **attrs: Any) -> Span:
        return Span(self, kind, name, attrs)

    def write(self, rec: dict[str, Any]) -> None:
        self.records.append(rec)
        if self.path is not None:
            with self.path.open("a") as fh:
                fh.write(json.dumps(rec, default=str) + "\n")


def read_trace(path: Path) -> list[dict[str, Any]]:
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text().splitlines() if line.strip()]


def totals(records: list[dict[str, Any]]) -> dict[str, Any]:
    llm = [r for r in records if r["kind"] == "llm"]
    tools = [r for r in records if r["kind"] == "tool"]
    runs = [r for r in records if r["kind"] == "run"]
    return {
        "llm_calls": len(llm),
        "tool_calls": len(tools),
        "cached_tool_calls": sum(1 for r in tools if r["attrs"].get("cached")),
        "input_tokens": sum(int(r["attrs"].get("input_tokens", 0)) for r in llm),
        "output_tokens": sum(int(r["attrs"].get("output_tokens", 0)) for r in llm),
        "cost_usd": round(sum(float(r["attrs"].get("cost_usd", 0.0)) for r in llm), 6),
        "wall_ms": round(sum(r["duration_ms"] for r in runs), 1),
        "errors": sum(1 for r in records if r["attrs"].get("status") == "error"),
    }
