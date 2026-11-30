"""Checkpoint storage.

LangGraph's SqliteSaver persists full state after every step (each step is one SQLite
transaction, so a crash never leaves a half-written checkpoint). We additionally write
a human-readable JSON snapshot per run with an atomic rename, for the dashboard,
`sherlog pending`, and anyone debugging with `jq`.
"""

from __future__ import annotations

import json
import os
import sqlite3
import tempfile
from pathlib import Path
from typing import Any

from langgraph.checkpoint.sqlite import SqliteSaver
from pydantic import BaseModel

from sherlog.engine.graph import serializer_for


def atomic_write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.", suffix=".tmp")
    try:
        with os.fdopen(fd, "w") as fh:
            fh.write(text)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise


def write_snapshot(path: Path, state: BaseModel, extra: dict[str, Any] | None = None) -> None:
    payload = state.model_dump(mode="json")
    if extra:
        payload.update(extra)
    atomic_write(path, json.dumps(payload, indent=1, default=str))


def read_snapshot(path: Path) -> dict[str, Any]:
    data: dict[str, Any] = json.loads(path.read_text())
    return data


def open_saver(db_path: Path, state_cls: type[BaseModel]) -> SqliteSaver:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_path), check_same_thread=False)
    return SqliteSaver(conn, serde=serializer_for(state_cls))
