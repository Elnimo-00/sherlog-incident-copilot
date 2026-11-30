from __future__ import annotations

from pathlib import Path

import pytest

from sherlog.sim.generator import generate_all

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture(scope="session")
def data_dir(tmp_path_factory: pytest.TempPathFactory) -> Path:
    """Full generated dataset (seed 42). Reuses ./data if `make data` already ran."""
    existing = ROOT / "data"
    if (existing / "12-false-positive" / "manifest.json").exists():
        return existing
    out = tmp_path_factory.mktemp("data")
    generate_all(out, seed=42)
    return out
