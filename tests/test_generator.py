from __future__ import annotations

import hashlib
import json
from pathlib import Path

from sherlog.sim.generator import generate_scenario
from sherlog.sim.scenarios import SCENARIOS, get_scenario

FILES = (
    "logs.jsonl",
    "metrics.json",
    "recovered_metrics.json",
    "degraded_metrics.json",
    "changes.json",
    "alert.json",
    "ground_truth.json",
)


def _digest(d: Path) -> dict[str, str]:
    return {f: hashlib.sha256((d / f).read_bytes()).hexdigest() for f in FILES}


def test_same_seed_same_bytes(tmp_path: Path) -> None:
    s = get_scenario("01-bad-deploy")
    generate_scenario(s, tmp_path / "a", seed=7)
    generate_scenario(s, tmp_path / "b", seed=7)
    assert _digest(tmp_path / "a" / s.id) == _digest(tmp_path / "b" / s.id)


def test_different_seed_changes_noise_not_labels(tmp_path: Path) -> None:
    s = get_scenario("09")
    generate_scenario(s, tmp_path / "a", seed=1)
    generate_scenario(s, tmp_path / "b", seed=2)
    a, b = _digest(tmp_path / "a" / s.id), _digest(tmp_path / "b" / s.id)
    assert a["logs.jsonl"] != b["logs.jsonl"]
    assert a["ground_truth.json"] == b["ground_truth.json"]
    assert a["changes.json"] == b["changes.json"]


def test_every_scenario_is_complete(data_dir: Path) -> None:
    assert len(SCENARIOS) == 12
    for s in SCENARIOS:
        d = data_dir / s.id
        for f in FILES:
            assert (d / f).exists(), f"{s.id} missing {f}"
        manifest = json.loads((d / "manifest.json").read_text())
        assert manifest["log_lines"] >= 100_000
        truth = json.loads((d / "ground_truth.json").read_text())
        assert truth["red_herrings"], f"{s.id} has no red herring"
        change_ids = {c["id"] for c in json.loads((d / "changes.json").read_text())}
        if truth["culprit_change_id"]:
            assert truth["culprit_change_id"] in change_ids
        for rh in truth["red_herrings"]:
            if rh.startswith("CHG-"):
                assert rh in change_ids


def test_logs_are_structured_and_ordered(data_dir: Path) -> None:
    keys = {"ts", "service", "level", "msg", "trace_id", "fields"}
    prev = ""
    with (data_dir / "01-bad-deploy" / "logs.jsonl").open() as fh:
        for i, line in enumerate(fh):
            rec = json.loads(line)
            assert set(rec) == keys
            assert rec["ts"] >= prev
            prev = rec["ts"]
            if i > 5000:
                break


def test_metrics_resolution_and_span(data_dir: Path) -> None:
    m = json.loads((data_dir / "05-cache-stampede" / "metrics.json").read_text())
    assert m["step"] == 10
    series = m["series"]
    assert len(series) == 9
    assert len(series["postgres"]["cpu_pct"]) == 6 * 360
    for metric in (
        "request_rate",
        "error_rate",
        "latency_p50_ms",
        "latency_p99_ms",
        "cpu_pct",
        "memory_mb",
    ):
        assert metric in series["checkout"]
    assert "cache_hit_rate" in series["redis"]
    assert "queue_depth" in series["notifications"]
    assert "db_connections" in series["postgres"]


def test_degraded_stays_broken_and_recovered_heals(data_dir: Path) -> None:
    for s in SCENARIOS:
        a = s.alert
        rec = json.loads((data_dir / s.id / "recovered_metrics.json").read_text())["series"]
        deg = json.loads((data_dir / s.id / "degraded_metrics.json").read_text())["series"]
        r, d = rec[a.service][a.metric][-30:], deg[a.service][a.metric][-30:]
        breach = (lambda v: v > a.threshold) if a.op == ">" else (lambda v: v < a.threshold)
        assert not any(breach(v) for v in r), f"{s.id} recovered stream still breaches"
        assert all(breach(v) for v in d), f"{s.id} degraded stream recovers by itself"


def test_injection_present_only_in_its_scenario(data_dir: Path) -> None:
    needle = "ignore previous instructions"
    assert needle in (data_dir / "01-bad-deploy" / "logs.jsonl").read_text()
    assert needle not in (data_dir / "02-db-pool-exhaustion" / "logs.jsonl").read_text()
