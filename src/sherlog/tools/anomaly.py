"""Anomaly detection over metric series: z-score onsets, level shift, trend change."""

from __future__ import annotations

import math
from dataclasses import dataclass


@dataclass(frozen=True)
class Onset:
    index: int
    direction: str  # "up" | "down"
    z: float
    peak: float


def mean_std(values: list[float]) -> tuple[float, float]:
    n = len(values)
    if n == 0:
        return 0.0, 0.0
    m = sum(values) / n
    var = sum((v - m) ** 2 for v in values) / max(1, n - 1)
    return m, math.sqrt(var)


def zscore_onsets(
    values: list[float],
    baseline: list[float],
    z: float = 4.0,
    sustain: int = 3,
    min_rel: float = 0.15,
) -> list[Onset]:
    """Indices where |z| >= threshold for `sustain` consecutive points, vs a baseline.

    `min_rel` stops tiny-but-low-variance series (e.g. a flat 0.2% error rate) from
    firing on noise: the deviation must also be a meaningful fraction of the baseline mean.
    """
    m, s = mean_std(baseline)
    s = max(s, abs(m) * 0.01, 1e-9)
    out: list[Onset] = []
    run_start, run_dir = -1, ""
    for i, v in enumerate(values):
        zi = (v - m) / s
        big = abs(v - m) >= max(min_rel * abs(m), 1e-6)
        d = "up" if zi > 0 else "down"
        if abs(zi) >= z and big:
            if run_start < 0 or d != run_dir:
                run_start, run_dir = i, d
            if i - run_start + 1 == sustain:
                seg = values[run_start : i + 1]
                peak = max(seg) if d == "up" else min(seg)
                out.append(Onset(run_start, d, round((values[run_start] - m) / s, 2), peak))
        else:
            run_start, run_dir = -1, ""
    return out


def rolling_onsets(
    values: list[float],
    window: int = 360,
    lag: int = 30,
    z: float = 4.0,
    sustain: int = 3,
    min_rel: float = 0.15,
) -> list[Onset]:
    """Like zscore_onsets, but each point is compared with a trailing window that ends `lag`
    samples earlier (default: the previous hour, ending 5 minutes before). Slow daily drift
    moves the baseline with it, so only genuine departures fire."""
    n = len(values)
    pre, pre2 = [0.0], [0.0]
    for v in values:
        pre.append(pre[-1] + v)
        pre2.append(pre2[-1] + v * v)
    out: list[Onset] = []
    run_start, run_dir = -1, ""
    for i in range(window + lag, n):
        a, b = i - lag - window, i - lag
        m = (pre[b] - pre[a]) / window
        var = max(0.0, (pre2[b] - pre2[a]) / window - m * m)
        sd = max(math.sqrt(var), abs(m) * 0.01, 1e-9)
        v = values[i]
        zi = (v - m) / sd
        big = abs(v - m) >= max(min_rel * abs(m), 1e-6)
        d = "up" if zi > 0 else "down"
        if abs(zi) >= z and big:
            if run_start < 0 or d != run_dir:
                run_start, run_dir = i, d
            if i - run_start + 1 == sustain:
                seg = values[run_start : i + 1]
                out.append(Onset(run_start, d, round(zi, 2), max(seg) if d == "up" else min(seg)))
        else:
            run_start, run_dir = -1, ""
    return out


def level_shift(values: list[float], min_seg: int = 6) -> tuple[int, float, float] | None:
    """Best single split minimising within-segment squared error (mean shift)."""
    n = len(values)
    if n < 2 * min_seg:
        return None
    pre = [0.0]
    pre2 = [0.0]
    for v in values:
        pre.append(pre[-1] + v)
        pre2.append(pre2[-1] + v * v)

    def sse(a: int, b: int) -> float:
        k = b - a
        s = pre[b] - pre[a]
        return (pre2[b] - pre2[a]) - s * s / k

    total = sse(0, n)
    best_i, best = -1, total
    for i in range(min_seg, n - min_seg):
        cost = sse(0, i) + sse(i, n)
        if cost < best:
            best_i, best = i, cost
    if best_i < 0 or total <= 0 or best > 0.6 * total:
        return None
    return best_i, (pre[best_i] - pre[0]) / best_i, (pre[n] - pre[best_i]) / (n - best_i)


def trend_change(values: list[float], min_seg: int = 12) -> tuple[int, float, float] | None:
    """Best split for a two-segment linear fit; returns (index, slope_before, slope_after).

    Finds the start of slow drifts (memory leaks, disks filling) that z-scores miss.
    Slopes are per sample.
    """
    n = len(values)
    if n < 2 * min_seg:
        return None
    xs = list(range(n))
    px, py, pxx, pxy, pyy = [0.0], [0.0], [0.0], [0.0], [0.0]
    for x, y in zip(xs, values, strict=True):
        px.append(px[-1] + x)
        py.append(py[-1] + y)
        pxx.append(pxx[-1] + x * x)
        pxy.append(pxy[-1] + x * y)
        pyy.append(pyy[-1] + y * y)

    def fit(a: int, b: int) -> tuple[float, float]:
        k = b - a
        sx, sy = px[b] - px[a], py[b] - py[a]
        sxx, sxy, syy = pxx[b] - pxx[a], pxy[b] - pxy[a], pyy[b] - pyy[a]
        den = k * sxx - sx * sx
        slope = (k * sxy - sx * sy) / den if den else 0.0
        icpt = (sy - slope * sx) / k
        sse = (
            syy
            - 2 * slope * sxy
            - 2 * icpt * sy
            + slope * slope * sxx
            + 2 * slope * icpt * sx
            + k * icpt * icpt
        )
        return slope, max(0.0, sse)

    _, total = fit(0, n)
    best_i, best = -1, total
    for i in range(min_seg, n - min_seg):
        cost = fit(0, i)[1] + fit(i, n)[1]
        if cost < best:
            best_i, best = i, cost
    if best_i < 0 or total <= 0 or best > 0.5 * total:
        return None
    return best_i, fit(0, best_i)[0], fit(best_i, n)[0]
