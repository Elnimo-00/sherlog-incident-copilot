"""Estimated cost per model (USD per million tokens, Anthropic first-party list prices)."""

from __future__ import annotations

PRICES: dict[str, tuple[float, float]] = {
    "claude-sonnet-5-5": (2.00, 10.00),
    "claude-opus-5-5": (4.00, 20.00),
    "claude-haiku-5-5": (0.10, 0.50),
    "claude-fable-5-2": (8.00, 40.00),
}
CACHE_READ_FRACTION = 0.05  # cache reads bill at a small fraction of the input price


def estimate_cost(model: str, input_tokens: int, output_tokens: int, cache_read: int = 0) -> float:
    if model not in PRICES:
        return 0.0
    pin, pout = PRICES[model]
    fresh = max(0, input_tokens)
    return (fresh * pin + cache_read * pin * CACHE_READ_FRACTION + output_tokens * pout) / 1_000_000
