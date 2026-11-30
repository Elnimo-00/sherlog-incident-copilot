"""ScriptedProvider: replays canned responses, for tests."""

from __future__ import annotations

import itertools
from collections.abc import Callable, Iterable
from typing import Any

from sherlog.llm.base import Block, LLMRequest, LLMResponse, ProviderError

Step = LLMResponse | Callable[[LLMRequest], LLMResponse]
_ids = itertools.count(1)


def tool_call(name: str, input: dict[str, Any], text: str = "") -> LLMResponse:
    blocks: list[Block] = []
    if text:
        blocks.append({"type": "text", "text": text})
    blocks.append(
        {"type": "tool_use", "id": f"toolu_{next(_ids):04d}", "name": name, "input": input}
    )
    return LLMResponse(
        content=blocks, stop_reason="tool_use", model="scripted", input_tokens=100, output_tokens=50
    )


def tool_calls(*calls: tuple[str, dict[str, Any]]) -> LLMResponse:
    blocks: list[Block] = [
        {"type": "tool_use", "id": f"toolu_{next(_ids):04d}", "name": n, "input": i}
        for n, i in calls
    ]
    return LLMResponse(
        content=blocks, stop_reason="tool_use", model="scripted", input_tokens=100, output_tokens=50
    )


def text_reply(text: str) -> LLMResponse:
    return LLMResponse(
        content=[{"type": "text", "text": text}],
        stop_reason="end_turn",
        model="scripted",
        input_tokens=10,
        output_tokens=5,
    )


class ScriptedProvider:
    """Each call pops the next step. A step keyed by purpose lets one script drive a whole
    workflow: `ScriptedProvider(by_purpose={"hypothesize": [...], "test": [...]})`."""

    name = "scripted"
    model = "scripted"

    def __init__(
        self,
        steps: Iterable[Step] = (),
        by_purpose: dict[str, list[Step]] | None = None,
        fallback: Callable[[LLMRequest], LLMResponse] | None = None,
    ) -> None:
        self.steps = list(steps)
        self.by_purpose = {k: list(v) for k, v in (by_purpose or {}).items()}
        self.fallback = fallback
        self.requests: list[LLMRequest] = []

    def complete(self, request: LLMRequest) -> LLMResponse:
        self.requests.append(request)
        queue = self.by_purpose.get(request.purpose)
        if queue:
            step = queue.pop(0)
        elif self.steps:
            step = self.steps.pop(0)
        elif self.fallback is not None:
            return self.fallback(request)
        else:
            raise ProviderError(f"script exhausted (purpose={request.purpose})")
        return step(request) if callable(step) else step
