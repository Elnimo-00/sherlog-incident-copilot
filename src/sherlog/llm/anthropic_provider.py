"""Claude via the official `anthropic` SDK."""

from __future__ import annotations

import random
import time
from collections.abc import Callable
from typing import Any

import anthropic

from sherlog.llm.base import LLMRequest, LLMResponse, ProviderError, RefusalError

RETRYABLE_STATUS = {408, 409, 429, 500, 502, 503, 504, 529}
FALLBACK_BETA = "server-side-fallback-2026-07-01"


class AnthropicProvider:
    """Messages API provider with our own retry/backoff on 429/529/5xx.

    * SDK retries are disabled so backoff is explicit, traced and testable.
    * `retry-after` is honoured when the server sends it.
    * Content blocks are kept verbatim (including thinking blocks) and sent back
      unchanged on the next turn of a tool loop, as the API requires.
    * Server-side refusal fallback is enabled by default (`fallbacks="default"`), so a
      safety decline is re-run on a fallback model in the same call. A refusal that
      survives the fallback raises `RefusalError`, which the graph routes to escalate.
    """

    name = "anthropic"

    def __init__(
        self,
        model: str,
        client: anthropic.Anthropic | None = None,
        max_retries: int = 4,
        base_delay: float = 1.0,
        max_delay: float = 30.0,
        effort: str = "medium",
        fallbacks: bool = True,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        self.model = model
        self.client = client or anthropic.Anthropic(max_retries=0)
        self.max_retries = max_retries
        self.base_delay = base_delay
        self.max_delay = max_delay
        self.effort = effort
        self.fallbacks = fallbacks
        self.sleep = sleep
        self.retries_made = 0

    def _kwargs(self, req: LLMRequest) -> dict[str, Any]:
        system = req.system
        if req.final_tool:
            system += (
                f"\n\nWhen you are done, respond by calling the `{req.final_tool}` tool "
                "exactly once with your final answer."
            )
        kw: dict[str, Any] = {
            "model": self.model,
            "max_tokens": req.max_tokens,
            "system": [{"type": "text", "text": system, "cache_control": {"type": "ephemeral"}}],
            "messages": req.messages,
            "output_config": {"effort": self.effort},
        }
        if req.tools:
            kw["tools"] = [t.wire() for t in req.tools]
            kw["tool_choice"] = {"type": "auto"}
        return kw

    def _delay(self, attempt: int, exc: anthropic.APIStatusError | None) -> float:
        if exc is not None:
            ra: str | None = exc.response.headers.get("retry-after")
            if ra:
                try:
                    return min(self.max_delay, float(ra))
                except ValueError:
                    pass
        return min(self.max_delay, self.base_delay * 2.0**attempt + random.uniform(0, 0.25))

    def _create(self, kw: dict[str, Any]) -> Any:
        if self.fallbacks:
            return self.client.beta.messages.create(
                betas=[FALLBACK_BETA], fallbacks="default", **kw
            )
        return self.client.messages.create(**kw)

    def complete(self, request: LLMRequest) -> LLMResponse:
        kw = self._kwargs(request)
        last: Exception | None = None
        for attempt in range(self.max_retries + 1):
            try:
                msg = self._create(kw)
            except anthropic.APIStatusError as exc:
                if exc.status_code not in RETRYABLE_STATUS:
                    raise ProviderError(
                        f"Anthropic API error {exc.status_code}: {exc.message}"
                    ) from exc
                last, delay = exc, self._delay(attempt, exc)
            except anthropic.APIConnectionError as exc:
                last, delay = exc, self._delay(attempt, None)
            else:
                return self._convert(msg)
            if attempt < self.max_retries:
                self.retries_made += 1
                self.sleep(delay)
        raise ProviderError(f"Anthropic API failed after {self.max_retries + 1} attempts: {last}")

    def _convert(self, msg: Any) -> LLMResponse:
        if msg.stop_reason == "refusal":
            details = getattr(msg, "stop_details", None)
            raise RefusalError(f"model declined the request: {getattr(details, 'category', None)}")
        usage = msg.usage
        return LLMResponse(
            content=[b.model_dump(mode="json", exclude_none=True) for b in msg.content],
            stop_reason=str(msg.stop_reason),
            model=str(msg.model),
            input_tokens=int(usage.input_tokens or 0),
            output_tokens=int(usage.output_tokens or 0),
            cache_read_tokens=int(getattr(usage, "cache_read_input_tokens", 0) or 0),
        )
