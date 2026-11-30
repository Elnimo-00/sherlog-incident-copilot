"""LLMClient: every model call goes through here (budget check, trace span, cost)."""

from __future__ import annotations

from sherlog.engine.budget import Budget
from sherlog.engine.tracing import Tracer
from sherlog.llm.base import LLMRequest, LLMResponse, Provider, estimate_tokens
from sherlog.llm.pricing import estimate_cost


class LLMClient:
    def __init__(self, provider: Provider, tracer: Tracer, budget: Budget) -> None:
        self.provider = provider
        self.tracer = tracer
        self.budget = budget

    @property
    def model(self) -> str:
        return self.provider.model

    def call(self, request: LLMRequest) -> LLMResponse:
        self.budget.check_llm()
        with self.tracer.span(
            "llm", request.purpose, provider=self.provider.name, model=self.provider.model
        ) as span:
            span.set(
                request={
                    "system": request.system,
                    "messages": request.messages,
                    "tools": [t.name for t in request.tools],
                }
            )
            resp = self.provider.complete(request)
            in_tok = resp.input_tokens or estimate_tokens(request.messages)
            out_tok = resp.output_tokens or estimate_tokens(resp.content)
            estimated = resp.input_tokens == 0
            cost = estimate_cost(
                resp.model if self.provider.name == "anthropic" else "",
                in_tok,
                out_tok,
                resp.cache_read_tokens,
            )
            span.set(
                response=resp.content,
                stop_reason=resp.stop_reason,
                input_tokens=in_tok,
                output_tokens=out_tok,
                cache_read_tokens=resp.cache_read_tokens,
                tokens_estimated=estimated,
                cost_usd=round(cost, 6),
            )
        self.budget.charge_llm(in_tok + out_tok)
        return resp
