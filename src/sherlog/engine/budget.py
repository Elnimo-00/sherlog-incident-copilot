"""Per-run budgets. Exceeding one raises, which the graph routes to escalate."""

from __future__ import annotations

from pydantic import BaseModel, ConfigDict


class BudgetExceeded(RuntimeError):
    pass


class Usage(BaseModel):
    model_config = ConfigDict(extra="forbid")

    llm_calls: int = 0
    tool_calls: int = 0
    tokens: int = 0


class Budget:
    def __init__(
        self,
        max_llm_calls: int = 40,
        max_tool_calls: int = 150,
        max_tokens: int = 600_000,
        usage: Usage | None = None,
    ) -> None:
        self.max_llm_calls = max_llm_calls
        self.max_tool_calls = max_tool_calls
        self.max_tokens = max_tokens
        self.usage = usage.model_copy() if usage else Usage()

    def charge_llm(self, tokens: int) -> None:
        if self.usage.llm_calls + 1 > self.max_llm_calls:
            raise BudgetExceeded(f"LLM call budget exhausted ({self.max_llm_calls})")
        self.usage.llm_calls += 1
        self.usage.tokens += tokens
        if self.usage.tokens > self.max_tokens:
            raise BudgetExceeded(
                f"token budget exhausted ({self.usage.tokens} > {self.max_tokens})"
            )

    def check_llm(self) -> None:
        if self.usage.llm_calls >= self.max_llm_calls:
            raise BudgetExceeded(f"LLM call budget exhausted ({self.max_llm_calls})")

    def charge_tool(self) -> None:
        if self.usage.tool_calls + 1 > self.max_tool_calls:
            raise BudgetExceeded(f"tool call budget exhausted ({self.max_tool_calls})")
        self.usage.tool_calls += 1
