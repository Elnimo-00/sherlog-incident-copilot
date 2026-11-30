"""Provider protocol and the message shapes shared by every provider.

Messages and content blocks use the Anthropic Messages API wire format (plain dicts), so
the Anthropic provider passes them through untouched (thinking blocks included) and the
offline/scripted providers speak exactly the same tool-use protocol.
"""

from __future__ import annotations

import json
from typing import Any, Protocol

from pydantic import BaseModel, ConfigDict, Field

Block = dict[str, Any]
Message = dict[str, Any]


class ToolSpec(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str
    description: str
    input_schema: dict[str, Any]

    def wire(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "description": self.description,
            "input_schema": self.input_schema,
        }


class LLMRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    purpose: str  # which workflow step is asking (hypothesize, test, diagnose, ...)
    system: str
    messages: list[Message]
    tools: list[ToolSpec] = Field(default_factory=list)
    max_tokens: int = 16000
    # Structured-output tool the model must end with. Sonnet 5.5 rejects forced
    # tool_choice, so this is enforced by instruction + validation + repair, not the API.
    final_tool: str | None = None


class LLMResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    content: list[Block]
    stop_reason: str
    model: str
    input_tokens: int = 0
    output_tokens: int = 0
    cache_read_tokens: int = 0

    def tool_uses(self) -> list[Block]:
        return [b for b in self.content if b.get("type") == "tool_use"]

    def text(self) -> str:
        return "\n".join(str(b.get("text", "")) for b in self.content if b.get("type") == "text")


class Provider(Protocol):
    name: str
    model: str

    def complete(self, request: LLMRequest) -> LLMResponse: ...


class ProviderError(RuntimeError):
    pass


class RefusalError(ProviderError):
    pass


def estimate_tokens(obj: Any) -> int:
    """Rough token count (~4 chars/token) for providers that do not report usage."""
    return max(1, len(json.dumps(obj, default=str)) // 4)


def tool_result(tool_use_id: str, content: Any, is_error: bool = False) -> Block:
    text = content if isinstance(content, str) else json.dumps(content, default=str)
    block: Block = {"type": "tool_result", "tool_use_id": tool_use_id, "content": text}
    if is_error:
        block["is_error"] = True
    return block
