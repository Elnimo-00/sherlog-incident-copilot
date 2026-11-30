from __future__ import annotations

import json
from typing import Any

import anthropic
import httpx2
import pytest
from pydantic import BaseModel, Field

from sherlog.engine.budget import Budget, BudgetExceeded
from sherlog.engine.tracing import Tracer
from sherlog.llm.anthropic_provider import AnthropicProvider
from sherlog.llm.base import LLMRequest, ProviderError, RefusalError, ToolSpec
from sherlog.llm.client import LLMClient
from sherlog.llm.scripted import ScriptedProvider, text_reply, tool_call, tool_calls
from sherlog.llm.structured import (
    StructuredOutputError,
    inline_refs,
    run_tool_loop,
    structured_call,
)


class Inner(BaseModel):
    name: str
    score: float = Field(ge=0, le=1)


class Out(BaseModel):
    items: list[Inner]
    note: str


def client(provider: Any, **budget: int) -> LLMClient:
    return LLMClient(provider, Tracer("t", None), Budget(**budget))


def test_inline_refs_removes_defs() -> None:
    schema = inline_refs(Out.model_json_schema())
    assert "$defs" not in json.dumps(schema)
    assert schema["properties"]["items"]["items"]["properties"]["score"]["maximum"] == 1


def test_structured_output_repairs_validation_error() -> None:
    p = ScriptedProvider(
        [
            tool_call("answer", {"items": [{"name": "a", "score": 7}], "note": "x"}),
            tool_call("answer", {"items": [{"name": "a", "score": 0.7}], "note": "x"}),
        ]
    )
    out = structured_call(
        client(p),
        purpose="t",
        system="s",
        user="u",
        output_model=Out,
        tool_name="answer",
        description="d",
    )
    assert out.items[0].score == 0.7
    repair_turn = p.requests[1].messages[-1]["content"][0]
    assert repair_turn["is_error"] is True
    assert "items.0.score" in repair_turn["content"]


def test_structured_output_nudges_when_no_tool_called() -> None:
    p = ScriptedProvider(
        [text_reply("thinking out loud"), tool_call("answer", {"items": [], "note": "ok"})]
    )
    out = structured_call(
        client(p),
        purpose="t",
        system="s",
        user="u",
        output_model=Out,
        tool_name="answer",
        description="d",
    )
    assert out.note == "ok"
    assert "Call the `answer` tool" in p.requests[1].messages[-1]["content"][0]["text"]


def test_structured_output_gives_up_after_repairs() -> None:
    bad = tool_call("answer", {"note": 3})
    p = ScriptedProvider([bad, bad, bad, bad])
    with pytest.raises(StructuredOutputError):
        structured_call(
            client(p),
            purpose="t",
            system="s",
            user="u",
            output_model=Out,
            tool_name="answer",
            description="d",
            max_repairs=2,
        )


def test_semantic_validator_feeds_back() -> None:
    p = ScriptedProvider(
        [
            tool_call("answer", {"items": [], "note": "bad"}),
            tool_call("answer", {"items": [], "note": "good"}),
        ]
    )
    out = structured_call(
        client(p),
        purpose="t",
        system="s",
        user="u",
        output_model=Out,
        tool_name="answer",
        description="d",
        validate=lambda o: "note must be good" if o.note != "good" else None,
    )
    assert out.note == "good"
    assert "note must be good" in p.requests[1].messages[-1]["content"][0]["content"]


def test_tool_loop_runs_tools_and_reports_handler_errors() -> None:
    calls: list[dict[str, Any]] = []

    def lookup(args: dict[str, Any]) -> dict[str, Any]:
        calls.append(args)
        if args["q"] == "bad":
            raise ValueError("bad query")
        return {"hits": 3}

    spec = ToolSpec(name="lookup", description="d", input_schema={"type": "object"})
    p = ScriptedProvider(
        [
            tool_calls(("lookup", {"q": "ok"}), ("lookup", {"q": "bad"})),
            tool_call("answer", {"items": [], "note": "done"}),
        ]
    )
    out, _history = run_tool_loop(
        client(p),
        purpose="test",
        system="s",
        messages=[{"role": "user", "content": "go"}],
        output_model=Out,
        final_tool="answer",
        final_description="d",
        tools={"lookup": (spec, lookup)},
    )
    assert out.note == "done" and len(calls) == 2
    results = p.requests[1].messages[-1]["content"]
    assert len(results) == 2  # both results returned in ONE user turn
    assert json.loads(results[0]["content"]) == {"hits": 3}
    assert results[1]["is_error"] and "bad query" in results[1]["content"]


def test_budget_stops_llm_calls() -> None:
    p = ScriptedProvider(fallback=lambda r: text_reply("hi"))
    c = client(p, max_llm_calls=1)
    c.call(LLMRequest(purpose="x", system="s", messages=[]))
    with pytest.raises(BudgetExceeded):
        c.call(LLMRequest(purpose="x", system="s", messages=[]))


# ---------------------------------------------------------------- Anthropic provider
def _msg(content: list[dict[str, Any]], stop: str = "tool_use") -> dict[str, Any]:
    return {
        "id": "msg_1",
        "type": "message",
        "role": "assistant",
        "model": "claude-sonnet-5-5",
        "content": content,
        "stop_reason": stop,
        "stop_sequence": None,
        "usage": {"input_tokens": 120, "output_tokens": 30, "cache_read_input_tokens": 80},
    }


class Server:
    def __init__(self, responses: list[httpx2.Response]) -> None:
        self.responses = responses
        self.requests: list[httpx2.Request] = []

    def __call__(self, request: httpx2.Request) -> httpx2.Response:
        self.requests.append(request)
        return self.responses.pop(0)


def provider(server: Server, **kw: Any) -> tuple[AnthropicProvider, list[float]]:
    sleeps: list[float] = []
    sdk = anthropic.Anthropic(
        api_key="test-key",
        max_retries=0,
        http_client=anthropic.DefaultHttpxClient(transport=httpx2.MockTransport(server)),
    )
    return AnthropicProvider("claude-sonnet-5-5", client=sdk, sleep=sleeps.append, **kw), sleeps


REQ = LLMRequest(
    purpose="hypothesize",
    system="You are an SRE.",
    messages=[{"role": "user", "content": "alert"}],
    tools=[ToolSpec(name="submit", description="d", input_schema={"type": "object"})],
    final_tool="submit",
)


def test_anthropic_request_shape_and_response_parsing() -> None:
    content = [
        {"type": "thinking", "thinking": "", "signature": "sig123"},
        {"type": "tool_use", "id": "toolu_1", "name": "submit", "input": {"a": 1}},
    ]
    server = Server([httpx2.Response(200, json=_msg(content))])
    p, _ = provider(server)
    resp = p.complete(REQ)
    body = json.loads(server.requests[0].content)
    assert body["model"] == "claude-sonnet-5-5"
    assert body["tool_choice"] == {"type": "auto"}  # Sonnet 5.5 rejects forced tool_choice
    assert body["tools"][0]["name"] == "submit"
    assert body["fallbacks"] == "default"
    assert "server-side-fallback-2026-07-01" in server.requests[0].headers["anthropic-beta"]
    assert body["system"][0]["cache_control"] == {"type": "ephemeral"}
    assert "`submit` tool" in body["system"][0]["text"]
    assert body["output_config"] == {"effort": "medium"}
    # thinking block kept verbatim so it can be sent back next turn
    assert resp.content[0] == {"type": "thinking", "thinking": "", "signature": "sig123"}
    assert resp.tool_uses()[0]["input"] == {"a": 1}
    assert (resp.input_tokens, resp.output_tokens, resp.cache_read_tokens) == (120, 30, 80)


def test_anthropic_retries_429_honouring_retry_after_and_529() -> None:
    err = {"type": "error", "error": {"type": "rate_limit_error", "message": "slow down"}}
    over = {"type": "error", "error": {"type": "overloaded_error", "message": "overloaded"}}
    server = Server(
        [
            httpx2.Response(429, json=err, headers={"retry-after": "3"}),
            httpx2.Response(529, json=over),
            httpx2.Response(503, json=over),
            httpx2.Response(200, json=_msg([{"type": "text", "text": "ok"}], "end_turn")),
        ]
    )
    p, sleeps = provider(server, base_delay=0.5)
    assert p.complete(REQ).text() == "ok"
    assert len(server.requests) == 4
    assert sleeps[0] == 3.0
    assert 1.0 <= sleeps[1] <= 1.3 and 2.0 <= sleeps[2] <= 2.3  # exponential backoff


def test_anthropic_does_not_retry_400() -> None:
    err = {"type": "error", "error": {"type": "invalid_request_error", "message": "bad"}}
    server = Server([httpx2.Response(400, json=err)])
    p, sleeps = provider(server)
    with pytest.raises(ProviderError, match="400"):
        p.complete(REQ)
    assert len(server.requests) == 1 and not sleeps


def test_anthropic_gives_up_after_max_retries() -> None:
    over = {"type": "error", "error": {"type": "overloaded_error", "message": "overloaded"}}
    server = Server([httpx2.Response(529, json=over) for _ in range(3)])
    p, sleeps = provider(server, max_retries=2)
    with pytest.raises(ProviderError, match="after 3 attempts"):
        p.complete(REQ)
    assert len(sleeps) == 2


def test_anthropic_refusal_raises() -> None:
    server = Server(
        [
            httpx2.Response(
                200,
                json={
                    **_msg([], "refusal"),
                    "stop_details": {"type": "refusal", "category": "cyber", "explanation": "x"},
                },
            )
        ]
    )
    p, _ = provider(server)
    with pytest.raises(RefusalError, match="cyber"):
        p.complete(REQ)


def test_fallbacks_can_be_disabled() -> None:
    server = Server([httpx2.Response(200, json=_msg([{"type": "text", "text": "ok"}], "end_turn"))])
    p, _ = provider(server, fallbacks=False)
    p.complete(REQ)
    assert "fallbacks" not in json.loads(server.requests[0].content)
    assert "server-side-fallback" not in server.requests[0].headers.get("anthropic-beta", "")


def test_llm_client_traces_cost() -> None:
    server = Server([httpx2.Response(200, json=_msg([{"type": "text", "text": "ok"}], "end_turn"))])
    p, _ = provider(server)
    tracer = Tracer("r", None)
    LLMClient(p, tracer, Budget()).call(REQ)
    span = tracer.records[-1]
    assert span["kind"] == "llm" and span["attrs"]["input_tokens"] == 120
    assert span["attrs"]["cost_usd"] > 0
