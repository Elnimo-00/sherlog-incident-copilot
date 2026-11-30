"""Structured outputs via tool use, with a validation-repair loop.

The Pydantic model's JSON schema (with $refs inlined) becomes the input schema of a
single "final answer" tool. The model's tool input is validated with Pydantic; on
failure the validation error goes back as an `is_error` tool_result and the model
retries. `run_tool_loop` generalises this to an agent loop with read-only tools.
"""

from __future__ import annotations

import copy
from collections.abc import Callable
from typing import Any, TypeVar

from pydantic import BaseModel, ValidationError

from sherlog.llm.base import Block, LLMRequest, Message, ToolSpec, tool_result
from sherlog.llm.client import LLMClient

T = TypeVar("T", bound=BaseModel)


class StructuredOutputError(RuntimeError):
    pass


def inline_refs(schema: dict[str, Any]) -> dict[str, Any]:
    """Resolve local `#/$defs/...` references so the schema is self-contained."""
    defs = schema.get("$defs", {})

    def resolve(node: Any, stack: tuple[str, ...]) -> Any:
        if isinstance(node, dict):
            ref = node.get("$ref")
            if isinstance(ref, str) and ref.startswith("#/$defs/"):
                name = ref.split("/")[-1]
                if name in stack:
                    raise ValueError(f"recursive schema via {name!r} cannot be inlined")
                target = copy.deepcopy(defs[name])
                extra = {k: v for k, v in node.items() if k != "$ref"}
                return resolve({**target, **extra}, (*stack, name))
            return {k: resolve(v, stack) for k, v in node.items() if k != "$defs"}
        if isinstance(node, list):
            return [resolve(v, stack) for v in node]
        return node

    out = resolve(schema, ())
    assert isinstance(out, dict)
    return out


def tool_for(model_cls: type[BaseModel], name: str, description: str) -> ToolSpec:
    return ToolSpec(
        name=name, description=description, input_schema=inline_refs(model_cls.model_json_schema())
    )


def _format_error(err: ValidationError) -> str:
    lines = [f"{'.'.join(str(p) for p in e['loc']) or '<root>'}: {e['msg']}" for e in err.errors()]
    return "Your tool input failed validation. Fix these and call the tool again:\n" + "\n".join(
        lines
    )


ToolHandler = Callable[[dict[str, Any]], Any]


def run_tool_loop(
    llm: LLMClient,
    *,
    purpose: str,
    system: str,
    messages: list[Message],
    output_model: type[T],
    final_tool: str,
    final_description: str,
    tools: dict[str, tuple[ToolSpec, ToolHandler]] | None = None,
    max_turns: int = 12,
    max_repairs: int = 2,
    validate: Callable[[T], str | None] | None = None,
) -> tuple[T, list[Message]]:
    """Run until the model calls `final_tool` with valid input.

    Read-only tools are executed and their results returned in a single user turn
    (all tool_results for one assistant turn go together). A handler exception becomes an
    `is_error` tool_result so the model can correct its arguments. `validate` adds
    semantic checks beyond the schema; a non-None message is treated like a schema error.
    """
    tools = tools or {}
    final = tool_for(output_model, final_tool, final_description)
    specs = [spec for spec, _ in tools.values()] + [final]
    history = list(messages)
    repairs = 0
    for _ in range(max_turns):
        resp = llm.call(
            LLMRequest(
                purpose=purpose, system=system, messages=history, tools=specs, final_tool=final_tool
            )
        )
        history.append({"role": "assistant", "content": resp.content})
        uses = resp.tool_uses()
        if not uses:
            repairs += 1
            if repairs > max_repairs:
                raise StructuredOutputError(f"{purpose}: model never called {final_tool}")
            history.append(
                {
                    "role": "user",
                    "content": [
                        {
                            "type": "text",
                            "text": f"Call the `{final_tool}` tool now with your answer.",
                        }
                    ],
                }
            )
            continue
        results: list[Block] = []
        parsed: T | None = None
        for use in uses:
            name, args, uid = use["name"], use.get("input") or {}, use["id"]
            if name == final_tool:
                try:
                    candidate = output_model.model_validate(args)
                    problem = validate(candidate) if validate else None
                    if problem:
                        raise ValueError(problem)
                    parsed = candidate
                    results.append(tool_result(uid, "accepted"))
                except ValidationError as err:
                    repairs += 1
                    results.append(tool_result(uid, _format_error(err), is_error=True))
                except ValueError as err:
                    repairs += 1
                    results.append(tool_result(uid, f"Rejected: {err}", is_error=True))
            elif name in tools:
                try:
                    results.append(tool_result(uid, tools[name][1](args)))
                except Exception as err:
                    results.append(tool_result(uid, f"{type(err).__name__}: {err}", is_error=True))
            else:
                results.append(tool_result(uid, f"unknown tool {name!r}", is_error=True))
        history.append({"role": "user", "content": results})
        if parsed is not None:
            return parsed, history
        if repairs > max_repairs:
            raise StructuredOutputError(
                f"{purpose}: output still invalid after {max_repairs} repairs"
            )
    raise StructuredOutputError(f"{purpose}: no final answer within {max_turns} turns")


def structured_call(
    llm: LLMClient,
    *,
    purpose: str,
    system: str,
    user: str,
    output_model: type[T],
    tool_name: str,
    description: str,
    max_repairs: int = 2,
    validate: Callable[[T], str | None] | None = None,
) -> T:
    out, _ = run_tool_loop(
        llm,
        purpose=purpose,
        system=system,
        messages=[{"role": "user", "content": user}],
        output_model=output_model,
        final_tool=tool_name,
        final_description=description,
        max_turns=max_repairs + 2,
        max_repairs=max_repairs,
        validate=validate,
    )
    return out
