"""The per-turn mechanics of the plan -> act -> observe loop: Planner,
ToolRouter, ResultInterpreter (see graph.py's module docstring for what
each one does and why they're plain functions, not separate LangGraph
nodes).

Factored out of graph.py into their own module so agent/delegation.py's
specialist sub-loops can reuse them — a specialist's turn is not a
different KIND of turn, just one driven by a narrower system prompt/
tool list/allowed_tools restriction, not a reimplementation. This also
breaks what would otherwise be a circular import (graph.py needs
delegation.py's run_specialist_subloop; delegation.py needs these):
both graph.py and delegation.py import from here, neither imports the
other's own module-level code.
"""

from __future__ import annotations

import concurrent.futures

from d3m0n.agent.events import EventLog
from d3m0n.agent.prompts import SYSTEM_PROMPT
from d3m0n.config import SETTINGS
from d3m0n.safety import OutOfScopeError, Scope
from d3m0n.tools.registry import TOOL_SCHEMAS, run_tool

_SYSTEM_BLOCKS = [{"type": "text", "text": SYSTEM_PROMPT, "cache_control": {"type": "ephemeral"}}]

# Cache the tool schema array too — it's static for the whole run, and
# sixteen tool definitions add up to real tokens resent every turn
# otherwise. This is the DEFAULT tools list _planner_step falls back to;
# graph.py's top-level orchestrator always passes its own (this list plus
# delegate_to_specialist) explicitly rather than relying on this default,
# precisely because which tools are visible is safety-relevant, not
# something to leave implicit.
_TOOLS_WITH_CACHE: list[dict] = [dict(t) for t in TOOL_SCHEMAS]
if _TOOLS_WITH_CACHE:
    _TOOLS_WITH_CACHE[-1] = {**_TOOLS_WITH_CACHE[-1], "cache_control": {"type": "ephemeral"}}


def _set_cache_breakpoint(state: dict) -> None:
    """Move the single rolling cache breakpoint to the end of the message
    history as it stands right now (everything settled before this turn's
    new content). Anthropic matches the longest previously-cached prefix, so
    moving one breakpoint forward each turn is enough to get incremental
    caching across the whole loop — there's no need to keep re-marking every
    earlier point.
    """
    prev = state.get("cache_breakpoint")
    if prev is not None:
        msg_idx, block_idx = prev
        try:
            state["messages"][msg_idx]["content"][block_idx].pop("cache_control", None)
        except (IndexError, KeyError, TypeError):
            pass

    if not state["messages"]:
        return
    last_msg = state["messages"][-1]
    content = last_msg["content"]
    if isinstance(content, str):
        content = [{"type": "text", "text": content}]
        last_msg["content"] = content
    if not content:
        return
    content[-1]["cache_control"] = {"type": "ephemeral"}
    state["cache_breakpoint"] = (len(state["messages"]) - 1, len(content) - 1)


def _summarize_result(result: dict) -> str:
    """Cap how many characters of a tool result go back into the LLM's
    context. The full, untruncated result still lands in `findings` (and
    therefore in the final JSON report) — this only controls what gets
    re-sent, and re-priced, on every subsequent turn."""
    text = str(result)
    limit = SETTINGS.max_result_chars
    if len(text) <= limit:
        return text
    omitted = len(text) - limit
    return f"{text[:limit]}\n...[truncated {omitted} chars; full result is in the run's findings report]"


def _run_one(
    call, scope: Scope, allowed_tools: frozenset[str] | None = None
) -> tuple[dict | None, OutOfScopeError | None]:
    try:
        return run_tool(call.name, call.input, scope, allowed_tools=allowed_tools), None
    except OutOfScopeError as exc:
        return None, exc


def _planner_step(client, state: dict, system=None, tools=None):
    """The Planner: ask the model what to do next given the conversation
    so far, and record its raw response into state. Returns the raw
    response object (its .content list of blocks) so the caller can
    decide what, if anything, needs executing.

    `system`/`tools` default to the full base prompt/16-tool list, but a
    caller driving a restricted sub-loop (a specialist, via
    agent/delegation.py) always passes its own narrower versions
    explicitly — see module docstring."""
    if system is None:
        system = _SYSTEM_BLOCKS
    if tools is None:
        tools = _TOOLS_WITH_CACHE
    _set_cache_breakpoint(state)
    response = client.messages.create(
        model=SETTINGS.model,
        max_tokens=3072,
        system=system,
        tools=tools,
        messages=state["messages"],
    )
    assistant_content = [block.model_dump() for block in response.content]
    state["messages"].append({"role": "assistant", "content": assistant_content})
    state["step"] += 1
    return response


def _tool_router(
    exec_calls: list, scope: Scope, allowed_tools: frozenset[str] | None = None
) -> list[tuple[dict | None, OutOfScopeError | None]]:
    """The ToolRouter: dispatch every non-finish tool call the Planner
    just proposed, through registry.run_tool() (which itself gates every
    call through a PolicyEngine — see policy.py). Independent calls the
    model batched into one turn run concurrently, since they're all
    I/O-bound (sockets/subprocesses) — a real wall-clock win, not just
    bookkeeping. `allowed_tools`, when given, is enforced by run_tool()
    itself, independently of what tools the caller's system prompt
    mentioned — see registry.run_tool's docstring."""
    if not exec_calls:
        return []
    with concurrent.futures.ThreadPoolExecutor(max_workers=min(8, len(exec_calls))) as pool:
        return list(pool.map(lambda c: _run_one(c, scope, allowed_tools), exec_calls))


def _result_interpreter(
    exec_calls: list,
    exec_outcomes: list[tuple[dict | None, OutOfScopeError | None]],
    finish_call,
    state: dict,
    event_log: EventLog | None,
) -> list[dict]:
    """The ResultInterpreter: turn the ToolRouter's raw outcomes into the
    tool_result content blocks the model sees next, record each
    successful call as a finding, and log every outcome. Also handles
    the finish call's bookkeeping (state["done"]/state["summary"]),
    since that's just one more kind of result to interpret."""
    tool_results = []
    for call, (result, exc) in zip(exec_calls, exec_outcomes):
        target = call.input.get("target", "")
        if exc is not None:
            content = f"BLOCKED by scope enforcement: {exc}"
            if event_log is not None:
                event_log.emit(
                    "tool_done",
                    step=state["step"],
                    tool=call.name,
                    target=target,
                    ok=False,
                    note="blocked by scope enforcement",
                )
        else:
            state["findings"].append({"tool": call.name, "input": call.input, "result": result})
            content = _summarize_result(result)
            if event_log is not None:
                ok = "error" not in result
                note = str(result.get("error", "")) if not ok else _short_note(call.name, result)
                event_log.emit(
                    "tool_done",
                    step=state["step"],
                    tool=call.name,
                    target=target,
                    ok=ok,
                    note=note[:120],
                )
        tool_results.append({"type": "tool_result", "tool_use_id": call.id, "content": content})

    if finish_call is not None:
        state["done"] = True
        state["summary"] = finish_call.input.get("summary", "")
        tool_results.append(
            {"type": "tool_result", "tool_use_id": finish_call.id, "content": "Run finished."}
        )

    return tool_results


def _short_note(tool_name: str, result: dict) -> str:
    """One-line human summary of a successful tool result, for the live TUI."""
    if tool_name == "subfinder_scan":
        return f"{result.get('count', 0)} subdomains"
    if tool_name == "nuclei_scan":
        return f"{result.get('count', 0)} template matches"
    if tool_name == "ffuf_scan":
        return f"{result.get('count', 0)} paths found"
    if tool_name == "http_probe":
        return f"HTTP {result.get('status')} — {result.get('server') or 'no server header'}"
    if tool_name == "httpx_probe":
        n = result.get("count", 0)
        first = (result.get("results") or [{}])[0]
        return f"{n} probed — HTTP {first.get('status_code')} {first.get('webserver') or ''}".strip()
    if tool_name == "tls_info":
        return f"expires in {result.get('expires_in_days')}d"
    if tool_name == "burp_scan":
        note = f"{result.get('issue_count', 0)} Burp issues ({result.get('status')})"
        high_or_above = sum(
            1 for i in result.get("issues", []) if (i.get("severity_score") or 0) >= 3
        )
        if high_or_above:
            note += f", {high_or_above} high/critical"
        return note
    if tool_name == "burp_traffic_review":
        return f"{result.get('items_flagged', 0)} flagged of {result.get('items_total', 0)}"
    if tool_name == "idor_check":
        sim = result.get("a_vs_b_body_similarity")
        note = f"A/B similarity {sim}" if sim is not None else "compared"
        enum = result.get("enumeration", {})
        if "probes" in enum:
            note += f", {len(enum['probes'])} ids enumerated"
        return note
    if tool_name == "crawl_site":
        return f"{result.get('pages_visited', 0)} pages, {len(result.get('forms_found', []))} forms"
    if tool_name == "js_secrets_scan":
        high = sum(1 for f in result.get("findings", []) if f.get("confidence") == "high")
        note = f"{result.get('finding_count', 0)} pattern matches"
        if high:
            note += f" ({high} high-confidence)"
        filtered = result.get("filtered_placeholder_count", 0)
        if filtered:
            note += f", {filtered} placeholders filtered"
        return note
    if tool_name == "graphql_introspect":
        return "introspection ENABLED" if result.get("introspection_enabled") else "introspection off"
    if tool_name == "cors_check":
        flags = result.get("flags", [])
        return f"{len(flags)} CORS flags: {', '.join(flags)}" if flags else "no CORS flags"
    if tool_name == "security_headers_check":
        note = f"{result.get('finding_count', 0)} header findings"
        if result.get("clickjacking", {}).get("likely_frameable"):
            note += ", likely frameable"
        return note
    if tool_name == "subdomain_takeover_check":
        if not result.get("matches_known_service"):
            return "no known-provider CNAME"
        return f"{result.get('service')}: {result.get('fingerprint_check')}"
    return "ok"
