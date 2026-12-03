"""The plan -> act -> observe -> decide loop, built on LangGraph.

Claude does the planning (via tool use); `tools.registry.run_tool` does the
acting, with a PolicyEngine (policy.py) as the hard boundary around what
Claude's plan is actually allowed to touch.

Each turn of the loop is three named steps, in order:
  Planner    (_planner_step)      ask the model what to do next
  ToolRouter (_tool_router)        dispatch what it proposed, concurrently
  ResultInterpreter (_result_interpreter)  turn outcomes into tool_results,
                                            findings, and event-log entries

These live in agent/loop_steps.py as plain, independently-testable
FUNCTIONS, called in sequence from ONE LangGraph node (`plan_and_act`
below) — deliberately not three separate graph nodes. Splitting them
into real graph nodes would mean threading the model's in-flight
proposed tool calls and their raw outcomes through AgentState as new
transient fields, which (a) only works in-memory today because nothing
here is serialized between nodes (add a checkpointer later and those
fields would need to become plain JSON-able dicts, not raw SDK block
objects) and (b) buys little beyond cosmetic graph shape, since nothing
here currently uses LangGraph's own per-node checkpointing/
visualization. Named functions get the same clarity and testability
without that risk to the most exercised part of this project.

Those same three functions are also reused, unchanged, by
agent/delegation.py's specialist sub-loops — the top-level orchestrator
here and a specialist sub-agent are the same KIND of loop, just driven
by a different (system prompt, tool list, allowed_tools) triple. The
top-level loop's own tool list (_ORCHESTRATOR_TOOLS, below) is the
normal 16-tool registry plus one more pseudo-tool, delegate_to_specialist
— visible only here, never inside a specialist's own tool list, which
is what actually prevents a specialist from delegating further.

Two efficiency features live in loop_steps.py, on top of a plain linear
loop:

1. Independent tool calls the model batches into one response are executed
   concurrently (they're all I/O-bound: sockets/subprocesses), so a turn
   with several checks takes roughly as long as the slowest one, not the
   sum of all of them.
2. A rolling prompt-cache breakpoint is kept on the message history, on top
   of static breakpoints on the system prompt and tool schemas, so a long
   run pays full price for new content each turn instead of re-pricing the
   whole growing conversation every single step.
"""

from __future__ import annotations

import json
import os
from datetime import datetime, timezone

import anthropic
from langgraph.graph import END, StateGraph

from d3m0n.agent.backends import OpenAICompatibleClient
from d3m0n.agent.blackboard import POST_HINT_TOOL_SCHEMA, handle_post_hint_call, render_hints
from d3m0n.agent.defense_mapper import run_defense_mapper
from d3m0n.agent.poc_generator import run_poc_generator
from d3m0n.agent.delegation import DELEGATE_TOOL_SCHEMA, run_specialist_subloop
from d3m0n.agent.events import EventLog
from d3m0n.agent.loop_steps import (
    _planner_step,
    _result_interpreter,
    _run_one,  # noqa: F401 - re-exported for backward-compat test access (graph_mod._run_one)
    _short_note,  # noqa: F401 - re-exported for backward-compat test access
    _summarize_result,  # noqa: F401 - re-exported for backward-compat test access
    _tool_router,
)
from d3m0n.agent.prompts import CRITIC_SYSTEM_PROMPT, objective_prompt
from d3m0n.agent.retry import RetryingClient
from d3m0n.agent.state import AgentState
from d3m0n.config import SETTINGS
from d3m0n.policy import redact_known_secrets
from d3m0n.safety import OutOfScopeError, Scope, parse_scope
from d3m0n.tools.registry import TOOL_SCHEMAS

# The top-level orchestrator's own tool list: every registered tool plus
# delegate_to_specialist and post_hint. Built fresh here (not by appending
# to loop_steps._TOOLS_WITH_CACHE) so the cache_control marker lands on the
# true last entry of THIS list, not the 16-tool list's old last entry.
_ORCHESTRATOR_TOOLS: list[dict] = [dict(t) for t in TOOL_SCHEMAS] + [
    dict(DELEGATE_TOOL_SCHEMA),
    dict(POST_HINT_TOOL_SCHEMA),
]
if _ORCHESTRATOR_TOOLS:
    _ORCHESTRATOR_TOOLS[-1] = {**_ORCHESTRATOR_TOOLS[-1], "cache_control": {"type": "ephemeral"}}


def _client():
    """Returns whichever backend is configured, wrapped in a
    RetryingClient (agent/retry.py) so every .messages.create call —
    main loop, specialist sub-loops, and the critic/defense/PoC passes —
    survives transient API errors. Both backends duck-type
    anthropic.Anthropic()'s surface (.messages.create(...) -> something
    with a .content list of blocks), and so does the retry wrapper, so
    nothing below this function needs to know or care which one it got.
    """
    if SETTINGS.backend == "local":
        if not SETTINGS.local_model_url:
            raise RuntimeError(
                "D3M0N_BACKEND=local requires D3M0N_LOCAL_MODEL_URL to be set (e.g. "
                "http://localhost:11434/v1 for Ollama) — see the README's "
                "'Running without an API key' section."
            )
        inner = OpenAICompatibleClient(
            SETTINGS.local_model_url, SETTINGS.local_model_api_key or "not-needed"
        )
    elif SETTINGS.backend != "anthropic":
        raise RuntimeError(f"Unknown D3M0N_BACKEND {SETTINGS.backend!r}; use 'anthropic' or 'local'.")
    elif not SETTINGS.anthropic_api_key:
        raise RuntimeError(
            "ANTHROPIC_API_KEY is not set. Set D3M0N_BACKEND=local (with D3M0N_LOCAL_MODEL_URL) "
            "to run against a self-hosted model instead — see the README's "
            "'Running without an API key' section."
        )
    else:
        inner = anthropic.Anthropic(api_key=SETTINGS.anthropic_api_key)
    return RetryingClient(inner, SETTINGS.max_retries, SETTINGS.retry_base_delay_s)


_CRITIC_FINDINGS_CHAR_LIMIT = 60_000


def _findings_for_critic(findings: list[dict]) -> str:
    """Serialize findings for the one-shot critic call — a much larger
    budget than _summarize_result's per-step cap, since this runs once
    at the end over everything, not once per turn over the growing
    conversation."""
    text = json.dumps(findings, default=str)
    if len(text) <= _CRITIC_FINDINGS_CHAR_LIMIT:
        return text
    omitted = len(text) - _CRITIC_FINDINGS_CHAR_LIMIT
    return f"{text[:_CRITIC_FINDINGS_CHAR_LIMIT]}\n...[truncated {omitted} chars]"


def run_critic_pass(objective: str, scope_raw: str, draft_summary: str, findings: list[dict]) -> str:
    """One extra, non-tool-use Claude call that skeptically reviews the
    draft summary against the actual findings before the report is
    written. Returns the (possibly revised) summary. Never raises —
    falls back to the draft summary unchanged on any failure, since a
    broken self-review must never break a run that otherwise succeeded."""
    try:
        client = _client()
        response = client.messages.create(
            model=SETTINGS.model,
            max_tokens=2048,
            system=CRITIC_SYSTEM_PROMPT,
            messages=[
                {
                    "role": "user",
                    "content": (
                        f"Objective: {objective}\nScope: {scope_raw}\n\n"
                        f"Draft summary:\n{draft_summary}\n\n"
                        f"Actual tool findings:\n{_findings_for_critic(findings)}"
                    ),
                }
            ],
        )
        revised = "\n".join(b.text for b in response.content if b.type == "text").strip()
        return revised or draft_summary
    except Exception:  # noqa: BLE001 - a broken critic pass must never break the run
        return draft_summary


def _handle_delegate_call(call, scope: Scope, client, state: AgentState, event_log: EventLog | None) -> dict:
    """Runs one delegate_to_specialist call via agent/delegation.py's
    bounded sub-loop, merges its findings into the top-level findings
    list (each tagged "via_specialist"), logs it through the same
    step/tool_done event shape a normal tool call uses (as
    "delegate:<specialist>" — see graph.py's module docstring on why
    this doesn't need a new TUI-recognized event type for a first cut),
    and returns the tool_result content block for it."""
    specialist_name = call.input.get("specialist", "")
    task = call.input.get("task", "")
    target = call.input.get("target", "")

    if event_log is not None:
        event_log.emit(
            "step",
            step=state["step"],
            tools=[{"name": f"delegate:{specialist_name}", "target": target}],
        )

    # The specialist shares the orchestrator's blackboard list (same
    # object), so hints it posts are visible here afterwards. Snapshot the
    # length first so we can tell the orchestrator exactly which hints are
    # NEW from this delegation and worth acting on next.
    blackboard = state["blackboard"]
    hints_before = len(blackboard)
    result = run_specialist_subloop(
        specialist_name, task, target, scope, client, event_log, blackboard=blackboard
    )
    new_hints = blackboard[hints_before:]
    state["findings"].extend(
        {
            "tool": f["tool"],
            "input": f["input"],
            "result": f["result"],
            "via_specialist": f["via_specialist"],
        }
        for f in result["findings"]
    )

    if event_log is not None:
        ok = result["error"] is None
        note = result["error"] or f"{len(result['findings'])} findings, {result['steps_used']} steps"
        event_log.emit(
            "tool_done",
            step=state["step"],
            tool=f"delegate:{specialist_name}",
            target=target,
            ok=ok,
            note=note[:120],
        )

    if result["error"]:
        content = f"Specialist {specialist_name!r} failed: {result['error']}"
    else:
        content = (
            f"Specialist {specialist_name!r} finished ({result['steps_used']} steps, "
            f"{len(result['findings'])} findings): {result['summary']}"
        )
    if new_hints:
        content += (
            f"\n\nLeads it posted to the shared blackboard "
            f"(consider acting on these next):\n{render_hints(new_hints)}"
        )
    limit = SETTINGS.max_result_chars
    if len(content) > limit:
        content = f"{content[:limit]}\n...[truncated; full specialist findings are in the run's findings report]"
    return {"type": "tool_result", "tool_use_id": call.id, "content": content}


def build_graph(scope: Scope, event_log: EventLog | None = None, methodology_directive: str | None = None):
    client = _client()

    def plan_and_act(state: AgentState) -> AgentState:
        """One turn of the loop: Planner -> ToolRouter -> ResultInterpreter,
        plus delegate_to_specialist calls (handled separately — see
        _handle_delegate_call and agent/delegation.py, not routed through
        ToolRouter/registry.run_tool at all). Deliberately one LangGraph
        node calling named functions in sequence, not separate graph
        nodes — see the module docstring for why."""
        if state["step"] == 0:
            state["messages"].append(
                {
                    "role": "user",
                    "content": objective_prompt(
                        state["objective"], state["scope_raw"], methodology_directive
                    ),
                }
            )

        response = _planner_step(client, state, tools=_ORCHESTRATOR_TOOLS)

        tool_uses = [b for b in response.content if b.type == "tool_use"]
        if not tool_uses:
            # Plain-text response with no tool call; loop back around rather
            # than hang — should_continue still ends the run once the step
            # budget runs out if the model keeps doing this.
            return state

        finish_call = next((c for c in tool_uses if c.name == "finish"), None)
        delegate_calls = [c for c in tool_uses if c.name == "delegate_to_specialist"]
        post_hint_calls = [c for c in tool_uses if c.name == "post_hint"]
        exec_calls = [
            c
            for c in tool_uses
            if c.name not in ("finish", "delegate_to_specialist", "post_hint")
        ]

        if event_log is not None and exec_calls:
            event_log.emit(
                "step",
                step=state["step"],
                tools=[{"name": c.name, "target": c.input.get("target", "")} for c in exec_calls],
            )

        exec_outcomes = _tool_router(exec_calls, scope)
        tool_results = _result_interpreter(exec_calls, exec_outcomes, finish_call, state, event_log)

        # Hints the orchestrator posts itself (author "orchestrator") land
        # on the same shared board the specialists read.
        for call in post_hint_calls:
            tool_results.append(handle_post_hint_call(call, "orchestrator", state["blackboard"]))

        # Delegate calls run sequentially, one at a time -- each one is
        # already a multi-turn sub-conversation of its own, so batching
        # them concurrently the way exec_calls are would multiply API
        # rate pressure for comparatively little wall-clock win. A
        # deliberate v1 scope limitation, not an oversight.
        for call in delegate_calls:
            tool_results.append(_handle_delegate_call(call, scope, client, state, event_log))

        state["messages"].append({"role": "user", "content": tool_results})
        return state

    def should_continue(state: AgentState) -> str:
        # A conditional-edge function only decides routing -- LangGraph
        # merges state updates from NODE return values, not from a
        # mutation made inside a routing function, so setting
        # state["summary"] here (as this used to) silently never took
        # effect in the state run_agent() actually gets back. The same
        # fallback is set in run_agent() instead, right after
        # compiled.invoke() returns, which is a value it reliably owns.
        if state["done"]:
            return "end"
        if state["step"] >= state["max_steps"]:
            return "end"
        return "continue"

    graph = StateGraph(AgentState)
    graph.add_node("plan_and_act", plan_and_act)
    graph.set_entry_point("plan_and_act")
    graph.add_conditional_edges(
        "plan_and_act", should_continue, {"continue": "plan_and_act", "end": END}
    )
    return graph.compile()


def run_agent(
    objective: str,
    scope_raw: str,
    max_steps: int | None = None,
    *,
    live_events: bool = True,
    methodology_directive: str | None = None,
    use_critic_pass: bool = False,
) -> AgentState:
    scope = parse_scope(scope_raw)
    resolved_max_steps = max_steps or SETTINGS.max_steps

    event_log = None
    events_path = None
    if live_events:
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        events_path = os.path.join(SETTINGS.output_dir, f"events_{stamp}.jsonl")
        event_log = EventLog(events_path)
        event_log.emit(
            "run_start", objective=objective, scope=scope_raw, max_steps=resolved_max_steps
        )

    compiled = build_graph(scope, event_log, methodology_directive)
    initial: AgentState = {
        "objective": objective,
        "scope_raw": scope_raw,
        "messages": [],
        "findings": [],
        "step": 0,
        "max_steps": resolved_max_steps,
        "done": False,
        "summary": None,
        "cache_breakpoint": None,
        "events_path": events_path,
        "summary_before_critic": None,
        "defense_recommendations": None,
        "poc_exploits": None,
        "blackboard": [],
    }
    final_state = compiled.invoke(initial)

    if not final_state.get("done") and not final_state.get("summary"):
        # The run hit should_continue's step-budget cutoff without the
        # model ever calling finish (e.g. it kept returning plain text
        # with no tool call) -- see should_continue's comment for why
        # this fallback has to live here rather than there.
        final_state["summary"] = "Stopped: step budget exhausted."

    if use_critic_pass and final_state.get("summary"):
        original_summary = final_state["summary"]
        revised = run_critic_pass(
            objective, scope_raw, original_summary, final_state.get("findings", [])
        )
        if revised != original_summary:
            final_state["summary_before_critic"] = original_summary
            final_state["summary"] = revised

    # DefenseMapper: same --mode pentest extras gate as the critic pass
    # above (reusing use_critic_pass rather than adding a fourth
    # _resolve_mode return value for what's really "run the pentest-mode
    # extras"). One extra non-tool-use call, same never-raises pattern as
    # run_critic_pass -- see agent/defense_mapper.py.
    if use_critic_pass and final_state.get("findings"):
        final_state["defense_recommendations"] = run_defense_mapper(
            _client(), objective, scope_raw, final_state["findings"]
        )

    # PoC generator: same --mode pentest extras gate and same never-
    # raises pattern as the defense mapper above. Produces minimal, non-
    # destructive proof-of-concept ARTIFACTS for the operator to review
    # and run themselves -- nothing here executes them -- see
    # agent/poc_generator.py.
    if use_critic_pass and final_state.get("findings"):
        final_state["poc_exploits"] = run_poc_generator(
            _client(), objective, scope_raw, final_state["findings"]
        )

    # Last-resort redaction pass (policy.redact_known_secrets) over the
    # agent's own free-text summary before anyone reads it (the event
    # log, the printed console output, the saved report). Every
    # individual tool already redacts its own result text, but none of
    # that covers the model's own prose — this is the one place that
    # does, covering every secret-bearing setting this project knows
    # about, not just whichever one a particular tool happened to use.
    if final_state.get("summary"):
        final_state["summary"] = redact_known_secrets(final_state["summary"])
    if final_state.get("summary_before_critic"):
        final_state["summary_before_critic"] = redact_known_secrets(
            final_state["summary_before_critic"]
        )
    if final_state.get("defense_recommendations"):
        for entry in final_state["defense_recommendations"].get("entries", []):
            entry["finding_summary"] = redact_known_secrets(entry["finding_summary"])
            entry["remediation"] = redact_known_secrets(entry["remediation"])
            entry["detection_ideas"] = redact_known_secrets(entry["detection_ideas"])
    if final_state.get("poc_exploits"):
        # A generated PoC (a curl command, a script) is one of the
        # likeliest places a configured session cookie / Burp credential
        # would appear verbatim -- a PoC for an authenticated-only
        # endpoint naturally wants to show the request with its auth. Run
        # every field of every PoC entry through the same redaction pass.
        for entry in final_state["poc_exploits"].get("entries", []):
            for field in ("finding_summary", "vuln_class", "poc_type", "poc", "success_indicator", "caveat"):
                entry[field] = redact_known_secrets(entry.get(field, ""))
    if final_state.get("blackboard"):
        # A hint a specialist posts could quote a secret it saw (e.g.
        # "found sid=... in app.js") -- the board goes into the report, so
        # redact its note/target fields the same way as everything else.
        for entry in final_state["blackboard"]:
            entry["note"] = redact_known_secrets(entry.get("note", ""))
            if entry.get("target"):
                entry["target"] = redact_known_secrets(entry["target"])

    if event_log is not None:
        event_log.emit(
            "run_done",
            summary=final_state.get("summary") or "",
            findings_count=len(final_state.get("findings", [])),
            steps_used=final_state.get("step", 0),
        )

    return final_state
