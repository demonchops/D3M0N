"""delegate_to_specialist: lets the top-level orchestrating agent hand a
bounded sub-task to one of the specialist personas in specialists.py,
running its own small plan -> act sub-loop with a tool list restricted
to just that specialist's domain.

This is a third kind of special tool_use, alongside a normal dispatched
call and `finish` — recognized directly in graph.py's plan_and_act, not
registered in registry.TOOL_SCHEMAS/_DISPATCH, because it needs `client`
and `event_log` (nothing routed through run_tool() needs either) and
because its SCHEMA must only ever be added to the TOP-LEVEL
orchestrator's tool list, never to a specialist's own.

That last point is what actually prevents a specialist from delegating
to another specialist (or itself) and chaining into unbounded
recursion — not prompt wording. A specialist's own tool list (built by
_specialist_tool_schemas below, from Specialist.tool_names) never
includes "delegate_to_specialist", and run_specialist_subloop is only
ever called from graph.py's top-level plan_and_act, never from inside
a specialist's own sub-loop body. Even if a specialist's model
hallucinated a call to a name it was never given a schema for,
registry.run_tool()'s allowed_tools restriction would reject it anyway
(this exact function name isn't even in the global tool registry, so
it would be rejected as unknown on top of that).

The sub-loop reuses loop_steps.py's _planner_step/_tool_router/
_result_interpreter unchanged — a specialist's turn is not a different
KIND of turn, just one driven by a narrower system prompt + tool list +
allowed_tools restriction (enforced by registry.run_tool(), independent
of what the specialist's own model was told).
"""

from __future__ import annotations

from d3m0n.agent.loop_steps import _planner_step, _result_interpreter, _tool_router
from d3m0n.agent.prompts import SYSTEM_PROMPT
from d3m0n.agent.specialists import SPECIALISTS
from d3m0n.safety import Scope
from d3m0n.agent.blackboard import (
    POST_HINT_TOOL_SCHEMA,
    handle_post_hint_call,
    hints_for,
    render_hints,
)
from d3m0n.tools.registry import TOOL_SCHEMAS

_SPECIALIST_MAX_STEPS = 8

DELEGATE_TOOL_SCHEMA = {
    "name": "delegate_to_specialist",
    "description": (
        "Hand a bounded sub-task to a specialist sub-agent with a narrower tool set and a "
        "system prompt tuned for its one domain, instead of working it yourself with the full "
        "tool list. Use this for a substantial, well-defined sub-task (map a whole host, "
        "triage a batch of scanner findings for real injection-class leads, check a specific "
        "resource for IDOR, find hidden content on a host) rather than for something you could "
        "just do with one direct tool call — delegation runs a several-turn sub-conversation, "
        "not one call. The specialist never decides the overall objective is done; only you "
        "call finish. Available specialists: "
        + " | ".join(f"{name}: {s.description}" for name, s in SPECIALISTS.items())
    ),
    "input_schema": {
        "type": "object",
        "properties": {
            "specialist": {
                "type": "string",
                "enum": sorted(SPECIALISTS.keys()),
                "description": "Which specialist to delegate to.",
            },
            "task": {
                "type": "string",
                "description": "The specific sub-task, e.g. 'map every live host under "
                "*.example.com' or 'triage these nuclei matches for real SQLi/XSS leads'.",
            },
            "target": {
                "type": "string",
                "description": "The primary host/URL this sub-task is about.",
            },
        },
        "required": ["specialist", "task", "target"],
    },
}


def _specialist_tool_schemas(tool_names: frozenset[str]) -> list[dict]:
    """TOOL_SCHEMAS filtered to this specialist's tool_names, plus
    "finish" (always implicit — every sub-loop needs a way to stop) and
    post_hint (every agent can leave leads on the shared blackboard;
    see agent/blackboard.py). Still never includes delegate_to_specialist
    — that, not prompt wording, is what stops a specialist delegating
    further."""
    names = tool_names | {"finish"}
    filtered = [schema for schema in TOOL_SCHEMAS if schema["name"] in names]
    return filtered + [POST_HINT_TOOL_SCHEMA]


def run_specialist_subloop(
    specialist_name: str,
    task: str,
    target: str,
    scope: Scope,
    client,
    event_log=None,
    blackboard: list[dict] | None = None,
) -> dict:
    """Runs a bounded sub-loop for one specialist. Returns:
      {"specialist":, "task":, "target":, "summary":, "findings": [...],
       "steps_used":, "hints_posted":, "error": str | None}
    `findings` entries are shaped exactly like top-level findings
    ({"tool":, "input":, "result":}), each tagged with "via_specialist"
    — the caller (graph.plan_and_act) merges them straight into the
    top-level findings list rather than this project needing a second,
    parallel findings shape for the report/DefenseMapper to understand.

    `blackboard` is the shared hint list (see agent/blackboard.py) — the
    SAME list object the orchestrator holds, so a hint this specialist
    posts is visible to the orchestrator and later specialists. The
    specialist is seeded with the hints already left for it, and can
    post its own via the post_hint tool. Passing None means "no shared
    board" (a standalone sub-loop); it still works, hints just go nowhere.

    Never raises — an unknown specialist name, or any failure inside the
    sub-loop, becomes a result with "error" set and no findings, not a
    crashed top-level turn.
    """
    if blackboard is None:
        blackboard = []
    specialist = SPECIALISTS.get(specialist_name)
    if specialist is None:
        return {
            "specialist": specialist_name,
            "task": task,
            "target": target,
            "summary": None,
            "findings": [],
            "steps_used": 0,
            "hints_posted": 0,
            "error": f"Unknown specialist {specialist_name!r}. Valid: {sorted(SPECIALISTS)}",
        }

    system = [
        {"type": "text", "text": SYSTEM_PROMPT},
        {"type": "text", "text": specialist.prompt_addendum},
    ]
    tools = _specialist_tool_schemas(specialist.tool_names)

    seed = (
        f"Delegated task: {task}\nPrimary target: {target}\n"
        f"Confirmed scope: {scope.raw}\n\n"
    )
    leads = render_hints(hints_for(blackboard, specialist_name))
    if leads:
        seed += (
            "Leads other agents have already left on the shared blackboard for you — "
            "use them as starting points:\n" + leads + "\n\n"
        )
    seed += "Work this task, then call finish."

    sub_state: dict = {
        "messages": [{"role": "user", "content": seed}],
        "step": 0,
        "findings": [],
        "cache_breakpoint": None,
        "done": False,
        "summary": None,
    }

    hints_posted = 0
    error = None
    try:
        for _ in range(_SPECIALIST_MAX_STEPS):
            response = _planner_step(client, sub_state, system=system, tools=tools)
            tool_uses = [b for b in response.content if b.type == "tool_use"]
            if not tool_uses:
                continue

            finish_call = next((c for c in tool_uses if c.name == "finish"), None)
            post_hint_calls = [c for c in tool_uses if c.name == "post_hint"]
            exec_calls = [c for c in tool_uses if c.name not in ("finish", "post_hint")]

            exec_outcomes = _tool_router(exec_calls, scope, allowed_tools=specialist.tool_names)
            tool_results = _result_interpreter(
                exec_calls, exec_outcomes, finish_call, sub_state, event_log
            )
            for call in post_hint_calls:
                tool_results.append(handle_post_hint_call(call, specialist_name, blackboard))
                hints_posted += 1
            sub_state["messages"].append({"role": "user", "content": tool_results})

            if sub_state["done"]:
                break
        if not sub_state["done"]:
            sub_state["summary"] = (
                "Specialist stopped: sub-loop step budget exhausted without calling finish."
            )
    except Exception as exc:  # noqa: BLE001 - a broken specialist sub-loop must never break the top-level turn
        error = str(exc)

    findings = [{**finding, "via_specialist": specialist_name} for finding in sub_state["findings"]]
    return {
        "specialist": specialist_name,
        "task": task,
        "target": target,
        "summary": sub_state.get("summary"),
        "findings": findings,
        "steps_used": sub_state["step"],
        "hints_posted": hints_posted,
        "error": error,
    }
