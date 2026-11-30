"""The shared blackboard: a small store of leads/hints that the top-level
orchestrator and every specialist sub-agent read and write within one
run, so discoveries compound instead of each agent starting blind.

This is the D3M0N-appropriate take on how ARTEX actually coordinates its
agents — stigmergic collaboration through shared state, NOT agents
exchanging free-form natural-language messages (which drifts and burns
tokens), and emphatically NOT ARTEX's Bash-wielding workers that exploit
live targets. A hint is a short note one agent leaves for another:
"web_recon found a GraphQL endpoint at /graphql; injection_analysis
should introspect it." The orchestrator decides follow-up delegations
from the board; a delegated specialist is seeded with the hints left for
it. That's the whole mechanism.

A hint is pure text and never bypasses anything: a `target` named in a
hint is just a note. Any actual tool call made later on the strength of
a hint still goes through registry.run_tool()'s PolicyEngine scope check
like every other call, so an out-of-scope target can't be smuggled onto
the board and then acted on — it would simply be rejected at dispatch.
For that reason posts are not themselves scope-checked (there's nothing
to check — no action happens), only capped and length-bounded. The final
board is redacted (policy.redact_known_secrets) before it reaches the
report, same as the summary/findings, since a hint could quote a secret
a specialist saw.
"""

from __future__ import annotations

from d3m0n.agent.specialists import SPECIALISTS

MAX_ENTRIES = 200
NOTE_CHAR_LIMIT = 500
TARGET_CHAR_LIMIT = 300
_DIGEST_MAX_ENTRIES = 30

POST_HINT_TOOL_SCHEMA = {
    "name": "post_hint",
    "description": (
        "Leave a short lead on the shared blackboard for the other agents in this run. Use it "
        "when you notice something another specialist should follow up — e.g. you found a "
        "GraphQL endpoint and the injection specialist should introspect it, or a resource-id "
        "URL the access-control specialist should check for IDOR. Set `for_specialist` to the "
        "one it's aimed at when it's domain-specific, or leave it off for a general note worth "
        "any agent seeing. A delegated specialist is shown the hints left for it, so your lead "
        "becomes its starting point instead of it working blind. This only records a note; it "
        "performs no network action, and anything acted on later is still scope-checked "
        "independently."
    ),
    "input_schema": {
        "type": "object",
        "properties": {
            "note": {
                "type": "string",
                "description": "The lead, in one or two sentences — specific enough to act on "
                "(name the endpoint/parameter/host).",
            },
            "for_specialist": {
                "type": "string",
                "enum": sorted(SPECIALISTS.keys()),
                "description": "Optional: the specialist this lead is aimed at. Omit for a "
                "general note.",
            },
            "target": {
                "type": "string",
                "description": "Optional: the host/URL the lead concerns.",
            },
        },
        "required": ["note"],
    },
}


def post_hint_entry(
    blackboard: list[dict],
    author: str,
    note,
    for_specialist=None,
    target=None,
) -> tuple[dict | None, str]:
    """Append one hint to `blackboard`. Returns (entry_or_None, ack_text).
    `author` is set by the calling loop (which knows who is posting), never
    by the model. A for_specialist that isn't a real specialist name is
    demoted to a general note rather than rejected — the lead is still
    worth keeping. Returns (None, ...) only when the note is empty or the
    board is full."""
    note = str(note or "").strip()
    if not note:
        return None, "post_hint ignored: empty note."
    if len(blackboard) >= MAX_ENTRIES:
        return None, f"post_hint ignored: blackboard is full ({MAX_ENTRIES} entries)."

    if for_specialist is not None and for_specialist not in SPECIALISTS:
        for_specialist = None  # unknown target specialist -> treat as a general note

    entry = {
        "author": author,
        "for_specialist": for_specialist,
        "target": (str(target).strip()[:TARGET_CHAR_LIMIT] or None) if target else None,
        "note": note[:NOTE_CHAR_LIMIT],
    }
    blackboard.append(entry)
    addressed = f" for {for_specialist}" if for_specialist else ""
    return entry, f"Hint posted to the shared blackboard{addressed}."


def hints_for(blackboard: list[dict], specialist_name: str) -> list[dict]:
    """Hints a given specialist should see when it starts: ones addressed
    to it, plus general ones, minus anything it posted itself (no point
    handing an agent its own notes back)."""
    return [
        e
        for e in blackboard
        if e.get("author") != specialist_name
        and (e.get("for_specialist") == specialist_name or e.get("for_specialist") is None)
    ]


def render_hints(entries: list[dict]) -> str:
    """Compact, bounded text rendering of some hint entries for injecting
    into a prompt. Caps the count so a busy board can't blow up context."""
    if not entries:
        return ""
    shown = entries[-_DIGEST_MAX_ENTRIES:]
    lines = []
    for e in shown:
        target = f" (target: {e['target']})" if e.get("target") else ""
        lines.append(f"- [from {e.get('author', '?')}] {e.get('note', '')}{target}")
    prefix = ""
    if len(entries) > len(shown):
        prefix = f"(showing the {len(shown)} most recent of {len(entries)} hints)\n"
    return prefix + "\n".join(lines)


def handle_post_hint_call(call, author: str, blackboard: list[dict]) -> dict:
    """Route one post_hint tool_use block to the blackboard and build the
    tool_result ack. Shared by the orchestrator loop (graph.py) and the
    specialist sub-loop (delegation.py) so both behave identically."""
    _, ack = post_hint_entry(
        blackboard,
        author,
        call.input.get("note"),
        call.input.get("for_specialist"),
        call.input.get("target"),
    )
    return {"type": "tool_result", "tool_use_id": call.id, "content": ack}
