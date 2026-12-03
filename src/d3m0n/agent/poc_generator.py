"""PoC generator: turns a run's confirmed findings into minimal, non-
destructive proof-of-concept artifacts the OPERATOR runs themselves to
verify a finding and attach to their report. Same structural pattern as
defense_mapper.py / run_critic_pass — one extra, non-tool-use Claude
call that runs once at the end of a run (--mode pentest only; see
graph.py's run_agent), never raises, degrades gracefully.

The hard line this project has held throughout applies here unchanged:
nothing in this system fires a PoC at a target. A generated PoC is a
reviewable ARTIFACT written into the report — a curl command, a short
script, a Repeater request — that the human operator reviews and runs
deliberately against their own confirmed-in-scope target. This module
introduces no execution capability; it is pure text generation, exactly
like the remediation text defense_mapper.py already produces, just with
a runnable PoC as the deliverable instead of prose. The prompt
(prompts.py's POC_GENERATOR_SYSTEM_PROMPT) steers the model toward
minimal, non-destructive, demonstrative PoCs — which is both the safer
choice and what responsible-disclosure / bug bounty programs actually
require, so there's no tension between the two.

Takes `client` as a parameter rather than constructing one itself (same
reason as defense_mapper.py: keep this module independent of graph.py,
which depends on it). Strict-JSON output, parsed defensively — see
defense_mapper.py's module docstring for the reasoning; identical here.
"""

from __future__ import annotations

import json
import re

from d3m0n.agent.prompts import POC_GENERATOR_SYSTEM_PROMPT
from d3m0n.config import SETTINGS

_FENCE_RE = re.compile(r"^```(?:json)?\s*|\s*```$", re.MULTILINE)
_FINDINGS_CHAR_LIMIT = 60_000
_FIELD_CHAR_LIMIT = 1000
# The PoC body itself gets a larger cap than the one-line fields — a
# short script or multi-line HTTP request is the whole point, and
# truncating it mid-payload would hand the operator something that
# doesn't run.
_POC_CHAR_LIMIT = 4000

_ONE_LINE_FIELDS = ("finding_summary", "vuln_class", "poc_type", "success_indicator", "caveat")


def _strip_fences(text: str) -> str:
    return _FENCE_RE.sub("", text).strip()


def _findings_for_prompt(findings: list[dict]) -> str:
    text = json.dumps(findings, default=str)
    if len(text) <= _FINDINGS_CHAR_LIMIT:
        return text
    omitted = len(text) - _FINDINGS_CHAR_LIMIT
    return f"{text[:_FINDINGS_CHAR_LIMIT]}\n...[truncated {omitted} chars]"


def run_poc_generator(client, objective: str, scope_raw: str, findings: list[dict]) -> dict:
    """Returns {"entries": [...], "generation_error": str | None}.
    `entries` is always a list (possibly empty); `generation_error` is
    only set when generation/parsing failed, so an empty list from a
    genuinely clean run (nothing worth a PoC) and an empty list from a
    broken call are never indistinguishable in the saved report."""
    try:
        response = client.messages.create(
            model=SETTINGS.model,
            max_tokens=4096,
            system=POC_GENERATOR_SYSTEM_PROMPT,
            messages=[
                {
                    "role": "user",
                    "content": (
                        f"Objective: {objective}\nScope: {scope_raw}\n\n"
                        f"Raw tool findings:\n{_findings_for_prompt(findings)}"
                    ),
                }
            ],
        )
        text = _strip_fences(
            "\n".join(b.text for b in response.content if b.type == "text").strip()
        )
        raw_entries = json.loads(text) if text else []
        if not isinstance(raw_entries, list):
            raise ValueError(f"expected a JSON array, got {type(raw_entries).__name__}")

        entries = []
        for entry in raw_entries:
            if not isinstance(entry, dict):
                continue
            normalized = {
                field: str(entry.get(field, ""))[:_FIELD_CHAR_LIMIT] for field in _ONE_LINE_FIELDS
            }
            normalized["poc"] = str(entry.get("poc", ""))[:_POC_CHAR_LIMIT]
            entries.append(normalized)
        return {"entries": entries, "generation_error": None}
    except Exception as exc:  # noqa: BLE001 - a broken PoC pass must never break the run
        return {"entries": [], "generation_error": str(exc)}
