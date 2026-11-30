"""Write a findings report to disk at the end of a run."""

from __future__ import annotations

import json
import os
import re
from datetime import datetime, timezone

# Map a PoC's declared type to a sensible file extension for export. An
# unrecognized type falls back to .txt.
_POC_EXT = {"curl": "sh", "python": "py", "http_request": "http", "manual_steps": "txt"}
_SLUG_RE = re.compile(r"[^a-z0-9_-]+")


def write_report(
    output_dir: str,
    objective: str,
    scope_raw: str,
    findings: list[dict],
    summary: str | None = None,
    summary_before_critic: str | None = None,
    defense_recommendations: dict | None = None,
    poc_exploits: dict | None = None,
    collaboration_blackboard: list[dict] | None = None,
) -> str:
    os.makedirs(output_dir, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    path = os.path.join(output_dir, f"d3m0n_report_{stamp}.json")
    record = {
        "objective": objective,
        "scope": scope_raw,
        "generated_at": stamp,
        "summary": summary,
        "findings": findings,
    }
    if summary_before_critic:
        record["summary_before_critic_self_review"] = summary_before_critic
    if defense_recommendations:
        record["defense_recommendations"] = defense_recommendations
    if poc_exploits:
        record["poc_exploits"] = poc_exploits
    if collaboration_blackboard:
        record["collaboration_blackboard"] = collaboration_blackboard
    with open(path, "w") as f:
        json.dump(record, f, indent=2, default=str)
    return path


def _poc_slug(vuln_class: str) -> str:
    """A filesystem-safe slug from a model-supplied vuln_class. Aggressive
    on purpose: only [a-z0-9_-] survive, so a vuln_class like
    '../../etc/cron.d/x' collapses to 'etc-cron-d-x' and cannot traverse
    out of the pocs directory. Always length-capped; empty -> 'finding'."""
    slug = _SLUG_RE.sub("-", (vuln_class or "").lower()).strip("-")
    return slug[:40] or "finding"


def _flatten(value) -> str:
    return str(value or "").replace("\n", " ").replace("\r", " ")


def write_poc_files(output_dir: str, poc_exploits: dict | None) -> list[str]:
    """Write each generated PoC to its own reviewable file under
    <output_dir>/pocs_<stamp>/, named finding-<n>-<vuln_class>.<ext>, and
    return the list of paths written (empty list if there are no PoCs).

    These are the SAME artifacts already in the JSON report (and already
    secret-redacted upstream in graph.run_agent, before this ever sees
    them) -- just written out as ready-to-inspect files instead of JSON to
    copy out of. Each file leads with a header: the finding it proves,
    what a successful run looks like, the caveat, and a banner that YOU run
    it (against your own confirmed in-scope authorized target), that D3M0N
    did not run it, and to keep it non-destructive. Files are deliberately
    NOT marked executable -- they are for review first, running second.

    The index prefix guarantees unique filenames; the sanitized slug
    (_poc_slug) guarantees a model-supplied vuln_class can't traverse out
    of the pocs directory.
    """
    if not poc_exploits:
        return []
    entries = poc_exploits.get("entries", [])
    if not entries:
        return []

    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    poc_dir = os.path.join(output_dir, f"pocs_{stamp}")
    os.makedirs(poc_dir, exist_ok=True)

    written = []
    for i, entry in enumerate(entries, 1):
        ext = _POC_EXT.get(entry.get("poc_type", ""), "txt")
        path = os.path.join(poc_dir, f"finding-{i}-{_poc_slug(entry.get('vuln_class', ''))}.{ext}")
        header_lines = [
            "D3M0N proof-of-concept -- REVIEW BEFORE RUNNING.",
            "You run this yourself, against your own confirmed in-scope authorized",
            "target. D3M0N did NOT run it. Keep it non-destructive.",
            "",
            f"Finding: {_flatten(entry.get('finding_summary'))}",
            f"Class:   {_flatten(entry.get('vuln_class'))}",
            f"Success means: {_flatten(entry.get('success_indicator'))}",
            f"Caveat:  {_flatten(entry.get('caveat'))}",
        ]
        header = "\n".join(f"# {line}".rstrip() for line in header_lines)
        with open(path, "w") as f:
            f.write(header + "\n\n" + str(entry.get("poc", "")) + "\n")
        written.append(path)
    return written
