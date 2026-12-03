"""Specialist sub-agent personas.

Each Specialist is just a (system-prompt addendum, tool-name subset)
pair layered on top of the SAME base SYSTEM_PROMPT and run through the
SAME PolicyEngine-gated `registry.run_tool()` dispatch everything else
in this project uses — a narrower VIEW into the existing tool set and
its existing hard boundaries, not a new capability or a parallel set of
rules. See prompts.py's "Specialist sub-agent addenda" section for why
each one is scoped this way (especially injection_analysis — it still
cannot send a payload itself).

Specialists are invoked only through agent/delegation.py's
`delegate_to_specialist` pseudo-tool, which is visible only to the
top-level orchestrating agent. A specialist's own tool list never
includes `delegate_to_specialist` — see delegation.py for why that's
what actually prevents recursive delegation, not just prompt wording.
"""

from __future__ import annotations

from dataclasses import dataclass

from d3m0n.agent.prompts import (
    ACCESS_CONTROL_SPECIALIST_ADDENDUM,
    FUZZING_SPECIALIST_ADDENDUM,
    INJECTION_ANALYSIS_SPECIALIST_ADDENDUM,
    WEB_RECON_SPECIALIST_ADDENDUM,
)


@dataclass(frozen=True)
class Specialist:
    name: str
    description: str  # shown to the orchestrator in delegate_to_specialist's schema
    tool_names: frozenset[str]  # never includes "finish" (always implicit) or "delegate_to_specialist"
    prompt_addendum: str


SPECIALISTS: dict[str, Specialist] = {
    "web_recon": Specialist(
        name="web_recon",
        description=(
            "Broad surface mapping: DNS, HTTP headers/TLS, service detection, crawling, "
            "subdomain enumeration, CORS/clickjacking/cookie-attribute checks, subdomain "
            "takeover. Use for 'map this host/domain' tasks."
        ),
        tool_names=frozenset(
            {
                "dns_lookup",
                "http_probe",
                "httpx_probe",
                "tls_info",
                "nmap_scan",
                "crawl_site",
                "subfinder_scan",
                "security_headers_check",
                "cors_check",
                "subdomain_takeover_check",
            }
        ),
        prompt_addendum=WEB_RECON_SPECIALIST_ADDENDUM,
    ),
    "injection_analysis": Specialist(
        name="injection_analysis",
        description=(
            "Triages injection-class signals (SQLi/XSS/SSTI/command injection and similar) "
            "from nuclei_scan/burp_scan/burp_traffic_review/js_secrets_scan/graphql_introspect "
            "and writes precise verification recipes. No payload-sending tool -- detection and "
            "triage only, same as everywhere else in this project."
        ),
        tool_names=frozenset(
            {
                "nuclei_scan",
                "burp_scan",
                "burp_traffic_review",
                "js_secrets_scan",
                "graphql_introspect",
            }
        ),
        prompt_addendum=INJECTION_ANALYSIS_SPECIALIST_ADDENDUM,
    ),
    "access_control": Specialist(
        name="access_control",
        description=(
            "Cross-session access-control / IDOR testing via idor_check on a specific "
            "resource-shaped URL. Use once a resource id (order/profile/document/account) has "
            "already been found, not for general recon."
        ),
        tool_names=frozenset({"idor_check"}),
        prompt_addendum=ACCESS_CONTROL_SPECIALIST_ADDENDUM,
    ),
    "fuzzing": Specialist(
        name="fuzzing",
        description=(
            "Hidden path/file discovery via ffuf_scan, plus crawl_site for structure to fuzz "
            "against. Use for 'find hidden content on this host' tasks."
        ),
        tool_names=frozenset({"ffuf_scan", "crawl_site"}),
        prompt_addendum=FUZZING_SPECIALIST_ADDENDUM,
    ),
}
