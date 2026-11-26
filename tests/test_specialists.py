"""specialists.py: every persona references real tools (catches a typo'd
tool name immediately), and none of them can reference each other or
delegate further."""

from d3m0n.agent.specialists import SPECIALISTS
from d3m0n.tools.registry import TOOL_SCHEMAS

_REAL_TOOL_NAMES = {schema["name"] for schema in TOOL_SCHEMAS}


def test_every_specialist_has_a_nonempty_prompt_and_tool_set():
    for name, specialist in SPECIALISTS.items():
        assert specialist.tool_names, f"{name} has no tools"
        assert specialist.prompt_addendum.strip(), f"{name} has no prompt addendum"
        assert specialist.description.strip(), f"{name} has no description"


def test_every_specialist_tool_name_is_a_real_registered_tool():
    for name, specialist in SPECIALISTS.items():
        unknown = specialist.tool_names - _REAL_TOOL_NAMES
        assert not unknown, f"{name} references tools that don't exist: {unknown}"


def test_no_specialist_can_delegate_further():
    for name, specialist in SPECIALISTS.items():
        assert "delegate_to_specialist" not in specialist.tool_names, (
            f"{name} must not be able to delegate -- that's the actual anti-recursion "
            "guarantee, not just prompt wording"
        )


def test_no_specialist_includes_finish_in_its_own_tool_names():
    # finish is always implicit (added by _specialist_tool_schemas), not
    # something a Specialist's tool_names should list itself -- listing
    # it there would be harmless but redundant, and a test catches drift.
    for name, specialist in SPECIALISTS.items():
        assert "finish" not in specialist.tool_names, f"{name} lists finish redundantly"


def test_injection_analysis_has_no_payload_sending_tool():
    # The one specialist whose name could be misread as "sends SQLi/XSS
    # payloads" -- lock down that its tool set is exactly the detection/
    # triage tools, nothing that composes and sends a test string itself.
    injection = SPECIALISTS["injection_analysis"]
    assert injection.tool_names == {
        "nuclei_scan",
        "burp_scan",
        "burp_traffic_review",
        "js_secrets_scan",
        "graphql_introspect",
    }


def test_access_control_specialist_is_idor_check_only():
    assert SPECIALISTS["access_control"].tool_names == {"idor_check"}


def test_specialist_tool_sets_do_not_all_overlap_identically():
    # Not a strict partition (some overlap, e.g. crawl_site, is fine and
    # expected) -- just confirms these are genuinely different personas,
    # not four names pointing at the same tool set by copy-paste error.
    tool_sets = {name: s.tool_names for name, s in SPECIALISTS.items()}
    assert len({frozenset(v) for v in tool_sets.values()}) == len(tool_sets)
