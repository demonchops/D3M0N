"""delegation.py: the delegate_to_specialist schema itself, specialist
sub-loop mechanics (tool restriction, bounded steps, never raises), and
the schema-based anti-recursion guarantee."""

import d3m0n.tools.registry as registry_mod
from d3m0n.agent.backends import Block
from d3m0n.agent.delegation import (
    DELEGATE_TOOL_SCHEMA,
    _specialist_tool_schemas,
    run_specialist_subloop,
)
from d3m0n.agent.specialists import SPECIALISTS
from d3m0n.safety import parse_scope


class _ScriptedResponse:
    def __init__(self, blocks):
        self.content = blocks


class _ScriptedMessages:
    def __init__(self, responses):
        self._responses = list(responses)

    def create(self, **kwargs):
        return self._responses.pop(0)


class _ScriptedClient:
    def __init__(self, responses):
        self.messages = _ScriptedMessages(responses)


def _tool_use(call_id, name, **input_kwargs):
    return Block(type="tool_use", id=call_id, name=name, input=input_kwargs)


# --- DELEGATE_TOOL_SCHEMA itself ---


def test_delegate_tool_schema_enum_lists_every_specialist():
    enum = DELEGATE_TOOL_SCHEMA["input_schema"]["properties"]["specialist"]["enum"]
    assert set(enum) == set(SPECIALISTS.keys())


def test_delegate_tool_schema_requires_specialist_task_target():
    assert set(DELEGATE_TOOL_SCHEMA["input_schema"]["required"]) == {
        "specialist",
        "task",
        "target",
    }


# --- _specialist_tool_schemas ---


def test_specialist_tool_schemas_always_includes_finish():
    schemas = _specialist_tool_schemas(SPECIALISTS["access_control"].tool_names)
    names = {s["name"] for s in schemas}
    assert "finish" in names


def test_specialist_tool_schemas_never_includes_delegate_to_specialist():
    for specialist in SPECIALISTS.values():
        schemas = _specialist_tool_schemas(specialist.tool_names)
        names = {s["name"] for s in schemas}
        assert "delegate_to_specialist" not in names


def test_specialist_tool_schemas_matches_exactly_its_tool_names_plus_finish():
    specialist = SPECIALISTS["access_control"]
    schemas = _specialist_tool_schemas(specialist.tool_names)
    names = {s["name"] for s in schemas}
    assert names == specialist.tool_names | {"finish"}


# --- run_specialist_subloop ---


def test_unknown_specialist_returns_error_without_any_client_call():
    def boom(**kwargs):
        raise AssertionError("must not call the client for an unknown specialist")

    client = _ScriptedClient([])
    client.messages.create = boom
    scope = parse_scope("example.com")

    result = run_specialist_subloop("not_a_real_specialist", "task", "example.com", scope, client)

    assert result["findings"] == []
    assert result["error"] is not None
    assert "Unknown specialist" in result["error"]


def test_successful_single_tool_call_then_finish(monkeypatch):
    monkeypatch.setattr(registry_mod, "dns_lookup", lambda target: {"hostname": target})
    scope = parse_scope("example.com")
    client = _ScriptedClient(
        [
            _ScriptedResponse([_tool_use("s1", "dns_lookup", target="example.com")]),
            _ScriptedResponse([_tool_use("s2", "finish", summary="mapped it")]),
        ]
    )

    result = run_specialist_subloop("web_recon", "map it", "example.com", scope, client)

    assert result["error"] is None
    assert result["summary"] == "mapped it"
    assert result["steps_used"] == 2
    assert len(result["findings"]) == 1
    assert result["findings"][0]["tool"] == "dns_lookup"
    assert result["findings"][0]["via_specialist"] == "web_recon"


def test_tool_outside_specialist_domain_rejected_not_executed(monkeypatch):
    # web_recon does not have idor_check -- even though this scripted
    # response calls it, registry.run_tool()'s allowed_tools restriction
    # must reject it before idor_check's own logic ever actually runs.
    # (The rejection itself still becomes a "finding" -- a {"error": ...}
    # dict, same as any other tool error, e.g. a missing binary -- that's
    # existing, correct behavior; what must NOT happen is idor_check's
    # real implementation executing.)
    def boom(*a, **k):
        raise AssertionError("idor_check must never execute for the web_recon specialist")

    monkeypatch.setattr(registry_mod, "idor_check", boom)
    scope = parse_scope("example.com")
    client = _ScriptedClient(
        [
            _ScriptedResponse(
                [_tool_use("s1", "idor_check", target="https://example.com/orders/1")]
            ),
            _ScriptedResponse([_tool_use("s2", "finish", summary="done")]),
        ]
    )

    result = run_specialist_subloop("web_recon", "task", "example.com", scope, client)

    assert result["error"] is None  # the sub-loop itself didn't crash
    assert len(result["findings"]) == 1
    assert result["findings"][0]["result"] == {
        "error": "Tool 'idor_check' is not available in this context."
    }


def test_out_of_scope_target_blocked_not_a_finding():
    scope = parse_scope("example.com")
    client = _ScriptedClient(
        [
            _ScriptedResponse([_tool_use("s1", "dns_lookup", target="evil.com")]),
            _ScriptedResponse([_tool_use("s2", "finish", summary="done")]),
        ]
    )

    result = run_specialist_subloop("web_recon", "task", "example.com", scope, client)

    assert result["findings"] == []
    assert result["error"] is None


def test_step_budget_exhausted_without_finish_reports_clearly():
    scope = parse_scope("example.com")
    # 8 plain-text (no tool_use) responses -- _SPECIALIST_MAX_STEPS is 8,
    # so the loop exhausts its budget without ever calling finish.
    client = _ScriptedClient(
        [_ScriptedResponse([Block(type="text", text="thinking")]) for _ in range(8)]
    )

    result = run_specialist_subloop("web_recon", "task", "example.com", scope, client)

    assert result["error"] is None
    assert "step budget exhausted" in result["summary"]
    assert result["steps_used"] == 8


def test_client_exception_falls_back_cleanly():
    class _RaisingClient:
        @property
        def messages(self):
            raise RuntimeError("backend unreachable")

    scope = parse_scope("example.com")
    result = run_specialist_subloop("web_recon", "task", "example.com", scope, _RaisingClient())

    assert result["findings"] == []
    assert "backend unreachable" in result["error"]


def test_multiple_findings_all_tagged_with_the_specialist(monkeypatch):
    monkeypatch.setattr(registry_mod, "dns_lookup", lambda target: {"hostname": target})
    monkeypatch.setattr(registry_mod, "tls_info", lambda target, port=443: {"subject": target})
    scope = parse_scope("example.com")
    client = _ScriptedClient(
        [
            _ScriptedResponse(
                [
                    _tool_use("s1", "dns_lookup", target="example.com"),
                    _tool_use("s2", "tls_info", target="example.com"),
                ]
            ),
            _ScriptedResponse([_tool_use("s3", "finish", summary="done")]),
        ]
    )

    result = run_specialist_subloop("web_recon", "task", "example.com", scope, client)

    assert len(result["findings"]) == 2
    assert all(f["via_specialist"] == "web_recon" for f in result["findings"])
