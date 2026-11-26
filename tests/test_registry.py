"""run_tool() dispatch: scope enforcement happens before dispatch, and a
stray key in model-supplied tool_input must never crash the dispatch call
itself."""

import pytest

import d3m0n.policy as policy_mod
import d3m0n.tools.registry as registry_mod
from d3m0n.safety import OutOfScopeError, parse_scope
from d3m0n.tools.registry import run_tool


def test_missing_target_returns_error():
    scope = parse_scope("example.com")
    result = run_tool("dns_lookup", {}, scope)
    assert "error" in result


def test_out_of_scope_raises():
    scope = parse_scope("example.com")
    with pytest.raises(OutOfScopeError):
        run_tool("dns_lookup", {"target": "evil.com"}, scope)


def test_unknown_tool_name_rejected_by_policy_engine_not_dispatched():
    # A name that isn't in _DISPATCH at all (not a real schema a model
    # could actually send, but defensive coverage for a malformed/
    # hallucinated tool_use block) must be rejected before any lookup
    # into _DISPATCH is attempted.
    scope = parse_scope("example.com")
    result = run_tool("rm_dash_rf_everything", {"target": "example.com"}, scope)
    assert result == {"error": "Unknown tool: 'rm_dash_rf_everything'"}


def test_allowed_tools_restriction_blocks_a_real_but_unlisted_tool(monkeypatch):
    # A specialist's allowed_tools subset has to actually be enforced by
    # run_tool() itself -- not just by what tool schema the model happens
    # to have been sent -- or a hallucinated/prompt-injected call to a
    # real tool outside the specialist's domain would still dispatch.
    monkeypatch.setattr(
        registry_mod, "dns_lookup", lambda target: {"hostname": target, "records": {}}
    )
    scope = parse_scope("example.com")
    result = run_tool(
        "dns_lookup", {"target": "example.com"}, scope, allowed_tools=frozenset({"http_probe"})
    )
    assert result == {"error": "Tool 'dns_lookup' is not available in this context."}


def test_allowed_tools_restriction_permits_a_listed_tool(monkeypatch):
    monkeypatch.setattr(
        registry_mod, "dns_lookup", lambda target: {"hostname": target, "records": {}}
    )
    scope = parse_scope("example.com")
    result = run_tool(
        "dns_lookup", {"target": "example.com"}, scope, allowed_tools=frozenset({"dns_lookup"})
    )
    assert result == {"hostname": "example.com", "records": {}}


def test_no_allowed_tools_restriction_means_global_whitelist_applies(monkeypatch):
    monkeypatch.setattr(
        registry_mod, "dns_lookup", lambda target: {"hostname": target, "records": {}}
    )
    scope = parse_scope("example.com")
    result = run_tool("dns_lookup", {"target": "example.com"}, scope)
    assert result == {"hostname": "example.com", "records": {}}


def test_run_tool_actually_constructs_and_uses_a_policy_engine(monkeypatch):
    # White-box: prove run_tool's gating is genuinely asking a
    # PolicyEngine instance, not just independently reproducing the same
    # checks inline -- the module docstring's claim that this is "the
    # actual gate the real dispatch path uses" needs to be true, not
    # just coincidentally consistent with it.
    calls = {"constructed": False, "rejection_reason": [], "check_scope": []}

    class SpyPolicyEngine:
        def __init__(self, scope, known_tools, allowed_tools=None):
            calls["constructed"] = True
            self._real = policy_mod.PolicyEngine(scope, known_tools, allowed_tools)

        def tool_allowed(self, name):
            return self._real.tool_allowed(name)

        def rejection_reason(self, name):
            calls["rejection_reason"].append(name)
            return self._real.rejection_reason(name)

        def check_scope(self, target):
            calls["check_scope"].append(target)
            return self._real.check_scope(target)

    monkeypatch.setattr(registry_mod, "PolicyEngine", SpyPolicyEngine)
    monkeypatch.setattr(
        registry_mod, "dns_lookup", lambda target: {"hostname": target, "records": {}}
    )

    scope = parse_scope("example.com")
    run_tool("dns_lookup", {"target": "example.com"}, scope)

    assert calls["constructed"] is True
    assert calls["rejection_reason"] == ["dns_lookup"]
    assert calls["check_scope"] == ["example.com"]


def test_stray_scope_key_in_tool_input_does_not_crash_dispatch(monkeypatch):
    # tool_input is model-controlled JSON, never validated against the
    # declared schema on this side. None of the schemas list "scope" as a
    # property, but a literal "scope" key in tool_input used to collide
    # with the scope=scope keyword every dispatch lambda receives, raising
    # TypeError at the call site itself -- before dns_lookup ever ran, and
    # uncaught all the way out of the agent run.
    monkeypatch.setattr(
        registry_mod, "dns_lookup", lambda target: {"hostname": target, "records": {}}
    )
    scope = parse_scope("example.com")
    result = run_tool("dns_lookup", {"target": "example.com", "scope": "x"}, scope)
    assert result == {"hostname": "example.com", "records": {}}


def test_idor_check_dispatch_forwards_method_body_content_type(monkeypatch):
    captured = {}

    def fake_idor_check(target, enumerate_range, method, body, content_type):
        captured.update(
            target=target,
            enumerate_range=enumerate_range,
            method=method,
            body=body,
            content_type=content_type,
        )
        return {"ok": True}

    monkeypatch.setattr(registry_mod, "idor_check", fake_idor_check)
    scope = parse_scope("example.com")
    result = run_tool(
        "idor_check",
        {
            "target": "https://example.com/api/orders/1",
            "method": "PATCH",
            "body": '{"status": "shipped"}',
            "content_type": "application/json",
        },
        scope,
    )

    assert result == {"ok": True}
    assert captured == {
        "target": "https://example.com/api/orders/1",
        "enumerate_range": 0,
        "method": "PATCH",
        "body": '{"status": "shipped"}',
        "content_type": "application/json",
    }
