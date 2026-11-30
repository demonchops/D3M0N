"""Integration-level characterization of the plan -> act -> observe loop
itself (run_agent end to end, with a scripted fake client standing in for
Claude and real tool dispatch through the real registry/PolicyEngine —
only the individual tool functions are mocked). These exist to lock down
the loop's actual behavior (multi-step looping, concurrent batched tool
calls, mid-loop scope blocking, step-budget cutoff, live event logging)
BEFORE any internal refactor of graph.py's plan_and_act, so a refactor
has something real to be checked against rather than just "the tests
that already happened to pass"."""

import json

import d3m0n.agent.graph as graph_mod
import d3m0n.policy as policy_mod
import d3m0n.tools.registry as registry_mod
from d3m0n.agent.backends import Block
from d3m0n.config import Settings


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


def _text(text):
    return Block(type="text", text=text)


def test_multi_step_loop_with_real_tool_dispatch(monkeypatch):
    monkeypatch.setattr(
        graph_mod,
        "_client",
        lambda: _ScriptedClient(
            [
                _ScriptedResponse([_tool_use("c1", "dns_lookup", target="example.com")]),
                _ScriptedResponse([_tool_use("c2", "finish", summary="done")]),
            ]
        ),
    )
    monkeypatch.setattr(
        registry_mod, "dns_lookup", lambda target: {"hostname": target, "records": {"A": ["1.2.3.4"]}}
    )

    final_state = graph_mod.run_agent("objective", "example.com", max_steps=5, live_events=False)

    assert final_state["step"] == 2
    assert final_state["done"] is True
    assert final_state["summary"] == "done"
    assert len(final_state["findings"]) == 1
    assert final_state["findings"][0]["tool"] == "dns_lookup"
    assert final_state["findings"][0]["result"]["hostname"] == "example.com"


def test_batched_tool_calls_in_one_turn_count_as_one_step(monkeypatch):
    monkeypatch.setattr(
        graph_mod,
        "_client",
        lambda: _ScriptedClient(
            [
                _ScriptedResponse(
                    [
                        _tool_use("c1", "dns_lookup", target="example.com"),
                        _tool_use("c2", "tls_info", target="example.com"),
                    ]
                ),
                _ScriptedResponse([_tool_use("c3", "finish", summary="done")]),
            ]
        ),
    )
    monkeypatch.setattr(registry_mod, "dns_lookup", lambda target: {"hostname": target})
    monkeypatch.setattr(registry_mod, "tls_info", lambda target, port=443: {"subject": f"CN={target}"})

    final_state = graph_mod.run_agent("objective", "example.com", max_steps=5, live_events=False)

    assert final_state["step"] == 2  # one step for both batched calls, not two
    assert {f["tool"] for f in final_state["findings"]} == {"dns_lookup", "tls_info"}


def test_out_of_scope_tool_call_blocked_not_crash_and_not_a_finding(monkeypatch):
    monkeypatch.setattr(
        graph_mod,
        "_client",
        lambda: _ScriptedClient(
            [
                _ScriptedResponse([_tool_use("c1", "dns_lookup", target="totally-not-example.com")]),
                _ScriptedResponse([_tool_use("c2", "finish", summary="done")]),
            ]
        ),
    )

    final_state = graph_mod.run_agent("objective", "example.com", max_steps=5, live_events=False)

    assert final_state["findings"] == []  # a blocked call must never become a finding
    tool_result_texts = [
        block["content"]
        for msg in final_state["messages"]
        if msg["role"] == "user" and isinstance(msg["content"], list)
        for block in msg["content"]
        if isinstance(block, dict) and block.get("type") == "tool_result"
    ]
    assert any("BLOCKED" in text for text in tool_result_texts)


def test_plain_text_responses_loop_until_step_budget_exhausted(monkeypatch):
    # A response with no tool_use at all must not hang the loop --
    # should_continue still ends the run once max_steps is reached.
    monkeypatch.setattr(
        graph_mod,
        "_client",
        lambda: _ScriptedClient([_ScriptedResponse([_text("thinking...")]) for _ in range(3)]),
    )

    final_state = graph_mod.run_agent("objective", "example.com", max_steps=3, live_events=False)

    assert final_state["step"] == 3
    assert final_state["done"] is False
    assert final_state["summary"] == "Stopped: step budget exhausted."


def test_live_event_log_records_step_and_tool_done_events(monkeypatch, tmp_path):
    monkeypatch.setattr(graph_mod, "SETTINGS", Settings(output_dir=str(tmp_path)))
    monkeypatch.setattr(
        graph_mod,
        "_client",
        lambda: _ScriptedClient(
            [
                _ScriptedResponse([_tool_use("c1", "dns_lookup", target="example.com")]),
                _ScriptedResponse([_tool_use("c2", "finish", summary="done")]),
            ]
        ),
    )
    monkeypatch.setattr(registry_mod, "dns_lookup", lambda target: {"hostname": target, "records": {}})

    final_state = graph_mod.run_agent("objective", "example.com", max_steps=5, live_events=True)

    events_path = final_state["events_path"]
    assert events_path and tmp_path.as_posix() in events_path.replace("\\", "/")
    events = [json.loads(line) for line in open(events_path)]
    event_types = [e["type"] for e in events]
    assert event_types[0] == "run_start"
    assert "step" in event_types
    assert "tool_done" in event_types
    assert event_types[-1] == "run_done"
    tool_done = next(e for e in events if e["type"] == "tool_done")
    assert tool_done["tool"] == "dns_lookup"
    assert tool_done["ok"] is True


# --- DefenseMapper wiring (--mode pentest's use_critic_pass gate) ---


def test_defense_mapper_called_and_wired_when_enabled(monkeypatch):
    monkeypatch.setattr(
        graph_mod,
        "_client",
        lambda: _ScriptedClient(
            [
                _ScriptedResponse([_tool_use("c1", "dns_lookup", target="example.com")]),
                _ScriptedResponse([_tool_use("c2", "finish", summary="done")]),
            ]
        ),
    )
    monkeypatch.setattr(registry_mod, "dns_lookup", lambda target: {"hostname": target})
    captured = {}

    def fake_defense_mapper(client, objective, scope_raw, findings):
        captured["findings"] = findings
        return {
            "entries": [{"finding_summary": "x", "remediation": "y", "detection_ideas": "z"}],
            "generation_error": None,
        }

    monkeypatch.setattr(graph_mod, "run_defense_mapper", fake_defense_mapper)

    final_state = graph_mod.run_agent(
        "objective", "example.com", max_steps=5, live_events=False, use_critic_pass=True
    )

    assert captured["findings"] == final_state["findings"]
    assert final_state["defense_recommendations"]["entries"][0]["finding_summary"] == "x"


def test_defense_mapper_not_called_when_critic_pass_disabled(monkeypatch):
    monkeypatch.setattr(
        graph_mod,
        "_client",
        lambda: _ScriptedClient(
            [
                _ScriptedResponse([_tool_use("c1", "dns_lookup", target="example.com")]),
                _ScriptedResponse([_tool_use("c2", "finish", summary="done")]),
            ]
        ),
    )
    monkeypatch.setattr(registry_mod, "dns_lookup", lambda target: {"hostname": target})

    def boom(*a, **k):
        raise AssertionError("must not call the defense mapper when use_critic_pass is False")

    monkeypatch.setattr(graph_mod, "run_defense_mapper", boom)

    final_state = graph_mod.run_agent(
        "objective", "example.com", max_steps=5, live_events=False, use_critic_pass=False
    )
    assert final_state["defense_recommendations"] is None


def test_defense_mapper_not_called_with_zero_findings(monkeypatch):
    monkeypatch.setattr(
        graph_mod,
        "_client",
        lambda: _ScriptedClient([_ScriptedResponse([_tool_use("c1", "finish", summary="done")])]),
    )

    def boom(*a, **k):
        raise AssertionError("must not call the defense mapper with zero findings")

    monkeypatch.setattr(graph_mod, "run_defense_mapper", boom)

    final_state = graph_mod.run_agent(
        "objective", "example.com", max_steps=5, live_events=False, use_critic_pass=True
    )
    assert final_state["defense_recommendations"] is None


def test_defense_mapper_entries_get_redacted(monkeypatch):
    monkeypatch.setattr(
        policy_mod, "SETTINGS", Settings(session_headers={"Cookie": "sid=LEAKED-TOKEN"})
    )
    monkeypatch.setattr(
        graph_mod,
        "_client",
        lambda: _ScriptedClient(
            [
                _ScriptedResponse([_tool_use("c1", "dns_lookup", target="example.com")]),
                _ScriptedResponse([_tool_use("c2", "finish", summary="done")]),
            ]
        ),
    )
    monkeypatch.setattr(registry_mod, "dns_lookup", lambda target: {"hostname": target})
    monkeypatch.setattr(
        graph_mod,
        "run_defense_mapper",
        lambda client, objective, scope_raw, findings: {
            "entries": [
                {
                    "finding_summary": "leaked sid=LEAKED-TOKEN",
                    "remediation": "rotate sid=LEAKED-TOKEN",
                    "detection_ideas": "watch for sid=LEAKED-TOKEN",
                }
            ],
            "generation_error": None,
        },
    )

    final_state = graph_mod.run_agent(
        "objective", "example.com", max_steps=5, live_events=False, use_critic_pass=True
    )

    entry = final_state["defense_recommendations"]["entries"][0]
    assert "LEAKED-TOKEN" not in entry["finding_summary"]
    assert "LEAKED-TOKEN" not in entry["remediation"]
    assert "LEAKED-TOKEN" not in entry["detection_ideas"]


# --- PoC generator wiring (same --mode pentest gate as the defense mapper) ---


def _quiet_defense_mapper(monkeypatch):
    # The PoC tests don't care about the defense mapper -- stub it so it
    # doesn't consume a scripted response or add noise.
    monkeypatch.setattr(
        graph_mod,
        "run_defense_mapper",
        lambda *a, **k: {"entries": [], "generation_error": None},
    )


def test_poc_generator_called_and_wired_when_enabled(monkeypatch):
    _quiet_defense_mapper(monkeypatch)
    monkeypatch.setattr(
        graph_mod,
        "_client",
        lambda: _ScriptedClient(
            [
                _ScriptedResponse([_tool_use("c1", "dns_lookup", target="example.com")]),
                _ScriptedResponse([_tool_use("c2", "finish", summary="done")]),
            ]
        ),
    )
    monkeypatch.setattr(registry_mod, "dns_lookup", lambda target: {"hostname": target})
    captured = {}

    def fake_poc(client, objective, scope_raw, findings):
        captured["findings"] = findings
        return {
            "entries": [
                {
                    "finding_summary": "SQLi in /search",
                    "vuln_class": "sql_injection",
                    "poc_type": "curl",
                    "poc": "curl '...'",
                    "success_indicator": "boolean diff",
                    "caveat": "read-only",
                }
            ],
            "generation_error": None,
        }

    monkeypatch.setattr(graph_mod, "run_poc_generator", fake_poc)

    final_state = graph_mod.run_agent(
        "objective", "example.com", max_steps=5, live_events=False, use_critic_pass=True
    )

    assert captured["findings"] == final_state["findings"]
    assert final_state["poc_exploits"]["entries"][0]["vuln_class"] == "sql_injection"


def test_poc_generator_not_called_when_critic_pass_disabled(monkeypatch):
    _quiet_defense_mapper(monkeypatch)
    monkeypatch.setattr(
        graph_mod,
        "_client",
        lambda: _ScriptedClient(
            [
                _ScriptedResponse([_tool_use("c1", "dns_lookup", target="example.com")]),
                _ScriptedResponse([_tool_use("c2", "finish", summary="done")]),
            ]
        ),
    )
    monkeypatch.setattr(registry_mod, "dns_lookup", lambda target: {"hostname": target})

    def boom(*a, **k):
        raise AssertionError("must not call the PoC generator when use_critic_pass is False")

    monkeypatch.setattr(graph_mod, "run_poc_generator", boom)

    final_state = graph_mod.run_agent(
        "objective", "example.com", max_steps=5, live_events=False, use_critic_pass=False
    )
    assert final_state["poc_exploits"] is None


def test_poc_generator_not_called_with_zero_findings(monkeypatch):
    _quiet_defense_mapper(monkeypatch)
    monkeypatch.setattr(
        graph_mod,
        "_client",
        lambda: _ScriptedClient([_ScriptedResponse([_tool_use("c1", "finish", summary="done")])]),
    )

    def boom(*a, **k):
        raise AssertionError("must not call the PoC generator with zero findings")

    monkeypatch.setattr(graph_mod, "run_poc_generator", boom)

    final_state = graph_mod.run_agent(
        "objective", "example.com", max_steps=5, live_events=False, use_critic_pass=True
    )
    assert final_state["poc_exploits"] is None


def test_poc_entries_get_redacted(monkeypatch):
    # The single most important safety property of this feature: a
    # generated PoC for an authenticated endpoint naturally wants to show
    # the request with its session cookie -- that configured credential
    # must never survive into the saved report.
    _quiet_defense_mapper(monkeypatch)
    monkeypatch.setattr(
        policy_mod, "SETTINGS", Settings(session_headers={"Cookie": "sid=LEAKED-TOKEN"})
    )
    monkeypatch.setattr(
        graph_mod,
        "_client",
        lambda: _ScriptedClient(
            [
                _ScriptedResponse([_tool_use("c1", "dns_lookup", target="example.com")]),
                _ScriptedResponse([_tool_use("c2", "finish", summary="done")]),
            ]
        ),
    )
    monkeypatch.setattr(registry_mod, "dns_lookup", lambda target: {"hostname": target})
    monkeypatch.setattr(
        graph_mod,
        "run_poc_generator",
        lambda client, objective, scope_raw, findings: {
            "entries": [
                {
                    "finding_summary": "IDOR at /api/orders/5",
                    "vuln_class": "idor",
                    "poc_type": "curl",
                    "poc": "curl -H 'Cookie: sid=LEAKED-TOKEN' 'https://example.com/api/orders/6'",
                    "success_indicator": "returns another account's order",
                    "caveat": "sid=LEAKED-TOKEN is the test account",
                }
            ],
            "generation_error": None,
        },
    )

    final_state = graph_mod.run_agent(
        "objective", "example.com", max_steps=5, live_events=False, use_critic_pass=True
    )

    entry = final_state["poc_exploits"]["entries"][0]
    for field in entry:
        assert "LEAKED-TOKEN" not in entry[field], f"token leaked in {field}"
    assert "REDACTED" in entry["poc"]


# --- delegate_to_specialist, end to end through the real orchestrator loop ---


def test_orchestrator_can_delegate_to_a_specialist(monkeypatch):
    monkeypatch.setattr(
        graph_mod,
        "_client",
        lambda: _ScriptedClient(
            [
                # Top-level turn 1: delegate to web_recon.
                _ScriptedResponse(
                    [
                        _tool_use(
                            "c1",
                            "delegate_to_specialist",
                            specialist="web_recon",
                            task="map it",
                            target="example.com",
                        )
                    ]
                ),
                # Specialist's own turn 1: calls dns_lookup.
                _ScriptedResponse([_tool_use("s1", "dns_lookup", target="example.com")]),
                # Specialist's own turn 2: finish.
                _ScriptedResponse([_tool_use("s2", "finish", summary="mapped it")]),
                # Top-level turn 2: finish.
                _ScriptedResponse([_tool_use("c2", "finish", summary="done overall")]),
            ]
        ),
    )
    monkeypatch.setattr(registry_mod, "dns_lookup", lambda target: {"hostname": target})

    final_state = graph_mod.run_agent("objective", "example.com", max_steps=5, live_events=False)

    assert final_state["summary"] == "done overall"
    assert len(final_state["findings"]) == 1
    assert final_state["findings"][0]["tool"] == "dns_lookup"
    assert final_state["findings"][0]["via_specialist"] == "web_recon"
    # The top-level loop itself only took 2 steps -- the specialist's own
    # turns are its own sub-loop, not additional top-level steps.
    assert final_state["step"] == 2


def test_delegation_result_summarized_back_to_orchestrator(monkeypatch):
    monkeypatch.setattr(
        graph_mod,
        "_client",
        lambda: _ScriptedClient(
            [
                _ScriptedResponse(
                    [
                        _tool_use(
                            "c1",
                            "delegate_to_specialist",
                            specialist="web_recon",
                            task="map it",
                            target="example.com",
                        )
                    ]
                ),
                _ScriptedResponse([_tool_use("s1", "finish", summary="nothing notable found")]),
                _ScriptedResponse([_tool_use("c2", "finish", summary="done")]),
            ]
        ),
    )

    final_state = graph_mod.run_agent("objective", "example.com", max_steps=5, live_events=False)

    tool_result_texts = [
        block["content"]
        for msg in final_state["messages"]
        if msg["role"] == "user" and isinstance(msg["content"], list)
        for block in msg["content"]
        if isinstance(block, dict) and block.get("type") == "tool_result"
    ]
    assert any("web_recon" in t and "nothing notable found" in t for t in tool_result_texts)


# --- shared blackboard, end to end through the real orchestrator loop ---


def test_orchestrator_can_post_a_hint_to_the_blackboard(monkeypatch):
    monkeypatch.setattr(
        graph_mod,
        "_client",
        lambda: _ScriptedClient(
            [
                _ScriptedResponse(
                    [
                        _tool_use(
                            "c1",
                            "post_hint",
                            note="example.com/graphql is worth an introspection check",
                            for_specialist="injection_analysis",
                        )
                    ]
                ),
                _ScriptedResponse([_tool_use("c2", "finish", summary="done")]),
            ]
        ),
    )

    final_state = graph_mod.run_agent("objective", "example.com", max_steps=5, live_events=False)

    assert len(final_state["blackboard"]) == 1
    assert final_state["blackboard"][0]["author"] == "orchestrator"
    assert final_state["blackboard"][0]["for_specialist"] == "injection_analysis"


def test_specialist_posted_hint_surfaces_in_delegation_result_for_orchestrator(monkeypatch):
    # The collaboration payoff: web_recon posts a lead during its sub-loop,
    # and that lead comes back to the orchestrator in the delegation
    # tool_result so it can act on it (e.g. delegate to injection_analysis).
    monkeypatch.setattr(
        graph_mod,
        "_client",
        lambda: _ScriptedClient(
            [
                # orchestrator delegates to web_recon
                _ScriptedResponse(
                    [
                        _tool_use(
                            "c1",
                            "delegate_to_specialist",
                            specialist="web_recon",
                            task="map it",
                            target="example.com",
                        )
                    ]
                ),
                # web_recon's sub-loop: post a hint, then finish
                _ScriptedResponse(
                    [
                        _tool_use(
                            "s1",
                            "post_hint",
                            note="found GraphQL at /graphql",
                            for_specialist="injection_analysis",
                            target="https://example.com/graphql",
                        )
                    ]
                ),
                _ScriptedResponse([_tool_use("s2", "finish", summary="mapped")]),
                # orchestrator's next turn: finish
                _ScriptedResponse([_tool_use("c2", "finish", summary="done")]),
            ]
        ),
    )

    final_state = graph_mod.run_agent("objective", "example.com", max_steps=5, live_events=False)

    # The hint made it onto the shared board...
    assert any(h["note"] == "found GraphQL at /graphql" for h in final_state["blackboard"])
    # ...and surfaced to the orchestrator in the delegation tool_result.
    tool_result_texts = [
        block["content"]
        for msg in final_state["messages"]
        if msg["role"] == "user" and isinstance(msg["content"], list)
        for block in msg["content"]
        if isinstance(block, dict) and block.get("type") == "tool_result"
    ]
    assert any("found GraphQL at /graphql" in t and "blackboard" in t.lower() for t in tool_result_texts)


def test_blackboard_hints_get_redacted(monkeypatch):
    # A hint could quote a secret a specialist saw -- the board goes into
    # the report, so configured credentials must be redacted out of it.
    monkeypatch.setattr(
        policy_mod, "SETTINGS", Settings(session_headers={"Cookie": "sid=LEAKED-TOKEN"})
    )
    monkeypatch.setattr(
        graph_mod,
        "_client",
        lambda: _ScriptedClient(
            [
                _ScriptedResponse(
                    [
                        _tool_use(
                            "c1",
                            "post_hint",
                            note="saw sid=LEAKED-TOKEN in app.js",
                            target="https://example.com/?s=sid=LEAKED-TOKEN",
                        )
                    ]
                ),
                _ScriptedResponse([_tool_use("c2", "finish", summary="done")]),
            ]
        ),
    )

    final_state = graph_mod.run_agent("objective", "example.com", max_steps=5, live_events=False)

    entry = final_state["blackboard"][0]
    assert "LEAKED-TOKEN" not in entry["note"]
    assert "LEAKED-TOKEN" not in (entry["target"] or "")
    assert "REDACTED" in entry["note"]


def test_no_hints_means_empty_board_not_none(monkeypatch):
    monkeypatch.setattr(
        graph_mod,
        "_client",
        lambda: _ScriptedClient([_ScriptedResponse([_tool_use("c1", "finish", summary="done")])]),
    )
    final_state = graph_mod.run_agent("objective", "example.com", max_steps=5, live_events=False)
    assert final_state["blackboard"] == []
