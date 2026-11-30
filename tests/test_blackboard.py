"""blackboard.py: posting/validation/capping, who-sees-what routing,
and the digest rendering."""

from d3m0n.agent.blackboard import (
    MAX_ENTRIES,
    NOTE_CHAR_LIMIT,
    POST_HINT_TOOL_SCHEMA,
    handle_post_hint_call,
    hints_for,
    post_hint_entry,
    render_hints,
)
from d3m0n.agent.specialists import SPECIALISTS


# --- post_hint_entry ---


def test_post_basic_hint():
    board = []
    entry, ack = post_hint_entry(board, "web_recon", "found /graphql", "injection_analysis", "https://x/graphql")
    assert entry is not None
    assert entry["author"] == "web_recon"
    assert entry["for_specialist"] == "injection_analysis"
    assert entry["target"] == "https://x/graphql"
    assert entry["note"] == "found /graphql"
    assert board == [entry]
    assert "injection_analysis" in ack


def test_empty_note_rejected():
    board = []
    entry, ack = post_hint_entry(board, "web_recon", "   ")
    assert entry is None
    assert board == []
    assert "empty" in ack.lower()


def test_none_note_rejected():
    board = []
    entry, _ = post_hint_entry(board, "web_recon", None)
    assert entry is None


def test_unknown_for_specialist_demoted_to_general_not_rejected():
    board = []
    entry, _ = post_hint_entry(board, "web_recon", "a note", "not_a_specialist")
    assert entry is not None
    assert entry["for_specialist"] is None  # demoted, still posted


def test_valid_for_specialist_kept():
    board = []
    for name in SPECIALISTS:
        entry, _ = post_hint_entry(board, "orchestrator", "x", name)
        assert entry["for_specialist"] == name


def test_note_truncated_to_limit():
    board = []
    entry, _ = post_hint_entry(board, "web_recon", "x" * (NOTE_CHAR_LIMIT + 100))
    assert len(entry["note"]) == NOTE_CHAR_LIMIT


def test_empty_target_becomes_none():
    board = []
    entry, _ = post_hint_entry(board, "web_recon", "note", None, "")
    assert entry["target"] is None


def test_board_full_rejects_further_posts():
    board = [{"author": "x", "for_specialist": None, "target": None, "note": "n"} for _ in range(MAX_ENTRIES)]
    entry, ack = post_hint_entry(board, "web_recon", "one more")
    assert entry is None
    assert "full" in ack.lower()
    assert len(board) == MAX_ENTRIES


# --- hints_for ---


def test_hints_for_includes_addressed_and_general():
    board = []
    post_hint_entry(board, "web_recon", "for injection", "injection_analysis")
    post_hint_entry(board, "web_recon", "general note")  # for_specialist None
    post_hint_entry(board, "web_recon", "for fuzzing", "fuzzing")

    got = hints_for(board, "injection_analysis")
    notes = {e["note"] for e in got}
    assert notes == {"for injection", "general note"}  # not the fuzzing-addressed one


def test_hints_for_excludes_own_posts():
    board = []
    post_hint_entry(board, "injection_analysis", "my own general note")  # general, but authored by me
    post_hint_entry(board, "web_recon", "someone else's general note")

    got = hints_for(board, "injection_analysis")
    notes = {e["note"] for e in got}
    assert notes == {"someone else's general note"}  # my own not handed back to me


def test_hints_for_empty_board():
    assert hints_for([], "web_recon") == []


# --- render_hints ---


def test_render_hints_empty_is_empty_string():
    assert render_hints([]) == ""


def test_render_hints_includes_author_note_and_target():
    board = []
    post_hint_entry(board, "web_recon", "found graphql", "injection_analysis", "https://x/gql")
    text = render_hints(board)
    assert "web_recon" in text
    assert "found graphql" in text
    assert "https://x/gql" in text


def test_render_hints_caps_and_notes_omission():
    board = [{"author": "a", "for_specialist": None, "target": None, "note": f"note{i}"} for i in range(50)]
    text = render_hints(board)
    # Only the most recent window is shown, with a note that there are more.
    assert "note49" in text
    assert "note0" not in text
    assert "most recent" in text


# --- handle_post_hint_call (the tool-use adapter both loops share) ---


class _Call:
    def __init__(self, call_id, **inp):
        self.id = call_id
        self.input = inp


def test_handle_post_hint_call_appends_and_acks():
    board = []
    call = _Call("c1", note="lead here", for_specialist="fuzzing", target="https://x")
    result = handle_post_hint_call(call, "web_recon", board)
    assert result["type"] == "tool_result"
    assert result["tool_use_id"] == "c1"
    assert len(board) == 1
    assert board[0]["author"] == "web_recon"
    assert board[0]["for_specialist"] == "fuzzing"


def test_handle_post_hint_call_empty_note_acks_without_appending():
    board = []
    call = _Call("c1", note="")
    result = handle_post_hint_call(call, "web_recon", board)
    assert result["tool_use_id"] == "c1"
    assert board == []


# --- schema sanity ---


def test_post_hint_schema_enum_lists_every_specialist():
    enum = POST_HINT_TOOL_SCHEMA["input_schema"]["properties"]["for_specialist"]["enum"]
    assert set(enum) == set(SPECIALISTS.keys())


def test_post_hint_schema_only_requires_note():
    assert POST_HINT_TOOL_SCHEMA["input_schema"]["required"] == ["note"]
