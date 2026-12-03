"""poc_generator.py: strict-JSON parsing of the one-shot PoC-generation
call, field normalization/truncation, and that it degrades gracefully
(never raises) on every failure mode a text completion can hand back.
Same contract as defense_mapper, so the tests mirror it."""

from d3m0n.agent.poc_generator import run_poc_generator

_FULL_ENTRY = {
    "finding_summary": "SQLi in /search?q",
    "vuln_class": "sql_injection",
    "poc_type": "curl",
    "poc": "curl 'https://example.com/search?q=%27+AND+%271%27%3D%271'",
    "success_indicator": "boolean-true response differs from the false variant",
    "caveat": "read-only boolean proof; run once",
}


class _FakeTextBlock:
    def __init__(self, text):
        self.type = "text"
        self.text = text


class _FakeResponse:
    def __init__(self, text):
        self.content = [_FakeTextBlock(text)]


class _FakeMessages:
    def __init__(self, text):
        self._text = text

    def create(self, **kwargs):
        return _FakeResponse(self._text)


class _FakeClient:
    def __init__(self, text):
        self.messages = _FakeMessages(text)


class _RaisingClient:
    def __init__(self, exc):
        self._exc = exc

    @property
    def messages(self):
        raise self._exc


def _json(entries):
    import json

    return json.dumps(entries)


def test_valid_entry_parsed_with_all_six_fields():
    client = _FakeClient(_json([_FULL_ENTRY]))
    result = run_poc_generator(client, "obj", "example.com", [{"tool": "x"}])

    assert result["generation_error"] is None
    assert len(result["entries"]) == 1
    entry = result["entries"][0]
    assert set(entry) == {
        "finding_summary",
        "vuln_class",
        "poc_type",
        "poc",
        "success_indicator",
        "caveat",
    }
    assert entry["vuln_class"] == "sql_injection"
    assert entry["poc"].startswith("curl ")


def test_markdown_fenced_json_still_parses():
    client = _FakeClient("```json\n" + _json([_FULL_ENTRY]) + "\n```")
    result = run_poc_generator(client, "obj", "example.com", [])
    assert result["generation_error"] is None
    assert len(result["entries"]) == 1


def test_empty_array_is_a_valid_clean_result():
    client = _FakeClient("[]")
    result = run_poc_generator(client, "obj", "example.com", [])
    assert result == {"entries": [], "generation_error": None}


def test_empty_text_response_treated_as_empty_array():
    client = _FakeClient("")
    result = run_poc_generator(client, "obj", "example.com", [])
    assert result == {"entries": [], "generation_error": None}


def test_malformed_json_falls_back_with_generation_error_set():
    client = _FakeClient("not even json {{{")
    result = run_poc_generator(client, "obj", "example.com", [])
    assert result["entries"] == []
    assert result["generation_error"] is not None


def test_non_array_json_falls_back_with_generation_error_set():
    client = _FakeClient('{"not": "an array"}')
    result = run_poc_generator(client, "obj", "example.com", [])
    assert result["entries"] == []
    assert result["generation_error"] is not None


def test_non_object_entries_in_array_are_skipped_not_fatal():
    client = _FakeClient(_json(["just a string", _FULL_ENTRY]))
    result = run_poc_generator(client, "obj", "example.com", [])
    assert result["generation_error"] is None
    assert len(result["entries"]) == 1
    assert result["entries"][0]["vuln_class"] == "sql_injection"


def test_missing_fields_default_to_empty_string():
    client = _FakeClient(_json([{"finding_summary": "x"}]))
    result = run_poc_generator(client, "obj", "example.com", [])
    entry = result["entries"][0]
    assert entry["poc"] == ""
    assert entry["vuln_class"] == ""
    assert entry["caveat"] == ""


def test_client_exception_falls_back_cleanly():
    client = _RaisingClient(RuntimeError("ANTHROPIC_API_KEY is not set."))
    result = run_poc_generator(client, "obj", "example.com", [])
    assert result["entries"] == []
    assert "ANTHROPIC_API_KEY" in result["generation_error"]


def test_one_line_fields_truncated_to_field_limit():
    from d3m0n.agent.poc_generator import _FIELD_CHAR_LIMIT

    long = "x" * (_FIELD_CHAR_LIMIT + 500)
    client = _FakeClient(_json([{**_FULL_ENTRY, "finding_summary": long}]))
    result = run_poc_generator(client, "obj", "example.com", [])
    assert len(result["entries"][0]["finding_summary"]) == _FIELD_CHAR_LIMIT


def test_poc_body_gets_a_larger_cap_than_the_one_line_fields():
    # A short script / multi-line request is the whole point -- the poc
    # body must not be truncated at the tight one-line-field limit, or
    # the operator gets something that doesn't run.
    from d3m0n.agent.poc_generator import _FIELD_CHAR_LIMIT, _POC_CHAR_LIMIT

    assert _POC_CHAR_LIMIT > _FIELD_CHAR_LIMIT
    long_poc = "#" * (_FIELD_CHAR_LIMIT + 500)  # longer than a one-line field allows
    client = _FakeClient(_json([{**_FULL_ENTRY, "poc": long_poc}]))
    result = run_poc_generator(client, "obj", "example.com", [])
    # Not truncated down to the one-line limit.
    assert len(result["entries"][0]["poc"]) == _FIELD_CHAR_LIMIT + 500


def test_poc_body_truncated_at_its_own_cap_when_enormous():
    from d3m0n.agent.poc_generator import _POC_CHAR_LIMIT

    huge = "#" * (_POC_CHAR_LIMIT + 1000)
    client = _FakeClient(_json([{**_FULL_ENTRY, "poc": huge}]))
    result = run_poc_generator(client, "obj", "example.com", [])
    assert len(result["entries"][0]["poc"]) == _POC_CHAR_LIMIT
