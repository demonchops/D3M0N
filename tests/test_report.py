"""write_report: the saved JSON actually includes the summary (and the
pre-review draft, when a critic pass revised it)."""

import json
import os

from d3m0n.tools.report import write_poc_files, write_report


def test_report_includes_summary(tmp_path):
    path = write_report(
        str(tmp_path), "test objective", "example.com", [], summary="Final summary text."
    )
    data = json.loads(open(path).read())
    assert data["summary"] == "Final summary text."
    assert data["objective"] == "test objective"
    assert "summary_before_critic_self_review" not in data


def test_report_includes_pre_critic_draft_when_present(tmp_path):
    path = write_report(
        str(tmp_path),
        "test objective",
        "example.com",
        [],
        summary="Revised summary.",
        summary_before_critic="Original overclaiming draft.",
    )
    data = json.loads(open(path).read())
    assert data["summary"] == "Revised summary."
    assert data["summary_before_critic_self_review"] == "Original overclaiming draft."


def test_report_includes_defense_recommendations_when_present(tmp_path):
    recs = {"entries": [{"finding_summary": "x", "remediation": "y", "detection_ideas": "z"}], "generation_error": None}
    path = write_report(
        str(tmp_path), "test objective", "example.com", [], summary="Summary.", defense_recommendations=recs
    )
    data = json.loads(open(path).read())
    assert data["defense_recommendations"] == recs


def test_report_omits_defense_recommendations_when_absent(tmp_path):
    path = write_report(str(tmp_path), "test objective", "example.com", [], summary="Summary.")
    data = json.loads(open(path).read())
    assert "defense_recommendations" not in data


def test_report_includes_poc_exploits_when_present(tmp_path):
    pocs = {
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
    path = write_report(
        str(tmp_path), "test objective", "example.com", [], summary="Summary.", poc_exploits=pocs
    )
    data = json.loads(open(path).read())
    assert data["poc_exploits"] == pocs


def test_report_omits_poc_exploits_when_absent(tmp_path):
    path = write_report(str(tmp_path), "test objective", "example.com", [], summary="Summary.")
    data = json.loads(open(path).read())
    assert "poc_exploits" not in data


def test_report_includes_collaboration_blackboard_when_present(tmp_path):
    board = [{"author": "web_recon", "for_specialist": "injection_analysis", "target": None, "note": "x"}]
    path = write_report(
        str(tmp_path), "obj", "example.com", [], summary="S.", collaboration_blackboard=board
    )
    data = json.loads(open(path).read())
    assert data["collaboration_blackboard"] == board


def test_report_omits_collaboration_blackboard_when_empty(tmp_path):
    path = write_report(str(tmp_path), "obj", "example.com", [], summary="S.", collaboration_blackboard=[])
    data = json.loads(open(path).read())
    assert "collaboration_blackboard" not in data


# --- write_poc_files: export each PoC as its own reviewable file ---

_ENTRY = {
    "finding_summary": "SQLi in /search?q",
    "vuln_class": "sql_injection",
    "poc_type": "curl",
    "poc": "curl 'https://example.com/search?q=%27+AND+%271%27%3D%271'",
    "success_indicator": "boolean-true differs from the false variant",
    "caveat": "read-only boolean proof; run once",
}


def test_write_poc_files_writes_one_file_per_entry(tmp_path):
    pocs = {"entries": [_ENTRY, {**_ENTRY, "vuln_class": "reflected_xss", "poc_type": "python"}], "generation_error": None}
    paths = write_poc_files(str(tmp_path), pocs)
    assert len(paths) == 2
    assert all(os.path.exists(p) for p in paths)
    # extension follows poc_type; index prefixes the name
    names = sorted(os.path.basename(p) for p in paths)
    assert names == ["finding-1-sql_injection.sh", "finding-2-reflected_xss.py"]


def test_write_poc_files_header_has_finding_and_run_it_yourself_banner(tmp_path):
    paths = write_poc_files(str(tmp_path), {"entries": [_ENTRY], "generation_error": None})
    text = open(paths[0]).read()
    assert "SQLi in /search?q" in text
    assert "REVIEW BEFORE RUNNING" in text
    assert "D3M0N did NOT run it" in text
    assert _ENTRY["poc"] in text  # the actual PoC body is present


def test_write_poc_files_sanitizes_path_traversal_in_vuln_class(tmp_path):
    evil = {**_ENTRY, "vuln_class": "../../etc/cron.d/pwn", "poc_type": "manual_steps"}
    paths = write_poc_files(str(tmp_path), {"entries": [evil], "generation_error": None})
    # The file must land inside the pocs dir under tmp_path, not traverse out.
    assert len(paths) == 1
    written = os.path.realpath(paths[0])
    assert written.startswith(os.path.realpath(str(tmp_path)))
    assert ".." not in os.path.basename(paths[0])


def test_write_poc_files_empty_or_none_returns_empty(tmp_path):
    assert write_poc_files(str(tmp_path), None) == []
    assert write_poc_files(str(tmp_path), {"entries": [], "generation_error": None}) == []


def test_write_poc_files_unknown_poc_type_falls_back_to_txt(tmp_path):
    entry = {**_ENTRY, "poc_type": "something_weird"}
    paths = write_poc_files(str(tmp_path), {"entries": [entry], "generation_error": None})
    assert paths[0].endswith(".txt")


def test_write_poc_files_are_not_executable(tmp_path):
    # Review first, run second -- the exported files must not be marked
    # executable, so nothing can be accidentally fired by a stray run.
    paths = write_poc_files(str(tmp_path), {"entries": [_ENTRY], "generation_error": None})
    mode = os.stat(paths[0]).st_mode
    assert not (mode & 0o111)  # no execute bits
