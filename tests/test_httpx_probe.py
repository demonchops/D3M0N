"""httpx_probe: fixed-argv invocation and JSON-line parsing, with the
subprocess + which mocked so no real httpx binary is needed."""

import subprocess

import d3m0n.tools.httpx_probe as httpx_mod


class _FakeProc:
    def __init__(self, stdout="", stderr="", returncode=0):
        self.stdout = stdout
        self.stderr = stderr
        self.returncode = returncode


def test_parses_json_lines(monkeypatch):
    monkeypatch.setattr(httpx_mod.shutil, "which", lambda _: "/usr/local/bin/httpx")
    line = (
        '{"url":"https://example.com","status_code":200,"title":"Example",'
        '"webserver":"nginx","tech":["nginx","PHP"]}'
    )
    monkeypatch.setattr(subprocess, "run", lambda *a, **k: _FakeProc(stdout=line + "\n"))

    result = httpx_mod.httpx_probe("example.com")
    assert result["count"] == 1
    r = result["results"][0]
    assert r["url"] == "https://example.com"
    assert r["status_code"] == 200
    assert r["title"] == "Example"
    assert r["webserver"] == "nginx"
    assert r["tech"] == ["nginx", "PHP"]


def test_fixed_argv_has_no_shell_and_targets_only_the_given_host(monkeypatch):
    monkeypatch.setattr(httpx_mod.shutil, "which", lambda _: "/usr/local/bin/httpx")
    captured = {}

    def fake_run(cmd, **kwargs):
        captured["cmd"] = cmd
        return _FakeProc(stdout="")

    monkeypatch.setattr(subprocess, "run", fake_run)
    httpx_mod.httpx_probe("example.com")

    cmd = captured["cmd"]
    assert isinstance(cmd, list)  # argv list, never a shell string
    assert cmd[0].endswith("httpx")
    assert "-u" in cmd and "example.com" in cmd
    # recon flags only -- nothing that sends a request body / payload
    assert "-json" in cmd and "-silent" in cmd


def test_malformed_json_lines_skipped_not_fatal(monkeypatch):
    monkeypatch.setattr(httpx_mod.shutil, "which", lambda _: "/usr/local/bin/httpx")
    stdout = 'not json\n{"url":"https://x","status_code":200}\n{bad\n'
    monkeypatch.setattr(subprocess, "run", lambda *a, **k: _FakeProc(stdout=stdout))

    result = httpx_mod.httpx_probe("x")
    assert result["count"] == 1
    assert result["results"][0]["url"] == "https://x"


def test_timeout_returns_error_not_raise(monkeypatch):
    monkeypatch.setattr(httpx_mod.shutil, "which", lambda _: "/usr/local/bin/httpx")

    def fake_run(*a, **k):
        raise subprocess.TimeoutExpired(cmd="httpx", timeout=30)

    monkeypatch.setattr(subprocess, "run", fake_run)
    result = httpx_mod.httpx_probe("example.com")
    assert "error" in result
    assert "timed out" in result["error"]


def test_empty_output_is_zero_results(monkeypatch):
    monkeypatch.setattr(httpx_mod.shutil, "which", lambda _: "/usr/local/bin/httpx")
    monkeypatch.setattr(subprocess, "run", lambda *a, **k: _FakeProc(stdout="\n\n"))
    result = httpx_mod.httpx_probe("example.com")
    assert result["count"] == 0
    assert result["results"] == []
