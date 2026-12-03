"""Fast HTTP probing via ProjectDiscovery's httpx (skips cleanly if not
installed). Detection/recon only — same category as subfinder/nuclei: it
asks a host what it is (status, title, web server, detected tech) and
reports back. Fixed-argv subprocess, no shell, no exploit behavior."""

from __future__ import annotations

import json
import shutil
import subprocess


def httpx_probe(target: str, timeout_s: int = 30) -> dict:
    """Probe `target` (a host or URL) with httpx and report what it is:
    HTTP status, page title, web-server banner, and detected technologies.

    Install: go install github.com/projectdiscovery/httpx/cmd/httpx@latest
    """
    binary = shutil.which("httpx")
    if binary is None:
        return {
            "target": target,
            "error": "httpx is not installed; skipping. Install: "
            "go install github.com/projectdiscovery/httpx/cmd/httpx@latest",
        }

    # Fixed argv: ask only for recon facts (status/title/server/tech), as
    # JSON, for exactly the one target. No request-body/payload flags.
    cmd = [
        binary,
        "-u",
        target,
        "-silent",
        "-json",
        "-no-color",
        "-status-code",
        "-title",
        "-web-server",
        "-tech-detect",
    ]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout_s, check=False)
    except subprocess.TimeoutExpired:
        return {"target": target, "error": f"httpx timed out after {timeout_s}s"}

    results = []
    for line in proc.stdout.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            data = json.loads(line)
        except json.JSONDecodeError:
            continue
        results.append(
            {
                "url": data.get("url"),
                "status_code": data.get("status_code") or data.get("status-code"),
                "title": data.get("title"),
                "webserver": data.get("webserver") or data.get("web-server"),
                "tech": data.get("tech") or data.get("technologies"),
            }
        )

    return {
        "target": target,
        "command": " ".join(cmd),
        "returncode": proc.returncode,
        "results": results,
        "count": len(results),
        "stderr": (proc.stderr or "")[:2000],
    }
