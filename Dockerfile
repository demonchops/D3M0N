# D3M0N container image.
#
# Ships the DETECTION/RECON binaries the tool wrappers look for so they
# stop no-op'ing with "<binary> is not installed":
#   nmap (service/version detection), subfinder (subdomain enum),
#   httpx (HTTP probing/tech detection), nuclei (template-based
#   detection), ffuf (content discovery).
#
# Deliberately NO sqlmap / dalfox / metasploit / any exploit framework,
# and NO shell tool. D3M0N invokes each binary through a fixed-argv
# subprocess wrapper (tools/scan.py, subdomain.py, vuln.py, fuzz.py) — it
# never runs a shell and the model cannot inject flags, so putting these
# on PATH only makes the existing detection tools functional. This image
# does not turn D3M0N into an exploitation platform; that boundary is the
# whole point of the project.

# ---- builder: fetch the Go-based detection tools ----
# Pinned to major versions; @latest within each resolves a current patch.
# Pin to exact @vX.Y.Z tags if you want fully reproducible builds.
FROM golang:1.24-bookworm AS tools
ENV GOBIN=/out
RUN mkdir -p /out \
 && go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest \
 && go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest \
 && go install github.com/projectdiscovery/httpx/cmd/httpx@latest \
 && go install github.com/ffuf/ffuf/v2@latest

# ---- final image ----
FROM python:3.12-slim-bookworm

# nmap from Debian; the three Go tools copied from the builder stage.
RUN apt-get update \
 && apt-get install -y --no-install-recommends nmap ca-certificates \
 && rm -rf /var/lib/apt/lists/*
COPY --from=tools /out/nuclei /out/subfinder /out/httpx /out/ffuf /usr/local/bin/

WORKDIR /app
COPY pyproject.toml ./
COPY src ./src
RUN pip install --no-cache-dir .

# Run as a non-root user (same posture as ARTEX's uid 10001 executor).
# The detection tools don't need root: the nmap wrapper uses -sV -Pn,
# which runs as an unprivileged TCP connect scan for a normal user.
RUN useradd --create-home --uid 10001 d3m0n
USER d3m0n

# D3M0N takes scope/objective as CLI args and reads secrets from the
# environment. Typical run (mount a scope file, pass the API key):
#
#   docker build -t d3m0n .
#   docker run --rm -it \
#     -e ANTHROPIC_API_KEY \
#     -v "$PWD/scope.json:/app/scope.json:ro" \
#     -v "$PWD/d3m0n_runs:/app/d3m0n_runs" \
#     d3m0n --scope-file scope.json --objective "..." --mode pentest
#
# For the keyless local-model backend, pass -e D3M0N_BACKEND=local and
# -e D3M0N_LOCAL_MODEL_URL=... instead (point it at a reachable Ollama/
# vLLM endpoint; on Linux, --network=host or host.docker.internal).
ENTRYPOINT ["d3m0n"]
CMD ["--help"]
