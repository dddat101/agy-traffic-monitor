# agy-traffic-monitor (`agy-mon`)

Hybrid network traffic monitor, statistics engine, and anomaly detector for **agy CLI** (and all child processes it spawns such as MCP servers, shell tools, and subagents).

## Features

- **Hybrid Collection (Non-Root, Zero TLS MITM):**
  - **Process & Socket Monitor (default):** Reads Linux `/proc` process trees and `/proc/net/{tcp,tcp6,udp,udp6}` (with optional `ss -tunapi` byte enrichment and async reverse-DNS cache) to track `agy` and every descendant process (`agy-core`, `mcp-server`, `shell-tool`, `child-process`).
  - **Local HTTP/HTTPS Forward Proxy (`--with-proxy` / `proxy`):** Pass-through `HTTP/1.1` & `CONNECT` tunnel proxy on `127.0.0.1:8899` capturing exact destination domains, ports, latency, byte volumes, and local PID attribution without breaking TLS.
- **Rule + Statistical Anomaly Detection:**
  - `DENYLIST_DESTINATION` (`critical`) — matches explicit denied domain globs or CIDRs.
  - `UNKNOWN_DESTINATION` (`medium`/`high`) — remote host/IP outside configured allowlist.
  - `UNUSUAL_PORT` (`medium`) — outbound traffic on non-standard ports (default allowed: `443`, `53`).
  - `RAW_IP_CONNECTION` (`medium`) — direct IP egress with no known hostname.
  - `UNEXPECTED_CHILD_EGRESS` (`high`) — spawned child process (`mcp-server`, `shell-tool`, etc.) connecting to non-allowlisted endpoints.
  - `CONNECTION_BURST` (`medium`/`high`) — sliding-window connection rate limit exceeded.
  - `TRAFFIC_SPIKE` (`high`) — EWMA + Z-score byte-volume anomaly with persistent SQLite baselines.
  - `BEACONING_DETECTED` (`high`) — periodic outbound connections with low inter-arrival jitter (CV).
- **Persistence, Dashboards & Realtime Alerting:**
  - SQLite WAL database (`~/.local/share/agy-traffic-monitor/traffic.db`) with `stats`, `alerts`, `baseline`, and `export` (JSON/CSV).
  - Live `rich` TUI (`agy-mon watch`) and self-contained offline local Web Dashboard (`127.0.0.1:8765`).
  - Pluggable non-blocking alert sinks: Console, rotating JSONL file, Syslog, and HTTP Webhook (timeout, retries, rate limiting).

## Installation

Create a virtual environment and install in editable mode:

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
```

*(Offline fallback when `setuptools`, `pyyaml`, and `rich` are installed in system Python:)*

```bash
python3 -m venv --system-site-packages .venv
.venv/bin/pip install --no-build-isolation --no-deps -e .
```

To run `agy-mon` globally from any directory without activating `.venv`:

```bash
mkdir -p ~/.local/bin
ln -sf /home/datdd/workspace/agy-traffic-monitor/.venv/bin/agy-mon ~/.local/bin/agy-mon
```

## Quickstart

```bash
# Generate starter YAML policy/config
agy-mon config init --output agy-monitor.yaml
agy-mon config validate --config agy-monitor.yaml

# 1. Start live socket monitor with Rich TUI
agy-mon watch --config agy-monitor.yaml

# 2. Hybrid mode: socket monitor + local forward proxy + local Web Dashboard
agy-mon watch --with-proxy --with-web --config agy-monitor.yaml
# In another shell, optionally route agy CLI through the forward proxy for exact hostnames:
export HTTP_PROXY=http://127.0.0.1:8899
export HTTPS_PROXY=http://127.0.0.1:8899

# 3. Query statistics, alerts, and export reports
agy-mon stats --since 1h
agy-mon alerts --since 24h --severity high
agy-mon export connections --format csv --output connections.csv
agy-mon export alerts --format json --output alerts.json

# 4. Launch standalone Web Dashboard (http://127.0.0.1:8765)
agy-mon web

# 5. Inspect or reset learned EWMA traffic baselines
agy-mon baseline show
agy-mon baseline reset
```

## Testing

```bash
.venv/bin/pytest
```

## Documentation

- [Documentation Index](docs/README.md)
- [01 — Requirements & Threat Analysis (SRS)](docs/01-requirements-and-analysis.md)
- [02 — Architecture & Detailed Design (SDD)](docs/02-architecture-and-design.md)
- [03 — Implementation & Developer Guide](docs/03-implementation-guide.md)
- [04 — User, Configuration & Operations Guide](docs/04-user-and-operations-guide.md)
