# 04 — User, Configuration & Operations Guide

- **Document ID:** `ATM-OPS-001`
- **Project:** `agy-traffic-monitor` (`agy-mon`)
- **Version:** `0.1.0`

---

## 1. Installation

### 1.1 Standard Virtual Environment Setup (PEP 668 Safe)

```bash
cd /home/datdd/workspace/agy-traffic-monitor
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
```

Offline fallback when `setuptools`, `pyyaml`, and `rich` are already present in system Python:

```bash
python3 -m venv --system-site-packages .venv
.venv/bin/pip install --no-build-isolation --no-deps -e .
```

### 1.2 Run `agy-mon` Globally from Any Directory (Recommended)

Symlink the `.venv` entry point into `~/.local/bin` (ensure `~/.local/bin` is on your `PATH`):

```bash
mkdir -p ~/.local/bin
ln -sf /home/datdd/workspace/agy-traffic-monitor/.venv/bin/agy-mon ~/.local/bin/agy-mon
agy-mon --version
```

Optional persistent default config so you do not need `--config` on every command:

```bash
mkdir -p ~/.config/agy-traffic-monitor
agy-mon config init --output ~/.config/agy-traffic-monitor/config.yaml
echo 'export AGY_MON_CONFIG="$HOME/.config/agy-traffic-monitor/config.yaml"' >> ~/.bashrc
source ~/.bashrc
```

---

## 2. Operating Modes & Quickstart Playbooks

### Mode A: Zero-Config Non-Root Socket Monitor (Default)
Tracks all currently running and newly launched `agy` sessions and descendant processes with zero changes to `agy`:

```bash
agy-mon watch
```

### Mode B: Full Hybrid Mode (Socket + Local Forward Proxy + Web Dashboard)
Best for maximum visibility: combines process-tree socket monitoring, exact domain/byte accounting via the local forward proxy, and the browser-based Web Dashboard:

```bash
# Terminal 1: start hybrid monitor
agy-mon watch --with-proxy --with-web

# Terminal 2: route agy CLI through the passive local forward proxy
export HTTP_PROXY=http://127.0.0.1:8899
export HTTPS_PROXY=http://127.0.0.1:8899
agy
```

Open the local Web Dashboard at **`http://127.0.0.1:8765`**.

### Mode C: Headless / SIEM / Webhook Streaming Mode
Ideal for background logging, CI sandboxes, or forwarding alerts into Slack/PagerDuty/SIEM:

```bash
agy-mon watch \
  --no-tui \
  --json \
  --jsonl ~/.local/share/agy-traffic-monitor/alerts.jsonl \
  --webhook https://hooks.internal.example/agy-alerts
```

### Mode D: Persistent Background Service (`systemd --user`)
Create `~/.config/systemd/user/agy-mon.service`:

```ini
[Unit]
Description=agy CLI Traffic Monitor
After=network-online.target

[Service]
Type=simple
ExecStart=%h/.local/bin/agy-mon watch --no-tui --with-proxy --with-web --config %h/.config/agy-traffic-monitor/config.yaml
Restart=on-failure
RestartSec=3

[Install]
WantedBy=default.target
```

Enable and start:

```bash
systemctl --user daemon-reload
systemctl --user enable --now agy-mon.service
systemctl --user status agy-mon.service
```

---

## 3. Complete CLI Reference (`agy-mon`)

Global flags supported across subcommands:
- `-c, --config <path>` — Path to YAML config file (overrides `AGY_MON_CONFIG`).
- `--db <path>` — Override SQLite database path (overrides `AGY_MON_DB`).
- `--json` — Emit machine-readable JSON (or NDJSON stream in `watch`/`proxy`).

### `agy-mon watch`
Start live traffic monitoring (socket collector + optional proxy & web UI).
- `--interval <float>` — Socket polling interval in seconds (default `1.0`).
- `--with-proxy` / `--proxy-host <host>` / `--proxy-port <port>` — Enable local forward proxy (default `127.0.0.1:8899`).
- `--with-web` / `--web-host <host>` / `--web-port <port>` — Enable local Web Dashboard (default `127.0.0.1:8765`).
- `--no-tui` — Disable Rich live TUI and print plain status/alerts.
- `--webhook <url>` — Override HTTP webhook endpoint for realtime alerts.
- `--jsonl <path>` — Override JSONL alert log path.
- `--duration <float>` — Stop automatically after `N` seconds.

### `agy-mon proxy`
Run standalone forward proxy collector (`--host`, `--port`, `--duration`, `--json`).

### `agy-mon web`
Launch standalone local Web Dashboard reading from SQLite (`--host`, `--port`, `--db`).

### `agy-mon stats`
Query aggregated traffic statistics:
```bash
agy-mon stats --since 1h
agy-mon stats --since 24h --role shell-tool --source socket --json
```
Options: `--since <15m|1h|24h|7d|ISO>`, `--until <rel|ISO>`, `--role <role>`, `--source <socket|proxy>`, `--top <N>`.

### `agy-mon alerts`
List recorded anomaly alerts:
```bash
agy-mon alerts --since 24h --severity high
agy-mon alerts --rule UNEXPECTED_CHILD_EGRESS --limit 20 --json
```
Options: `--since`, `--until`, `--severity <low|medium|high|critical>`, `--rule <rule_id>`, `--limit <N>`.

### `agy-mon export <connections|alerts|stats>`
Export historical data to JSON or CSV (stdout or `--output`):
```bash
agy-mon export connections --format csv --since 24h --output connections.csv
agy-mon export alerts --format json --output alerts.json
agy-mon export stats --format csv --output top_destinations.csv
```

### `agy-mon baseline <show|reset>`
Inspect or clear learned EWMA byte-volume baselines:
```bash
agy-mon baseline show
agy-mon baseline reset --json
```

### `agy-mon config <init|show|validate>`
Generate, inspect, or validate YAML configurations:
```bash
agy-mon config init --output agy-monitor.yaml [--force]
agy-mon config validate --config agy-monitor.yaml --json
agy-mon config show --config agy-monitor.yaml
```

### Exit Codes
- `0` — Success.
- `2` — Configuration validation error (`ConfigError`), invalid time filter, or CLI usage error.

---

## 4. Configuration Reference (`YAML`)

Environment variables:
- `AGY_MON_CONFIG` — Default YAML config path when `--config` is omitted.
- `AGY_MON_DB` — Override `storage.db_path`.
- `AGY_MON_WEBHOOK_URL` — Override `alerting.webhook_url`.

| Section / Key | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `monitor.poll_interval_sec` | float | `1.0` | `/proc` polling interval in seconds (`> 0`). |
| `monitor.proc_root` | str | `"/proc"` | Root procfs directory. |
| `monitor.use_ss_enrichment` | bool | `true` | Enrich per-socket bytes via `ss -tunapi`. |
| `monitor.enable_reverse_dns` | bool | `true` | Enable non-blocking reverse-DNS cache. |
| `monitor.dns_cache_ttl_sec` | int | `300` | TTL for cached rDNS entries. |
| `monitor.root_patterns` | list[str] | `["agy", "antigravity", "language_server"]` | Patterns matching `agy` root processes. |
| `monitor.mcp_patterns` | list[str] | `["mcp", "model-context-protocol"]` | Patterns classifying `mcp-server` descendants. |
| `monitor.shell_tool_names` | list[str] | `["bash", "sh", "curl", ...]` | Basenames classified as `shell-tool`. |
| `proxy.host` / `proxy.port` | str / int | `"127.0.0.1"` / `8899` | Bind address for local forward proxy. |
| `proxy.connect_timeout_sec` | float | `15.0` | Upstream TCP connect timeout. |
| `proxy.idle_timeout_sec` | float | `300.0` | Idle tunnel read timeout. |
| `web.host` / `web.port` | str / int | `"127.0.0.1"` / `8765` | Bind address for local Web Dashboard. |
| `storage.db_path` | str | `~/.local/share/agy-traffic-monitor/traffic.db` | SQLite WAL database path. |
| `storage.retention_days` | int | `30` | Retention horizon for pruning. |
| `policy.allow_loopback` | bool | `true` | Exempt `127.0.0.0/8`, `::1`, `localhost` from policy alerts. |
| `policy.allowed_domains` | list[str] | Google/Antigravity globs + `localhost` | Permitted domain globs (`*.googleapis.com`, etc.). |
| `policy.allowed_cidrs` | list[str] | Loopback + Google AS15169 CIDRs (`172.217.0.0/16`, `142.250.0.0/15`, `216.58.192.0/19`, IPv6) | Permitted remote IP/CIDR ranges. |
| `policy.denied_domains` | list[str] | `[]` | Explicitly blocked domain globs (`critical`). |
| `policy.denied_cidrs` | list[str] | `[]` | Explicitly blocked IP/CIDR ranges (`critical`). |
| `policy.allowed_ports` | list[int] | `[443, 53]` | Permitted remote destination ports. |
| `policy.allowed_child_processes` | list[str] | `["agy-core"]` | Child roles/names exempted from `UNEXPECTED_CHILD_EGRESS`. |
| `policy.flag_raw_ip_connections` | bool | `true` | Alert on connections with no hostname and non-allowlisted IP. |
| `policy.flag_unexpected_child_egress` | bool | `true` | Alert on child processes connecting to non-allowlisted hosts. |
| `detection.cooldown_sec` | float | `60.0` | Deduplication cooldown per `(rule_id, destination, role)`. |
| `detection.burst_window_sec` | float | `60.0` | Sliding window for connection burst rule. |
| `detection.burst_max_connections` | int | `30` | Max new connections per window before `CONNECTION_BURST`. |
| `detection.spike_ewma_alpha` | float | `0.25` | EWMA smoothing factor in `(0, 1]`. |
| `detection.spike_min_samples` | int | `8` | Minimum samples before evaluating Z-score spikes. |
| `detection.spike_zscore_threshold` | float | `3.0` | Z-score threshold for `TRAFFIC_SPIKE`. |
| `detection.spike_min_bytes` | int | `524288` | Minimum bytes (512 KiB) to avoid noisy tiny-flow spikes. |
| `detection.beaconing_min_samples` | int | `6` | Minimum connection samples for interval CV analysis. |
| `detection.beaconing_min_interval_sec` | float | `5.0` | Lower bound of mean beaconing interval. |
| `detection.beaconing_max_interval_sec` | float | `3600.0` | Upper bound of mean beaconing interval. |
| `detection.beaconing_max_cv` | float | `0.15` | Maximum Coefficient of Variation (`stdev / mean`) to flag beaconing. |
| `alerting.console_enabled` | bool | `true` | Emit alerts to stdout (disabled automatically while TUI is active). |
| `alerting.console_json` | bool | `false` | Format console alerts as JSONL. |
| `alerting.jsonl_path` | str | `""` | Path for rotating JSONL alert log (disabled if empty). |
| `alerting.syslog_enabled` | bool | `false` | Send alerts to local syslog (`syslog_address`, default `/dev/log`). |
| `alerting.webhook_url` | str | `""` | HTTP(S) webhook POST URL (disabled if empty). |
| `alerting.webhook_timeout_sec` | float | `5.0` | Per-request webhook timeout. |
| `alerting.webhook_retries` | int | `2` | Number of retries on failure. |
| `alerting.webhook_rate_limit_per_min` | int | `30` | Max webhook POST deliveries per 60 seconds. |
| `alerting.webhook_headers` | dict | `{}` | Extra HTTP headers (e.g., `Authorization: Bearer ...`). |

---

## 5. Local Web Dashboard & REST API Reference

When running `agy-mon web` or `agy-mon watch --with-web`, the embedded server exposes:

| Endpoint | Query Parameters | Response Summary |
| :--- | :--- | :--- |
| `GET /` | — | Self-contained offline HTML/CSS/SVG/JS live dashboard |
| `GET /api/health` | — | `{"ok": true, "timestamp": "..."}` |
| `GET /api/overview` | `since` (default `1h`), `until`, `role`, `source` | Totals (`summary`), `top_destinations`, `top_ports`, `by_role`, `alerts_by_severity`, `alerts_by_rule` |
| `GET /api/connections` | `since`, `until`, `role`, `source`, `destination`, `limit` (max 500) | `{"connections": [...], "count": N}` |
| `GET /api/alerts` | `since`, `until`, `severity`, `rule`, `limit` (max 500) | `{"alerts": [...], "count": N}` |
| `GET /api/timeseries` | `since` (default `1h`), `until`, `bucket` (seconds, min 5, default 60) | `{"points": [...], "bucket_seconds": 60}` |
| `GET /api/processes` | — | Currently tracked `agy` processes and roles (`{"processes": [...], "count": N}`) |

---

## 6. Anomaly Alert Triage Playbook

| Rule ID | Severity | Meaning | Recommended Operator Action |
| :--- | :--- | :--- | :--- |
| `DENYLIST_DESTINATION` | `critical` | Destination matched explicit denylist domain/CIDR. | Immediately inspect `pid` & `cmdline`, terminate offending child process/MCP server, and review recent session transcript. |
| `UNEXPECTED_CHILD_EGRESS` | `high` | A spawned `mcp-server`, `shell-tool`, or `child-process` contacted a non-allowlisted external host. | Inspect `evidence.cmdline`. If legitimate (e.g., `pip` downloading from `pypi.org` or a trusted MCP endpoint), add the domain to `policy.allowed_domains`; otherwise investigate unauthorized tool activity. |
| `BEACONING_DETECTED` | `high` | Highly regular periodic connections (`CV <= 0.15`) to the same host. | Check whether an MCP server or background poller has a fixed heartbeat interval. If unexpected, audit the process binary and network target. |
| `TRAFFIC_SPIKE` | `high` | Byte transfer greatly exceeded learned EWMA baseline (`z >= 3.0`, `>= 512 KiB`). | Verify whether a large file/package download or artifact upload occurred. If normal after workflow changes, run `agy-mon baseline reset`. |
| `CONNECTION_BURST` | `medium`/`high` | High rate of new connections in sliding window (`> 30/min`). | Check for retry loops, parallel package managers, or scanning scripts spawned under `agy`. |
| `UNKNOWN_DESTINATION` | `medium`/`high` | Remote host/IP not in `policy.allowed_domains` or `allowed_cidrs`. | Review destination via `agy-mon alerts --rule UNKNOWN_DESTINATION`; whitelist expected enterprise/package domains in YAML config. |
| `RAW_IP_CONNECTION` | `medium` | Outbound connection with no resolved/proxied hostname. | In socket-only mode, enable `--with-proxy` for exact domain capture or allowlist known CDN CIDRs if expected. |
| `UNUSUAL_PORT` | `medium` | Outbound traffic to port outside `policy.allowed_ports`. | Confirm whether SSH (`22`), custom registries, or local lab ports are intentional; add permitted ports to `policy.allowed_ports`. |

---

## 7. Troubleshooting

| Symptom | Cause | Resolution |
| :--- | :--- | :--- |
| `No agy processes found` in TUI | `agy` is not currently running or uses a custom binary name | Start `agy` in another terminal, or add your binary name to `monitor.root_patterns` in YAML config. |
| Connections show raw IPs instead of domain names | Socket mode relies on reverse DNS (many cloud IPs lack PTR records or return generic CDN names) | Run in hybrid mode (`agy-mon watch --with-proxy`) and export `HTTP_PROXY`/`HTTPS_PROXY=http://127.0.0.1:8899` for exact domain visibility. |
| `bytes_sent` / `bytes_recv` show `0 B` in socket mode | `ss` is missing or kernel restricts TCP info counters for short-lived sockets | Verify `which ss`, or use `--with-proxy` for exact bidirectional byte accounting. |
| `Configuration error: Unknown keys...` | Typo in YAML config file | Run `agy-mon config validate --config <file>` and compare against `configs/default_policy.yaml`. |
| Port already in use on `8899` or `8765` | Another process or previous `agy-mon` instance is listening | Pass `--proxy-port` / `--web-port` or adjust `proxy.port` / `web.port` in YAML config. |
