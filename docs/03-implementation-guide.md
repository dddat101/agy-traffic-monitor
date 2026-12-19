# 03 — Implementation & Developer Engineering Guide

- **Document ID:** `ATM-IMP-001`
- **Project:** `agy-traffic-monitor` (`agy-mon`)
- **Version:** `0.1.0`

---

## 1. Repository & Package Layout

```text
agy-traffic-monitor/
├── pyproject.toml                   # PEP 621 package metadata, `agy-mon` entry point, pytest config
├── devflow.yaml                     # 5-stage devflow workflow config (build + pytest JUnit verification)
├── configs/
│   └── default_policy.yaml          # Reference YAML configuration & allowlist policy
├── docs/                            # Engineering & operations documentation suite
├── src/agy_monitor/
│   ├── __init__.py                  # Package version
│   ├── __main__.py                  # `python -m agy_monitor` entry point
│   ├── models.py                    # Core dataclasses: ProcessInfo, ConnectionRecord, TrafficSample, AnomalyAlert, BaselineEntry
│   ├── config.py                    # AppConfig hierarchy, YAML + env loader, strict validator
│   ├── runtime.py                   # MonitorOrchestrator coordinating collectors, detection, DB, sinks, and UI
│   ├── cli.py                       # Argparse CLI (`agy-mon`) command handlers
│   ├── collectors/
│   │   ├── proc_tree.py             # /proc process tree scanner, role classifier, /proc/<pid>/io reader
│   │   ├── dns_cache.py             # Non-blocking TTL reverse-DNS thread pool cache
│   │   ├── socket_collector.py      # /proc/<pid>/fd + /proc/net/{tcp,tcp6,udp,udp6} + `ss -tunapi` enrichment
│   │   └── proxy_collector.py       # Asyncio HTTP/1.1 & CONNECT pass-through forward proxy + PID attribution
│   ├── detection/
│   │   ├── policy.py                # Allowlist/denylist, port, raw-IP, and child-process egress rules
│   │   ├── stats_baseline.py        # Burst sliding window, EWMA/Z-score spike, and CV beaconing detectors
│   │   └── engine.py                # Thread-safe AnomalyEngine + cooldown deduplication
│   ├── storage/
│   │   └── sqlite_repo.py           # SQLite WAL repository, aggregations, timeseries, JSON/CSV exporter
│   ├── alerting/
│   │   └── dispatcher.py            # Bounded-queue AlertDispatcher + Console, JSONL, Syslog, Webhook sinks
│   └── ui/
│       ├── tui.py                   # Rich Live 4-panel dashboard + CLI tabular renderers
│       └── web.py                   # Embedded ThreadingHTTPServer + REST /api/* + offline HTML/SVG/JS UI
└── tests/
    ├── conftest.py                  # Synthetic /proc builders, hex IP encoders, shared fixtures
    ├── unit/                        # Deterministic unit tests (config, proc, socket, policy, stats, engine, db, alerts)
    └── integration/                 # Loopback proxy, Web API, hybrid orchestrator, and CLI E2E tests
```

---

## 2. Key Low-Level Implementation Mechanics

### 2.1 Safe `/proc/<pid>/stat` Parsing (`collectors/proc_tree.py`)
Linux process `comm` names can contain spaces and nested parentheses (e.g., `4242 (my (weird) proc) S 1001 ...`). Splitting on whitespace breaks parsing. `parse_proc_stat()` locates the first `(` and the **last** `)` via `text.rfind(")")`, safely extracting `(pid, comm, ppid)`.

Role classification order in `ProcTreeScanner.classify_role()`:
1. `agy-core` — root PID or name/cmdline matching `monitor.root_patterns` (`agy`, `antigravity`, `language_server`).
2. `mcp-server` — matches `monitor.mcp_patterns` (`mcp`, `model-context-protocol`).
3. `shell-tool` — executable or first argv basename in `monitor.shell_tool_names` (`bash`, `sh`, `curl`, `wget`, `python3`, `node`, `ssh`, `nc`, etc.).
4. `child-process` — any other descendant spawned beneath an `agy` root.

Self-exclusion removes both `exclude_pid` (defaults to `os.getpid()`) with its entire child subtree and any process whose cmdline contains `agy-mon`, `agy_monitor`, or `agy-traffic-monitor`.

### 2.2 Linux `/proc/net/{tcp,tcp6,udp,udp6}` Decoding (`collectors/socket_collector.py`)
- **IPv4:** Stored as an 8-char hex 32-bit integer in host byte order. Decoded portably via:
  ```python
  packed = struct.pack("=I", int(hex_ip, 16))
  ip_str = socket.inet_ntop(socket.AF_INET, packed)
  ```
- **IPv6:** Stored as four 32-bit words in host byte order. Unpacked with `struct.unpack("=4I", raw)` and repacked as network-order `struct.pack("!4I", *words)` before `inet_ntop(AF_INET6, ...)`. IPv4-mapped addresses (`::ffff:a.b.c.d`) are normalized to plain IPv4 (`a.b.c.d`) so CIDR matching and `ss` keys align cleanly.
- **Socket Ownership Correlation:** Reads `/proc/<pid>/fd/*` symlinks via `os.scandir` + `os.readlink` matching `socket:[<inode>]` to map `inode -> pid`, then joins against column 9 of `/proc/net/*` **before** hex IP/port decoding so unrelated OS sockets are skipped in O(1). Passive listeners (`state == "LISTEN"` or `remote_port == 0` or remote `0.0.0.0`/`::`) are filtered out.
- **Optional `ss -tniH state established` Enrichment:** Avoids `-p` (which would re-scan `/proc/*/fd` across the entire OS) and skips invoking `ss` altogether when no active tracked TCP sockets exist. Parses indented TCP info lines (`bytes_sent:<N>`, `bytes_acked:<N>`, `bytes_received:<N>`) keyed by `(local_ip, local_port, remote_ip, remote_port)` and tracks monotonic deltas per active socket.
- **Process-Tree `(pid, starttime, comm)` Caching (`collectors/proc_tree.py`):** Uses `os.scandir` + raw `os.open`/`os.read` on `/proc/<pid>/stat` and caches `cmdline` and root classification per `(pid, starttime, comm)`, skipping `/proc/<pid>/cmdline` reads and regex checks on unchanged OS processes.
- **Batched SQLite Tick Persistence (`storage/sqlite_repo.py`):** Each polling tick commits all connection upserts, alerts, dirty baselines, and the tick `TrafficSample` inside a single atomic `commit_tick_batch()` transaction (`executemany` + `PRAGMA temp_store=MEMORY; PRAGMA cache_size=-8000;`).

### 2.3 Pass-Through Asyncio Forward Proxy (`collectors/proxy_collector.py`)
- **Zero TLS Interception:** For `CONNECT host:port HTTP/1.1`, opens an upstream TCP socket, replies `HTTP/1.1 200 Connection Established\r\n\r\n`, and runs two concurrent `pipe()` coroutines (`asyncio.gather`) transferring raw chunks (16 KiB) while counting exact `bytes_sent` and `bytes_recv`.
- **Plain HTTP Forwarding:** Parses absolute-URI (`GET http://host/path`) or origin-form + `Host` header, strips hop-by-hop `Proxy-Connection`, forces `Connection: close` for deterministic accounting, extracts HTTP status code from the first response chunk, and records `ConnectionRecord(source="proxy", protocol="http", ...)`.
- **Clean Event-Loop Shutdown:** `stop()` awaits `server.close()` + `server.wait_closed()` via `asyncio.run_coroutine_threadsafe(..., loop)`, and **only after** the future completes calls `loop.call_soon_threadsafe(loop.stop)` — preventing the event loop from stopping before completing the shutdown future.

### 2.4 Non-Blocking Alert Sinks (`alerting/dispatcher.py`)
- `AlertDispatcher` runs a daemon worker reading from `queue.Queue(maxsize=1000)`. Full-queue overflow increments `dropped_full` instead of blocking collectors.
- `SyslogSink` checks `Path(address).exists()` for Unix socket addresses before opening `SysLogHandler` so hosts without `/dev/log` degrade cleanly (`active == False`).
- `WebhookSink` enforces a sliding 60-second `deque` rate limit (`rate_limit_per_min`), configurable `timeout_sec`, and linear backoff retries (`retries`).

---

## 3. Extension Guides

### 3.1 Adding a New Policy Anomaly Rule
1. Add any new configuration fields to `PolicyConfig` in `src/agy_monitor/config.py` and validate them in `AppConfig.validate()`.
2. Implement the evaluation check in `PolicyMatcher.evaluate()` (`src/agy_monitor/detection/policy.py`) using `self._make_alert(...)` with a distinct uppercase `rule_id`.
3. Add unit tests in `tests/unit/test_detection_policy.py` and update `configs/default_policy.yaml`.

### 3.2 Implementing a Custom Alert Sink
Implement the `AlertSink` protocol (`src/agy_monitor/alerting/dispatcher.py`):

```python
from agy_monitor.models import AnomalyAlert


class SlackSink:
    def __init__(self, webhook_url: str) -> None:
        self.webhook_url = webhook_url

    def send(self, alert: AnomalyAlert) -> None:
        # Format and deliver alert payload
        ...

    def close(self) -> None:
        pass
```

Wire the new sink inside `build_dispatcher_from_config()` in `src/agy_monitor/alerting/dispatcher.py` and add its config keys to `AlertingConfig`.

### 3.3 Adding a Web Dashboard REST Endpoint
1. Add the query method to `SQLiteRepository` (`src/agy_monitor/storage/sqlite_repo.py`) protected by `with self._lock:`.
2. Register the route inside `Handler.do_GET()` in `src/agy_monitor/ui/web.py` and return via `self._send_json(...)`.
3. Add an integration test in `tests/integration/test_web_dashboard.py`.

---

## 4. Development Environment & Testing Workflow

### 4.1 Local Developer Setup

```bash
cd /home/datdd/workspace/agy-traffic-monitor
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
```

### 4.2 Test Pyramid (29 Automated Tests)

| Layer | Suite | Coverage Focus |
| :--- | :--- | :--- |
| **Unit** | `tests/unit/test_config.py` | Default config round-trip, YAML schema validation, invalid CIDR/port/webhook rejection |
| **Unit** | `tests/unit/test_proc_tree.py` | `/proc/<pid>/stat` edge cases, descendant BFS, role classification, self-PID exclusion |
| **Unit** | `tests/unit/test_socket_collector.py` | IPv4/IPv6/`::ffff:` hex decoding, `ss -tunapi` parsing, byte deltas, `ESTABLISHED -> CLOSED` |
| **Unit** | `tests/unit/test_detection_policy.py` | Allowlist/denylist precedence, loopback exemption, unusual port, raw IP, child egress |
| **Unit** | `tests/unit/test_detection_stats.py` | Connection bursts, EWMA/Z-score spikes after warmup, periodic vs jittery beaconing |
| **Unit** | `tests/unit/test_detection_engine.py` | Cooldown deduplication window and dirty baseline flushing |
| **Unit** | `tests/unit/test_sqlite_repo.py` | Monotonic upserts, stats aggregation, timeseries buckets, baseline reset, JSON/CSV export |
| **Unit** | `tests/unit/test_alert_dispatcher.py` | Console/JSONL/Syslog sinks + live local HTTP Webhook delivery & rate-limit enforcement |
| **Integration** | `tests/integration/test_proxy_collector.py` | Real loopback plain HTTP + `CONNECT` TCP tunnel relay and byte/host accounting |
| **Integration** | `tests/integration/test_web_dashboard.py` | Embedded `WebDashboardServer` HTML rendering, all `/api/*` endpoints, and 404 handling |
| **Integration** | `tests/integration/test_orchestrator_hybrid.py` | Full hybrid orchestrator (synthetic `/proc` + live proxy + anomaly engine + SQLite + JSONL + Web) |
| **Integration** | `tests/integration/test_cli_end_to_end.py` | End-to-end `agy-mon` CLI (`config`, `watch`, `stats`, `alerts`, `export`, `baseline`) |

### 4.3 Running Tests & `devflow` Quality Gates

```bash
# Direct pytest execution
.venv/bin/pytest

# Full devflow build, verification (with JUnit XML evidence), and report check
devflow build --json
devflow verify --json
devflow report generate --json
```
