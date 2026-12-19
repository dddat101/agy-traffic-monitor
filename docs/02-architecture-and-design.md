# 02 — Software Architecture & Detailed Design Document (SDD)

- **Document ID:** `ATM-SDD-001`
- **Project:** `agy-traffic-monitor` (`agy-mon`)
- **Version:** `0.1.0`

---

## 1. High-Level Layered Architecture

`agy-traffic-monitor` follows a clean layered architecture separating **Collection**, **Detection**, **Persistence**, **Alerting**, and **Presentation** behind a central `MonitorOrchestrator`.

```mermaid
flowchart TD
    CLI["CLI (agy-mon)"] --> Orch["MonitorOrchestrator (runtime.py)"]

    subgraph Collectors
        PT["ProcTreeScanner (/proc)"]
        DNS["ReverseDnsCache (TTL Worker Pool)"]
        SC["SocketCollector (/proc/net + ss)"]
        PC["AsyncProxyCollector (HTTP/1.1 & CONNECT)"]
        PT --> SC
        DNS --> SC
        SC -. "local_port -> PID" .-> PC
    end

    Orch --> SC
    Orch --> PC

    subgraph Detection["Anomaly Detection Engine"]
        PM["PolicyMatcher (allow/deny/port/raw-ip/child)"]
        SD["StatisticalDetector (burst/EWMA-Z/beaconing)"]
        AE["AnomalyEngine (Cooldown Dedup)"]
        PM --> AE
        SD --> AE
    end

    SC --> Orch
    PC --> Orch
    Orch --> AE

    subgraph Persistence
        DB[("SQLiteRepository (WAL Mode)")]
    end

    Orch --> DB
    AE -- "dirty baselines" --> DB

    subgraph Alerting["Non-Blocking AlertDispatcher"]
        Q["Bounded Queue + Worker Thread"]
        C1["ConsoleSink"]
        C2["JsonlFileSink (Rotating)"]
        C3["SyslogSink"]
        C4["WebhookSink (HTTP POST + Rate Limit)"]
        Q --> C1
        Q --> C2
        Q --> C3
        Q --> C4
    end

    Orch -- "AnomalyAlert" --> Q

    subgraph Presentation
        TUI["Rich Live TUI (ui/tui.py)"]
        WEB["Local Web Dashboard (127.0.0.1:8765)"]
    end

    DB --> TUI
    DB --> WEB
    Orch --> TUI
    Orch --> WEB
```

---

## 2. Runtime Sequence Flows

### 2.1 Socket Polling Tick Lifecycle

```mermaid
sequenceDiagram
    participant Orch as MonitorOrchestrator
    participant SC as SocketCollector
    participant PT as ProcTreeScanner
    participant AE as AnomalyEngine
    participant DB as SQLiteRepository
    participant AD as AlertDispatcher

    Orch->>SC: poll_once()
    SC->>PT: scan_tracked()
    PT-->>SC: tracked PIDs (agy-core, mcp-server, shell-tool, child)
    SC->>SC: correlate /proc/<pid>/fd inodes with /proc/net/{tcp,tcp6,udp,udp6} + ss -tunapi
    SC-->>Orch: (new_recs, updated_recs, closed_recs, TrafficSample)

    loop For each new ConnectionRecord
        Orch->>DB: upsert_connection(rec)
        Orch->>AE: evaluate(rec, is_new=True, bytes_delta)
        AE-->>Orch: list[AnomalyAlert]
        Orch->>DB: save_baseline(dirty_baselines)
        loop For each AnomalyAlert
            Orch->>DB: insert_alert(alert)
            Orch->>AD: dispatch(alert) [non-blocking]
        end
    end

    Orch->>DB: record_sample(sample)
```

### 2.2 Forward Proxy Tunnel Lifecycle (`CONNECT`)

```mermaid
sequenceDiagram
    participant Agy as agy CLI / Child Process
    participant Proxy as AsyncProxyCollector (127.0.0.1:8899)
    participant SC as SocketCollector
    participant Up as Remote Host (e.g. googleapis.com:443)
    participant Orch as MonitorOrchestrator

    Agy->>Proxy: CONNECT host:443 HTTP/1.1
    Proxy->>SC: find_pid_by_local_port(client_ephemeral_port)
    SC-->>Proxy: ProcessInfo (pid, name, role)
    Proxy->>Up: asyncio.open_connection(host, 443)
    Proxy-->>Agy: HTTP/1.1 200 Connection Established
    Agy<-->Up: Raw encrypted TLS stream relayed transparently (TX/RX bytes counted)
    Proxy->>Orch: _on_proxy_connection(ConnectionRecord(source="proxy", remote_host=host))
    Orch->>Orch: persist, detect anomalies, dispatch alerts, record sample
```

---

## 3. Data Model & SQLite Schema

The SQLite database runs in **Write-Ahead Logging (`WAL`)** mode (`PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL;`) so concurrent readers (`agy-mon stats`, `agy-mon web`) never block collector writes.

```mermaid
erDiagram
    connections {
        TEXT conn_id PK
        TEXT source "socket | proxy"
        TEXT protocol "tcp | tcp6 | udp | udp6 | http | connect"
        INTEGER pid
        TEXT process_name
        TEXT process_role "agy-core | mcp-server | shell-tool | child-process"
        TEXT cmdline
        TEXT local_ip
        INTEGER local_port
        TEXT remote_ip
        INTEGER remote_port
        TEXT remote_host
        TEXT state
        TEXT first_seen
        TEXT last_seen
        REAL duration_sec
        INTEGER bytes_sent
        INTEGER bytes_recv
        INTEGER status_code
    }

    traffic_samples {
        INTEGER id PK
        TEXT timestamp
        TEXT source
        INTEGER active_connections
        INTEGER new_connections
        INTEGER bytes_sent_delta
        INTEGER bytes_recv_delta
        INTEGER tracked_pids
        INTEGER alert_count
    }

    alerts {
        TEXT alert_id PK
        TEXT timestamp
        TEXT severity "low | medium | high | critical"
        TEXT rule_id
        TEXT title
        TEXT description
        TEXT destination
        TEXT remote_ip
        INTEGER remote_port
        INTEGER pid
        TEXT process_name
        TEXT process_role
        TEXT source
        TEXT evidence_json
    }

    baselines {
        TEXT metric_key PK "bytes:<role>:<destination>"
        REAL ewma_mean
        REAL ewma_var
        INTEGER sample_count
        TEXT updated_at
    }
```

### Indexing & Monotonic Upsert Semantics

- **Indexes:**
  - `connections`: `first_seen`, `last_seen`, `remote_host`, `remote_ip`, `process_role`, `source`
  - `traffic_samples`: `timestamp`
  - `alerts`: `timestamp`, `severity`, `rule_id`, `destination`
- **Monotonic Upsert:** Updating an active connection preserves non-empty `remote_host` once resolved, retains `MAX(duration_sec)`, `MAX(bytes_sent)`, and `MAX(bytes_recv)`, and updates `state` and `last_seen`.

---

## 4. Anomaly Detection Engine Design

### 4.1 Policy Rule Evaluation Order (`PolicyMatcher`)

Evaluated on every newly observed `ConnectionRecord`:

1. **`DENYLIST_DESTINATION` (`critical`):** Evaluated first and short-circuits immediately if `remote_host` matches any glob in `policy.denied_domains` (note: `*.example.com` matches both `sub.example.com` and bare `example.com`) or `remote_ip` falls within `policy.denied_cidrs`.
2. **Loopback Exemption:** If `remote_ip` is loopback (`127.0.0.0/8`, `::1`) or `remote_host == "localhost"` and `policy.allow_loopback` is `true`, no further policy alerts fire.
3. **`UNKNOWN_DESTINATION` (`medium` for `agy-core`, `high` for child roles):** Fires when destination matches neither `policy.allowed_domains` nor `policy.allowed_cidrs`.
4. **`RAW_IP_CONNECTION` (`medium`):** Fires when `policy.flag_raw_ip_connections` is enabled, `remote_host` is empty (no proxy hostname and no rDNS), and `remote_ip` is not in `policy.allowed_cidrs`.
5. **`UNUSUAL_PORT` (`medium`):** Fires when `remote_port` is not in `policy.allowed_ports` (default `[443, 53]`).
6. **`UNEXPECTED_CHILD_EGRESS` (`high`):** Fires when `policy.flag_unexpected_child_egress` is enabled, `process_role != "agy-core"`, the process name/role is not listed in `policy.allowed_child_processes`, and the destination is not allowlisted.

### 4.2 Statistical Detectors (`StatisticalDetector`)

#### A. Connection Burst (`CONNECTION_BURST`)
Maintains a sliding timestamp deque per `(destination, process_role)` over `burst_window_sec` (default `60s`). When `count > burst_max_connections` (default `30`), fires:
- `medium` if `burst_max_connections < count < 2 * burst_max_connections`
- `high` if `count >= 2 * burst_max_connections`

#### B. EWMA + Z-Score Traffic Spike (`TRAFFIC_SPIKE`)
Per metric key `bytes:<process_role>:<destination>`, persists exponentially weighted moving mean $\mu_t$ and variance $v_t$ with smoothing factor $\alpha$ (`spike_ewma_alpha`, default `0.25`):

1. **Detection (evaluated before updating baseline):** Requires warmup `sample_count >= spike_min_samples` (default `8`) and floor `observed_bytes >= spike_min_bytes` (default `512 KiB`):
   $$\sigma_{\text{eff}} = \max\left(\sqrt{v_{t-1}},\; 0.1 \cdot \mu_{t-1},\; 1.0\right), \qquad z = \frac{x_t - \mu_{t-1}}{\sigma_{\text{eff}}}$$
   Fires `TRAFFIC_SPIKE` (`high`) when $z \ge \text{spike\_zscore\_threshold}$ (default `3.0`).
2. **Baseline Update with Outlier Damping:** If an observation triggers a spike alert, its contribution to the EWMA update is clamped to $\mu_{t-1} + 2\sqrt{\max(v_{t-1}, 1.0)}$ so a single massive exfiltration does not poison the learned baseline:
   $$\delta = \tilde{x}_t - \mu_{t-1}, \qquad \mu_t = \mu_{t-1} + \alpha \delta, \qquad v_t = (1 - \alpha)(v_{t-1} + \alpha \delta^2)$$

#### C. Periodic Beaconing (`BEACONING_DETECTED`)
Tracks the last $N = \text{beaconing\_min\_samples}$ (default `6`) connection arrival timestamps per `(destination, process_role)`. Computes consecutive inter-arrival intervals $\Delta_i = t_i - t_{i-1}$:
- Requires all $\Delta_i > 0$ and mean interval $\bar{\Delta} \in [\text{min\_interval}, \text{max\_interval}]$ (default `[5s, 3600s]`).
- Computes population standard deviation $\sigma_\Delta$ and Coefficient of Variation:
  $$CV = \frac{\sigma_\Delta}{\bar{\Delta}}$$
- Fires `BEACONING_DETECTED` (`high`) when $CV \le \text{beaconing\_max\_cv}$ (default `0.15`).

### 4.3 Cooldown Deduplication (`AnomalyEngine`)

To prevent alert storms from long-running loops or bursts, `AnomalyEngine` maintains a thread-safe map keyed by `(rule_id, destination, process_role)` suppressing repeat alerts within `detection.cooldown_sec` (default `60s`).

---

## 5. Concurrency & Threading Model

| Thread / Worker | Responsibility | Synchronization / Shutdown |
| :--- | :--- | :--- |
| **Main Thread** | Runs `MonitorOrchestrator._loop()`, SocketCollector polling, Rich Live TUI refresh, `SIGINT`/`SIGTERM` handlers | Controlled via `threading.Event` (`_stop_event`) |
| **`agy-rdns` Pool (up to 4 threads)** | Background `socket.gethostbyaddr()` resolution | `threading.Lock` protecting TTL dict & inflight set; shutdown with `wait=False` |
| **`agy-proxy-collector`** | Dedicated `asyncio` event loop serving TCP `CONNECT` & HTTP proxy connections | Clean `server.close()` + `wait_closed()` via `run_coroutine_threadsafe`, then `call_soon_threadsafe(loop.stop)` |
| **`agy-alert-dispatcher`** | Consumes alerts from bounded `queue.Queue(maxsize=1000)` and delivers to sinks | Sentinel `None` shutdown after `flush(timeout=3.0)`; drops with counter on queue overflow |
| **`agy-web-dashboard`** | `ThreadingHTTPServer` serving `/` and `/api/*` | `server.shutdown()` + `server.server_close()` on stop |
| **`SQLiteRepository`** | Shared read/write access across main, proxy, and web threads | Protected by `threading.RLock` + SQLite WAL mode (`timeout=15.0`) |

---

## 6. Security & Privacy Architecture

1. **Loopback-Only Bind Defaults:** Proxy (`127.0.0.1:8899`) and Web Dashboard (`127.0.0.1:8765`) are never exposed to LAN/WAN unless explicitly overridden by the operator.
2. **Zero Payload Inspection:** Encrypted HTTPS streams are relayed opaquely; no TLS certificates are forged or injected.
3. **Self-Monitoring Exclusion:** `ProcTreeScanner` explicitly excludes `agy-mon`'s own PID subtree and `agy-mon`/`agy_monitor` command lines so webhook deliveries and proxy sockets never trigger false-positive feedback loops.
4. **Web UI XSS Hardening:** All dynamic fields rendered into DOM tables (`process_name`, `destination`, `description`, `rule_id`) pass through HTML entity escaping (`esc()`).
5. **Non-Blocking Webhook Isolation:** Slow or unreachable webhook receivers run off the capture path with explicit socket timeouts, bounded retries, and per-minute rate limiting.

---

## 7. Architecture Decision Records (ADRs)

### ADR-001: Hybrid Socket + Pass-Through Proxy over MITM or eBPF/pcap
- **Decision:** Default to non-root `/proc` + `ss` socket monitoring and pair with an optional pass-through HTTP/CONNECT proxy.
- **Rationale:** Zero root privilege requirement, works immediately for already-running `agy` sessions, captures child processes even when they ignore `HTTP_PROXY`, and provides exact domain/byte visibility when proxy mode is enabled without breaking TLS certificate pinning.

### ADR-002: SQLite WAL over External Time-Series/SQL Databases
- **Decision:** Embed SQLite in WAL mode as the sole persistence engine.
- **Rationale:** Zero operational setup, single portable file, full SQL aggregation for `stats`/`alerts`/`timeseries`, and safe concurrent access between background collector and interactive CLI/Web queries.

### ADR-003: Self-Contained Stdlib Web Server Without External CDNs
- **Decision:** Serve the Web Dashboard via Python's `ThreadingHTTPServer` with inline CSS, SVG charts, and vanilla JS.
- **Rationale:** Works 100% offline in air-gapped or corporate lab environments, adds zero extra Python/Node dependencies, and eliminates supply-chain risk from third-party CDN scripts.

### ADR-004: Queue-Backed Asynchronous Alert Dispatching
- **Decision:** Decouple anomaly detection from sink delivery via a bounded `queue.Queue` worker thread.
- **Rationale:** Guarantees that network latency or HTTP 5xx retries on a webhook endpoint cannot stall socket polling or proxy throughput.
