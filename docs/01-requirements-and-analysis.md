# 01 — Software Requirements Specification (SRS) & Threat Analysis

- **Document ID:** `ATM-SRS-001`
- **Project:** `agy-traffic-monitor` (`agy-mon`)
- **Version:** `0.1.0`
- **Status:** Baseline Approved (`devflow` Work Item `WI-001`)

---

## 1. Executive Summary & Problem Statement

AI coding CLIs such as `agy` do not operate in isolation: during a normal session they communicate with LLM/API endpoints and frequently spawn descendant processes including MCP servers, shell commands (`bash`, `curl`, `ssh`, `python`, `node`), build tools, and subagents. Without dedicated observability, engineers and security teams face four operational blind spots:

1. **Unattributed Child-Process Egress:** A tool call, third-party MCP server, or dependency script spawned under `agy` can initiate outbound connections to arbitrary endpoints unnoticed.
2. **Destination & Port Drift:** Connections to unexpected third-party domains, raw IP addresses, or non-standard ports (e.g., non-443 C2/tunneling ports) go undetected.
3. **Volume & Behavioral Anomalies:** Sudden data exfiltration spikes, connection storms, or periodic C2-style beaconing are invisible in standard terminal workflows.
4. **Lack of Auditability:** Transient sockets disappear once commands finish, leaving no historical record for post-incident investigation or compliance review.

**Goal:** Build a lightweight, non-root Linux Python application (`agy-mon`) that continuously monitors `agy` CLI and its full process tree, persists structured telemetry and historical statistics, surfaces live insights via both terminal TUI and a local Web Dashboard, and triggers realtime anomaly alerts across multiple sinks.

---

## 2. Threat Model & Detection Scope

| Threat / Anomaly Scenario | Example Indicator | Primary Detection Mechanism |
| :--- | :--- | :--- |
| **Known-bad endpoint access** | Connection to denylisted domain glob or IP/CIDR | `DENYLIST_DESTINATION` (`critical`) |
| **Unauthorized third-party egress** | Connection outside configured Google/Antigravity allowlist | `UNKNOWN_DESTINATION` (`medium` / `high`) |
| **Direct IP evasion / DNS bypass** | Outbound TCP/UDP directly to raw IP without hostname | `RAW_IP_CONNECTION` (`medium`) |
| **Non-standard port / covert channel** | Outbound connection to port outside `[443, 53]` (e.g., `4444`, `8443`) | `UNUSUAL_PORT` (`medium`) |
| **Rogue MCP server or shell exfiltration** | `curl`, `python`, or `mcp-server` spawned by `agy` calling unapproved host | `UNEXPECTED_CHILD_EGRESS` (`high`) |
| **Connection flood / scanning burst** | Rapid burst of connections exceeding sliding-window limit | `CONNECTION_BURST` (`medium` / `high`) |
| **Data exfiltration / transfer spike** | Transfer bytes significantly above EWMA baseline (`z >= 3.0`) | `TRAFFIC_SPIKE` (`high`) |
| **Periodic C2 / stealth polling** | Repeated connections with low inter-arrival jitter (`CV <= 0.15`) | `BEACONING_DETECTED` (`high`) |

### Explicit Non-Goals (Out of Scope)

- **No TLS MITM / Certificate Interception:** The forward proxy acts strictly as a passive pass-through tunnel (`CONNECT`). It never decrypts TLS payloads or breaks certificate pinning.
- **No Active Firewalling / Packet Dropping:** `agy-mon` observes, records, and alerts; it does not block or terminate sockets.
- **No Root / Kernel Module Dependency:** Core functionality must run under an unprivileged Linux user account without requiring `sudo`, eBPF, or `CAP_NET_RAW`.

---

## 3. Capture Strategy Trade-Off Analysis

| Approach | Root Required | Domain / Hostname Visibility | Byte Counters | Zero-Config for Running `agy` | Selected |
| :--- | :---: | :--- | :--- | :---: | :---: |
| Linux `/proc` + `ss` Socket Monitor | No | Reverse DNS (best-effort) | Per-socket (`ss -ti`) & process I/O | **Yes** | **Yes (Default)** |
| Local HTTP/HTTPS `CONNECT` Forward Proxy | No | **Exact (`CONNECT` / `Host`)** | **Exact bidirectional bytes** | Requires `HTTP_PROXY`/`HTTPS_PROXY` | **Yes (Optional Hybrid)** |
| Packet Capture (`tcpdump`/eBPF) | Yes | DNS + TLS SNI | Exact raw packets | Yes | Deferred (violates non-root goal) |
| MITM TLS Proxy | No (requires CA trust) | Full L7 URL/body | Exact | Requires CA install + breaks pinning | Rejected (security/pinning risk) |

Combining **Process/Socket Monitoring** with an **optional Local Forward Proxy** provides zero-friction monitoring of all already-running `agy` sessions and child processes while offering exact L7 hostname/byte telemetry whenever proxy mode is enabled.

---

## 4. Functional Requirements Matrix

| ID | Category | Requirement | Verification Target |
| :--- | :--- | :--- | :--- |
| **FR-01** | Process Discovery | Scan `/proc` to detect `agy` root processes (configurable regex patterns), traverse full `PPid` descendant trees, classify roles (`agy-core`, `mcp-server`, `shell-tool`, `child-process`), and exclude `agy-mon`'s own PID subtree. | `tests/unit/test_proc_tree.py` |
| **FR-02** | Socket Collection | Correlate `/proc/<pid>/fd` `socket:[inode]` symlinks with `/proc/net/{tcp,tcp6,udp,udp6}`, normalize IPv4-mapped IPv6 (`::ffff:`), ignore passive `LISTEN` sockets, enrich byte counters via `ss -tunapi`, and track `ESTABLISHED -> CLOSED` lifecycle. | `tests/unit/test_socket_collector.py` |
| **FR-03** | Reverse DNS | Resolve remote IPs via a non-blocking, bounded TTL reverse-DNS worker pool so DNS latency never stalls polling ticks. | `collectors/dns_cache.py` |
| **FR-04** | Forward Proxy | Run an asyncio `HTTP/1.1` + `CONNECT` pass-through proxy on `127.0.0.1:<port>` recording target domain, port, status code, duration, bytes TX/RX, and local source port -> PID attribution. | `tests/integration/test_proxy_collector.py` |
| **FR-05** | Policy Rules | Evaluate YAML-configurable domain globs, IP/CIDR allowlist & denylist, allowed port list, loopback exemption, raw-IP check, and child-process egress policy. | `tests/unit/test_detection_policy.py` |
| **FR-06** | Statistical Detection | Implement sliding-window connection burst detection, persistent EWMA/Z-score byte-spike detection with warmup and floor, and inter-arrival CV beaconing detection. | `tests/unit/test_detection_stats.py` |
| **FR-07** | Alert Hygiene | Deduplicate alerts using configurable cooldown per `(rule_id, destination, process_role)` to prevent alert storms. | `tests/unit/test_detection_engine.py` |
| **FR-08** | Persistence & Export | Store connections, periodic traffic samples, alerts, and baselines in SQLite (WAL mode) with time-windowed aggregations (`stats`, `timeseries`) and JSON/CSV export (`export`). | `tests/unit/test_sqlite_repo.py` |
| **FR-09** | Live CLI/TUI | Provide a live 4-panel `rich` TUI dashboard (`watch`) plus headless/NDJSON (`--no-tui`, `--json`) modes and CLI query commands (`stats`, `alerts`, `export`, `baseline`, `config`). | `tests/integration/test_cli_end_to_end.py` |
| **FR-10** | Local Web Dashboard | Serve an embedded stdlib HTTP server (`127.0.0.1:8765`) with REST `/api/*` endpoints and a self-contained offline HTML/CSS/SVG/JS dashboard (zero external CDNs). | `tests/integration/test_web_dashboard.py` |
| **FR-11** | Realtime Alerting | Dispatch alerts asynchronously over a bounded queue to Console, rotating JSONL file, optional Syslog, and HTTP Webhook (with timeout, retries, and per-minute rate limiting). | `tests/unit/test_alert_dispatcher.py` |
| **FR-12** | Hybrid Orchestration | Run socket collector, forward proxy, web dashboard, anomaly engine, SQLite, and alert sinks together with clean `SIGINT`/`SIGTERM` shutdown. | `tests/integration/test_orchestrator_hybrid.py` |

---

## 5. Non-Functional Requirements

- **NFR-01 (Runtime & Dependencies):** Python `>= 3.10` on Linux; minimal runtime dependencies (`pyyaml>=6.0`, `rich>=13.0`, plus Python stdlib).
- **NFR-02 (Fault Tolerance):** Short-lived PIDs exiting mid-scan (`FileNotFoundError`, `ProcessLookupError`, `PermissionError`) and missing optional facilities (`ss`, `/dev/log`, slow webhooks) must degrade gracefully without crashing the collector loop.
- **NFR-03 (Performance):** Default `1.0s` poll interval with bounded sliding windows and non-blocking I/O for DNS and webhooks; proxy shutdown completes cleanly without blocking.
- **NFR-04 (Security Defaults):** Both proxy (`127.0.0.1:8899`) and web dashboard (`127.0.0.1:8765`) bind exclusively to loopback by default; all HTML UI fields are escaped against XSS.
- **NFR-05 (Configuration Safety):** Strict schema validation on YAML load rejects unknown sections/keys, malformed CIDRs, invalid ports, and non-HTTP(S) webhook URLs with explicit exit code `2`.
- **NFR-06 (Maintainability):** Pure domain/detection logic decoupled from OS `/proc` and network I/O to enable fast, hermetic unit and integration test execution (`pytest`).
