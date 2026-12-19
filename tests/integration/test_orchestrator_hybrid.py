"""Integration test for hybrid MonitorOrchestrator (socket + proxy + anomaly engine + web + JSONL)."""

from __future__ import annotations

import json
from pathlib import Path
import urllib.request

from agy_monitor.collectors.dns_cache import ReverseDnsCache
from agy_monitor.collectors.proc_tree import ProcTreeScanner
from agy_monitor.collectors.socket_collector import SocketCollector
from agy_monitor.config import AppConfig
from agy_monitor.runtime import MonitorOrchestrator
from agy_monitor.storage.sqlite_repo import SQLiteRepository
from tests.conftest import create_fake_proc_pid, encode_proc_ipv4


def test_hybrid_orchestrator_detects_child_egress_and_serves_web(tmp_path: Path) -> None:
    proc_root = tmp_path / "proc"
    net_dir = proc_root / "net"
    net_dir.mkdir(parents=True)

    # Create agy root + unexpected curl child connecting to raw unknown IP on port 4444
    create_fake_proc_pid(proc_root, pid=500, ppid=1, comm="agy", cmdline="/usr/bin/agy")
    create_fake_proc_pid(
        proc_root,
        pid=501,
        ppid=500,
        comm="curl",
        cmdline="curl http://203.0.113.77:4444/data",
        socket_inodes=[90001],
    )
    tcp_header = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
    tcp_row = (
        f"   0: {encode_proc_ipv4('10.0.0.2', 55555)} {encode_proc_ipv4('203.0.113.77', 4444)} "
        "01 00000000:00000000 00:00000000 00000000 1000 0 90001\n"
    )
    (net_dir / "tcp").write_text(tcp_header + tcp_row, encoding="utf-8")

    cfg = AppConfig()
    cfg.monitor.proc_root = str(proc_root)
    cfg.monitor.use_ss_enrichment = False
    cfg.monitor.enable_reverse_dns = False
    cfg.monitor.poll_interval_sec = 0.1
    cfg.proxy.port = 0
    cfg.web.port = 0
    cfg.storage.db_path = str(tmp_path / "hybrid.db")
    cfg.alerting.console_enabled = False
    cfg.alerting.jsonl_path = str(tmp_path / "alerts.jsonl")

    repo = SQLiteRepository(cfg.storage.db_path)
    sock_col = SocketCollector(
        cfg.monitor,
        proc_scanner=ProcTreeScanner(cfg.monitor, exclude_pid=999999),
        dns_cache=ReverseDnsCache(enabled=False),
    )

    orch = MonitorOrchestrator(
        cfg,
        repo=repo,
        socket_collector=sock_col,
        enable_socket=True,
        enable_proxy=True,
        enable_web=True,
        use_tui=False,
    )

    endpoints = orch.start_services()
    try:
        assert endpoints["proxy"] is not None
        assert endpoints["web"] is not None

        sample, alerts = orch.poll_socket_once()
        assert sample.tracked_pids == 2
        assert sample.active_connections == 1
        rules = {a.rule_id for a in alerts}
        assert "UNKNOWN_DESTINATION" in rules
        assert "UNEXPECTED_CHILD_EGRESS" in rules
        assert "UNUSUAL_PORT" in rules

        orch.dispatcher.flush(timeout=3.0)

        # Verify web dashboard API reflects detected alerts and connections
        with urllib.request.urlopen(f"{endpoints['web']}/api/overview?since=1h", timeout=3.0) as resp:
            ov = json.loads(resp.read().decode("utf-8"))
        assert ov["summary"]["total_connections"] == 1
        assert ov["summary"]["total_alerts"] >= 3

        # Verify JSONL sink wrote alert lines
        jsonl_lines = Path(cfg.alerting.jsonl_path).read_text(encoding="utf-8").strip().splitlines()
        assert len(jsonl_lines) >= 3
    finally:
        orch.stop_services()
        repo.close()


def test_initial_tick_preexisting_socket_does_not_false_trigger_traffic_spike(tmp_path: Path) -> None:
    from agy_monitor.models import BaselineEntry

    proc_root = tmp_path / "proc"
    net_dir = proc_root / "net"
    net_dir.mkdir(parents=True)
    create_fake_proc_pid(proc_root, pid=600, ppid=1, comm="agy", cmdline="/usr/bin/agy", socket_inodes=[91001])

    tcp_header = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
    tcp_row = (
        f"   0: {encode_proc_ipv4('10.0.0.2', 55556)} {encode_proc_ipv4('172.217.115.4', 443)} "
        "01 00000000:00000000 00:00000000 00000000 1000 0 91001\n"
    )
    (net_dir / "tcp").write_text(tcp_header + tcp_row, encoding="utf-8")

    # Simulate pre-existing socket with 800 KiB historical bytes on tick 1, then +1 MiB live spike on tick 2
    ss_outputs = iter(
        [
            "0 0 10.0.0.2:55556 172.217.115.4:443\n\t bytes_sent:100000 bytes_received:700000\n",
            "0 0 10.0.0.2:55556 172.217.115.4:443\n\t bytes_sent:100000 bytes_received:1750000\n",
        ]
    )

    cfg = AppConfig()
    cfg.monitor.proc_root = str(proc_root)
    cfg.monitor.use_ss_enrichment = True
    cfg.monitor.enable_reverse_dns = False
    cfg.alerting.console_enabled = False
    cfg.storage.db_path = str(tmp_path / "startup_spike.db")

    repo = SQLiteRepository(cfg.storage.db_path)
    # Seed established baseline so a real spike would normally trigger immediately
    repo.save_baseline(BaselineEntry("bytes:agy-core:172.217.115.4", 20_000.0, 4_000_000.0, 20))

    sock_col = SocketCollector(
        cfg.monitor,
        proc_scanner=ProcTreeScanner(cfg.monitor, exclude_pid=999999),
        dns_cache=ReverseDnsCache(enabled=False),
        ss_runner=lambda: next(ss_outputs),
    )
    orch = MonitorOrchestrator(cfg, repo=repo, socket_collector=sock_col, enable_socket=True)
    try:
        # Tick 1 (startup snapshot): 800 KiB cumulative must NOT false-trigger TRAFFIC_SPIKE
        _, alerts_t1 = orch.poll_socket_once()
        assert not any(a.rule_id == "TRAFFIC_SPIKE" for a in alerts_t1)

        # Tick 2 (live delta +1.05 MiB): MUST trigger TRAFFIC_SPIKE
        _, alerts_t2 = orch.poll_socket_once()
        assert any(a.rule_id == "TRAFFIC_SPIKE" for a in alerts_t2)
    finally:
        orch.stop_services()
        repo.close()
