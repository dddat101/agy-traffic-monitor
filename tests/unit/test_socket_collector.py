"""Unit tests for Linux /proc/net + ss socket collector."""

from __future__ import annotations

from pathlib import Path

from agy_monitor.collectors.dns_cache import ReverseDnsCache
from agy_monitor.collectors.proc_tree import ProcTreeScanner
from agy_monitor.collectors.socket_collector import (
    SocketCollector,
    decode_proc_ip_port,
    parse_proc_net_table,
    parse_ss_tcp_bytes,
)
from agy_monitor.config import MonitorConfig
from tests.conftest import create_fake_proc_pid, encode_proc_ipv4, encode_proc_ipv6


def test_decode_proc_ip_port_v4_and_v6_mapped() -> None:
    assert decode_proc_ip_port(encode_proc_ipv4("127.0.0.1", 8080), ipv6=False) == ("127.0.0.1", 8080)
    assert decode_proc_ip_port(encode_proc_ipv4("142.250.190.10", 443), ipv6=False) == ("142.250.190.10", 443)
    assert decode_proc_ip_port(encode_proc_ipv6("::ffff:93.184.216.34", 443), ipv6=True) == ("93.184.216.34", 443)
    assert decode_proc_ip_port(encode_proc_ipv6("2001:4860:4860::8888", 443), ipv6=True) == ("2001:4860:4860::8888", 443)


def test_parse_ss_tcp_bytes() -> None:
    sample_tunapi = """
Netid State  Recv-Q Send-Q Local Address:Port Peer Address:Port Process
tcp   ESTAB  0      0      10.0.0.5:51234     142.250.190.10:443 users:(("agy",pid=100,fd=3))
\t cubic wscale:7,7 rto:210 bytes_sent:2048 bytes_received:8192
"""
    parsed = parse_ss_tcp_bytes(sample_tunapi)
    assert parsed[("10.0.0.5", 51234, "142.250.190.10", 443)] == (2048, 8192)

    sample_tni_h = """
0      0      192.168.0.99:58252  172.217.112.4:443
\t cubic wscale:8,10 bytes_sent:1044190 bytes_acked:1044113 bytes_received:7790
"""
    parsed2 = parse_ss_tcp_bytes(sample_tni_h)
    assert parsed2[("192.168.0.99", 58252, "172.217.112.4", 443)] == (1044190, 7790)


def test_socket_collector_lifecycle_and_byte_deltas(tmp_path: Path) -> None:
    proc_root = tmp_path / "proc"
    net_dir = proc_root / "net"
    net_dir.mkdir(parents=True)

    create_fake_proc_pid(
        proc_root,
        pid=200,
        ppid=1,
        comm="agy",
        cmdline="/usr/local/bin/agy",
        socket_inodes=[50001, 50002],
    )

    tcp_header = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
    estab_line = (
        f"   0: {encode_proc_ipv4('10.0.0.5', 45000)} {encode_proc_ipv4('142.250.190.10', 443)} "
        "01 00000000:00000000 00:00000000 00000000 1000 0 50001\n"
    )
    listen_line = (
        f"   1: {encode_proc_ipv4('127.0.0.1', 9000)} {encode_proc_ipv4('0.0.0.0', 0)} "
        "0A 00000000:00000000 00:00000000 00000000 1000 0 50002\n"
    )
    (net_dir / "tcp").write_text(tcp_header + estab_line + listen_line, encoding="utf-8")

    ss_outputs = iter(
        [
            "tcp ESTAB 0 0 10.0.0.5:45000 142.250.190.10:443\n\t bytes_sent:1000 bytes_received:3000\n",
            "tcp ESTAB 0 0 10.0.0.5:45000 142.250.190.10:443\n\t bytes_sent:2500 bytes_received:7000\n",
            "",
        ]
    )

    cfg = MonitorConfig(proc_root=str(proc_root), use_ss_enrichment=True, enable_reverse_dns=False)
    collector = SocketCollector(
        cfg,
        proc_scanner=ProcTreeScanner(cfg, exclude_pid=999999),
        dns_cache=ReverseDnsCache(enabled=False),
        ss_runner=lambda: next(ss_outputs),
    )

    # Tick 1: new ESTABLISHED socket (LISTEN ignored)
    new1, upd1, cls1, sample1 = collector.poll_once()
    assert len(new1) == 1
    assert len(upd1) == 0
    assert len(cls1) == 0
    assert new1[0].remote_ip == "142.250.190.10"
    assert new1[0].remote_port == 443
    assert new1[0].bytes_sent == 1000
    assert new1[0].bytes_recv == 3000
    assert sample1.bytes_sent_delta == 1000
    assert sample1.bytes_recv_delta == 3000

    # Tick 2: same socket with increased byte counters
    new2, upd2, cls2, sample2 = collector.poll_once()
    assert len(new2) == 0
    assert len(upd2) == 1
    assert sample2.bytes_sent_delta == 1500
    assert sample2.bytes_recv_delta == 4000

    # Tick 3: socket disappears -> emitted in closed list
    (net_dir / "tcp").write_text(tcp_header, encoding="utf-8")
    new3, upd3, cls3, sample3 = collector.poll_once()
    assert len(new3) == 0
    assert len(upd3) == 0
    assert len(cls3) == 1
    assert cls3[0].state == "CLOSED"
    assert sample3.active_connections == 0
    collector.close()


def test_parse_proc_net_table_skips_zero_inode() -> None:
    content = (
        "  sl  local_address rem_address st tx rx tr tm retr uid timeout inode\n"
        f"   0: {encode_proc_ipv4('127.0.0.1', 1234)} {encode_proc_ipv4('127.0.0.1', 443)} 06 0:0 0:0 0 0 0 0\n"
    )
    assert parse_proc_net_table(content, "tcp", ipv6=False) == []
