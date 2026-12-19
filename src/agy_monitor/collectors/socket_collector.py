"""Non-root Linux /proc + optional `ss` socket collector."""

from __future__ import annotations

from dataclasses import dataclass
import os
from pathlib import Path
import re
import socket
import struct
import subprocess
import time
from typing import Callable

from agy_monitor.collectors.dns_cache import ReverseDnsCache
from agy_monitor.collectors.proc_tree import ProcTreeScanner
from agy_monitor.config import MonitorConfig
from agy_monitor.models import ConnectionRecord, ProcessInfo, TrafficSample, new_id, utc_now_iso

TCP_STATES: dict[str, str] = {
    "01": "ESTABLISHED",
    "02": "SYN_SENT",
    "03": "SYN_RECV",
    "04": "FIN_WAIT1",
    "05": "FIN_WAIT2",
    "06": "TIME_WAIT",
    "07": "CLOSE",
    "08": "CLOSE_WAIT",
    "09": "LAST_ACK",
    "0A": "LISTEN",
    "0B": "CLOSING",
}

_SS_BYTES_SENT_RE = re.compile(r"bytes_sent:(\d+)")
_SS_BYTES_ACKED_RE = re.compile(r"bytes_acked:(\d+)")
_SS_BYTES_RECV_RE = re.compile(r"bytes_received:(\d+)")
_SS_NETIDS = frozenset(("tcp", "tcp6", "udp", "udp6"))


def decode_proc_ip_port(hex_addr_port: str, ipv6: bool = False) -> tuple[str, int]:
    """Decode /proc/net/{tcp,tcp6,udp,udp6} hex address:port into (ip_str, port)."""
    hex_ip, hex_port = hex_addr_port.split(":")
    port = int(hex_port, 16)
    if not ipv6:
        packed = struct.pack("=I", int(hex_ip, 16))
        return socket.inet_ntop(socket.AF_INET, packed), port

    raw = bytes.fromhex(hex_ip)
    if len(raw) != 16:
        raise ValueError(f"Invalid IPv6 hex length: {hex_ip!r}")
    words = struct.unpack("=4I", raw)
    # /proc/net/tcp6 stores four 32-bit words in host endianness
    ip_bytes = struct.pack("!4I", *words)
    ip_str = socket.inet_ntop(socket.AF_INET6, ip_bytes)
    if ip_str.startswith("::ffff:"):
        return ip_str[7:], port
    return ip_str, port


@dataclass(slots=True)
class RawSocketEntry:
    protocol: str
    local_ip: str
    local_port: int
    remote_ip: str
    remote_port: int
    state: str
    inode: int


def parse_proc_net_table(
    content: str,
    protocol: str,
    ipv6: bool = False,
    *,
    target_inodes: set[int] | None = None,
) -> list[RawSocketEntry]:
    """Parse /proc/net/tcp, tcp6, udp, or udp6 text into RawSocketEntry list.

    When target_inodes is provided, skips hex IP/port decoding for non-matching inodes.
    """
    entries: list[RawSocketEntry] = []
    lines = content.splitlines()
    for line in lines[1:]:
        parts = line.split(None, 10)
        if len(parts) < 10:
            continue
        try:
            inode = int(parts[9])
        except ValueError:
            continue
        if inode == 0:
            continue
        if target_inodes is not None and inode not in target_inodes:
            continue
        state_hex = parts[3].upper()
        if target_inodes is not None and state_hex == "0A":
            # Passive LISTEN socket; skip decoding early
            continue
        try:
            local_ip, local_port = decode_proc_ip_port(parts[1], ipv6=ipv6)
            remote_ip, remote_port = decode_proc_ip_port(parts[2], ipv6=ipv6)
        except (ValueError, IndexError):
            continue
        entries.append(
            RawSocketEntry(
                protocol=protocol,
                local_ip=local_ip,
                local_port=local_port,
                remote_ip=remote_ip,
                remote_port=remote_port,
                state=TCP_STATES.get(state_hex, state_hex),
                inode=inode,
            )
        )
    return entries


def parse_ss_tcp_bytes(ss_output: str) -> dict[tuple[str, int, str, int], tuple[int, int]]:
    """Parse `ss -tniH state established` or `ss -tunapi` output into per-socket byte counters."""
    if not ss_output:
        return {}
    result: dict[tuple[str, int, str, int], tuple[int, int]] = {}
    current_key: tuple[str, int, str, int] | None = None
    sent_re = _SS_BYTES_SENT_RE
    acked_re = _SS_BYTES_ACKED_RE
    recv_re = _SS_BYTES_RECV_RE

    for line in ss_output.splitlines():
        if not line:
            continue
        first_ch = line[0]
        if first_ch == "\t" or first_ch == " ":
            if current_key is None or "bytes_" not in line:
                continue
            sent = 0
            recv = 0
            if m := sent_re.search(line):
                sent = int(m.group(1))
            elif m := acked_re.search(line):
                sent = int(m.group(1))
            if m := recv_re.search(line):
                recv = int(m.group(1))
            if sent or recv:
                prev = result.get(current_key)
                if prev is None:
                    result[current_key] = (sent, recv)
                else:
                    result[current_key] = (
                        sent if sent > prev[0] else prev[0],
                        recv if recv > prev[1] else prev[1],
                    )
            continue

        parts = line.split(None, 6)
        if not parts:
            current_key = None
            continue
        p0 = parts[0].lower()
        if p0 in ("netid", "state", "recv-q"):
            current_key = None
            continue

        # Support both:
        # 1) `ss -tunapi` (6+ cols): Netid State Recv-Q Send-Q Local:Port Peer:Port [Process]
        # 2) `ss -tniH state established` (4+ cols): Recv-Q Send-Q Local:Port Peer:Port
        if p0 in _SS_NETIDS and len(parts) >= 6:
            local_tok, remote_tok = parts[4], parts[5]
        elif len(parts) >= 4 and parts[0].isdigit() and parts[1].isdigit():
            local_tok, remote_tok = parts[2], parts[3]
        else:
            current_key = None
            continue

        local_parsed = _split_ss_addr_port(local_tok)
        remote_parsed = _split_ss_addr_port(remote_tok)
        if local_parsed and remote_parsed:
            current_key = (local_parsed[0], local_parsed[1], remote_parsed[0], remote_parsed[1])
        else:
            current_key = None
    return result


def _split_ss_addr_port(token: str) -> tuple[str, int] | None:
    idx = token.rfind(":")
    if idx == -1:
        return None
    port_str = token[idx + 1 :]
    if port_str == "*":
        return None
    try:
        port = int(port_str)
    except ValueError:
        return None
    addr = token[:idx]
    if addr.startswith("[") and addr.endswith("]"):
        addr = addr[1:-1]
    pct = addr.find("%")
    if pct != -1:
        addr = addr[:pct]
    if addr.startswith("::ffff:"):
        addr = addr[7:]
    return addr, port


@dataclass(slots=True)
class _TrackedSocketState:
    record: ConnectionRecord
    first_seen_mono: float
    last_bytes_sent: int = 0
    last_bytes_recv: int = 0


class SocketCollector:
    """Polls Linux /proc + optional `ss` to track agy & descendant network connections."""

    def __init__(
        self,
        config: MonitorConfig | None = None,
        *,
        proc_scanner: ProcTreeScanner | None = None,
        dns_cache: ReverseDnsCache | None = None,
        ss_runner: Callable[[], str] | None = None,
    ) -> None:
        self.config = config or MonitorConfig()
        self.proc_root = Path(self.config.proc_root)
        self._proc_root_str = str(self.proc_root)
        self._net_dir_str = f"{self._proc_root_str}/net"
        self.proc_scanner = proc_scanner or ProcTreeScanner(self.config)
        self.dns_cache = dns_cache or ReverseDnsCache(
            enabled=self.config.enable_reverse_dns,
            ttl_sec=self.config.dns_cache_ttl_sec,
        )
        self._ss_runner = ss_runner or self._default_ss_runner
        self._active: dict[tuple[int, str, str, int, str, int], _TrackedSocketState] = {}
        self.last_processes: dict[int, ProcessInfo] = {}
        self.last_updated_deltas: dict[str, int] = {}

    def _default_ss_runner(self) -> str:
        if not self.config.use_ss_enrichment:
            return ""
        try:
            # Avoid `-p` (which makes ss scan /proc/*/fd for every OS process) and `-a`/`-u`
            proc = subprocess.run(
                ["ss", "-tniH", "state", "established"],
                capture_output=True,
                text=True,
                timeout=2.0,
                check=False,
            )
            return proc.stdout if proc.returncode == 0 else ""
        except (OSError, subprocess.SubprocessError):
            return ""

    def _collect_pid_inodes(self, pids: list[int]) -> dict[int, int]:
        """Map socket_inode -> pid by inspecting /proc/<pid>/fd/* symlinks via os.scandir."""
        inode_to_pid: dict[int, int] = {}
        proc_root_str = self._proc_root_str
        readlink = os.readlink
        for pid in pids:
            fd_dir = f"{proc_root_str}/{pid}/fd"
            try:
                scanner = os.scandir(fd_dir)
            except OSError:
                continue
            with scanner:
                for entry in scanner:
                    try:
                        target = readlink(entry.path)
                    except OSError:
                        continue
                    if target.startswith("socket:[") and target.endswith("]"):
                        try:
                            inode_to_pid[int(target[8:-1])] = pid
                        except ValueError:
                            continue
        return inode_to_pid

    def _read_net_entries(self, target_inodes: set[int] | None = None) -> list[RawSocketEntry]:
        if target_inodes is not None and not target_inodes:
            return []
        tables = (
            ("tcp", False),
            ("tcp6", True),
            ("udp", False),
            ("udp6", True),
        )
        entries: list[RawSocketEntry] = []
        net_dir = self._net_dir_str
        for proto, is_v6 in tables:
            path = f"{net_dir}/{proto}"
            try:
                with open(path, "r", encoding="utf-8", errors="replace") as fh:
                    text = fh.read()
            except OSError:
                continue
            if text:
                entries.extend(parse_proc_net_table(text, proto, ipv6=is_v6, target_inodes=target_inodes))
        return entries

    def find_pid_by_local_port(self, local_port: int) -> ProcessInfo | None:
        """Resolve a local ephemeral TCP port back to a tracked agy ProcessInfo."""
        procs = self.last_processes or self.proc_scanner.scan_tracked()
        if not procs:
            return None
        inode_to_pid = self._collect_pid_inodes(list(procs.keys()))
        if not inode_to_pid:
            return None
        for entry in self._read_net_entries(target_inodes=set(inode_to_pid.keys())):
            if entry.protocol in ("tcp", "tcp6") and entry.local_port == local_port:
                pid = inode_to_pid.get(entry.inode)
                if pid is not None and pid in procs:
                    return procs[pid]
        return None

    def poll_once(
        self,
    ) -> tuple[list[ConnectionRecord], list[ConnectionRecord], list[ConnectionRecord], TrafficSample]:
        """Perform one poll cycle.

        Returns: (new_connections, updated_connections, closed_connections, traffic_sample)
        """
        now_iso = utc_now_iso()
        now_mono = time.monotonic()
        self.last_updated_deltas.clear()

        tracked_procs = self.proc_scanner.scan_tracked()
        self.last_processes = tracked_procs

        if not tracked_procs:
            closed = self._close_missing(set(), now_iso, now_mono)
            sample = TrafficSample(
                timestamp=now_iso,
                source="socket",
                active_connections=0,
                new_connections=0,
                bytes_sent_delta=0,
                bytes_recv_delta=0,
                tracked_pids=0,
            )
            return [], [], closed, sample

        inode_to_pid = self._collect_pid_inodes(list(tracked_procs.keys()))
        raw_sockets = self._read_net_entries(target_inodes=set(inode_to_pid.keys()))

        # Only invoke `ss` when at least one active TCP/TCP6 tracked socket exists
        has_active_tcp = any(
            e.protocol in ("tcp", "tcp6")
            and e.state != "LISTEN"
            and e.remote_port != 0
            and e.remote_ip not in ("0.0.0.0", "::")
            for e in raw_sockets
        )
        ss_bytes = (
            parse_ss_tcp_bytes(self._ss_runner())
            if (self.config.use_ss_enrichment and has_active_tcp)
            else {}
        )

        seen_keys: set[tuple[int, str, str, int, str, int]] = set()
        new_records: list[ConnectionRecord] = []
        updated_records: list[ConnectionRecord] = []
        bytes_sent_delta = 0
        bytes_recv_delta = 0

        for entry in raw_sockets:
            pid = inode_to_pid.get(entry.inode)
            if pid is None or pid not in tracked_procs:
                continue
            if entry.state == "LISTEN" or entry.remote_port == 0 or entry.remote_ip in ("0.0.0.0", "::"):
                continue

            proc = tracked_procs[pid]
            key = (
                pid,
                entry.protocol,
                entry.local_ip,
                entry.local_port,
                entry.remote_ip,
                entry.remote_port,
            )
            seen_keys.add(key)

            ss_s, ss_r = ss_bytes.get(
                (entry.local_ip, entry.local_port, entry.remote_ip, entry.remote_port),
                (0, 0),
            )
            rdns_host = self.dns_cache.lookup(entry.remote_ip)

            existing = self._active.get(key)
            if existing is None:
                rec = ConnectionRecord(
                    conn_id=new_id("sock_"),
                    source="socket",
                    protocol=entry.protocol,
                    pid=pid,
                    process_name=proc.name,
                    process_role=proc.role,
                    cmdline=proc.cmdline,
                    local_ip=entry.local_ip,
                    local_port=entry.local_port,
                    remote_ip=entry.remote_ip,
                    remote_port=entry.remote_port,
                    remote_host=rdns_host,
                    state=entry.state,
                    first_seen=now_iso,
                    last_seen=now_iso,
                    duration_sec=0.0,
                    bytes_sent=ss_s,
                    bytes_recv=ss_r,
                )
                self._active[key] = _TrackedSocketState(
                    record=rec,
                    first_seen_mono=now_mono,
                    last_bytes_sent=ss_s,
                    last_bytes_recv=ss_r,
                )
                bytes_sent_delta += ss_s
                bytes_recv_delta += ss_r
                new_records.append(rec)
            else:
                rec = existing.record
                rec.last_seen = now_iso
                rec.state = entry.state
                rec.duration_sec = round(max(0.0, now_mono - existing.first_seen_mono), 3)
                if rdns_host and not rec.remote_host:
                    rec.remote_host = rdns_host
                rec_delta = 0
                if ss_s > existing.last_bytes_sent:
                    inc_s = ss_s - existing.last_bytes_sent
                    bytes_sent_delta += inc_s
                    rec_delta += inc_s
                    existing.last_bytes_sent = ss_s
                    rec.bytes_sent = ss_s
                if ss_r > existing.last_bytes_recv:
                    inc_r = ss_r - existing.last_bytes_recv
                    bytes_recv_delta += inc_r
                    rec_delta += inc_r
                    existing.last_bytes_recv = ss_r
                    rec.bytes_recv = ss_r
                if rec_delta > 0:
                    self.last_updated_deltas[rec.conn_id] = rec_delta
                updated_records.append(rec)

        closed_records = self._close_missing(seen_keys, now_iso, now_mono)

        sample = TrafficSample(
            timestamp=now_iso,
            source="socket",
            active_connections=len(self._active),
            new_connections=len(new_records),
            bytes_sent_delta=bytes_sent_delta,
            bytes_recv_delta=bytes_recv_delta,
            tracked_pids=len(tracked_procs),
        )
        return new_records, updated_records, closed_records, sample

    def _close_missing(
        self,
        seen_keys: set[tuple[int, str, str, int, str, int]],
        now_iso: str,
        now_mono: float,
    ) -> list[ConnectionRecord]:
        closed: list[ConnectionRecord] = []
        missing = [k for k in self._active if k not in seen_keys]
        for key in missing:
            st = self._active.pop(key)
            st.record.state = "CLOSED"
            st.record.last_seen = now_iso
            st.record.duration_sec = round(max(0.0, now_mono - st.first_seen_mono), 3)
            closed.append(st.record)
        return closed

    def active_connections(self) -> list[ConnectionRecord]:
        return [st.record for st in self._active.values()]

    def close(self) -> None:
        self.dns_cache.close()
