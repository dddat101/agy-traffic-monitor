"""Shared test fixtures for agy-traffic-monitor."""

from __future__ import annotations

import os
from pathlib import Path
import socket
import struct
import pytest

from agy_monitor.models import ConnectionRecord, new_id, utc_now_iso
from agy_monitor.storage.sqlite_repo import SQLiteRepository


def encode_proc_ipv4(ip: str, port: int) -> str:
    """Encode IPv4:port in Linux /proc/net/tcp hex format."""
    val = struct.unpack("=I", socket.inet_pton(socket.AF_INET, ip))[0]
    return f"{val:08X}:{port:04X}"


def encode_proc_ipv6(ip: str, port: int) -> str:
    """Encode IPv6:port in Linux /proc/net/tcp6 hex format (4 host-endian 32-bit words)."""
    raw = socket.inet_pton(socket.AF_INET6, ip)
    words = struct.unpack("!4I", raw)
    hex_ip = "".join(struct.pack("=I", w).hex().upper() for w in words)
    return f"{hex_ip}:{port:04X}"


def create_fake_proc_pid(
    proc_root: Path,
    *,
    pid: int,
    ppid: int,
    comm: str,
    cmdline: str,
    socket_inodes: list[int] | None = None,
    rchar: int = 0,
    wchar: int = 0,
) -> Path:
    """Create a synthetic /proc/<pid> directory structure."""
    pdir = proc_root / str(pid)
    pdir.mkdir(parents=True, exist_ok=True)
    # /proc/<pid>/stat: pid (comm) state ppid ...
    (pdir / "stat").write_text(f"{pid} ({comm}) S {ppid} {pid} {pid} 0 -1 0 0 0 0 0\n", encoding="utf-8")
    raw_cmd = b"\x00".join(part.encode("utf-8") for part in cmdline.split()) + b"\x00"
    (pdir / "cmdline").write_bytes(raw_cmd)
    (pdir / "io").write_text(f"rchar: {rchar}\nwchar: {wchar}\n", encoding="utf-8")

    fd_dir = pdir / "fd"
    fd_dir.mkdir(exist_ok=True)
    for idx, inode in enumerate(socket_inodes or [], start=3):
        os.symlink(f"socket:[{inode}]", fd_dir / str(idx))
    return pdir


@pytest.fixture
def temp_repo(tmp_path: Path) -> SQLiteRepository:
    repo = SQLiteRepository(tmp_path / "test_traffic.db")
    yield repo
    repo.close()


def make_connection(**overrides: object) -> ConnectionRecord:
    defaults: dict[str, object] = {
        "conn_id": new_id("tst_"),
        "source": "socket",
        "protocol": "tcp",
        "pid": 1234,
        "process_name": "agy",
        "process_role": "agy-core",
        "cmdline": "/usr/local/bin/agy chat",
        "local_ip": "192.168.1.10",
        "local_port": 54321,
        "remote_ip": "142.250.190.10",
        "remote_port": 443,
        "remote_host": "generativelanguage.googleapis.com",
        "state": "ESTABLISHED",
        "first_seen": utc_now_iso(),
        "last_seen": utc_now_iso(),
        "duration_sec": 1.5,
        "bytes_sent": 1024,
        "bytes_recv": 4096,
        "status_code": None,
    }
    defaults.update(overrides)
    return ConnectionRecord(**defaults)  # type: ignore[arg-type]
