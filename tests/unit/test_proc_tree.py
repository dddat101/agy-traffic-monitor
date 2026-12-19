"""Unit tests for Linux /proc process tree scanner."""

from __future__ import annotations

from pathlib import Path

from agy_monitor.collectors.proc_tree import ProcTreeScanner, parse_proc_io, parse_proc_stat
from agy_monitor.config import MonitorConfig
from tests.conftest import create_fake_proc_pid


def test_parse_proc_stat_handles_spaces_and_parens() -> None:
    line = "4242 (my (weird) proc) S 1001 4242 4242 0 -1\n"
    assert parse_proc_stat(line) == (4242, "my (weird) proc", 1001)


def test_parse_proc_io() -> None:
    text = "rchar: 12345\nwchar: 67890\nread_bytes: 100\n"
    assert parse_proc_io(text) == (12345, 67890)


def test_proc_tree_discovers_agy_and_classifies_children(tmp_path: Path) -> None:
    proc_root = tmp_path / "proc"
    # Unrelated process
    create_fake_proc_pid(proc_root, pid=1, ppid=0, comm="systemd", cmdline="/sbin/init")
    create_fake_proc_pid(proc_root, pid=50, ppid=1, comm="firefox", cmdline="/usr/bin/firefox")

    # agy root + descendants
    create_fake_proc_pid(
        proc_root, pid=100, ppid=1, comm="agy", cmdline="/usr/local/bin/agy chat", rchar=500, wchar=200
    )
    create_fake_proc_pid(
        proc_root,
        pid=101,
        ppid=100,
        comm="node",
        cmdline="node /opt/mcp-server-github/index.js",
    )
    create_fake_proc_pid(
        proc_root,
        pid=102,
        ppid=100,
        comm="bash",
        cmdline="/bin/bash -c curl https://example.com",
    )
    create_fake_proc_pid(
        proc_root,
        pid=103,
        ppid=102,
        comm="curl",
        cmdline="curl https://example.com",
    )
    create_fake_proc_pid(
        proc_root,
        pid=104,
        ppid=100,
        comm="custom-worker",
        cmdline="/opt/custom-worker --serve",
    )
    # Self monitor process spawned under agy must be excluded
    create_fake_proc_pid(
        proc_root,
        pid=105,
        ppid=100,
        comm="python3",
        cmdline="python3 -m agy_monitor watch",
    )
    create_fake_proc_pid(
        proc_root,
        pid=999,
        ppid=100,
        comm="python3",
        cmdline="python3 excluded_self",
    )

    cfg = MonitorConfig(proc_root=str(proc_root))
    scanner = ProcTreeScanner(cfg, exclude_pid=999)
    tracked = scanner.scan_tracked()

    assert set(tracked.keys()) == {100, 101, 102, 103, 104}
    assert tracked[100].role == "agy-core"
    assert tracked[100].read_bytes == 500
    assert tracked[101].role == "mcp-server"
    assert tracked[102].role == "shell-tool"
    assert tracked[103].role == "shell-tool"
    assert tracked[103].root_pid == 100
    assert tracked[104].role == "child-process"
