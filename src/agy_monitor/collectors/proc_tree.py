"""Linux /proc process tree scanner for agy CLI and descendant processes."""

from __future__ import annotations

from collections import deque
import os
from pathlib import Path
import re

from agy_monitor.config import MonitorConfig
from agy_monitor.models import ProcessInfo


def parse_proc_stat(stat_text: str) -> tuple[int, str, int] | None:
    """Parse /proc/<pid>/stat safely even when comm contains spaces or parentheses.

    Returns (pid, comm, ppid) or None if malformed.
    """
    lpar = stat_text.find("(")
    rpar = stat_text.rfind(")")
    if lpar == -1 or rpar == -1 or rpar <= lpar:
        return None
    try:
        pid = int(stat_text[:lpar])
        comm = stat_text[lpar + 1 : rpar]
        # Only split the first 3 fields after ')': state, ppid, pgrp...
        rest = stat_text[rpar + 1 :].split(None, 3)
        if len(rest) < 2:
            return None
        ppid = int(rest[1])
        return pid, comm, ppid
    except ValueError:
        return None


def _parse_proc_stat_bytes(raw: bytes) -> tuple[int, str, int, int] | None:
    """Fast byte-level parser for /proc/<pid>/stat returning (pid, comm, ppid, starttime).

    Returns starttime = -1 if the stat line has fewer than 20 fields after ')' (e.g. minimal fixtures).
    """
    lpar = raw.find(b"(")
    rpar = raw.rfind(b")")
    if lpar == -1 or rpar == -1 or rpar <= lpar:
        return None
    try:
        pid = int(raw[:lpar])
        comm = raw[lpar + 1 : rpar].decode("utf-8", errors="replace")
        # Field 3 is state (idx 0), field 4 is ppid (idx 1), field 22 is starttime (idx 19)
        rest = raw[rpar + 1 :].split(None, 20)
        if len(rest) < 2:
            return None
        ppid = int(rest[1])
        starttime = int(rest[19]) if len(rest) > 19 else -1
        return pid, comm, ppid, starttime
    except ValueError:
        return None


def parse_proc_io(io_text: str) -> tuple[int, int]:
    """Parse read_bytes / write_bytes (or rchar / wchar fallback) from /proc/<pid>/io."""
    rchar = -1
    wchar = -1
    read_bytes = 0
    write_bytes = 0
    for line in io_text.splitlines():
        if line.startswith("rchar:"):
            try:
                rchar = int(line[6:])
            except ValueError:
                pass
        elif line.startswith("wchar:"):
            try:
                wchar = int(line[6:])
            except ValueError:
                pass
        elif line.startswith("read_bytes:"):
            try:
                read_bytes = int(line[11:])
            except ValueError:
                pass
        elif line.startswith("write_bytes:"):
            try:
                write_bytes = int(line[12:])
            except ValueError:
                pass
    return (rchar if rchar >= 0 else read_bytes), (wchar if wchar >= 0 else write_bytes)


def _read_small_file_bytes(path: str, max_bytes: int = 8192) -> bytes | None:
    """Read a small /proc pseudo-file using raw os.open/os.read to avoid Python I/O wrapper overhead."""
    try:
        fd = os.open(path, os.O_RDONLY)
    except OSError:
        return None
    try:
        return os.read(fd, max_bytes)
    except OSError:
        return None
    finally:
        os.close(fd)


class ProcTreeScanner:
    """Discovers agy CLI processes and their descendant trees from /proc."""

    def __init__(
        self,
        config: MonitorConfig | None = None,
        *,
        exclude_pid: int | None = None,
    ) -> None:
        self.config = config or MonitorConfig()
        self.proc_root = Path(self.config.proc_root)
        self._proc_root_str = str(self.proc_root)
        self.exclude_pid = os.getpid() if exclude_pid is None else exclude_pid

        # Combine pattern lists into single compiled regexes for O(1) regex engine dispatch
        if self.config.root_patterns:
            root_alt = "|".join(re.escape(p) for p in self.config.root_patterns)
            self._root_regex: re.Pattern[str] | None = re.compile(
                rf"(?:^|[/\s_-])(?:{root_alt})(?:$|[/\s._-])",
                re.IGNORECASE,
            )
        else:
            self._root_regex = None

        if self.config.mcp_patterns:
            mcp_alt = "|".join(re.escape(p) for p in self.config.mcp_patterns)
            self._mcp_regex: re.Pattern[str] | None = re.compile(mcp_alt, re.IGNORECASE)
        else:
            self._mcp_regex = None

        self._shell_tools = frozenset(name.lower() for name in self.config.shell_tool_names)
        # Cache keyed by pid -> (starttime, comm, cmdline, is_root, is_self)
        # Valid when starttime >= 0 and (starttime, comm) unchanged.
        self._pid_cache: dict[int, tuple[int, str, str, bool, bool]] = {}

    def _is_self_monitor_cmdline(self, name: str, cmdline: str) -> bool:
        lower_name = name.lower()
        if "agy-mon" in lower_name or "agy_monitor" in lower_name:
            return True
        lower_cmd = cmdline.lower()
        return "agy-mon" in lower_cmd or "agy_monitor" in lower_cmd or "agy-traffic-monitor" in lower_cmd

    def _is_agy_root(self, name: str, cmdline: str) -> bool:
        if self._is_self_monitor_cmdline(name, cmdline):
            return False
        if self._root_regex is None:
            return False
        return bool(self._root_regex.search(name) or self._root_regex.search(cmdline))

    def classify_role(self, name: str, cmdline: str, is_root: bool) -> str:
        """Classify a tracked process into agy-core, mcp-server, shell-tool, or child-process."""
        if is_root or self._is_agy_root(name, cmdline):
            return "agy-core"
        if self._mcp_regex is not None and (
            self._mcp_regex.search(name) or self._mcp_regex.search(cmdline)
        ):
            return "mcp-server"
        base_name = os.path.basename(name).lower()
        if base_name in self._shell_tools:
            return "shell-tool"
        stripped = cmdline.strip()
        if stripped:
            first_arg = os.path.basename(stripped.split(None, 1)[0]).lower()
            if first_arg in self._shell_tools:
                return "shell-tool"
        return "child-process"

    def _scan_all_with_flags(self) -> tuple[dict[int, tuple[int, str, str, bool, bool]], dict[int, list[int]]]:
        """Fast single-pass /proc scanner using os.scandir + raw os.open + (pid, starttime) cmdline cache."""
        procs: dict[int, tuple[int, str, str, bool, bool]] = {}
        children_map: dict[int, list[int]] = {}
        proc_root_str = self._proc_root_str
        cache = self._pid_cache
        read_bytes = _read_small_file_bytes
        parse_stat = _parse_proc_stat_bytes

        try:
            scanner = os.scandir(proc_root_str)
        except OSError:
            return procs, children_map

        with scanner:
            for entry in scanner:
                name = entry.name
                if not name.isdigit():
                    continue
                stat_raw = read_bytes(f"{proc_root_str}/{name}/stat", 1024)
                if not stat_raw:
                    continue
                parsed = parse_stat(stat_raw)
                if parsed is None:
                    continue
                pid, comm, ppid, starttime = parsed

                cached = cache.get(pid)
                if cached is not None and starttime >= 0 and cached[0] == starttime and cached[1] == comm:
                    _, _, cmdline, is_root, is_self = cached
                else:
                    cmd_raw = read_bytes(f"{proc_root_str}/{name}/cmdline", 8192)
                    if cmd_raw:
                        cmdline = cmd_raw.rstrip(b"\x00").replace(b"\x00", b" ").decode("utf-8", errors="replace")
                        if not cmdline:
                            cmdline = comm
                    else:
                        cmdline = comm
                    is_self = self._is_self_monitor_cmdline(comm, cmdline)
                    is_root = False if is_self else self._is_agy_root(comm, cmdline)
                    if starttime >= 0:
                        cache[pid] = (starttime, comm, cmdline, is_root, is_self)

                procs[pid] = (ppid, comm, cmdline, is_root, is_self)
                ch = children_map.get(ppid)
                if ch is None:
                    children_map[ppid] = [pid]
                else:
                    ch.append(pid)

        # Prune exited PIDs from cache to keep memory bounded
        if len(cache) > len(procs):
            for stale_pid in [p for p in cache if p not in procs]:
                del cache[stale_pid]

        return procs, children_map

    def scan_all_processes(self) -> dict[int, tuple[int, str, str]]:
        """Read all numeric PIDs from proc_root -> {pid: (ppid, comm, cmdline)}."""
        procs, _ = self._scan_all_with_flags()
        return {pid: (ppid, comm, cmdline) for pid, (ppid, comm, cmdline, _, _) in procs.items()}

    def _read_io(self, pid: int) -> tuple[int, int]:
        raw = _read_small_file_bytes(f"{self._proc_root_str}/{pid}/io", 1024)
        if not raw:
            return 0, 0
        return parse_proc_io(raw.decode("utf-8", errors="replace"))

    def scan_tracked(self) -> dict[int, ProcessInfo]:
        """Return all agy root processes and their descendant trees, excluding self."""
        all_procs, children_map = self._scan_all_with_flags()
        if not all_procs:
            return {}

        # Build excluded subtree (this monitor process and its children)
        excluded: set[int] = set()
        if self.exclude_pid and self.exclude_pid in all_procs:
            q: deque[int] = deque([self.exclude_pid])
            while q:
                cur = q.popleft()
                if cur in excluded:
                    continue
                excluded.add(cur)
                for ch in children_map.get(cur, ()):
                    q.append(ch)

        # Identify agy root PIDs (already classified in cached pass)
        root_pids = [
            pid
            for pid, (_ppid, _comm, _cmdline, is_root, _is_self) in all_procs.items()
            if is_root and pid not in excluded
        ]
        if not root_pids:
            return {}

        # BFS from roots to gather entire descendant subtrees
        tracked: dict[int, ProcessInfo] = {}
        for root_pid in sorted(root_pids):
            if root_pid in tracked:
                continue
            queue: deque[tuple[int, int]] = deque([(root_pid, root_pid)])
            while queue:
                pid, origin_root = queue.popleft()
                if pid in tracked or pid in excluded:
                    continue
                info = all_procs.get(pid)
                if info is None:
                    continue
                ppid, comm, cmdline, _is_root, is_self = info
                if is_self:
                    continue
                role = self.classify_role(comm, cmdline, is_root=(pid == origin_root))
                read_b, write_b = self._read_io(pid)
                tracked[pid] = ProcessInfo(
                    pid=pid,
                    ppid=ppid,
                    name=comm,
                    cmdline=cmdline,
                    role=role,
                    root_pid=origin_root,
                    read_bytes=read_b,
                    write_bytes=write_b,
                )
                for child_pid in children_map.get(pid, ()):
                    if child_pid not in tracked and child_pid not in excluded:
                        queue.append((child_pid, origin_root))

        return tracked
