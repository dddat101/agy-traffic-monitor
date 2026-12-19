"""Non-blocking TTL reverse-DNS cache."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import ipaddress
import socket
import threading
import time


class ReverseDnsCache:
    """Asynchronous TTL reverse-DNS lookup cache so collector ticks never stall."""

    def __init__(
        self,
        *,
        enabled: bool = True,
        ttl_sec: int = 300,
        max_entries: int = 4096,
        max_workers: int = 4,
    ) -> None:
        self.enabled = enabled
        self.ttl_sec = ttl_sec
        self.max_entries = max_entries
        self._lock = threading.Lock()
        self._cache: dict[str, tuple[str, float]] = {}
        self._inflight: set[str] = set()
        self._executor: ThreadPoolExecutor | None = (
            ThreadPoolExecutor(max_workers=max_workers, thread_name_prefix="agy-rdns")
            if enabled
            else None
        )

    def lookup(self, ip: str) -> str:
        """Return cached hostname immediately, scheduling background resolution if needed."""
        if not self.enabled or not ip:
            return ""
        try:
            addr = ipaddress.ip_address(ip)
            if addr.is_loopback:
                return "localhost"
            if addr.is_unspecified:
                return ""
        except ValueError:
            return ""

        now = time.monotonic()
        with self._lock:
            entry = self._cache.get(ip)
            if entry is not None:
                host, expires_at = entry
                if now < expires_at:
                    return host
            if ip not in self._inflight and self._executor is not None:
                self._inflight.add(ip)
                self._executor.submit(self._resolve_worker, ip)
            return entry[0] if entry is not None else ""

    def _resolve_worker(self, ip: str) -> None:
        host = ""
        try:
            host = socket.gethostbyaddr(ip)[0].rstrip(".")
        except (socket.herror, socket.gaierror, OSError):
            host = ""
        expires = time.monotonic() + self.ttl_sec
        with self._lock:
            if len(self._cache) >= self.max_entries:
                # Evict oldest 10%
                oldest = sorted(self._cache.items(), key=lambda kv: kv[1][1])[: max(1, self.max_entries // 10)]
                for k, _ in oldest:
                    self._cache.pop(k, None)
            self._cache[ip] = (host, expires)
            self._inflight.discard(ip)

    def close(self) -> None:
        if self._executor is not None:
            self._executor.shutdown(wait=False, cancel_futures=True)
            self._executor = None
