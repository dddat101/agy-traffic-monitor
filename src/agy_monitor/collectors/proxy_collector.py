"""Pass-through asyncio HTTP/1.1 & HTTPS CONNECT forward proxy collector (no TLS MITM)."""

from __future__ import annotations

import asyncio
import ipaddress
import socket
import threading
import time
from typing import Callable
from urllib.parse import urlsplit

from agy_monitor.config import ProxyConfig
from agy_monitor.models import ConnectionRecord, ProcessInfo, new_id, utc_now_iso


def parse_connect_target(target: str) -> tuple[str, int]:
    """Parse CONNECT authority ('example.com:443' or '[::1]:443')."""
    text = target.strip()
    if text.startswith("["):
        end = text.find("]")
        if end == -1:
            raise ValueError(f"Malformed IPv6 CONNECT target: {target!r}")
        host = text[1:end]
        rest = text[end + 1 :]
        port = int(rest[1:]) if rest.startswith(":") else 443
        return host, port
    if ":" in text:
        host, port_s = text.rsplit(":", 1)
        return host, int(port_s)
    return text, 443


def parse_http_target(target: str, headers: dict[str, str]) -> tuple[str, int, str]:
    """Parse absolute HTTP proxy URI or origin-form request + Host header.

    Returns (host, port, origin_path).
    """
    if target.startswith(("http://", "https://")):
        parts = urlsplit(target)
        host = parts.hostname or ""
        port = parts.port or (443 if parts.scheme == "https" else 80)
        path = parts.path or "/"
        if parts.query:
            path = f"{path}?{parts.query}"
        return host, port, path

    host_header = headers.get("host", "").strip()
    if not host_header:
        raise ValueError("Missing Host header in HTTP request")
    host, port = parse_connect_target(host_header if ":" in host_header else f"{host_header}:80")
    return host, port, target or "/"


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


class AsyncProxyCollector:
    """Passive forward proxy capturing exact domains, ports, bytes, duration, and PID."""

    def __init__(
        self,
        config: ProxyConfig | None = None,
        *,
        on_connection: Callable[[ConnectionRecord], None] | None = None,
        pid_resolver: Callable[[int], ProcessInfo | None] | None = None,
    ) -> None:
        self.config = config or ProxyConfig()
        self.on_connection = on_connection
        self.pid_resolver = pid_resolver

        self._loop: asyncio.AbstractEventLoop | None = None
        self._server: asyncio.AbstractServer | None = None
        self._thread: threading.Thread | None = None
        self._ready = threading.Event()
        self._start_error: BaseException | None = None
        self.bound_port: int = self.config.port

    def start_background(self) -> tuple[str, int]:
        """Start the asyncio proxy server on a background daemon thread."""
        self._ready.clear()
        self._start_error = None
        self._thread = threading.Thread(
            target=self._run_loop_thread,
            name="agy-proxy-collector",
            daemon=True,
        )
        self._thread.start()
        self._ready.wait(timeout=10.0)
        if self._start_error is not None:
            raise RuntimeError(f"Failed to start proxy collector: {self._start_error}") from self._start_error
        return self.config.host, self.bound_port

    def _run_loop_thread(self) -> None:
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        self._loop = loop
        try:
            loop.run_until_complete(self._start_server())
        except BaseException as exc:
            self._start_error = exc
            self._ready.set()
            loop.close()
            return
        self._ready.set()
        try:
            loop.run_forever()
        finally:
            pending = asyncio.all_tasks(loop)
            for task in pending:
                task.cancel()
            if pending:
                loop.run_until_complete(asyncio.gather(*pending, return_exceptions=True))
            loop.close()

    async def _start_server(self) -> None:
        self._server = await asyncio.start_server(
            self._handle_client,
            host=self.config.host,
            port=self.config.port,
        )
        sockets = self._server.sockets
        if sockets:
            self.bound_port = int(sockets[0].getsockname()[1])

    def stop(self) -> None:
        """Stop the proxy server cleanly."""
        loop = self._loop
        if loop is None or loop.is_closed():
            return

        async def _shutdown() -> None:
            if self._server is not None:
                self._server.close()
                await self._server.wait_closed()

        try:
            fut = asyncio.run_coroutine_threadsafe(_shutdown(), loop)
            fut.result(timeout=5.0)
        except Exception:
            pass
        try:
            loop.call_soon_threadsafe(loop.stop)
        except Exception:
            pass
        if self._thread is not None:
            self._thread.join(timeout=5.0)

    async def _handle_client(
        self,
        client_reader: asyncio.StreamReader,
        client_writer: asyncio.StreamWriter,
    ) -> None:
        peer = client_writer.get_extra_info("peername") or ("127.0.0.1", 0)
        local_ip, local_port = str(peer[0]), int(peer[1])
        first_seen_iso = utc_now_iso()
        started_mono = time.monotonic()

        try:
            raw_head = await asyncio.wait_for(
                client_reader.readuntil(b"\r\n\r\n"),
                timeout=self.config.connect_timeout_sec,
            )
        except Exception:
            await self._safe_close(client_writer)
            return

        head_text = raw_head.decode("iso-8859-1", errors="replace")
        lines = head_text.split("\r\n")
        if not lines or len(lines[0].split()) < 3:
            await self._safe_close(client_writer)
            return

        method, target, version = lines[0].split(" ", 2)
        headers: dict[str, str] = {}
        raw_header_lines: list[tuple[str, str]] = []
        for hline in lines[1:]:
            if ":" in hline:
                k, v = hline.split(":", 1)
                headers[k.strip().lower()] = v.strip()
                raw_header_lines.append((k.strip(), v.strip()))

        proc_info = self.pid_resolver(local_port) if self.pid_resolver else None

        if method.upper() == "CONNECT":
            await self._handle_connect(
                client_reader,
                client_writer,
                target,
                local_ip,
                local_port,
                first_seen_iso,
                started_mono,
                proc_info,
            )
        else:
            await self._handle_http(
                client_reader,
                client_writer,
                method,
                target,
                version,
                headers,
                raw_header_lines,
                local_ip,
                local_port,
                first_seen_iso,
                started_mono,
                proc_info,
            )

    async def _handle_connect(
        self,
        client_reader: asyncio.StreamReader,
        client_writer: asyncio.StreamWriter,
        target: str,
        local_ip: str,
        local_port: int,
        first_seen_iso: str,
        started_mono: float,
        proc_info: ProcessInfo | None,
    ) -> None:
        try:
            host, port = parse_connect_target(target)
            remote_reader, remote_writer = await asyncio.wait_for(
                asyncio.open_connection(host, port),
                timeout=self.config.connect_timeout_sec,
            )
        except Exception:
            try:
                client_writer.write(b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n")
                await client_writer.drain()
            except Exception:
                pass
            await self._safe_close(client_writer)
            return

        remote_peer = remote_writer.get_extra_info("peername") or (host, port)
        remote_ip = str(remote_peer[0])
        remote_host = "" if _is_ip(host) else host

        bytes_sent = 0
        bytes_recv = 0
        try:
            client_writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            await client_writer.drain()

            async def pipe(src: asyncio.StreamReader, dst: asyncio.StreamWriter) -> int:
                total = 0
                try:
                    while True:
                        chunk = await asyncio.wait_for(
                            src.read(16384),
                            timeout=self.config.idle_timeout_sec,
                        )
                        if not chunk:
                            break
                        dst.write(chunk)
                        await dst.drain()
                        total += len(chunk)
                except Exception:
                    pass
                finally:
                    try:
                        if dst.can_write_eof():
                            dst.write_eof()
                    except Exception:
                        pass
                return total

            bytes_sent, bytes_recv = await asyncio.gather(
                pipe(client_reader, remote_writer),
                pipe(remote_reader, client_writer),
            )
        finally:
            await self._safe_close(remote_writer)
            await self._safe_close(client_writer)

        self._emit(
            ConnectionRecord(
                conn_id=new_id("prx_"),
                source="proxy",
                protocol="connect",
                pid=proc_info.pid if proc_info else None,
                process_name=proc_info.name if proc_info else "proxy-client",
                process_role=proc_info.role if proc_info else "agy-core",
                cmdline=proc_info.cmdline if proc_info else "",
                local_ip=local_ip,
                local_port=local_port,
                remote_ip=remote_ip,
                remote_port=port,
                remote_host=remote_host,
                state="CLOSED",
                first_seen=first_seen_iso,
                last_seen=utc_now_iso(),
                duration_sec=round(max(0.0, time.monotonic() - started_mono), 3),
                bytes_sent=bytes_sent,
                bytes_recv=bytes_recv,
                status_code=200,
            )
        )

    async def _handle_http(
        self,
        client_reader: asyncio.StreamReader,
        client_writer: asyncio.StreamWriter,
        method: str,
        target: str,
        version: str,
        headers: dict[str, str],
        raw_header_lines: list[tuple[str, str]],
        local_ip: str,
        local_port: int,
        first_seen_iso: str,
        started_mono: float,
        proc_info: ProcessInfo | None,
    ) -> None:
        try:
            host, port, path = parse_http_target(target, headers)
            remote_reader, remote_writer = await asyncio.wait_for(
                asyncio.open_connection(host, port),
                timeout=self.config.connect_timeout_sec,
            )
        except Exception:
            try:
                client_writer.write(b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n")
                await client_writer.drain()
            except Exception:
                pass
            await self._safe_close(client_writer)
            return

        remote_peer = remote_writer.get_extra_info("peername") or (host, port)
        remote_ip = str(remote_peer[0])
        remote_host = "" if _is_ip(host) else host

        # Reconstruct forwarded request without hop-by-hop Proxy-Connection header
        out_lines = [f"{method} {path} {version}"]
        has_host = False
        for k, v in raw_header_lines:
            kl = k.lower()
            if kl == "proxy-connection":
                continue
            if kl == "host":
                has_host = True
            out_lines.append(f"{k}: {v}")
        if not has_host:
            host_val = f"{host}:{port}" if port != 80 else host
            out_lines.append(f"Host: {host_val}")
        out_lines.append("Connection: close")
        req_head = ("\r\n".join(out_lines) + "\r\n\r\n").encode("iso-8859-1")

        # Read request body if Content-Length specified
        body = b""
        content_length = int(headers.get("content-length", "0") or "0")
        if content_length > 0:
            try:
                body = await asyncio.wait_for(
                    client_reader.readexactly(content_length),
                    timeout=self.config.connect_timeout_sec,
                )
            except Exception:
                body = b""

        bytes_sent = len(req_head) + len(body)
        bytes_recv = 0
        status_code: int | None = None

        try:
            remote_writer.write(req_head + body)
            await remote_writer.drain()

            first_chunk = True
            while True:
                chunk = await asyncio.wait_for(
                    remote_reader.read(16384),
                    timeout=self.config.idle_timeout_sec,
                )
                if not chunk:
                    break
                if first_chunk:
                    first_chunk = False
                    first_line = chunk.split(b"\r\n", 1)[0].decode("iso-8859-1", errors="replace")
                    parts = first_line.split(" ", 2)
                    if len(parts) >= 2 and parts[1].isdigit():
                        status_code = int(parts[1])
                client_writer.write(chunk)
                await client_writer.drain()
                bytes_recv += len(chunk)
        except Exception:
            pass
        finally:
            await self._safe_close(remote_writer)
            await self._safe_close(client_writer)

        self._emit(
            ConnectionRecord(
                conn_id=new_id("prx_"),
                source="proxy",
                protocol="http",
                pid=proc_info.pid if proc_info else None,
                process_name=proc_info.name if proc_info else "proxy-client",
                process_role=proc_info.role if proc_info else "agy-core",
                cmdline=proc_info.cmdline if proc_info else "",
                local_ip=local_ip,
                local_port=local_port,
                remote_ip=remote_ip,
                remote_port=port,
                remote_host=remote_host,
                state="CLOSED",
                first_seen=first_seen_iso,
                last_seen=utc_now_iso(),
                duration_sec=round(max(0.0, time.monotonic() - started_mono), 3),
                bytes_sent=bytes_sent,
                bytes_recv=bytes_recv,
                status_code=status_code,
            )
        )

    def _emit(self, record: ConnectionRecord) -> None:
        if self.on_connection is not None:
            try:
                self.on_connection(record)
            except Exception:
                pass

    @staticmethod
    async def _safe_close(writer: asyncio.StreamWriter) -> None:
        try:
            writer.close()
            await writer.wait_closed()
        except Exception:
            pass
