"""Integration tests for AsyncProxyCollector (plain HTTP & CONNECT tunnel)."""

from __future__ import annotations

from http.server import BaseHTTPRequestHandler, HTTPServer
import socket
import threading
import time

from agy_monitor.collectors.proxy_collector import AsyncProxyCollector
from agy_monitor.config import ProxyConfig
from agy_monitor.models import ConnectionRecord


def test_proxy_http_and_connect_tunnel_end_to_end() -> None:
    # Start a simple local HTTP echo target
    class TargetHandler(BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *args: object) -> None:
            return

        def do_GET(self) -> None:  # noqa: N802
            body = b"hello-from-upstream"
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    target_srv = HTTPServer(("127.0.0.1", 0), TargetHandler)
    target_port = target_srv.server_address[1]
    target_thread = threading.Thread(target=target_srv.serve_forever, daemon=True)
    target_thread.start()

    # Also start a raw TCP echo server for CONNECT tunnel verification
    echo_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    echo_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    echo_sock.bind(("127.0.0.1", 0))
    echo_port = echo_sock.getsockname()[1]
    echo_sock.listen(5)

    def _echo_loop() -> None:
        try:
            conn, _ = echo_sock.accept()
            with conn:
                data = conn.recv(4096)
                if data:
                    conn.sendall(b"ECHO:" + data)
        except OSError:
            pass

    echo_thread = threading.Thread(target=_echo_loop, daemon=True)
    echo_thread.start()

    captured: list[ConnectionRecord] = []
    done_ev = threading.Event()

    def _on_conn(rec: ConnectionRecord) -> None:
        captured.append(rec)
        if len(captured) >= 2:
            done_ev.set()

    proxy = AsyncProxyCollector(
        ProxyConfig(host="127.0.0.1", port=0, connect_timeout_sec=5.0, idle_timeout_sec=5.0),
        on_connection=_on_conn,
    )
    host, proxy_port = proxy.start_background()

    try:
        # 1. Plain HTTP through proxy
        with socket.create_connection((host, proxy_port), timeout=5.0) as s:
            req = (
                f"GET http://localhost:{target_port}/ping HTTP/1.1\r\n"
                f"Host: localhost:{target_port}\r\n"
                "Connection: close\r\n\r\n"
            ).encode("ascii")
            s.sendall(req)
            resp = b""
            while chunk := s.recv(4096):
                resp += chunk
        assert b"200 OK" in resp
        assert b"hello-from-upstream" in resp

        # 2. CONNECT tunnel through proxy
        with socket.create_connection((host, proxy_port), timeout=5.0) as s:
            s.sendall(f"CONNECT localhost:{echo_port} HTTP/1.1\r\nHost: localhost:{echo_port}\r\n\r\n".encode())
            head = s.recv(4096)
            assert b"200 Connection Established" in head
            s.sendall(b"secret-tunnel-payload")
            s.shutdown(socket.SHUT_WR)
            echoed = s.recv(4096)
            assert echoed == b"ECHO:secret-tunnel-payload"

        done_ev.wait(timeout=5.0)
        # Allow tiny grace for callback
        deadline = time.monotonic() + 2.0
        while len(captured) < 2 and time.monotonic() < deadline:
            time.sleep(0.05)

        assert len(captured) == 2
        by_proto = {r.protocol: r for r in captured}
        assert "http" in by_proto and "connect" in by_proto
        assert by_proto["http"].remote_host == "localhost"
        assert by_proto["http"].remote_port == target_port
        assert by_proto["http"].status_code == 200
        assert by_proto["http"].bytes_recv > 0

        assert by_proto["connect"].remote_host == "localhost"
        assert by_proto["connect"].remote_port == echo_port
        assert by_proto["connect"].bytes_sent == len(b"secret-tunnel-payload")
        assert by_proto["connect"].bytes_recv == len(b"ECHO:secret-tunnel-payload")
    finally:
        proxy.stop()
        target_srv.shutdown()
        target_srv.server_close()
        echo_sock.close()
