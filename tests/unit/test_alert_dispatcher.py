"""Unit tests for AlertDispatcher and console, JSONL, syslog, and webhook sinks."""

from __future__ import annotations

from http.server import BaseHTTPRequestHandler, HTTPServer
import io
import json
from pathlib import Path
import threading

from agy_monitor.alerting.dispatcher import (
    AlertDispatcher,
    ConsoleSink,
    JsonlFileSink,
    SyslogSink,
    WebhookSink,
)
from agy_monitor.models import AnomalyAlert, new_id, utc_now_iso


def _sample_alert(title: str = "Test alert") -> AnomalyAlert:
    return AnomalyAlert(
        alert_id=new_id("alrt_"),
        timestamp=utc_now_iso(),
        severity="high",
        rule_id="UNKNOWN_DESTINATION",
        title=title,
        description="Outbound traffic to unknown host",
        destination="bad.example.net",
        remote_ip="203.0.113.55",
        remote_port=443,
        pid=4321,
        process_name="curl",
        process_role="shell-tool",
        source="socket",
        evidence={"test": True},
    )


def test_console_jsonl_and_syslog_sinks(tmp_path: Path) -> None:
    buf = io.StringIO()
    console = ConsoleSink(stream=buf, as_json=True)
    jsonl_path = tmp_path / "alerts.jsonl"
    jsonl = JsonlFileSink(jsonl_path, max_bytes=4096, backup_count=2)
    # Non-existent syslog path degrades cleanly without raising
    syslog = SyslogSink(address=str(tmp_path / "missing_dev_log"))
    assert syslog.active is False

    disp = AlertDispatcher([console, jsonl, syslog])
    disp.dispatch(_sample_alert("First"))
    disp.dispatch(_sample_alert("Second"))
    disp.flush(timeout=3.0)
    disp.stop(timeout=3.0)

    lines = [json.loads(line) for line in buf.getvalue().strip().splitlines()]
    assert len(lines) == 2
    assert lines[0]["event"] == "alert"
    assert lines[0]["title"] == "First"

    file_lines = [json.loads(line) for line in jsonl_path.read_text(encoding="utf-8").strip().splitlines()]
    assert len(file_lines) == 2
    assert file_lines[1]["title"] == "Second"


def test_webhook_sink_delivery_and_rate_limit() -> None:
    received: list[dict[str, object]] = []

    class Receiver(BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *args: object) -> None:
            return

        def do_POST(self) -> None:  # noqa: N802
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length)
            received.append(json.loads(raw.decode("utf-8")))
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"ok")

    server = HTTPServer(("127.0.0.1", 0), Receiver)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    try:
        sink = WebhookSink(
            f"http://127.0.0.1:{port}/hook",
            timeout_sec=2.0,
            retries=1,
            rate_limit_per_min=2,
            headers={"X-Token": "secret"},
        )
        disp = AlertDispatcher([sink])
        disp.dispatch(_sample_alert("A1"))
        disp.dispatch(_sample_alert("A2"))
        disp.dispatch(_sample_alert("A3-rate-limited"))
        disp.flush(timeout=3.0)
        disp.stop(timeout=3.0)

        assert sink.delivered_count == 2
        assert sink.dropped_rate_limit == 1
        assert len(received) == 2
        assert received[0]["service"] == "agy-traffic-monitor"
    finally:
        server.shutdown()
        server.server_close()
