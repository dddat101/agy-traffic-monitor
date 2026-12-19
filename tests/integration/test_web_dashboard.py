"""Integration tests for embedded WebDashboardServer HTML & JSON API."""

from __future__ import annotations

import json
import urllib.error
import urllib.request

import pytest

from agy_monitor.models import AnomalyAlert, ProcessInfo, TrafficSample, new_id, utc_now_iso
from agy_monitor.storage.sqlite_repo import SQLiteRepository
from agy_monitor.ui.web import WebDashboardServer
from tests.conftest import make_connection


def test_web_dashboard_serves_html_and_api_endpoints(temp_repo: SQLiteRepository) -> None:
    temp_repo.upsert_connection(make_connection(conn_id="w1", remote_host="generativelanguage.googleapis.com"))
    temp_repo.record_sample(
        TrafficSample(
            timestamp=utc_now_iso(),
            source="socket",
            active_connections=1,
            new_connections=1,
            bytes_sent_delta=1024,
            bytes_recv_delta=4096,
            tracked_pids=1,
            alert_count=1,
        )
    )
    temp_repo.insert_alert(
        AnomalyAlert(
            alert_id=new_id("alrt_"),
            timestamp=utc_now_iso(),
            severity="medium",
            rule_id="UNUSUAL_PORT",
            title="Unusual port",
            description="Port 8443",
            destination="example.org",
            remote_ip="203.0.113.1",
            remote_port=8443,
            pid=111,
            process_name="agy",
            process_role="agy-core",
        )
    )

    procs = [ProcessInfo(pid=111, ppid=1, name="agy", cmdline="agy chat", role="agy-core", root_pid=111)]
    server = WebDashboardServer(temp_repo, host="127.0.0.1", port=0, process_provider=lambda: procs)
    host, port = server.start_background()
    base = f"http://{host}:{port}"

    try:
        with urllib.request.urlopen(f"{base}/", timeout=3.0) as resp:
            assert resp.status == 200
            html = resp.read().decode("utf-8")
            assert "agy CLI Traffic Monitor" in html
            assert "/api/overview" in html

        def get_json(path: str) -> dict[str, object]:
            with urllib.request.urlopen(f"{base}{path}", timeout=3.0) as resp:
                assert resp.status == 200
                return json.loads(resp.read().decode("utf-8"))

        assert get_json("/api/health")["ok"] is True
        ov = get_json("/api/overview?since=1h")
        assert ov["summary"]["total_connections"] == 1  # type: ignore[index]
        assert get_json("/api/connections?limit=10")["count"] == 1
        assert get_json("/api/alerts?severity=medium")["count"] == 1
        assert len(get_json("/api/timeseries?since=1h")["points"]) >= 1  # type: ignore[arg-type]
        assert get_json("/api/processes")["count"] == 1

        with pytest.raises(urllib.error.HTTPError) as exc_info:
            urllib.request.urlopen(f"{base}/api/does-not-exist", timeout=3.0)
        assert exc_info.value.code == 404
    finally:
        server.stop()
