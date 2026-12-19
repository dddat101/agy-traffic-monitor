"""Unit tests for SQLiteRepository persistence, stats, timeseries, and export."""

from __future__ import annotations

import csv
import io
import json

from agy_monitor.models import AnomalyAlert, BaselineEntry, TrafficSample, new_id, utc_now_iso
from agy_monitor.storage.sqlite_repo import SQLiteRepository
from tests.conftest import make_connection


def test_sqlite_upsert_stats_timeseries_and_export(temp_repo: SQLiteRepository) -> None:
    c1 = make_connection(
        conn_id="c1",
        remote_host="generativelanguage.googleapis.com",
        remote_port=443,
        process_role="agy-core",
        bytes_sent=1000,
        bytes_recv=5000,
    )
    c2 = make_connection(
        conn_id="c2",
        source="proxy",
        protocol="connect",
        remote_host="unknown.example.com",
        remote_ip="203.0.113.5",
        remote_port=8443,
        process_name="curl",
        process_role="shell-tool",
        bytes_sent=500,
        bytes_recv=2500,
    )
    temp_repo.upsert_connection(c1)
    temp_repo.upsert_connection(c2)

    # Upsert c1 with higher byte counters
    c1.bytes_sent = 3000
    c1.bytes_recv = 9000
    c1.state = "CLOSED"
    temp_repo.upsert_connection(c1)

    temp_repo.record_sample(
        TrafficSample(
            timestamp=utc_now_iso(),
            source="socket",
            active_connections=2,
            new_connections=2,
            bytes_sent_delta=3500,
            bytes_recv_delta=11500,
            tracked_pids=2,
            alert_count=1,
        )
    )

    alert = AnomalyAlert(
        alert_id=new_id("alrt_"),
        timestamp=utc_now_iso(),
        severity="high",
        rule_id="UNKNOWN_DESTINATION",
        title="Unknown dest",
        description="Test alert",
        destination="unknown.example.com",
        remote_ip="203.0.113.5",
        remote_port=8443,
        pid=2222,
        process_name="curl",
        process_role="shell-tool",
        source="proxy",
        evidence={"k": "v"},
    )
    temp_repo.insert_alert(alert)

    stats = temp_repo.get_stats(since="1h")
    assert stats["summary"]["total_connections"] == 2
    assert stats["summary"]["unique_destinations"] == 2
    assert stats["summary"]["total_bytes_sent"] == 3500
    assert stats["summary"]["total_bytes_recv"] == 11500
    assert stats["summary"]["total_alerts"] == 1
    assert stats["alerts_by_severity"] == {"high": 1}
    assert stats["alerts_by_rule"] == {"UNKNOWN_DESTINATION": 1}

    ts = temp_repo.get_timeseries(since="1h", bucket_seconds=60)
    assert len(ts) == 1
    assert ts[0]["bytes_sent"] == 3500

    # Export JSON and CSV
    exported_json = json.loads(temp_repo.export_data("connections", "json"))
    assert len(exported_json) == 2

    exported_csv = temp_repo.export_data("alerts", "csv")
    rows = list(csv.DictReader(io.StringIO(exported_csv)))
    assert len(rows) == 1
    assert rows[0]["rule_id"] == "UNKNOWN_DESTINATION"


def test_sqlite_baselines_roundtrip_and_reset(temp_repo: SQLiteRepository) -> None:
    b = BaselineEntry(metric_key="bytes:agy-core:google.com", ewma_mean=4096.5, ewma_var=512.0, sample_count=12)
    temp_repo.save_baseline(b)
    loaded = temp_repo.load_baselines()
    assert len(loaded) == 1
    assert loaded[0].metric_key == b.metric_key
    assert loaded[0].sample_count == 12

    removed = temp_repo.reset_baselines()
    assert removed == 1
    assert temp_repo.load_baselines() == []


def test_sqlite_commit_tick_batch_atomic(temp_repo: SQLiteRepository) -> None:
    c1 = make_connection(conn_id="batch_1", bytes_sent=100, bytes_recv=200)
    c2 = make_connection(conn_id="batch_2", bytes_sent=300, bytes_recv=400)
    alert = AnomalyAlert(
        alert_id=new_id("alrt_"),
        timestamp=utc_now_iso(),
        severity="medium",
        rule_id="UNUSUAL_PORT",
        title="Batch alert",
        description="Test batch",
        destination="example.org",
        remote_ip="203.0.113.10",
        remote_port=8443,
        pid=123,
        process_name="agy",
        process_role="agy-core",
    )
    baseline = BaselineEntry("bytes:agy-core:example.org", 500.0, 25.0, 4)
    sample = TrafficSample(utc_now_iso(), "socket", 2, 2, 400, 600, 1, 1)

    temp_repo.commit_tick_batch(
        connections=[c1, c2],
        alerts=[alert],
        baselines=[baseline],
        sample=sample,
    )

    stats = temp_repo.get_stats(since="1h")
    assert stats["summary"]["total_connections"] == 2
    assert stats["summary"]["total_alerts"] == 1
    assert len(temp_repo.load_baselines()) == 1
