"""Unit tests for statistical anomaly detection (burst, EWMA/Z-score spike, beaconing)."""

from __future__ import annotations

from agy_monitor.config import DetectionConfig
from agy_monitor.detection.stats_baseline import StatisticalDetector
from tests.conftest import make_connection


def test_connection_burst_triggers_above_threshold() -> None:
    det = StatisticalDetector(DetectionConfig(burst_window_sec=60.0, burst_max_connections=3))
    t0 = 1000.0
    fired = []
    for i in range(5):
        rec = make_connection(remote_host="api.example.com", bytes_sent=0, bytes_recv=0)
        fired.extend(det.evaluate(rec, is_new=True, bytes_delta=0, now_ts=t0 + i * 0.5))

    burst_alerts = [a for a in fired if a.rule_id == "CONNECTION_BURST"]
    assert len(burst_alerts) == 2  # 4th and 5th connections exceed max=3


def test_traffic_spike_ewma_zscore_after_warmup() -> None:
    cfg = DetectionConfig(
        spike_ewma_alpha=0.25,
        spike_min_samples=5,
        spike_zscore_threshold=3.0,
        spike_min_bytes=100_000,
    )
    det = StatisticalDetector(cfg)
    t0 = 2000.0

    # Warm up baseline with steady ~10 KiB transfers
    for i in range(6):
        rec = make_connection(remote_host="generativelanguage.googleapis.com")
        alerts = det.evaluate(rec, is_new=False, bytes_delta=10_000 + (i % 3) * 200, now_ts=t0 + i)
        assert alerts == []

    # Sudden 2 MiB spike should fire TRAFFIC_SPIKE
    spike_rec = make_connection(remote_host="generativelanguage.googleapis.com")
    alerts = det.evaluate(spike_rec, is_new=False, bytes_delta=2_000_000, now_ts=t0 + 10)
    assert len(alerts) == 1
    assert alerts[0].rule_id == "TRAFFIC_SPIKE"
    assert alerts[0].severity == "high"
    assert alerts[0].evidence["z_score"] >= 3.0


def test_beaconing_detects_periodic_and_ignores_jittery_traffic() -> None:
    cfg = DetectionConfig(
        burst_max_connections=100,
        beaconing_min_samples=5,
        beaconing_min_interval_sec=5.0,
        beaconing_max_interval_sec=300.0,
        beaconing_max_cv=0.15,
    )
    det = StatisticalDetector(cfg)
    t0 = 5000.0

    # Periodic every 30s (+/- 0.5s jitter) -> should trigger on 5th sample
    periodic_alerts = []
    offsets = [0.0, 30.1, 59.9, 90.2, 120.0]
    for off in offsets:
        rec = make_connection(remote_host="beacon.unknown.net", bytes_sent=0, bytes_recv=0)
        periodic_alerts.extend(det.evaluate(rec, is_new=True, bytes_delta=0, now_ts=t0 + off))
    assert any(a.rule_id == "BEACONING_DETECTED" for a in periodic_alerts)

    # Highly irregular intervals -> must NOT trigger beaconing
    jitter_alerts = []
    irregular = [0.0, 6.0, 48.0, 55.0, 190.0]
    for off in irregular:
        rec = make_connection(remote_host="human.interactive.net", bytes_sent=0, bytes_recv=0)
        jitter_alerts.extend(det.evaluate(rec, is_new=True, bytes_delta=0, now_ts=t0 + off))
    assert not any(a.rule_id == "BEACONING_DETECTED" for a in jitter_alerts)
