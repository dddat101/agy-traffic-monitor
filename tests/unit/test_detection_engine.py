"""Unit tests for AnomalyEngine cooldown deduplication and baseline flushing."""

from __future__ import annotations

from agy_monitor.config import DetectionConfig, PolicyConfig
from agy_monitor.detection.engine import AnomalyEngine
from tests.conftest import make_connection


def test_engine_deduplicates_within_cooldown_and_re_emits_after() -> None:
    engine = AnomalyEngine(
        PolicyConfig(),
        DetectionConfig(cooldown_sec=30.0),
    )
    rec = make_connection(remote_host="suspicious.example.org", remote_ip="203.0.113.10", remote_port=443)

    a1 = engine.evaluate(rec, is_new=True, bytes_delta=500, now_ts=100.0)
    assert len(a1) == 1
    assert a1[0].rule_id == "UNKNOWN_DESTINATION"

    # Within 30s cooldown -> suppressed
    a2 = engine.evaluate(rec, is_new=True, bytes_delta=500, now_ts=110.0)
    assert a2 == []

    # After 30s cooldown -> emitted again
    a3 = engine.evaluate(rec, is_new=True, bytes_delta=500, now_ts=135.0)
    assert len(a3) == 1
    assert a3[0].rule_id == "UNKNOWN_DESTINATION"

    dirty = engine.pop_dirty_baselines()
    assert len(dirty) == 1
    assert dirty[0].sample_count == 3
    assert engine.pop_dirty_baselines() == []
