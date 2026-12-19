"""Orchestrated AnomalyEngine combining PolicyMatcher, StatisticalDetector, and cooldown dedup."""

from __future__ import annotations

import threading
import time

from agy_monitor.config import DetectionConfig, PolicyConfig
from agy_monitor.detection.policy import PolicyMatcher
from agy_monitor.detection.stats_baseline import StatisticalDetector
from agy_monitor.models import AnomalyAlert, BaselineEntry, ConnectionRecord


class AnomalyEngine:
    """Thread-safe anomaly detection engine with cooldown deduplication."""

    def __init__(
        self,
        policy_config: PolicyConfig | None = None,
        detection_config: DetectionConfig | None = None,
        *,
        initial_baselines: list[BaselineEntry] | None = None,
    ) -> None:
        self.policy_config = policy_config or PolicyConfig()
        self.detection_config = detection_config or DetectionConfig()
        self.policy = PolicyMatcher(self.policy_config)
        self.stats = StatisticalDetector(
            self.detection_config,
            initial_baselines=initial_baselines,
        )
        self._lock = threading.Lock()
        self._cooldown_map: dict[tuple[str, str, str], float] = {}

    def evaluate(
        self,
        record: ConnectionRecord,
        *,
        is_new: bool = True,
        bytes_delta: int | None = None,
        now_ts: float | None = None,
    ) -> list[AnomalyAlert]:
        """Run policy + statistical rules and suppress duplicate alerts within cooldown."""
        ts = time.time() if now_ts is None else now_ts
        with self._lock:
            candidates: list[AnomalyAlert] = []
            if is_new:
                candidates.extend(self.policy.evaluate(record))
            candidates.extend(
                self.stats.evaluate(
                    record,
                    is_new=is_new,
                    bytes_delta=bytes_delta,
                    now_ts=ts,
                )
            )

            emitted: list[AnomalyAlert] = []
            cooldown = self.detection_config.cooldown_sec
            for alert in candidates:
                dedup_key = (alert.rule_id, alert.destination, alert.process_role)
                last_sent = self._cooldown_map.get(dedup_key)
                if last_sent is not None and cooldown > 0 and (ts - last_sent) < cooldown:
                    continue
                self._cooldown_map[dedup_key] = ts
                emitted.append(alert)
            return emitted

    def pop_dirty_baselines(self) -> list[BaselineEntry]:
        with self._lock:
            return self.stats.pop_dirty_baselines()
