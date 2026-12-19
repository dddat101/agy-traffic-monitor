"""Statistical anomaly detectors: connection burst, EWMA/Z-score byte spike, and beaconing."""

from __future__ import annotations

from collections import deque
import math
import time

from agy_monitor.config import DetectionConfig
from agy_monitor.models import AnomalyAlert, BaselineEntry, ConnectionRecord, new_id, utc_now_iso


class StatisticalDetector:
    """Tracks sliding windows and EWMA baselines to detect volume & timing anomalies."""

    def __init__(
        self,
        config: DetectionConfig | None = None,
        *,
        initial_baselines: list[BaselineEntry] | None = None,
    ) -> None:
        self.config = config or DetectionConfig()
        # (destination, role) -> deque of timestamps for burst detection
        self._burst_windows: dict[tuple[str, str], deque[float]] = {}
        # (destination, role) -> deque of timestamps for beaconing inter-arrival analysis
        self._beacon_windows: dict[tuple[str, str], deque[float]] = {}
        # metric_key -> BaselineEntry (EWMA mean & variance for byte volumes)
        self._baselines: dict[str, BaselineEntry] = {
            b.metric_key: b for b in (initial_baselines or [])
        }
        self._dirty_baselines: set[str] = set()

    def evaluate(
        self,
        record: ConnectionRecord,
        *,
        is_new: bool = True,
        bytes_delta: int | None = None,
        now_ts: float | None = None,
    ) -> list[AnomalyAlert]:
        """Evaluate burst, traffic spike, and beaconing rules on a connection observation."""
        alerts: list[AnomalyAlert] = []
        ts = time.time() if now_ts is None else now_ts
        now_iso: str | None = None

        def _ts() -> str:
            nonlocal now_iso
            if now_iso is None:
                now_iso = utc_now_iso()
            return now_iso

        dest = record.destination
        key = (dest, record.process_role)

        # 1. Connection burst detection (only counted on new connections)
        if is_new:
            bwin = self._burst_windows.get(key)
            if bwin is None:
                bwin = deque()
                self._burst_windows[key] = bwin
            bwin.append(ts)
            cutoff = ts - self.config.burst_window_sec
            while bwin and bwin[0] < cutoff:
                bwin.popleft()
            count_in_win = len(bwin)
            if count_in_win > self.config.burst_max_connections:
                severity = "high" if count_in_win >= self.config.burst_max_connections * 2 else "medium"
                alerts.append(
                    AnomalyAlert(
                        alert_id=new_id("alrt_"),
                        timestamp=_ts(),
                        severity=severity,
                        rule_id="CONNECTION_BURST",
                        title=f"Connection burst to {dest} ({count_in_win} in {int(self.config.burst_window_sec)}s)",
                        description=(
                            f"Observed {count_in_win} new connections from {record.process_role} "
                            f"to {dest} within {self.config.burst_window_sec:.0f}s "
                            f"(limit: {self.config.burst_max_connections})."
                        ),
                        destination=dest,
                        remote_ip=record.remote_ip,
                        remote_port=record.remote_port,
                        pid=record.pid,
                        process_name=record.process_name,
                        process_role=record.process_role,
                        source=record.source,
                        evidence={
                            "count_in_window": count_in_win,
                            "window_sec": self.config.burst_window_sec,
                            "threshold": self.config.burst_max_connections,
                        },
                    )
                )

            # 2. Periodic beaconing detection (low coefficient of variation of inter-arrival intervals)
            beacon_alert = self._check_beaconing(record, key, ts, _ts)
            if beacon_alert is not None:
                alerts.append(beacon_alert)

        # 3. Traffic byte-volume spike detection via EWMA + Z-score
        observed_bytes = record.total_bytes if bytes_delta is None else bytes_delta
        if observed_bytes > 0:
            spike_alert = self._check_traffic_spike(record, observed_bytes, _ts())
            if spike_alert is not None:
                alerts.append(spike_alert)

        return alerts

    def _check_beaconing(
        self,
        record: ConnectionRecord,
        key: tuple[str, str],
        ts: float,
        get_now_iso: object,
    ) -> AnomalyAlert | None:
        min_samples = self.config.beaconing_min_samples
        win = self._beacon_windows.get(key)
        if win is None:
            win = deque(maxlen=max(min_samples * 3, 24))
            self._beacon_windows[key] = win
        win.append(ts)

        if len(win) < min_samples:
            return None

        # Pure float math avoids statistics.pstdev Fraction coercion overhead (~15x faster)
        start = len(win) - min_samples
        n_iv = min_samples - 1
        sum_iv = 0.0
        intervals: list[float] = []
        prev = win[start]
        for idx in range(start + 1, len(win)):
            cur = win[idx]
            iv = cur - prev
            if iv <= 0.0:
                return None
            intervals.append(iv)
            sum_iv += iv
            prev = cur

        mean_iv = sum_iv / n_iv
        if not (self.config.beaconing_min_interval_sec <= mean_iv <= self.config.beaconing_max_interval_sec):
            return None

        var_iv = sum((iv - mean_iv) * (iv - mean_iv) for iv in intervals) / n_iv
        stdev_iv = math.sqrt(var_iv) if var_iv > 0.0 else 0.0
        cv = stdev_iv / mean_iv if mean_iv > 0.0 else 1.0

        if cv <= self.config.beaconing_max_cv:
            now_iso = get_now_iso() if callable(get_now_iso) else utc_now_iso()
            return AnomalyAlert(
                alert_id=new_id("alrt_"),
                timestamp=str(now_iso),
                severity="high",
                rule_id="BEACONING_DETECTED",
                title=f"Periodic beaconing pattern to {record.destination} (~{mean_iv:.1f}s)",
                description=(
                    f"Detected {min_samples} highly regular connections from '{record.process_name}' "
                    f"({record.process_role}) to {record.destination} with mean interval "
                    f"{mean_iv:.2f}s and CV={cv:.3f} (threshold <= {self.config.beaconing_max_cv})."
                ),
                destination=record.destination,
                remote_ip=record.remote_ip,
                remote_port=record.remote_port,
                pid=record.pid,
                process_name=record.process_name,
                process_role=record.process_role,
                source=record.source,
                evidence={
                    "sample_count": min_samples,
                    "mean_interval_sec": round(mean_iv, 3),
                    "stdev_interval_sec": round(stdev_iv, 3),
                    "cv": round(cv, 4),
                    "max_cv": self.config.beaconing_max_cv,
                },
            )
        return None

    def _check_traffic_spike(
        self,
        record: ConnectionRecord,
        observed_bytes: int,
        now_iso: str,
    ) -> AnomalyAlert | None:
        metric_key = f"bytes:{record.process_role}:{record.destination}"
        entry = self._baselines.get(metric_key)
        alert: AnomalyAlert | None = None

        if entry is None:
            self._baselines[metric_key] = BaselineEntry(
                metric_key=metric_key,
                ewma_mean=float(observed_bytes),
                ewma_var=0.0,
                sample_count=1,
                updated_at=now_iso,
            )
            self._dirty_baselines.add(metric_key)
            return None

        # Evaluate spike against existing baseline before updating
        if (
            entry.sample_count >= self.config.spike_min_samples
            and observed_bytes >= self.config.spike_min_bytes
        ):
            std = math.sqrt(max(entry.ewma_var, 0.0))
            # Use floor std of 10% of mean (or 1 byte) to handle near-constant baselines cleanly
            effective_std = max(std, entry.ewma_mean * 0.1, 1.0)
            z_score = (observed_bytes - entry.ewma_mean) / effective_std
            if z_score >= self.config.spike_zscore_threshold:
                alert = AnomalyAlert(
                    alert_id=new_id("alrt_"),
                    timestamp=now_iso,
                    severity="high",
                    rule_id="TRAFFIC_SPIKE",
                    title=f"Traffic volume spike to {record.destination} ({observed_bytes:,} bytes)",
                    description=(
                        f"Observed {observed_bytes:,} bytes for {record.process_role} -> "
                        f"{record.destination} (baseline mean={entry.ewma_mean:,.1f} B, "
                        f"z-score={z_score:.2f} >= {self.config.spike_zscore_threshold})."
                    ),
                    destination=record.destination,
                    remote_ip=record.remote_ip,
                    remote_port=record.remote_port,
                    pid=record.pid,
                    process_name=record.process_name,
                    process_role=record.process_role,
                    source=record.source,
                    evidence={
                        "observed_bytes": observed_bytes,
                        "baseline_mean": round(entry.ewma_mean, 2),
                        "baseline_std": round(std, 2),
                        "z_score": round(z_score, 3),
                        "sample_count": entry.sample_count,
                    },
                )

        # Update EWMA mean and variance (damp extreme outliers when already alerted)
        alpha = self.config.spike_ewma_alpha
        value_for_update = (
            float(observed_bytes)
            if alert is None
            else entry.ewma_mean + 2.0 * math.sqrt(max(entry.ewma_var, 1.0))
        )
        diff = value_for_update - entry.ewma_mean
        entry.ewma_mean = entry.ewma_mean + alpha * diff
        entry.ewma_var = (1.0 - alpha) * (entry.ewma_var + alpha * diff * diff)
        entry.sample_count += 1
        entry.updated_at = now_iso
        self._dirty_baselines.add(metric_key)

        return alert

    def pop_dirty_baselines(self) -> list[BaselineEntry]:
        """Return and clear baselines updated since last flush."""
        dirty = [self._baselines[k] for k in list(self._dirty_baselines) if k in self._baselines]
        self._dirty_baselines.clear()
        return dirty

    def get_baselines(self) -> list[BaselineEntry]:
        return list(self._baselines.values())
