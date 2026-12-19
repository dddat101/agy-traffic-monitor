"""SQLite WAL repository for connections, samples, alerts, and baselines."""

from __future__ import annotations

import csv
from datetime import datetime, timedelta, timezone
import io
import json
from pathlib import Path
import re
import sqlite3
import threading
from typing import Any

from agy_monitor.models import (
    AnomalyAlert,
    BaselineEntry,
    ConnectionRecord,
    TrafficSample,
    utc_now,
)

_DURATION_RE = re.compile(r"^(\d+(?:\.\d+)?)([smhd])$", re.IGNORECASE)


def parse_time_filter(value: str | None) -> str | None:
    """Parse relative duration ('30m', '2h', '7d') or ISO-8601 timestamp into UTC ISO string."""
    if not value:
        return None
    text = value.strip()
    match = _DURATION_RE.match(text)
    if match:
        amount = float(match.group(1))
        unit = match.group(2).lower()
        mult = {"s": 1, "m": 60, "h": 3600, "d": 86400}[unit]
        dt = utc_now() - timedelta(seconds=amount * mult)
        return dt.isoformat(timespec="seconds")
    # Validate ISO timestamp
    dt = datetime.fromisoformat(text.replace("Z", "+00:00"))
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).isoformat(timespec="seconds")


SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS connections (
    conn_id TEXT PRIMARY KEY,
    source TEXT NOT NULL,
    protocol TEXT NOT NULL,
    pid INTEGER,
    process_name TEXT NOT NULL,
    process_role TEXT NOT NULL,
    cmdline TEXT NOT NULL,
    local_ip TEXT NOT NULL,
    local_port INTEGER NOT NULL,
    remote_ip TEXT NOT NULL,
    remote_port INTEGER NOT NULL,
    remote_host TEXT NOT NULL,
    state TEXT NOT NULL,
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    duration_sec REAL NOT NULL,
    bytes_sent INTEGER NOT NULL,
    bytes_recv INTEGER NOT NULL,
    status_code INTEGER
);

CREATE INDEX IF NOT EXISTS idx_connections_first_seen ON connections(first_seen);
CREATE INDEX IF NOT EXISTS idx_connections_last_seen ON connections(last_seen);
CREATE INDEX IF NOT EXISTS idx_connections_remote_host ON connections(remote_host);
CREATE INDEX IF NOT EXISTS idx_connections_remote_ip ON connections(remote_ip);
CREATE INDEX IF NOT EXISTS idx_connections_role ON connections(process_role);
CREATE INDEX IF NOT EXISTS idx_connections_source ON connections(source);

CREATE TABLE IF NOT EXISTS traffic_samples (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,
    source TEXT NOT NULL,
    active_connections INTEGER NOT NULL,
    new_connections INTEGER NOT NULL,
    bytes_sent_delta INTEGER NOT NULL,
    bytes_recv_delta INTEGER NOT NULL,
    tracked_pids INTEGER NOT NULL,
    alert_count INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_samples_timestamp ON traffic_samples(timestamp);

CREATE TABLE IF NOT EXISTS alerts (
    alert_id TEXT PRIMARY KEY,
    timestamp TEXT NOT NULL,
    severity TEXT NOT NULL,
    rule_id TEXT NOT NULL,
    title TEXT NOT NULL,
    description TEXT NOT NULL,
    destination TEXT NOT NULL,
    remote_ip TEXT NOT NULL,
    remote_port INTEGER NOT NULL,
    pid INTEGER,
    process_name TEXT NOT NULL,
    process_role TEXT NOT NULL,
    source TEXT NOT NULL,
    evidence_json TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_alerts_timestamp ON alerts(timestamp);
CREATE INDEX IF NOT EXISTS idx_alerts_severity ON alerts(severity);
CREATE INDEX IF NOT EXISTS idx_alerts_rule_id ON alerts(rule_id);
CREATE INDEX IF NOT EXISTS idx_alerts_destination ON alerts(destination);

CREATE TABLE IF NOT EXISTS baselines (
    metric_key TEXT PRIMARY KEY,
    ewma_mean REAL NOT NULL,
    ewma_var REAL NOT NULL,
    sample_count INTEGER NOT NULL,
    updated_at TEXT NOT NULL
);
"""


class SQLiteRepository:
    """Thread-safe SQLite WAL repository."""

    def __init__(self, db_path: str | Path) -> None:
        self.db_path = Path(db_path)
        if str(self.db_path) != ":memory:":
            self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(
            str(self.db_path),
            check_same_thread=False,
            timeout=15.0,
        )
        self._conn.row_factory = sqlite3.Row
        with self._lock:
            self._conn.execute("PRAGMA journal_mode=WAL;")
            self._conn.execute("PRAGMA synchronous=NORMAL;")
            self._conn.execute("PRAGMA temp_store=MEMORY;")
            self._conn.execute("PRAGMA cache_size=-8000;")
            self._conn.execute("PRAGMA foreign_keys=ON;")
            self._conn.executescript(SCHEMA_SQL)
            self._conn.commit()

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def __enter__(self) -> SQLiteRepository:
        return self

    def __exit__(self, *args: object) -> None:
        self.close()

    # ------------------------------------------------------------------ Writes

    _UPSERT_CONN_SQL = """
        INSERT INTO connections (
            conn_id, source, protocol, pid, process_name, process_role, cmdline,
            local_ip, local_port, remote_ip, remote_port, remote_host, state,
            first_seen, last_seen, duration_sec, bytes_sent, bytes_recv, status_code
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(conn_id) DO UPDATE SET
            remote_host = CASE WHEN excluded.remote_host != '' THEN excluded.remote_host ELSE connections.remote_host END,
            state = excluded.state,
            last_seen = excluded.last_seen,
            duration_sec = MAX(connections.duration_sec, excluded.duration_sec),
            bytes_sent = MAX(connections.bytes_sent, excluded.bytes_sent),
            bytes_recv = MAX(connections.bytes_recv, excluded.bytes_recv),
            status_code = COALESCE(excluded.status_code, connections.status_code)
    """

    _INSERT_SAMPLE_SQL = """
        INSERT INTO traffic_samples (
            timestamp, source, active_connections, new_connections,
            bytes_sent_delta, bytes_recv_delta, tracked_pids, alert_count
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
    """

    _INSERT_ALERT_SQL = """
        INSERT OR REPLACE INTO alerts (
            alert_id, timestamp, severity, rule_id, title, description,
            destination, remote_ip, remote_port, pid, process_name,
            process_role, source, evidence_json
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    """

    _UPSERT_BASELINE_SQL = """
        INSERT INTO baselines (metric_key, ewma_mean, ewma_var, sample_count, updated_at)
        VALUES (?, ?, ?, ?, ?)
        ON CONFLICT(metric_key) DO UPDATE SET
            ewma_mean = excluded.ewma_mean,
            ewma_var = excluded.ewma_var,
            sample_count = excluded.sample_count,
            updated_at = excluded.updated_at
    """

    @staticmethod
    def _conn_row(record: ConnectionRecord) -> tuple[Any, ...]:
        return (
            record.conn_id,
            record.source,
            record.protocol,
            record.pid,
            record.process_name,
            record.process_role,
            record.cmdline,
            record.local_ip,
            record.local_port,
            record.remote_ip,
            record.remote_port,
            record.remote_host,
            record.state,
            record.first_seen,
            record.last_seen,
            record.duration_sec,
            record.bytes_sent,
            record.bytes_recv,
            record.status_code,
        )

    @staticmethod
    def _alert_row(alert: AnomalyAlert) -> tuple[Any, ...]:
        return (
            alert.alert_id,
            alert.timestamp,
            alert.severity,
            alert.rule_id,
            alert.title,
            alert.description,
            alert.destination,
            alert.remote_ip,
            alert.remote_port,
            alert.pid,
            alert.process_name,
            alert.process_role,
            alert.source,
            json.dumps(alert.evidence, sort_keys=True),
        )

    def upsert_connection(self, record: ConnectionRecord) -> None:
        with self._lock:
            self._conn.execute(self._UPSERT_CONN_SQL, self._conn_row(record))
            self._conn.commit()

    def upsert_connections_many(self, records: list[ConnectionRecord]) -> None:
        if not records:
            return
        with self._lock:
            self._conn.executemany(self._UPSERT_CONN_SQL, [self._conn_row(r) for r in records])
            self._conn.commit()

    def commit_tick_batch(
        self,
        *,
        connections: list[ConnectionRecord] | None = None,
        alerts: list[AnomalyAlert] | None = None,
        baselines: list[BaselineEntry] | None = None,
        sample: TrafficSample | None = None,
    ) -> None:
        """Atomically persist all records for a single polling tick in one SQLite commit."""
        with self._lock:
            if connections:
                self._conn.executemany(self._UPSERT_CONN_SQL, [self._conn_row(r) for r in connections])
            if alerts:
                self._conn.executemany(self._INSERT_ALERT_SQL, [self._alert_row(a) for a in alerts])
            if baselines:
                self._conn.executemany(
                    self._UPSERT_BASELINE_SQL,
                    [
                        (b.metric_key, b.ewma_mean, b.ewma_var, b.sample_count, b.updated_at)
                        for b in baselines
                    ],
                )
            if sample is not None:
                self._conn.execute(
                    self._INSERT_SAMPLE_SQL,
                    (
                        sample.timestamp,
                        sample.source,
                        sample.active_connections,
                        sample.new_connections,
                        sample.bytes_sent_delta,
                        sample.bytes_recv_delta,
                        sample.tracked_pids,
                        sample.alert_count,
                    ),
                )
            self._conn.commit()

    def record_sample(self, sample: TrafficSample) -> None:
        with self._lock:
            self._conn.execute(
                self._INSERT_SAMPLE_SQL,
                (
                    sample.timestamp,
                    sample.source,
                    sample.active_connections,
                    sample.new_connections,
                    sample.bytes_sent_delta,
                    sample.bytes_recv_delta,
                    sample.tracked_pids,
                    sample.alert_count,
                ),
            )
            self._conn.commit()

    def insert_alert(self, alert: AnomalyAlert) -> None:
        with self._lock:
            self._conn.execute(self._INSERT_ALERT_SQL, self._alert_row(alert))
            self._conn.commit()

    def save_baseline(self, entry: BaselineEntry) -> None:
        with self._lock:
            self._conn.execute(
                self._UPSERT_BASELINE_SQL,
                (
                    entry.metric_key,
                    entry.ewma_mean,
                    entry.ewma_var,
                    entry.sample_count,
                    entry.updated_at,
                ),
            )
            self._conn.commit()

    def load_baselines(self) -> list[BaselineEntry]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT metric_key, ewma_mean, ewma_var, sample_count, updated_at "
                "FROM baselines ORDER BY metric_key ASC"
            ).fetchall()
        return [
            BaselineEntry(
                metric_key=row["metric_key"],
                ewma_mean=float(row["ewma_mean"]),
                ewma_var=float(row["ewma_var"]),
                sample_count=int(row["sample_count"]),
                updated_at=row["updated_at"],
            )
            for row in rows
        ]

    def reset_baselines(self) -> int:
        with self._lock:
            cur = self._conn.execute("DELETE FROM baselines")
            self._conn.commit()
            return cur.rowcount

    def prune_older_than(self, retention_days: int) -> dict[str, int]:
        cutoff = (utc_now() - timedelta(days=retention_days)).isoformat(timespec="seconds")
        with self._lock:
            c1 = self._conn.execute("DELETE FROM connections WHERE last_seen < ?", (cutoff,)).rowcount
            c2 = self._conn.execute("DELETE FROM traffic_samples WHERE timestamp < ?", (cutoff,)).rowcount
            c3 = self._conn.execute("DELETE FROM alerts WHERE timestamp < ?", (cutoff,)).rowcount
            self._conn.commit()
        return {"connections": c1, "traffic_samples": c2, "alerts": c3}

    # ------------------------------------------------------------------ Queries

    def list_connections(
        self,
        *,
        since: str | None = None,
        until: str | None = None,
        role: str | None = None,
        source: str | None = None,
        destination: str | None = None,
        limit: int = 100,
    ) -> list[dict[str, Any]]:
        where: list[str] = []
        params: list[Any] = []
        if since_iso := parse_time_filter(since):
            where.append("last_seen >= ?")
            params.append(since_iso)
        if until_iso := parse_time_filter(until):
            where.append("first_seen <= ?")
            params.append(until_iso)
        if role:
            where.append("process_role = ?")
            params.append(role)
        if source:
            where.append("source = ?")
            params.append(source)
        if destination:
            where.append("(remote_host LIKE ? OR remote_ip LIKE ?)")
            like = f"%{destination}%"
            params.extend([like, like])

        sql = "SELECT * FROM connections"
        if where:
            sql += " WHERE " + " AND ".join(where)
        sql += " ORDER BY last_seen DESC LIMIT ?"
        params.append(limit)

        with self._lock:
            rows = self._conn.execute(sql, params).fetchall()
        results: list[dict[str, Any]] = []
        for row in rows:
            item = dict(row)
            item["destination"] = item["remote_host"] or item["remote_ip"]
            item["total_bytes"] = int(item["bytes_sent"]) + int(item["bytes_recv"])
            results.append(item)
        return results

    def list_alerts(
        self,
        *,
        since: str | None = None,
        until: str | None = None,
        severity: str | None = None,
        rule_id: str | None = None,
        limit: int = 100,
    ) -> list[dict[str, Any]]:
        where: list[str] = []
        params: list[Any] = []
        if since_iso := parse_time_filter(since):
            where.append("timestamp >= ?")
            params.append(since_iso)
        if until_iso := parse_time_filter(until):
            where.append("timestamp <= ?")
            params.append(until_iso)
        if severity:
            where.append("severity = ?")
            params.append(severity.lower())
        if rule_id:
            where.append("rule_id = ?")
            params.append(rule_id.upper())

        sql = "SELECT * FROM alerts"
        if where:
            sql += " WHERE " + " AND ".join(where)
        sql += " ORDER BY timestamp DESC LIMIT ?"
        params.append(limit)

        with self._lock:
            rows = self._conn.execute(sql, params).fetchall()
        results: list[dict[str, Any]] = []
        for row in rows:
            item = dict(row)
            raw_ev = item.pop("evidence_json", "{}")
            try:
                item["evidence"] = json.loads(raw_ev)
            except json.JSONDecodeError:
                item["evidence"] = {}
            results.append(item)
        return results

    def get_stats(
        self,
        *,
        since: str | None = None,
        until: str | None = None,
        role: str | None = None,
        source: str | None = None,
        top_n: int = 10,
    ) -> dict[str, Any]:
        conn_where: list[str] = []
        conn_params: list[Any] = []
        since_iso = parse_time_filter(since)
        until_iso = parse_time_filter(until)

        if since_iso:
            conn_where.append("last_seen >= ?")
            conn_params.append(since_iso)
        if until_iso:
            conn_where.append("first_seen <= ?")
            conn_params.append(until_iso)
        if role:
            conn_where.append("process_role = ?")
            conn_params.append(role)
        if source:
            conn_where.append("source = ?")
            conn_params.append(source)

        cw_sql = (" WHERE " + " AND ".join(conn_where)) if conn_where else ""

        alert_where: list[str] = []
        alert_params: list[Any] = []
        if since_iso:
            alert_where.append("timestamp >= ?")
            alert_params.append(since_iso)
        if until_iso:
            alert_where.append("timestamp <= ?")
            alert_params.append(until_iso)
        if role:
            alert_where.append("process_role = ?")
            alert_params.append(role)
        if source:
            alert_where.append("source = ?")
            alert_params.append(source)

        aw_sql = (" WHERE " + " AND ".join(alert_where)) if alert_where else ""

        with self._lock:
            totals = self._conn.execute(
                f"""
                SELECT
                    COUNT(*) AS total_connections,
                    COUNT(DISTINCT CASE WHEN remote_host != '' THEN remote_host ELSE remote_ip END) AS unique_destinations,
                    COALESCE(SUM(bytes_sent), 0) AS total_bytes_sent,
                    COALESCE(SUM(bytes_recv), 0) AS total_bytes_recv
                FROM connections{cw_sql}
                """,
                conn_params,
            ).fetchone()

            top_destinations = [
                dict(r)
                for r in self._conn.execute(
                    f"""
                    SELECT
                        CASE WHEN remote_host != '' THEN remote_host ELSE remote_ip END AS destination,
                        COUNT(*) AS connections,
                        COALESCE(SUM(bytes_sent), 0) AS bytes_sent,
                        COALESCE(SUM(bytes_recv), 0) AS bytes_recv,
                        COALESCE(SUM(bytes_sent + bytes_recv), 0) AS total_bytes
                    FROM connections{cw_sql}
                    GROUP BY destination
                    ORDER BY connections DESC, total_bytes DESC
                    LIMIT ?
                    """,
                    [*conn_params, top_n],
                ).fetchall()
            ]

            top_ports = [
                dict(r)
                for r in self._conn.execute(
                    f"""
                    SELECT remote_port AS port, COUNT(*) AS connections,
                           COALESCE(SUM(bytes_sent + bytes_recv), 0) AS total_bytes
                    FROM connections{cw_sql}
                    GROUP BY remote_port
                    ORDER BY connections DESC
                    LIMIT ?
                    """,
                    [*conn_params, top_n],
                ).fetchall()
            ]

            by_role = [
                dict(r)
                for r in self._conn.execute(
                    f"""
                    SELECT process_role AS role, COUNT(*) AS connections,
                           COALESCE(SUM(bytes_sent), 0) AS bytes_sent,
                           COALESCE(SUM(bytes_recv), 0) AS bytes_recv,
                           COUNT(DISTINCT pid) AS distinct_pids
                    FROM connections{cw_sql}
                    GROUP BY process_role
                    ORDER BY connections DESC
                    """,
                    conn_params,
                ).fetchall()
            ]

            by_source = [
                dict(r)
                for r in self._conn.execute(
                    f"""
                    SELECT source, COUNT(*) AS connections,
                           COALESCE(SUM(bytes_sent + bytes_recv), 0) AS total_bytes
                    FROM connections{cw_sql}
                    GROUP BY source
                    ORDER BY connections DESC
                    """,
                    conn_params,
                ).fetchall()
            ]

            alerts_by_severity = {
                row["severity"]: int(row["cnt"])
                for row in self._conn.execute(
                    f"SELECT severity, COUNT(*) AS cnt FROM alerts{aw_sql} GROUP BY severity",
                    alert_params,
                ).fetchall()
            }

            alerts_by_rule = {
                row["rule_id"]: int(row["cnt"])
                for row in self._conn.execute(
                    f"SELECT rule_id, COUNT(*) AS cnt FROM alerts{aw_sql} GROUP BY rule_id ORDER BY cnt DESC",
                    alert_params,
                ).fetchall()
            }

        total_alerts = sum(alerts_by_severity.values())
        return {
            "window": {"since": since_iso, "until": until_iso},
            "filters": {"role": role, "source": source},
            "summary": {
                "total_connections": int(totals["total_connections"]),
                "unique_destinations": int(totals["unique_destinations"]),
                "total_bytes_sent": int(totals["total_bytes_sent"]),
                "total_bytes_recv": int(totals["total_bytes_recv"]),
                "total_bytes": int(totals["total_bytes_sent"]) + int(totals["total_bytes_recv"]),
                "total_alerts": total_alerts,
            },
            "top_destinations": top_destinations,
            "top_ports": top_ports,
            "by_role": by_role,
            "by_source": by_source,
            "alerts_by_severity": alerts_by_severity,
            "alerts_by_rule": alerts_by_rule,
        }

    def get_timeseries(
        self,
        *,
        since: str | None = "1h",
        until: str | None = None,
        bucket_seconds: int = 60,
    ) -> list[dict[str, Any]]:
        since_iso = parse_time_filter(since)
        until_iso = parse_time_filter(until)
        where: list[str] = []
        params: list[Any] = []
        if since_iso:
            where.append("timestamp >= ?")
            params.append(since_iso)
        if until_iso:
            where.append("timestamp <= ?")
            params.append(until_iso)

        sql = "SELECT * FROM traffic_samples"
        if where:
            sql += " WHERE " + " AND ".join(where)
        sql += " ORDER BY timestamp ASC"

        with self._lock:
            rows = self._conn.execute(sql, params).fetchall()

        buckets: dict[int, dict[str, Any]] = {}
        for row in rows:
            ts_str = row["timestamp"]
            try:
                dt = datetime.fromisoformat(ts_str.replace("Z", "+00:00"))
            except ValueError:
                continue
            epoch = int(dt.timestamp())
            bucket_epoch = (epoch // bucket_seconds) * bucket_seconds
            b = buckets.get(bucket_epoch)
            if b is None:
                bucket_ts = datetime.fromtimestamp(bucket_epoch, tz=timezone.utc).isoformat(timespec="seconds")
                b = {
                    "timestamp": bucket_ts,
                    "active_connections": 0,
                    "new_connections": 0,
                    "bytes_sent": 0,
                    "bytes_recv": 0,
                    "alerts": 0,
                    "tracked_pids": 0,
                }
                buckets[bucket_epoch] = b
            b["active_connections"] = max(b["active_connections"], int(row["active_connections"]))
            b["new_connections"] += int(row["new_connections"])
            b["bytes_sent"] += int(row["bytes_sent_delta"])
            b["bytes_recv"] += int(row["bytes_recv_delta"])
            b["alerts"] += int(row["alert_count"])
            b["tracked_pids"] = max(b["tracked_pids"], int(row["tracked_pids"]))

        return [buckets[k] for k in sorted(buckets.keys())]

    def export_data(
        self,
        kind: str,
        fmt: str,
        *,
        since: str | None = None,
        until: str | None = None,
        limit: int = 100_000,
    ) -> str:
        """Export connections, alerts, or stats as JSON or CSV string."""
        kind_l = kind.lower()
        fmt_l = fmt.lower()
        if kind_l not in ("connections", "alerts", "stats"):
            raise ValueError(f"Unsupported export kind: {kind!r}")
        if fmt_l not in ("json", "csv"):
            raise ValueError(f"Unsupported export format: {fmt!r}")

        if kind_l == "connections":
            rows = self.list_connections(since=since, until=until, limit=limit)
            if fmt_l == "json":
                return json.dumps(rows, indent=2)
            return _rows_to_csv(
                rows,
                fieldnames=[
                    "conn_id", "source", "protocol", "pid", "process_name", "process_role",
                    "local_ip", "local_port", "remote_ip", "remote_port", "remote_host",
                    "destination", "state", "first_seen", "last_seen", "duration_sec",
                    "bytes_sent", "bytes_recv", "total_bytes", "status_code", "cmdline",
                ],
            )

        if kind_l == "alerts":
            rows = self.list_alerts(since=since, until=until, limit=limit)
            if fmt_l == "json":
                return json.dumps(rows, indent=2)
            flat = [
                {**{k: v for k, v in r.items() if k != "evidence"}, "evidence": json.dumps(r.get("evidence", {}))}
                for r in rows
            ]
            return _rows_to_csv(
                flat,
                fieldnames=[
                    "alert_id", "timestamp", "severity", "rule_id", "title", "description",
                    "destination", "remote_ip", "remote_port", "pid", "process_name",
                    "process_role", "source", "evidence",
                ],
            )

        # stats
        stats = self.get_stats(since=since, until=until, top_n=100)
        if fmt_l == "json":
            return json.dumps(stats, indent=2)
        return _rows_to_csv(
            stats["top_destinations"],
            fieldnames=["destination", "connections", "bytes_sent", "bytes_recv", "total_bytes"],
        )


def _rows_to_csv(rows: list[dict[str, Any]], fieldnames: list[str]) -> str:
    buf = io.StringIO()
    writer = csv.DictWriter(buf, fieldnames=fieldnames, extrasaction="ignore")
    writer.writeheader()
    for row in rows:
        writer.writerow(row)
    return buf.getvalue()
