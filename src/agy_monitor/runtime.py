"""Runtime orchestrator combining collectors, anomaly engine, persistence, alerting, and UI."""

from __future__ import annotations

from collections import deque
import json
import signal
import sys
import threading
import time
from typing import TextIO

from rich.console import Console
from rich.live import Live

from agy_monitor.alerting.dispatcher import AlertDispatcher, build_dispatcher_from_config
from agy_monitor.collectors.proxy_collector import AsyncProxyCollector
from agy_monitor.collectors.socket_collector import SocketCollector
from agy_monitor.config import AppConfig
from agy_monitor.detection.engine import AnomalyEngine
from agy_monitor.models import AnomalyAlert, ConnectionRecord, ProcessInfo, TrafficSample, utc_now_iso
from agy_monitor.storage.sqlite_repo import SQLiteRepository
from agy_monitor.ui.tui import MonitorTUI
from agy_monitor.ui.web import WebDashboardServer


class MonitorOrchestrator:
    """Coordinates hybrid monitoring (socket + optional proxy + optional web dashboard)."""

    def __init__(
        self,
        config: AppConfig,
        *,
        repo: SQLiteRepository | None = None,
        socket_collector: SocketCollector | None = None,
        engine: AnomalyEngine | None = None,
        dispatcher: AlertDispatcher | None = None,
        enable_socket: bool = True,
        enable_proxy: bool = False,
        enable_web: bool = False,
        use_tui: bool = False,
        json_stream: bool = False,
        stream: TextIO | None = None,
    ) -> None:
        self.config = config
        self._owns_repo = repo is None
        self.repo = repo or SQLiteRepository(config.storage.resolved_db_path())
        self.enable_socket = enable_socket
        self.enable_proxy = enable_proxy
        self.enable_web = enable_web
        self.use_tui = use_tui and not json_stream
        self.json_stream = json_stream
        self.stream = stream or sys.stdout

        self.socket_collector = socket_collector or SocketCollector(config.monitor)
        self.engine = engine or AnomalyEngine(
            config.policy,
            config.detection,
            initial_baselines=self.repo.load_baselines(),
        )
        self.dispatcher = dispatcher or build_dispatcher_from_config(
            config.alerting,
            allow_console=(not self.use_tui),
            force_console_json=self.json_stream,
        )

        self.proxy_collector: AsyncProxyCollector | None = None
        self.web_server: WebDashboardServer | None = None

        self._lock = threading.Lock()
        self._stop_event = threading.Event()
        self._recent_alerts: deque[AnomalyAlert] = deque(maxlen=50)
        self._recent_proxy_conns: deque[ConnectionRecord] = deque(maxlen=50)
        self._proxy_addr: str | None = None
        self._web_addr: str | None = None
        self._initial_socket_poll_done = False

    @property
    def mode_label(self) -> str:
        if self.enable_socket and self.enable_proxy:
            return "HYBRID (socket+proxy)"
        if self.enable_proxy:
            return "PROXY"
        return "SOCKET"

    def handle_connection_event(
        self,
        record: ConnectionRecord,
        *,
        is_new: bool = True,
        bytes_delta: int | None = None,
    ) -> list[AnomalyAlert]:
        """Persist connection, run anomaly detection, persist & dispatch any alerts."""
        alerts = self.engine.evaluate(record, is_new=is_new, bytes_delta=bytes_delta)
        dirty_baselines = self.engine.pop_dirty_baselines()
        self.repo.commit_tick_batch(
            connections=[record],
            alerts=alerts,
            baselines=dirty_baselines,
        )

        if self.json_stream and is_new:
            self._write_json_event("connection", record.to_dict())

        for alert in alerts:
            with self._lock:
                self._recent_alerts.appendleft(alert)
            self.dispatcher.dispatch(alert)

        return alerts

    def _on_proxy_connection(self, record: ConnectionRecord) -> None:
        with self._lock:
            self._recent_proxy_conns.appendleft(record)
        alerts = self.engine.evaluate(record, is_new=True, bytes_delta=record.total_bytes)
        dirty_baselines = self.engine.pop_dirty_baselines()
        sample = TrafficSample(
            timestamp=utc_now_iso(),
            source="proxy",
            active_connections=0,
            new_connections=1,
            bytes_sent_delta=record.bytes_sent,
            bytes_recv_delta=record.bytes_recv,
            tracked_pids=len(self.socket_collector.last_processes),
            alert_count=len(alerts),
        )
        self.repo.commit_tick_batch(
            connections=[record],
            alerts=alerts,
            baselines=dirty_baselines,
            sample=sample,
        )
        if self.json_stream:
            self._write_json_event("connection", record.to_dict())
        for alert in alerts:
            with self._lock:
                self._recent_alerts.appendleft(alert)
            self.dispatcher.dispatch(alert)

    def _write_json_event(self, event_type: str, payload: dict[str, object]) -> None:
        with self._lock:
            self.stream.write(json.dumps({"event": event_type, **payload}, ensure_ascii=False) + "\n")
            self.stream.flush()

    def current_processes(self) -> list[ProcessInfo]:
        return list(self.socket_collector.last_processes.values())

    def poll_socket_once(self) -> tuple[TrafficSample, list[AnomalyAlert]]:
        """Execute a single socket-collector polling tick with batched SQLite persistence."""
        new_recs, upd_recs, closed_recs, sample = self.socket_collector.poll_once()
        tick_alerts: list[AnomalyAlert] = []
        updated_deltas = self.socket_collector.last_updated_deltas
        is_initial_tick = not self._initial_socket_poll_done
        self._initial_socket_poll_done = True

        for rec in new_recs:
            # On the initial startup snapshot, sockets may already have large historical
            # cumulative bytes in `ss`; pass bytes_delta=0 so policy rules still fire
            # immediately without false-triggering TRAFFIC_SPIKE or skewing EWMA baselines.
            initial_bytes = 0 if is_initial_tick else rec.total_bytes
            tick_alerts.extend(self.engine.evaluate(rec, is_new=True, bytes_delta=initial_bytes))
            if self.json_stream:
                self._write_json_event("connection", rec.to_dict())

        for rec in upd_recs:
            delta = updated_deltas.get(rec.conn_id, 0)
            if delta > 0:
                tick_alerts.extend(self.engine.evaluate(rec, is_new=False, bytes_delta=delta))

        dirty_baselines = self.engine.pop_dirty_baselines()
        sample.alert_count = len(tick_alerts)

        # Single atomic SQLite transaction for the entire tick
        all_conns = new_recs + upd_recs + closed_recs
        self.repo.commit_tick_batch(
            connections=all_conns,
            alerts=tick_alerts,
            baselines=dirty_baselines,
            sample=sample,
        )

        if tick_alerts:
            with self._lock:
                for alert in tick_alerts:
                    self._recent_alerts.appendleft(alert)
            for alert in tick_alerts:
                self.dispatcher.dispatch(alert)

        return sample, tick_alerts

    def start_services(self) -> dict[str, str | None]:
        """Start alert dispatcher and optional proxy / web background servers."""
        self.dispatcher.start()

        if self.enable_proxy:
            self.proxy_collector = AsyncProxyCollector(
                self.config.proxy,
                on_connection=self._on_proxy_connection,
                pid_resolver=self.socket_collector.find_pid_by_local_port,
            )
            host, port = self.proxy_collector.start_background()
            self._proxy_addr = f"http://{host}:{port}"

        if self.enable_web:
            self.web_server = WebDashboardServer(
                self.repo,
                host=self.config.web.host,
                port=self.config.web.port,
                process_provider=self.current_processes,
            )
            host, port = self.web_server.start_background()
            self._web_addr = f"http://{host}:{port}"

        return {"proxy": self._proxy_addr, "web": self._web_addr}

    def stop_services(self) -> None:
        """Stop all running collectors, servers, dispatcher, and close owned resources."""
        self._stop_event.set()
        if self.proxy_collector is not None:
            self.proxy_collector.stop()
            self.proxy_collector = None
        if self.web_server is not None:
            self.web_server.stop()
            self.web_server = None
        self.socket_collector.close()
        self.dispatcher.flush(timeout=3.0)
        self.dispatcher.stop(timeout=3.0)
        if self._owns_repo:
            self.repo.close()

    def request_stop(self) -> None:
        self._stop_event.set()

    def run(self, *, duration_sec: float | None = None) -> None:
        """Run the monitoring loop until interrupted or duration_sec elapses."""
        endpoints = self.start_services()
        prev_sigint = signal.getsignal(signal.SIGINT)
        prev_sigterm = signal.getsignal(signal.SIGTERM)

        def _handle_sig(_signum: int, _frame: object) -> None:
            self.request_stop()

        if threading.current_thread() is threading.main_thread():
            signal.signal(signal.SIGINT, _handle_sig)
            signal.signal(signal.SIGTERM, _handle_sig)

        deadline = (time.monotonic() + duration_sec) if duration_sec is not None else None
        tui = MonitorTUI(console=Console()) if self.use_tui else None

        try:
            if not self.use_tui and not self.json_stream:
                banner = [f"agy-mon started [{self.mode_label}] db={self.repo.db_path}"]
                if endpoints["proxy"]:
                    banner.append(f"proxy={endpoints['proxy']} (set HTTP_PROXY/HTTPS_PROXY)")
                if endpoints["web"]:
                    banner.append(f"web={endpoints['web']}")
                self.stream.write(" | ".join(banner) + "\n")
                self.stream.flush()

            if tui is not None:
                with Live(self._render_tui(tui), refresh_per_second=2, screen=False) as live:
                    self._loop(deadline, on_tick=lambda: live.update(self._render_tui(tui)))
            else:
                self._loop(deadline, on_tick=None)
        finally:
            if threading.current_thread() is threading.main_thread():
                signal.signal(signal.SIGINT, prev_sigint)
                signal.signal(signal.SIGTERM, prev_sigterm)
            self.stop_services()

    def _loop(self, deadline: float | None, on_tick: object | None) -> None:
        interval = max(0.1, self.config.monitor.poll_interval_sec)
        while not self._stop_event.is_set():
            tick_start = time.monotonic()
            if self.enable_socket:
                self.poll_socket_once()
            if callable(on_tick):
                on_tick()
            if deadline is not None and time.monotonic() >= deadline:
                break
            elapsed = time.monotonic() - tick_start
            wait_for = max(0.05, interval - elapsed)
            if deadline is not None:
                wait_for = min(wait_for, max(0.0, deadline - time.monotonic()))
            if wait_for > 0:
                self._stop_event.wait(timeout=wait_for)

    def _render_tui(self, tui: MonitorTUI) -> object:
        stats = self.repo.get_stats(since="1h", top_n=8)
        with self._lock:
            alerts = list(self._recent_alerts)
            proxy_conns = list(self._recent_proxy_conns)[:10]
        active = self.socket_collector.active_connections() + proxy_conns
        active.sort(key=lambda c: c.last_seen, reverse=True)
        return tui.build_layout(
            mode_label=self.mode_label,
            processes=self.current_processes(),
            active_connections=active,
            recent_alerts=alerts,
            stats_summary=stats["summary"],
            top_destinations=stats["top_destinations"],
            proxy_addr=self._proxy_addr,
            web_addr=self._web_addr,
        )
