"""Non-blocking alert dispatcher with console, JSONL file, syslog, and HTTP webhook sinks."""

from __future__ import annotations

from collections import deque
import json
import logging
from logging.handlers import RotatingFileHandler, SysLogHandler
import os
from pathlib import Path
import queue
import sys
import threading
import time
from typing import Protocol, TextIO
import urllib.error
import urllib.request

from agy_monitor.config import AlertingConfig
from agy_monitor.models import AnomalyAlert


class AlertSink(Protocol):
    """Pluggable alert delivery sink."""

    def send(self, alert: AnomalyAlert) -> None: ...

    def close(self) -> None: ...


class ConsoleSink:
    """Writes alerts to a text stream as either human-readable lines or JSONL."""

    def __init__(self, *, stream: TextIO | None = None, as_json: bool = False) -> None:
        self.stream = stream or sys.stdout
        self.as_json = as_json

    def send(self, alert: AnomalyAlert) -> None:
        if self.as_json:
            line = json.dumps({"event": "alert", **alert.to_dict()}, ensure_ascii=False)
        else:
            line = (
                f"[{alert.timestamp}] [{alert.severity.upper()}] {alert.rule_id} | "
                f"{alert.process_name}({alert.process_role}, pid={alert.pid}) -> "
                f"{alert.destination}:{alert.remote_port} | {alert.title}"
            )
        self.stream.write(line + "\n")
        self.stream.flush()

    def close(self) -> None:
        pass


class JsonlFileSink:
    """Appends alerts as JSONL with size-based file rotation."""

    def __init__(
        self,
        path: str | Path,
        *,
        max_bytes: int = 10_485_760,
        backup_count: int = 3,
    ) -> None:
        self.path = Path(os.path.expanduser(str(path)))
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._handler = RotatingFileHandler(
            str(self.path),
            maxBytes=max_bytes,
            backupCount=backup_count,
            encoding="utf-8",
        )
        self._handler.setFormatter(logging.Formatter("%(message)s"))

    def send(self, alert: AnomalyAlert) -> None:
        payload = json.dumps(alert.to_dict(), ensure_ascii=False)
        record = logging.LogRecord(
            name="agy_monitor.alerts",
            level=logging.WARNING,
            pathname="",
            lineno=0,
            msg=payload,
            args=(),
            exc_info=None,
        )
        self._handler.emit(record)

    def close(self) -> None:
        self._handler.close()


class SyslogSink:
    """Emits alerts to local syslog, degrading gracefully if syslog socket is unavailable."""

    def __init__(self, address: str | tuple[str, int] = "/dev/log") -> None:
        self._handler: SysLogHandler | None = None
        if isinstance(address, str) and not Path(address).exists():
            return
        try:
            self._handler = SysLogHandler(address=address)
            self._handler.setFormatter(logging.Formatter("agy-mon: %(message)s"))
        except OSError:
            self._handler = None

    @property
    def active(self) -> bool:
        return self._handler is not None

    def send(self, alert: AnomalyAlert) -> None:
        if self._handler is None:
            return
        level = logging.CRITICAL if alert.severity == "critical" else logging.WARNING
        msg = (
            f"[{alert.severity.upper()}] {alert.rule_id} "
            f"proc={alert.process_name}({alert.process_role}) "
            f"dest={alert.destination}:{alert.remote_port} {alert.title}"
        )
        record = logging.LogRecord(
            name="agy_monitor.syslog",
            level=level,
            pathname="",
            lineno=0,
            msg=msg,
            args=(),
            exc_info=None,
        )
        try:
            self._handler.emit(record)
        except OSError:
            pass

    def close(self) -> None:
        if self._handler is not None:
            self._handler.close()
            self._handler = None


class WebhookSink:
    """Delivers JSON alerts via HTTP POST with timeout, bounded retries, and per-minute rate limit."""

    def __init__(
        self,
        url: str,
        *,
        timeout_sec: float = 5.0,
        retries: int = 2,
        rate_limit_per_min: int = 30,
        headers: dict[str, str] | None = None,
        retry_backoff_sec: float = 0.25,
    ) -> None:
        self.url = url
        self.timeout_sec = timeout_sec
        self.retries = max(0, retries)
        self.rate_limit_per_min = max(1, rate_limit_per_min)
        self.headers = dict(headers or {})
        self.retry_backoff_sec = retry_backoff_sec
        self._sent_timestamps: deque[float] = deque()
        self.delivered_count = 0
        self.dropped_rate_limit = 0
        self.failed_count = 0

    def send(self, alert: AnomalyAlert) -> None:
        now = time.monotonic()
        cutoff = now - 60.0
        while self._sent_timestamps and self._sent_timestamps[0] < cutoff:
            self._sent_timestamps.popleft()
        if len(self._sent_timestamps) >= self.rate_limit_per_min:
            self.dropped_rate_limit += 1
            return

        body = json.dumps(
            {"service": "agy-traffic-monitor", "alert": alert.to_dict()},
            ensure_ascii=False,
        ).encode("utf-8")
        req_headers = {
            "Content-Type": "application/json",
            "User-Agent": "agy-traffic-monitor/0.1.0",
            **self.headers,
        }

        for attempt in range(self.retries + 1):
            req = urllib.request.Request(
                self.url,
                data=body,
                headers=req_headers,
                method="POST",
            )
            try:
                with urllib.request.urlopen(req, timeout=self.timeout_sec) as resp:
                    if 200 <= resp.status < 300:
                        self._sent_timestamps.append(time.monotonic())
                        self.delivered_count += 1
                        return
            except (urllib.error.URLError, OSError):
                pass
            if attempt < self.retries and self.retry_backoff_sec > 0:
                time.sleep(self.retry_backoff_sec * (attempt + 1))

        self.failed_count += 1

    def close(self) -> None:
        pass


class AlertDispatcher:
    """Async queue-backed dispatcher so slow alert sinks never stall traffic capture."""

    def __init__(
        self,
        sinks: list[AlertSink] | None = None,
        *,
        max_queue_size: int = 1000,
    ) -> None:
        self.sinks: list[AlertSink] = list(sinks or [])
        self._queue: queue.Queue[AnomalyAlert | None] = queue.Queue(maxsize=max_queue_size)
        self._thread: threading.Thread | None = None
        self._started = False
        self.dropped_full = 0

    def start(self) -> None:
        if self._started or not self.sinks:
            return
        self._started = True
        self._thread = threading.Thread(
            target=self._worker,
            name="agy-alert-dispatcher",
            daemon=True,
        )
        self._thread.start()

    def dispatch(self, alert: AnomalyAlert) -> None:
        if not self.sinks:
            return
        if not self._started:
            self.start()
        try:
            self._queue.put_nowait(alert)
        except queue.Full:
            self.dropped_full += 1

    def flush(self, timeout: float = 5.0) -> None:
        """Wait until all currently queued alerts are processed."""
        if not self._started:
            return
        deadline = time.monotonic() + timeout
        while self._queue.unfinished_tasks > 0 and time.monotonic() < deadline:
            time.sleep(0.02)

    def stop(self, timeout: float = 5.0) -> None:
        if self._started:
            try:
                self._queue.put(None, timeout=1.0)
            except queue.Full:
                pass
            if self._thread is not None:
                self._thread.join(timeout=timeout)
            self._started = False
        for sink in self.sinks:
            try:
                sink.close()
            except Exception:
                pass

    def _worker(self) -> None:
        while True:
            item = self._queue.get()
            try:
                if item is None:
                    return
                for sink in self.sinks:
                    try:
                        sink.send(item)
                    except Exception:
                        pass
            finally:
                self._queue.task_done()


def build_dispatcher_from_config(
    cfg: AlertingConfig,
    *,
    allow_console: bool = True,
    force_console_json: bool = False,
) -> AlertDispatcher:
    """Create an AlertDispatcher from AlertingConfig."""
    sinks: list[AlertSink] = []
    if allow_console and (cfg.console_enabled or force_console_json):
        sinks.append(ConsoleSink(as_json=(cfg.console_json or force_console_json)))
    if cfg.jsonl_path:
        sinks.append(
            JsonlFileSink(
                cfg.jsonl_path,
                max_bytes=cfg.jsonl_max_bytes,
                backup_count=cfg.jsonl_backup_count,
            )
        )
    if cfg.syslog_enabled:
        sinks.append(SyslogSink(address=cfg.syslog_address))
    if cfg.webhook_url:
        sinks.append(
            WebhookSink(
                cfg.webhook_url,
                timeout_sec=cfg.webhook_timeout_sec,
                retries=cfg.webhook_retries,
                rate_limit_per_min=cfg.webhook_rate_limit_per_min,
                headers=cfg.webhook_headers,
            )
        )
    return AlertDispatcher(sinks)
