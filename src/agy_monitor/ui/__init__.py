"""Terminal TUI (Rich) and embedded local Web Dashboard."""

from agy_monitor.ui.tui import MonitorTUI, format_bytes, render_alerts_table, render_stats_view
from agy_monitor.ui.web import WebDashboardServer

__all__ = [
    "MonitorTUI",
    "WebDashboardServer",
    "format_bytes",
    "render_alerts_table",
    "render_stats_view",
]
