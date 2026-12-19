"""Rich live TUI dashboard and CLI tabular views."""

from __future__ import annotations

from typing import Any

from rich.console import Console
from rich.layout import Layout
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from agy_monitor.models import AnomalyAlert, ConnectionRecord, ProcessInfo

SEVERITY_STYLES: dict[str, str] = {
    "critical": "bold white on red",
    "high": "bold red",
    "medium": "bold yellow",
    "low": "cyan",
}

ROLE_STYLES: dict[str, str] = {
    "agy-core": "bold green",
    "mcp-server": "bold magenta",
    "shell-tool": "bold yellow",
    "child-process": "cyan",
}


def format_bytes(num: int | float) -> str:
    """Format byte count into human-readable string."""
    val = float(max(0, num))
    for unit in ("B", "KiB", "MiB", "GiB", "TiB"):
        if val < 1024.0 or unit == "TiB":
            return f"{val:.1f} {unit}" if unit != "B" else f"{int(val)} B"
        val /= 1024.0
    return f"{int(num)} B"


class MonitorTUI:
    """Builds Rich Layout snapshots for `agy-mon watch` live display."""

    def __init__(self, *, console: Console | None = None) -> None:
        self.console = console or Console()

    def build_layout(
        self,
        *,
        mode_label: str,
        processes: list[ProcessInfo],
        active_connections: list[ConnectionRecord],
        recent_alerts: list[AnomalyAlert],
        stats_summary: dict[str, Any],
        top_destinations: list[dict[str, Any]],
        proxy_addr: str | None = None,
        web_addr: str | None = None,
    ) -> Layout:
        layout = Layout(name="root")
        layout.split_column(
            Layout(name="header", size=3),
            Layout(name="body", ratio=1),
            Layout(name="alerts", size=10),
        )
        layout["body"].split_row(
            Layout(name="left", ratio=2),
            Layout(name="right", ratio=1),
        )
        layout["right"].split_column(
            Layout(name="processes", ratio=1),
            Layout(name="top_dest", ratio=1),
        )

        # Header KPI bar
        total_conns = stats_summary.get("total_connections", 0)
        unique_dest = stats_summary.get("unique_destinations", 0)
        total_sent = format_bytes(stats_summary.get("total_bytes_sent", 0))
        total_recv = format_bytes(stats_summary.get("total_bytes_recv", 0))
        total_alerts = stats_summary.get("total_alerts", 0)

        header_text = Text()
        header_text.append(" AGY TRAFFIC MONITOR ", style="bold white on blue")
        header_text.append(f"  Mode: {mode_label}", style="bold cyan")
        header_text.append(f"  | PIDs: {len(processes)}", style="green")
        header_text.append(f"  | Active: {len(active_connections)}", style="cyan")
        header_text.append(f"  | Total Conns: {total_conns} ({unique_dest} hosts)")
        header_text.append(f"  | TX: {total_sent}  RX: {total_recv}", style="magenta")
        alert_style = "bold red" if total_alerts else "green"
        header_text.append(f"  | Alerts: {total_alerts}", style=alert_style)
        if proxy_addr:
            header_text.append(f"  | Proxy: {proxy_addr}", style="yellow")
        if web_addr:
            header_text.append(f"  | Web: {web_addr}", style="blue")
        layout["header"].update(Panel(header_text, border_style="blue"))

        # Active/recent connections table
        conn_tbl = Table(expand=True, box=None, pad_edge=False)
        conn_tbl.add_column("Src", width=6)
        conn_tbl.add_column("Process", width=18, no_wrap=True)
        conn_tbl.add_column("Role", width=12)
        conn_tbl.add_column("Destination", ratio=2, no_wrap=True)
        conn_tbl.add_column("Port", justify="right", width=6)
        conn_tbl.add_column("State", width=11)
        conn_tbl.add_column("TX / RX", justify="right", width=16)

        for conn in active_connections[:20]:
            role_style = ROLE_STYLES.get(conn.process_role, "white")
            proc_label = f"{conn.process_name}({conn.pid})" if conn.pid else conn.process_name
            conn_tbl.add_row(
                conn.source,
                proc_label[:18],
                Text(conn.process_role, style=role_style),
                conn.destination,
                str(conn.remote_port),
                conn.state,
                f"{format_bytes(conn.bytes_sent)} / {format_bytes(conn.bytes_recv)}",
            )
        if not active_connections:
            conn_tbl.add_row("-", "Waiting for agy traffic...", "-", "-", "-", "-", "-")
        layout["left"].update(Panel(conn_tbl, title="Live Connections", border_style="cyan"))

        # Process tree table
        proc_tbl = Table(expand=True, box=None, pad_edge=False)
        proc_tbl.add_column("PID", justify="right", width=7)
        proc_tbl.add_column("Role", width=12)
        proc_tbl.add_column("Name", ratio=1, no_wrap=True)
        for p in sorted(processes, key=lambda item: (item.root_pid, item.pid))[:12]:
            prefix = "" if p.pid == p.root_pid else "└─ "
            proc_tbl.add_row(
                str(p.pid),
                Text(p.role, style=ROLE_STYLES.get(p.role, "white")),
                f"{prefix}{p.name}",
            )
        if not processes:
            proc_tbl.add_row("-", "-", "No agy processes found")
        layout["processes"].update(Panel(proc_tbl, title="Tracked agy Processes", border_style="green"))

        # Top destinations table
        top_tbl = Table(expand=True, box=None, pad_edge=False)
        top_tbl.add_column("Destination", ratio=1, no_wrap=True)
        top_tbl.add_column("Conns", justify="right", width=6)
        top_tbl.add_column("Bytes", justify="right", width=10)
        for row in top_destinations[:8]:
            top_tbl.add_row(
                str(row["destination"]),
                str(row["connections"]),
                format_bytes(row["total_bytes"]),
            )
        if not top_destinations:
            top_tbl.add_row("No traffic yet", "0", "0 B")
        layout["top_dest"].update(Panel(top_tbl, title="Top Destinations", border_style="magenta"))

        # Realtime anomaly alerts feed
        alert_tbl = Table(expand=True, box=None, pad_edge=False)
        alert_tbl.add_column("Time", width=19)
        alert_tbl.add_column("Severity", width=9)
        alert_tbl.add_column("Rule", width=24)
        alert_tbl.add_column("Process", width=18, no_wrap=True)
        alert_tbl.add_column("Destination", width=26, no_wrap=True)
        alert_tbl.add_column("Title", ratio=1, no_wrap=True)
        for al in recent_alerts[:7]:
            sev_style = SEVERITY_STYLES.get(al.severity, "white")
            alert_tbl.add_row(
                al.timestamp[:19].replace("T", " "),
                Text(al.severity.upper(), style=sev_style),
                al.rule_id,
                f"{al.process_name}({al.process_role})"[:18],
                f"{al.destination}:{al.remote_port}",
                al.title,
            )
        if not recent_alerts:
            alert_tbl.add_row("-", Text("OK", style="green"), "-", "-", "-", "No anomalies detected")
        layout["alerts"].update(Panel(alert_tbl, title="Realtime Anomaly Alerts", border_style="red"))

        return layout


def render_stats_view(stats: dict[str, Any], *, console: Console | None = None) -> None:
    """Render formatted `agy-mon stats` output using Rich."""
    con = console or Console()
    s = stats["summary"]
    summary = (
        f"[bold]Connections:[/bold] {s['total_connections']}   "
        f"[bold]Unique Hosts:[/bold] {s['unique_destinations']}   "
        f"[bold]TX:[/bold] {format_bytes(s['total_bytes_sent'])}   "
        f"[bold]RX:[/bold] {format_bytes(s['total_bytes_recv'])}   "
        f"[bold]Alerts:[/bold] {s['total_alerts']}"
    )
    con.print(Panel(summary, title="agy-mon Traffic Statistics", border_style="blue"))

    dest_tbl = Table(title="Top Destinations")
    dest_tbl.add_column("Destination")
    dest_tbl.add_column("Connections", justify="right")
    dest_tbl.add_column("Sent", justify="right")
    dest_tbl.add_column("Received", justify="right")
    dest_tbl.add_column("Total", justify="right")
    for row in stats.get("top_destinations", []):
        dest_tbl.add_row(
            str(row["destination"]),
            str(row["connections"]),
            format_bytes(row["bytes_sent"]),
            format_bytes(row["bytes_recv"]),
            format_bytes(row["total_bytes"]),
        )
    con.print(dest_tbl)

    role_tbl = Table(title="Breakdown by Process Role")
    role_tbl.add_column("Role")
    role_tbl.add_column("Connections", justify="right")
    role_tbl.add_column("Distinct PIDs", justify="right")
    role_tbl.add_column("Sent", justify="right")
    role_tbl.add_column("Received", justify="right")
    for row in stats.get("by_role", []):
        role_tbl.add_row(
            str(row["role"]),
            str(row["connections"]),
            str(row["distinct_pids"]),
            format_bytes(row["bytes_sent"]),
            format_bytes(row["bytes_recv"]),
        )
    con.print(role_tbl)

    if stats.get("alerts_by_rule"):
        al_tbl = Table(title="Alerts by Rule")
        al_tbl.add_column("Rule ID")
        al_tbl.add_column("Count", justify="right")
        for rule_id, cnt in stats["alerts_by_rule"].items():
            al_tbl.add_row(rule_id, str(cnt))
        con.print(al_tbl)


def render_alerts_table(alerts: list[dict[str, Any]], *, console: Console | None = None) -> None:
    """Render formatted `agy-mon alerts` output using Rich."""
    con = console or Console()
    tbl = Table(title=f"Anomaly Alerts ({len(alerts)})")
    tbl.add_column("Timestamp", width=19)
    tbl.add_column("Severity", width=10)
    tbl.add_column("Rule", width=24)
    tbl.add_column("Process", width=20)
    tbl.add_column("Destination", width=28)
    tbl.add_column("Description")
    for al in alerts:
        sev = str(al["severity"])
        tbl.add_row(
            str(al["timestamp"])[:19].replace("T", " "),
            Text(sev.upper(), style=SEVERITY_STYLES.get(sev, "white")),
            str(al["rule_id"]),
            f"{al['process_name']} ({al['process_role']})",
            f"{al['destination']}:{al['remote_port']}",
            str(al["description"]),
        )
    con.print(tbl)
