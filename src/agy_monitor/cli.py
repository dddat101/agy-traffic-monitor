"""Command-line interface (`agy-mon`) for agy-traffic-monitor."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
from typing import Sequence

from agy_monitor import __version__
from agy_monitor.config import AppConfig, ConfigError, load_config
from agy_monitor.runtime import MonitorOrchestrator
from agy_monitor.storage.sqlite_repo import SQLiteRepository
from agy_monitor.ui.tui import render_alerts_table, render_stats_view
from agy_monitor.ui.web import WebDashboardServer


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="agy-mon",
        description="Hybrid traffic monitor, statistics engine, and anomaly detector for agy CLI.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")

    # Common options parent
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("-c", "--config", default=None, help="Path to YAML config file.")
    common.add_argument("--db", default=None, help="Override SQLite database path.")
    common.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON output.")

    sub = parser.add_subparsers(dest="command", required=True)

    # watch
    p_watch = sub.add_parser(
        "watch",
        parents=[common],
        help="Start live traffic monitoring (socket monitor + optional proxy & web UI).",
    )
    p_watch.add_argument("--interval", type=float, default=None, help="Socket poll interval in seconds.")
    p_watch.add_argument("--with-proxy", action="store_true", help="Also start local HTTP/CONNECT forward proxy.")
    p_watch.add_argument("--proxy-host", default=None, help="Proxy bind host (default 127.0.0.1).")
    p_watch.add_argument("--proxy-port", type=int, default=None, help="Proxy bind port (default 8899).")
    p_watch.add_argument("--with-web", action="store_true", help="Also start local Web Dashboard.")
    p_watch.add_argument("--web-host", default=None, help="Web dashboard bind host (default 127.0.0.1).")
    p_watch.add_argument("--web-port", type=int, default=None, help="Web dashboard port (default 8765).")
    p_watch.add_argument("--no-tui", action="store_true", help="Disable Rich live TUI (plain console output).")
    p_watch.add_argument("--webhook", default=None, help="Override webhook URL for realtime alerts.")
    p_watch.add_argument("--jsonl", default=None, help="Override JSONL alert log file path.")
    p_watch.add_argument("--duration", type=float, default=None, help="Stop automatically after N seconds.")

    # proxy
    p_proxy = sub.add_parser(
        "proxy",
        parents=[common],
        help="Run standalone local HTTP/HTTPS CONNECT forward proxy monitor.",
    )
    p_proxy.add_argument("--host", default=None, help="Bind host (default 127.0.0.1).")
    p_proxy.add_argument("--port", type=int, default=None, help="Bind port (default 8899).")
    p_proxy.add_argument("--duration", type=float, default=None, help="Stop automatically after N seconds.")

    # web
    p_web = sub.add_parser(
        "web",
        parents=[common],
        help="Launch standalone local Web Dashboard reading from SQLite.",
    )
    p_web.add_argument("--host", default=None, help="Bind host (default 127.0.0.1).")
    p_web.add_argument("--port", type=int, default=None, help="Bind port (default 8765).")

    # stats
    p_stats = sub.add_parser(
        "stats",
        parents=[common],
        help="Display aggregated traffic statistics.",
    )
    p_stats.add_argument("--since", default="24h", help="Relative window (15m, 1h, 24h, 7d) or ISO timestamp.")
    p_stats.add_argument("--until", default=None, help="End time filter (relative or ISO timestamp).")
    p_stats.add_argument("--role", default=None, help="Filter by process role (agy-core, mcp-server, shell-tool, child-process).")
    p_stats.add_argument("--source", default=None, choices=["socket", "proxy"], help="Filter by collector source.")
    p_stats.add_argument("--top", type=int, default=10, help="Number of top destinations/ports to show.")

    # alerts
    p_alerts = sub.add_parser(
        "alerts",
        parents=[common],
        help="Query recorded anomaly alerts.",
    )
    p_alerts.add_argument("--since", default="24h", help="Relative window or ISO timestamp.")
    p_alerts.add_argument("--until", default=None, help="End time filter.")
    p_alerts.add_argument("--severity", default=None, choices=["low", "medium", "high", "critical"])
    p_alerts.add_argument("--rule", default=None, help="Filter by rule_id (e.g. UNKNOWN_DESTINATION).")
    p_alerts.add_argument("--limit", type=int, default=50, help="Maximum alerts to return.")

    # export
    p_export = sub.add_parser(
        "export",
        parents=[common],
        help="Export connections, alerts, or stats to JSON or CSV.",
    )
    p_export.add_argument("kind", choices=["connections", "alerts", "stats"], help="Dataset to export.")
    p_export.add_argument("--format", dest="fmt", choices=["json", "csv"], default="json")
    p_export.add_argument("--output", "-o", default=None, help="Output file path (omit for stdout).")
    p_export.add_argument("--since", default=None, help="Optional start time filter.")
    p_export.add_argument("--until", default=None, help="Optional end time filter.")

    # baseline
    p_base = sub.add_parser("baseline", parents=[common], help="Inspect or reset learned EWMA traffic baselines.")
    p_base.add_argument("action", choices=["show", "reset"])

    # config
    p_cfg = sub.add_parser("config", parents=[common], help="Generate, inspect, or validate YAML configuration.")
    p_cfg.add_argument("action", choices=["init", "show", "validate"])
    p_cfg.add_argument("--output", "-o", default="agy-monitor.yaml", help="Target path for `config init`.")
    p_cfg.add_argument("--force", action="store_true", help="Overwrite existing config file on `config init`.")

    return parser


def _load_effective_config(args: argparse.Namespace) -> AppConfig:
    cfg = load_config(args.config)
    if args.db:
        cfg.storage.db_path = args.db
    return cfg


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)

    try:
        if args.command == "config":
            return _cmd_config(args)

        cfg = _load_effective_config(args)

        if args.command == "watch":
            return _cmd_watch(args, cfg)
        if args.command == "proxy":
            return _cmd_proxy(args, cfg)
        if args.command == "web":
            return _cmd_web(args, cfg)
        if args.command == "stats":
            return _cmd_stats(args, cfg)
        if args.command == "alerts":
            return _cmd_alerts(args, cfg)
        if args.command == "export":
            return _cmd_export(args, cfg)
        if args.command == "baseline":
            return _cmd_baseline(args, cfg)
        parser.error(f"Unknown command: {args.command}")
        return 2
    except ConfigError as exc:
        if getattr(args, "as_json", False):
            print(json.dumps({"ok": False, "error": str(exc)}))
        else:
            print(f"Configuration error: {exc}", file=sys.stderr)
        return 2
    except ValueError as exc:
        if getattr(args, "as_json", False):
            print(json.dumps({"ok": False, "error": str(exc)}))
        else:
            print(f"Error: {exc}", file=sys.stderr)
        return 2


def _cmd_watch(args: argparse.Namespace, cfg: AppConfig) -> int:
    if args.interval is not None:
        cfg.monitor.poll_interval_sec = args.interval
    if args.proxy_host is not None:
        cfg.proxy.host = args.proxy_host
    if args.proxy_port is not None:
        cfg.proxy.port = args.proxy_port
    if args.web_host is not None:
        cfg.web.host = args.web_host
    if args.web_port is not None:
        cfg.web.port = args.web_port
    if args.webhook is not None:
        cfg.alerting.webhook_url = args.webhook
    if args.jsonl is not None:
        cfg.alerting.jsonl_path = args.jsonl
    cfg.validate()

    use_tui = (not args.no_tui) and (not args.as_json) and sys.stdout.isatty()
    orch = MonitorOrchestrator(
        cfg,
        enable_socket=True,
        enable_proxy=args.with_proxy,
        enable_web=args.with_web,
        use_tui=use_tui,
        json_stream=args.as_json,
    )
    orch.run(duration_sec=args.duration)
    return 0


def _cmd_proxy(args: argparse.Namespace, cfg: AppConfig) -> int:
    if args.host is not None:
        cfg.proxy.host = args.host
    if args.port is not None:
        cfg.proxy.port = args.port
    cfg.validate()

    orch = MonitorOrchestrator(
        cfg,
        enable_socket=False,
        enable_proxy=True,
        enable_web=False,
        use_tui=False,
        json_stream=args.as_json,
    )
    orch.run(duration_sec=args.duration)
    return 0


def _cmd_web(args: argparse.Namespace, cfg: AppConfig) -> int:
    if args.host is not None:
        cfg.web.host = args.host
    if args.port is not None:
        cfg.web.port = args.port
    cfg.validate()

    with SQLiteRepository(cfg.storage.resolved_db_path()) as repo:
        server = WebDashboardServer(repo, host=cfg.web.host, port=cfg.web.port)
        print(f"agy-mon web dashboard listening on http://{cfg.web.host}:{cfg.web.port} (db={repo.db_path})")
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass
    return 0


def _cmd_stats(args: argparse.Namespace, cfg: AppConfig) -> int:
    with SQLiteRepository(cfg.storage.resolved_db_path()) as repo:
        stats = repo.get_stats(
            since=args.since,
            until=args.until,
            role=args.role,
            source=args.source,
            top_n=args.top,
        )
    if args.as_json:
        print(json.dumps(stats, indent=2))
    else:
        render_stats_view(stats)
    return 0


def _cmd_alerts(args: argparse.Namespace, cfg: AppConfig) -> int:
    with SQLiteRepository(cfg.storage.resolved_db_path()) as repo:
        alerts = repo.list_alerts(
            since=args.since,
            until=args.until,
            severity=args.severity,
            rule_id=args.rule,
            limit=args.limit,
        )
    if args.as_json:
        print(json.dumps({"alerts": alerts, "count": len(alerts)}, indent=2))
    else:
        render_alerts_table(alerts)
    return 0


def _cmd_export(args: argparse.Namespace, cfg: AppConfig) -> int:
    with SQLiteRepository(cfg.storage.resolved_db_path()) as repo:
        content = repo.export_data(
            args.kind,
            args.fmt,
            since=args.since,
            until=args.until,
        )
    if args.output:
        out_path = Path(args.output)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(content, encoding="utf-8")
        if args.as_json:
            print(json.dumps({"ok": True, "output": str(out_path), "format": args.fmt, "kind": args.kind}))
        else:
            print(f"Exported {args.kind} ({args.fmt}) -> {out_path}")
    else:
        sys.stdout.write(content)
        if not content.endswith("\n"):
            sys.stdout.write("\n")
    return 0


def _cmd_baseline(args: argparse.Namespace, cfg: AppConfig) -> int:
    with SQLiteRepository(cfg.storage.resolved_db_path()) as repo:
        if args.action == "reset":
            removed = repo.reset_baselines()
            if args.as_json:
                print(json.dumps({"ok": True, "removed": removed}))
            else:
                print(f"Reset {removed} learned baseline entries.")
            return 0

        entries = [b.to_dict() for b in repo.load_baselines()]
    if args.as_json:
        print(json.dumps({"baselines": entries, "count": len(entries)}, indent=2))
    else:
        if not entries:
            print("No learned traffic baselines yet.")
        else:
            for e in entries:
                print(
                    f"{e['metric_key']:45s} mean={e['ewma_mean']:10.1f} B  "
                    f"samples={e['sample_count']:4d}  updated={e['updated_at']}"
                )
    return 0


def _cmd_config(args: argparse.Namespace) -> int:
    if args.action == "init":
        out = Path(args.output)
        if out.exists() and not args.force:
            raise ConfigError(f"File already exists: {out} (pass --force to overwrite)")
        cfg = AppConfig()
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(cfg.to_yaml(), encoding="utf-8")
        if args.as_json:
            print(json.dumps({"ok": True, "path": str(out)}))
        else:
            print(f"Wrote default configuration to {out}")
        return 0

    cfg = load_config(args.config)
    if args.action == "validate":
        if args.as_json:
            print(json.dumps({"ok": True, "valid": True}))
        else:
            print("Configuration is valid.")
        return 0

    # show
    if args.as_json:
        print(json.dumps(cfg.to_dict(), indent=2))
    else:
        sys.stdout.write(cfg.to_yaml())
    return 0
