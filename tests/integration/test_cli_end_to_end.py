"""End-to-end CLI tests for `agy-mon`."""

from __future__ import annotations

import json
from pathlib import Path
import pytest

from agy_monitor.cli import main
from agy_monitor.models import AnomalyAlert, BaselineEntry, new_id, utc_now_iso
from agy_monitor.storage.sqlite_repo import SQLiteRepository
from tests.conftest import make_connection


def test_cli_config_init_validate_and_show(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    cfg_path = tmp_path / "monitor.yaml"
    assert main(["config", "init", "--output", str(cfg_path), "--json"]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["ok"] is True
    assert cfg_path.is_file()

    assert main(["config", "validate", "--config", str(cfg_path), "--json"]) == 0
    val_out = json.loads(capsys.readouterr().out)
    assert val_out["valid"] is True

    assert main(["config", "show", "--config", str(cfg_path), "--json"]) == 0
    show_out = json.loads(capsys.readouterr().out)
    assert show_out["proxy"]["port"] == 8899


def test_cli_watch_stats_alerts_export_and_baseline(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    db_path = tmp_path / "cli_test.db"
    empty_proc = tmp_path / "empty_proc"
    empty_proc.mkdir()
    cfg_path = tmp_path / "hermetic.yaml"
    cfg_path.write_text(
        f"monitor:\n  proc_root: {empty_proc}\n  use_ss_enrichment: false\n  enable_reverse_dns: false\n",
        encoding="utf-8",
    )

    # Seed DB with sample connection, alert, and baseline
    with SQLiteRepository(db_path) as repo:
        repo.upsert_connection(make_connection(conn_id="cli1", remote_host="api.unknown.test", remote_port=8443))
        repo.insert_alert(
            AnomalyAlert(
                alert_id=new_id("alrt_"),
                timestamp=utc_now_iso(),
                severity="high",
                rule_id="UNKNOWN_DESTINATION",
                title="Unknown host",
                description="Seeded test alert",
                destination="api.unknown.test",
                remote_ip="203.0.113.8",
                remote_port=8443,
                pid=900,
                process_name="mcp-node",
                process_role="mcp-server",
            )
        )
        repo.save_baseline(BaselineEntry("bytes:agy-core:test", 2048.0, 100.0, 10))

    # Short watch run in headless mode (isolated from live host /proc)
    assert (
        main(
            [
                "watch",
                "--config",
                str(cfg_path),
                "--db",
                str(db_path),
                "--no-tui",
                "--interval",
                "0.1",
                "--duration",
                "0.25",
            ]
        )
        == 0
    )
    capsys.readouterr()

    # stats --json
    assert main(["stats", "--db", str(db_path), "--since", "24h", "--json"]) == 0
    stats = json.loads(capsys.readouterr().out)
    assert stats["summary"]["total_connections"] >= 1
    assert stats["summary"]["total_alerts"] == 1

    # alerts --json
    assert main(["alerts", "--db", str(db_path), "--severity", "high", "--json"]) == 0
    alerts = json.loads(capsys.readouterr().out)
    assert alerts["count"] == 1
    assert alerts["alerts"][0]["rule_id"] == "UNKNOWN_DESTINATION"

    # export csv to file
    csv_out = tmp_path / "out.csv"
    assert main(["export", "connections", "--db", str(db_path), "--format", "csv", "--output", str(csv_out), "--json"]) == 0
    exp_res = json.loads(capsys.readouterr().out)
    assert exp_res["ok"] is True
    assert "api.unknown.test" in csv_out.read_text(encoding="utf-8")

    # baseline show & reset
    assert main(["baseline", "show", "--db", str(db_path), "--json"]) == 0
    base_show = json.loads(capsys.readouterr().out)
    assert base_show["count"] == 1

    assert main(["baseline", "reset", "--db", str(db_path), "--json"]) == 0
    base_reset = json.loads(capsys.readouterr().out)
    assert base_reset["removed"] == 1
