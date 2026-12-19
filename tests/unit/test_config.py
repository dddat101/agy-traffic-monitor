"""Unit tests for configuration loading and validation."""

from __future__ import annotations

from pathlib import Path
import pytest

from agy_monitor.config import AppConfig, ConfigError, load_config


def test_default_config_validates_and_roundtrips(tmp_path: Path) -> None:
    cfg = AppConfig()
    cfg.validate()
    yaml_path = tmp_path / "cfg.yaml"
    yaml_path.write_text(cfg.to_yaml(), encoding="utf-8")

    loaded = load_config(yaml_path)
    assert loaded.proxy.port == 8899
    assert loaded.web.port == 8765
    assert "*.googleapis.com" in loaded.policy.allowed_domains


def test_invalid_cidr_raises_config_error(tmp_path: Path) -> None:
    p = tmp_path / "bad.yaml"
    p.write_text("policy:\n  denied_cidrs:\n    - not-a-cidr\n", encoding="utf-8")
    with pytest.raises(ConfigError, match="Invalid IP/CIDR"):
        load_config(p)


def test_unknown_key_raises_config_error(tmp_path: Path) -> None:
    p = tmp_path / "unknown.yaml"
    p.write_text("monitor:\n  nonexistent_opt: 123\n", encoding="utf-8")
    with pytest.raises(ConfigError, match="Unknown keys"):
        load_config(p)


def test_invalid_webhook_url_raises_config_error(tmp_path: Path) -> None:
    p = tmp_path / "bad_hook.yaml"
    p.write_text("alerting:\n  webhook_url: ftp://invalid.local/hook\n", encoding="utf-8")
    with pytest.raises(ConfigError, match="webhook_url"):
        load_config(p)


def test_default_policy_file_is_valid() -> None:
    repo_policy = Path(__file__).resolve().parents[2] / "configs" / "default_policy.yaml"
    cfg = load_config(repo_policy)
    assert cfg.monitor.poll_interval_sec == 1.0
