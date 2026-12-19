"""YAML configuration models, defaults, and validation."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
import ipaddress
import os
from pathlib import Path
from typing import Any
from urllib.parse import urlparse
import yaml


class ConfigError(ValueError):
    """Raised when configuration is invalid."""


DEFAULT_ALLOWED_DOMAINS: tuple[str, ...] = (
    "*.googleapis.com",
    "*.google.com",
    "*.googleusercontent.com",
    "*.gstatic.com",
    "*.gvt1.com",
    "*.gvt2.com",
    "*.1e100.net",
    "localhost",
)

DEFAULT_ALLOWED_CIDRS: tuple[str, ...] = (
    "127.0.0.0/8",
    "::1/128",
    "74.125.0.0/16",
    "172.217.0.0/16",
    "142.250.0.0/15",
    "216.58.192.0/19",
    "2404:6800::/32",
    "2607:f8b0::/32",
)

DEFAULT_ROOT_PATTERNS: tuple[str, ...] = (
    "agy",
    "antigravity",
    "language_server",
)

DEFAULT_MCP_PATTERNS: tuple[str, ...] = (
    "mcp",
    "model-context-protocol",
)

DEFAULT_SHELL_TOOLS: tuple[str, ...] = (
    "bash",
    "sh",
    "zsh",
    "dash",
    "curl",
    "wget",
    "python",
    "python3",
    "node",
    "npx",
    "uvx",
    "ssh",
    "scp",
    "nc",
    "netcat",
    "socat",
)


@dataclass
class MonitorConfig:
    poll_interval_sec: float = 1.0
    proc_root: str = "/proc"
    use_ss_enrichment: bool = True
    enable_reverse_dns: bool = True
    dns_cache_ttl_sec: int = 300
    root_patterns: list[str] = field(default_factory=lambda: list(DEFAULT_ROOT_PATTERNS))
    mcp_patterns: list[str] = field(default_factory=lambda: list(DEFAULT_MCP_PATTERNS))
    shell_tool_names: list[str] = field(default_factory=lambda: list(DEFAULT_SHELL_TOOLS))


@dataclass
class ProxyConfig:
    host: str = "127.0.0.1"
    port: int = 8899
    connect_timeout_sec: float = 15.0
    idle_timeout_sec: float = 300.0


@dataclass
class WebConfig:
    host: str = "127.0.0.1"
    port: int = 8765


@dataclass
class StorageConfig:
    db_path: str = "~/.local/share/agy-traffic-monitor/traffic.db"
    retention_days: int = 30

    def resolved_db_path(self) -> Path:
        return Path(os.path.expanduser(self.db_path)).resolve()


@dataclass
class PolicyConfig:
    allow_loopback: bool = True
    allowed_domains: list[str] = field(default_factory=lambda: list(DEFAULT_ALLOWED_DOMAINS))
    allowed_cidrs: list[str] = field(default_factory=lambda: list(DEFAULT_ALLOWED_CIDRS))
    denied_domains: list[str] = field(default_factory=list)
    denied_cidrs: list[str] = field(default_factory=list)
    allowed_ports: list[int] = field(default_factory=lambda: [443, 53])
    allowed_child_processes: list[str] = field(default_factory=lambda: ["agy-core"])
    flag_raw_ip_connections: bool = True
    flag_unexpected_child_egress: bool = True


@dataclass
class DetectionConfig:
    cooldown_sec: float = 60.0
    burst_window_sec: float = 60.0
    burst_max_connections: int = 30
    spike_ewma_alpha: float = 0.25
    spike_min_samples: int = 8
    spike_zscore_threshold: float = 3.0
    spike_min_bytes: int = 524_288  # 512 KiB
    beaconing_min_samples: int = 6
    beaconing_min_interval_sec: float = 5.0
    beaconing_max_interval_sec: float = 3600.0
    beaconing_max_cv: float = 0.15


@dataclass
class AlertingConfig:
    console_enabled: bool = True
    console_json: bool = False
    jsonl_path: str = ""
    jsonl_max_bytes: int = 10_485_760
    jsonl_backup_count: int = 3
    syslog_enabled: bool = False
    syslog_address: str = "/dev/log"
    webhook_url: str = ""
    webhook_timeout_sec: float = 5.0
    webhook_retries: int = 2
    webhook_rate_limit_per_min: int = 30
    webhook_headers: dict[str, str] = field(default_factory=dict)


@dataclass
class AppConfig:
    monitor: MonitorConfig = field(default_factory=MonitorConfig)
    proxy: ProxyConfig = field(default_factory=ProxyConfig)
    web: WebConfig = field(default_factory=WebConfig)
    storage: StorageConfig = field(default_factory=StorageConfig)
    policy: PolicyConfig = field(default_factory=PolicyConfig)
    detection: DetectionConfig = field(default_factory=DetectionConfig)
    alerting: AlertingConfig = field(default_factory=AlertingConfig)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    def to_yaml(self) -> str:
        return yaml.safe_dump(self.to_dict(), sort_keys=False)

    def validate(self) -> None:
        if self.monitor.poll_interval_sec <= 0:
            raise ConfigError("monitor.poll_interval_sec must be > 0")
        if self.monitor.dns_cache_ttl_sec < 0:
            raise ConfigError("monitor.dns_cache_ttl_sec must be >= 0")

        for label, port in (("proxy.port", self.proxy.port), ("web.port", self.web.port)):
            if not (0 <= port <= 65535):
                raise ConfigError(f"{label} must be between 0 and 65535, got {port}")

        for p in self.policy.allowed_ports:
            if not isinstance(p, int) or not (1 <= p <= 65535):
                raise ConfigError(f"Invalid port in policy.allowed_ports: {p!r}")

        for field_name, cidrs in (
            ("policy.allowed_cidrs", self.policy.allowed_cidrs),
            ("policy.denied_cidrs", self.policy.denied_cidrs),
        ):
            for entry in cidrs:
                try:
                    ipaddress.ip_network(entry, strict=False)
                except ValueError as exc:
                    raise ConfigError(f"Invalid IP/CIDR in {field_name}: {entry!r}") from exc

        if not (0.0 < self.detection.spike_ewma_alpha <= 1.0):
            raise ConfigError("detection.spike_ewma_alpha must be in (0, 1]")
        if self.detection.burst_window_sec <= 0 or self.detection.burst_max_connections < 1:
            raise ConfigError("detection.burst_window_sec > 0 and burst_max_connections >= 1 required")
        if self.detection.beaconing_min_samples < 3:
            raise ConfigError("detection.beaconing_min_samples must be >= 3")
        if self.detection.beaconing_min_interval_sec <= 0:
            raise ConfigError("detection.beaconing_min_interval_sec must be > 0")
        if self.detection.beaconing_max_interval_sec < self.detection.beaconing_min_interval_sec:
            raise ConfigError("detection.beaconing_max_interval_sec must be >= beaconing_min_interval_sec")
        if not (0.0 <= self.detection.beaconing_max_cv <= 1.0):
            raise ConfigError("detection.beaconing_max_cv must be in [0, 1]")

        if self.alerting.webhook_url:
            parsed = urlparse(self.alerting.webhook_url)
            if parsed.scheme not in ("http", "https") or not parsed.netloc:
                raise ConfigError(
                    f"alerting.webhook_url must be a valid http(s) URL, got {self.alerting.webhook_url!r}"
                )
        if self.alerting.webhook_rate_limit_per_min < 1:
            raise ConfigError("alerting.webhook_rate_limit_per_min must be >= 1")


def _merge_section(dc_obj: Any, raw_section: Any, section_name: str) -> None:
    if raw_section is None:
        return
    if not isinstance(raw_section, dict):
        raise ConfigError(f"Section '{section_name}' must be a mapping")
    valid_keys = set(dc_obj.__dataclass_fields__.keys())
    unknown = set(raw_section.keys()) - valid_keys
    if unknown:
        raise ConfigError(f"Unknown keys in section '{section_name}': {sorted(unknown)}")
    for key, value in raw_section.items():
        setattr(dc_obj, key, value)


def load_config(config_path: str | Path | None = None) -> AppConfig:
    """Load AppConfig from YAML file (if provided/found) and environment overrides."""
    cfg = AppConfig()

    resolved_path: Path | None = None
    if config_path is not None:
        resolved_path = Path(os.path.expanduser(str(config_path)))
        if not resolved_path.is_file():
            raise ConfigError(f"Config file not found: {resolved_path}")
    else:
        env_cfg = os.environ.get("AGY_MON_CONFIG", "").strip()
        if env_cfg:
            candidate = Path(os.path.expanduser(env_cfg))
            if not candidate.is_file():
                raise ConfigError(f"Config file from AGY_MON_CONFIG not found: {candidate}")
            resolved_path = candidate

    if resolved_path is not None:
        try:
            raw = yaml.safe_load(resolved_path.read_text(encoding="utf-8")) or {}
        except yaml.YAMLError as exc:
            raise ConfigError(f"Invalid YAML in {resolved_path}: {exc}") from exc
        if not isinstance(raw, dict):
            raise ConfigError(f"Top-level YAML in {resolved_path} must be a mapping")

        sections = {
            "monitor": cfg.monitor,
            "proxy": cfg.proxy,
            "web": cfg.web,
            "storage": cfg.storage,
            "policy": cfg.policy,
            "detection": cfg.detection,
            "alerting": cfg.alerting,
        }
        unknown_top = set(raw.keys()) - set(sections.keys())
        if unknown_top:
            raise ConfigError(f"Unknown top-level config sections: {sorted(unknown_top)}")
        for name, target in sections.items():
            if name in raw:
                _merge_section(target, raw[name], name)

    # Environment overrides for quick scripting
    if env_db := os.environ.get("AGY_MON_DB"):
        cfg.storage.db_path = env_db
    if env_webhook := os.environ.get("AGY_MON_WEBHOOK_URL"):
        cfg.alerting.webhook_url = env_webhook

    cfg.validate()
    return cfg
