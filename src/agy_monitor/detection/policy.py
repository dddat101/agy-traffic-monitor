"""Policy-based anomaly rules: allowlist/denylist, ports, raw IPs, child-process egress."""

from __future__ import annotations

from fnmatch import translate as fnmatch_translate
from functools import lru_cache
import ipaddress
import re

from agy_monitor.config import PolicyConfig
from agy_monitor.models import AnomalyAlert, ConnectionRecord, new_id, utc_now_iso

IPAddr = ipaddress.IPv4Address | ipaddress.IPv6Address
IPv4Net = ipaddress.IPv4Network
IPv6Net = ipaddress.IPv6Network


@lru_cache(maxsize=4096)
def _parse_ip_cached(ip_str: str) -> IPAddr | None:
    if not ip_str:
        return None
    try:
        return ipaddress.ip_address(ip_str)
    except ValueError:
        return None


def _split_networks(cidrs: list[str]) -> tuple[tuple[IPv4Net, ...], tuple[IPv6Net, ...]]:
    v4: list[IPv4Net] = []
    v6: list[IPv6Net] = []
    for entry in cidrs:
        net = ipaddress.ip_network(entry, strict=False)
        if isinstance(net, ipaddress.IPv4Network):
            v4.append(net)
        else:
            v6.append(net)
    return tuple(v4), tuple(v6)


def _compile_domain_patterns(patterns: list[str]) -> tuple[tuple[str, re.Pattern[str]], ...]:
    compiled: list[tuple[str, re.Pattern[str]]] = []
    for pat in patterns:
        pat_l = pat.lower().rstrip(".")
        if pat_l.startswith("*."):
            # Match both subdomain (*.example.com) and bare domain (example.com)
            bare = re.escape(pat_l[2:])
            glob_re = fnmatch_translate(pat_l)
            rx = re.compile(rf"(?:{glob_re})|(?:^{bare}\Z)")
        else:
            rx = re.compile(fnmatch_translate(pat_l))
        compiled.append((pat, rx))
    return tuple(compiled)


def _match_ip_obj(
    addr: IPAddr | None,
    v4_nets: tuple[IPv4Net, ...],
    v6_nets: tuple[IPv6Net, ...],
) -> str | None:
    if addr is None:
        return None
    if isinstance(addr, ipaddress.IPv4Address):
        for net in v4_nets:
            if addr in net:
                return str(net)
    else:
        for net in v6_nets:
            if addr in net:
                return str(net)
    return None


class PolicyMatcher:
    """Evaluates static destination, port, raw-IP, and child-process egress policies."""

    def __init__(self, config: PolicyConfig | None = None) -> None:
        self.config = config or PolicyConfig()
        self._allowed_v4, self._allowed_v6 = _split_networks(self.config.allowed_cidrs)
        self._denied_v4, self._denied_v6 = _split_networks(self.config.denied_cidrs)
        self._allowed_domain_res = _compile_domain_patterns(self.config.allowed_domains)
        self._denied_domain_res = _compile_domain_patterns(self.config.denied_domains)
        self._allowed_ports = frozenset(self.config.allowed_ports)
        self._allowed_child_names = frozenset(c.lower() for c in self.config.allowed_child_processes)
        self._allowed_ports_sorted = sorted(self._allowed_ports)
        # Small per-instance bounded caches for repeated host/IP checks
        self._allowed_host_cache: dict[str, str | None] = {}
        self._denied_host_cache: dict[str, str | None] = {}

    @staticmethod
    def _match_domain_cached(
        host: str,
        patterns: tuple[tuple[str, re.Pattern[str]], ...],
        cache: dict[str, str | None],
    ) -> str | None:
        if not host or not patterns:
            return None
        host_l = host.lower().rstrip(".")
        if host_l in cache:
            return cache[host_l]
        matched: str | None = None
        for orig_pat, rx in patterns:
            if rx.match(host_l):
                matched = orig_pat
                break
        if len(cache) >= 2048:
            cache.clear()
        cache[host_l] = matched
        return matched

    def evaluate(self, record: ConnectionRecord) -> list[AnomalyAlert]:
        alerts: list[AnomalyAlert] = []
        now: str | None = None

        def _ts() -> str:
            nonlocal now
            if now is None:
                now = utc_now_iso()
            return now

        dest = record.destination
        host = record.remote_host.strip()
        ip = record.remote_ip.strip()
        addr = _parse_ip_cached(ip)

        # 1. Explicit denylist always takes precedence (even over loopback/allowlist)
        denied_domain = self._match_domain_cached(host, self._denied_domain_res, self._denied_host_cache)
        denied_cidr = _match_ip_obj(addr, self._denied_v4, self._denied_v6)
        if denied_domain or denied_cidr:
            alerts.append(
                self._make_alert(
                    record,
                    _ts(),
                    severity="critical",
                    rule_id="DENYLIST_DESTINATION",
                    title=f"Connection to denylisted destination {dest}",
                    description=(
                        f"Process '{record.process_name}' ({record.process_role}, pid={record.pid}) "
                        f"connected to denylisted target {dest}:{record.remote_port}."
                    ),
                    evidence={
                        "matched_domain": denied_domain,
                        "matched_cidr": denied_cidr,
                        "protocol": record.protocol,
                    },
                )
            )
            return alerts

        # Exempt loopback when policy.allow_loopback is True
        if self.config.allow_loopback:
            if (addr is not None and addr.is_loopback) or (host and host.lower().rstrip(".") == "localhost"):
                return alerts

        allowed_domain = self._match_domain_cached(host, self._allowed_domain_res, self._allowed_host_cache)
        allowed_cidr = _match_ip_obj(addr, self._allowed_v4, self._allowed_v6)
        is_allowed_dest = bool(allowed_domain or allowed_cidr)

        # 2. Unknown destination outside allowlist
        if not is_allowed_dest:
            severity = "high" if record.process_role != "agy-core" else "medium"
            alerts.append(
                self._make_alert(
                    record,
                    _ts(),
                    severity=severity,
                    rule_id="UNKNOWN_DESTINATION",
                    title=f"Connection to non-allowlisted destination {dest}",
                    description=(
                        f"Process '{record.process_name}' ({record.process_role}, pid={record.pid}) "
                        f"connected to {dest}:{record.remote_port}, which is not in the configured allowlist."
                    ),
                    evidence={
                        "remote_host": host,
                        "remote_ip": ip,
                        "remote_port": record.remote_port,
                        "protocol": record.protocol,
                    },
                )
            )

        # 3. Raw IP connection (no known hostname and not in allowed CIDRs)
        if self.config.flag_raw_ip_connections and not host and not allowed_cidr:
            alerts.append(
                self._make_alert(
                    record,
                    _ts(),
                    severity="medium",
                    rule_id="RAW_IP_CONNECTION",
                    title=f"Direct raw-IP connection to {ip}:{record.remote_port}",
                    description=(
                        f"Process '{record.process_name}' ({record.process_role}) connected directly "
                        f"to raw IP {ip}:{record.remote_port} without a resolved/proxied hostname."
                    ),
                    evidence={
                        "remote_ip": ip,
                        "remote_port": record.remote_port,
                        "source": record.source,
                    },
                )
            )

        # 4. Unusual destination port
        if self._allowed_ports and record.remote_port not in self._allowed_ports:
            alerts.append(
                self._make_alert(
                    record,
                    _ts(),
                    severity="medium",
                    rule_id="UNUSUAL_PORT",
                    title=f"Outbound connection on unusual port {record.remote_port}",
                    description=(
                        f"Process '{record.process_name}' ({record.process_role}) connected to "
                        f"{dest}:{record.remote_port} (allowed ports: {self._allowed_ports_sorted})."
                    ),
                    evidence={
                        "remote_port": record.remote_port,
                        "allowed_ports": self._allowed_ports_sorted,
                        "protocol": record.protocol,
                    },
                )
            )

        # 5. Unexpected child-process external egress
        if self.config.flag_unexpected_child_egress and record.process_role != "agy-core":
            proc_allowed = (
                record.process_role.lower() in self._allowed_child_names
                or record.process_name.lower() in self._allowed_child_names
            )
            if not proc_allowed and not is_allowed_dest:
                alerts.append(
                    self._make_alert(
                        record,
                        _ts(),
                        severity="high",
                        rule_id="UNEXPECTED_CHILD_EGRESS",
                        title=f"Unexpected child process egress: {record.process_name} -> {dest}",
                        description=(
                            f"Spawned child process '{record.process_name}' (role={record.process_role}, "
                            f"pid={record.pid}, cmd='{record.cmdline[:120]}') initiated external "
                            f"connection to {dest}:{record.remote_port}."
                        ),
                        evidence={
                            "cmdline": record.cmdline,
                            "process_role": record.process_role,
                            "remote_host": host,
                            "remote_ip": ip,
                            "remote_port": record.remote_port,
                        },
                    )
                )

        return alerts

    @staticmethod
    def _make_alert(
        record: ConnectionRecord,
        timestamp: str,
        *,
        severity: str,
        rule_id: str,
        title: str,
        description: str,
        evidence: dict[str, object],
    ) -> AnomalyAlert:
        return AnomalyAlert(
            alert_id=new_id("alrt_"),
            timestamp=timestamp,
            severity=severity,
            rule_id=rule_id,
            title=title,
            description=description,
            destination=record.destination,
            remote_ip=record.remote_ip,
            remote_port=record.remote_port,
            pid=record.pid,
            process_name=record.process_name,
            process_role=record.process_role,
            source=record.source,
            evidence=evidence,
        )
