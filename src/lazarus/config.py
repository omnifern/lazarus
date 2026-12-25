from __future__ import annotations

import logging
import os
import re
from dataclasses import dataclass, field
from pathlib import Path

import yaml

logger = logging.getLogger("lazarus.config")


class ConfigError(Exception):
    pass


@dataclass
class Check:
    type: str
    timeout_seconds: float = 5.0
    port: int | None = None
    url: str | None = None
    name: str | None = None
    path: str | None = None
    max_percent: float = 90.0
    # http_health: the status codes that mean healthy; None is any 2xx
    expect_status: tuple[int, ...] | None = None
    # cert: fails when the certificate has fewer days than this left
    min_days: float = 14.0


@dataclass
class Remediation:
    on: str
    action: str
    service: str | None = None
    max_attempts: int = 1
    cooldown_seconds: float = 300.0


@dataclass
class Host:
    name: str
    address: str
    checks: list[Check]
    remediation: list[Remediation] = field(default_factory=list)
    ssh_user: str | None = None
    ssh_port: int | None = None


@dataclass
class Alerting:
    webhook: str | None = None


@dataclass
class Config:
    hosts: list[Host]
    poll_interval_seconds: float = 60.0
    alerting: Alerting = field(default_factory=Alerting)
    debounce: int = 2


_ENV_PATTERN = re.compile(r"\$\{(\w+)\}")
_REQUIRED_FIELD = {
    "reachable": "port",
    "http_health": "url",
    "service": "name",
    "disk": "path",
    "inodes": "path",
    "thinpool": "name",
    "zpool": "name",
    "memory": None,
    "load": None,
    "swap": None,
    "cert": None,
}


def _expand_env(value: str) -> str:
    def replace(match: re.Match[str]) -> str:
        var = match.group(1)
        if var not in os.environ:
            raise ConfigError(f"environment variable {var} is not set")
        return os.environ[var]

    return _ENV_PATTERN.sub(replace, value)


def _float_field(raw: dict, key: str, default: float, *, minimum: float, inclusive: bool) -> float:
    try:
        value = float(raw.get(key, default))
    except (TypeError, ValueError):
        raise ConfigError(f"{key} must be a number, got {raw.get(key)!r}") from None
    if value < minimum or (value == minimum and not inclusive):
        bound = f">= {minimum}" if inclusive else f"> {minimum}"
        raise ConfigError(f"{key} must be {bound}, got {value}")
    return value


def _int_field(raw: dict, key: str, default: int, *, minimum: int) -> int:
    try:
        value = int(raw.get(key, default))
    except (TypeError, ValueError):
        raise ConfigError(f"{key} must be an integer, got {raw.get(key)!r}") from None
    if value < minimum:
        raise ConfigError(f"{key} must be >= {minimum}, got {value}")
    return value


# The incident each check type opens when it fails: lazarus.detection opens them, and a
# remediation's `on` names one.
INCIDENT_TYPES = {
    "reachable": "host_unreachable",
    "http_health": "http_unhealthy",
    "service": "service_down",
    "disk": "disk_full",
    "inodes": "inodes_full",
    "thinpool": "thinpool_full",
    "zpool": "zpool_unhealthy",
    "memory": "memory_high",
    "load": "load_high",
    "swap": "swap_high",
    "cert": "cert_expiring",
}


def incident_target(check: Check) -> str | None:
    """What a check's incident is about; a remediation's `service` has to match it."""
    if check.type in ("service", "cert", "thinpool", "zpool"):
        return check.name
    if check.type in ("disk", "inodes"):
        return check.path
    return check.url or (str(check.port) if check.port else None)


def _parse_check(raw: dict) -> Check:
    ctype = raw.get("type")
    if ctype not in _REQUIRED_FIELD:
        raise ConfigError(f"unknown check type: {ctype!r}")
    required = _REQUIRED_FIELD[ctype]
    if required and raw.get(required) is None:
        raise ConfigError(f"{ctype} check requires a {required!r} field")
    return Check(
        type=ctype,
        timeout_seconds=_float_field(raw, "timeout_seconds", 5.0, minimum=0.0, inclusive=False),
        port=_port_field(raw, "port"),
        url=raw.get("url"),
        name=raw.get("name"),
        path=raw.get("path"),
        max_percent=_percent_field(raw, "max_percent", 90.0),
        expect_status=_status_field(raw),
        min_days=_float_field(raw, "min_days", 14.0, minimum=0.0, inclusive=True),
    )


def _status_field(raw: dict) -> tuple[int, ...] | None:
    """expect_status: one code or a list, e.g. 401 for a health URL behind auth.
    Redirects are followed before the status is read, so a 3xx is never seen."""
    v = raw.get("expect_status")
    if v is None:
        return None
    codes = v if isinstance(v, list) else [v]
    try:
        out = tuple(int(c) for c in codes)
    except (TypeError, ValueError):
        raise ConfigError(f"expect_status must be HTTP status codes, got {v!r}") from None
    if not out or any(not 100 <= c <= 599 for c in out):
        raise ConfigError(f"expect_status must be HTTP status codes (100-599), got {v!r}")
    return out


def _percent_field(raw: dict, key: str, default: float) -> float:
    value = _float_field(raw, key, default, minimum=0.0, inclusive=False)
    if value > 100:
        raise ConfigError(f"{key} must be <= 100, got {value}")
    return value


def _parse_remediation(raw: dict) -> Remediation:
    # YAML 1.1 parses a bare `on` key as boolean True, so accept either form.
    on = raw.get("on", raw.get(True))
    if on is None:
        raise ConfigError("remediation requires an 'on' field")
    if raw.get("action") is None:
        raise ConfigError("remediation requires an 'action' field")
    if on not in INCIDENT_TYPES.values():
        # a typo here ("service_dwn") matched no incident, so the remediation silently never ran
        known = ", ".join(sorted(INCIDENT_TYPES.values()))
        raise ConfigError(f"remediation 'on' must be one of {known}, got {on!r}")
    service = raw.get("service")
    return Remediation(
        on=on,
        action=raw["action"],
        # an incident's target is text, a reachable check's port too ("22"), and YAML reads
        # `service: 22` as a number that would never equal it
        service=None if service is None else str(service),
        max_attempts=_int_field(raw, "max_attempts", 1, minimum=1),
        cooldown_seconds=_float_field(raw, "cooldown_seconds", 300.0, minimum=0.0, inclusive=True),
    )


def _parse_host(raw: dict) -> Host:
    for required in ("name", "address"):
        if raw.get(required) is None:
            raise ConfigError(f"host requires a {required!r} field")
    # `remediation:` with every rule under it commented out is null in YAML, not an empty list
    checks = [_parse_check(c) for c in raw.get("checks") or []]
    if not checks:
        raise ConfigError(f"host {raw['name']!r} has no checks")
    remediation = [_parse_remediation(r) for r in raw.get("remediation") or []]
    opened = {INCIDENT_TYPES[c.type] for c in checks}
    for rule in remediation:
        if rule.on not in opened:
            raise ConfigError(
                f"host {raw['name']!r}: remediation on {rule.on!r} can never run, "
                f"no check on this host opens that incident"
            )
        targets = {incident_target(c) for c in checks if INCIDENT_TYPES[c.type] == rule.on}
        if rule.service is not None and rule.service not in targets:
            raise ConfigError(
                f"host {raw['name']!r}: remediation on {rule.on!r} for {rule.service!r} can "
                f"never run, no {rule.on} check on this host is for it"
            )
    return Host(
        name=raw["name"],
        address=raw["address"],
        checks=checks,
        remediation=remediation,
        ssh_user=raw.get("ssh_user"),
        ssh_port=_port_field(raw, "ssh_port"),
    )


def _port_field(raw: dict, key: str) -> int | None:
    if raw.get(key) is None:
        return None
    port = _int_field(raw, key, 0, minimum=1)
    if port > 65535:
        raise ConfigError(f"{key} must be <= 65535, got {port}")
    return port


def load_config(path: str | Path) -> Config:
    try:
        raw = yaml.safe_load(Path(path).read_text()) or {}
    except yaml.YAMLError as exc:
        raise ConfigError(f"invalid YAML: {exc}") from exc
    if not isinstance(raw, dict):
        raise ConfigError("config root must be a mapping")
    if not raw.get("hosts"):
        raise ConfigError("config must define at least one host")
    hosts = [_parse_host(h) for h in raw["hosts"]]
    seen: set[str] = set()
    for host in hosts:
        # state is kept by host name: a second host under the same name would share the
        # first's streaks, and one down and one up would reset each other every poll
        if host.name in seen:
            raise ConfigError(f"host name {host.name!r} is used twice; host names must be unique")
        seen.add(host.name)
    webhook = (raw.get("alerting") or {}).get("webhook")
    if isinstance(webhook, str):
        try:
            webhook = _expand_env(webhook)
        except ConfigError as exc:
            logger.warning("alerting disabled: %s", exc)
            webhook = None
    return Config(
        hosts=hosts,
        poll_interval_seconds=_float_field(
            raw, "poll_interval_seconds", 60.0, minimum=0.0, inclusive=False
        ),
        alerting=Alerting(webhook=webhook),
        debounce=_int_field(raw, "debounce", 2, minimum=1),
    )
