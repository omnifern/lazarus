from __future__ import annotations

from dataclasses import dataclass, field

from lazarus.checks import CheckResult
from lazarus.config import INCIDENT_TYPES, Check, incident_target

__all__ = ["INCIDENT_TYPES"]


@dataclass
class Incident:
    host: str
    type: str
    check_key: str
    target: str | None
    opened_at: float
    attempts: int = 0
    last_attempt: float | None = None
    reason: str | None = None
    # Whether its FIRING alert got out. One that didn't is sent again each poll; an incident from a
    # state file written before this was kept is taken as alerted, so an upgrade doesn't repeat it.
    alerted: bool = True


@dataclass
class Event:
    kind: str  # "opened" | "closed"
    incident: Incident


@dataclass
class HostState:
    name: str
    status: str = "healthy"
    confirmed_ok: dict[str, bool] = field(default_factory=dict)
    pending: dict[str, int] = field(default_factory=dict)
    incidents: dict[str, Incident] = field(default_factory=dict)
    # Closed incidents whose RESOLVED alert the webhook refused, one per check: sent again each poll
    unsent_resolved: dict[str, Incident] = field(default_factory=dict)


def check_key(check: Check) -> str:
    key = f"{check.type}:{check.name or check.path or check.url or check.port or ''}"
    # One name served on two ports (443 and Proxmox's 8006) is two certificates; keyed alike, a
    # passing one reset the failing one's streak every poll and its incident never opened.
    if check.type == "cert" and check.name and check.port not in (None, 443):
        key += f":{check.port}"
    return key


def forget_removed(state: HostState, checks: list[Check]) -> list[Incident]:
    """Drop what the state holds for checks the host no longer has, and return the incidents
    dropped. Nothing observes them again, so they could never close: an incident would stay
    open in status and metrics, and keep run-once exiting 1, for as long as the state lived."""
    keys = {check_key(c) for c in checks}
    for held in (state.confirmed_ok, state.pending):
        for key in [k for k in held if k not in keys]:
            del held[key]
    return [state.incidents.pop(k) for k in [k for k in state.incidents if k not in keys]]


def _reason(result: CheckResult) -> str | None:
    """Why the check failed, in a few words, for the alert."""
    d = result.detail or {}
    if "load_5m" in d:
        # A load isn't space "used": say the load and the cores it was measured against
        return (
            f"5-minute load {d['load_5m']:g} on {d['cores']} cores ({d['used_percent']}%), "
            f"limit {d['max_percent']:g}%"
        )
    if "used_percent" in d:
        return f"{d['used_percent']}% used, limit {d['max_percent']:g}%"
    if "data_percent" in d:
        # A thin pool fills on its data or its metadata; say the one past the limit (or the fuller)
        part, pct = max(
            ("data", d["data_percent"]), ("metadata", d["metadata_percent"]), key=lambda x: x[1]
        )
        return f"pool {part} {pct:g}% used, limit {d['max_percent']:g}%"
    if "days_left" in d:
        return f"certificate expires in {d['days_left']} days, limit {d['min_days']:g}"
    if "status_code" in d:
        return f"HTTP {d['status_code']}"
    return result.error or d.get("output") or None


def evaluate(
    state: HostState,
    observations: list[tuple[Check, CheckResult]],
    debounce: int,
    now: float,
) -> list[Event]:
    events: list[Event] = []
    for check, result in observations:
        key = check_key(check)
        if result.unknown:
            # No reading this poll (e.g. the host is unreachable): it can't
            # confirm a problem or a recovery, so the streak waits for a real one.
            continue
        if result.ok == state.confirmed_ok.get(key, True):
            state.pending[key] = 0
            continue
        state.pending[key] = state.pending.get(key, 0) + 1
        if state.pending[key] < debounce:
            continue
        state.confirmed_ok[key] = result.ok
        state.pending[key] = 0
        if result.ok:
            incident = state.incidents.pop(key, None)
            if incident is not None:
                events.append(Event("closed", incident))
        else:
            incident = Incident(
                host=state.name,
                type=INCIDENT_TYPES[check.type],
                check_key=key,
                target=incident_target(check),
                opened_at=now,
                reason=_reason(result),
                alerted=False,
            )
            state.incidents[key] = incident
            events.append(Event("opened", incident))
    state.status = _derive_status(state, observations)
    return events


def _derive_status(state: HostState, observations: list[tuple[Check, CheckResult]]) -> str:
    def failing(predicate) -> bool:
        return any(
            not state.confirmed_ok.get(check_key(c), True) for c, _ in observations if predicate(c)
        )

    if failing(lambda c: c.type == "reachable"):
        return "down"
    if failing(lambda c: c.type != "reachable"):
        return "degraded"
    return "healthy"
