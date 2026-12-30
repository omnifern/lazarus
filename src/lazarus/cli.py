from __future__ import annotations

import argparse
import json
import logging
import sys
import time
from datetime import UTC, datetime
from pathlib import Path

from lazarus.alerter import format_alert, send_alert
from lazarus.checks import run_check
from lazarus.config import Config, ConfigError, load_config
from lazarus.detection import Event, HostState, check_key, evaluate, forget_removed
from lazarus.metrics import make_server as make_metrics_server
from lazarus.metrics import render as render_metrics
from lazarus.remediation import find_rule, remediate, should_remediate
from lazarus.state import load_state, write_state

logger = logging.getLogger("lazarus")

STATE_PATH = Path("lazarus-state.json")


def _now_iso() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def run_cycle(
    config: Config,
    states: dict[str, HostState],
    dry_run: bool,
    state_path: Path = STATE_PATH,
    now_fn=time.time,
) -> int:
    any_incident = False
    results_by_host: dict[str, list] = {}
    configured = {host.name for host in config.hosts}
    for name in [n for n in states if n not in configured]:
        logger.info("forgetting host %s: it is no longer in the config", name)
        del states[name]
    for host in config.hosts:
        observations = [(check, run_check(host, check)) for check in host.checks]
        state = states.setdefault(host.name, HostState(name=host.name))
        for incident in forget_removed(state, host.checks):
            logger.info(
                "dropped %s on %s: its check is no longer in the config", incident.type, host.name
            )
        if config.alerting.webhook:
            # The same for a refused RESOLVED: whoever heard it was down never heard it's back.
            # It goes first, so a check that failed again since still reads RESOLVED, then FIRING
            for key, incident in list(state.unsent_resolved.items()):
                if send_alert(config.alerting.webhook, format_alert(Event("closed", incident))):
                    del state.unsent_resolved[key]
            # A FIRING alert the webhook refused (down, rate-limited) was never sent again: the
            # incident stayed open with nobody told, until its RESOLVED arrived on its own
            for incident in state.incidents.values():
                if not incident.alerted:
                    incident.alerted = send_alert(
                        config.alerting.webhook, format_alert(Event("opened", incident))
                    )
        for event in evaluate(state, observations, config.debounce, now_fn()):
            sent = send_alert(config.alerting.webhook, format_alert(event))
            if event.kind == "opened":
                event.incident.alerted = sent
            elif not sent and event.incident.alerted and config.alerting.webhook:
                state.unsent_resolved[event.incident.check_key] = event.incident
            logger.info("%s %s on %s", event.kind, event.incident.type, host.name)
        passed = {check_key(check) for check, result in observations if result.ok}
        for incident in state.incidents.values():
            if incident.check_key in passed:
                # Back up, and open only until debounce confirms it: acting now would restart
                # a service that has just recovered
                continue
            rule = find_rule(host, incident)
            if rule and should_remediate(incident, rule, now_fn()):
                remediate(host, incident, rule, now_fn(), dry_run)
        results_by_host[host.name] = [r for _, r in observations]
        logger.info("host %s: %s", host.name, state.status)
        any_incident = any_incident or bool(state.incidents)
    write_state(state_path, states, results_by_host, _now_iso())
    return 1 if any_incident else 0


def _when(epoch: float) -> str:
    return datetime.fromtimestamp(epoch, UTC).strftime("%Y-%m-%d %H:%M:%SZ")


def show_status(state_path: Path, out=sys.stdout) -> int:
    """The last poll as the state file has it, without polling anything.

    Prints each host's status and its open incidents. Returns 0 when nothing is
    open, 1 when something is, 2 when there's no readable state yet.
    """
    try:
        data = json.loads(state_path.read_text())
        hosts = data["hosts"]
    except FileNotFoundError:
        print(f"no state at {state_path} yet; run `lazarus run-once` first", file=out)
        return 2
    except (OSError, ValueError, KeyError, TypeError) as exc:
        print(f"can't read {state_path}: {exc}", file=out)
        return 2
    print(f"last poll: {data.get('timestamp') or 'unknown'}", file=out)
    open_any = False
    for host in hosts:
        print(f"{host.get('name')}: {host.get('status', 'unknown')}", file=out)
        for inc in host.get("open_incidents", []):
            open_any = True
            target = f" ({inc['target']})" if inc.get("target") else ""
            reason = f": {inc['reason']}" if inc.get("reason") else ""
            tries = f", {inc['attempts']} remediation attempt(s)" if inc.get("attempts") else ""
            since = _when(inc["opened_at"])
            print(f"  open {inc.get('type')}{target}{reason} since {since}{tries}", file=out)
    return 1 if open_any else 0


def _metrics_state(state_path: Path) -> dict | None:
    try:
        data = json.loads(state_path.read_text())
        if not isinstance(data, dict) or not isinstance(data.get("hosts"), list):
            raise ValueError("no hosts list")
    except (OSError, ValueError):
        return None
    return data


def show_metrics(state_path: Path, out=sys.stdout) -> int:
    """The last poll as Prometheus text (lazarus.metrics), without polling anything.

    Returns 0 when the state was read, 2 when it wasn't; the text is printed either way.
    """
    data = _metrics_state(state_path)
    out.write(render_metrics(data))
    return 0 if data is not None else 2


def parse_listen(value: str) -> tuple[str, int]:
    """'[HOST]:PORT' or 'PORT' -> (host, port); an empty host listens on every interface."""
    host, _, port = value.rpartition(":")
    if not port.isdigit() or not 0 < int(port) < 65536:
        raise ValueError(f"--listen wants [HOST]:PORT, got {value!r}")
    return host, int(port)


def serve_metrics(state_path: Path, host: str, port: int) -> int:
    """Serve show_metrics' text at http://HOST:PORT/metrics, reading the state file per scrape."""
    try:
        server = make_metrics_server(host, port, lambda: render_metrics(_metrics_state(state_path)))
    except OSError as exc:
        print(f"can't listen on {host or '*'}:{port}: {exc}", file=sys.stderr)
        return 2
    print(f"serving metrics on http://{host or '*'}:{port}/metrics", file=sys.stderr)
    with server:
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass
    return 0


def check_config(path: str, out=None) -> int:
    """Load and validate the config the way run-once would, poll nothing, and say what it found.

    Exit 0 when it is valid, 2 when it isn't (the error is printed), so CI or a deploy can
    run it first."""
    out = out or sys.stdout
    try:
        config = load_config(path)
    except (ConfigError, OSError) as exc:
        print(f"config error: {exc}", file=out)
        return 2
    checks = sum(len(h.checks) for h in config.hosts)
    fixes = sum(len(h.remediation) for h in config.hosts)
    print(
        f"config ok: {len(config.hosts)} host(s), {checks} check(s), {fixes} remediation(s), "
        f"poll every {config.poll_interval_seconds:g}s, debounce {config.debounce}",
        file=out,
    )
    if not config.alerting.webhook:
        print("no alerting webhook: state changes are only logged", file=out)
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="lazarus")
    parser.add_argument(
        "command", choices=["run-once", "daemon", "status", "metrics", "check-config"]
    )
    parser.add_argument("--config")
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--state", default=str(STATE_PATH))
    parser.add_argument("--listen", metavar="[HOST]:PORT", help="metrics: serve over HTTP")
    args = parser.parse_args(argv)

    if args.listen and args.command != "metrics":
        parser.error("--listen only goes with metrics")
    if args.command == "status":  # reads the state file only; needs no config
        return show_status(Path(args.state))
    if args.command == "metrics":
        if not args.listen:
            return show_metrics(Path(args.state))
        try:
            host, port = parse_listen(args.listen)
        except ValueError as exc:
            parser.error(str(exc))
        return serve_metrics(Path(args.state), host, port)
    if not args.config:
        parser.error("--config is required for run-once, daemon and check-config")
    if args.command == "check-config":
        return check_config(args.config)

    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")

    try:
        config = load_config(args.config)
    except (ConfigError, OSError) as exc:
        logger.error("config error: %s", exc)
        return 2

    state_path = Path(args.state)
    states = load_state(state_path)

    if args.command == "run-once":
        return run_cycle(config, states, args.dry_run, state_path)

    while True:
        run_cycle(config, states, args.dry_run, state_path)
        time.sleep(config.poll_interval_seconds)


if __name__ == "__main__":
    sys.exit(main())
