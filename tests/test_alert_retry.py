import json
import textwrap

from lazarus import checks, cli
from lazarus.config import load_config
from lazarus.state import load_state


def _setup(tmp_path, monkeypatch, webhook="https://hooks.example/x"):
    cfg = tmp_path / "config.yaml"
    cfg.write_text(
        textwrap.dedent(f"""
        debounce: 1
        alerting:
          webhook: {webhook}
        hosts:
          - name: web
            address: 10.0.0.1
            checks:
              - type: service
                name: nginx
    """)
    )
    up = {"value": False}
    monkeypatch.setattr(
        cli,
        "run_check",
        lambda host, check, runners=None: checks.CheckResult(
            type="service", ok=up["value"], detail={"name": check.name}
        ),
    )
    return load_config(cfg), up


def test_a_firing_alert_the_webhook_refused_is_sent_on_the_next_poll(tmp_path, monkeypatch):
    config, _ = _setup(tmp_path, monkeypatch)
    sent, hook_up = [], {"value": False}

    def send(webhook, payload, **k):
        if hook_up["value"]:
            sent.append(payload["content"])
        return hook_up["value"]

    monkeypatch.setattr(cli, "send_alert", send)
    state_path = tmp_path / "state.json"
    states = {}
    cli.run_cycle(config, states, dry_run=False, state_path=state_path)
    assert sent == []
    # the poller restarts between polls: what wasn't sent is in the state file
    states = load_state(state_path)
    hook_up["value"] = True
    cli.run_cycle(config, states, dry_run=False, state_path=state_path)
    assert sent == ["[FIRING] web: service_down (nginx)"]
    cli.run_cycle(config, states, dry_run=False, state_path=state_path)
    assert len(sent) == 1  # once it's out, never again


def test_an_incident_from_an_older_state_file_is_not_alerted_again(tmp_path, monkeypatch):
    config, _ = _setup(tmp_path, monkeypatch)
    sent = []
    monkeypatch.setattr(cli, "send_alert", lambda w, p, **k: sent.append(p["content"]) or True)
    state_path = tmp_path / "state.json"
    states = {}
    cli.run_cycle(config, states, dry_run=False, state_path=state_path)
    data = json.loads(state_path.read_text())
    for host in data["hosts"]:
        for inc in host["open_incidents"]:
            del inc["alerted"]  # written before alerts were tracked
    state_path.write_text(json.dumps(data))
    assert '"alerted"' not in state_path.read_text()
    cli.run_cycle(config, load_state(state_path), dry_run=False, state_path=state_path)
    assert len(sent) == 1


def test_no_webhook_tries_nothing_again(tmp_path, monkeypatch):
    config, _ = _setup(tmp_path, monkeypatch, webhook="''")
    calls = []
    monkeypatch.setattr(cli, "send_alert", lambda w, p, **k: calls.append(p) and False)
    states = {}
    for _ in range(3):
        cli.run_cycle(config, states, dry_run=False, state_path=tmp_path / "state.json")
    assert len(calls) == 1  # the opening one, which logs that no webhook is set
