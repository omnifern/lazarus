import logging
import os
import textwrap
from pathlib import Path

from lazarus import checks, cli, remediation
from lazarus.config import load_config


def test_down_remediate_recover_closes(tmp_path, monkeypatch):
    cfg_path = tmp_path / "config.yaml"
    cfg_path.write_text(
        textwrap.dedent("""
        debounce: 1
        hosts:
          - name: web
            address: 10.0.0.1
            checks:
              - type: service
                name: friday
            remediation:
              - on: service_down
                service: friday
                action: systemctl restart friday
                max_attempts: 2
                cooldown_seconds: 0
    """)
    )
    config = load_config(cfg_path)
    state_path = tmp_path / "state.json"

    service_ok = {"value": False}
    remediations = []
    alerts = []

    monkeypatch.setattr(
        cli,
        "run_check",
        lambda host, check, runners=None: checks.CheckResult(
            type="service", ok=service_ok["value"], detail={"name": check.name}
        ),
    )
    monkeypatch.setattr(
        cli, "send_alert", lambda webhook, payload, **k: alerts.append(payload) or True
    )
    monkeypatch.setattr(
        remediation,
        "ssh_run",
        lambda address, user, command, timeout: remediations.append(command) or (0, "ok"),
    )

    clock = {"t": 0.0}

    def now():
        clock["t"] += 1.0
        return clock["t"]

    states = {}
    code = cli.run_cycle(config, states, dry_run=False, state_path=state_path, now_fn=now)
    assert code == 1
    assert states["web"].status == "degraded"
    assert remediations == ["systemctl restart friday"]
    assert any(a["state"] == "opened" for a in alerts)

    service_ok["value"] = True
    code = cli.run_cycle(config, states, dry_run=False, state_path=state_path, now_fn=now)
    assert code == 0
    assert states["web"].status == "healthy"
    assert any(a["state"] == "closed" for a in alerts)


def test_readme_demo_opens_service_down_through_the_stand_in_ssh(tmp_path, monkeypatch, caplog):
    demo = Path(__file__).resolve().parent.parent / "docs" / "demo"
    monkeypatch.delenv("DISCORD_WEBHOOK_URL", raising=False)
    monkeypatch.setenv("PATH", f"{demo / 'bin'}{os.pathsep}{os.environ.get('PATH', '')}")

    def unresolvable(*args, **kwargs):
        raise OSError("friday.example.com does not resolve")

    # the name never resolves; fail these here rather than ask DNS from a test
    monkeypatch.setitem(checks.DEFAULT_RUNNERS, "reachable", unresolvable)
    monkeypatch.setitem(checks.DEFAULT_RUNNERS, "http_health", unresolvable)

    config = load_config(demo / "config.yaml")
    states = {}
    state_path = tmp_path / "state.json"
    with caplog.at_level(logging.INFO):
        assert cli.run_cycle(config, states, dry_run=True, state_path=state_path) == 0
        assert states["friday-nuc"].status == "healthy"
        assert cli.run_cycle(config, states, dry_run=True, state_path=state_path) == 1

    opened = sorted(i.type for i in states["friday-nuc"].incidents.values())
    assert opened == ["host_unreachable", "http_unhealthy", "service_down"]
    assert "[dry-run] would run on friday-nuc: systemctl restart friday" in caplog.text


def test_a_service_seen_up_again_is_not_restarted_while_its_incident_closes(tmp_path, monkeypatch):
    cfg = tmp_path / "config.yaml"
    cfg.write_text(
        textwrap.dedent("""
        debounce: 2
        hosts:
          - name: web
            address: 10.0.0.1
            checks:
              - type: service
                name: nginx
            remediation:
              - on: service_down
                action: systemctl restart nginx
                max_attempts: 3
                cooldown_seconds: 60
    """)
    )
    config = load_config(cfg)
    clock = {"t": 0.0}
    up = {"value": False}
    restarts = []
    monkeypatch.setattr(
        cli,
        "run_check",
        lambda host, check, runners=None: checks.CheckResult(type="service", ok=up["value"]),
    )
    monkeypatch.setattr(
        remediation, "ssh_run", lambda *a, **k: restarts.append(clock["t"]) or (0, "")
    )
    states = {}

    def poll():
        clock["t"] += 60
        cli.run_cycle(
            config, states, False, state_path=tmp_path / "s.json", now_fn=lambda: clock["t"]
        )

    poll()
    poll()
    assert restarts == [120.0]
    up["value"] = True
    poll()  # up, but the incident waits for a second pass: the restart worked, so no other
    assert restarts == [120.0]
    up["value"] = False
    poll()  # down again before it closed: the next attempt is due
    assert restarts == [120.0, 240.0]
