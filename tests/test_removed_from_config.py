import json

from lazarus import checks, cli
from lazarus.config import Check, Config, Host
from lazarus.detection import HostState, Incident, check_key, evaluate, forget_removed


def failing(check):
    return checks.CheckResult(type=check.type, ok=False, detail={"path": check.path})


def opened_on(state, check):
    evaluate(state, [(check, failing(check))], debounce=1, now=0.0)
    assert check_key(check) in state.incidents


def test_a_removed_check_drops_its_incident_and_streak():
    disk, tmp = Check(type="disk", path="/"), Check(type="disk", path="/tmp")
    state = HostState(name="nas")
    opened_on(state, disk)
    opened_on(state, tmp)
    state.pending[check_key(tmp)] = 1

    dropped = forget_removed(state, [disk])
    assert [i.check_key for i in dropped] == ["disk:/tmp"]
    assert list(state.incidents) == ["disk:/"]
    assert check_key(tmp) not in state.confirmed_ok and check_key(tmp) not in state.pending
    assert forget_removed(state, [disk]) == []


def test_a_check_put_back_opens_again_instead_of_staying_confirmed_failing():
    tmp = Check(type="disk", path="/tmp")
    state = HostState(name="nas")
    opened_on(state, tmp)
    forget_removed(state, [])
    opened_on(state, tmp)


def test_run_cycle_forgets_removed_hosts_and_checks(tmp_path, monkeypatch):
    disk = Check(type="disk", path="/")
    config = Config(hosts=[Host(name="nas", address="nas.example.com", checks=[disk])], debounce=1)
    monkeypatch.setattr(
        cli, "run_check", lambda host, check, runners=None: checks.CheckResult(check.type, True)
    )
    monkeypatch.setattr(cli, "send_alert", lambda *a, **k: True)
    stale = Incident(
        host="nas", type="disk_full", check_key="disk:/srv", target="/srv", opened_at=0
    )
    nas = HostState(name="nas", confirmed_ok={"disk:/srv": False}, incidents={"disk:/srv": stale})
    old = HostState(name="old-box", status="down", incidents={"reachable:22": stale})
    states = {"nas": nas, "old-box": old}
    state_path = tmp_path / "state.json"

    assert cli.run_cycle(config, states, dry_run=True, state_path=state_path) == 0
    assert list(states) == ["nas"] and nas.incidents == {}
    saved = json.loads(state_path.read_text())["hosts"]
    assert [(h["name"], h["open_incidents"]) for h in saved] == [("nas", [])]
