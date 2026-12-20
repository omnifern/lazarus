import pytest

from lazarus.checks import run_check
from lazarus.config import Check, ConfigError, Host, load_config
from lazarus.detection import INCIDENT_TYPES, _reason, check_key

# zpool list -H -o health,capacity tank
ZPOOL = "ONLINE\t45%\n"
ZPOOL_FULL = "ONLINE\t91%\n"
ZPOOL_DEGRADED = "DEGRADED\t45%\n"


def host():
    return Host(name="h", address="10.0.0.1", ssh_user="root", checks=[])


def zpool(**kw):
    return Check(type="zpool", name=kw.pop("name", "tank"), **kw)


def test_reads_zpool_list_for_the_pool():
    seen = []

    def runner(a, u, command, t):
        seen.append(command)
        return 0, ZPOOL

    res = run_check(host(), zpool(max_percent=80), runners={"zpool": runner})
    assert seen == ["zpool list -H -o health,capacity tank"]
    assert res.ok is True and res.unknown is False
    assert res.detail == {
        "name": "tank",
        "health": "ONLINE",
        "capacity_percent": 45,
        "max_percent": 80,
    }


def test_past_the_limit_fails_and_says_how_full():
    res = run_check(
        host(), zpool(max_percent=80), runners={"zpool": lambda a, u, c, t: (0, ZPOOL_FULL)}
    )
    assert res.ok is False and res.unknown is False
    assert _reason(res) == "91% used, limit 80%"


def test_a_degraded_pool_fails_with_room_to_spare():
    # a pool that lost a disk still serves reads and writes, so nothing else notices
    res = run_check(host(), zpool(), runners={"zpool": lambda a, u, c, t: (0, ZPOOL_DEGRADED)})
    assert res.ok is False and res.unknown is False
    assert _reason(res) == "pool is DEGRADED"


def test_a_missing_pool_is_unknown_with_its_words():
    out = "cannot open 'tank': no such pool"
    res = run_check(host(), zpool(), runners={"zpool": lambda a, u, c, t: (1, out)})
    assert res.ok is False and res.unknown is True and "no such pool" in res.error


def test_no_zpool_command_is_unknown_not_healthy():
    res = run_check(host(), zpool(), runners={"zpool": lambda a, u, c, t: (127, "")})
    assert res.ok is False and res.unknown is True and "127" in res.error


def test_opens_its_own_incident_named_by_the_pool():
    assert INCIDENT_TYPES["zpool"] == "zpool_unhealthy"
    assert check_key(zpool()) != check_key(zpool(name="backup"))


def test_a_zpool_check_needs_the_pool_name(tmp_path):
    cfg = tmp_path / "c.yaml"
    cfg.write_text("hosts:\n  - name: n\n    address: 10.0.0.2\n    checks:\n      - type: zpool\n")
    with pytest.raises(ConfigError, match="name"):
        load_config(cfg)
