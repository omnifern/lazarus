import pytest

from lazarus.checks import run_check
from lazarus.config import Check, ConfigError, Host, load_config
from lazarus.detection import INCIDENT_TYPES, check_key

# lvs --noheadings --nosuffix -o data_percent,metadata_percent pve/data
LVS = "  85.38 3.12\n"
LVS_META = "  41.00 97.50\n"
# A plain (not thin) LV has no data_percent: lvs prints an empty field
LVS_PLAIN = "  \n"


def host():
    return Host(name="h", address="10.0.0.1", ssh_user="root", checks=[])


def thinpool(**kw):
    return Check(type="thinpool", name=kw.pop("name", "pve/data"), **kw)


def test_reads_lvs_for_the_pool_and_fails_past_the_limit():
    seen = []

    def runner(a, u, command, t):
        seen.append(command)
        return 0, LVS

    res = run_check(host(), thinpool(max_percent=80), runners={"thinpool": runner})
    assert seen == ["lvs --noheadings --nosuffix -o data_percent,metadata_percent pve/data"]
    assert res.ok is False and res.unknown is False
    assert res.detail == {
        "name": "pve/data",
        "data_percent": 85.38,
        "metadata_percent": 3.12,
        "max_percent": 80,
    }


def test_under_the_limit_is_ok():
    res = run_check(
        host(), thinpool(max_percent=90), runners={"thinpool": lambda a, u, c, t: (0, LVS)}
    )
    assert res.ok is True


def test_full_metadata_fails_even_with_data_to_spare():
    # a thin pool whose metadata fills goes read-only, whatever its data says
    res = run_check(
        host(), thinpool(max_percent=90), runners={"thinpool": lambda a, u, c, t: (0, LVS_META)}
    )
    assert res.ok is False


def test_a_volume_that_is_not_a_thin_pool_is_unknown_not_healthy():
    res = run_check(host(), thinpool(), runners={"thinpool": lambda a, u, c, t: (0, LVS_PLAIN)})
    assert res.ok is False and res.unknown is True


def test_lvs_refused_is_unknown_with_its_words():
    out = "  WARNING: Running as a non-root user. Functionality may be unavailable.\n"
    res = run_check(host(), thinpool(), runners={"thinpool": lambda a, u, c, t: (5, out)})
    assert res.ok is False and res.unknown is True and "non-root" in res.error


def test_opens_its_own_incident_named_by_the_pool():
    assert INCIDENT_TYPES["thinpool"] == "thinpool_full"
    assert check_key(thinpool()) != check_key(thinpool(name="vg0/pool"))


def test_a_thinpool_check_needs_the_pool_name(tmp_path):
    cfg = tmp_path / "c.yaml"
    cfg.write_text(
        "hosts:\n  - name: n\n    address: 10.0.0.2\n    checks:\n      - type: thinpool\n"
    )
    with pytest.raises(ConfigError, match="name"):
        load_config(cfg)
