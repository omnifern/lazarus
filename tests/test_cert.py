import ssl

import pytest

from lazarus.checks import run_check
from lazarus.config import Check, ConfigError, Host, _parse_check
from lazarus.detection import _reason, check_key


def host():
    return Host(name="h", address="10.0.0.1", checks=[])


def cert(**kw):
    return Check(type="cert", **kw)


def test_connects_to_443_with_the_hosts_address_as_the_name_by_default():
    seen = []

    def runner(address, port, server_name, timeout):
        seen.append((address, port, server_name))
        return 60.5

    res = run_check(host(), cert(), runners={"cert": runner})
    assert seen == [("10.0.0.1", 443, "10.0.0.1")]
    assert res.ok is True
    assert res.detail == {"name": "10.0.0.1", "days_left": 60, "min_days": 14.0}


def test_fewer_days_than_min_days_fails_with_a_reason():
    res = run_check(
        host(),
        cert(name="nas.example.com", port=8443, min_days=30),
        runners={"cert": lambda a, p, n, t: 9.2},
    )
    assert res.ok is False and res.unknown is False
    assert _reason(res) == "certificate expires in 9 days, limit 30"


def test_a_refused_certificate_is_a_failing_reading_not_unknown():
    def runner(a, p, n, t):
        err = ssl.SSLCertVerificationError("certificate verify failed")
        err.verify_message = "certificate has expired"
        raise err

    res = run_check(host(), cert(), runners={"cert": runner})
    assert res.ok is False and res.unknown is False
    assert res.error == "certificate has expired"


def test_no_connection_is_unknown_not_an_expiring_certificate():
    def runner(a, p, n, t):
        raise ConnectionRefusedError("refused")

    res = run_check(host(), cert(), runners={"cert": runner})
    assert res.ok is False and res.unknown is True


def test_config_reads_min_days_and_keys_checks_by_name():
    c = _parse_check({"type": "cert", "name": "a.example.com", "min_days": 7})
    assert c.min_days == 7.0 and c.port is None
    assert check_key(c) == "cert:a.example.com"
    assert _parse_check({"type": "cert"}).min_days == 14.0
    with pytest.raises(ConfigError):
        _parse_check({"type": "cert", "min_days": -1})
