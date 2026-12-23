from lazarus.checks import run_check
from lazarus.config import Check, Host


def host(addr="10.0.0.1"):
    return Host(name="h", address=addr, checks=[])


def test_reachable_ok():
    def runner(address, port, timeout):
        assert (address, port, timeout) == ("10.0.0.1", 80, 5.0)

    res = run_check(host(), Check(type="reachable", port=80), runners={"reachable": runner})
    assert res.ok is True
    assert res.type == "reachable"


def test_reachable_failure_is_not_ok():
    def runner(address, port, timeout):
        raise OSError("connection refused")

    res = run_check(host(), Check(type="reachable", port=80), runners={"reachable": runner})
    assert res.ok is False
    assert "refused" in res.error


def test_reachable_timeout_is_not_ok():
    def runner(address, port, timeout):
        raise TimeoutError("timed out")

    res = run_check(host(), Check(type="reachable", port=80), runners={"reachable": runner})
    assert res.ok is False
    assert res.error


def test_http_health_2xx_ok():
    res = run_check(
        host(),
        Check(type="http_health", url="http://x/health"),
        runners={"http_health": lambda url, timeout: 200},
    )
    assert res.ok is True
    assert res.detail["status_code"] == 200


def test_http_health_500_not_ok():
    res = run_check(
        host(),
        Check(type="http_health", url="http://x/health"),
        runners={"http_health": lambda url, timeout: 500},
    )
    assert res.ok is False


def test_service_active_ok():
    def runner(address, user, command, timeout):
        assert "systemctl is-active friday" in command
        return (0, "active")

    res = run_check(host(), Check(type="service", name="friday"), runners={"service": runner})
    assert res.ok is True


def test_service_inactive_not_ok():
    res = run_check(
        host(),
        Check(type="service", name="friday"),
        runners={"service": lambda address, user, command, timeout: (3, "inactive")},
    )
    assert res.ok is False


def test_ssh_failure_is_unknown_not_a_service_down():
    def refused(address, user, command, timeout):
        # ssh exits 255 for its own errors; systemctl is-active never does
        return (255, "ssh: connect to host h port 22: Connection refused")

    def timed_out(address, user, command, timeout):
        raise OSError("timed out")

    for runner in (refused, timed_out):
        res = run_check(host(), Check(type="service", name="nginx"), runners={"service": runner})
        assert res.ok is False and res.unknown is True and res.error


def test_service_name_is_shell_quoted():
    captured = {}

    def runner(address, user, command, timeout):
        captured["command"] = command
        return (0, "active")

    run_check(host(), Check(type="service", name="evil; rm -rf /"), runners={"service": runner})
    assert captured["command"] == "systemctl is-active 'evil; rm -rf /'"


def test_http_health_expect_status_is_what_counts_as_healthy():
    check = Check(type="http_health", url="http://x/health", expect_status=(200, 401))
    for status, ok in ((401, True), (200, True), (204, False), (503, False)):
        res = run_check(host(), check, runners={"http_health": lambda url, timeout, s=status: s})
        assert res.ok is ok, status
