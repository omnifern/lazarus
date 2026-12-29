from lazarus.alerter import format_alert
from lazarus.checks import CheckResult
from lazarus.config import Check
from lazarus.detection import Event, HostState, Incident, evaluate


def opened(check, result):
    events = evaluate(HostState(name="nas"), [(check, result)], debounce=1, now=0.0)
    assert [e.kind for e in events] == ["opened"]
    return events[0]


def test_a_full_disk_says_how_full():
    ev = opened(
        Check(type="disk", path="/"),
        CheckResult(
            type="disk", ok=False, detail={"path": "/", "used_percent": 92, "max_percent": 90.0}
        ),
    )
    assert ev.incident.reason == "92% used, limit 90%"
    assert format_alert(ev)["content"] == "[FIRING] nas: disk_full (/): 92% used, limit 90%"


def test_an_unhealthy_endpoint_says_its_status():
    ev = opened(
        Check(type="http_health", url="http://nas/health"),
        CheckResult(type="http_health", ok=False, detail={"status_code": 503}),
    )
    assert format_alert(ev)["reason"] == "HTTP 503"


def test_an_unreachable_host_says_the_error_and_a_stopped_service_its_state():
    ev = opened(
        Check(type="reachable", port=22), CheckResult(type="reachable", ok=False, error="timed out")
    )
    assert ev.incident.reason == "timed out"
    ev = opened(
        Check(type="service", name="smbd"),
        CheckResult(type="service", ok=False, detail={"name": "smbd", "output": "inactive"}),
    )
    assert ev.incident.reason == "inactive"


def test_resolved_alerts_and_old_saved_incidents_stay_as_they_were():
    inc = Incident(
        host="nas", type="service_down", check_key="service:smbd", target="smbd", opened_at=0.0
    )
    assert inc.reason is None
    assert format_alert(Event("closed", inc))["content"] == "[RESOLVED] nas: service_down (smbd)"


def test_a_full_thin_pool_says_which_part_is_full():
    # Its reading is data_percent and metadata_percent, not used_percent: the alert said no reason
    check = Check(type="thinpool", name="pve/data")
    detail = {
        "name": "pve/data",
        "data_percent": 94.31,
        "metadata_percent": 3.12,
        "max_percent": 90.0,
    }
    ev = opened(check, CheckResult(type="thinpool", ok=False, detail=detail))
    assert ev.incident.reason == "pool data 94.31% used, limit 90%"
    assert format_alert(ev)["content"] == (
        "[FIRING] nas: thinpool_full (pve/data): pool data 94.31% used, limit 90%"
    )
    meta = {**detail, "data_percent": 41.0, "metadata_percent": 97.5}
    ev = opened(check, CheckResult(type="thinpool", ok=False, detail=meta))
    assert ev.incident.reason == "pool metadata 97.5% used, limit 90%"


def test_a_high_load_says_the_load_and_the_cores():
    detail = {"load_5m": 6.0, "cores": 4, "used_percent": 150, "max_percent": 100.0}
    ev = opened(Check(type="load"), CheckResult(type="load", ok=False, detail=detail))
    assert ev.incident.reason == "5-minute load 6 on 4 cores (150%), limit 100%"
