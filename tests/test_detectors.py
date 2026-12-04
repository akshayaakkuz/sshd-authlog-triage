from datetime import datetime, timedelta

import pytest

from authlog_triage.detectors import (BRUTE_FORCE, PASSWORD_SPRAY, SUCCESS_AFTER_FAILURES, Thresholds, detect)
from authlog_triage.parser import ACCEPTED, FAILED, AuthEvent

T0 = datetime(2026, 11, 2, 12, 0, 0)


def fail(sec, user="root", ip="203.0.113.5"):
    return AuthEvent(T0 + timedelta(seconds=sec), "h", FAILED, user, ip, "password")


def ok(sec, user="root", ip="203.0.113.5"):
    return AuthEvent(T0 + timedelta(seconds=sec), "h", ACCEPTED, user, ip, "password")


def rules(alerts):
    return [a.rule for a in alerts]


def test_brute_force_fires_once_per_burst_and_counts_whole_burst():
    alerts = detect([fail(i) for i in range(50)])
    assert rules(alerts) == [BRUTE_FORCE]
    a = alerts[0]
    assert a.count == 50 and a.attack_id == "T1110.001"
    assert a.first_seen == T0 and a.last_seen == T0 + timedelta(seconds=49)


def test_below_threshold_is_silent():
    assert detect([fail(i) for i in range(7)]) == []


def test_failures_spread_outside_window_are_silent():
    assert detect([fail(i * 400) for i in range(30)]) == []


def test_two_bursts_give_two_alerts():
    events = [fail(i) for i in range(10)] + [fail(3600 + i) for i in range(10)]
    assert rules(detect(events)) == [BRUTE_FORCE, BRUTE_FORCE]


def test_password_spray_across_users():
    alerts = detect([fail(i * 5, user=f"user{i}") for i in range(10)])
    assert rules(alerts) == [PASSWORD_SPRAY]
    assert alerts[0].attack_id == "T1110.003" and len(alerts[0].users) == 10


def test_different_ips_are_not_merged():
    events = [fail(i, user=f"user{i}", ip=f"198.51.100.{i}") for i in range(20)]
    assert detect(events) == []


def test_success_after_failures_is_high_severity():
    alerts = detect([fail(i) for i in range(6)] + [ok(7)])
    assert rules(alerts) == [SUCCESS_AFTER_FAILURES]
    assert alerts[0].severity == "high" and alerts[0].attack_id == "T1078" and alerts[0].count == 6


def test_typo_then_login_is_benign():
    assert detect([fail(0, "alice", "10.0.0.5"), fail(8, "alice", "10.0.0.5"), ok(15, "alice", "10.0.0.5")]) == []


def test_unsorted_input_is_handled():
    events = [fail(i) for i in range(10)]
    assert rules(detect(list(reversed(events)))) == [BRUTE_FORCE]


def test_custom_thresholds_and_validation():
    assert rules(detect([fail(i) for i in range(3)], Thresholds(brute_force_failures=3))) == [BRUTE_FORCE]
    with pytest.raises(ValueError):
        Thresholds(window_seconds=0)


def test_alert_is_json_serialisable():
    import json
    d = detect([fail(i) for i in range(10)])[0].to_dict()
    assert json.loads(json.dumps(d))["first_seen"] == "2026-11-02T12:00:00"
