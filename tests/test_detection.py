from datetime import datetime, timedelta

from app.detection import DetectionConfig, analyze
from app.detection.rules import (
    RULE_BRUTE_FORCE,
    RULE_PASSWORD_SPRAY,
    RULE_SUCCESS_AFTER_FAILURES,
)
from app.models import AuthEvent, EventType, Severity

T0 = datetime(2026, 12, 19, 3, 0, 0)


def fail(ip: str, user: str, offset_s: float) -> AuthEvent:
    return AuthEvent(
        timestamp=T0 + timedelta(seconds=offset_s),
        host="web01",
        event_type=EventType.FAILED_LOGIN,
        username=user,
        source_ip=ip,
        port=22,
        auth_method="password",
    )


def ok(ip: str, user: str, offset_s: float) -> AuthEvent:
    return AuthEvent(
        timestamp=T0 + timedelta(seconds=offset_s),
        host="web01",
        event_type=EventType.ACCEPTED_LOGIN,
        username=user,
        source_ip=ip,
        port=22,
        auth_method="password",
    )


def rules(alerts):
    return {a.rule for a in alerts}


def test_brute_force_triggers_at_threshold():
    events = [fail("203.0.113.1", "root", i) for i in range(5)]
    alerts = analyze(events)
    assert rules(alerts) == {RULE_BRUTE_FORCE}
    assert alerts[0].severity is Severity.MEDIUM
    assert alerts[0].event_count == 5


def test_brute_force_not_triggered_below_threshold():
    assert analyze([fail("203.0.113.1", "root", i) for i in range(4)]) == []


def test_brute_force_high_severity_for_large_bursts():
    alerts = analyze([fail("203.0.113.1", "root", i) for i in range(25)])
    assert alerts[0].severity is Severity.HIGH


def test_slow_attempts_are_split_into_separate_bursts():
    # One failure every 5 minutes never forms a brute-force burst.
    events = [fail("203.0.113.1", "root", i * 300) for i in range(10)]
    assert RULE_BRUTE_FORCE not in rules(analyze(events))


def test_different_ips_are_not_combined():
    events = [fail(f"203.0.113.{i}", "root", i) for i in range(10)]
    assert analyze(events) == []


def test_password_spray_detects_many_accounts_slowly():
    users = ["admin", "test", "oracle", "git", "pi", "guest"]
    # 90 s apart: too slow for brute force, still a spray.
    events = [fail("198.51.100.5", u, i * 90) for i, u in enumerate(users)]
    found = rules(analyze(events))
    assert found == {RULE_PASSWORD_SPRAY}


def test_single_account_is_not_a_spray():
    events = [fail("198.51.100.5", "root", i * 90) for i in range(10)]
    assert RULE_PASSWORD_SPRAY not in rules(analyze(events))


def test_success_after_failures_same_account_is_critical():
    events = [fail("192.0.2.9", "deploy", i * 5) for i in range(4)]
    events.append(ok("192.0.2.9", "deploy", 30))
    alerts = [a for a in analyze(events) if a.rule == RULE_SUCCESS_AFTER_FAILURES]
    assert len(alerts) == 1
    assert alerts[0].severity is Severity.CRITICAL
    assert alerts[0].event_count == 5


def test_success_after_failures_other_accounts_is_high():
    events = [fail("192.0.2.9", u, i * 5) for i, u in enumerate(["a", "b", "c", "d"])]
    events.append(ok("192.0.2.9", "deploy", 30))
    alerts = [a for a in analyze(events) if a.rule == RULE_SUCCESS_AFTER_FAILURES]
    assert alerts[0].severity is Severity.HIGH


def test_a_couple_of_typos_before_login_is_normal():
    events = [fail("10.0.0.12", "sanni", 0), fail("10.0.0.12", "sanni", 6), ok("10.0.0.12", "sanni", 20)]
    assert analyze(events) == []


def test_failures_outside_lookback_window_do_not_count():
    events = [fail("192.0.2.9", "deploy", i) for i in range(4)]
    events.append(ok("192.0.2.9", "deploy", 3600))
    assert RULE_SUCCESS_AFTER_FAILURES not in rules(analyze(events))


def test_login_from_a_different_ip_is_unrelated():
    events = [fail("192.0.2.9", "deploy", i) for i in range(4)]
    events.append(ok("10.0.0.5", "deploy", 10))
    assert RULE_SUCCESS_AFTER_FAILURES not in rules(analyze(events))


def test_thresholds_are_configurable():
    events = [fail("203.0.113.1", "root", i) for i in range(3)]
    assert analyze(events) == []
    assert rules(analyze(events, DetectionConfig(brute_force_threshold=3))) == {RULE_BRUTE_FORCE}


def test_alerts_are_sorted_most_severe_first():
    events = [fail("203.0.113.1", "root", i) for i in range(5)]
    events += [fail("192.0.2.9", "deploy", 100 + i) for i in range(4)]
    events.append(ok("192.0.2.9", "deploy", 120))
    severities = [a.severity for a in analyze(events)]
    assert severities == sorted(severities, reverse=True)
    assert severities[0] is Severity.CRITICAL
