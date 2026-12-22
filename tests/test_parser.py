from datetime import datetime

from app.models import EventType
from app.parsers import parse_line, parse_lines

YEAR = 2026


def parse(line: str):
    return parse_line(line, year=YEAR)


def test_failed_password_for_valid_user():
    ev = parse("Dec 19 10:15:32 web01 sshd[1234]: Failed password for root from 203.0.113.5 port 52144 ssh2")
    assert ev is not None
    assert ev.event_type is EventType.FAILED_LOGIN
    assert ev.username == "root"
    assert ev.source_ip == "203.0.113.5"
    assert ev.port == 52144
    assert ev.auth_method == "password"
    assert ev.invalid_user is False
    assert ev.host == "web01"
    assert ev.timestamp == datetime(2026, 12, 19, 10, 15, 32)


def test_failed_password_for_invalid_user():
    ev = parse("Dec 19 10:15:32 web01 sshd[1234]: Failed password for invalid user admin from 203.0.113.5 port 52144 ssh2")
    assert ev.event_type is EventType.FAILED_LOGIN
    assert ev.username == "admin"
    assert ev.invalid_user is True


def test_accepted_publickey():
    ev = parse("Dec  5 08:01:02 web01 sshd[99]: Accepted publickey for sanni from 10.0.0.12 port 40000 ssh2: RSA SHA256:abc")
    assert ev.event_type is EventType.ACCEPTED_LOGIN
    assert ev.username == "sanni"
    assert ev.auth_method == "publickey"
    assert ev.timestamp == datetime(2026, 12, 5, 8, 1, 2)


def test_invalid_user_line_with_and_without_port():
    with_port = parse("Dec 19 10:15:32 web01 sshd[1]: Invalid user test from 198.51.100.9 port 4242")
    without_port = parse("Dec 19 10:15:32 web01 sshd[1]: Invalid user test from 198.51.100.9")
    assert with_port.event_type is EventType.INVALID_USER
    assert with_port.port == 4242
    assert without_port.port == 0


def test_iso_timestamp_and_sshd_session_process():
    ev = parse("2026-12-19T10:15:32.123456+02:00 web01 sshd-session[77]: Failed password for bob from 192.0.2.1 port 22 ssh2")
    assert ev is not None
    assert ev.timestamp == datetime(2026, 12, 19, 10, 15, 32, 123456)


def test_ipv6_source_address():
    ev = parse("Dec 19 10:15:32 web01 sshd[1]: Failed password for root from 2001:db8::1 port 5555 ssh2")
    assert ev.source_ip == "2001:db8::1"


def test_non_sshd_and_unrecognised_lines_are_ignored():
    assert parse("Dec 19 04:00:01 web01 CRON[2001]: session opened for user root") is None
    assert parse("Dec 19 10:15:32 web01 sshd[1]: Connection closed by 10.0.0.1 port 22") is None
    assert parse("") is None
    assert parse("complete garbage") is None


def test_impossible_date_is_ignored_not_fatal():
    assert parse("Feb 30 10:15:32 web01 sshd[1]: Failed password for root from 192.0.2.1 port 22 ssh2") is None


def test_parse_lines_counts_and_line_numbers():
    lines = [
        "Dec 19 10:00:00 web01 CRON[1]: noise",
        "Dec 19 10:00:01 web01 sshd[2]: Failed password for root from 192.0.2.1 port 22 ssh2",
        "Dec 19 10:00:02 web01 sshd[2]: Accepted password for root from 192.0.2.1 port 22 ssh2",
    ]
    result = parse_lines(lines, year=YEAR, source="t.log")
    assert result.total_lines == 3
    assert len(result.events) == 2
    assert result.ignored_lines == 1
    assert [e.line_no for e in result.events] == [2, 3]
    assert all(e.source == "t.log" for e in result.events)
