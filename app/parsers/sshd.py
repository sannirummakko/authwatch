"""Parser for OpenSSH (sshd) authentication log lines.

Supports the two common header formats:
  * classic syslog:  ``Dec 19 10:15:32 host sshd[1234]: ...`` (no year!)
  * ISO 8601:        ``2026-12-19T10:15:32.123456+02:00 host sshd[1234]: ...``

Lines that are not recognised sshd authentication events are ignored.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Iterable

from app.models import AuthEvent, EventType

_MONTHS = {
    name: num
    for num, name in enumerate(
        ("Jan", "Feb", "Mar", "Apr", "May", "Jun",
         "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"),
        start=1,
    )
}

# OpenSSH 9.8+ on some distributions logs as "sshd-session" instead of "sshd".
_PROC = r"sshd(?:-session)?(?:\[\d+\])?"

_SYSLOG_HEADER = re.compile(
    r"^(?P<mon>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})\s+"
    rf"(?P<host>\S+)\s+{_PROC}:\s+(?P<msg>.*)$"
)
_ISO_HEADER = re.compile(
    r"^(?P<ts>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})?)\s+"
    rf"(?P<host>\S+)\s+{_PROC}:\s+(?P<msg>.*)$"
)

_FAILED = re.compile(
    r"^Failed (?P<method>\S+) for (?P<invalid>invalid user )?(?P<user>\S+) "
    r"from (?P<ip>\S+) port (?P<port>\d+)"
)
_ACCEPTED = re.compile(
    r"^Accepted (?P<method>\S+) for (?P<user>\S+) from (?P<ip>\S+) port (?P<port>\d+)"
)
_INVALID = re.compile(
    r"^Invalid user (?P<user>\S+) from (?P<ip>\S+)(?: port (?P<port>\d+))?"
)


@dataclass
class ParseResult:
    events: list[AuthEvent] = field(default_factory=list)
    total_lines: int = 0

    @property
    def ignored_lines(self) -> int:
        return self.total_lines - len(self.events)


def _split_header(line: str, year: int) -> tuple[datetime, str, str] | None:
    """Return (timestamp, host, message) or None if the line is not sshd."""
    m = _SYSLOG_HEADER.match(line)
    if m:
        try:
            hour, minute, second = (int(x) for x in m["time"].split(":"))
            ts = datetime(year, _MONTHS[m["mon"]], int(m["day"]), hour, minute, second)
        except (KeyError, ValueError):
            return None
        return ts, m["host"], m["msg"]

    m = _ISO_HEADER.match(line)
    if m:
        try:
            ts = datetime.fromisoformat(m["ts"]).replace(tzinfo=None)
        except ValueError:
            return None
        return ts, m["host"], m["msg"]

    return None


def parse_line(
    line: str, *, year: int, source: str = "", line_no: int = 0
) -> AuthEvent | None:
    """Parse a single log line. Returns None for anything that is not an auth event."""
    line = line.rstrip("\r\n")
    header = _split_header(line, year)
    if header is None:
        return None
    ts, host, msg = header
    common = {"timestamp": ts, "host": host, "source": source, "line_no": line_no, "raw": line}

    if m := _FAILED.match(msg):
        return AuthEvent(
            event_type=EventType.FAILED_LOGIN,
            username=m["user"],
            source_ip=m["ip"],
            port=int(m["port"]),
            auth_method=m["method"],
            invalid_user=bool(m["invalid"]),
            **common,
        )
    if m := _ACCEPTED.match(msg):
        return AuthEvent(
            event_type=EventType.ACCEPTED_LOGIN,
            username=m["user"],
            source_ip=m["ip"],
            port=int(m["port"]),
            auth_method=m["method"],
            **common,
        )
    if m := _INVALID.match(msg):
        return AuthEvent(
            event_type=EventType.INVALID_USER,
            username=m["user"],
            source_ip=m["ip"],
            port=int(m["port"] or 0),
            invalid_user=True,
            **common,
        )
    return None


def parse_lines(lines: Iterable[str], *, year: int, source: str = "") -> ParseResult:
    result = ParseResult()
    for line_no, line in enumerate(lines, start=1):
        result.total_lines += 1
        event = parse_line(line, year=year, source=source, line_no=line_no)
        if event is not None:
            result.events.append(event)
    return result


def parse_file(path: str | Path, *, year: int, source: str | None = None) -> ParseResult:
    path = Path(path)
    with path.open(encoding="utf-8", errors="replace") as fh:
        return parse_lines(fh, year=year, source=source or path.name)
