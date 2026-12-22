"""Domain models shared by the parser, detection rules and storage layer."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from enum import Enum, IntEnum


class EventType(str, Enum):
    FAILED_LOGIN = "failed_login"
    ACCEPTED_LOGIN = "accepted_login"
    INVALID_USER = "invalid_user"


class Severity(IntEnum):
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4


@dataclass(frozen=True)
class AuthEvent:
    """One parsed SSH authentication event.

    Timestamps are naive: they hold the wall-clock time exactly as written
    in the log (see "Known limitations" in the README).
    """

    timestamp: datetime
    host: str
    event_type: EventType
    username: str
    source_ip: str
    port: int
    auth_method: str | None = None
    invalid_user: bool = False
    source: str = ""
    line_no: int = 0
    raw: str = ""


@dataclass(frozen=True)
class Alert:
    """A detection produced by a rule over one or more events."""

    rule: str
    severity: Severity
    source_ip: str
    first_seen: datetime
    last_seen: datetime
    event_count: int
    usernames: tuple[str, ...]
    description: str
