"""Rule-based detections over parsed SSH authentication events.

Each rule is a pure function: events in, alerts out. No I/O, which keeps
them trivial to unit test and to reuse behind an API later.
"""
from __future__ import annotations

from bisect import bisect_left, bisect_right
from collections import defaultdict
from dataclasses import dataclass
from datetime import timedelta
from typing import Sequence

from app.models import Alert, AuthEvent, EventType, Severity

RULE_BRUTE_FORCE = "ssh_brute_force"
RULE_PASSWORD_SPRAY = "ssh_password_spray"
RULE_SUCCESS_AFTER_FAILURES = "ssh_success_after_failures"


@dataclass(frozen=True)
class DetectionConfig:
    """Tunable thresholds. Defaults are deliberately conservative."""

    # Brute force: failures from one IP chained with gaps <= brute_force_max_gap.
    brute_force_max_gap: timedelta = timedelta(seconds=60)
    brute_force_threshold: int = 5
    brute_force_high_threshold: int = 20
    # Password spray: many distinct accounts tried from one IP; a wider gap is
    # allowed because "low and slow" sprays try to stay under brute-force limits.
    spray_max_gap: timedelta = timedelta(minutes=5)
    spray_distinct_users: int = 5
    spray_high_distinct_users: int = 15
    # Success after failures: a login that follows failures from the same IP.
    success_lookback: timedelta = timedelta(minutes=10)
    success_min_failures: int = 3


def _failures_by_ip(events: Sequence[AuthEvent]) -> dict[str, list[AuthEvent]]:
    by_ip: dict[str, list[AuthEvent]] = defaultdict(list)
    for event in events:
        if event.event_type is EventType.FAILED_LOGIN:
            by_ip[event.source_ip].append(event)
    for items in by_ip.values():
        items.sort(key=lambda e: e.timestamp)
    return by_ip


def _bursts(events: Sequence[AuthEvent], max_gap: timedelta) -> list[list[AuthEvent]]:
    """Split time-sorted events into bursts; a gap > max_gap starts a new burst."""
    bursts: list[list[AuthEvent]] = []
    current: list[AuthEvent] = []
    for event in events:
        if current and event.timestamp - current[-1].timestamp > max_gap:
            bursts.append(current)
            current = []
        current.append(event)
    if current:
        bursts.append(current)
    return bursts


def _usernames(events: Sequence[AuthEvent]) -> tuple[str, ...]:
    return tuple(sorted({e.username for e in events}))


def detect_brute_force(events: Sequence[AuthEvent], cfg: DetectionConfig) -> list[Alert]:
    """Many failed logins from one IP in quick succession."""
    alerts: list[Alert] = []
    for ip, failures in _failures_by_ip(events).items():
        for burst in _bursts(failures, cfg.brute_force_max_gap):
            if len(burst) < cfg.brute_force_threshold:
                continue
            severity = (
                Severity.HIGH if len(burst) >= cfg.brute_force_high_threshold else Severity.MEDIUM
            )
            users = _usernames(burst)
            seconds = int((burst[-1].timestamp - burst[0].timestamp).total_seconds())
            alerts.append(
                Alert(
                    rule=RULE_BRUTE_FORCE,
                    severity=severity,
                    source_ip=ip,
                    first_seen=burst[0].timestamp,
                    last_seen=burst[-1].timestamp,
                    event_count=len(burst),
                    usernames=users,
                    description=(
                        f"{len(burst)} failed SSH logins from {ip} within {seconds}s "
                        f"against {len(users)} account(s)"
                    ),
                )
            )
    return alerts


def detect_password_spray(events: Sequence[AuthEvent], cfg: DetectionConfig) -> list[Alert]:
    """One IP trying many different accounts, even slowly."""
    alerts: list[Alert] = []
    for ip, failures in _failures_by_ip(events).items():
        for burst in _bursts(failures, cfg.spray_max_gap):
            users = _usernames(burst)
            if len(users) < cfg.spray_distinct_users:
                continue
            severity = (
                Severity.HIGH if len(users) >= cfg.spray_high_distinct_users else Severity.MEDIUM
            )
            minutes = max(1, round((burst[-1].timestamp - burst[0].timestamp).total_seconds() / 60))
            alerts.append(
                Alert(
                    rule=RULE_PASSWORD_SPRAY,
                    severity=severity,
                    source_ip=ip,
                    first_seen=burst[0].timestamp,
                    last_seen=burst[-1].timestamp,
                    event_count=len(burst),
                    usernames=users,
                    description=(
                        f"{ip} tried {len(users)} distinct accounts "
                        f"({len(burst)} failures) over ~{minutes} min"
                    ),
                )
            )
    return alerts


def detect_success_after_failures(
    events: Sequence[AuthEvent], cfg: DetectionConfig
) -> list[Alert]:
    """A successful login shortly after repeated failures from the same IP.

    This is the highest-value signal: it may mean the attacker got in.
    """
    failures = _failures_by_ip(events)
    times = {ip: [e.timestamp for e in items] for ip, items in failures.items()}
    accepted = sorted(
        (e for e in events if e.event_type is EventType.ACCEPTED_LOGIN),
        key=lambda e: e.timestamp,
    )

    alerts: list[Alert] = []
    for login in accepted:
        items = failures.get(login.source_ip)
        if not items:
            continue
        stamps = times[login.source_ip]
        lo = bisect_left(stamps, login.timestamp - cfg.success_lookback)
        hi = bisect_right(stamps, login.timestamp)
        recent = items[lo:hi]
        if len(recent) < cfg.success_min_failures:
            continue

        same_user = sum(1 for e in recent if e.username == login.username)
        severity = Severity.CRITICAL if same_user >= cfg.success_min_failures else Severity.HIGH
        users = tuple(sorted({e.username for e in recent} | {login.username}))
        alerts.append(
            Alert(
                rule=RULE_SUCCESS_AFTER_FAILURES,
                severity=severity,
                source_ip=login.source_ip,
                first_seen=recent[0].timestamp,
                last_seen=login.timestamp,
                event_count=len(recent) + 1,
                usernames=users,
                description=(
                    f"Successful login as '{login.username}' from {login.source_ip} after "
                    f"{len(recent)} failed attempts ({same_user} against the same account)"
                ),
            )
        )
    return alerts
