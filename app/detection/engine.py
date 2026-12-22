"""Runs every detection rule and returns one sorted list of alerts."""
from __future__ import annotations

from typing import Iterable

from app.detection.rules import (
    DetectionConfig,
    detect_brute_force,
    detect_password_spray,
    detect_success_after_failures,
)
from app.models import Alert, AuthEvent


def analyze(events: Iterable[AuthEvent], config: DetectionConfig | None = None) -> list[Alert]:
    """Most severe first, then oldest first."""
    cfg = config or DetectionConfig()
    items = list(events)
    alerts = [
        *detect_brute_force(items, cfg),
        *detect_password_spray(items, cfg),
        *detect_success_after_failures(items, cfg),
    ]
    alerts.sort(key=lambda a: (-int(a.severity), a.first_seen, a.rule))
    return alerts
