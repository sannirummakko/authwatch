"""Pydantic response models. These define the public API contract."""
from __future__ import annotations

from datetime import datetime

from pydantic import BaseModel, ConfigDict


class EventOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    timestamp: datetime
    host: str
    event_type: str
    username: str
    source_ip: str
    port: int
    auth_method: str | None
    invalid_user: bool
    source: str
    line_no: int
    # Untrusted text copied from the log: clients must escape it before rendering.
    raw: str


class AlertOut(BaseModel):
    id: int
    rule: str
    severity: str
    source_ip: str
    first_seen: datetime
    last_seen: datetime
    event_count: int
    usernames: list[str]
    description: str


class EventPage(BaseModel):
    total: int
    limit: int
    offset: int
    items: list[EventOut]


class AlertPage(BaseModel):
    total: int
    limit: int
    offset: int
    items: list[AlertOut]


class IpCount(BaseModel):
    ip: str
    failures: int


class HourCount(BaseModel):
    hour: datetime
    count: int


class StatsOut(BaseModel):
    total_events: int
    total_alerts: int
    events_by_type: dict[str, int]
    alerts_by_severity: dict[str, int]
    top_source_ips: list[IpCount]
    failures_per_hour: list[HourCount]


class IngestOut(BaseModel):
    source: str
    lines_total: int
    events_parsed: int
    lines_ignored: int
    alerts_total: int
