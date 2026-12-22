"""Read-side queries used by the API: filtering, pagination and statistics."""
from __future__ import annotations

from datetime import datetime

from sqlalchemy import extract, func, select
from sqlalchemy.orm import Session

from app.db import AlertRow, EventRow
from app.models import EventType, Severity


def search_events(
    session: Session,
    *,
    ip: str | None = None,
    username: str | None = None,
    event_type: EventType | None = None,
    since: datetime | None = None,
    until: datetime | None = None,
    limit: int = 100,
    offset: int = 0,
) -> tuple[int, list[EventRow]]:
    """Newest first. Returns (total matching rows, one page of rows)."""
    stmt = select(EventRow)
    if ip:
        stmt = stmt.where(EventRow.source_ip == ip)
    if username:
        stmt = stmt.where(EventRow.username == username)
    if event_type:
        stmt = stmt.where(EventRow.event_type == event_type.value)
    if since:
        stmt = stmt.where(EventRow.timestamp >= since)
    if until:
        stmt = stmt.where(EventRow.timestamp <= until)

    total = session.scalar(select(func.count()).select_from(stmt.subquery())) or 0
    page = stmt.order_by(EventRow.timestamp.desc(), EventRow.id.desc()).limit(limit).offset(offset)
    return total, list(session.scalars(page))


def search_alerts(
    session: Session,
    *,
    min_severity: Severity = Severity.LOW,
    rule: str | None = None,
    ip: str | None = None,
    limit: int = 100,
    offset: int = 0,
) -> tuple[int, list[AlertRow]]:
    """Most severe first, then oldest first."""
    stmt = select(AlertRow).where(AlertRow.severity >= int(min_severity))
    if rule:
        stmt = stmt.where(AlertRow.rule == rule)
    if ip:
        stmt = stmt.where(AlertRow.source_ip == ip)

    total = session.scalar(select(func.count()).select_from(stmt.subquery())) or 0
    page = (
        stmt.order_by(AlertRow.severity.desc(), AlertRow.first_seen, AlertRow.id)
        .limit(limit)
        .offset(offset)
    )
    return total, list(session.scalars(page))


def get_stats(session: Session) -> dict:
    """Aggregates for the dashboard. Portable SQL: no SQLite- or Postgres-only functions."""
    failed = EventType.FAILED_LOGIN.value

    events_by_type = dict(
        session.execute(
            select(EventRow.event_type, func.count()).group_by(EventRow.event_type)
        ).all()
    )
    alerts_by_severity = {
        Severity(sev).name.lower(): n
        for sev, n in session.execute(
            select(AlertRow.severity, func.count()).group_by(AlertRow.severity)
        ).all()
    }
    top_ips = [
        {"ip": ip, "failures": n}
        for ip, n in session.execute(
            select(EventRow.source_ip, func.count())
            .where(EventRow.event_type == failed)
            .group_by(EventRow.source_ip)
            .order_by(func.count().desc(), EventRow.source_ip)
            .limit(10)
        ).all()
    ]

    year, month, day, hour = (
        extract(part, EventRow.timestamp) for part in ("year", "month", "day", "hour")
    )
    hourly = session.execute(
        select(year, month, day, hour, func.count())
        .where(EventRow.event_type == failed)
        .group_by(year, month, day, hour)
        .order_by(year, month, day, hour)
    ).all()

    return {
        "total_events": sum(events_by_type.values()),
        "total_alerts": sum(alerts_by_severity.values()),
        "events_by_type": events_by_type,
        "alerts_by_severity": alerts_by_severity,
        "top_source_ips": top_ips,
        "failures_per_hour": [
            {"hour": datetime(int(y), int(m), int(d), int(h)).isoformat(), "count": n}
            for y, m, d, h, n in hourly
        ],
    }
