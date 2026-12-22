"""SQLAlchemy storage layer. SQLite by default, PostgreSQL via the URL."""
from __future__ import annotations

import os
from datetime import datetime

from sqlalchemy import (
    JSON,
    Boolean,
    DateTime,
    Engine,
    Integer,
    String,
    Text,
    UniqueConstraint,
    create_engine,
    delete,
    select,
)
from sqlalchemy.orm import DeclarativeBase, Mapped, Session, mapped_column

from app.models import Alert, AuthEvent, EventType, Severity

DEFAULT_DATABASE_URL = "sqlite:///authwatch.db"


def get_database_url() -> str:
    return os.environ.get("AUTHWATCH_DATABASE_URL", DEFAULT_DATABASE_URL)


class Base(DeclarativeBase):
    pass


class EventRow(Base):
    __tablename__ = "events"
    __table_args__ = (UniqueConstraint("source", "line_no", name="uq_event_source_line"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    timestamp: Mapped[datetime] = mapped_column(DateTime, index=True)
    host: Mapped[str] = mapped_column(String(255))
    event_type: Mapped[str] = mapped_column(String(32))
    username: Mapped[str] = mapped_column(String(255), index=True)
    source_ip: Mapped[str] = mapped_column(String(64), index=True)
    port: Mapped[int] = mapped_column(Integer)
    auth_method: Mapped[str | None] = mapped_column(String(32), nullable=True)
    invalid_user: Mapped[bool] = mapped_column(Boolean, default=False)
    source: Mapped[str] = mapped_column(String(512), index=True)
    line_no: Mapped[int] = mapped_column(Integer)
    raw: Mapped[str] = mapped_column(Text)


class AlertRow(Base):
    __tablename__ = "alerts"

    id: Mapped[int] = mapped_column(primary_key=True)
    rule: Mapped[str] = mapped_column(String(64), index=True)
    severity: Mapped[int] = mapped_column(Integer, index=True)
    source_ip: Mapped[str] = mapped_column(String(64), index=True)
    first_seen: Mapped[datetime] = mapped_column(DateTime)
    last_seen: Mapped[datetime] = mapped_column(DateTime)
    event_count: Mapped[int] = mapped_column(Integer)
    usernames: Mapped[list[str]] = mapped_column(JSON)
    description: Mapped[str] = mapped_column(Text)


def make_engine(url: str | None = None) -> Engine:
    return create_engine(url or get_database_url())


def init_db(engine: Engine) -> None:
    Base.metadata.create_all(engine)


def replace_events_for_source(session: Session, source: str, events: list[AuthEvent]) -> None:
    """Re-ingesting a source replaces its events, so ingestion is idempotent."""
    session.execute(delete(EventRow).where(EventRow.source == source))
    session.add_all(
        EventRow(
            timestamp=e.timestamp,
            host=e.host,
            event_type=e.event_type.value,
            username=e.username,
            source_ip=e.source_ip,
            port=e.port,
            auth_method=e.auth_method,
            invalid_user=e.invalid_user,
            source=e.source,
            line_no=e.line_no,
            raw=e.raw,
        )
        for e in events
    )


def load_events(session: Session) -> list[AuthEvent]:
    rows = session.scalars(select(EventRow).order_by(EventRow.timestamp, EventRow.id))
    return [
        AuthEvent(
            timestamp=r.timestamp,
            host=r.host,
            event_type=EventType(r.event_type),
            username=r.username,
            source_ip=r.source_ip,
            port=r.port,
            auth_method=r.auth_method,
            invalid_user=r.invalid_user,
            source=r.source,
            line_no=r.line_no,
            raw=r.raw,
        )
        for r in rows
    ]


def replace_alerts(session: Session, alerts: list[Alert]) -> None:
    """Alerts are derived data: they are recomputed from all stored events."""
    session.execute(delete(AlertRow))
    session.add_all(
        AlertRow(
            rule=a.rule,
            severity=int(a.severity),
            source_ip=a.source_ip,
            first_seen=a.first_seen,
            last_seen=a.last_seen,
            event_count=a.event_count,
            usernames=list(a.usernames),
            description=a.description,
        )
        for a in alerts
    )


def load_alerts(session: Session, min_severity: Severity = Severity.LOW) -> list[Alert]:
    rows = session.scalars(
        select(AlertRow)
        .where(AlertRow.severity >= int(min_severity))
        .order_by(AlertRow.severity.desc(), AlertRow.first_seen, AlertRow.rule)
    )
    return [
        Alert(
            rule=r.rule,
            severity=Severity(r.severity),
            source_ip=r.source_ip,
            first_seen=r.first_seen,
            last_seen=r.last_seen,
            event_count=r.event_count,
            usernames=tuple(r.usernames),
            description=r.description,
        )
        for r in rows
    ]
