"""FastAPI application: REST API for events, alerts and statistics."""
from __future__ import annotations

import os
import secrets
from collections.abc import Iterator
from datetime import datetime
from pathlib import Path
from typing import Literal

from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request, UploadFile
from sqlalchemy.orm import Session

from app import __version__
from app.api.schemas import (
    AlertOut,
    AlertPage,
    EventOut,
    EventPage,
    IngestOut,
    StatsOut,
)
from app.db import AlertRow, init_db, make_engine
from app.ingest import ingest_lines
from app.models import EventType, Severity
from app.queries import get_stats, search_alerts, search_events

MAX_UPLOAD_BYTES = 10 * 1024 * 1024  # 10 MB
STATIC_DIR = Path(__file__).resolve().parent.parent / "static"
# Strict CSP for the dashboard: only same-origin scripts and styles, no inline code.
DASHBOARD_CSP = "default-src 'self'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'"

SeverityName = Literal["low", "medium", "high", "critical"]


def get_session(request: Request) -> Iterator[Session]:
    with Session(request.app.state.engine) as session:
        yield session


def require_api_key(x_api_key: str | None = Header(default=None)) -> None:
    """Protects write endpoints when AUTHWATCH_API_KEY is set (off for local dev)."""
    expected = os.environ.get("AUTHWATCH_API_KEY")
    if not expected:
        return
    if x_api_key is None or not secrets.compare_digest(
        x_api_key.encode(), expected.encode()
    ):
        raise HTTPException(status_code=401, detail="Invalid or missing API key")


def _alert_out(row: AlertRow) -> AlertOut:
    return AlertOut(
        id=row.id,
        rule=row.rule,
        severity=Severity(row.severity).name.lower(),
        source_ip=row.source_ip,
        first_seen=row.first_seen,
        last_seen=row.last_seen,
        event_count=row.event_count,
        usernames=list(row.usernames),
        description=row.description,
    )


def create_app(database_url: str | None = None) -> FastAPI:
    engine = make_engine(database_url)
    init_db(engine)

    app = FastAPI(
        title="authwatch API",
        version=__version__,
        description="SSH authentication log analysis: events, alerts and statistics.",
    )
    app.state.engine = engine

    @app.get("/api/health", tags=["meta"])
    def health() -> dict[str, str]:
        return {"status": "ok", "version": __version__}

    @app.get("/api/stats", response_model=StatsOut, tags=["stats"])
    def stats(session: Session = Depends(get_session)) -> dict:
        return get_stats(session)

    @app.get("/api/alerts", response_model=AlertPage, tags=["alerts"])
    def list_alerts(
        min_severity: SeverityName = "low",
        rule: str | None = Query(default=None, max_length=64),
        ip: str | None = Query(default=None, max_length=64),
        limit: int = Query(default=100, ge=1, le=500),
        offset: int = Query(default=0, ge=0),
        session: Session = Depends(get_session),
    ) -> AlertPage:
        total, rows = search_alerts(
            session,
            min_severity=Severity[min_severity.upper()],
            rule=rule,
            ip=ip,
            limit=limit,
            offset=offset,
        )
        return AlertPage(
            total=total, limit=limit, offset=offset, items=[_alert_out(r) for r in rows]
        )

    @app.get("/api/events", response_model=EventPage, tags=["events"])
    def list_events(
        ip: str | None = Query(default=None, max_length=64),
        username: str | None = Query(default=None, max_length=255),
        event_type: EventType | None = None,
        since: datetime | None = None,
        until: datetime | None = None,
        limit: int = Query(default=100, ge=1, le=500),
        offset: int = Query(default=0, ge=0),
        session: Session = Depends(get_session),
    ) -> EventPage:
        total, rows = search_events(
            session,
            ip=ip,
            username=username,
            event_type=event_type,
            since=since,
            until=until,
            limit=limit,
            offset=offset,
        )
        return EventPage(
            total=total,
            limit=limit,
            offset=offset,
            items=[EventOut.model_validate(r) for r in rows],
        )

    @app.post(
        "/api/ingest",
        response_model=IngestOut,
        tags=["ingest"],
        dependencies=[Depends(require_api_key)],
    )
    def ingest(
        request: Request,
        file: UploadFile,
        year: int | None = Query(
            default=None,
            ge=2000,
            le=2100,
            description="Year for classic syslog timestamps (default: current year)",
        ),
    ) -> IngestOut:
        data = file.file.read(MAX_UPLOAD_BYTES + 1)
        if len(data) > MAX_UPLOAD_BYTES:
            raise HTTPException(status_code=413, detail="File too large (max 10 MB)")

        # Keep only the base name: never trust a client-supplied path.
        source = Path(file.filename or "").name[:200] or "upload.log"
        summary = ingest_lines(
            request.app.state.engine,
            data.decode("utf-8", errors="replace").splitlines(),
            year=year or datetime.now().year,
            source=source,
        )
        return IngestOut(**summary.__dict__)

    @app.middleware("http")
    async def security_headers(request: Request, call_next):
        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        # /docs (Swagger UI) needs inline scripts, so the CSP covers the dashboard only.
        if request.url.path == "/" or request.url.path.startswith("/static/"):
            response.headers["Content-Security-Policy"] = DASHBOARD_CSP
        return response

    @app.get("/", include_in_schema=False)
    def dashboard() -> FileResponse:
        return FileResponse(STATIC_DIR / "index.html")

    app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")

    return app
