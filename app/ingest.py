"""Ingestion pipeline: parse a log file, store events, re-run detections."""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from sqlalchemy import Engine
from sqlalchemy.orm import Session

from app.db import load_events, replace_alerts, replace_events_for_source
from app.detection import DetectionConfig, analyze
from app.parsers import parse_file


@dataclass(frozen=True)
class IngestSummary:
    source: str
    lines_total: int
    events_parsed: int
    lines_ignored: int
    alerts_total: int


def ingest_file(
    engine: Engine,
    path: str | Path,
    *,
    year: int,
    source: str | None = None,
    config: DetectionConfig | None = None,
) -> IngestSummary:
    path = Path(path)
    source_name = source or path.name
    result = parse_file(path, year=year, source=source_name)

    with Session(engine) as session, session.begin():
        replace_events_for_source(session, source_name, result.events)
        session.flush()
        alerts = analyze(load_events(session), config)
        replace_alerts(session, alerts)

    return IngestSummary(
        source=source_name,
        lines_total=result.total_lines,
        events_parsed=len(result.events),
        lines_ignored=result.ignored_lines,
        alerts_total=len(alerts),
    )
