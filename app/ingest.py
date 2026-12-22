"""Ingestion pipeline: parse log lines, store events, re-run detections."""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Iterable

from sqlalchemy import Engine
from sqlalchemy.orm import Session

from app.db import load_events, replace_alerts, replace_events_for_source
from app.detection import DetectionConfig, analyze
from app.parsers import parse_lines


@dataclass(frozen=True)
class IngestSummary:
    source: str
    lines_total: int
    events_parsed: int
    lines_ignored: int
    alerts_total: int


def ingest_lines(
    engine: Engine,
    lines: Iterable[str],
    *,
    year: int,
    source: str,
    config: DetectionConfig | None = None,
) -> IngestSummary:
    result = parse_lines(lines, year=year, source=source)

    with Session(engine) as session, session.begin():
        replace_events_for_source(session, source, result.events)
        session.flush()
        alerts = analyze(load_events(session), config)
        replace_alerts(session, alerts)

    return IngestSummary(
        source=source,
        lines_total=result.total_lines,
        events_parsed=len(result.events),
        lines_ignored=result.ignored_lines,
        alerts_total=len(alerts),
    )


def ingest_file(
    engine: Engine,
    path: str | Path,
    *,
    year: int,
    source: str | None = None,
    config: DetectionConfig | None = None,
) -> IngestSummary:
    path = Path(path)
    with path.open(encoding="utf-8", errors="replace") as fh:
        return ingest_lines(
            engine, fh, year=year, source=source or path.name, config=config
        )
