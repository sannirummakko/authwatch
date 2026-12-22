from pathlib import Path

import pytest
from sqlalchemy.orm import Session

from app.cli import main
from app.db import init_db, load_alerts, load_events, make_engine
from app.detection.rules import (
    RULE_BRUTE_FORCE,
    RULE_PASSWORD_SPRAY,
    RULE_SUCCESS_AFTER_FAILURES,
)
from app.ingest import ingest_file
from app.models import Severity

SAMPLE = Path(__file__).resolve().parents[1] / "sample_logs" / "auth_sample.log"


@pytest.fixture
def engine(tmp_path):
    engine = make_engine(f"sqlite:///{tmp_path / 'test.db'}")
    init_db(engine)
    return engine


def test_sample_log_produces_expected_alerts(engine):
    summary = ingest_file(engine, SAMPLE, year=2026)
    assert summary.events_parsed > 0
    assert summary.lines_ignored > 0

    with Session(engine) as session:
        alerts = load_alerts(session)

    found = {(a.rule, a.source_ip): a.severity for a in alerts}
    assert found[(RULE_SUCCESS_AFTER_FAILURES, "192.0.2.77")] is Severity.CRITICAL
    assert found[(RULE_BRUTE_FORCE, "203.0.113.50")] is Severity.HIGH
    assert found[(RULE_PASSWORD_SPRAY, "198.51.100.23")] is Severity.MEDIUM
    # Internal users with a typo or two must not alert.
    assert all(a.source_ip != "10.0.0.12" for a in alerts)


def test_ingestion_is_idempotent(engine):
    first = ingest_file(engine, SAMPLE, year=2026)
    with Session(engine) as session:
        events_after_first = len(load_events(session))
    second = ingest_file(engine, SAMPLE, year=2026)
    with Session(engine) as session:
        events_after_second = len(load_events(session))

    assert events_after_first == events_after_second == first.events_parsed
    assert first.alerts_total == second.alerts_total


def test_min_severity_filter(engine):
    ingest_file(engine, SAMPLE, year=2026)
    with Session(engine) as session:
        critical = load_alerts(session, Severity.CRITICAL)
    assert [a.rule for a in critical] == [RULE_SUCCESS_AFTER_FAILURES]


def test_cli_ingest_and_alerts(tmp_path, capsys):
    db = f"sqlite:///{tmp_path / 'cli.db'}"
    assert main(["--db", db, "ingest", str(SAMPLE), "--year", "2026"]) == 0
    assert main(["--db", db, "alerts", "--min-severity", "critical"]) == 0
    out = capsys.readouterr().out
    assert "ssh_success_after_failures" in out
    assert "192.0.2.77" in out


def test_cli_missing_file_returns_error(tmp_path, capsys):
    db = f"sqlite:///{tmp_path / 'cli.db'}"
    assert main(["--db", db, "ingest", str(tmp_path / "nope.log")]) == 2
    assert "file not found" in capsys.readouterr().err
