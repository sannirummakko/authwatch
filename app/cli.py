"""Command-line interface: ``authwatch ingest <logfile>`` and ``authwatch alerts``."""
from __future__ import annotations

import argparse
import os
import sys
from datetime import datetime

from sqlalchemy.orm import Session

from app.db import init_db, load_alerts, make_engine
from app.ingest import ingest_file
from app.models import Alert, Severity


def format_alerts(alerts: list[Alert]) -> str:
    if not alerts:
        return "No alerts."
    header = f"{'SEVERITY':<9} {'RULE':<27} {'SOURCE IP':<16} {'EVENTS':>6}  {'FIRST SEEN':<19}  USERS"
    lines = [header, "-" * len(header)]
    for a in alerts:
        users = ", ".join(a.usernames[:4]) + (" ..." if len(a.usernames) > 4 else "")
        lines.append(
            f"{a.severity.name:<9} {a.rule:<27} {a.source_ip:<16} {a.event_count:>6}  "
            f"{a.first_seen:%Y-%m-%d %H:%M:%S}  {users}"
        )
        lines.append(f"          {a.description}")
    return "\n".join(lines)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="authwatch", description=__doc__)
    parser.add_argument(
        "--db", help="database URL (default: $AUTHWATCH_DATABASE_URL or sqlite:///authwatch.db)"
    )
    sub = parser.add_subparsers(dest="command", required=True)

    ingest = sub.add_parser("ingest", help="parse a log file and run detections")
    ingest.add_argument("path", help="path to an sshd auth log")
    ingest.add_argument(
        "--year",
        type=int,
        default=datetime.now().year,
        help="year for classic syslog timestamps, which carry none (default: current year)",
    )
    ingest.add_argument("--source", help="name to store the file under (default: file name)")

    serve = sub.add_parser("serve", help="start the REST API (docs at /docs)")
    serve.add_argument("--host", default="127.0.0.1", help="bind address (default: 127.0.0.1)")
    serve.add_argument("--port", type=int, default=8000)

    alerts = sub.add_parser("alerts", help="show stored alerts")
    alerts.add_argument(
        "--min-severity",
        choices=[s.name.lower() for s in Severity],
        default="low",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)

    if args.command == "serve":
        import uvicorn

        if args.db:
            os.environ["AUTHWATCH_DATABASE_URL"] = args.db
        uvicorn.run("app.api.main:create_app", factory=True, host=args.host, port=args.port)
        return 0

    engine = make_engine(args.db)
    init_db(engine)

    if args.command == "ingest":
        try:
            summary = ingest_file(engine, args.path, year=args.year, source=args.source)
        except FileNotFoundError:
            print(f"error: file not found: {args.path}", file=sys.stderr)
            return 2
        print(
            f"Ingested '{summary.source}': {summary.events_parsed} auth events "
            f"from {summary.lines_total} lines ({summary.lines_ignored} ignored); "
            f"{summary.alerts_total} alert(s) in the database.\n"
        )
        with Session(engine) as session:
            print(format_alerts(load_alerts(session)))
        return 0

    with Session(engine) as session:
        print(format_alerts(load_alerts(session, Severity[args.min_severity.upper()])))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
