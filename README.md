# authwatch

Analyze SSH authentication logs, store the events in a database and detect
attack patterns with transparent, tunable rules.

> **Status: work in progress (v0.1).** The parser, storage layer, detection
> rules, CLI and tests are done. A web API and dashboard are planned (see
> [Roadmap](#roadmap)).

## Features

- Parses OpenSSH auth logs in classic syslog and ISO 8601 formats
- Stores events and alerts with SQLAlchemy (SQLite by default, PostgreSQL via URL)
- Three detection rules with severity classification:

| Rule | What it detects | Default threshold | Severity |
|---|---|---|---|
| `ssh_brute_force` | Many failed logins from one IP in quick succession | 5 failures, gaps ≤ 60 s | MEDIUM, HIGH at 20+ |
| `ssh_password_spray` | One IP trying many different accounts, even slowly | 5 distinct accounts, gaps ≤ 5 min | MEDIUM, HIGH at 15+ |
| `ssh_success_after_failures` | Successful login after failures from the same IP | 3 failures in the last 10 min | HIGH, CRITICAL if same account |

- Idempotent ingestion: re-ingesting a file replaces its events instead of duplicating them
- Detection is pure functions over events, so every rule is unit tested without a database

## Architecture

```
log file ──► parsers/sshd.py ──► AuthEvent ──► db.py (events)
                                                  │
                          detection/engine.py ◄───┘
                                   │
                              Alert list ──► db.py (alerts) ──► CLI / (API planned)
```

```
app/
├── models.py        # AuthEvent, Alert, EventType, Severity
├── parsers/sshd.py  # log line -> AuthEvent
├── detection/       # rules.py (the rules), engine.py (runs them all)
├── db.py            # SQLAlchemy tables and load/save helpers
├── ingest.py        # parse -> store -> detect
└── cli.py           # `authwatch ingest` / `authwatch alerts`
```

## Quick start (macOS / Linux)

Requires Python 3.11+.

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"

# Analyze the bundled synthetic log
authwatch ingest sample_logs/auth_sample.log --year 2026
authwatch alerts --min-severity high
```

Classic syslog timestamps contain no year, so pass `--year` for logs from a
previous year. Use another database with `--db <url>` or the
`AUTHWATCH_DATABASE_URL` environment variable.

Regenerate the sample data (deterministic, only documentation IP ranges):

```bash
python scripts/generate_sample_log.py
```

## Testing

```bash
pytest -v
```

The suite covers the parser (formats, edge cases), each detection rule
(thresholds, severities, false-positive guards), ingestion idempotency and the CLI.
GitHub Actions runs it on Python 3.11 and 3.12 for every push.

## Security considerations

- Log lines are untrusted input: parsing uses anchored regular expressions, never `eval` or shell calls.
- Database access goes through SQLAlchemy with bound parameters.
- No secrets are stored in the repository; the database URL comes from the environment.
- The bundled sample log is synthetic and uses reserved documentation IP ranges.

## Known limitations

- Only OpenSSH password/publickey login events are recognised.
- Timestamps are stored as written in the log (no time zone normalisation).
- Classic syslog logs need the year supplied manually.
- Detection is per source IP; distributed attacks from many IPs are not correlated.
- No allow-listing yet (for example, trusted scanners or jump hosts).

## Roadmap

- [ ] FastAPI service with endpoints for events and alerts
- [ ] Web dashboard (timeline, severity filter, IP drill-down)
- [ ] Docker Compose setup with PostgreSQL
- [ ] Windows Security event ingestion
- [ ] Optional LLM-generated incident summaries on top of rule-based findings
