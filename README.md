# authwatch

Analyze SSH authentication logs, store the events in a database, detect
attack patterns with transparent, tunable rules and explore the results through
a REST API.

> **Status: work in progress (v0.3).** Parser, storage, detection rules, CLI and
> REST API and web dashboard are done and tested. Next: Docker Compose with PostgreSQL (see [Roadmap](#roadmap)).

## Features

- Parses OpenSSH auth logs in classic syslog and ISO 8601 formats
- Stores events and alerts with SQLAlchemy (SQLite by default, PostgreSQL via URL)
- Three detection rules with severity classification:

| Rule | What it detects | Default threshold | Severity |
|---|---|---|---|
| `ssh_brute_force` | Many failed logins from one IP in quick succession | 5 failures, gaps ≤ 60 s | MEDIUM, HIGH at 20+ |
| `ssh_password_spray` | One IP trying many different accounts, even slowly | 5 distinct accounts, gaps ≤ 5 min | MEDIUM, HIGH at 15+ |
| `ssh_success_after_failures` | Successful login after failures from the same IP | 3 failures in the last 10 min | HIGH, CRITICAL if same account |

- Web dashboard: failures-per-hour chart, alerts, top attackers, filterable event table, log upload
- REST API with search, filtering, pagination, statistics and log upload (OpenAPI docs at `/docs`)
- Idempotent ingestion: re-ingesting a file replaces its events instead of duplicating them
- Detection is pure functions over events, so every rule is unit tested without a database

## Architecture

```
log file / upload ──► parsers/sshd.py ──► AuthEvent ──► db.py (events)
                                                           │
                                   detection/engine.py ◄───┘
                                            │
                                       Alert list ──► db.py (alerts)
                                                           │
                                  queries.py ◄─────────────┘
                                      │
                         api/main.py (FastAPI)  ·  cli.py
```

```
app/
├── models.py        # AuthEvent, Alert, EventType, Severity
├── parsers/sshd.py  # log line -> AuthEvent
├── detection/       # rules.py (the rules), engine.py (runs them all)
├── db.py            # SQLAlchemy tables and write helpers
├── queries.py       # filtering, pagination and statistics
├── ingest.py        # parse -> store -> detect
├── static/          # dashboard (HTML, CSS, JS) and vendored Chart.js (MIT)
├── api/             # FastAPI app (main.py) and response models (schemas.py)
└── cli.py           # authwatch ingest | alerts | serve
```

## Quick start (macOS / Linux)

Requires Python 3.11+.

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -e ".[dev]"

# Analyze the bundled synthetic log
authwatch ingest sample_logs/auth_sample.log --year 2026
authwatch alerts --min-severity high

# Start the server: dashboard at http://127.0.0.1:8000/  API docs at /docs
authwatch serve
```

Classic syslog timestamps contain no year, so pass `--year` for logs from a
previous year. Use another database with `--db <url>` or the
`AUTHWATCH_DATABASE_URL` environment variable.

Regenerate the sample data (deterministic, only documentation IP ranges):

```bash
python scripts/generate_sample_log.py
```

## API

| Method | Path | Purpose |
|---|---|---|
| GET | `/api/health` | Liveness check and version |
| GET | `/api/stats` | Totals, alerts by severity, top attacking IPs, failures per hour |
| GET | `/api/alerts` | Filter: `min_severity`, `rule`, `ip`; paging: `limit` (1–500), `offset` |
| GET | `/api/events` | Filter: `ip`, `username`, `event_type`, `since`, `until`; paging as above |
| POST | `/api/ingest?year=2026` | Upload a log file (multipart field `file`, max 10 MB) |

```bash
curl -X POST "http://127.0.0.1:8000/api/ingest?year=2026" -F "file=@sample_logs/auth_sample.log"
curl "http://127.0.0.1:8000/api/alerts?min_severity=high"
curl "http://127.0.0.1:8000/api/events?ip=192.0.2.77"
```

## Testing

```bash
python -m pytest -v
```

The suite covers the parser (formats, edge cases), each detection rule
(thresholds, severities, false-positive guards), ingestion idempotency, the CLI
and the API (filters, pagination, validation errors, upload limits, API key).
GitHub Actions runs it on Python 3.11 and 3.12 for every push.

## Security considerations

- Log lines are untrusted input: parsing uses anchored regular expressions, never `eval` or shell calls.
- Database access goes through SQLAlchemy with bound parameters; all query parameters are validated by FastAPI.
- Uploads are capped at 10 MB, and the client-supplied file name is reduced to its base name.
- `POST /api/ingest` can be protected with a shared key: set `AUTHWATCH_API_KEY` and send it as the `X-API-Key` header.
- The server binds to 127.0.0.1 by default. Do not expose it without authentication and TLS in front.
- The dashboard is served with a strict Content-Security-Policy (same-origin only, no inline scripts) and renders all log data with `textContent`, never `innerHTML`.
- The `raw` field of events contains untrusted log text; clients must escape it before rendering as HTML.
- No secrets are stored in the repository. The bundled sample log is synthetic and uses reserved documentation IP ranges.

## Known limitations

- Only OpenSSH password/publickey login events are recognised.
- Timestamps are stored as written in the log (no time zone normalisation).
- Classic syslog logs need the year supplied manually.
- Detection is per source IP; distributed attacks from many IPs are not correlated.
- No allow-listing yet (for example, trusted scanners or jump hosts).
- Read endpoints are unauthenticated; only ingestion can be protected.
- Uploads are buffered by the framework before the size check, so put a size limit on any reverse proxy in front.

## Roadmap

- [x] Log parser, detection rules, CLI
- [x] REST API with filtering, statistics and upload
- [x] Web dashboard (chart, severity filter, IP drill-down)
- [ ] Docker Compose setup with PostgreSQL
- [ ] Windows Security event ingestion
- [ ] Optional LLM-generated incident summaries on top of rule-based findings
