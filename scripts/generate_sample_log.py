"""Generate a deterministic, synthetic sshd auth log for demos and tests.

Only RFC 5737 documentation addresses (203.0.113.0/24, 198.51.100.0/24,
192.0.2.0/24) and RFC 1918 private addresses are used. No real data.

Usage:  python scripts/generate_sample_log.py [output_path]
"""
from __future__ import annotations

import random
import sys
from datetime import datetime, timedelta
from pathlib import Path

HOST = "web01"
MONTHS = ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec")
rng = random.Random(42)
lines: list[tuple[datetime, str]] = []


def add(ts: datetime, msg: str, proc: str = "sshd") -> None:
    pid = rng.randint(1000, 65000)
    stamp = f"{MONTHS[ts.month - 1]} {ts.day:2d} {ts:%H:%M:%S}"
    lines.append((ts, f"{stamp} {HOST} {proc}[{pid}]: {msg}"))


def port() -> int:
    return rng.randint(20000, 65000)


# --- Normal activity: internal users, a few typos, unrelated noise ----------
day1 = datetime(2026, 12, 18, 8, 0, 0)
for _ in range(30):
    ts = day1 + timedelta(minutes=rng.randint(0, 2 * 24 * 60 - 1), seconds=rng.randint(0, 59))
    user = rng.choice(["sanni", "deploy"])
    ip = f"10.0.0.{rng.randint(10, 40)}"
    add(ts, f"Accepted publickey for {user} from {ip} port {port()} ssh2: RSA SHA256:Xk3f9aExampleFingerprint")
    add(ts + timedelta(minutes=rng.randint(5, 90)), f"Connection closed by {ip} port {port()}")

for offset in (125, 840, 1630):  # a typo or two, then success: must NOT alert
    ts = day1 + timedelta(minutes=offset)
    for i in range(rng.randint(1, 2)):
        add(ts + timedelta(seconds=i * 6), f"Failed password for sanni from 10.0.0.12 port {port()} ssh2")
    add(ts + timedelta(seconds=20), f"Accepted password for sanni from 10.0.0.12 port {port()} ssh2")

for hour in range(24):  # cron noise, ignored by the parser
    ts = datetime(2026, 12, 19, hour, 0, 1)
    add(ts, "pam_unix(cron:session): session opened for user root(uid=0) by (uid=0)", proc="CRON")

# --- Scenario 1: fast brute force against root ------------------------------
ts = datetime(2026, 12, 19, 3, 12, 7)
ip = "203.0.113.50"
for i in range(40):
    ts += timedelta(seconds=rng.randint(1, 3))
    if i % 8 == 7:
        add(ts, f"Invalid user admin from {ip} port {port()}")
        add(ts, f"Failed password for invalid user admin from {ip} port {port()} ssh2")
    else:
        add(ts, f"Failed password for root from {ip} port {port()} ssh2")

# --- Scenario 2: slow password spray (stays under the per-minute brute-force limit)
ts = datetime(2026, 12, 19, 5, 30, 0)
ip = "198.51.100.23"
users = ["admin", "test", "oracle", "postgres", "ubuntu", "git",
         "ftpuser", "user", "guest", "support", "pi", "jenkins"]
for user in users:
    ts += timedelta(seconds=rng.randint(70, 120))
    add(ts, f"Invalid user {user} from {ip} port {port()}")
    add(ts, f"Failed password for invalid user {user} from {ip} port {port()} ssh2")

# --- Scenario 3: failures against a real account, then a successful login ---
ts = datetime(2026, 12, 19, 6, 45, 10)
ip = "192.0.2.77"
for _ in range(6):
    ts += timedelta(seconds=rng.randint(4, 6))
    add(ts, f"Failed password for deploy from {ip} port {port()} ssh2")
ts += timedelta(seconds=5)
add(ts, f"Accepted password for deploy from {ip} port {port()} ssh2")


if __name__ == "__main__":
    out = Path(sys.argv[1]) if len(sys.argv) > 1 else Path("sample_logs/auth_sample.log")
    out.parent.mkdir(parents=True, exist_ok=True)
    lines.sort(key=lambda item: item[0])
    out.write_text("\n".join(text for _, text in lines) + "\n", encoding="utf-8")
    print(f"Wrote {len(lines)} lines to {out}")
