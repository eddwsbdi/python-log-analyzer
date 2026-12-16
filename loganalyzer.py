#!/usr/bin/env python3
"""Web Server Log Analyzer

Analyze Apache/Nginx access logs (combined log format) or generate a sample log.

Usage:
    python loganalyzer.py generate access.log --count 2000
    python loganalyzer.py analyze access.log --top 5
    python loganalyzer.py analyze access.log --json
"""
from __future__ import annotations

import argparse
import json
import random
import re
import sys
from collections import Counter
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Iterator, Optional

LOG_PATTERN = re.compile(
    r'(?P<ip>\S+) \S+ \S+ \[(?P<time>[^\]]+)\] '
    r'"(?P<method>[A-Z]+) (?P<path>\S+)[^"]*" '
    r'(?P<status>\d{3}) (?P<size>\d+|-)'
)
TIME_FORMAT = "%d/%b/%Y:%H:%M:%S %z"
SUSPICIOUS_STATUSES = {401, 403, 404}


@dataclass(frozen=True)
class Entry:
    ip: str
    time: datetime
    method: str
    path: str
    status: int
    size: int


def parse_line(line: str) -> Optional[Entry]:
    """Turn one log line into an Entry, or None if the line is malformed."""
    match = LOG_PATTERN.match(line)
    if not match:
        return None
    try:
        when = datetime.strptime(match["time"], TIME_FORMAT)
    except ValueError:
        return None
    size = 0 if match["size"] == "-" else int(match["size"])
    return Entry(
        ip=match["ip"],
        time=when,
        method=match["method"],
        path=match["path"].split("?")[0],  # ignore query strings
        status=int(match["status"]),
        size=size,
    )


def read_entries(path: Path, bad_lines: list) -> Iterator[Entry]:
    """Stream entries from a file; malformed lines are counted in bad_lines."""
    with path.open(encoding="utf-8", errors="replace") as f:
        for line in f:
            if not line.strip():
                continue
            entry = parse_line(line)
            if entry is None:
                bad_lines.append(1)
            else:
                yield entry


class Analyzer:
    """Collects statistics from log entries, one at a time."""

    def __init__(self) -> None:
        self.total = 0
        self.bytes_sent = 0
        self.ips: Counter = Counter()
        self.paths: Counter = Counter()
        self.statuses: Counter = Counter()
        self.methods: Counter = Counter()
        self.hours: Counter = Counter()
        self.error_ips: Counter = Counter()
        self.first: Optional[datetime] = None
        self.last: Optional[datetime] = None

    def feed(self, e: Entry) -> None:
        self.total += 1
        self.bytes_sent += e.size
        self.ips[e.ip] += 1
        self.paths[e.path] += 1
        self.statuses[e.status] += 1
        self.methods[e.method] += 1
        self.hours[e.time.strftime("%Y-%m-%d %H:00")] += 1
        if e.status in SUSPICIOUS_STATUSES:
            self.error_ips[e.ip] += 1
        if self.first is None or e.time < self.first:
            self.first = e.time
        if self.last is None or e.time > self.last:
            self.last = e.time

    def report(self, top: int, threshold: int) -> dict:
        client_errors = sum(n for s, n in self.statuses.items() if 400 <= s < 500)
        server_errors = sum(n for s, n in self.statuses.items() if s >= 500)
        pct = lambda n: round(n / self.total * 100, 2) if self.total else 0.0
        return {
            "total_requests": self.total,
            "unique_ips": len(self.ips),
            "bytes_sent": self.bytes_sent,
            "period": {
                "first": self.first.isoformat() if self.first else None,
                "last": self.last.isoformat() if self.last else None,
            },
            "client_error_percent": pct(client_errors),
            "server_error_percent": pct(server_errors),
            "methods": dict(self.methods.most_common()),
            "status_codes": dict(sorted(self.statuses.items())),
            "top_paths": self.paths.most_common(top),
            "top_ips": self.ips.most_common(top),
            "requests_per_hour": dict(sorted(self.hours.items())),
            "suspicious_ips": [
                (ip, n) for ip, n in self.error_ips.most_common() if n >= threshold
            ],
        }


def human_size(num: float) -> str:
    for unit in ("B", "KB", "MB", "GB"):
        if num < 1024:
            return f"{num:.1f} {unit}"
        num /= 1024
    return f"{num:.1f} TB"


def print_report(r: dict) -> None:
    print("=" * 56)
    print(" WEB SERVER LOG REPORT")
    print("=" * 56)
    print(f"Requests:      {r['total_requests']}")
    print(f"Unique IPs:    {r['unique_ips']}")
    print(f"Data sent:     {human_size(r['bytes_sent'])}")
    print(f"Period:        {r['period']['first']} -> {r['period']['last']}")
    print(f"4xx errors:    {r['client_error_percent']}%")
    print(f"5xx errors:    {r['server_error_percent']}%")

    print("\nMethods:   " + ", ".join(f"{m} {n}" for m, n in r["methods"].items()))
    print("Status:    " + ", ".join(f"{s} x{n}" for s, n in r["status_codes"].items()))

    print("\nTop pages")
    for path, n in r["top_paths"]:
        print(f"  {n:>6}  {path}")

    print("\nTop IP addresses")
    for ip, n in r["top_ips"]:
        print(f"  {n:>6}  {ip}")

    print("\nRequests per hour")
    hours = r["requests_per_hour"]
    peak = max(hours.values(), default=1)
    for hour, n in hours.items():
        bar = "#" * max(1, round(n / peak * 30))
        print(f"  {hour}  {bar} {n}")

    print("\nSuspicious IPs (many 401/403/404 responses)")
    if r["suspicious_ips"]:
        for ip, n in r["suspicious_ips"]:
            print(f"  {ip}  ({n} error responses)")
    else:
        print("  None found")


def generate_sample(path: Path, count: int, seed: Optional[int]) -> None:
    """Write a realistic fake access log so the tool can be tried without real data."""
    rng = random.Random(seed)
    visitors = [f"203.0.113.{i}" for i in range(1, 25)]
    scanner = "198.51.100.23"
    pages = ["/", "/", "/", "/about", "/products", "/products/42",
             "/blog", "/blog/hello-world", "/contact", "/api/items"]
    scan_paths = ["/wp-login.php", "/admin", "/.env", "/phpmyadmin", "/backup.zip"]
    statuses = [200] * 80 + [304] * 8 + [301] * 3 + [404] * 6 + [500] * 2 + [403]

    hours = 12
    start = datetime.now(timezone.utc).replace(minute=0, second=0, microsecond=0)
    start -= timedelta(hours=hours)

    lines = []
    for _ in range(count):
        when = start + timedelta(seconds=rng.randint(0, hours * 3600 - 1))
        if rng.random() < 0.05:
            ip, target, status, method = scanner, rng.choice(scan_paths), 404, "GET"
        else:
            ip, target = rng.choice(visitors), rng.choice(pages)
            status = rng.choice(statuses)
            method = "POST" if target == "/contact" and rng.random() < 0.5 else "GET"
        size = rng.randint(200, 50_000) if status in (200, 500) else rng.randint(0, 500)
        stamp = when.strftime(TIME_FORMAT)
        lines.append((when, f'{ip} - - [{stamp}] "{method} {target} HTTP/1.1" {status} {size}'))

    lines.sort(key=lambda item: item[0])
    path.write_text("\n".join(line for _, line in lines) + "\n", encoding="utf-8")
    print(f"Wrote {count} sample log lines to {path}")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Analyze web server access logs.")
    sub = parser.add_subparsers(dest="command", required=True)

    gen = sub.add_parser("generate", help="create a sample access log")
    gen.add_argument("file", type=Path)
    gen.add_argument("--count", type=int, default=1000, help="number of lines (default 1000)")
    gen.add_argument("--seed", type=int, help="random seed for repeatable output")

    ana = sub.add_parser("analyze", help="analyze an access log")
    ana.add_argument("file", type=Path)
    ana.add_argument("--top", type=int, default=5, help="rows in top lists (default 5)")
    ana.add_argument("--threshold", type=int, default=10,
                     help="error responses before an IP is flagged (default 10)")
    ana.add_argument("--json", action="store_true", help="print the report as JSON")
    return parser


def main() -> int:
    args = build_parser().parse_args()

    if args.command == "generate":
        if args.count < 1:
            print("Error: --count must be at least 1", file=sys.stderr)
            return 1
        generate_sample(args.file, args.count, args.seed)
        return 0

    if not args.file.is_file():
        print(f"Error: file not found: {args.file}", file=sys.stderr)
        return 1

    analyzer = Analyzer()
    bad_lines: list = []
    for entry in read_entries(args.file, bad_lines):
        analyzer.feed(entry)

    if analyzer.total == 0:
        print("No valid log entries found. Is this a combined-format access log?")
        return 1

    report = analyzer.report(args.top, args.threshold)
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print_report(report)
        if bad_lines:
            print(f"\nSkipped {len(bad_lines)} malformed line(s).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
