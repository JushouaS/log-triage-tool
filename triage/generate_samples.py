"""Synthetic, anonymized log generator using RFC 5737 documentation IPs.

Generates:
1. sample_logs/auth.log (~5,000 lines): Linux SSH auth logs with normal logins,
   SSH brute-force bursts, suspicious login after failures, and sudo errors.
2. sample_logs/nginx_access.log (~10,000 lines): Combined Nginx access logs
   with normal traffic, 4xx/5xx error spikes, and rapid scanning bursts.
3. sample_logs/app_json.log (~3,000 lines): Structured JSON app logs with
   INFO/WARN/ERROR/CRITICAL events and latency/exception spikes.
"""

from __future__ import annotations

import argparse
import json
import random
from datetime import datetime, timedelta, timezone
from pathlib import Path

# RFC 5737 TEST-NET-1, TEST-NET-2, TEST-NET-3 documentation IP ranges
NORMAL_IPS = [
    f"192.0.2.{i}" for i in range(10, 80)
] + [
    f"198.51.100.{i}" for i in range(10, 60)
]
ATTACKER_IPS = [
    "203.0.113.42",
    "203.0.113.77",
    "203.0.113.105",
    "198.51.100.200",
    "192.0.2.250",
]

NORMAL_USERS = ["alice", "bob", "carol", "dave", "erin", "frank", "svc-deploy", "ops-backup"]
INVALID_USERS = ["admin", "root", "test", "ubuntu", "oracle", "postgres", "guest"]
HOSTS = ["web-prod-01", "app-prod-02", "bastion-01"]
SERVICES = ["auth-service", "billing-api", "order-worker", "search-gateway", "inventory-sync"]

NORMAL_PATHS = [
    "/",
    "/health",
    "/api/v1/items",
    "/api/v1/orders",
    "/api/v1/users/profile",
    "/static/app.js",
    "/static/style.css",
    "/docs",
]
SCAN_PATHS = [
    "/.env",
    "/wp-login.php",
    "/admin/config.php",
    "/api/v1/debug",
    "/etc/passwd",
    "/phpmyadmin/",
    "/.git/config",
    "/actuator/env",
]
USER_AGENTS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/126.0.0.0",
    "Mozilla/5.0 (X11; Linux x86_64; rv:127.0) Gecko/20100101 Firefox/127.0",
    "curl/8.7.1",
    "python-httpx/0.27.2",
]
SCANNER_UA = "SecurityScanner/2.4 (automated-probe)"


def generate_auth_log(
    output_path: Path,
    num_lines: int = 5000,
    seed: int = 42,
    base_time: datetime | None = None,
) -> int:
    """Generate ~5,000 lines of synthetic Linux SSH/sudo auth.log."""
    rng = random.Random(seed)
    start = base_time or datetime(2026, 1, 15, 8, 0, 0, tzinfo=timezone.utc)
    lines: list[tuple[datetime, str]] = []

    # Embedded incident 1: SSH brute-force burst from 203.0.113.42 (35 failures in 2 mins)
    burst1_start = start + timedelta(minutes=22)
    for i in range(35):
        ts = burst1_start + timedelta(seconds=i * 3)
        user = rng.choice(INVALID_USERS)
        port = rng.randint(40000, 60000)
        pid = rng.randint(10000, 39999)
        line = (
            f"{ts.strftime('%b %d %H:%M:%S')} bastion-01 sshd[{pid}]: "
            f"Failed password for invalid user {user} from 203.0.113.42 port {port} ssh2"
        )
        lines.append((ts, line))

    # Embedded incident 2: Brute-force followed by suspicious successful login from 203.0.113.77
    burst2_start = start + timedelta(minutes=54)
    for i in range(14):
        ts = burst2_start + timedelta(seconds=i * 4)
        port = rng.randint(40000, 60000)
        pid = rng.randint(10000, 39999)
        line = (
            f"{ts.strftime('%b %d %H:%M:%S')} bastion-01 sshd[{pid}]: "
            f"Failed password for svc-deploy from 203.0.113.77 port {port} ssh2"
        )
        lines.append((ts, line))
    ts_accept = burst2_start + timedelta(seconds=62)
    lines.append((
        ts_accept,
        f"{ts_accept.strftime('%b %d %H:%M:%S')} bastion-01 sshd[24811]: "
        "Accepted password for svc-deploy from 203.0.113.77 port 51204 ssh2",
    ))

    # Embedded incident 3: Sudo privilege escalation errors
    sudo_start = start + timedelta(minutes=78)
    for i in range(10):
        ts = sudo_start + timedelta(seconds=i * 15)
        line = (
            f"{ts.strftime('%b %d %H:%M:%S')} app-prod-02 sudo: "
            f"   dave : user NOT in sudoers ; TTY=pts/1 ; PWD=/home/dave ; USER=root ; COMMAND=/bin/cat /etc/shadow"
        )
        lines.append((ts, line))

    # Fill remaining lines with realistic normal SSH traffic across 120 minutes
    remaining = max(0, num_lines - len(lines))
    for _ in range(remaining):
        offset_sec = rng.uniform(0, 7200)
        ts = start + timedelta(seconds=offset_sec)
        host = rng.choice(HOSTS)
        pid = rng.randint(1000, 39999)
        ip = rng.choice(NORMAL_IPS)
        user = rng.choice(NORMAL_USERS)
        port = rng.randint(35000, 65000)
        roll = rng.random()
        if roll < 0.72:
            msg = f"Accepted publickey for {user} from {ip} port {port} ssh2: RSA SHA256:syntheticKeyHash"
        elif roll < 0.90:
            msg = f"Disconnected from user {user} {ip} port {port}"
        elif roll < 0.97:
            msg = f"Failed password for {user} from {ip} port {port} ssh2"
        else:
            msg = f"pam_unix(sshd:session): session opened for user {user} by (uid=0)"
        line = f"{ts.strftime('%b %d %H:%M:%S')} {host} sshd[{pid}]: {msg}"
        lines.append((ts, line))

    lines.sort(key=lambda item: item[0])
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text("\n".join(line for _, line in lines) + "\n", encoding="utf-8")
    return len(lines)


def generate_nginx_log(
    output_path: Path,
    num_lines: int = 10000,
    seed: int = 43,
    base_time: datetime | None = None,
) -> int:
    """Generate ~10,000 lines of synthetic Nginx combined access logs."""
    rng = random.Random(seed)
    start = base_time or datetime(2026, 1, 15, 8, 0, 0, tzinfo=timezone.utc)
    lines: list[tuple[datetime, str]] = []

    def fmt_nginx(ts: datetime, ip: str, method: str, path: str, status: int, size: int, ua: str) -> str:
        ts_str = ts.strftime("%d/%b/%Y:%H:%M:%S +0000")
        return f'{ip} - - [{ts_str}] "{method} {path} HTTP/1.1" {status} {size} "-" "{ua}"'

    # Embedded incident 1: Rapid vulnerability scanning burst from 203.0.113.105 (180 reqs in 90s)
    scan_start = start + timedelta(minutes=35)
    for i in range(180):
        ts = scan_start + timedelta(milliseconds=i * 500)
        path = rng.choice(SCAN_PATHS)
        status = rng.choice([403, 404, 404, 404])
        lines.append((ts, fmt_nginx(ts, "203.0.113.105", "GET", path, status, rng.randint(150, 512), SCANNER_UA)))

    # Embedded incident 2: Backend 5xx error spike (140 errors in 2 mins across normal IPs)
    spike_start = start + timedelta(minutes=88)
    for i in range(140):
        ts = spike_start + timedelta(milliseconds=i * 850)
        ip = rng.choice(NORMAL_IPS)
        status = rng.choice([500, 502, 503, 504])
        lines.append((
            ts,
            fmt_nginx(ts, ip, "POST", "/api/v1/orders", status, rng.randint(180, 640), rng.choice(USER_AGENTS)),
        ))

    # Embedded incident 3: High-frequency burst from 198.51.100.200 (150 reqs in 60s)
    burst_start = start + timedelta(minutes=104)
    for i in range(150):
        ts = burst_start + timedelta(milliseconds=i * 400)
        status = rng.choice([200, 429, 429, 429])
        lines.append((
            ts,
            fmt_nginx(ts, "198.51.100.200", "GET", "/api/v1/items", status, rng.randint(250, 2400), "curl/8.7.1"),
        ))

    # Fill remaining lines with normal web traffic
    remaining = max(0, num_lines - len(lines))
    for _ in range(remaining):
        ts = start + timedelta(seconds=rng.uniform(0, 7200))
        ip = rng.choice(NORMAL_IPS)
        method = rng.choices(["GET", "POST", "PUT"], weights=[0.82, 0.15, 0.03])[0]
        path = rng.choice(NORMAL_PATHS)
        status = rng.choices([200, 201, 204, 304, 400, 404, 500], weights=[0.80, 0.06, 0.04, 0.05, 0.02, 0.025, 0.005])[0]
        size = rng.randint(128, 16384)
        ua = rng.choice(USER_AGENTS)
        lines.append((ts, fmt_nginx(ts, ip, method, path, status, size, ua)))

    lines.sort(key=lambda item: item[0])
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text("\n".join(line for _, line in lines) + "\n", encoding="utf-8")
    return len(lines)


def generate_app_json_log(
    output_path: Path,
    num_lines: int = 3000,
    seed: int = 44,
    base_time: datetime | None = None,
) -> int:
    """Generate ~3,000 lines of structured JSON application logs."""
    rng = random.Random(seed)
    start = base_time or datetime(2026, 1, 15, 8, 0, 0, tzinfo=timezone.utc)
    records: list[tuple[datetime, str]] = []

    # Embedded incident 1: Database connection pool exhaustion + latency spike around minute 88
    err_start = start + timedelta(minutes=88)
    for i in range(45):
        ts = err_start + timedelta(seconds=i * 2.5)
        level = "CRITICAL" if i % 5 == 0 else "ERROR"
        payload = {
            "timestamp": ts.isoformat().replace("+00:00", "Z"),
            "level": level,
            "service": "billing-api",
            "src_ip": rng.choice(NORMAL_IPS),
            "action": "db_query_timeout",
            "status_code": 503,
            "latency_ms": rng.randint(2500, 6200),
            "message": "DatabaseConnectionError: connection pool exhausted on replica-02",
        }
        records.append((ts, json.dumps(payload)))

    # Embedded incident 2: Repeated payment webhook errors around minute 62
    err2_start = start + timedelta(minutes=62)
    for i in range(18):
        ts = err2_start + timedelta(seconds=i * 5)
        payload = {
            "timestamp": ts.isoformat().replace("+00:00", "Z"),
            "level": "ERROR",
            "service": "order-worker",
            "src_ip": "192.0.2.250",
            "action": "webhook_dispatch_failed",
            "status_code": 502,
            "latency_ms": rng.randint(1100, 2900),
            "message": "UpstreamTimeoutError: webhook receiver returned 502 Bad Gateway",
        }
        records.append((ts, json.dumps(payload)))

    # Fill remaining lines with normal structured JSON logs
    remaining = max(0, num_lines - len(records))
    for _ in range(remaining):
        ts = start + timedelta(seconds=rng.uniform(0, 7200))
        service = rng.choice(SERVICES)
        level = rng.choices(["INFO", "WARN", "ERROR"], weights=[0.91, 0.075, 0.015])[0]
        if level == "INFO":
            action = rng.choice(["request_completed", "cache_hit", "job_processed", "token_refreshed"])
            msg = f"{action} successfully"
            status_code = 200
            latency_ms = rng.randint(12, 180)
        elif level == "WARN":
            action = rng.choice(["slow_query", "rate_limit_near", "retry_scheduled"])
            msg = f"{action} threshold exceeded"
            status_code = 200
            latency_ms = rng.randint(450, 1200)
        else:
            action = "unhandled_exception"
            msg = "Transient downstream error while syncing payload"
            status_code = 500
            latency_ms = rng.randint(600, 1800)

        payload = {
            "timestamp": ts.isoformat().replace("+00:00", "Z"),
            "level": level,
            "service": service,
            "src_ip": rng.choice(NORMAL_IPS),
            "action": action,
            "status_code": status_code,
            "latency_ms": latency_ms,
            "message": msg,
        }
        records.append((ts, json.dumps(payload)))

    records.sort(key=lambda item: item[0])
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text("\n".join(line for _, line in records) + "\n", encoding="utf-8")
    return len(records)


def generate_all(output_dir: Path, seed: int = 42) -> dict[str, int]:
    """Generate all three synthetic log files in output_dir."""
    output_dir.mkdir(parents=True, exist_ok=True)
    return {
        "auth.log": generate_auth_log(output_dir / "auth.log", num_lines=5000, seed=seed),
        "nginx_access.log": generate_nginx_log(output_dir / "nginx_access.log", num_lines=10000, seed=seed + 1),
        "app_json.log": generate_app_json_log(output_dir / "app_json.log", num_lines=3000, seed=seed + 2),
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Generate synthetic anonymized sample logs.")
    parser.add_argument("--output-dir", type=Path, default=Path("sample_logs"), help="Directory for sample logs")
    parser.add_argument("--seed", type=int, default=42, help="Deterministic RNG seed")
    args = parser.parse_args()

    counts = generate_all(args.output_dir, seed=args.seed)
    for name, count in counts.items():
        print(f"Generated {args.output_dir / name}: {count:,} lines")


if __name__ == "__main__":
    main()
