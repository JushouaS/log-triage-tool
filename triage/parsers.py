"""Typed, streaming multi-format log parsers for auth, Nginx, and JSON logs."""

from __future__ import annotations

import json
import re
import time
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable, Iterator, Literal, TextIO

LogSource = Literal["auth", "nginx", "app_json"]
LogLevel = Literal["INFO", "WARN", "ERROR", "CRITICAL"]

_VALID_LEVELS: set[str] = {"INFO", "WARN", "ERROR", "CRITICAL"}
_LEVEL_ALIASES: dict[str, LogLevel] = {
    "DEBUG": "INFO",
    "INFO": "INFO",
    "NOTICE": "INFO",
    "WARN": "WARN",
    "WARNING": "WARN",
    "ERR": "ERROR",
    "ERROR": "ERROR",
    "CRIT": "CRITICAL",
    "CRITICAL": "CRITICAL",
    "FATAL": "CRITICAL",
    "ALERT": "CRITICAL",
    "EMERG": "CRITICAL",
}

# Nginx combined log format:
# 192.0.2.15 - - [15/Jan/2026:08:00:01 +0000] "GET /health HTTP/1.1" 200 512 "-" "curl/8.7.1"
NGINX_RE = re.compile(
    r'^(?P<ip>\S+)\s+\S+\s+(?P<user>\S+)\s+'
    r'\[(?P<ts>[^\]]+)\]\s+'
    r'"(?P<method>[A-Z]+)\s+(?P<path>\S+)(?:\s+HTTP/\d\.\d)?"\s+'
    r'(?P<status>\d{3})\s+(?P<size>\d+|-)'
    r'(?:\s+"(?P<referer>[^"]*)"\s+"(?P<ua>[^"]*)")?$'
)

# Linux syslog / auth.log format:
# Jan 15 08:22:00 bastion-01 sshd[12345]: Failed password for invalid user admin from 203.0.113.42 port 50123 ssh2
AUTH_RE = re.compile(
    r'^(?P<ts>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+'
    r'(?P<host>\S+)\s+'
    r'(?P<proc>[a-zA-Z0-9_.\-]+)(?:\[\d+\])?:\s+'
    r'(?P<msg>.+)$'
)

SSH_FAILED_RE = re.compile(
    r'Failed password for (?:invalid user\s+)?(?P<user>\S+)\s+from\s+(?P<ip>\S+)'
)
SSH_ACCEPTED_RE = re.compile(
    r'Accepted\s+\S+\s+for\s+(?P<user>\S+)\s+from\s+(?P<ip>\S+)'
)
SSH_DISCONNECT_RE = re.compile(
    r'Disconnected from (?:invalid user\s+|user\s+)?(?P<user>\S+)\s+(?P<ip>\S+)'
)
SUDO_ERROR_RE = re.compile(
    r'^\s*(?P<user>\S+)\s*:\s*(?P<detail>user NOT in sudoers|.*authentication failure.*|.*incorrect password.*)',
    re.IGNORECASE,
)
PAM_SESSION_RE = re.compile(
    r'session (?:opened|closed) for user (?P<user>\S+)'
)
GENERIC_IP_RE = re.compile(r'\b(?:\d{1,3}\.){3}\d{1,3}\b')


@dataclass(slots=True)
class LogEvent:
    """Normalized log event across auth, nginx, and app_json sources."""

    timestamp: datetime
    source: LogSource
    level: LogLevel
    src_ip: str | None
    actor: str | None
    action: str
    status_code: int | None
    message: str
    raw_line: str

    def to_dict(self) -> dict[str, object]:
        data = asdict(self)
        data["timestamp"] = self.timestamp.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")
        return data


@dataclass
class ParseStats:
    """Throughput and quality counters for a parsing run."""

    lines_total: int = 0
    lines_parsed: int = 0
    malformed_skipped: int = 0
    elapsed_seconds: float = 0.0
    files_processed: int = 0
    sources_seen: dict[str, int] = field(default_factory=dict)

    @property
    def lines_per_sec(self) -> float:
        if self.elapsed_seconds <= 0:
            return 0.0
        return self.lines_total / self.elapsed_seconds

    def to_dict(self) -> dict[str, object]:
        return {
            "lines_total": self.lines_total,
            "lines_parsed": self.lines_parsed,
            "malformed_skipped": self.malformed_skipped,
            "elapsed_seconds": round(self.elapsed_seconds, 4),
            "lines_per_sec": round(self.lines_per_sec, 1),
            "files_processed": self.files_processed,
            "sources_seen": dict(self.sources_seen),
        }


def _normalize_level(raw_level: str | None) -> LogLevel:
    if not raw_level:
        return "INFO"
    return _LEVEL_ALIASES.get(raw_level.strip().upper(), "INFO")


def _parse_iso_timestamp(value: str) -> datetime | None:
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(text)
    except ValueError:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def detect_line_format(line: str) -> LogSource | None:
    """Detect format of a single log line by content sniffing."""
    stripped = line.strip()
    if not stripped:
        return None
    if stripped.startswith("{") and stripped.endswith("}"):
        try:
            obj = json.loads(stripped)
            if isinstance(obj, dict) and ("timestamp" in obj or "ts" in obj):
                return "app_json"
        except json.JSONDecodeError:
            return None
    if NGINX_RE.match(stripped):
        return "nginx"
    if AUTH_RE.match(stripped):
        return "auth"
    return None


def detect_file_format(path: Path, sample_lines: int = 20) -> LogSource | None:
    """Sniff up to sample_lines non-empty lines to determine a file's format."""
    counts: dict[LogSource, int] = {"auth": 0, "nginx": 0, "app_json": 0}
    checked = 0
    with path.open("r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            if not line.strip():
                continue
            fmt = detect_line_format(line)
            if fmt is not None:
                counts[fmt] += 1
            checked += 1
            if checked >= sample_lines:
                break
    best_fmt, best_count = max(counts.items(), key=lambda kv: kv[1])
    return best_fmt if best_count > 0 else None


def parse_auth_line(line: str, default_year: int = 2026) -> LogEvent | None:
    """Parse a single Linux auth.log / syslog line."""
    raw = line.rstrip("\r\n")
    m = AUTH_RE.match(raw)
    if not m:
        return None

    try:
        ts = datetime.strptime(f"{default_year} {m.group('ts')}", "%Y %b %d %H:%M:%S").replace(
            tzinfo=timezone.utc
        )
    except ValueError:
        return None

    proc = m.group("proc").lower()
    msg = m.group("msg").strip()
    src_ip: str | None = None
    actor: str | None = None
    action = f"{proc}_event"
    level: LogLevel = "INFO"

    if failed := SSH_FAILED_RE.search(msg):
        actor = failed.group("user")
        src_ip = failed.group("ip")
        action = "ssh_failed"
        level = "WARN"
    elif accepted := SSH_ACCEPTED_RE.search(msg):
        actor = accepted.group("user")
        src_ip = accepted.group("ip")
        action = "ssh_accepted"
        level = "INFO"
    elif disc := SSH_DISCONNECT_RE.search(msg):
        actor = disc.group("user")
        src_ip = disc.group("ip")
        action = "ssh_disconnect"
        level = "INFO"
    elif proc == "sudo" and (sudo_err := SUDO_ERROR_RE.search(msg)):
        actor = sudo_err.group("user")
        action = "sudo_error"
        level = "ERROR"
    elif pam := PAM_SESSION_RE.search(msg):
        actor = pam.group("user")
        action = "pam_session"
        level = "INFO"
    else:
        if ip_m := GENERIC_IP_RE.search(msg):
            src_ip = ip_m.group(0)
        if "error" in msg.lower() or "fail" in msg.lower():
            level = "ERROR"

    return LogEvent(
        timestamp=ts,
        source="auth",
        level=level,
        src_ip=src_ip,
        actor=actor,
        action=action,
        status_code=None,
        message=msg,
        raw_line=raw,
    )


def parse_nginx_line(line: str) -> LogEvent | None:
    """Parse a single Nginx combined access log line."""
    raw = line.rstrip("\r\n")
    m = NGINX_RE.match(raw)
    if not m:
        return None

    try:
        ts = datetime.strptime(m.group("ts"), "%d/%b/%Y:%H:%M:%S %z").astimezone(timezone.utc)
        status = int(m.group("status"))
    except ValueError:
        return None

    method = m.group("method")
    path = m.group("path")
    user = m.group("user")
    actor = None if user in ("-", "") else user

    if status >= 500:
        level: LogLevel = "ERROR"
    elif status >= 400:
        level = "WARN"
    else:
        level = "INFO"

    return LogEvent(
        timestamp=ts,
        source="nginx",
        level=level,
        src_ip=m.group("ip"),
        actor=actor,
        action="http_request",
        status_code=status,
        message=f"{method} {path} -> {status}",
        raw_line=raw,
    )


def parse_app_json_line(line: str) -> LogEvent | None:
    """Parse a single structured JSON application log line."""
    raw = line.rstrip("\r\n")
    stripped = raw.strip()
    if not stripped.startswith("{"):
        return None
    try:
        obj = json.loads(stripped)
    except json.JSONDecodeError:
        return None
    if not isinstance(obj, dict):
        return None

    ts_raw = obj.get("timestamp") or obj.get("ts")
    if not isinstance(ts_raw, str):
        return None
    ts = _parse_iso_timestamp(ts_raw)
    if ts is None:
        return None

    level = _normalize_level(str(obj.get("level", "INFO")))
    src_ip = obj.get("src_ip") or obj.get("ip") or obj.get("client_ip")
    actor = obj.get("service") or obj.get("actor") or obj.get("user")
    action = str(obj.get("action") or obj.get("event") or "app_event")

    status_raw = obj.get("status_code")
    status_code: int | None = None
    if status_raw is not None:
        try:
            status_code = int(status_raw)
        except (TypeError, ValueError):
            status_code = None

    message = str(obj.get("message") or obj.get("msg") or action)

    return LogEvent(
        timestamp=ts,
        source="app_json",
        level=level,
        src_ip=str(src_ip) if src_ip is not None else None,
        actor=str(actor) if actor is not None else None,
        action=action,
        status_code=status_code,
        message=message,
        raw_line=raw,
    )


def parse_line(
    line: str,
    source_hint: LogSource | None = None,
    default_year: int = 2026,
) -> LogEvent | None:
    """Parse a single line using source_hint or automatic content sniffing."""
    fmt = source_hint or detect_line_format(line)
    if fmt == "auth":
        return parse_auth_line(line, default_year=default_year)
    if fmt == "nginx":
        return parse_nginx_line(line)
    if fmt == "app_json":
        return parse_app_json_line(line)
    return None


def iter_parse_lines(
    lines: Iterable[str],
    source_hint: LogSource | None = None,
    stats: ParseStats | None = None,
    default_year: int = 2026,
) -> Iterator[LogEvent]:
    """Stream-parse an iterable of log lines, updating ParseStats in place."""
    t0 = time.perf_counter()
    active_hint = source_hint
    for line in lines:
        if not line.strip():
            continue
        if stats is not None:
            stats.lines_total += 1
        event = parse_line(line, source_hint=active_hint, default_year=default_year)
        if event is None and active_hint is not None:
            # Fallback to auto-sniffing if mixed formats appear
            event = parse_line(line, source_hint=None, default_year=default_year)
        if event is None:
            if stats is not None:
                stats.malformed_skipped += 1
            continue
        if active_hint is None:
            active_hint = event.source
        if stats is not None:
            stats.lines_parsed += 1
            stats.sources_seen[event.source] = stats.sources_seen.get(event.source, 0) + 1
        yield event
    if stats is not None:
        stats.elapsed_seconds += time.perf_counter() - t0


def iter_parse_stream(
    stream: TextIO,
    source_hint: LogSource | None = None,
    stats: ParseStats | None = None,
    default_year: int = 2026,
) -> Iterator[LogEvent]:
    """Stream-parse a text file object without loading the entire file into RAM."""
    yield from iter_parse_lines(stream, source_hint=source_hint, stats=stats, default_year=default_year)


def iter_parse_file(
    path: Path,
    source_hint: LogSource | None = None,
    stats: ParseStats | None = None,
    default_year: int = 2026,
) -> Iterator[LogEvent]:
    """Stream-parse a single log file with auto-format detection."""
    hint = source_hint or detect_file_format(path)
    if stats is not None:
        stats.files_processed += 1
    with path.open("r", encoding="utf-8", errors="replace") as fh:
        yield from iter_parse_lines(fh, source_hint=hint, stats=stats, default_year=default_year)


def iter_parse_path(
    target: Path,
    stats: ParseStats | None = None,
    default_year: int = 2026,
) -> Iterator[LogEvent]:
    """Stream-parse a single file or all .log/.jsonl/.txt files in a directory."""
    if target.is_file():
        yield from iter_parse_file(target, stats=stats, default_year=default_year)
        return
    if target.is_dir():
        files = sorted(
            p for p in target.iterdir()
            if p.is_file() and p.suffix.lower() in {".log", ".jsonl", ".txt", ".json"}
        )
        for file_path in files:
            yield from iter_parse_file(file_path, stats=stats, default_year=default_year)
        return
    raise FileNotFoundError(f"Input path does not exist: {target}")
