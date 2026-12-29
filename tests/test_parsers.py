"""Unit tests for multi-format log parsers, auto-detection, and malformed handling."""

from datetime import timezone
from pathlib import Path

from triage.parsers import (
    ParseStats,
    detect_file_format,
    detect_line_format,
    iter_parse_file,
    iter_parse_lines,
    iter_parse_path,
    parse_line,
)


def test_parse_valid_auth_lines() -> None:
    failed = "Jan 15 08:22:00 bastion-01 sshd[12345]: Failed password for invalid user admin from 203.0.113.42 port 50123 ssh2"
    accepted = "Jan 15 08:55:02 bastion-01 sshd[24811]: Accepted password for svc-deploy from 203.0.113.77 port 51204 ssh2"
    sudo_err = "Jan 15 09:18:00 app-prod-02 sudo:    dave : user NOT in sudoers ; TTY=pts/1 ; PWD=/home/dave ; USER=root ; COMMAND=/bin/cat /etc/shadow"

    ev_fail = parse_line(failed)
    assert ev_fail is not None
    assert ev_fail.source == "auth"
    assert ev_fail.level == "WARN"
    assert ev_fail.action == "ssh_failed"
    assert ev_fail.src_ip == "203.0.113.42"
    assert ev_fail.actor == "admin"
    assert ev_fail.timestamp.tzinfo == timezone.utc

    ev_acc = parse_line(accepted)
    assert ev_acc is not None
    assert ev_acc.action == "ssh_accepted"
    assert ev_acc.level == "INFO"
    assert ev_acc.actor == "svc-deploy"

    ev_sudo = parse_line(sudo_err)
    assert ev_sudo is not None
    assert ev_sudo.action == "sudo_error"
    assert ev_sudo.level == "ERROR"
    assert ev_sudo.actor == "dave"


def test_parse_valid_nginx_lines() -> None:
    ok_line = '192.0.2.15 - - [15/Jan/2026:08:00:01 +0000] "GET /api/v1/items HTTP/1.1" 200 1024 "-" "curl/8.7.1"'
    err_line = '203.0.113.105 - - [15/Jan/2026:08:35:05 +0000] "GET /.env HTTP/1.1" 404 312 "-" "SecurityScanner/2.4"'
    srv_line = '192.0.2.22 - - [15/Jan/2026:09:28:10 +0000] "POST /api/v1/orders HTTP/1.1" 503 240 "-" "curl/8.7.1"'

    ev_ok = parse_line(ok_line)
    assert ev_ok is not None
    assert ev_ok.source == "nginx"
    assert ev_ok.level == "INFO"
    assert ev_ok.status_code == 200
    assert ev_ok.src_ip == "192.0.2.15"
    assert ev_ok.action == "http_request"

    ev_err = parse_line(err_line)
    assert ev_err is not None
    assert ev_err.level == "WARN"
    assert ev_err.status_code == 404

    ev_srv = parse_line(srv_line)
    assert ev_srv is not None
    assert ev_srv.level == "ERROR"
    assert ev_srv.status_code == 503


def test_parse_valid_app_json_lines() -> None:
    line = (
        '{"timestamp": "2026-01-15T09:28:05Z", "level": "CRITICAL", '
        '"service": "billing-api", "src_ip": "192.0.2.30", '
        '"action": "db_query_timeout", "status_code": 503, '
        '"message": "DatabaseConnectionError: pool exhausted"}'
    )
    ev = parse_line(line)
    assert ev is not None
    assert ev.source == "app_json"
    assert ev.level == "CRITICAL"
    assert ev.actor == "billing-api"
    assert ev.src_ip == "192.0.2.30"
    assert ev.status_code == 503
    assert ev.action == "db_query_timeout"


def test_auto_format_detection(tmp_path: Path) -> None:
    auth_line = "Jan 15 08:01:00 bastion-01 sshd[111]: Accepted publickey for alice from 192.0.2.11 port 50000 ssh2"
    nginx_line = '192.0.2.11 - - [15/Jan/2026:08:01:00 +0000] "GET / HTTP/1.1" 200 512 "-" "curl/8.7.1"'
    json_line = '{"timestamp": "2026-01-15T08:01:00Z", "level": "INFO", "service": "api", "message": "ok"}'

    assert detect_line_format(auth_line) == "auth"
    assert detect_line_format(nginx_line) == "nginx"
    assert detect_line_format(json_line) == "app_json"
    assert detect_line_format("not a valid log line") is None

    for name, content, expected in [
        ("mystery1.log", auth_line + "\n", "auth"),
        ("mystery2.log", nginx_line + "\n", "nginx"),
        ("mystery3.log", json_line + "\n", "app_json"),
    ]:
        p = tmp_path / name
        p.write_text(content, encoding="utf-8")
        assert detect_file_format(p) == expected


def test_malformed_lines_are_counted_and_skipped() -> None:
    mixed = [
        '{"timestamp": "2026-01-15T08:01:00Z", "level": "INFO", "service": "api", "message": "ok"}',
        "{broken json line",
        "completely random garbage text without timestamp",
        '{"level": "ERROR", "message": "missing timestamp"}',
        '{"timestamp": "2026-01-15T08:02:00Z", "level": "ERROR", "service": "api", "message": "boom"}',
    ]
    stats = ParseStats()
    events = list(iter_parse_lines(mixed, stats=stats))
    assert len(events) == 2
    assert stats.lines_total == 5
    assert stats.lines_parsed == 2
    assert stats.malformed_skipped == 3


def test_streaming_parse_on_sample_logs() -> None:
    stats = ParseStats()
    count = sum(1 for _ in iter_parse_path(Path("sample_logs"), stats=stats))
    assert count == 18000
    assert stats.lines_parsed == 18000
    assert stats.malformed_skipped == 0
    assert stats.files_processed == 3
    assert stats.sources_seen == {"auth": 5000, "nginx": 10000, "app_json": 3000}
    assert stats.lines_per_sec > 0
