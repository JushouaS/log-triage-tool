"""Tests for synthetic sample log generation."""

from pathlib import Path

from triage.parsers import iter_parse_file

SAMPLE_DIR = Path("sample_logs")
RFC5737_PREFIXES = ("192.0.2.", "198.51.100.", "203.0.113.")


def test_sample_files_exist_and_non_empty() -> None:
    expected = {
        "auth.log": 5000,
        "nginx_access.log": 10000,
        "app_json.log": 3000,
    }
    for filename, expected_count in expected.items():
        path = SAMPLE_DIR / filename
        assert path.exists(), f"Missing {path}"
        lines = [line for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]
        assert len(lines) == expected_count


def test_sample_logs_use_only_rfc5737_ips() -> None:
    for filename in ("auth.log", "nginx_access.log", "app_json.log"):
        ips = {ev.src_ip for ev in iter_parse_file(SAMPLE_DIR / filename) if ev.src_ip}
        assert ips, f"No IPs found in {filename}"
        for ip in ips:
            assert ip.startswith(RFC5737_PREFIXES), f"Non-RFC5737 IP found in {filename}: {ip}"
