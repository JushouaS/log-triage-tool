"""Unit tests for deterministic detection rules and IsolationForest anomaly scoring."""

from datetime import datetime, timedelta, timezone
from pathlib import Path

from triage.detector import DetectorConfig, analyze_events
from triage.parsers import LogEvent, ParseStats, iter_parse_path


def _make_event(
    ts: datetime,
    source: str = "auth",
    level: str = "INFO",
    src_ip: str | None = "192.0.2.10",
    actor: str | None = "alice",
    action: str = "ssh_accepted",
    status_code: int | None = None,
    message: str = "ok",
) -> LogEvent:
    return LogEvent(
        timestamp=ts,
        source=source,  # type: ignore[arg-type]
        level=level,  # type: ignore[arg-type]
        src_ip=src_ip,
        actor=actor,
        action=action,
        status_code=status_code,
        message=message,
        raw_line=message,
    )


def test_ssh_brute_force_and_suspicious_login_rules() -> None:
    base = datetime(2026, 1, 15, 10, 0, 0, tzinfo=timezone.utc)
    events = [
        _make_event(
            base + timedelta(seconds=i * 5),
            source="auth",
            level="WARN",
            src_ip="203.0.113.55",
            actor="svc-deploy",
            action="ssh_failed",
            message="Failed password",
        )
        for i in range(10)
    ]
    events.append(
        _make_event(
            base + timedelta(seconds=60),
            source="auth",
            level="INFO",
            src_ip="203.0.113.55",
            actor="svc-deploy",
            action="ssh_accepted",
            message="Accepted password",
        )
    )

    result = analyze_events(events, config=DetectorConfig(min_buckets_for_ml=100))
    rule_names = {inc.rule_name for inc in result.incidents}
    assert "ssh_brute_force" in rule_names
    assert "suspicious_login_after_failures" in rule_names
    assert result.incidents[0].severity == "HIGH"


def test_http_error_spike_and_ip_burst_rules() -> None:
    base = datetime(2026, 1, 15, 11, 0, 0, tzinfo=timezone.utc)
    events = [
        _make_event(
            base + timedelta(milliseconds=i * 500),
            source="nginx",
            level="WARN",
            src_ip="203.0.113.99",
            actor=None,
            action="http_request",
            status_code=404,
            message="GET /.env -> 404",
        )
        for i in range(75)
    ]

    result = analyze_events(events, config=DetectorConfig(min_buckets_for_ml=100))
    rule_names = {inc.rule_name for inc in result.incidents}
    assert "http_error_spike" in rule_names
    assert "single_ip_request_burst" in rule_names


def test_repeated_app_errors_rule() -> None:
    base = datetime(2026, 1, 15, 12, 0, 0, tzinfo=timezone.utc)
    events = [
        _make_event(
            base + timedelta(seconds=i * 3),
            source="app_json",
            level="CRITICAL" if i == 0 else "ERROR",
            src_ip="192.0.2.20",
            actor="billing-api",
            action="db_timeout",
            status_code=503,
            message="DatabaseConnectionError: pool exhausted",
        )
        for i in range(15)
    ]

    result = analyze_events(events, config=DetectorConfig(min_buckets_for_ml=100))
    rule_names = {inc.rule_name for inc in result.incidents}
    assert "repeated_app_exceptions" in rule_names
    inc = next(i for i in result.incidents if i.rule_name == "repeated_app_exceptions")
    assert inc.severity == "HIGH"
    assert "billing-api" in inc.affected_actors


def test_isolation_forest_detects_anomalous_bucket() -> None:
    base = datetime(2026, 1, 15, 8, 0, 0, tzinfo=timezone.utc)
    events: list[LogEvent] = []
    # 30 normal minutes with ~5 normal INFO events each
    for minute in range(30):
        ts = base + timedelta(minutes=minute)
        for i in range(5):
            events.append(
                _make_event(
                    ts + timedelta(seconds=i * 10),
                    source="nginx",
                    level="INFO",
                    src_ip=f"192.0.2.{10 + i}",
                    action="http_request",
                    status_code=200,
                )
            )
    # Inject massive anomaly at minute 15: 120 500-errors
    spike_ts = base + timedelta(minutes=15)
    for i in range(120):
        events.append(
            _make_event(
                spike_ts + timedelta(milliseconds=i * 400),
                source="nginx",
                level="ERROR",
                src_ip="203.0.113.200",
                action="http_request",
                status_code=500,
            )
        )

    result = analyze_events(events, config=DetectorConfig(contamination=0.05))
    anomalies = [inc for inc in result.incidents if inc.category == "anomaly"]
    assert len(anomalies) >= 1
    anomaly_minutes = {inc.start_time for inc in anomalies}
    assert spike_ts in anomaly_minutes
    flagged_bucket = next(b for b in result.buckets if b.bucket_start == spike_ts)
    assert flagged_bucket.is_anomaly is True
    assert flagged_bucket.top_feature is not None


def test_end_to_end_detection_on_sample_logs() -> None:
    stats = ParseStats()
    events = list(iter_parse_path(Path("sample_logs"), stats=stats))
    result = analyze_events(events, stats=stats)

    rule_names = {inc.rule_name for inc in result.incidents}
    assert "ssh_brute_force" in rule_names
    assert "suspicious_login_after_failures" in rule_names
    assert "http_error_spike" in rule_names
    assert "single_ip_request_burst" in rule_names
    assert "repeated_app_exceptions" in rule_names
    assert "isolation_forest_anomaly" in rule_names
    assert result.severity_counts["HIGH"] >= 3
