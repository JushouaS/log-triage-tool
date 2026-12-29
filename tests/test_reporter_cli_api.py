"""Tests for Markdown/HTML reporting, CLI flags, and FastAPI endpoints."""

from pathlib import Path

from fastapi.testclient import TestClient

from api.main import app
from triage.cli import run_cli
from triage.detector import analyze_events
from triage.parsers import ParseStats, iter_parse_path
from triage.reporter import render_html, render_markdown


def test_markdown_and_html_renderers() -> None:
    stats = ParseStats()
    events = list(iter_parse_path(Path("sample_logs"), stats=stats))
    result = analyze_events(events, stats=stats)

    md = render_markdown(result, input_label="sample_logs")
    assert "# Log Triage Incident Digest" in md
    assert "Lines Parsed" in md
    assert "INC-001" in md

    html_doc = render_html(result, input_label="sample_logs")
    assert "<svg" in html_doc
    assert "https://" not in html_doc  # Strictly self-contained, no external CDN
    assert "Log Triage" in html_doc
    assert "INC-001" in html_doc


def test_cli_generates_reports_and_respects_fail_on(tmp_path: Path) -> None:
    md_out = tmp_path / "digest.md"
    html_out = tmp_path / "report.html"

    code_ok = run_cli([
        "--input", "sample_logs",
        "--contamination", "0.05",
        "--md-out", str(md_out),
        "--html-out", str(html_out),
    ])
    assert code_ok == 0
    assert md_out.exists()
    assert html_out.exists()

    code_fail = run_cli([
        "--input", "sample_logs",
        "--fail-on", "high",
    ])
    assert code_fail == 2


def test_fastapi_endpoints() -> None:
    client = TestClient(app)

    r_health = client.get("/health")
    assert r_health.status_code == 200
    assert r_health.json()["status"] == "ok"

    r_samples = client.post("/api/triage/analyze-samples")
    assert r_samples.status_code == 200
    body = r_samples.json()
    assert body["stats"]["lines_parsed"] == 18000
    assert body["incident_count"] >= 6

    sample_auth = Path("sample_logs/auth.log").read_bytes()
    r_upload = client.post(
        "/api/triage/analyze",
        files=[("files", ("auth.log", sample_auth, "text/plain"))],
    )
    assert r_upload.status_code == 200
    up_body = r_upload.json()
    assert up_body["stats"]["lines_parsed"] == 5000
    assert up_body["uploaded_files"] == ["auth.log"]
