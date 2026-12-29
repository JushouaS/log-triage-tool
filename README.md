# Log Triage Tool

Automated server log triage and incident summary tool built with **Python 3.12**, **FastAPI**, **pandas**, and **scikit-learn (Isolation Forest)**. Designed for **purely local, deterministic execution** with zero mandatory paid API keys.

![Log Triage HTML Incident Report](docs/report.png)

## Key Capabilities

- **Streaming Multi-Format Parsers (`triage/parsers.py`):** Auto-detects and normalizes Linux SSH/sudo (`auth.log`), Nginx combined access logs (`nginx_access.log`), and structured JSON application logs (`app_json.log`) into typed `LogEvent` records while gracefully counting malformed lines without crashing.
- **Two-Layer Triage Engine (`triage/detector.py`):**
  1. **Deterministic Security/Ops Rules:** Detects SSH brute-force bursts, suspicious logins after prior failures, repeated `sudo` privilege errors, HTTP 4xx/5xx error spikes, high-frequency single-IP request bursts, and repeated application `ERROR`/`CRITICAL` exceptions.
  2. **ML Anomaly Scoring (`IsolationForest`):** Aggregates events into 1-minute time buckets (`total_events`, `error_ratio`, `unique_ips`, `failed_auth_count`, `http_4xx_5xx_count`) and flags anomalous windows with an explainable top deviating feature vs. baseline median.
- **Self-Contained Reports & API (`triage/reporter.py`, `triage/cli.py`, `api/main.py`):** Generates crisp Markdown digests and zero-CDN HTML dashboards (with inline SVG anomaly timelines), supports CI severity gates (`--fail-on high|medium`), and exposes a containerized FastAPI service.
- **Optional LLM Hook (Off by Default):** Any optional LLM summary hook is disabled by default behind `ENABLE_LLM_SUMMARY=true`.

## Pipeline Architecture

```mermaid
flowchart LR
    A["Raw Logs<br/>(auth.log / nginx / app_json)"] --> B["Streaming Auto-Detector<br/>& Typed Parsers"]
    B --> C["Normalized LogEvent Stream<br/>+ Malformed Line Counter"]
    C --> D["Layer 1: Deterministic Rules<br/>(SSH, HTTP, Sudo, App Errors)"]
    C --> E["Layer 2: 1m Feature Buckets<br/>+ IsolationForest Anomaly Scoring"]
    D --> F["Severity Ranker<br/>(HIGH / MEDIUM / LOW)"]
    E --> F
    F --> G["Markdown Digest<br/>& Self-Contained HTML Report"]
    F --> H["FastAPI JSON API<br/>(/api/triage/analyze)"]
```

## Reproducible 100,000-Line Benchmark

Measured locally on Python 3.12 via `python -m scripts.benchmark` (uninstrumented streaming parse throughput + `tracemalloc` peak memory):

| Format | Lines Parsed | Elapsed (s) | Throughput (lines/sec) | Peak Memory (MB) |
| --- | ---: | ---: | ---: | ---: |
| `auth` (auth.log) | 30,000 | 0.247 | 121,317 | 0.03 |
| `nginx` (nginx_access.log) | 50,000 | 0.434 | 115,298 | 0.03 |
| `app_json` (app_json.log) | 20,000 | 0.082 | 243,048 | 0.03 |
| **Total / Combined** | **100,000** | **0.763** | **131,021** | **0.03** |

> Streaming generators keep peak parsing memory constant (~30 KB) regardless of input file size.

## Quickstart

### 1. Local CLI

```bash
python -m venv .venv
# Linux/macOS: source .venv/bin/activate
# Windows PowerShell: .\.venv\Scripts\Activate.ps1
pip install -r requirements.txt

# Generate synthetic RFC 5737 sample logs (18,000 lines across 3 formats)
python -m triage.generate_samples --output-dir sample_logs

# Run triage and generate Markdown + HTML reports
python -m triage.cli \
  --input sample_logs \
  --contamination 0.05 \
  --md-out reports/digest.md \
  --html-out reports/report.html

# Optional CI gate (exits with code 2 if HIGH severity incidents are detected)
python -m triage.cli --input sample_logs --fail-on high

# Run test suite & 100k-line benchmark
pytest -v
python -m scripts.benchmark
```

### 2. Docker Compose (FastAPI Service)

```bash
docker compose up --build -d

# Health check
curl http://localhost:8000/health

# Analyze bundled synthetic sample logs
curl -X POST http://localhost:8000/api/triage/analyze-samples

# Upload one or more log files for triage
curl -X POST -F "files=@sample_logs/auth.log" http://localhost:8000/api/triage/analyze
```

## Sample Markdown Incident Digest

Excerpt from `python -m triage.cli --input sample_logs --md-out reports/digest.md`:

```markdown
# Log Triage Incident Digest

- **Input:** `sample_logs`
- **Sources Parsed:** `app_json` (3,000), `auth` (5,000), `nginx` (10,000)
- **IsolationForest Contamination:** `0.05` (6 anomalous 1m buckets)

## Executive KPIs

| Metric | Value |
| --- | ---: |
| Lines Parsed | 18,000 |
| Malformed Skipped | 0 |
| Parse Elapsed | 0.144 s |
| Throughput | 124,817 lines/sec |
| Incidents (HIGH / MEDIUM / LOW) | 14 / 7 / 2 |

## Top Ranked Incidents

| ID | Severity | Type | Title | Window (UTC) | Events | Affected IPs / Actors |
| --- | --- | --- | --- | --- | ---: | --- |
| `INC-001` | **HIGH** | `anomaly` | Anomalous 1m window (error ratio spike) | 2026-01-15 09:28:00 – 09:28:59 UTC | 254 | `192.0.2.46, 192.0.2.38, billing-api` |
| `INC-003` | **HIGH** | `rule` | High-frequency request burst from 203.0.113.105 | 2026-01-15 08:35:00 – 08:36:29 UTC | 180 | `203.0.113.105` |
| `INC-004` | **HIGH** | `rule` | HTTP 4xx/5xx error spike (160 errors) | 2026-01-15 09:26:28 – 09:31:12 UTC | 160 | `198.51.100.34, 192.0.2.21` |
| `INC-006` | **HIGH** | `rule` | Repeated billing-api ERROR/CRITICAL exceptions (47 events) | 2026-01-15 09:25:04 – 09:29:50 UTC | 47 | `192.0.2.13, 192.0.2.30, billing-api` |
| `INC-007` | **HIGH** | `rule` | SSH brute-force burst from 203.0.113.42 | 2026-01-15 08:22:00 – 08:23:42 UTC | 35 | `203.0.113.42, admin, guest` |
| `INC-008` | **HIGH** | `rule` | Suspicious SSH login after 14 failures from 203.0.113.77 | 2026-01-15 08:54:00 – 08:55:02 UTC | 15 | `203.0.113.77, svc-deploy` |
```

## Project Structure

```text
log-triage-tool/
├── api/
│   └── main.py                 # FastAPI service (/health, /api/triage/analyze, /api/triage/analyze-samples)
├── docs/
│   └── report.png              # Screenshot of generated self-contained HTML report
├── sample_logs/                # Synthetic RFC 5737 sample logs (auth, nginx, app_json)
├── scripts/
│   └── benchmark.py            # Reproducible 100k-line streaming benchmark + tracemalloc
├── tests/                      # Pytest suite covering samples, parsers, rules, ML, CLI, and API
├── triage/
│   ├── generate_samples.py     # Anonymized RFC 5737 synthetic log generator
│   ├── parsers.py              # Streaming multi-format auto-detecting parsers
│   ├── detector.py             # Deterministic rules + IsolationForest anomaly engine
│   ├── reporter.py             # Markdown & self-contained HTML (inline SVG) renderers
│   └── cli.py                  # CLI with --contamination, --md-out, --html-out, --fail-on
├── .github/workflows/ci.yml    # GitHub Actions CI (pytest + CLI smoke test + report artifacts)
├── Dockerfile
├── docker-compose.yml
├── pyproject.toml
└── requirements.txt
```
