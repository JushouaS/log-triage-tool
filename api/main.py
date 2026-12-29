"""FastAPI wrapper for uploading log files and retrieving structured triage reports."""

from __future__ import annotations

import io
import os
from pathlib import Path

from fastapi import FastAPI, File, HTTPException, Query, UploadFile

from triage.detector import DetectorConfig, analyze_events
from triage.parsers import ParseStats, iter_parse_path, iter_parse_stream

app = FastAPI(
    title="Log Triage Tool API",
    description="Automated server log triage and incident summary service (deterministic rules + IsolationForest).",
    version="0.1.0",
)

DEFAULT_SAMPLE_DIR = Path(os.getenv("LOG_TRIAGE_SAMPLE_DIR", "sample_logs"))


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok", "service": "log-triage-tool"}


@app.post("/api/triage/analyze")
async def analyze_uploaded_logs(
    files: list[UploadFile] = File(..., description="One or more log files to analyze"),
    contamination: float = Query(0.05, gt=0.0, le=0.5, description="IsolationForest contamination ratio"),
) -> dict[str, object]:
    if not files:
        raise HTTPException(status_code=400, detail="At least one log file must be uploaded.")

    stats = ParseStats()
    events = []
    filenames: list[str] = []

    for upload in files:
        content = await upload.read()
        text = content.decode("utf-8", errors="replace")
        stream = io.StringIO(text)
        stats.files_processed += 1
        filenames.append(upload.filename or "uploaded.log")
        events.extend(iter_parse_stream(stream, stats=stats))

    result = analyze_events(events, stats=stats, config=DetectorConfig(contamination=contamination))
    payload = result.to_dict()
    payload["uploaded_files"] = filenames
    return payload


@app.post("/api/triage/analyze-samples")
def analyze_sample_logs(
    contamination: float = Query(0.05, gt=0.0, le=0.5, description="IsolationForest contamination ratio"),
) -> dict[str, object]:
    sample_dir = Path(os.getenv("LOG_TRIAGE_SAMPLE_DIR", str(DEFAULT_SAMPLE_DIR)))
    if not sample_dir.exists():
        raise HTTPException(status_code=404, detail=f"Sample logs directory not found: {sample_dir}")

    stats = ParseStats()
    events = list(iter_parse_path(sample_dir, stats=stats))
    result = analyze_events(events, stats=stats, config=DetectorConfig(contamination=contamination))
    payload = result.to_dict()
    payload["sample_dir"] = str(sample_dir)
    return payload
