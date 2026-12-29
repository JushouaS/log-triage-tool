"""Two-layer triage engine: deterministic security/ops rules + IsolationForest anomaly scoring."""

from __future__ import annotations

import os
from collections import Counter, defaultdict, deque
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Iterable, Literal

import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest

from triage.parsers import LogEvent, ParseStats

Severity = Literal["HIGH", "MEDIUM", "LOW"]
SEVERITY_RANK: dict[Severity, int] = {"HIGH": 0, "MEDIUM": 1, "LOW": 2}

FEATURE_LABELS: dict[str, str] = {
    "total_events": "total events/min",
    "error_ratio": "error ratio",
    "unique_ips": "unique source IPs/min",
    "failed_auth_count": "failed SSH auths/min",
    "http_4xx_5xx_count": "HTTP 4xx/5xx responses/min",
}


@dataclass
class Incident:
    """Ranked security or operational incident produced by rule or ML detection."""

    id: str
    severity: Severity
    category: Literal["rule", "anomaly"]
    rule_name: str
    title: str
    start_time: datetime
    end_time: datetime
    affected_ips: list[str]
    affected_actors: list[str]
    event_count: int
    summary: str
    next_step: str
    anomaly_score: float | None = None

    def to_dict(self) -> dict[str, object]:
        data = asdict(self)
        data["start_time"] = self.start_time.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")
        data["end_time"] = self.end_time.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")
        if self.anomaly_score is not None:
            data["anomaly_score"] = round(self.anomaly_score, 4)
        return data


@dataclass
class TimeBucket:
    """1-minute aggregated metrics used for IsolationForest scoring and timeline charts."""

    bucket_start: datetime
    total_events: int
    error_ratio: float
    unique_ips: int
    failed_auth_count: int
    http_4xx_5xx_count: int
    is_anomaly: bool = False
    anomaly_score: float = 0.0
    top_feature: str | None = None

    def to_dict(self) -> dict[str, object]:
        return {
            "bucket_start": self.bucket_start.astimezone(timezone.utc).isoformat().replace("+00:00", "Z"),
            "total_events": self.total_events,
            "error_ratio": round(self.error_ratio, 4),
            "unique_ips": self.unique_ips,
            "failed_auth_count": self.failed_auth_count,
            "http_4xx_5xx_count": self.http_4xx_5xx_count,
            "is_anomaly": self.is_anomaly,
            "anomaly_score": round(self.anomaly_score, 4),
            "top_feature": self.top_feature,
        }


@dataclass
class DetectorConfig:
    """Configurable thresholds for deterministic rules and IsolationForest."""

    ssh_brute_min_failures: int = 8
    ssh_brute_window_minutes: int = 5
    suspicious_login_min_prior_failures: int = 3
    suspicious_login_window_minutes: int = 15
    http_error_spike_threshold: int = 25
    http_error_window_minutes: int = 2
    ip_burst_threshold: int = 60
    ip_burst_window_minutes: int = 2
    app_error_threshold: int = 10
    app_error_window_minutes: int = 5
    sudo_error_threshold: int = 5
    sudo_error_window_minutes: int = 10
    contamination: float = 0.05
    min_buckets_for_ml: int = 10
    random_state: int = 42


@dataclass
class TriageResult:
    """Complete output of a log triage run."""

    stats: ParseStats
    incidents: list[Incident]
    buckets: list[TimeBucket]
    top_ips: list[tuple[str, int]]
    contamination: float
    optional_llm_summary: str | None = None
    generated_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))

    @property
    def severity_counts(self) -> dict[Severity, int]:
        counts: dict[Severity, int] = {"HIGH": 0, "MEDIUM": 0, "LOW": 0}
        for inc in self.incidents:
            counts[inc.severity] += 1
        return counts

    def to_dict(self) -> dict[str, object]:
        return {
            "generated_at": self.generated_at.astimezone(timezone.utc).isoformat().replace("+00:00", "Z"),
            "stats": self.stats.to_dict(),
            "severity_counts": self.severity_counts,
            "contamination": self.contamination,
            "incident_count": len(self.incidents),
            "incidents": [inc.to_dict() for inc in self.incidents],
            "top_source_ips": [{"ip": ip, "count": cnt} for ip, cnt in self.top_ips],
            "timeline_buckets": [b.to_dict() for b in self.buckets],
            "optional_llm_summary": self.optional_llm_summary,
        }


def _detect_ssh_brute_force(events: list[LogEvent], cfg: DetectorConfig) -> list[Incident]:
    """Rule 1: >= N failed SSH logins from same src_ip within window."""
    by_ip: dict[str, list[LogEvent]] = defaultdict(list)
    for ev in events:
        if ev.action == "ssh_failed" and ev.src_ip:
            by_ip[ev.src_ip].append(ev)

    incidents: list[Incident] = []
    window = timedelta(minutes=cfg.ssh_brute_window_minutes)
    for ip, evs in by_ip.items():
        evs.sort(key=lambda e: e.timestamp)
        dq: deque[LogEvent] = deque()
        matched_events: list[LogEvent] = []
        for ev in evs:
            dq.append(ev)
            while dq and (ev.timestamp - dq[0].timestamp) > window:
                dq.popleft()
            if len(dq) >= cfg.ssh_brute_min_failures:
                matched_events.extend(dq)
                dq.clear()

        # Deduplicate while preserving chronological order
        if not matched_events:
            continue
        unique_evs = sorted({id(e): e for e in matched_events}.values(), key=lambda e: e.timestamp)
        # Re-expand to include all failures from that IP inside [start, end + window]
        start_ts = unique_evs[0].timestamp
        end_ts = unique_evs[-1].timestamp
        full_burst = [e for e in evs if start_ts <= e.timestamp <= end_ts + window]
        actors = sorted({e.actor for e in full_burst if e.actor})
        incidents.append(
            Incident(
                id="",
                severity="HIGH" if len(full_burst) >= cfg.ssh_brute_min_failures * 2 else "MEDIUM",
                category="rule",
                rule_name="ssh_brute_force",
                title=f"SSH brute-force burst from {ip}",
                start_time=full_burst[0].timestamp,
                end_time=full_burst[-1].timestamp,
                affected_ips=[ip],
                affected_actors=actors[:10],
                event_count=len(full_burst),
                summary=(
                    f"{len(full_burst)} failed SSH authentication attempts from {ip} "
                    f"targeting {len(actors)} account(s) within {cfg.ssh_brute_window_minutes}m windows."
                ),
                next_step=(
                    f"Block or rate-limit {ip} at perimeter firewall/fail2ban, verify targeted accounts "
                    f"({', '.join(actors[:5]) or 'unknown'}) have password auth disabled, and check for lateral movement."
                ),
            )
        )
    return incidents


def _detect_suspicious_login_after_failures(events: list[LogEvent], cfg: DetectorConfig) -> list[Incident]:
    """Rule 2: Failed SSH logins followed by ssh_accepted from the same IP."""
    by_ip: dict[str, list[LogEvent]] = defaultdict(list)
    for ev in events:
        if ev.action in {"ssh_failed", "ssh_accepted"} and ev.src_ip:
            by_ip[ev.src_ip].append(ev)

    incidents: list[Incident] = []
    window = timedelta(minutes=cfg.suspicious_login_window_minutes)
    for ip, evs in by_ip.items():
        evs.sort(key=lambda e: e.timestamp)
        recent_failures: deque[LogEvent] = deque()
        for ev in evs:
            if ev.action == "ssh_failed":
                recent_failures.append(ev)
                continue
            # ev.action == "ssh_accepted"
            while recent_failures and (ev.timestamp - recent_failures[0].timestamp) > window:
                recent_failures.popleft()
            if len(recent_failures) >= cfg.suspicious_login_min_prior_failures:
                actors = sorted({e.actor for e in list(recent_failures) + [ev] if e.actor})
                incidents.append(
                    Incident(
                        id="",
                        severity="HIGH",
                        category="rule",
                        rule_name="suspicious_login_after_failures",
                        title=f"Suspicious SSH login after {len(recent_failures)} failures from {ip}",
                        start_time=recent_failures[0].timestamp,
                        end_time=ev.timestamp,
                        affected_ips=[ip],
                        affected_actors=actors,
                        event_count=len(recent_failures) + 1,
                        summary=(
                            f"Source {ip} succeeded authenticating as '{ev.actor or 'unknown'}' "
                            f"after {len(recent_failures)} failed attempts within {cfg.suspicious_login_window_minutes}m."
                        ),
                        next_step=(
                            f"Immediately audit active SSH sessions for '{ev.actor or 'unknown'}' from {ip}, "
                            "rotate credentials/keys, and inspect shell history and sudo logs."
                        ),
                    )
                )
                recent_failures.clear()
    return incidents


def _detect_sudo_privilege_errors(events: list[LogEvent], cfg: DetectorConfig) -> list[Incident]:
    """Bonus auth rule: Repeated sudo authorization errors."""
    by_actor: dict[str, list[LogEvent]] = defaultdict(list)
    for ev in events:
        if ev.action == "sudo_error":
            by_actor[ev.actor or "unknown"].append(ev)

    incidents: list[Incident] = []
    window = timedelta(minutes=cfg.sudo_error_window_minutes)
    for actor, evs in by_actor.items():
        evs.sort(key=lambda e: e.timestamp)
        dq: deque[LogEvent] = deque()
        triggered = False
        for ev in evs:
            dq.append(ev)
            while dq and (ev.timestamp - dq[0].timestamp) > window:
                dq.popleft()
            if len(dq) >= cfg.sudo_error_threshold:
                triggered = True
                break
        if triggered:
            incidents.append(
                Incident(
                    id="",
                    severity="MEDIUM",
                    category="rule",
                    rule_name="sudo_privilege_errors",
                    title=f"Repeated sudo privilege errors by '{actor}'",
                    start_time=evs[0].timestamp,
                    end_time=evs[-1].timestamp,
                    affected_ips=sorted({e.src_ip for e in evs if e.src_ip}),
                    affected_actors=[actor],
                    event_count=len(evs),
                    summary=f"User '{actor}' triggered {len(evs)} unauthorized sudo attempts.",
                    next_step=(
                        f"Verify whether '{actor}' attempted unauthorized privilege escalation, "
                        "review /var/log/auth.log commands, and confirm sudoers policy."
                    ),
                )
            )
    return incidents


def _detect_http_error_spike(events: list[LogEvent], cfg: DetectorConfig) -> list[Incident]:
    """Rule 3: HTTP 4xx/5xx error spike over a rolling time window."""
    http_errors = [
        ev for ev in events
        if ev.source == "nginx" and ev.status_code is not None and ev.status_code >= 400
    ]
    http_errors.sort(key=lambda e: e.timestamp)
    if not http_errors:
        return []

    window = timedelta(minutes=cfg.http_error_window_minutes)
    dq: deque[LogEvent] = deque()
    spike_windows: list[list[LogEvent]] = []

    for ev in http_errors:
        dq.append(ev)
        while dq and (ev.timestamp - dq[0].timestamp) > window:
            dq.popleft()
        if len(dq) >= cfg.http_error_spike_threshold:
            if spike_windows and (ev.timestamp - spike_windows[-1][-1].timestamp) <= window:
                spike_windows[-1].append(ev)
            else:
                spike_windows.append(list(dq))

    incidents: list[Incident] = []
    for cluster in spike_windows:
        unique_evs = sorted({id(e): e for e in cluster}.values(), key=lambda e: e.timestamp)
        status_counts = Counter(e.status_code for e in unique_evs if e.status_code is not None)
        five_xx = sum(cnt for code, cnt in status_counts.items() if code >= 500)
        ips = [ip for ip, _ in Counter(e.src_ip for e in unique_evs if e.src_ip).most_common(5)]
        top_codes = ", ".join(f"{code}({cnt})" for code, cnt in status_counts.most_common(4))
        severity: Severity = "HIGH" if five_xx >= cfg.http_error_spike_threshold // 2 else "MEDIUM"
        incidents.append(
            Incident(
                id="",
                severity=severity,
                category="rule",
                rule_name="http_error_spike",
                title=f"HTTP 4xx/5xx error spike ({len(unique_evs)} errors)",
                start_time=unique_evs[0].timestamp,
                end_time=unique_evs[-1].timestamp,
                affected_ips=ips,
                affected_actors=[],
                event_count=len(unique_evs),
                summary=f"Detected {len(unique_evs)} HTTP error responses in a rolling spike ({top_codes}).",
                next_step=(
                    "Correlate 5xx spikes with upstream app/database health and latency logs; "
                    "for 4xx spikes, inspect top source IPs for automated path scanning or WAF triggers."
                ),
            )
        )
    return incidents


def _detect_single_ip_request_burst(events: list[LogEvent], cfg: DetectorConfig) -> list[Incident]:
    """Rule 4: High-frequency single-IP HTTP request burst."""
    by_ip: dict[str, list[LogEvent]] = defaultdict(list)
    for ev in events:
        if ev.source == "nginx" and ev.src_ip:
            by_ip[ev.src_ip].append(ev)

    incidents: list[Incident] = []
    window = timedelta(minutes=cfg.ip_burst_window_minutes)
    for ip, evs in by_ip.items():
        evs.sort(key=lambda e: e.timestamp)
        dq: deque[LogEvent] = deque()
        peak_cluster: list[LogEvent] = []
        for ev in evs:
            dq.append(ev)
            while dq and (ev.timestamp - dq[0].timestamp) > window:
                dq.popleft()
            if len(dq) >= cfg.ip_burst_threshold and len(dq) > len(peak_cluster):
                peak_cluster = list(dq)

        if not peak_cluster:
            continue
        err_cnt = sum(1 for e in peak_cluster if (e.status_code or 0) >= 400)
        err_pct = (err_cnt / len(peak_cluster)) * 100.0
        severity: Severity = "HIGH" if err_pct >= 50.0 or len(peak_cluster) >= cfg.ip_burst_threshold * 2 else "MEDIUM"
        incidents.append(
            Incident(
                id="",
                severity=severity,
                category="rule",
                rule_name="single_ip_request_burst",
                title=f"High-frequency request burst from {ip}",
                start_time=peak_cluster[0].timestamp,
                end_time=peak_cluster[-1].timestamp,
                affected_ips=[ip],
                affected_actors=[],
                event_count=len(peak_cluster),
                summary=(
                    f"Single IP {ip} sent {len(peak_cluster)} requests within {cfg.ip_burst_window_minutes}m "
                    f"({err_pct:.1f}% 4xx/5xx responses)."
                ),
                next_step=(
                    f"Inspect requested URIs and User-Agent for {ip}; apply rate limiting or WAF block "
                    "if traffic matches vulnerability scanning or scraping."
                ),
            )
        )
    return incidents


def _detect_repeated_app_errors(events: list[LogEvent], cfg: DetectorConfig) -> list[Incident]:
    """Rule 5: Repeated application ERROR/CRITICAL exceptions per service."""
    by_service: dict[str, list[LogEvent]] = defaultdict(list)
    for ev in events:
        if ev.source == "app_json" and ev.level in {"ERROR", "CRITICAL"}:
            by_service[ev.actor or "unknown-service"].append(ev)

    incidents: list[Incident] = []
    window = timedelta(minutes=cfg.app_error_window_minutes)
    for service, evs in by_service.items():
        evs.sort(key=lambda e: e.timestamp)
        dq: deque[LogEvent] = deque()
        clusters: list[list[LogEvent]] = []
        for ev in evs:
            dq.append(ev)
            while dq and (ev.timestamp - dq[0].timestamp) > window:
                dq.popleft()
            if len(dq) >= cfg.app_error_threshold:
                if clusters and (ev.timestamp - clusters[-1][-1].timestamp) <= window:
                    clusters[-1].append(ev)
                else:
                    clusters.append(list(dq))

        for cluster in clusters:
            unique_evs = sorted({id(e): e for e in cluster}.values(), key=lambda e: e.timestamp)
            crit_cnt = sum(1 for e in unique_evs if e.level == "CRITICAL")
            top_msg = Counter(e.message for e in unique_evs).most_common(1)[0][0]
            ips = [ip for ip, _ in Counter(e.src_ip for e in unique_evs if e.src_ip).most_common(5)]
            severity: Severity = "HIGH" if crit_cnt > 0 or len(unique_evs) >= cfg.app_error_threshold * 3 else "MEDIUM"
            incidents.append(
                Incident(
                    id="",
                    severity=severity,
                    category="rule",
                    rule_name="repeated_app_exceptions",
                    title=f"Repeated {service} ERROR/CRITICAL exceptions ({len(unique_evs)} events)",
                    start_time=unique_evs[0].timestamp,
                    end_time=unique_evs[-1].timestamp,
                    affected_ips=ips,
                    affected_actors=[service],
                    event_count=len(unique_evs),
                    summary=(
                        f"Service '{service}' logged {len(unique_evs)} ERROR/CRITICAL events "
                        f"({crit_cnt} CRITICAL). Most frequent: \"{top_msg}\"."
                    ),
                    next_step=(
                        f"Inspect '{service}' deployment/dependency metrics, connection pool saturation, "
                        "and recent releases around this time window."
                    ),
                )
            )
    return incidents


def _build_time_buckets(events: list[LogEvent]) -> list[TimeBucket]:
    """Aggregate normalized events into 1-minute UTC buckets."""
    if not events:
        return []

    grouped: dict[datetime, list[LogEvent]] = defaultdict(list)
    for ev in events:
        minute = ev.timestamp.astimezone(timezone.utc).replace(second=0, microsecond=0)
        grouped[minute].append(ev)

    min_ts = min(grouped.keys())
    max_ts = max(grouped.keys())
    buckets: list[TimeBucket] = []
    cursor = min_ts
    while cursor <= max_ts:
        evs = grouped.get(cursor, [])
        total = len(evs)
        errors = sum(1 for e in evs if e.level in {"ERROR", "CRITICAL"})
        unique_ips = len({e.src_ip for e in evs if e.src_ip})
        failed_auth = sum(1 for e in evs if e.action == "ssh_failed")
        http_err = sum(1 for e in evs if e.source == "nginx" and (e.status_code or 0) >= 400)
        buckets.append(
            TimeBucket(
                bucket_start=cursor,
                total_events=total,
                error_ratio=(errors / total) if total > 0 else 0.0,
                unique_ips=unique_ips,
                failed_auth_count=failed_auth,
                http_4xx_5xx_count=http_err,
            )
        )
        cursor += timedelta(minutes=1)
    return buckets


def _score_ml_anomalies(
    buckets: list[TimeBucket],
    events: list[LogEvent],
    cfg: DetectorConfig,
) -> list[Incident]:
    """Layer 2: IsolationForest on 1-minute feature buckets with explainable deviation."""
    if len(buckets) < cfg.min_buckets_for_ml:
        return []

    feature_cols = [
        "total_events",
        "error_ratio",
        "unique_ips",
        "failed_auth_count",
        "http_4xx_5xx_count",
    ]
    df = pd.DataFrame(
        [
            {
                "total_events": b.total_events,
                "error_ratio": b.error_ratio,
                "unique_ips": b.unique_ips,
                "failed_auth_count": b.failed_auth_count,
                "http_4xx_5xx_count": b.http_4xx_5xx_count,
            }
            for b in buckets
        ]
    )

    # Guard against constant matrices
    if float(df.std().sum()) == 0.0:
        return []

    contamination = min(max(cfg.contamination, 0.001), 0.5)
    model = IsolationForest(
        n_estimators=150,
        contamination=contamination,
        random_state=cfg.random_state,
    )
    preds = model.fit_predict(df[feature_cols])
    scores = model.decision_function(df[feature_cols])

    medians = df[feature_cols].median()
    iqrs = df[feature_cols].quantile(0.75) - df[feature_cols].quantile(0.25)
    stds = df[feature_cols].std().replace(0, np.nan)

    # Index events by minute for fast IP/actor lookup on flagged buckets
    events_by_min: dict[datetime, list[LogEvent]] = defaultdict(list)
    for ev in events:
        minute = ev.timestamp.astimezone(timezone.utc).replace(second=0, microsecond=0)
        events_by_min[minute].append(ev)

    incidents: list[Incident] = []
    for idx, bucket in enumerate(buckets):
        bucket.anomaly_score = float(scores[idx])
        if preds[idx] != -1:
            continue

        # Identify top deviating feature vs baseline median (only positive spikes prioritized)
        best_col = feature_cols[0]
        best_z = -1.0
        for col in feature_cols:
            val = float(df.iloc[idx][col])
            med = float(medians[col])
            scale = float(iqrs[col]) if float(iqrs[col]) > 1e-6 else float(stds[col]) if pd.notna(stds[col]) else 1.0
            z = abs(val - med) / max(scale, 1e-6)
            if z > best_z:
                best_z = z
                best_col = col

        bucket.is_anomaly = True
        bucket.top_feature = best_col
        val = float(df.iloc[idx][best_col])
        med = float(medians[best_col])
        bucket_evs = events_by_min.get(bucket.bucket_start, [])
        ips = [ip for ip, _ in Counter(e.src_ip for e in bucket_evs if e.src_ip).most_common(5)]
        actors = [a for a, _ in Counter(e.actor for e in bucket_evs if e.actor).most_common(5)]

        severity: Severity = "HIGH" if bucket.anomaly_score < -0.12 else "MEDIUM" if bucket.anomaly_score < -0.04 else "LOW"
        val_fmt = f"{val:.2f}" if best_col == "error_ratio" else f"{int(val)}"
        med_fmt = f"{med:.2f}" if best_col == "error_ratio" else f"{med:.1f}"

        incidents.append(
            Incident(
                id="",
                severity=severity,
                category="anomaly",
                rule_name="isolation_forest_anomaly",
                title=f"Anomalous 1m window ({FEATURE_LABELS[best_col]} spike)",
                start_time=bucket.bucket_start,
                end_time=bucket.bucket_start + timedelta(seconds=59),
                affected_ips=ips,
                affected_actors=actors,
                event_count=bucket.total_events,
                summary=(
                    f"IsolationForest flagged {bucket.bucket_start.strftime('%H:%M UTC')} "
                    f"(score={bucket.anomaly_score:.3f}): {FEATURE_LABELS[best_col]} reached "
                    f"{val_fmt} vs. baseline median {med_fmt}."
                ),
                next_step=(
                    f"Review raw log events in the {bucket.bucket_start.strftime('%H:%M')}–"
                    f"{(bucket.bucket_start + timedelta(minutes=1)).strftime('%H:%M UTC')} window "
                    f"focusing on {FEATURE_LABELS[best_col]}."
                ),
                anomaly_score=bucket.anomaly_score,
            )
        )
    return incidents


def maybe_generate_llm_summary(result: TriageResult) -> str | None:
    """Optional LLM summary hook, disabled by default behind ENABLE_LLM_SUMMARY=true."""
    if os.getenv("ENABLE_LLM_SUMMARY", "false").strip().lower() != "true":
        return None
    if not os.getenv("LLM_API_KEY", "").strip():
        return None
    # Deterministic local fallback placeholder when hook is enabled without external client
    return (
        f"LLM summary hook enabled: {len(result.incidents)} incidents detected across "
        f"{result.stats.lines_parsed:,} parsed events."
    )


def analyze_events(
    events: Iterable[LogEvent],
    stats: ParseStats | None = None,
    config: DetectorConfig | None = None,
) -> TriageResult:
    """Run both deterministic rules and IsolationForest anomaly scoring."""
    cfg = config or DetectorConfig()
    event_list = list(events)
    effective_stats = stats or ParseStats(
        lines_total=len(event_list),
        lines_parsed=len(event_list),
        malformed_skipped=0,
    )

    incidents: list[Incident] = []
    incidents.extend(_detect_ssh_brute_force(event_list, cfg))
    incidents.extend(_detect_suspicious_login_after_failures(event_list, cfg))
    incidents.extend(_detect_sudo_privilege_errors(event_list, cfg))
    incidents.extend(_detect_http_error_spike(event_list, cfg))
    incidents.extend(_detect_single_ip_request_burst(event_list, cfg))
    incidents.extend(_detect_repeated_app_errors(event_list, cfg))

    buckets = _build_time_buckets(event_list)
    incidents.extend(_score_ml_anomalies(buckets, event_list, cfg))

    # Rank incidents: severity (HIGH > MEDIUM > LOW), then event_count desc, then start_time asc
    incidents.sort(key=lambda inc: (SEVERITY_RANK[inc.severity], -inc.event_count, inc.start_time))
    for idx, inc in enumerate(incidents, start=1):
        inc.id = f"INC-{idx:03d}"

    ip_counter = Counter(ev.src_ip for ev in event_list if ev.src_ip)
    top_ips = ip_counter.most_common(10)

    result = TriageResult(
        stats=effective_stats,
        incidents=incidents,
        buckets=buckets,
        top_ips=top_ips,
        contamination=cfg.contamination,
    )
    result.optional_llm_summary = maybe_generate_llm_summary(result)
    return result
