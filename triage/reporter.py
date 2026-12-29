"""Markdown and self-contained HTML incident report renderers (no external CDNs)."""

from __future__ import annotations

import html
from pathlib import Path

from triage.detector import Incident, TimeBucket, TriageResult


def _fmt_window(inc: Incident) -> str:
    start = inc.start_time.strftime("%Y-%m-%d %H:%M:%S")
    end = inc.end_time.strftime("%H:%M:%S UTC")
    return f"{start} – {end}"


def _build_checklist(result: TriageResult) -> list[str]:
    """Build deduplicated, actionable triage checklist items from top incidents."""
    seen: set[str] = set()
    items: list[str] = []
    for inc in result.incidents:
        key = inc.rule_name
        if key in seen:
            continue
        seen.add(key)
        items.append(f"[{inc.severity}] {inc.next_step}")
    if not items:
        items.append("No high-risk anomalies detected. Archive logs and retain baseline metrics.")
    return items


def render_markdown(result: TriageResult, input_label: str = "logs") -> str:
    """Render a crisp Markdown incident digest."""
    stats = result.stats
    sev = result.severity_counts
    anomaly_buckets = sum(1 for b in result.buckets if b.is_anomaly)
    sources_str = ", ".join(f"`{k}` ({v:,})" for k, v in sorted(stats.sources_seen.items())) or "n/a"

    lines: list[str] = [
        "# Log Triage Incident Digest",
        "",
        f"- **Input:** `{input_label}`",
        f"- **Generated (UTC):** {result.generated_at.strftime('%Y-%m-%d %H:%M:%S UTC')}",
        f"- **Sources Parsed:** {sources_str}",
        f"- **IsolationForest Contamination:** `{result.contamination}` ({anomaly_buckets} anomalous 1m buckets)",
        "",
        "## Executive KPIs",
        "",
        "| Metric | Value |",
        "| --- | ---: |",
        f"| Lines Parsed | {stats.lines_parsed:,} |",
        f"| Malformed Skipped | {stats.malformed_skipped:,} |",
        f"| Parse Elapsed | {stats.elapsed_seconds:.3f} s |",
        f"| Throughput | {stats.lines_per_sec:,.0f} lines/sec |",
        f"| Incidents (HIGH / MEDIUM / LOW) | {sev['HIGH']} / {sev['MEDIUM']} / {sev['LOW']} |",
        "",
        "## Top Ranked Incidents",
        "",
    ]

    if not result.incidents:
        lines.append("_No incidents triggered by deterministic rules or anomaly scoring._")
    else:
        lines.extend([
            "| ID | Severity | Type | Title | Window (UTC) | Events | Affected IPs / Actors |",
            "| --- | --- | --- | --- | --- | ---: | --- |",
        ])
        for inc in result.incidents[:20]:
            targets = ", ".join((inc.affected_ips[:2] + inc.affected_actors[:2])) or "—"
            lines.append(
                f"| `{inc.id}` | **{inc.severity}** | `{inc.category}` | {inc.title} | "
                f"{_fmt_window(inc)} | {inc.event_count:,} | `{targets}` |"
            )

        lines.extend(["", "### Incident Details", ""])
        for inc in result.incidents[:10]:
            lines.extend([
                f"- **{inc.id} [{inc.severity}] {inc.title}** (`{inc.rule_name}`)",
                f"  - *Summary:* {inc.summary}",
                f"  - *Recommended Next Step:* {inc.next_step}",
            ])

    lines.extend(["", "## Top Source IPs", ""])
    if result.top_ips:
        lines.extend(["| Source IP | Events |", "| --- | ---: |"])
        for ip, count in result.top_ips[:10]:
            lines.append(f"| `{ip}` | {count:,} |")
    else:
        lines.append("_No source IPs extracted._")

    lines.extend(["", "## Triage Checklist", ""])
    for item in _build_checklist(result):
        lines.append(f"- [ ] {item}")

    if result.optional_llm_summary:
        lines.extend(["", "## Optional LLM Summary", "", result.optional_llm_summary])

    lines.append("")
    return "\n".join(lines)


def _render_timeline_svg(buckets: list[TimeBucket]) -> str:
    """Render a self-contained inline SVG bar chart of events vs. anomalies per 1m bucket."""
    width = 960
    height = 240
    pad_left = 54
    pad_right = 20
    pad_top = 24
    pad_bottom = 38
    plot_w = width - pad_left - pad_right
    plot_h = height - pad_top - pad_bottom

    if not buckets:
        return (
            f'<svg viewBox="0 0 {width} {height}" class="timeline-svg" role="img" '
            'aria-label="Empty timeline chart">'
            '<text x="480" y="120" text-anchor="middle" fill="#64748b" font-size="14">'
            "No time-series buckets available</text></svg>"
        )

    max_events = max(max(b.total_events for b in buckets), 1)
    n = len(buckets)
    step = plot_w / n
    bar_w = max(2.0, step - 1.5)

    svg_parts: list[str] = [
        f'<svg viewBox="0 0 {width} {height}" class="timeline-svg" role="img" '
        'aria-label="Events per minute timeline with IsolationForest anomalies">',
    ]

    # Horizontal grid lines & Y axis labels
    for frac in (0.0, 0.25, 0.5, 0.75, 1.0):
        y = pad_top + plot_h * (1.0 - frac)
        val = int(round(max_events * frac))
        svg_parts.append(
            f'<line x1="{pad_left}" y1="{y:.1f}" x2="{width - pad_right}" y2="{y:.1f}" '
            'stroke="#e2e8f0" stroke-width="1" stroke-dasharray="3,3" />'
        )
        svg_parts.append(
            f'<text x="{pad_left - 8}" y="{y + 4:.1f}" text-anchor="end" '
            f'fill="#64748b" font-size="11">{val}</text>'
        )

    # Bars
    for idx, b in enumerate(buckets):
        bar_h = (b.total_events / max_events) * plot_h
        x = pad_left + idx * step
        y = pad_top + plot_h - bar_h
        fill = "#ef4444" if b.is_anomaly else "#3b82f6"
        opacity = "0.95" if b.is_anomaly else "0.78"
        label = (
            f"{b.bucket_start.strftime('%H:%M UTC')}: {b.total_events} events"
            + (f" [ANOMALY: {b.top_feature}]" if b.is_anomaly else "")
        )
        svg_parts.append(
            f'<rect x="{x:.1f}" y="{y:.1f}" width="{bar_w:.1f}" height="{max(bar_h, 1.0):.1f}" '
            f'rx="1.5" fill="{fill}" fill-opacity="{opacity}">'
            f"<title>{html.escape(label)}</title></rect>"
        )
        if b.is_anomaly:
            svg_parts.append(
                f'<circle cx="{x + bar_w / 2:.1f}" cy="{max(y - 6, pad_top):.1f}" r="3.2" fill="#dc2626" />'
            )

    # X-axis baseline + tick labels (up to 8 evenly spaced)
    axis_y = pad_top + plot_h
    svg_parts.append(
        f'<line x1="{pad_left}" y1="{axis_y}" x2="{width - pad_right}" y2="{axis_y}" '
        'stroke="#94a3b8" stroke-width="1.2" />'
    )
    tick_count = min(8, n)
    tick_indices = sorted({int(round(i * (n - 1) / max(tick_count - 1, 1))) for i in range(tick_count)})
    for idx in tick_indices:
        x = pad_left + idx * step + bar_w / 2
        ts_lbl = buckets[idx].bucket_start.strftime("%H:%M")
        svg_parts.append(
            f'<text x="{x:.1f}" y="{axis_y + 18}" text-anchor="middle" fill="#475569" font-size="11">{ts_lbl}</text>'
        )

    svg_parts.append("</svg>")
    return "\n".join(svg_parts)


def render_html(result: TriageResult, input_label: str = "logs") -> str:
    """Render a self-contained, dependency-free HTML incident dashboard."""
    stats = result.stats
    sev = result.severity_counts
    anomaly_count = sum(1 for b in result.buckets if b.is_anomaly)
    timeline_svg = _render_timeline_svg(result.buckets)
    checklist = _build_checklist(result)

    incident_rows: list[str] = []
    for inc in result.incidents[:20]:
        badge_cls = f"badge-{inc.severity.lower()}"
        cat_cls = "cat-anomaly" if inc.category == "anomaly" else "cat-rule"
        targets = ", ".join(inc.affected_ips[:2] + inc.affected_actors[:2]) or "—"
        incident_rows.append(
            "<tr>"
            f'<td class="mono">{html.escape(inc.id)}</td>'
            f'<td><span class="badge {badge_cls}">{html.escape(inc.severity)}</span></td>'
            f'<td><span class="pill {cat_cls}">{html.escape(inc.category)}</span></td>'
            f'<td><div class="inc-title">{html.escape(inc.title)}</div>'
            f'<div class="inc-summary">{html.escape(inc.summary)}</div></td>'
            f'<td class="mono nowrap">{html.escape(_fmt_window(inc))}</td>'
            f'<td class="num">{inc.event_count:,}</td>'
            f'<td class="mono">{html.escape(targets)}</td>'
            "</tr>"
        )

    incidents_table_body = (
        "\n".join(incident_rows)
        if incident_rows
        else '<tr><td colspan="7" class="empty">No incidents detected.</td></tr>'
    )

    max_ip_cnt = max((cnt for _, cnt in result.top_ips), default=1)
    ip_rows: list[str] = []
    for ip, cnt in result.top_ips[:8]:
        pct = (cnt / max_ip_cnt) * 100.0
        ip_rows.append(
            '<div class="ip-row">'
            f'<span class="mono ip-addr">{html.escape(ip)}</span>'
            f'<div class="ip-bar-wrap"><div class="ip-bar" style="width:{pct:.1f}%"></div></div>'
            f'<span class="num ip-cnt">{cnt:,}</span>'
            "</div>"
        )
    ip_section = "\n".join(ip_rows) if ip_rows else '<p class="muted">No source IPs recorded.</p>'

    checklist_html = "\n".join(
        f'<li><span class="chk">&#9744;</span><span>{html.escape(item)}</span></li>'
        for item in checklist
    )

    sources_badges = " ".join(
        f'<span class="source-chip">{html.escape(src)}: <strong>{cnt:,}</strong></span>'
        for src, cnt in sorted(stats.sources_seen.items())
    )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>Log Triage Incident Report — {html.escape(input_label)}</title>
  <style>
    :root {{
      --bg: #f8fafc;
      --card: #ffffff;
      --text: #0f172a;
      --muted: #64748b;
      --border: #e2e8f0;
      --accent: #2563eb;
      --high: #dc2626;
      --high-bg: #fef2f2;
      --med: #d97706;
      --med-bg: #fffbeb;
      --low: #0284c7;
      --low-bg: #f0f9ff;
    }}
    * {{ box-sizing: border-box; }}
    body {{
      margin: 0;
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Inter, sans-serif;
      background: var(--bg);
      color: var(--text);
      line-height: 1.5;
    }}
    .container {{
      max-width: 1180px;
      margin: 0 auto;
      padding: 28px 24px 48px;
    }}
    header {{
      display: flex;
      justify-content: space-between;
      align-items: flex-start;
      flex-wrap: wrap;
      gap: 16px;
      margin-bottom: 24px;
      padding-bottom: 18px;
      border-bottom: 1px solid var(--border);
    }}
    h1 {{
      margin: 0 0 6px;
      font-size: 24px;
      font-weight: 700;
      letter-spacing: -0.02em;
    }}
    .subtitle {{
      color: var(--muted);
      font-size: 13px;
    }}
    .sources {{
      display: flex;
      gap: 8px;
      flex-wrap: wrap;
      align-items: center;
    }}
    .source-chip {{
      background: #eff6ff;
      color: #1e40af;
      border: 1px solid #bfdbfe;
      padding: 4px 10px;
      border-radius: 999px;
      font-size: 12px;
    }}
    .kpi-grid {{
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(210px, 1fr));
      gap: 14px;
      margin-bottom: 22px;
    }}
    .kpi-card {{
      background: var(--card);
      border: 1px solid var(--border);
      border-radius: 10px;
      padding: 16px 18px;
      box-shadow: 0 1px 2px rgba(15, 23, 42, 0.04);
    }}
    .kpi-label {{
      font-size: 12px;
      font-weight: 600;
      text-transform: uppercase;
      letter-spacing: 0.04em;
      color: var(--muted);
      margin-bottom: 6px;
    }}
    .kpi-value {{
      font-size: 26px;
      font-weight: 700;
      color: var(--text);
    }}
    .kpi-sub {{
      font-size: 12px;
      color: var(--muted);
      margin-top: 4px;
    }}
    .sev-inline {{
      display: flex;
      gap: 8px;
      margin-top: 4px;
      font-size: 13px;
      font-weight: 600;
    }}
    .sev-h {{ color: var(--high); }}
    .sev-m {{ color: var(--med); }}
    .sev-l {{ color: var(--low); }}
    .card {{
      background: var(--card);
      border: 1px solid var(--border);
      border-radius: 10px;
      padding: 18px 20px;
      margin-bottom: 20px;
      box-shadow: 0 1px 2px rgba(15, 23, 42, 0.04);
    }}
    .card-header {{
      display: flex;
      justify-content: space-between;
      align-items: center;
      margin-bottom: 12px;
    }}
    h2 {{
      margin: 0;
      font-size: 16px;
      font-weight: 650;
    }}
    .legend {{
      display: flex;
      gap: 14px;
      font-size: 12px;
      color: var(--muted);
    }}
    .dot {{
      display: inline-block;
      width: 10px;
      height: 10px;
      border-radius: 2px;
      margin-right: 5px;
      vertical-align: middle;
    }}
    .dot-normal {{ background: #3b82f6; }}
    .dot-anom {{ background: #ef4444; }}
    .timeline-svg {{
      width: 100%;
      height: auto;
      display: block;
    }}
    table {{
      width: 100%;
      border-collapse: collapse;
      font-size: 13px;
    }}
    th {{
      text-align: left;
      font-size: 11px;
      text-transform: uppercase;
      letter-spacing: 0.04em;
      color: var(--muted);
      padding: 10px 10px;
      border-bottom: 1px solid var(--border);
      background: #f8fafc;
    }}
    td {{
      padding: 10px 10px;
      border-bottom: 1px solid var(--border);
      vertical-align: top;
    }}
    tr:last-child td {{ border-bottom: none; }}
    .inc-title {{ font-weight: 600; color: var(--text); }}
    .inc-summary {{ font-size: 12px; color: var(--muted); margin-top: 2px; }}
    .badge {{
      display: inline-block;
      padding: 2px 8px;
      border-radius: 999px;
      font-size: 11px;
      font-weight: 700;
      letter-spacing: 0.03em;
    }}
    .badge-high {{ background: var(--high-bg); color: var(--high); border: 1px solid #fecaca; }}
    .badge-medium {{ background: var(--med-bg); color: var(--med); border: 1px solid #fde68a; }}
    .badge-low {{ background: var(--low-bg); color: var(--low); border: 1px solid #bae6fd; }}
    .pill {{
      display: inline-block;
      padding: 2px 7px;
      border-radius: 4px;
      font-size: 11px;
      font-weight: 600;
    }}
    .cat-rule {{ background: #f1f5f9; color: #334155; }}
    .cat-anomaly {{ background: #fae8ff; color: #86198f; }}
    .mono {{ font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 12px; }}
    .num {{ text-align: right; font-variant-numeric: tabular-nums; }}
    .nowrap {{ white-space: nowrap; }}
    .two-col {{
      display: grid;
      grid-template-columns: 1fr 1.35fr;
      gap: 20px;
    }}
    @media (max-width: 860px) {{
      .two-col {{ grid-template-columns: 1fr; }}
    }}
    .ip-row {{
      display: grid;
      grid-template-columns: 125px 1fr 60px;
      align-items: center;
      gap: 10px;
      margin-bottom: 9px;
    }}
    .ip-bar-wrap {{
      background: #f1f5f9;
      border-radius: 4px;
      height: 10px;
      overflow: hidden;
    }}
    .ip-bar {{
      background: linear-gradient(90deg, #3b82f6, #1d4ed8);
      height: 100%;
      border-radius: 4px;
    }}
    .checklist {{
      list-style: none;
      padding: 0;
      margin: 0;
    }}
    .checklist li {{
      display: flex;
      gap: 10px;
      padding: 8px 0;
      border-bottom: 1px solid var(--border);
      font-size: 13px;
    }}
    .checklist li:last-child {{ border-bottom: none; }}
    .chk {{ color: var(--accent); font-weight: 700; }}
    .muted {{ color: var(--muted); font-size: 13px; }}
    .empty {{ text-align: center; color: var(--muted); padding: 24px; }}
    footer {{
      margin-top: 24px;
      text-align: center;
      font-size: 12px;
      color: var(--muted);
    }}
  </style>
</head>
<body>
  <div class="container">
    <header>
      <div>
        <h1>Log Triage &amp; Incident Summary Report</h1>
        <div class="subtitle">
          Input: <span class="mono">{html.escape(input_label)}</span> &bull;
          Generated: {result.generated_at.strftime('%Y-%m-%d %H:%M:%S UTC')} &bull;
          IsolationForest contamination: {result.contamination}
        </div>
      </div>
      <div class="sources">{sources_badges}</div>
    </header>

    <section class="kpi-grid">
      <div class="kpi-card">
        <div class="kpi-label">Lines Parsed</div>
        <div class="kpi-value">{stats.lines_parsed:,}</div>
        <div class="kpi-sub">Across {stats.files_processed} file(s)</div>
      </div>
      <div class="kpi-card">
        <div class="kpi-label">Malformed Skipped</div>
        <div class="kpi-value">{stats.malformed_skipped:,}</div>
        <div class="kpi-sub">Total read: {stats.lines_total:,} lines</div>
      </div>
      <div class="kpi-card">
        <div class="kpi-label">Parse Throughput</div>
        <div class="kpi-value">{stats.lines_per_sec:,.0f} <span style="font-size:14px;font-weight:500;">lines/s</span></div>
        <div class="kpi-sub">Elapsed: {stats.elapsed_seconds:.3f}s</div>
      </div>
      <div class="kpi-card">
        <div class="kpi-label">Incidents Detected</div>
        <div class="kpi-value">{len(result.incidents)}</div>
        <div class="sev-inline">
          <span class="sev-h">{sev['HIGH']} HIGH</span>
          <span class="sev-m">{sev['MEDIUM']} MED</span>
          <span class="sev-l">{sev['LOW']} LOW</span>
        </div>
      </div>
    </section>

    <section class="card">
      <div class="card-header">
        <h2>Event Volume &amp; ML Anomaly Timeline (1-Minute Buckets)</h2>
        <div class="legend">
          <span><span class="dot dot-normal"></span>Normal Bucket</span>
          <span><span class="dot dot-anom"></span>IsolationForest Anomaly ({anomaly_count})</span>
        </div>
      </div>
      {timeline_svg}
    </section>

    <section class="card">
      <div class="card-header">
        <h2>Top Ranked Incidents</h2>
        <span class="muted">Deterministic Rules + IsolationForest</span>
      </div>
      <div style="overflow-x:auto;">
        <table>
          <thead>
            <tr>
              <th>ID</th>
              <th>Severity</th>
              <th>Layer</th>
              <th>Incident &amp; Explanation</th>
              <th>Window (UTC)</th>
              <th class="num">Events</th>
              <th>Affected IPs / Actors</th>
            </tr>
          </thead>
          <tbody>
            {incidents_table_body}
          </tbody>
        </table>
      </div>
    </section>

    <section class="two-col">
      <div class="card">
        <div class="card-header">
          <h2>Top Source IPs</h2>
          <span class="muted">Event count</span>
        </div>
        {ip_section}
      </div>
      <div class="card">
        <div class="card-header">
          <h2>Recommended Triage Checklist</h2>
          <span class="muted">Next investigation steps</span>
        </div>
        <ul class="checklist">
          {checklist_html}
        </ul>
      </div>
    </section>

    <footer>
      Generated locally by <strong>log-triage-tool</strong> &bull; Deterministic Rules + scikit-learn IsolationForest (no external APIs)
    </footer>
  </div>
</body>
</html>
"""


def write_reports(
    result: TriageResult,
    md_out: Path | None = None,
    html_out: Path | None = None,
    input_label: str = "logs",
) -> dict[str, Path]:
    """Write Markdown and/or HTML reports to disk."""
    written: dict[str, Path] = {}
    if md_out is not None:
        md_out.parent.mkdir(parents=True, exist_ok=True)
        md_out.write_text(render_markdown(result, input_label=input_label), encoding="utf-8")
        written["markdown"] = md_out
    if html_out is not None:
        html_out.parent.mkdir(parents=True, exist_ok=True)
        html_out.write_text(render_html(result, input_label=input_label), encoding="utf-8")
        written["html"] = html_out
    return written
