"""Command-line interface for running log-triage-tool locally or in CI."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from triage.detector import DetectorConfig, analyze_events
from triage.parsers import ParseStats, iter_parse_path
from triage.reporter import write_reports


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="log-triage",
        description="Automated server log triage and incident summary generator.",
    )
    parser.add_argument(
        "--input",
        type=Path,
        required=True,
        help="Path to a log file or directory of log files.",
    )
    parser.add_argument(
        "--contamination",
        type=float,
        default=0.05,
        help="IsolationForest contamination ratio in (0, 0.5] (default: 0.05).",
    )
    parser.add_argument(
        "--md-out",
        type=Path,
        default=None,
        help="Optional output path for Markdown incident digest.",
    )
    parser.add_argument(
        "--html-out",
        type=Path,
        default=None,
        help="Optional output path for self-contained HTML report.",
    )
    parser.add_argument(
        "--fail-on",
        choices=["high", "medium"],
        default=None,
        help="Optional CI gate: exit with code 2 if incidents of this severity (or higher) are found.",
    )
    return parser


def run_cli(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if not args.input.exists():
        print(f"Error: input path not found: {args.input}", file=sys.stderr)
        return 1

    stats = ParseStats()
    events = list(iter_parse_path(args.input, stats=stats))
    config = DetectorConfig(contamination=args.contamination)
    result = analyze_events(events, stats=stats, config=config)

    written = write_reports(
        result,
        md_out=args.md_out,
        html_out=args.html_out,
        input_label=str(args.input),
    )

    sev = result.severity_counts
    print(
        f"Parsed {stats.lines_parsed:,} lines ({stats.malformed_skipped:,} skipped) "
        f"in {stats.elapsed_seconds:.3f}s ({stats.lines_per_sec:,.0f} lines/sec)"
    )
    print(
        f"Detected {len(result.incidents)} incidents: "
        f"{sev['HIGH']} HIGH, {sev['MEDIUM']} MEDIUM, {sev['LOW']} LOW"
    )
    for fmt, path in written.items():
        print(f"Wrote {fmt} report -> {path}")

    if args.fail_on == "high" and sev["HIGH"] > 0:
        return 2
    if args.fail_on == "medium" and (sev["HIGH"] > 0 or sev["MEDIUM"] > 0):
        return 2
    return 0


def main() -> None:
    raise SystemExit(run_cli())


if __name__ == "__main__":
    main()
