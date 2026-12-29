"""Reproducible 100,000-line streaming parser benchmark with tracemalloc peak memory."""

from __future__ import annotations

import tempfile
import time
import tracemalloc
from pathlib import Path

from triage.generate_samples import generate_app_json_log, generate_auth_log, generate_nginx_log
from triage.parsers import ParseStats, iter_parse_file


def run_benchmark() -> list[dict[str, object]]:
    """Generate and stream-parse 100,000 synthetic log lines across all 3 formats."""
    targets = [
        ("auth.log", "auth", 30_000, generate_auth_log),
        ("nginx_access.log", "nginx", 50_000, generate_nginx_log),
        ("app_json.log", "app_json", 20_000, generate_app_json_log),
    ]

    results: list[dict[str, object]] = []
    with tempfile.TemporaryDirectory(prefix="log_triage_bench_") as tmp:
        tmp_dir = Path(tmp)
        for idx, (filename, source, count, gen_fn) in enumerate(targets):
            path = tmp_dir / filename
            gen_fn(path, num_lines=count, seed=100 + idx)

            # Pass 1: uninstrumented streaming throughput
            stats = ParseStats()
            t0 = time.perf_counter()
            parsed = sum(1 for _ in iter_parse_file(path, stats=stats))
            elapsed = time.perf_counter() - t0

            # Pass 2: peak memory via tracemalloc
            tracemalloc.start()
            for _ in iter_parse_file(path):
                pass
            _, peak_bytes = tracemalloc.get_traced_memory()
            tracemalloc.stop()

            results.append({
                "file": filename,
                "source": source,
                "lines": parsed,
                "elapsed_s": elapsed,
                "lines_per_sec": parsed / elapsed if elapsed > 0 else 0.0,
                "peak_mb": peak_bytes / (1024 * 1024),
            })

    return results


def main() -> None:
    rows = run_benchmark()
    total_lines = sum(int(r["lines"]) for r in rows)
    total_elapsed = sum(float(r["elapsed_s"]) for r in rows)
    total_lps = total_lines / total_elapsed if total_elapsed > 0 else 0.0
    max_peak_mb = max(float(r["peak_mb"]) for r in rows)

    print("| Format | Lines Parsed | Elapsed (s) | Throughput (lines/sec) | Peak Memory (MB) |")
    print("| --- | ---: | ---: | ---: | ---: |")
    for r in rows:
        print(
            f"| `{r['source']}` ({r['file']}) | {int(r['lines']):,} | "
            f"{float(r['elapsed_s']):.3f} | {float(r['lines_per_sec']):,.0f} | "
            f"{float(r['peak_mb']):.2f} |"
        )
    print(
        f"| **Total / Combined** | **{total_lines:,}** | **{total_elapsed:.3f}** | "
        f"**{total_lps:,.0f}** | **{max_peak_mb:.2f}** |"
    )


if __name__ == "__main__":
    main()
