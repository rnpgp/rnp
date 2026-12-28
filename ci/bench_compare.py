#!/usr/bin/env python3
"""Compare an rnp-bench result against a baseline.

Both files are google/benchmark JSON documents. The CPU time of every
benchmark in the current result is compared with the baseline; a benchmark
that got slower than the baseline by more than the threshold is reported as
a regression and makes the script exit non-zero. Without a baseline the
current result is only reported, so the first run establishes the baseline.
The RSA key generation rows are reported but never fail the comparison,
because their CPU time depends on the random prime search.
Only rnp's own results are involved.
"""

import argparse
import json
import sys

NS_PER_UNIT = {"ns": 1.0, "us": 1e3, "ms": 1e6, "s": 1e9}


def noise_only(name):
    """RSA key generation performs a random prime search, so the work per key varies
    widely between runs. Report those rows, but let only deterministic benchmarks gate
    the job."""
    parts = name.split("/")
    return (len(parts) >= 3) and (parts[0] == "KeygenBench") and (
        parts[1] == "Generate") and (parts[2] in ("0", "1"))


def load_times(path):
    """benchmark name -> CPU time per iteration in nanoseconds."""
    with open(path) as f:
        doc = json.load(f)
    times = {}
    for bench in doc.get("benchmarks", []):
        if bench.get("run_type", "iteration") != "iteration":
            continue
        scale = NS_PER_UNIT.get(bench.get("time_unit", "ns"))
        if not scale:
            continue
        times[bench["name"]] = bench["cpu_time"] * scale
    return times


def fmt_ms(ns):
    return f"{ns / 1e6:.3f}"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--baseline", default="", help="baseline rnp-bench JSON")
    parser.add_argument("--current", required=True, help="current rnp-bench JSON")
    parser.add_argument("--threshold", type=float, default=0.20,
                        help="relative slowdown above the baseline that fails (default 0.20)")
    parser.add_argument("--markdown", default="", help="write the comparison table here")
    parser.add_argument("--json", default="", help="write the comparison data here")
    args = parser.parse_args()

    current = load_times(args.current)
    baseline = load_times(args.baseline) if args.baseline else {}

    rows = []
    regressions = []
    for name in sorted(current):
        cur = current[name]
        base = baseline.get(name)
        row = {"benchmark": name, "current_ns": cur}
        if base:
            delta = (cur - base) / base
            row["baseline_ns"] = base
            row["delta"] = round(delta, 4)
            if delta > args.threshold:
                if noise_only(name):
                    row["noise_only"] = True
                else:
                    row["regression"] = True
                    regressions.append(name)
        rows.append(row)
    missing = sorted(set(baseline) - set(current))

    lines = [f"threshold: +{args.threshold:.0%} CPU time against the baseline", ""]
    if baseline:
        lines += ["| Benchmark | Baseline (ms) | Current (ms) | Change |", "| --- | ---: | ---: | ---: |"]
        for row in rows:
            if "delta" not in row:
                continue
            mark = " regression" if row.get("regression") else ""
            if row.get("noise_only"):
                mark = " (noise only)"
            lines.append(f"| {row['benchmark']} | {fmt_ms(row['baseline_ns'])} | "
                         f"{fmt_ms(row['current_ns'])} | {row['delta']:+.1%}{mark} |")
        for row in rows:
            if "delta" not in row:
                lines.append(f"| {row['benchmark']} | new | {fmt_ms(row['current_ns'])} | |")
        for name in missing:
            lines.append(f"| {name} | removed | | |")
    else:
        lines += ["No baseline was available; this run establishes it.", "",
                  "| Benchmark | Current (ms) |", "| --- | ---: |"]
        for row in rows:
            lines.append(f"| {row['benchmark']} | {fmt_ms(row['current_ns'])} |")
    lines.append("")

    report = "\n".join(lines)
    sys.stdout.write(report)
    if args.markdown:
        with open(args.markdown, "w") as f:
            f.write(report)
    if args.json:
        with open(args.json, "w") as f:
            json.dump({"threshold": args.threshold, "rows": rows, "removed": missing}, f, indent=2)

    if regressions:
        print("regressions: " + ", ".join(regressions), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
