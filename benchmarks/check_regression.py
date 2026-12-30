#!/usr/bin/env python3
"""Fail CI benchmark runs when the measured median exceeds a budget."""
import argparse, json, sys

parser = argparse.ArgumentParser()
parser.add_argument("report")
parser.add_argument("--max-median-ms", type=float, default=15000.0)
args = parser.parse_args()
data = json.load(open(args.report))
results = data.get("summaries") or data.get("results") or data.get("cases") or []
worst = 0.0
for item in results:
    for key in ("median_ms", "median_wall_ms", "median"):
        value = item.get(key)
        if isinstance(value, (int, float)):
            worst = max(worst, float(value))
            break
if worst == 0.0:
    print("No benchmark samples found in", args.report)
    sys.exit(1)
print(f"Worst median: {worst:.1f} ms (budget {args.max_median_ms:.1f} ms)")
if worst > args.max_median_ms:
    print("Benchmark regression: budget exceeded", file=sys.stderr)
    sys.exit(1)
