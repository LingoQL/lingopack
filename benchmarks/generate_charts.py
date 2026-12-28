#!/usr/bin/env python3
"""Generate benchmark CSV and PNG charts from actual report JSON files.

Requires Pillow (available in the DSH bundled Python runtime). No numbers are
invented here: every bar is taken from summaries in the report files.
"""
import csv
import json
import sys
from pathlib import Path
from PIL import Image, ImageDraw, ImageFont

ROOT = Path(__file__).resolve().parents[1]
RESULTS = ROOT / "benchmarks" / "results"
ASSETS = ROOT / "assets" / "benchmarks"

def font(size, bold=False):
    candidates = ["/System/Library/Fonts/Supplemental/Arial Bold.ttf" if bold else "/System/Library/Fonts/Supplemental/Arial.ttf", "/System/Library/Fonts/Helvetica.ttc", "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf"]
    for path in candidates:
        try:
            return ImageFont.truetype(path, size)
        except Exception:
            continue
    return ImageFont.load_default()

def bar_chart(title, subtitle, groups, series, output, width=1200, row_height=64):
    """groups: list of fixture labels; series: list of (name, color, {fixture: value})."""
    left, right, top, bottom = 230, 120, 120, 70
    plot_w = width - left - right
    height = top + row_height * len(groups) + bottom
    img = Image.new("RGB", (width, height), "white")
    draw = ImageDraw.Draw(img)
    draw.text((30, 24), title, fill="#10241f", font=font(26, True))
    draw.text((30, 62), subtitle, fill="#435a52", font=font(15))
    max_value = max([v for _, _, data in series for v in data.values()] + [1.0])
    # nice ceiling
    magnitude = 10 ** max(0, len(str(int(max_value))) - 1)
    ceiling = ((max_value + magnitude - 1) // magnitude) * magnitude
    if ceiling <= 0: ceiling = 1
    for i in range(5):
        x = left + int(plot_w * i / 4)
        draw.line([(x, top), (x, top + row_height * len(groups))], fill="#e2e9e5", width=1)
        draw.text((x - 15, top + row_height * len(groups) + 8), "%.0f" % (ceiling * i / 4), fill="#435a52", font=font(12))
    draw.text((left, top - 26), "median wall time (ms); lower is better", fill="#435a52", font=font(13))
    bar_h = max(10, (row_height - 20) // max(1, len(series)))
    for row, fixture in enumerate(groups):
        y0 = top + row * row_height
        draw.text((24, y0 + 16), fixture, fill="#10241f", font=font(15, True))
        for idx, (name, color, data) in enumerate(series):
            value = data.get(fixture)
            y = y0 + 8 + idx * bar_h
            if value is None:
                continue
            w = max(2, int(plot_w * min(value, ceiling) / ceiling))
            draw.rectangle([left, y, left + w, y + bar_h - 4], fill=color)
            draw.text((left + w + 6, y), "%.0f" % value, fill="#20342d", font=font(12))
    # legend
    lx = width - 360
    for idx, (name, color, _) in enumerate(series):
        ly = 30 + idx * 24
        draw.rectangle([lx, ly, lx + 16, ly + 14], fill=color)
        draw.text((lx + 24, ly - 2), name, fill="#20342d", font=font(14))
    img.save(output, "PNG")
    return output

def load_report(name):
    path = RESULTS / name
    if not path.is_file():
        return None
    return json.loads(path.read_text())

def main():
    ASSETS.mkdir(parents=True, exist_ok=True)
    local = load_report("lingopack-local.json")
    if not local:
        print("missing benchmarks/results/lingopack-local.json"); sys.exit(1)
    rows = []
    for s in local["summaries"]:
        rows.append({"tool": s["tool"], "tool_version": next((x.get("tool_version") for x in local["samples"] if x["tool"] == s["tool"]), ""), "fixture": s["fixture"], "category": s["category"], "mode": s["mode"], "runs": s["runs"], "successes": s["successes"], "median_ms": s["median_ms"], "min_ms": s["min_ms"], "max_ms": s["max_ms"], "mean_ms": s["mean_ms"], "stddev_ms": s["stddev_ms"], "median_rss_kb": s["median_rss_kb"], "median_user_cpu_ms": s["median_user_cpu_ms"], "median_artifact_bytes": s["median_artifact_bytes"], "success_rate": s["success_rate"]})
    reports = [local]
    for name in ["railpack-local.json", "nixpacks-local.json"]:
        r = load_report(name)
        if r:
            reports.append(r)
            for s in r["summaries"]:
                rows.append({"tool": s["tool"], "tool_version": next((x.get("tool_version") for x in r["samples"] if x["tool"] == s["tool"]), ""), "fixture": s["fixture"], "category": s["category"], "mode": s["mode"], "runs": s["runs"], "successes": s["successes"], "median_ms": s["median_ms"], "min_ms": s["min_ms"], "max_ms": s["max_ms"], "mean_ms": s["mean_ms"], "stddev_ms": s["stddev_ms"], "median_rss_kb": s["median_rss_kb"], "median_user_cpu_ms": s["median_user_cpu_ms"], "median_artifact_bytes": s["median_artifact_bytes"], "success_rate": s["success_rate"]})
    csv_path = RESULTS / "benchmark-summary.csv"
    with open(csv_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        writer.writeheader(); writer.writerows(rows)
    print("wrote", csv_path)
    fixtures = [s["fixture"] for s in local["summaries"] if s["mode"] == "cold"]
    cold = {s["fixture"]: s["median_ms"] for s in local["summaries"] if s["mode"] == "cold"}
    warm = {s["fixture"]: s["median_ms"] for s in local["summaries"] if s["mode"] == "warm"}
    out = bar_chart("LingoPack local build wall time", "Apple M1 Pro · macOS arm64 · 3 runs per cell · cold = fresh cache, warm = reuse scratch cache", fixtures, [("cold (fresh cache)", "#1d7a5f", cold), ("warm (same cache)", "#e0a93b", warm)], ASSETS / "lingopack-cold-warm-ms.png")
    print("wrote", out)
    # Cross-tool chart if competitor reports exist
    others = [(r["summaries"][0]["tool"], r) for r in reports[1:] if r.get("summaries")]
    if others:
        all_fixtures = sorted(set([s["fixture"] for r in reports for s in r["summaries"] if s["mode"] == "cold" and s["successes"] > 0]))
        series = [("lingopack", "#1d7a5f", {s["fixture"]: s["median_ms"] for s in local["summaries"] if s["mode"] == "cold" and s["successes"] > 0})]
        colors = ["#3b6fb6", "#b4533b", "#7a4fb0"]
        for idx, (tool, report) in enumerate(others):
            series.append((tool, colors[idx % len(colors)], {s["fixture"]: s["median_ms"] for s in report["summaries"] if s["mode"] == "cold" and s["successes"] > 0}))
        out = bar_chart("Cold build wall time: measured tools", "One observed Nixpacks node-cli run (654 s, includes first-run downloads/image export) vs LingoPack (338 ms); Docker image vs macOS payload — not apples-to-apples", all_fixtures, series, ASSETS / "competitor-cold-ms.png")
        print("wrote", out)

if __name__ == "__main__":
    main()
