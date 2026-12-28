#!/usr/bin/env python3
"""Generate benchmark CSV and PNG charts from actual report JSON files.

Requires Pillow (bundled with the DSH Python runtime). Every value comes from
the report summaries; no numbers are invented here.
"""
import csv
import json
from pathlib import Path
from PIL import Image, ImageDraw, ImageFont

ROOT = Path(__file__).resolve().parents[1]
RESULTS = ROOT / "benchmarks" / "results"
ASSETS = ROOT / "assets" / "benchmarks"
REPORT_FILES = [
    "lingopack-local.json",
    "lingopack-docker-node.json",
    "railpack-local.json",
    "nixpacks-local.json",
]

def font(size, bold=False):
    candidates = [
        "/System/Library/Fonts/Supplemental/Arial Bold.ttf" if bold else "/System/Library/Fonts/Supplemental/Arial.ttf",
        "/System/Library/Fonts/Helvetica.ttc",
        "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
    ]
    for path in candidates:
        try:
            return ImageFont.truetype(path, size)
        except Exception:
            continue
    return ImageFont.load_default()

def bar_chart(title, subtitle, groups, series, output, width=1200, row_height=64):
    left, right, top, bottom = 250, 130, 125, 70
    plot_w = width - left - right
    height = top + row_height * len(groups) + bottom
    img = Image.new("RGB", (width, height), "white")
    draw = ImageDraw.Draw(img)
    draw.text((30, 22), title, fill="#10241f", font=font(25, True))
    draw.text((30, 60), subtitle, fill="#435a52", font=font(14))
    values = [v for _, _, data in series for v in data.values() if v is not None]
    max_value = max(values + [1.0])
    magnitude = 10 ** max(0, len(str(int(max_value))) - 1)
    ceiling = ((max_value + magnitude - 1) // magnitude) * magnitude
    if ceiling <= 0:
        ceiling = 1
    plot_bottom = top + row_height * len(groups)
    for i in range(5):
        x = left + int(plot_w * i / 4)
        draw.line([(x, top), (x, plot_bottom)], fill="#e2e9e5", width=1)
        draw.text((x - 15, plot_bottom + 8), "%.0f" % (ceiling * i / 4), fill="#435a52", font=font(12))
    draw.text((left, top - 26), "median wall time (ms), lower is better", fill="#435a52", font=font(13))
    bar_count = max(1, len(series))
    bar_h = max(9, (row_height - 18) // bar_count)
    for row, group in enumerate(groups):
        y0 = top + row * row_height
        draw.text((22, y0 + 14), group, fill="#10241f", font=font(15, True))
        for idx, (name, color, data) in enumerate(series):
            value = data.get(group)
            if value is None:
                continue
            y = y0 + 7 + idx * bar_h
            w = max(2, int(plot_w * min(value, ceiling) / ceiling))
            draw.rectangle([left, y, left + w, y + bar_h - 3], fill=color)
            draw.text((left + w + 6, y - 1), "%.0f ms" % value, fill="#20342d", font=font(11))
    lx = width - 380
    for idx, (name, color, _) in enumerate(series):
        ly = 28 + idx * 23
        draw.rectangle([lx, ly, lx + 16, ly + 13], fill=color)
        draw.text((lx + 23, ly - 2), name, fill="#20342d", font=font(13))
    img.save(output, "PNG")
    return output

def main():
    ASSETS.mkdir(parents=True, exist_ok=True)
    reports = []
    for name in REPORT_FILES:
        path = RESULTS / name
        if path.is_file():
            reports.append((name, json.loads(path.read_text())))
    local = next((r for n, r in reports if n == "lingopack-local.json"), None)
    if not local:
        raise SystemExit("missing benchmarks/results/lingopack-local.json")
    docker = next((r for n, r in reports if n == "lingopack-docker-node.json"), None)
    rows = []
    for _, report in reports:
        versions = {}
        for sample in report.get("samples", []):
            versions.setdefault(sample["tool"], sample.get("tool_version", ""))
        for s in report["summaries"]:
            rows.append({
                "tool": s["tool"], "tool_version": versions.get(s["tool"], ""), "fixture": s["fixture"],
                "category": s["category"], "mode": s["mode"], "runs": s["runs"], "successes": s["successes"],
                "median_ms": s["median_ms"], "min_ms": s["min_ms"], "max_ms": s["max_ms"],
                "mean_ms": s["mean_ms"], "stddev_ms": s["stddev_ms"],
                "median_rss_kb": s.get("median_rss_kb"), "median_user_cpu_ms": s.get("median_user_cpu_ms"),
                "median_artifact_bytes": s["median_artifact_bytes"], "success_rate": s["success_rate"],
            })
    csv_path = RESULTS / "benchmark-summary.csv"
    with open(csv_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        writer.writeheader()
        writer.writerows(rows)
    print("wrote", csv_path)

    native_groups = [s["fixture"] for s in local["summaries"] if s["mode"] == "cold"]
    cold = {s["fixture"]: s["median_ms"] for s in local["summaries"] if s["mode"] == "cold"}
    warm = {s["fixture"]: s["median_ms"] for s in local["summaries"] if s["mode"] == "warm"}
    print("wrote", bar_chart(
        "LingoPack native sandbox build times",
        "macOS arm64 Seatbelt · 3 runs per cell · cold = fresh cache, warm = reuse scratch cache",
        native_groups,
        [("cold (fresh cache)", "#1d7a5f", cold), ("warm (same cache)", "#e0a93b", warm)],
        ASSETS / "lingopack-cold-warm-ms.png",
    ))

    def find(report, tool, fixture, mode):
        if not report:
            return None
        for s in report["summaries"]:
            if s["tool"] == tool and s["fixture"] == fixture and s["mode"] == mode and s["successes"] > 0:
                return s["median_ms"]
        return None

    rail = next((r for n, r in reports if n == "railpack-local.json"), None)
    nix = next((r for n, r in reports if n == "nixpacks-local.json"), None)
    tools = [
        ("LingoPack native (macOS payload)", "#1d7a5f", local, "lingopack"),
        ("LingoPack Docker (Docker image export)", "#2a9d8f", docker, "lingopack"),
        ("Railpack 0.46.2 (Docker image)", "#3b6fb6", rail, "railpack"),
        ("Nixpacks 1.41.0 (Docker image)", "#b4533b", nix, "nixpacks"),
    ]
    for mode, filename, label in [("warm", "competitor-warm-ms.png", "warm"), ("cold", "competitor-cold-ms.png", "cold")]:
        series = []
        for title, color, report, tool in tools:
            value = find(report, tool, "node-cli", mode)
            if value is not None:
                series.append((title, color, {"node-cli": value}))
        if series:
            subtitle = ("Node fixture · median wall time · warm cache reuse" if mode == "warm" else
                        "Node fixture · median wall time · cold: Railpack/Nixpacks --no-cache (Nixpacks includes first-run downloads); not apples-to-apples")
            print("wrote", bar_chart(
                "Node build time: LingoPack vs Railpack vs Nixpacks (%s)" % label,
                subtitle, ["node-cli"], series, ASSETS / filename, width=1250, row_height=180,
            ))

if __name__ == "__main__":
    main()
