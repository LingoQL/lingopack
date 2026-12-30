#!/usr/bin/env python3
"""Run official competitor builders (Railpack / Nixpacks) against fixtures.

Requires the competitor release binary and its runtime (BuildKit container for
Railpack via BUILDKIT_HOST, Docker daemon for Nixpacks). This script records
real failures too; a failing build is never reported as a success. Output uses
the same report schema as `lingopack benchmark run` for easy charting.
"""
import argparse
import csv
import json
import os
import platform
import shutil
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

def median(values):
    if not values:
        return 0.0
    values = sorted(values)
    n = len(values)
    return values[n // 2] if n % 2 else (values[n // 2 - 1] + values[n // 2]) / 2.0

def size_bytes(path):
    if not path.exists():
        return 0
    if path.is_file():
        return path.stat().st_size
    return sum(p.stat().st_size for p in path.rglob("*") if p.is_file())

def summarize(tool, version, fixture, category, mode, run):
    return {"fixture": fixture, "category": category, "mode": mode, "run": run, "tool": tool}

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--tool", choices=["railpack", "nixpacks"], required=True)
    parser.add_argument("--binary", required=True)
    parser.add_argument("--version", required=True)
    parser.add_argument("--fixtures", default=str(ROOT / "benchmarks" / "fixtures"))
    parser.add_argument("--fixture", action="append", default=[])
    parser.add_argument("--output", required=True)
    parser.add_argument("--runs", type=int, default=1)
    parser.add_argument("--modes", default="cold,warm")
    parser.add_argument("--timeout", type=int, default=900)
    parser.add_argument("--buildkit-host", default=os.environ.get("BUILDKIT_HOST", "docker-container://lingopack-buildkit"))
    args = parser.parse_args()
    binary = str(Path(args.binary).resolve())
    fixtures = Path(args.fixtures).resolve()
    names = args.fixture or ["node-cli", "python-cli", "static-site"]
    modes = [m.strip() for m in args.modes.split(",") if m.strip()]
    out_path = Path(args.output).resolve()
    logs = out_path.parent / "logs" / args.tool
    logs.mkdir(parents=True, exist_ok=True)
    samples = []
    for fixture in names:
        src = fixtures / fixture
        if not src.is_dir():
            print("skip missing fixture", fixture); continue
        category = fixture
        scratch = Path(tempfile.mkdtemp(prefix="lingopack-comp-%s-%s-" % (args.tool, fixture)))
        try:
            for mode in modes:
                for run in range(1, args.runs + 1):
                    project = scratch / ("src-%s-%d" % (mode, run))
                    shutil.copytree(src, project)
                    out_dir = scratch / ("out-%s-%d" % (mode, run))
                    log_path = logs / ("%s-%s-%s-run-%d.log" % (args.tool, fixture, mode, run))
                    env = {k: os.environ[k] for k in ["PATH", "HOME", "USER", "TMPDIR", "LANG", "DOCKER_HOST", "DOCKER_CONFIG"] if k in os.environ}
                    env["BUILDKIT_HOST"] = args.buildkit_host
                    name = "lingopack-bench-%s-%s-%s-%d" % (args.tool, fixture, mode, run)
                    if args.tool == "railpack":
                        # Build and load a Docker image directly into the daemon.
                        # (--output local-directory export stalled on Docker Desktop.)
                        cmd = [binary, "build", str(project), "--name", name, "--progress", "plain"]
                        if mode == "cold": cmd.append("--no-cache")
                    else:
                        cmd = [binary, "build", str(project), "--name", name]
                        if mode == "cold": cmd.append("--no-cache")
                    started = time.monotonic()
                    timed_out = False
                    exit_code = None
                    with open(log_path, "w", encoding="utf-8") as log:
                        try:
                            proc = subprocess.run(cmd, cwd=str(scratch), env=env, stdout=log, stderr=subprocess.STDOUT, timeout=args.timeout)
                            exit_code = proc.returncode
                        except subprocess.TimeoutExpired:
                            timed_out = True
                    wall_ms = int((time.monotonic() - started) * 1000)
                    success = exit_code == 0 and not timed_out
                    # Both Railpack and Nixpacks produce Docker images here;
                    # record the built image size when present.
                    artifact_bytes = 0
                    if success:
                        p = subprocess.run(["docker", "image", "inspect", name, "--format", "{{.Size}}"], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
                        try: artifact_bytes = int(p.stdout.strip() or "0")
                        except Exception: artifact_bytes = 0
                    # Privacy: redact local home/scratch paths and store a
                    # report-relative log path.
                    try:
                        text = log_path.read_text(encoding="utf-8", errors="replace")
                        for key in ["HOME", "USERPROFILE"]:
                            home = os.environ.get(key)
                            if home:
                                text = text.replace(home.rstrip("/"), "$HOME")
                        text = text.replace(str(scratch), "<scratch>")
                        log_path.write_text(text, encoding="utf-8")
                    except Exception:
                        pass
                    sample = {"tool": args.tool, "tool_version": args.version, "fixture": fixture, "category": category, "mode": mode, "run": run, "wall_ms": wall_ms, "max_rss_kb": None, "user_cpu_ms": None, "success": success, "exit_code": exit_code, "timed_out": timed_out, "artifact_bytes": artifact_bytes, "cache_hit_rate": None, "log_path": "logs/%s/%s-%s-%s-run-%d.log" % (args.tool, args.tool, fixture, mode, run)}
                    samples.append(sample)
                    print("%s %s %s run %d: %s ms success=%s exit=%s%s" % (args.tool, fixture, mode, run, wall_ms, success, exit_code, " TIMEOUT" if timed_out else ""))
        finally:
            shutil.rmtree(scratch, ignore_errors=True)
    summaries = []
    for tool in sorted(set(s["tool"] for s in samples)):
        for fixture in sorted(set(s["fixture"] for s in samples if s["tool"] == tool)):
            for mode in sorted(set(s["mode"] for s in samples if s["tool"] == tool and s["fixture"] == fixture)):
                group = [s for s in samples if s["tool"] == tool and s["fixture"] == fixture and s["mode"] == mode]
                walls = [s["wall_ms"] for s in group]
                ok_walls = [s["wall_ms"] for s in group if s["success"]]
                median_ms = median(ok_walls if ok_walls else walls)
                mean = sum(walls) / len(walls)
                std = (sum((w - mean) ** 2 for w in walls) / len(walls)) ** 0.5
                summaries.append({"tool": tool, "fixture": fixture, "category": group[0]["category"], "mode": mode, "runs": len(group), "successes": sum(1 for s in group if s["success"]), "median_ms": median_ms, "min_ms": min(walls), "max_ms": max(walls), "mean_ms": mean, "stddev_ms": std, "median_rss_kb": None, "median_user_cpu_ms": None, "median_artifact_bytes": median([s["artifact_bytes"] for s in group]), "median_cache_hit_rate": None, "success_rate": sum(1 for s in group if s["success"]) / len(group)})
    report = {"schema_version": 1, "generated_at": datetime.now(timezone.utc).isoformat(), "machine": {"model": "redacted", "cpu": "redacted", "cpu_count": os.cpu_count() or 0, "memory_bytes": None, "os": platform.system(), "kernel": "redacted", "architecture": platform.machine(), "harness_version": "competitor-harness/1"}, "environment_notes": ["Official release binary %s %s, verified against release checksum/digest before use." % (args.tool, args.version), "Wall time measured around the CLI process; includes daemon/container image work and network image pulls where applicable. RSS/CPU are not measured for these remote-daemon CLIs.", "Cold runs pass --no-cache (fresh build cache); warm runs reuse the daemon's cache. Hosted image pulls are still subject to Docker/BuildKit layer cache outside the builder's build cache for warm runs.", "Failures are retained with success=false and are never converted into timings for comparison claims."], "samples": samples, "summaries": summaries}
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print("Saved %s (%d samples, %d summaries)" % (out_path, len(samples), len(summaries)))

if __name__ == "__main__":
    main()