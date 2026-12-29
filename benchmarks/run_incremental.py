#!/usr/bin/env python3
"""Measure LingoPack cold, warm, incremental-miss, and shared-L2 Next builds.

The fixture is a small but real Next.js 16 app with a pnpm lockfile. It is
intentionally separate from tests/fixtures so the E2E verified catalogue is
not changed by benchmark fixtures. The script records stage timings, cache
hit/miss states, whether the incremental cache was restored, and whether a
cache lookup came from L1 or the shared L2 directory.
"""
import argparse
import json
import os
import re
import shutil
import subprocess
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / "benchmarks" / "fixtures" / "next-mini"
STAGE_RE = re.compile(r"\[(install|build)\] stage '([^']+)' succeeded in (\d+) ms \(cache: (hit|miss)\)")
CACHE_RE = re.compile(r"Cache:\s+(\d+) hit\(s\), (\d+) miss\(es\)")


def run_build(binary, project, output, cache_l1, shared_l2, log_path, backend, timeout):
    env = os.environ.copy()
    env["LINGOPACK_CACHE_DIR"] = str(cache_l1)
    env["LINGOPACK_SHARED_CACHE_DIR"] = str(shared_l2)
    cmd = [
        binary,
        "build",
        str(project),
        "--backend",
        backend,
        "--output",
        str(output),
        "--no-sign",
        "--stats",
    ]
    started = time.monotonic()
    timed_out = False
    exit_code = None
    with open(log_path, "w", encoding="utf-8") as log:
        try:
            proc = subprocess.run(
                cmd,
                env=env,
                stdout=log,
                stderr=subprocess.STDOUT,
                timeout=timeout,
                cwd=str(ROOT),
            )
            exit_code = proc.returncode
        except subprocess.TimeoutExpired:
            timed_out = True
    wall_ms = int((time.monotonic() - started) * 1000)
    text = log_path.read_text(encoding="utf-8", errors="replace")
    for key in ("HOME", "USERPROFILE"):
        home = os.environ.get(key)
        if home:
            text = text.replace(home.rstrip("/"), "$HOME")
    text = text.replace(str(project.parent), "<scratch>")
    log_path.write_text(text, encoding="utf-8")
    stages = [
        {"stage": name, "duration_ms": int(ms), "cache": state}
        for _, name, ms, state in STAGE_RE.findall(text)
    ]
    incremental_line = next(
        (line for line in text.splitlines() if "restored incremental cache paths" in line),
        "",
    )
    incremental_layer = None
    if incremental_line:
        incremental_layer = "l2" if "(l2," in incremental_line else "l1"
    cache_summary = CACHE_RE.search(text)
    return {
        "wall_ms": wall_ms,
        "success": exit_code == 0 and not timed_out,
        "exit_code": exit_code,
        "timed_out": timed_out,
        "stages": stages,
        "incremental_cache_restored": bool(incremental_line),
        "incremental_cache_layer": incremental_layer,
        "full_cache_l2_hits": text.count("cache hit (l2)"),
        "cache_hits": int(cache_summary.group(1)) if cache_summary else None,
        "cache_misses": int(cache_summary.group(2)) if cache_summary else None,
    }


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--binary", default=str(ROOT / "target" / "release" / "lingopack"))
    parser.add_argument("--backend", default="docker")
    parser.add_argument("--output", default=str(ROOT / "benchmarks" / "results" / "next-mini-incremental.json"))
    parser.add_argument("--timeout", type=int, default=900)
    args = parser.parse_args()
    binary = str(Path(args.binary).resolve())
    out_path = Path(args.output).resolve()
    reports_dir = out_path.parent
    logs_dir = reports_dir / "logs" / "next-mini"
    logs_dir.mkdir(parents=True, exist_ok=True)
    scratch = Path(tempfile.mkdtemp(prefix="lingopack-next-mini-bench-"))
    samples = []
    try:
        project = scratch / "project"
        shutil.copytree(FIXTURE, project)
        l1 = scratch / "l1"
        shared = scratch / "shared-l2"
        cold_log = logs_dir / "cold.log"
        cold = run_build(binary, project, scratch / "out-cold", l1, shared, cold_log, args.backend, args.timeout)
        samples.append({"scenario": "cold", **cold, "log_path": str(cold_log.relative_to(reports_dir))})
        if not cold["success"]:
            raise SystemExit(f"cold build failed; see {cold_log}")

        warm_log = logs_dir / "warm.log"
        warm = run_build(binary, project, scratch / "out-warm", l1, shared, warm_log, args.backend, args.timeout)
        samples.append({"scenario": "warm", **warm, "log_path": str(warm_log.relative_to(reports_dir))})

        page = project / "app" / "page.tsx"
        page.write_text(
            "export default function Home() { return <main><h1>Hello mini Next benchmark edit</h1></main>; }\n",
            encoding="utf-8",
        )
        edit_log = logs_dir / "source-edit-l1.log"
        edit = run_build(binary, project, scratch / "out-edit", l1, shared, edit_log, args.backend, args.timeout)
        samples.append({"scenario": "source-edit-l1", **edit, "log_path": str(edit_log.relative_to(reports_dir))})

        page.write_text(
            "export default function Home() { return <main><h1>Hello mini Next benchmark edit two</h1></main>; }\n",
            encoding="utf-8",
        )
        l1_fresh = scratch / "l1-fresh"
        l2_log = logs_dir / "source-edit-fresh-l1-shared-l2.log"
        l2 = run_build(binary, project, scratch / "out-l2", l1_fresh, shared, l2_log, args.backend, args.timeout)
        samples.append({"scenario": "source-edit-fresh-l1-shared-l2", **l2, "log_path": str(l2_log.relative_to(reports_dir))})
    finally:
        shutil.rmtree(scratch, ignore_errors=True)

    report = {
        "schema_version": 1,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "fixture": "benchmarks/fixtures/next-mini (Next.js 16.4.6, pnpm 11.22.0)",
        "backend": args.backend,
        "environment_notes": [
            "One sample per scenario; wall times include process startup, source snapshot, stages, and artifact export.",
            "Source edits change the full stage key; the build stage must run and is considered incremental only when the declared incremental path was restored.",
            "The shared-L2 scenario uses a fresh local L1 directory and a shared directory populated by earlier scenarios in the same run.",
            "Cold build needs registry network access to install pnpm packages.",
        ],
        "samples": samples,
    }
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    for sample in samples:
        print(
            f"{sample['scenario']}: {sample['wall_ms']} ms success={sample['success']} "
            f"incremental={sample['incremental_cache_layer']} stages={sample['stages']}"
        )
    print(f"Saved {out_path}")


if __name__ == "__main__":
    main()
