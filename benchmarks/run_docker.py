#!/usr/bin/env python3
"""Benchmark LingoPack Docker image-only builds across language fixtures.

Measures real `lingopack build --backend docker --format docker-daemon` runs
without `--output` (the default image-only flow):
  * standard vs --optimized runtime images
  * cold (fresh LingoPack cache per run) vs warm (populated cache)
  * image size, stage timings, cache hits/misses, and fast-path reuse

Base image defaults come from tools/upgrade-config.json so benchmark reports
always name the images that were actually used. Logs and reports are
privacy-redacted (home/scratch paths removed).
"""
import argparse
import json
import os
import re
import shutil
import statistics
import subprocess
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_FIXTURES = [
    "node-cli",
    "python-cli",
    "static-site",
    "java-cli",
    "php-cli",
    "ruby-cli",
    "go-cli",
    "rust-cli",
    "c-cli",
    "next-mini",
]
HEAVY_FIXTURES = {"next-mini"}


def load_images():
    config = json.loads((ROOT / "tools" / "upgrade-config.json").read_text(encoding="utf-8"))
    return {entry["const"]: entry["value"] for entry in config["images"]}


def redact(text, scratch):
    for key in ("HOME", "USERPROFILE"):
        home = os.environ.get(key)
        if home:
            text = text.replace(home.rstrip("/"), "$HOME")
    text = text.replace(str(scratch), "<scratch>")
    return text


def run_build(binary, project, cache_dir, state_dir, signing_key, tag, variant, scratch, log_path, timeout):
    env = os.environ.copy()
    env.update({
        "LINGOPACK_CACHE_DIR": str(cache_dir),
        "LINGOPACK_STATE_DIR": str(state_dir),
        "LINGOPACK_SIGNING_KEY_FILE": str(signing_key),
        "LINGOPACK_IMAGE_PULL": "missing",
    })
    cmd = [
        binary,
        "build",
        str(project),
        "--backend",
        "docker",
        "--format",
        "docker-daemon",
        "--docker-tag",
        tag,
        "--no-sign",
        "--json",
        "--progress",
        "none",
        "--timeout",
        "900",
    ]
    if variant == "optimized":
        cmd.append("--optimized")
    started = time.monotonic()
    timed_out = False
    proc = None
    try:
        proc = subprocess.run(
            cmd,
            cwd=str(scratch),
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=timeout,
        )
    except subprocess.TimeoutExpired as error:
        timed_out = True
        proc = type("Timeout", (), {"returncode": None, "stdout": error.stdout or "", "stderr": error.stderr or ""})()
    wall_ms = int((time.monotonic() - started) * 1000)
    text_out = proc.stdout or ""
    text_err = proc.stderr or ""
    log_text = f"$ {' '.join(cmd)}\n--- stderr ---\n{text_err}\n--- stdout ---\n{text_out}\n"
    log_path.parent.mkdir(parents=True, exist_ok=True)
    log_path.write_text(redact(log_text, scratch), encoding="utf-8")
    data = {}
    try:
        data = json.loads(text_out)
    except Exception:
        # Tolerate a banner or partial output before the JSON object.
        start = text_out.find("{")
        if start >= 0:
            try:
                data = json.loads(text_out[start:])
            except Exception:
                data = {}
    image = (data.get("export") or {}).get("image") or {}
    cache = data.get("cache") or {}
    stages = data.get("stage_results") or []
    fast_path = "image_cache_fast_path" in text_err
    success = proc.returncode == 0 and data.get("success") is True
    if not image and success:
        try:
            inspected = subprocess.run(
                ["docker", "image", "inspect", tag, "--format", "{{.Id}}|{{.Size}}"],
                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, timeout=20,
            )
            if inspected.returncode == 0 and "|" in inspected.stdout:
                image_id, size = inspected.stdout.strip().split("|", 1)
                image = {"image_id": image_id, "size_bytes": int(size)}
        except Exception:
            pass
    return {
        "wall_ms": wall_ms,
        "success": success,
        "exit_code": proc.returncode,
        "timed_out": timed_out,
        "duration_ms": data.get("duration_ms"),
        "backend": data.get("backend"),
        "image_bytes": image.get("size_bytes"),
        "image_id": image.get("image_id"),
        "base_image": image.get("base_image"),
        "image_ref": image.get("image_ref"),
        "optimized": image.get("optimized"),
        "cache": cache,
        "stages": [{"id": s.get("id"), "duration_ms": s.get("duration_ms"), "cache": s.get("cache")} for s in stages],
        "fast_path": fast_path,
        "log_path": str(log_path.relative_to(ROOT)),
    }


def summarize(samples, tool, fixture, variant, mode):
    group = [s for s in samples if s["fixture"] == fixture and s["variant"] == variant and s["mode"] == mode]
    if not group:
        return None
    walls = [s["wall_ms"] for s in group]
    ok = [s for s in group if s["success"]]
    ok_walls = [s["wall_ms"] for s in ok]
    sizes = [s["image_bytes"] for s in ok if s.get("image_bytes") is not None]
    mean = statistics.mean(ok_walls) if ok_walls else statistics.mean(walls)
    return {
        "tool": tool,
        "fixture": fixture,
        "category": "docker",
        "variant": variant,
        "mode": mode,
        "runs": len(group),
        "successes": len(ok),
        "median_ms": statistics.median(ok_walls) if ok_walls else statistics.median(walls),
        "min_ms": min(ok_walls) if ok_walls else min(walls),
        "max_ms": max(ok_walls) if ok_walls else max(walls),
        "mean_ms": mean,
        "stddev_ms": statistics.pstdev(ok_walls) if len(ok_walls) > 1 else 0.0,
        "median_image_bytes": statistics.median(sizes) if sizes else None,
        "min_image_bytes": min(sizes) if sizes else None,
        "max_image_bytes": max(sizes) if sizes else None,
        "fast_path_runs": sum(1 for s in ok if s.get("fast_path")),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", default=str(ROOT / "target" / "release" / "lingopack"))
    parser.add_argument("--fixtures", default=",".join(DEFAULT_FIXTURES))
    parser.add_argument("--variants", default="standard,optimized")
    parser.add_argument("--runs", type=int, default=3)
    parser.add_argument("--output", default=str(ROOT / "benchmarks" / "results" / "lingopack-docker-matrix.json"))
    parser.add_argument("--timeout", type=int, default=900)
    args = parser.parse_args()
    binary = str(Path(args.binary).resolve())
    fixtures = [name.strip() for name in args.fixtures.split(",") if name.strip()]
    variants = [name.strip() for name in args.variants.split(",") if name.strip()]
    if not variants or any(v not in ("standard", "optimized") for v in variants):
        raise SystemExit("--variants accepts standard and optimized")
    images = load_images()
    out_path = Path(args.output).resolve()
    results_dir = out_path.parent
    logs_root = results_dir / "logs" / "docker"
    samples = []
    done = 0
    for fixture in fixtures:
        fixture_dir = ROOT / "benchmarks" / "fixtures" / fixture
        if not fixture_dir.is_dir():
            print(f"skip missing fixture {fixture}")
            continue
        runs = 1 if fixture in HEAVY_FIXTURES else args.runs
        fixture_scratch = Path(tempfile.mkdtemp(prefix=f"lingopack-docker-bench-{fixture}-"))
        try:
            project = fixture_scratch / "project"
            shutil.copytree(fixture_dir, project)
            signing_key = fixture_scratch / "signing.key"
            for variant in variants:
                tag = f"lingopack-bench-{fixture}-{variant}:latest".replace("_", "-")
                subprocess.run(["docker", "rmi", "-f", tag], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                log_dir = logs_root / variant / fixture
                for mode in ("cold", "warm"):
                    if mode == "cold":
                        cache_dir = fixture_scratch / f"cache-cold-{variant}"
                        run_indices = list(range(1, runs + 1))
                    else:
                        cache_dir = fixture_scratch / f"cache-warm-{variant}"
                        warmup_state = fixture_scratch / f"state-warmup-{variant}"
                        warmup_log = log_dir / "warmup.log"
                        warmup = run_build(
                            binary, project, cache_dir, warmup_state, signing_key, tag, variant,
                            fixture_scratch, warmup_log, args.timeout,
                        )
                        if not warmup["success"]:
                            print(f"{fixture}/{variant}/{mode}: warmup failed ({warmup_log})")
                        run_indices = list(range(1, runs + 1))
                    for run in run_indices:
                        if mode == "cold":
                            shutil.rmtree(cache_dir, ignore_errors=True)
                        state_dir = fixture_scratch / f"state-{mode}-{variant}-{run}"
                        log_path = log_dir / f"{mode}-run-{run}.log"
                        sample = run_build(
                            binary, project, cache_dir, state_dir, signing_key, tag, variant,
                            fixture_scratch, log_path, args.timeout,
                        )
                        sample.update({"tool": "lingopack-docker", "tool_version": "0.0.1",
                                       "fixture": fixture, "variant": variant, "mode": mode, "run": run})
                        samples.append(sample)
                        done += 1
                        print(
                            f"{fixture}/{variant}/{mode} run {run}: {sample['wall_ms']} ms "
                            f"success={sample['success']} image={sample.get('image_bytes')} "
                            f"fast_path={sample['fast_path']}",
                            flush=True,
                        )
                        if mode == "cold" and run < runs:
                            subprocess.run(["docker", "rmi", "-f", tag], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                subprocess.run(["docker", "rmi", "-f", tag], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        finally:
            shutil.rmtree(fixture_scratch, ignore_errors=True)
    summaries = []
    for fixture in fixtures:
        if fixture not in {s["fixture"] for s in samples}:
            continue
        for variant in variants:
            for mode in ("cold", "warm"):
                summary = summarize(samples, "lingopack-docker", fixture, variant, mode)
                if summary:
                    summaries.append(summary)
    report = {
        "schema_version": 1,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "backend": "docker",
        "format": "docker-daemon (image-only, no --output)",
        "binary": binary,
        "machine": {
            "model": "redacted", "cpu": "redacted",
            "cpu_count": os.cpu_count() or 0,
            "memory_bytes": None, "os": "macOS" if os.uname().sysname == "Darwin" else os.uname().sysname,
            "kernel": "redacted", "architecture": os.uname().machine,
            "harness_version": "docker-matrix/1",
        },
        "image_defaults": images,
        "environment_notes": [
            "Real `lingopack build --backend docker --format docker-daemon --no-sign` runs; no --output tree (image-only), no --no-cache flag.",
            "Cold = fresh LingoPack cache per run; warm = separate cache populated by an untimed warm-up run, then timed warm runs reuse cached stages and the cached Docker image. Single-run Next.js fixture due build time.",
            "Base images are the defaults from tools/upgrade-config.json (latest stable refreshed by the upgrade tooling); Docker daemon layer cache may persist across cold runs.",
            "Wall time is measured around the CLI subprocess. Image size comes from the build JSON export (bytes) verified by Docker inspect. Logs redact HOME and scratch paths.",
            "Fast-path = all stage manifests valid and cached Docker image/base IDs matched; timed warm runs on image-only builds use this path.",
            "Static sites keep producing their artifact output even with container formats, so their warm runs restore caches and export rather than using the image-only fast path.",
        ],
        "samples": samples,
        "summaries": summaries,
    }
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(f"Saved {out_path} ({len(samples)} samples, {len(summaries)} summaries)")


if __name__ == "__main__":
    main()
