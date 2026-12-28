#!/usr/bin/env python3
"""Real dependency workload evidence: Node (npm picocolors) and Python (pip six)."""
import json, os, pathlib, statistics, subprocess, sys, tempfile, time
from datetime import datetime, timezone

ROOT = pathlib.Path(__file__).resolve().parents[2]
BIN = pathlib.Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else ROOT / "target" / "release" / "lingopack"
REPORT = ROOT / "reports" / "dependency-workload-evidence.json"
FIXTURES = [("node-deps", "tests/deps/node-deps", "npm ci: picocolors 1.1.1"), ("python-deps", "tests/deps/python-deps", "pip install: six 1.17.0")]

def run_build(fixture, work, env, run_index, mode):
    out = work / f"{fixture}-{mode}-{run_index}-out"
    args = [str(BIN), "build", str(ROOT / "tests/deps" / fixture), "--backend", "sandbox-exec", "--security-profile", "networked", "--format", "directory", "--output", str(out), "--progress", "none", "--json"]
    started = time.perf_counter()
    proc = subprocess.run(args, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=240)
    elapsed_ms = round((time.perf_counter() - started) * 1000)
    data = {}
    try: data = json.loads(proc.stdout)
    except Exception: pass
    return elapsed_ms, proc.returncode, data, out

def smoke(fixture, out):
    artifact = out / "artifact"
    if fixture == "node-deps":
        p = subprocess.run(["node", str(artifact / "index.js")], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=30)
        return p.returncode == 0 and "hello from node deps fixture" in p.stdout and (artifact / "node_modules" / "picocolors" / "package.json").exists(), (p.stdout + p.stderr).strip()[:200]
    if fixture == "python-deps":
        env = os.environ.copy(); env["PYTHONPATH"] = str(artifact / ".lingopack" / "deps")
        p = subprocess.run(["python3", str(artifact / "main.py")], env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=30)
        return p.returncode == 0 and "hello from python deps fixture" in p.stdout and (artifact / ".lingopack" / "deps" / "six.py").exists(), (p.stdout + p.stderr).strip()[:200]
    return False, "unknown fixture"

def main():
    work = pathlib.Path(tempfile.mkdtemp(prefix="lingopack-deps-bench-"))
    base_env = {k: os.environ[k] for k in ["PATH", "HOME", "USER", "TMPDIR", "LANG"] if k in os.environ}
    samples = []
    for fixture, rel, dependency in FIXTURES:
        for mode in ["cold", "warm"]:
            cache_root = work / f"{fixture}-{mode}-cache"
            for i in range(1, 4):
                env = dict(base_env)
                env.update({"LINGOPACK_BACKEND": "sandbox-exec", "LINGOPACK_CACHE_DIR": str(cache_root), "LINGOPACK_STATE_DIR": str(work / "state"), "LINGOPACK_SIGNING_KEY_FILE": str(work / "signing.key")})
                args = [str(BIN), "build", str(ROOT / "tests/deps" / fixture), "--backend", "sandbox-exec", "--security-profile", "networked", "--format", "directory", "--output", str(work / f"{fixture}-{mode}-{i}-out"), "--progress", "none", "--json"]
                if mode == "cold":
                    args.append("--no-cache")
                started = time.perf_counter()
                proc = subprocess.run(args, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=240)
                wall = round((time.perf_counter() - started) * 1000)
                data = {}
                try: data = json.loads(proc.stdout)
                except Exception: pass
                ok, evidence = smoke(fixture, work / f"{fixture}-{mode}-{i}-out") if proc.returncode == 0 else (False, proc.stderr[-300:])
                samples.append({"fixture": fixture, "dependency": dependency, "mode": mode, "run": i, "wall_ms": wall, "success": proc.returncode == 0 and ok, "runtime_evidence": evidence})
                print(("PASS" if samples[-1]["success"] else "FAIL"), fixture, mode, i, wall, "ms", evidence)
                # Cold must start from a clean cache for every run.
                if mode == "cold":
                    subprocess.run(["rm", "-rf", str(cache_root)])
    summaries = []
    for fixture, rel, dependency in FIXTURES:
        for mode in ["cold", "warm"]:
            rows = [s for s in samples if s["fixture"] == fixture and s["mode"] == mode]
            summaries.append({"fixture": fixture, "dependency": dependency, "mode": mode, "runs": len(rows), "successes": sum(1 for r in rows if r["success"]), "median_ms": statistics.median([r["wall_ms"] for r in rows]) if rows else None, "min_ms": min([r["wall_ms"] for r in rows]) if rows else None, "max_ms": max([r["wall_ms"] for r in rows]) if rows else None})
    report = {"generated_at": datetime.now(timezone.utc).isoformat(), "binary": str(BIN).replace(str(ROOT), "$REPO"), "profile": "networked", "backend": "sandbox-exec", "total": len(samples), "passed": sum(1 for s in samples if s["success"]), "summaries": summaries, "samples": samples}
    REPORT.write_text(json.dumps(report, indent=2) + "\n")
    print("%d/%d dependency builds passed; evidence: %s" % (report["passed"], report["total"], REPORT.name))
    if report["passed"] != report["total"]: sys.exit(1)

if __name__ == "__main__":
    main()
