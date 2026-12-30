#!/usr/bin/env python3
"""Real dependency workloads in native and Docker backends.

Each workload is built cold (fresh cache + --no-cache) and warm (a persistent
per-fixture cache, N timed runs after the cold set), verified with
'lingopack verify', and smoke-tested with its real runtime command (from the
deployment contract).  Docker smoke runs the runtime command in the fixture's
default image with --network none and a read-only rootfs.

Usage examples:
  python3 tests/deps/run_dependency_workloads.py --backend both --runs 1
  python3 tests/deps/run_dependency_workloads.py --backend docker \
      --fixtures node-deps,bun-deps --output /tmp/deps.json
  python3 tests/deps/run_dependency_workloads.py --backend native --runs 2
"""

import argparse
import json
import os
import shutil
import statistics
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_BIN = ROOT / "target" / "release" / "lingopack"
DEFAULT_REPORT = ROOT / "reports" / "dependency-workload-evidence.json"

# docker_image is the default image used by the provider for this workload.
# host_tools are required only by the native smoke runtime.
WORKLOADS = [
    {
        "id": "node-deps",
        "path": "tests/deps/node-deps",
        "dependency": "npm ci: picocolors 1.1.1",
        "docker_image": "node:24-bookworm",
        "expected": "hello from node deps fixture",
        "artifact_paths": ["node_modules/picocolors/package.json"],
        "host_tools": ["node"],
    },
    {
        "id": "python-deps",
        "path": "tests/deps/python-deps",
        "dependency": "pip install: six 1.17.0",
        "docker_image": "python:3.15-bookworm",
        "expected": "hello from python deps fixture",
        "artifact_paths": [".lingopack/deps/six.py"],
        "host_tools": ["python3"],
    },
    {
        "id": "rust-deps",
        "path": "tests/services/rust-deps",
        "dependency": "cargo fetch: itoa (Cargo.lock 1.0.19)",
        "docker_image": "rust:1-bookworm",
        "expected": "rust-deps-ok 42",
        "artifact_paths": [".lingopack/target/release/rust-deps-smoke"],
        "host_tools": [],
    },
    {
        "id": "go-deps",
        "path": "tests/deps/go-deps",
        "dependency": "go mod download: github.com/google/uuid v1.6.0",
        "docker_image": "golang:1-bookworm",
        "expected": "hello from go deps fixture",
        "artifact_paths": [".lingopack/out/go-deps"],
        "host_tools": [],
    },
    {
        "id": "bun-deps",
        "path": "tests/deps/bun-deps",
        "dependency": "bun install: picocolors 1.1.1",
        "docker_image": "oven/bun:1-debian",
        "expected": "hello from bun deps fixture",
        "artifact_paths": ["node_modules/picocolors/package.json"],
        "host_tools": ["bun"],
    },
    {
        "id": "ruby-deps",
        "path": "tests/deps/ruby-deps",
        "dependency": "bundle install: colorize 1.1.0",
        "docker_image": "ruby:4-bookworm",
        "expected": "hello from ruby deps fixture",
        "artifact_paths": [".lingopack/bundle/ruby/*/gems/colorize-1.1.0"],
        "host_tools": ["ruby", "bundle"],
    },
    {
        "id": "dotnet-deps",
        "path": "tests/deps/dotnet-deps",
        "dependency": "NuGet restore: Newtonsoft.Json 13.0.3",
        "docker_image": "mcr.microsoft.com/dotnet/sdk:11.0",
        "expected": "hello from dotnet deps fixture",
        "artifact_paths": [".lingopack/out/Newtonsoft.Json.dll"],
        "host_tools": ["dotnet"],
        # NuGet restore fails with NU1301 (TLS/bad certificate format) inside
        # macOS sandbox-exec; the same workload passes in Docker.
        "native_skip_platform": {"darwin": "dotnet NuGet restore fails under macOS sandbox-exec (NU1301 TLS): native skipped; Docker path is supported."},
    },
]


def iso_now():
    return datetime.now(timezone.utc).isoformat()


def truncate(text, limit=1800):
    text = "" if text is None else str(text)
    return text if len(text) <= limit else text[:limit] + "...[truncated]"


def native_backend():
    """Return (cli_name, available, reason)."""
    if sys.platform == "darwin":
        return "sandbox-exec", True, None
    if sys.platform.startswith("linux"):
        if shutil.which("bwrap") or shutil.which("bubblewrap"):
            return "bubblewrap", True, None
        return "bubblewrap", False, "bubblewrap not found on PATH (install bubblewrap to run native Linux workloads)"
    return None, False, "no native backend is configured for platform %s (use --backend docker)" % sys.platform


def docker_available():
    if not shutil.which("docker"):
        return False, "docker CLI not found on PATH"
    try:
        proc = subprocess.run(["docker", "version", "--format", "{{.Server.Version}}"],
                              text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=20)
    except Exception as exc:
        return False, "docker version failed: %s" % exc
    if proc.returncode != 0:
        return False, "docker daemon unavailable: " + truncate((proc.stderr or proc.stdout).strip(), 300)
    return True, None


def parse_fixtures(spec):
    by_id = {w["id"]: w for w in WORKLOADS}
    if not spec:
        return list(WORKLOADS)
    wanted = [part.strip() for part in spec.split(",") if part.strip()]
    if wanted == ["all"]:
        return list(WORKLOADS)
    missing = [name for name in wanted if name not in by_id]
    if missing:
        raise SystemExit("unknown --fixtures entries: %s (valid: %s)" % (", ".join(missing), ", ".join(sorted(by_id))))
    return [by_id[name] for name in wanted]


def make_env(work, backend_cli, cache_dir):
    env = os.environ.copy()
    for key in ("LINGOPACK_CONTAINER_IMAGE", "LINGOPACK_TEST_BACKEND", "LINGOPACK_BACKEND"):
        env.pop(key, None)
    env.update({
        "LINGOPACK_BACKEND": backend_cli,
        "LINGOPACK_CACHE_DIR": str(cache_dir),
        "LINGOPACK_STATE_DIR": str(work / "state"),
        "LINGOPACK_SIGNING_KEY_FILE": str(work / "signing.key"),
    })
    if Path("/tmp").is_dir():
        env["TMPDIR"] = "/tmp"
    return env


def read_contract(out_dir):
    path = out_dir / "metadata" / "deployment-contract.json"
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return None


def build_cmd(binary, workload, backend_cli, out_dir, timeout, no_cache):
    cmd = [
        str(binary), "build", str(ROOT / workload["path"]),
        "--backend", backend_cli,
        "--security-profile", "networked",
        "--format", "directory",
        "--output", str(out_dir),
        "--json", "--progress", "none",
        "--timeout", str(timeout),
    ]
    if no_cache:
        cmd.append("--no-cache")
    return cmd


def run_build(binary, workload, backend_cli, out_dir, env, timeout, no_cache):
    started = time.monotonic()
    try:
        proc = subprocess.run(build_cmd(binary, workload, backend_cli, out_dir, timeout, no_cache),
                              env=env, cwd=str(out_dir.parent), text=True,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                              timeout=timeout + 60)
    except subprocess.TimeoutExpired as exc:
        return None, False, round((time.monotonic() - started) * 1000), "build timed out after %ss" % (timeout + 60), None
    wall_ms = round((time.monotonic() - started) * 1000)
    data = {}
    try:
        data = json.loads(proc.stdout or "{}")
    except Exception:
        data = {}
    ok = proc.returncode == 0 and data.get("success") is True
    error = None
    if not ok:
        if isinstance(data.get("error"), dict):
            error = data.get("error", {}).get("message") or json.dumps(data.get("error"))
        else:
            error = data.get("error") or (proc.stderr or proc.stdout or "")[-1500:]
    return data, ok, wall_ms, error, proc.stderr[-800:]


def run_verify(binary, out_dir, env):
    try:
        proc = subprocess.run([str(binary), "verify", str(out_dir), "--json"], env=env,
                              text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=120)
    except Exception as exc:
        return False, "verify invocation failed: %s" % exc
    try:
        data = json.loads(proc.stdout or "{}")
    except Exception:
        data = {}
    verification = data.get("verification") or {}
    ok = (proc.returncode == 0 and data.get("success") is True
          and bool(verification.get("signature_verified"))
          and bool(verification.get("checksums_verified")))
    return ok, {"exit_code": proc.returncode, "signature_verified": verification.get("signature_verified"),
                "checksums_verified": verification.get("checksums_verified"),
                "artifact_digest": verification.get("artifact_digest")}


def artifact_checks(artifact, patterns):
    details = []
    for pattern in patterns:
        matches = sorted(artifact.glob(pattern)) if any(ch in pattern for ch in "*?[") else ([artifact / pattern] if (artifact / pattern).exists() else [])
        details.append({"pattern": pattern, "present": bool(matches)})
    return all(d["present"] for d in details), details


def smoke_native(workload, out_dir, artifact, contract, timeout):
    runtime = (contract or {}).get("runtime") or {}
    command = runtime.get("command") or []
    if not command:
        return None, "deployment contract has no runtime command"
    wd = runtime.get("working_directory") or "."
    cwd = artifact if wd in (".", "") else artifact / wd
    env = os.environ.copy()
    for requirement in runtime.get("required_env") or []:
        if requirement.get("name") and requirement.get("default") is not None:
            env[requirement["name"]] = requirement["default"]
    try:
        proc = subprocess.run(command, cwd=str(cwd), env=env, text=True,
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                              timeout=timeout)
    except FileNotFoundError as exc:
        return False, "native smoke tool not found: %s" % exc
    except subprocess.TimeoutExpired:
        return False, "native smoke timed out after %ss" % timeout
    except Exception as exc:
        return False, "native smoke failed to start: %s" % exc
    output = proc.stdout or ""
    ok = proc.returncode == 0 and workload["expected"] in output
    return ok, truncate(output.strip() or "exit=%s" % proc.returncode)


def smoke_docker(workload, artifact, contract, timeout):
    runtime = (contract or {}).get("runtime") or {}
    command = runtime.get("command") or []
    if not command:
        return None, "deployment contract has no runtime command"
    wd = runtime.get("working_directory") or "."
    while wd.startswith("./"):
        wd = wd[2:]
    wd = wd.strip("/")
    container_wd = "/app" if wd in (".", "") else "/app/" + wd
    args = [
        "docker", "run", "--rm", "--network", "none", "--read-only",
        "--tmpfs", "/tmp:rw", "-v", str(artifact) + ":/app:ro",
        "-w", container_wd, "-e", "HOME=/tmp", "-e", "TMPDIR=/tmp",
    ]
    for requirement in runtime.get("required_env") or []:
        if requirement.get("name") and requirement.get("default") is not None:
            args.extend(["-e", "%s=%s" % (requirement["name"], requirement["default"])])
    args.extend([workload["docker_image"]])
    args.extend(command)
    try:
        proc = subprocess.run(args, text=True, stdout=subprocess.PIPE,
                              stderr=subprocess.STDOUT, timeout=timeout)
    except subprocess.TimeoutExpired:
        return False, "docker smoke timed out after %ss" % timeout
    except Exception as exc:
        return False, "docker smoke failed to start: %s" % exc
    output = proc.stdout or ""
    ok = proc.returncode == 0 and workload["expected"] in output
    return ok, truncate(output.strip() or "exit=%s" % proc.returncode)


def execute_sample(binary, workload, backend, backend_cli, mode, run_index, work, cache_dir, out_dir, timeout):
    env = make_env(work, backend_cli, cache_dir)
    data, build_ok, wall_ms, error, stderr_tail = run_build(
        binary, workload, backend_cli, out_dir, env, timeout, mode == "cold")

    sample = {
        "fixture": workload["id"], "dependency": workload["dependency"],
        "backend": backend, "backend_kind": backend_cli,
        "mode": mode, "run": run_index,
        "wall_ms": wall_ms,
        "success": False,
        "build_ok": build_ok,
        "verify_ok": None,
        "smoke_ok": None,
        "error": error,
        "runtime_evidence": None,
        "cache_summary": (data or {}).get("cache"),
        "artifact_digest": (data or {}).get("artifact_digest"),
        "build_id": (data or {}).get("build_id"),
        "artifact_checks": None,
        "smoke_skipped_reason": None,
    }
    if not build_ok:
        if stderr_tail and error and stderr_tail.strip() not in str(error):
            sample["error"] = truncate(str(error) + "\n" + stderr_tail, 2000)
        sample["smoke_skipped_reason"] = "build failed"
        return sample

    verify_ok, verify_info = run_verify(binary, out_dir, env)
    sample["verify_ok"] = verify_ok
    sample["verify"] = verify_info

    artifact = out_dir / "artifact"
    contract = read_contract(out_dir)
    if backend == "docker":
        smoke_ok, evidence = smoke_docker(workload, artifact, contract, min(timeout, 120))
    else:
        smoke_ok, evidence = smoke_native(workload, out_dir, artifact, contract, min(timeout, 120))
    sample["smoke_ok"] = smoke_ok
    sample["runtime_evidence"] = evidence
    checks_ok, checks_detail = artifact_checks(artifact, workload["artifact_paths"])
    sample["artifact_checks"] = checks_detail
    sample["success"] = bool(build_ok and verify_ok and smoke_ok is True and checks_ok)
    if not sample["success"]:
        reasons = []
        if not verify_ok:
            reasons.append("verify failed")
        if smoke_ok is not True:
            reasons.append("smoke failed: " + (evidence or "no evidence"))
        if not checks_ok:
            reasons.append("artifact dependency proof missing")
        sample["error"] = "; ".join(reasons)[:2000]
    return sample


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("binary_pos", nargs="?", help=argparse.SUPPRESS)
    parser.add_argument("--binary", default=None, help="lingopack binary (default: target/release/lingopack)")
    parser.add_argument("--backend", choices=["native", "docker", "both"], default="both",
                        help="execution backend(s) to exercise (default: both)")
    parser.add_argument("--fixtures", default="", help="comma-separated workload ids (default: all)")
    parser.add_argument("--runs", type=int, default=2, help="cold and warm runs per workload/backend (default: 2)")
    parser.add_argument("--output", default=str(DEFAULT_REPORT), help="report JSON path (default: %(default)s)")
    parser.add_argument("--timeout", type=int, default=300, help="per-build timeout seconds (default: 300)")
    parser.add_argument("--keep-work-dir", action="store_true", help="keep temporary work directory")
    args = parser.parse_args(argv)
    if args.runs < 1:
        parser.error("--runs must be >= 1")

    binary = Path(args.binary or args.binary_pos or DEFAULT_BIN).resolve()
    if not binary.is_file():
        raise SystemExit("lingopack binary not found: %s" % binary)
    workloads = parse_fixtures(args.fixtures)
    requested = ["native", "docker"] if args.backend == "both" else [args.backend]

    native_cli, native_ok, native_reason = native_backend()
    docker_ok, docker_reason = docker_available()
    backend_info = {
        "native": {"requested": "native" in requested, "kind": native_cli, "available": native_ok, "reason": native_reason},
        "docker": {"requested": "docker" in requested, "kind": "docker", "available": docker_ok, "reason": docker_reason},
    }

    short_tmp = "/tmp" if Path("/tmp").is_dir() else None
    work = Path(tempfile.mkdtemp(prefix="lingopack-deps-workloads-", dir=short_tmp))
    (work / "out").mkdir(parents=True, exist_ok=True)
    samples = []
    skips = []
    started_all = time.monotonic()

    try:
        for backend in requested:
            available = native_ok if backend == "native" else docker_ok
            reason = native_reason if backend == "native" else docker_reason
            if not available:
                skips.append({"backend": backend, "fixture": None, "reason": reason or "backend unavailable"})
                print("SKIP backend %s: %s" % (backend, reason), flush=True)
                continue
            backend_cli = native_cli if backend == "native" else "docker"
            for workload in workloads:
                wid = workload["id"]
                skip_reason = None
                if backend == "native":
                    if sys.platform == "darwin":
                        skip_reason = (workload.get("native_skip_platform") or {}).get("darwin")
                    missing_tools = [tool for tool in workload.get("host_tools", []) if not shutil.which(tool)]
                    if skip_reason is None and missing_tools:
                        skip_reason = "host tool(s) not found on PATH: " + ", ".join(missing_tools)
                if skip_reason:
                    skips.append({"backend": backend, "fixture": wid, "reason": skip_reason})
                    print("SKIP %s/%s: %s" % (backend, wid, skip_reason), flush=True)
                    continue
                for mode in ("cold", "warm"):
                    cache_dir = work / "cache" / ("%s-%s-%s" % (backend, wid, mode))
                    for i in range(1, args.runs + 1):
                        out_dir = work / "out" / ("%s-%s-%s-%s" % (backend, wid, mode, i))
                        if mode == "cold":
                            shutil.rmtree(cache_dir, ignore_errors=True)
                        sample = execute_sample(binary, workload, backend, backend_cli, mode, i,
                                                work, cache_dir, out_dir, args.timeout)
                        samples.append(sample)
                        print(("PASS" if sample["success"] else "FAIL"),
                              backend, wid, mode, i, str(sample["wall_ms"]) + " ms",
                              truncate(sample.get("runtime_evidence") or sample.get("error") or "", 140).replace("\n", " "),
                              flush=True)
                        if mode == "cold":
                            shutil.rmtree(cache_dir, ignore_errors=True)
    finally:
        if not args.keep_work_dir:
            shutil.rmtree(work, ignore_errors=True)
        else:
            print("work directory kept at %s" % work)

    summaries = []
    for workload in workloads:
        for backend in requested:
            for mode in ("cold", "warm"):
                rows = [s for s in samples if s["fixture"] == workload["id"] and s["backend"] == backend and s["mode"] == mode]
                if not rows:
                    continue
                summaries.append({
                    "fixture": workload["id"], "dependency": workload["dependency"],
                    "backend": backend, "mode": mode,
                    "runs": len(rows),
                    "successes": sum(1 for r in rows if r["success"]),
                    "builds": sum(1 for r in rows if r["build_ok"]),
                    "verifies": sum(1 for r in rows if r["verify_ok"]),
                    "smokes": sum(1 for r in rows if r["smoke_ok"] is True),
                    "median_ms": statistics.median([r["wall_ms"] for r in rows]),
                    "min_ms": min(r["wall_ms"] for r in rows),
                    "max_ms": max(r["wall_ms"] for r in rows),
                })

    passed = sum(1 for s in samples if s["success"])
    failed = len(samples) - passed
    report = {
        "generated_at": iso_now(),
        "binary": str(binary).replace(str(ROOT), "$REPO"),
        "backends_requested": requested,
        "backends": backend_info,
        "profile": "networked",
        "runs": args.runs,
        "total": len(samples),
        "passed": passed,
        "failed": failed,
        "skipped": len(skips),
        "duration_ms": round((time.monotonic() - started_all) * 1000),
        "summaries": summaries,
        "skips": skips,
        "samples": samples,
    }
    out_path = Path(args.output)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print("SUMMARY total=%d passed=%d failed=%d skipped=%d -> %s" % (
        len(samples), passed, failed, len(skips), out_path))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
