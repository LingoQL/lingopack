#!/usr/bin/env python3
"""Docker language smoke matrix: build and run every official-image language fixture.

Runs real `lingopack build --backend docker --format docker-daemon` image-only
builds against the default base images and, for CLI fixtures, runs the built
container offline (`docker run --rm --network none`) and checks its output.
Supports a comma-separated `--fixtures` subset; the upgrade workflow runs all.
"""
import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_BIN = ROOT / "target" / "release" / "lingopack"
REPORT = ROOT / "reports" / "docker-language-matrix-evidence.json"
FIXTURES = [
    ("node-cli", "tests/fixtures/node-cli", "hello from node fixture"),
    ("bun-cli", "tests/fixtures/bun-cli", "hello from bun fixture"),
    ("deno-cli", "tests/fixtures/deno-cli", "hello from deno fixture"),
    ("python-cli", "tests/fixtures/python-cli", "hello from python fixture"),
    ("rust-cli", "tests/fixtures/rust-cli", "hello from rust fixture"),
    ("rust-deps", "tests/services/rust-deps", "rust-deps-ok 42"),
    ("go-cli", "tests/fixtures/go-cli", "hello from go fixture"),
    ("java-cli", "tests/fixtures/java-cli", "hello from java fixture"),
    ("dotnet-cli", "tests/fixtures/dotnet-cli", "hello from dotnet fixture"),
    ("fsharp-cli", "tests/fixtures/fsharp-cli", "hello from fsharp fixture"),
    ("vbnet-cli", "tests/fixtures/vbnet-cli", "hello from vb fixture"),
    ("swift-cli", "tests/fixtures/swift-cli", "hello from swift fixture"),
    ("ruby-cli", "tests/fixtures/ruby-cli", "hello from ruby fixture"),
    ("php-cli", "tests/fixtures/php-cli", "hello from php fixture"),
    ("elixir-cli", "tests/fixtures/elixir-cli", "hello from elixir fixture"),
    ("haskell-cli", "tests/fixtures/haskell-cli", "hello from haskell fixture"),
    ("c-cli", "tests/fixtures/c-cli", "hello from c fixture"),
    ("cpp-cli", "tests/fixtures/cpp-cli", "hello from cpp fixture"),
    ("groovy-cli", "tests/fixtures/groovy-cli", "hello from groovy fixture"),
    ("perl-cli", "tests/fixtures/perl-cli", "hello from perl fixture"),
    ("static-site", "tests/fixtures/static-site", None),
]


def tail(text, limit=500):
    return (text or "").strip()[-limit:]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", default=str(DEFAULT_BIN))
    parser.add_argument("--output", default=str(REPORT))
    parser.add_argument("--fixtures", default="", help="comma-separated fixture names (default: all)")
    parser.add_argument("--timeout", type=int, default=600)
    args = parser.parse_args()
    binary = str(Path(args.binary).resolve())
    selected = {name.strip() for name in args.fixtures.split(",") if name.strip()}
    checks = []
    work = Path(tempfile.mkdtemp(prefix="lingopack-docker-languages-"))
    try:
        for name, rel_dir, expected in FIXTURES:
            if selected and name not in selected:
                continue
            project = ROOT / rel_dir
            tag = f"lp-lang-smoke-{name}:latest"
            cache = work / f"cache-{name}"
            state = work / f"state-{name}"
            key = work / "signing.key"
            env = os.environ.copy()
            env.update({
                "LINGOPACK_CACHE_DIR": str(cache),
                "LINGOPACK_STATE_DIR": str(state),
                "LINGOPACK_SIGNING_KEY_FILE": str(key),
                "LINGOPACK_BACKEND": "docker",
                "LINGOPACK_IMAGE_PULL": "missing",
            })
            subprocess.run(["docker", "rmi", "-f", tag], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            started = time_monotonic()
            try:
                proc = subprocess.run(
                    [binary, "build", str(project), "--backend", "docker", "--format", "docker-daemon",
                     "--docker-tag", tag, "--no-sign", "--json", "--progress", "none", "--timeout", "900"],
                    cwd=str(work), env=env, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=args.timeout,
                )
                timed_out = False
            except subprocess.TimeoutExpired as error:
                timed_out = True
                proc = type("Timeout", (), {"returncode": None, "stdout": error.stdout or "", "stderr": error.stderr or ""})()
            elapsed_ms = int((time_monotonic() - started) * 1000)
            data = {}
            if not timed_out:
                try:
                    data = json.loads(proc.stdout or "{}")
                except Exception:
                    data = {}
            build_ok = (not timed_out) and proc.returncode == 0 and data.get("success") is True
            runtime_ok = None
            runtime_output = ""
            runtime_exit = None
            if build_ok and expected is not None:
                try:
                    run_proc = subprocess.run(
                        ["docker", "run", "--rm", "--network", "none", tag],
                        text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=90,
                    )
                    runtime_exit = run_proc.returncode
                    runtime_output = tail(run_proc.stdout, 300)
                    runtime_ok = run_proc.returncode == 0 and expected in (run_proc.stdout or "")
                except Exception as error:
                    runtime_output = str(error)
                    runtime_ok = False
            ok = build_ok and (runtime_ok is not False)
            image = (data.get("export") or {}).get("image") or {}
            check = {
                "fixture": name,
                "image": image.get("base_image"),
                "image_ref": tag,
                "build_ok": build_ok,
                "runtime_ok": runtime_ok,
                "runtime_expected": expected,
                "runtime_output": runtime_output,
                "runtime_exit": runtime_exit,
                "timed_out": timed_out,
                "exit_code": proc.returncode,
                "wall_ms": elapsed_ms,
                "error": None if ok else tail(proc.stderr or proc.stdout, 500),
            }
            checks.append(check)
            print(("PASS " if ok else "FAIL ") + f"{name} ({image.get('base_image')}): build={build_ok} runtime={runtime_ok} {elapsed_ms} ms", flush=True)
            subprocess.run(["docker", "rmi", "-f", tag], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    finally:
        shutil.rmtree(work, ignore_errors=True)
    passed = sum(1 for check in checks if check["build_ok"] and check["runtime_ok"] is not False)
    report = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "binary": Path(binary).name,
        "passed": passed,
        "total": len(checks),
        "checks": checks,
    }
    Path(args.output).parent.mkdir(parents=True, exist_ok=True)
    Path(args.output).write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(f"{passed}/{len(checks)} Docker language checks passed; evidence: {args.output}")
    return 0 if checks and passed == len(checks) else 1


def time_monotonic():
    import time
    return time.monotonic()


if __name__ == "__main__":
    sys.exit(main())
