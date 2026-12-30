#!/usr/bin/env python3
"""Run the adversarial archive and cache extraction test suites.

No public CLI command exposes raw archive extraction, so this harness runs the
in-crate adversarial/property tests and the standalone fuzz driver instead of
shelling out to a build. It is dependency-free and safe to run in CI.
"""
from __future__ import annotations

import argparse
import json
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def run(label: str, command: list[str], timeout: int = 1800) -> dict:
    started = time.monotonic()
    proc = subprocess.run(
        command,
        cwd=ROOT,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        timeout=timeout,
    )
    elapsed = round(time.monotonic() - started, 2)
    ok = proc.returncode == 0
    print(f"[{'PASS' if ok else 'FAIL'}] {label} ({elapsed}s)")
    if not ok:
        print(proc.stdout[-8000:])
    return {
        "label": label,
        "command": command,
        "ok": ok,
        "seconds": elapsed,
        "output_tail": proc.stdout[-2000:],
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--fuzz-cases", type=int, default=512)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--skip-fuzz", action="store_true")
    parser.add_argument("--artifacts", action="store_true",
                        help="also run lingopack-artifacts tests (they consume extracted archives)")
    parser.add_argument("--json", action="store_true", help="print a JSON summary")
    args = parser.parse_args()

    checks = [
        (
            "lingopack-security archive adversarial/property tests",
            ["cargo", "test", "-p", "lingopack-security", "--lib", "archive::tests"],
        ),
        (
            "lingopack-cache manifest/restore adversarial tests",
            ["cargo", "test", "-p", "lingopack-cache", "--lib", "tests::"],
        ),
    ]
    if args.artifacts:
        checks.append(
            (
                "lingopack-artifacts extraction agreement tests",
                ["cargo", "test", "-p", "lingopack-artifacts"],
            )
        )
    if not args.skip_fuzz:
        checks.append(
            (
                f"archive fuzz driver ({args.fuzz_cases} cases, seed {args.seed})",
                [
                    "cargo",
                    "run",
                    "--release",
                    "--manifest-path",
                    "fuzz/Cargo.toml",
                    "--",
                    "--cases",
                    str(args.fuzz_cases),
                    "--seed",
                    str(args.seed),
                ],
            )
        )

    results = []
    for label, command in checks:
        try:
            results.append(run(label, command))
        except (subprocess.TimeoutExpired, OSError) as error:
            print(f"[FAIL] {label}: {error}")
            results.append({"label": label, "ok": False, "error": str(error)})
    ok = all(item.get("ok") for item in results)
    if args.json:
        print(json.dumps({"ok": ok, "checks": results}, indent=2))
    else:
        print(f"{'ALL CHECKS PASSED' if ok else 'CHECKS FAILED'}: {len(results)} command(s)")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
