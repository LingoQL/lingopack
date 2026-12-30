#!/usr/bin/env python3
"""Verify real source-edit incremental cache restoration across LingoPack languages.

For each fixture: cold build with a fresh cache, warm rebuild (full stage cache
hits), then append a newline to a source file and rebuild on the same cache.
The edited build must succeed, verify, emit an incremental_cache_hit event, and
still run the build stage (the incremental cache never substitutes for a stage
hit). This exercises the same L1/L2/builder cache machinery used by every
provider rather than a Next.js-only path.
"""
from __future__ import annotations

import argparse
import json
import os
import pathlib
import platform
import shutil
import subprocess
import tempfile
from datetime import datetime, timezone

ROOT = pathlib.Path(__file__).resolve().parents[1]
DEFAULT_FIXTURES = [
    "nim-cli",
    "dlang-cli",
    "fortran-cli",
    "pascal-cli",
    "clojure-cli",
    "racket-cli",
    "gleam-cli",
    "python-cli",
    "go-cli",
    "rust-cli",
    "java-cli",
    "kotlin-cli",
    "groovy-cli",
    "dotnet-cli",
    "crystal-cli",
    "zig-cli",
    "deno-cli",
]
SOURCE_SUFFIXES = {
    ".nim",
    ".d",
    ".f90",
    ".f",
    ".pas",
    ".clj",
    ".rkt",
    ".gleam",
    ".py",
    ".go",
    ".rs",
    ".ts",
    ".tsx",
    ".js",
    ".java",
    ".kt",
    ".groovy",
    ".cs",
    ".cr",
    ".zig",
    ".dart",
}


def parse_events(stderr: str) -> list[dict]:
    events = []
    for line in stderr.splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            value = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(value, dict) and "event" in value:
            events.append(value)
    return events


def pick_source(project: pathlib.Path) -> pathlib.Path:
    candidates = sorted(
        path
        for path in project.rglob("*")
        if path.is_file()
        and ".lingopack" not in path.parts
        and path.suffix in SOURCE_SUFFIXES
    )
    if not candidates:
        raise RuntimeError(f"no source file in {project}")
    return candidates[0]


def run_build(
    binary: pathlib.Path, project: pathlib.Path, out: pathlib.Path, env: dict[str, str]
) -> tuple[bool, dict, list[dict], str]:
    proc = subprocess.run(
        [
            str(binary),
            "build",
            str(project),
            "--output",
            str(out),
            "--json",
            "--progress",
            "none",
            "--verbose",
        ],
        capture_output=True,
        text=True,
        env=env,
        timeout=420,
    )
    data = {}
    try:
        data = json.loads(proc.stdout)
    except Exception:
        pass
    events = parse_events(proc.stderr)
    ok = proc.returncode == 0 and bool(data.get("success"))
    return ok, data, events, proc.stderr[-2000:]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", default=str(ROOT / "target" / "release" / "lingopack"))
    parser.add_argument(
        "--output", default=str(ROOT / "reports" / "all-language-incremental-evidence.json")
    )
    parser.add_argument(
        "--fixtures",
        default="",
        help="comma-separated fixture names (default: representative 19-language set)",
    )
    args = parser.parse_args()
    binary = pathlib.Path(args.binary).resolve()
    if not binary.exists():
        raise SystemExit(f"lingopack binary not found: {binary}")
    fixtures = (
        [name.strip() for name in args.fixtures.split(",") if name.strip()]
        if args.fixtures
        else DEFAULT_FIXTURES
    )
    backend = os.environ.get(
        "LINGOPACK_TEST_BACKEND",
        "sandbox-exec"
        if platform.system() == "Darwin"
        else ("bubblewrap" if platform.system() == "Linux" else "docker"),
    )
    results = []
    for fixture in fixtures:
        source = ROOT / "tests" / "fixtures" / fixture
        with tempfile.TemporaryDirectory(prefix="lingopack-inc-") as temp:
            work = pathlib.Path(temp)
            project = work / "project"
            shutil.copytree(source, project)
            cache = work / "cache"
            state = work / "state"
            cache.mkdir()
            state.mkdir()
            env = os.environ.copy()
            env.update(
                {
                    "LINGOPACK_BACKEND": backend,
                    "LINGOPACK_CACHE_DIR": str(cache),
                    "LINGOPACK_STATE_DIR": str(state),
                    "LINGOPACK_SIGNING_KEY_FILE": str(state / "signing.key"),
                }
            )
            cold_ok, cold_data, cold_events, cold_tail = run_build(
                binary, project, work / "out-cold", env
            )
            warm_ok, warm_data, warm_events, warm_tail = run_build(
                binary, project, work / "out-warm", env
            )
            edited = pick_source(project)
            with edited.open("a", encoding="utf-8") as handle:
                handle.write("\n")
            edit_ok, edit_data, edit_events, edit_tail = run_build(
                binary, project, work / "out-edit", env
            )
            verify_ok = False
            if edit_ok:
                verify = subprocess.run(
                    [str(binary), "verify", str(work / "out-edit"), "--json"],
                    capture_output=True,
                    text=True,
                    env=env,
                    timeout=120,
                )
                verify_ok = verify.returncode == 0
            warm_cache_hits = [
                e for e in warm_events if e.get("event") == "cache_hit"
            ]
            incremental_hits = [
                e for e in edit_events if e.get("event") == "incremental_cache_hit"
            ]
            build_stage_ran = any(
                stage.get("id") == "build" and stage.get("cache") == "miss"
                for stage in edit_data.get("stage_results", [])
            )
            passed = bool(
                cold_ok
                and warm_ok
                and edit_ok
                and verify_ok
                and incremental_hits
                and build_stage_ran
            )
            results.append(
                {
                    "fixture": fixture,
                    "edited_source": str(edited.relative_to(project)),
                    "cold_ok": cold_ok,
                    "warm_ok": warm_ok,
                    "edit_ok": edit_ok,
                    "verify_ok": verify_ok,
                    "warm_cache_hit_events": len(warm_cache_hits),
                    "incremental_hit_events": len(incremental_hits),
                    "incremental_evidence": incremental_hits,
                    "build_stage_ran_after_edit": build_stage_ran,
                    "passed": passed,
                    "errors": {
                        "cold": cold_tail if not cold_ok else "",
                        "warm": warm_tail if not warm_ok else "",
                        "edit": edit_tail if not edit_ok else "",
                    },
                }
            )
            print(
                ("PASS " if passed else "FAIL ")
                + fixture
                + " warm_hits=%d incremental_hits=%d"
                % (len(warm_cache_hits), len(incremental_hits)),
                flush=True,
            )
    passed_count = sum(1 for result in results if result["passed"])
    report = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "binary": str(binary),
        "backend": backend,
        "total": len(results),
        "passed": passed_count,
        "failed": len(results) - passed_count,
        "results": results,
    }
    output = pathlib.Path(args.output)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(
        "SUMMARY passed=%d/%d failed=%d -> %s"
        % (passed_count, len(results), len(results) - passed_count, output)
    )
    return 1 if passed_count != len(results) else 0


if __name__ == "__main__":
    raise SystemExit(main())
