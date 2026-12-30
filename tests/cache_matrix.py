#!/usr/bin/env python3
"""Audit stage, incremental, and shared-package cache declarations for every fixture.

This is a planning-level contract check: it invokes `lingopack plan --json` for
each fixture in tests/docker_fixture_manifest.json and records what each
provider declares. The executor applies those declarations uniformly, so an
incremental compiler cache declared by a provider is automatically written to
L1, filesystem L2, HTTP/object-store L2, and builder-layer prewarm, and restored
only on a full stage-cache miss.
"""
from __future__ import annotations

import argparse
import json
import subprocess
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", default=str(ROOT / "target" / "release" / "lingopack"))
    parser.add_argument(
        "--manifest", default=str(ROOT / "tests" / "docker_fixture_manifest.json")
    )
    parser.add_argument(
        "--output", default=str(ROOT / "reports" / "all-language-cache-evidence.json")
    )
    args = parser.parse_args()

    binary = Path(args.binary)
    if not binary.exists():
        raise SystemExit(f"lingopack binary not found: {binary}")
    manifest = json.loads(Path(args.manifest).read_text(encoding="utf-8"))
    entries = manifest["fixtures"]

    results = []
    failures = []
    for entry in entries:
        name = entry["fixture"]
        source = ROOT / "tests" / "fixtures" / name
        proc = subprocess.run(
            [
                str(binary),
                "plan",
                str(source),
                "--json",
                "--security-profile",
                "networked",
            ],
            capture_output=True,
            text=True,
        )
        if proc.returncode != 0:
            failures.append(
                {
                    "fixture": name,
                    "exit_code": proc.returncode,
                    "stderr": proc.stderr.strip()[-2000:],
                }
            )
            continue
        try:
            plan = json.loads(proc.stdout)
        except json.JSONDecodeError as error:
            failures.append(
                {"fixture": name, "exit_code": proc.returncode, "stderr": str(error)}
            )
            continue
        stages = []
        for stage in plan.get("stages", []):
            cache = stage.get("cache", {}) or {}
            stages.append(
                {
                    "id": stage.get("id"),
                    "kind": stage.get("kind"),
                    "cache_enabled": cache.get("enabled", True),
                    "cache_paths": cache.get("paths", []) or [],
                    "incremental_paths": cache.get("incremental_paths", []) or [],
                    "package_store": cache.get("package_store", {}) or {},
                    "inputs": stage.get("inputs", []) or [],
                }
            )
        results.append(
            {
                "fixture": name,
                "providers": [p.get("id") for p in plan.get("providers", [])],
                "languages": [
                    d.get("language")
                    for d in plan.get("detections", [])
                    if d.get("language")
                ],
                "stages": stages,
            }
        )

    fixtures_with_incremental = sorted(
        r["fixture"]
        for r in results
        if any(s["incremental_paths"] for s in r["stages"])
    )
    fixtures_with_package_store = sorted(
        r["fixture"]
        for r in results
        if any(s["package_store"] for s in r["stages"])
    )
    fixtures_with_cacheable_stage = sorted(
        r["fixture"]
        for r in results
        if any(s["cache_enabled"] for s in r["stages"])
    )
    scopes = sorted(
        {
            scope
            for r in results
            for s in r["stages"]
            for scope in s["package_store"]
        }
    )
    report = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "binary": str(binary),
        "manifest": str(Path(args.manifest)),
        "total": len(entries),
        "planned": len(results),
        "failed": len(failures),
        "fixtures_with_incremental_paths": len(fixtures_with_incremental),
        "fixtures_with_package_store": len(fixtures_with_package_store),
        "fixtures_with_cacheable_stage": len(fixtures_with_cacheable_stage),
        "package_store_scopes": scopes,
        "failures": failures,
        "results": results,
    }
    output = Path(args.output)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(
        "SUMMARY planned=%d/%d failed=%d incremental=%d package_store=%d cacheable=%d -> %s"
        % (
            len(results),
            len(entries),
            len(failures),
            len(fixtures_with_incremental),
            len(fixtures_with_package_store),
            len(fixtures_with_cacheable_stage),
            output,
        )
    )
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
