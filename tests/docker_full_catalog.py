#!/usr/bin/env python3
"""Full-catalog Docker harness for the 97 tests/fixtures projects.

The manifest (tests/docker_fixture_manifest.json) is the source of truth for
provider/language, default image, optional override image, expected check,
network requirement, docker_mode (default/override/custom/unsupported), and the
reason for that classification.

For every attempted fixture this script:
  1. runs 'lingopack build --backend docker --format directory --output ...'
     (directory export keeps metadata, signatures, verify, and smoke possible),
  2. runs 'lingopack verify <out> --json', and
  3. runs the manifest's expected check: Docker runtime smoke from the
     deployment contract when smoke_mode=docker, or tests/run_e2e.py's smoke()
     helper on the artifact tree when smoke_mode=artifact.

A fixture is passed only when build_ok, verify_ok, and smoke_ok are all True.
Skipped (custom/unsupported without an override) and unprobed smokes are never
counted as passing.  Custom images are supplied with --image-override NAME=IMAGE.
"""

import argparse
import importlib.util
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_BIN = ROOT / "target" / "release" / "lingopack"
DEFAULT_MANIFEST = ROOT / "tests" / "docker_fixture_manifest.json"
DEFAULT_REPORT = ROOT / "reports" / "docker-full-catalog-evidence.json"

REQUIRED_MANIFEST_KEYS = (
    "fixture", "path", "provider", "language", "default_image",
    "docker_mode", "reason", "expected_check", "smoke_mode", "network_required",
)
VALID_MODES = {"default", "override", "custom", "unsupported"}
VALID_SMOKE_MODES = {"docker", "artifact"}


def iso_now():
    return datetime.now(timezone.utc).isoformat()


def truncate(text, limit=2500):
    text = text or ""
    return text if len(text) <= limit else text[:limit] + "...[truncated]"


def require(condition, message):
    if not condition:
        raise SystemExit("manifest error: " + message)


def load_manifest(path):
    path = Path(path)
    if not path.is_file():
        raise SystemExit("manifest not found: %s" % path)
    data = json.loads(path.read_text(encoding="utf-8"))
    entries = data.get("fixtures")
    require(isinstance(entries, list) and entries, "fixtures must be a non-empty list")
    names = []
    for entry in entries:
        for key in REQUIRED_MANIFEST_KEYS:
            require(key in entry, "%s is missing %r" % (entry.get("fixture", "<unknown>"), key))
        name = entry["fixture"]
        require(name not in names, "duplicate fixture %r" % name)
        names.append(name)
        require(entry["docker_mode"] in VALID_MODES, "%s has invalid docker_mode %r" % (name, entry["docker_mode"]))
        require(entry["smoke_mode"] in VALID_SMOKE_MODES, "%s has invalid smoke_mode %r" % (name, entry["smoke_mode"]))
        require((ROOT / entry["path"]).is_dir(), "%s path does not exist: %s" % (name, entry["path"]))
        require(entry["docker_mode"] != "override" or entry.get("override_image"), "%s is mode=override without override_image" % name)
        if entry["smoke_mode"] == "docker":
            require(isinstance(entry.get("expected_stdout"), str) and entry["expected_stdout"],
                    "%s has smoke_mode=docker without expected_stdout" % name)
    return data


def load_run_e2e_smoke():
    """Load tests/run_e2e.py's smoke() without invoking its main()."""
    path = ROOT / "tests" / "run_e2e.py"
    spec = importlib.util.spec_from_file_location("lingopack_run_e2e_smoke", str(path))
    if spec is None or spec.loader is None:
        raise SystemExit("could not load %s" % path)
    module = importlib.util.module_from_spec(spec)
    saved_argv = sys.argv
    sys.argv = ["docker_full_catalog_import"]
    try:
        spec.loader.exec_module(module)
    finally:
        sys.argv = saved_argv
    return module


def parse_assignments(values):
    parsed = {}
    for value in values or []:
        if "=" not in value:
            raise SystemExit("--image-override expects NAME=IMAGE, got %r" % value)
        name, image = value.split("=", 1)
        name = name.strip()
        image = image.strip()
        if not name or not image:
            raise SystemExit("--image-override expects NAME=IMAGE, got %r" % value)
        parsed[name] = image
    return parsed


def select_fixtures(entries, spec):
    if not spec:
        return list(entries)
    wanted = [part.strip() for part in spec.split(",") if part.strip()]
    if not wanted or wanted == ["all"]:
        return list(entries)
    by_name = {entry["fixture"]: entry for entry in entries}
    missing = [name for name in wanted if name not in by_name]
    if missing:
        raise SystemExit("unknown --fixtures entries: %s (valid: %s)" % (", ".join(missing), ", ".join(sorted(by_name))))
    return [by_name[name] for name in wanted]


def selected_image(entry, cli_overrides):
    """Return (image, image_source, skip_reason)."""
    name = entry["fixture"]
    mode = entry["docker_mode"]
    if name in cli_overrides:
        return cli_overrides[name], "cli-override", None
    if mode == "default":
        return entry["default_image"], "default", None
    if mode == "override":
        image = entry.get("override_image")
        if not image:
            return None, None, "docker_mode=override but no override_image (pass --image-override %s=IMAGE)" % name
        return image, "manifest-override", None
    if mode == "custom":
        return None, None, "custom image required: " + entry["reason"]
    if mode == "unsupported":
        return None, None, "unsupported: " + entry["reason"]
    return None, None, "unknown docker_mode: " + str(mode)


def build_env(work, name):
    env = os.environ.copy()
    for key in ("LINGOPACK_CONTAINER_IMAGE", "LINGOPACK_TEST_BACKEND", "LINGOPACK_BACKEND"):
        env.pop(key, None)
    env.update({
        "LINGOPACK_BACKEND": "docker",
        "LINGOPACK_CACHE_DIR": str(work / "cache" / name),
        "LINGOPACK_STATE_DIR": str(work / "state"),
        "LINGOPACK_SIGNING_KEY_FILE": str(work / "signing.key"),
        "LINGOPACK_IMAGE_PULL": "missing",
    })
    if Path("/tmp").is_dir():
        env["TMPDIR"] = "/tmp"
    return env


def run_build(binary, fixture_dir, out_dir, image, image_source, env, timeout):
    cmd = [
        str(binary), "build", str(fixture_dir),
        "--backend", "docker",
        "--format", "directory",
        "--output", str(out_dir),
        "--json", "--progress", "none",
        "--timeout", str(timeout),
    ]
    if image_source != "default" and image:
        cmd.extend(["--image", image])
    started = time.monotonic()
    try:
        proc = subprocess.run(cmd, env=env, cwd=str(out_dir.parent), text=True,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                              timeout=timeout + 60)
        elapsed_ms = round((time.monotonic() - started) * 1000)
    except subprocess.TimeoutExpired as exc:
        return None, False, round((time.monotonic() - started) * 1000), "build command timed out after %ss" % (timeout + 60), (exc.stderr or "")[-800:]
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
    return data, ok, elapsed_ms, error, proc.stderr[-800:]


def run_verify(binary, out_dir, env, timeout=120):
    try:
        proc = subprocess.run([str(binary), "verify", str(out_dir), "--json"], env=env,
                              text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=timeout)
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
    evidence = {
        "exit_code": proc.returncode,
        "signature_verified": verification.get("signature_verified"),
        "checksums_verified": verification.get("checksums_verified"),
        "provenance_verified": verification.get("provenance_verified"),
        "artifact_digest": verification.get("artifact_digest"),
        "files_checked": verification.get("files_checked"),
    }
    if not ok:
        evidence["error"] = truncate((proc.stderr or proc.stdout or "")[-800:], 800)
    return ok, evidence


def read_contract(out_dir):
    path = out_dir / "metadata" / "deployment-contract.json"
    if not path.is_file():
        return None
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return None


def run_docker_smoke(image, artifact_dir, contract, expected, timeout, writable=False):
    """Run the contract runtime command in a fresh, offline, read-only container."""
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
        "--tmpfs", "/tmp:rw,exec", "-v", str(artifact_dir) + (":/app:rw" if writable else ":/app:ro"),
        "-w", container_wd, "-e", "HOME=/tmp", "-e", "TMPDIR=/tmp",
    ]
    for requirement in runtime.get("required_env") or []:
        if requirement.get("name") and requirement.get("default") is not None:
            args.extend(["-e", "%s=%s" % (requirement["name"], requirement["default"])])
    args.extend([image])
    args.extend(command)
    try:
        proc = subprocess.run(args, text=True, stdout=subprocess.PIPE,
                              stderr=subprocess.STDOUT, timeout=timeout)
    except subprocess.TimeoutExpired:
        return False, "docker smoke timed out after %ss" % timeout
    except Exception as exc:
        return False, "docker smoke could not run: %s" % exc
    output = proc.stdout or ""
    ok = proc.returncode == 0 and expected in output
    return ok, truncate(output.strip() or "exit=%s" % proc.returncode, 1200)


def run_artifact_smoke(e2e, name, artifact_dir, primary, env, timeout):
    if e2e is None or not hasattr(e2e, "smoke"):
        return None, "run_e2e.smoke is unavailable"
    try:
        result, evidence = e2e.smoke(name, artifact_dir, primary, env)
    except Exception as exc:
        return False, "artifact smoke error: %s" % exc
    if result is None:
        return None, "run_e2e.smoke has no check for %s: %s" % (name, evidence)
    return bool(result), truncate(str(evidence), 1200)


def try_smoke(entry, out_dir, build_data, image, env, e2e, smoke_timeout):
    """Return (smoke_ok, method, evidence, skipped_reason)."""
    artifact = out_dir / "artifact"
    primary = ((build_data.get("export") or {}).get("primary_artifact") or {}).get("path")
    mode = entry["smoke_mode"]
    contract = read_contract(out_dir)
    if mode == "docker":
        if contract is None:
            return None, "docker", "deployment-contract.json missing", "no deployment contract"
        ok, evidence = run_docker_smoke(
            image,
            artifact,
            contract,
            entry["expected_stdout"],
            smoke_timeout,
            writable=bool(entry.get("smoke_writable")),
        )
        if ok is None:
            # Non-portable runtime: fall back to the run_e2e artifact smoke.
            a_ok, a_evidence = run_artifact_smoke(e2e, entry["fixture"], artifact, primary, env, smoke_timeout)
            if a_ok is None:
                return None, "artifact", a_evidence, "docker runtime unavailable (%s); artifact smoke unavailable (%s)" % (evidence, a_evidence)
            return a_ok, "artifact", a_evidence, "docker runtime unavailable (%s); used artifact smoke" % evidence
        return ok, "docker", evidence, None
    a_ok, a_evidence = run_artifact_smoke(e2e, entry["fixture"], artifact, primary, env, smoke_timeout)
    if a_ok is None:
        return None, "artifact", a_evidence, a_evidence
    return a_ok, "artifact", a_evidence, None


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--manifest", default=str(DEFAULT_MANIFEST), help="fixture manifest JSON (default: %(default)s)")
    parser.add_argument("--fixtures", default="", help="comma-separated fixture names (default: all manifest entries)")
    parser.add_argument("--image-override", action="append", default=[], metavar="NAME=IMAGE",
                        help="override the image for one fixture; repeatable (also allows custom-mode attempts)")
    parser.add_argument("--output", default=str(DEFAULT_REPORT), help="report JSON path (default: %(default)s)")
    parser.add_argument("--timeout", type=int, default=600, help="per-fixture CLI build timeout in seconds (default: 600)")
    parser.add_argument("--smoke-timeout", type=int, default=120, help="per-smoke timeout in seconds (default: 120)")
    parser.add_argument("--binary", default=str(DEFAULT_BIN), help="lingopack binary (default: target/release/lingopack)")
    parser.add_argument("--keep-work-dir", action="store_true", help="keep temporary cache/output directory")
    args = parser.parse_args(argv)

    binary = Path(args.binary).resolve()
    if not binary.is_file():
        raise SystemExit("lingopack binary not found: %s (build target/release/lingopack first)" % binary)
    manifest = load_manifest(args.manifest)
    entries = select_fixtures(manifest["fixtures"], args.fixtures)
    overrides = parse_assignments(args.image_override)
    unknown_overrides = [name for name in overrides if name not in {e["fixture"] for e in manifest["fixtures"]}]
    if unknown_overrides:
        raise SystemExit("--image-override names not in manifest: %s" % ", ".join(unknown_overrides))

    e2e = load_run_e2e_smoke()
    short_tmp = "/tmp" if Path("/tmp").is_dir() else None
    work = Path(tempfile.mkdtemp(prefix="lingopack-docker-catalog-", dir=short_tmp))
    results = []
    failed = 0
    skipped = 0
    attempted = 0
    started_all = time.monotonic()

    try:
        for index, entry in enumerate(entries, 1):
            name = entry["fixture"]
            image, image_source, skip_reason = selected_image(entry, overrides)
            result = {
                "fixture": name,
                "provider": entry["provider"],
                "providers": entry.get("providers", [entry["provider"]]),
                "language": entry["language"],
                "default_image": entry["default_image"],
                "image": image,
                "image_source": image_source,
                "override_image": entry.get("override_image"),
                "docker_mode": entry["docker_mode"],
                "reason": entry["reason"],
                "expected_check": entry["expected_check"],
                "smoke_mode": entry["smoke_mode"],
                "network_required": bool(entry.get("network_required")),
                "attempted": False,
                "skipped": False,
                "skip_reason": None,
                "build_ok": None,
                "verify_ok": None,
                "smoke_ok": None,
                "smoke_method": None,
                "smoke_evidence": None,
                "smoke_skipped_reason": None,
                "passed": False,
                "error": None,
                "verify": None,
                "wall_ms": None,
                "build_id": None,
                "artifact_digest": None,
            }
            if image is None:
                result.update({"skipped": True, "skip_reason": skip_reason})
                skipped += 1
                results.append(result)
                print("SKIP %s mode=%s: %s" % (name, entry["docker_mode"], skip_reason), flush=True)
                continue

            attempted += 1
            result["attempted"] = True
            out_dir = work / "out" / name
            out_dir.parent.mkdir(parents=True, exist_ok=True)
            env = build_env(work, name)
            t0 = time.monotonic()
            build_data, build_ok, wall_ms, error, stderr_tail = run_build(
                binary, ROOT / entry["path"], out_dir, image, image_source, env, args.timeout)
            result.update({"build_ok": build_ok, "wall_ms": wall_ms, "error": error})
            if build_data:
                result["build_id"] = build_data.get("build_id")
                result["artifact_digest"] = build_data.get("artifact_digest")
            if not build_ok:
                if stderr_tail and error and stderr_tail.strip() not in str(error):
                    result["error"] = truncate(str(error) + "\n" + stderr_tail, 2500)
                result["smoke_skipped_reason"] = "build failed"
                failed += 1
                results.append(result)
                print("FAIL %s build=True/false false (%s)" % (name, (str(error) or "")[:180].replace("\n", " ")), flush=True)
                continue

            verify_ok, verify_evidence = run_verify(binary, out_dir, env)
            result["verify_ok"] = verify_ok
            result["verify"] = verify_evidence

            smoke_ok, smoke_method, smoke_evidence, smoke_skip = try_smoke(
                entry, out_dir, build_data, image, env, e2e, args.smoke_timeout)
            result["smoke_ok"] = smoke_ok
            result["smoke_method"] = smoke_method
            result["smoke_evidence"] = smoke_evidence
            result["smoke_skipped_reason"] = smoke_skip
            passed = bool(build_ok and verify_ok and smoke_ok is True)
            result["passed"] = passed
            if passed:
                print("PASS %s mode=%s image=%s smoke=%s (%sms)" % (name, entry["docker_mode"], image, smoke_method, wall_ms), flush=True)
            else:
                failed += 1
                print("FAIL %s mode=%s build=%s verify=%s smoke=%s (%s)" % (
                    name, entry["docker_mode"], build_ok, verify_ok, smoke_ok,
                    (str(smoke_evidence) or str(error) or "")[:180].replace("\n", " ")), flush=True)
            results.append(result)
    finally:
        if not args.keep_work_dir:
            shutil.rmtree(work, ignore_errors=True)
        else:
            print("work directory kept at %s" % work)

    counts = Counter(r["docker_mode"] for r in results)
    by_mode = {m: sum(1 for r in results if r["docker_mode"] == m and r["passed"]) for m in sorted(VALID_MODES)}
    report = {
        "generated_at": iso_now(),
        "binary": str(binary).replace(str(ROOT), "$REPO"),
        "manifest": str(Path(args.manifest).resolve()).replace(str(ROOT), "$REPO"),
        "total": len(results),
        "attempted": attempted,
        "passed": sum(1 for r in results if r["passed"]),
        "failed": failed,
        "skipped": skipped,
        "by_docker_mode": dict(counts),
        "passed_by_docker_mode": by_mode,
        "duration_ms": round((time.monotonic() - started_all) * 1000),
        "notes": [
            "passed requires build_ok is True AND verify_ok is True AND smoke_ok is True.",
            "Skipped entries (custom/unsupported without --image-override) are not failures and are never counted as passed.",
            "smoke_ok=None or missing is never treated as success.",
            "docker_mode is manifest metadata; docker_image_export=false marks fixtures whose runtime command is empty so Docker image export (oci.rs) is rejected, even though directory build/artifact smoke can run.",
        ],
        "results": results,
    }
    out_path = Path(args.output)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print("SUMMARY total=%d attempted=%d passed=%d failed=%d skipped=%d -> %s" % (
        len(results), attempted, report["passed"], failed, skipped, out_path))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
