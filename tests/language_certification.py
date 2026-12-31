#!/usr/bin/env python3
"""Tier-1 Certified Language runner: full end-to-end Docker build certification.

Reads certification/tier1.json and, for every Tier-1 fixture, runs a real
`lingopack build --backend docker` exporting BOTH the signed directory artifact
and the docker-daemon image, then:

  1. `lingopack verify` on the directory artifact (signature, checksums,
     provenance, digest match),
  2. the deployment-contract runtime smoke in the exported image (offline,
     read-only, --network none) or the run_e2e artifact smoke,
  3. a warm rebuild against the same cache (must report a cache hit and a
     stable artifact digest), and
  4. `lingopack verify-reproducibility` (fresh-cache rebuild must produce the
     identical payload digest). This is gating where the language entry sets
     reproducibility=required and recorded as an observation where it is
     reproducibility=observed.

CI runs it in shards (`--shard I/N`) and merges the shard reports in a gate
job (`--merge reports/language-certification-shard-*.json`). A merged report
is complete only when every Tier-1 fixture was covered exactly once, every
check passed, and the platform is one of the certified platforms.
"""
import argparse
import glob
import importlib.util
import json
import os
import platform as platform_module
import shutil
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_BINARY = ROOT / "target" / "release" / "lingopack"
DEFAULT_CONFIG = ROOT / "certification" / "tier1.json"
DEFAULT_MANIFEST = ROOT / "tests" / "docker_fixture_manifest.json"
DEFAULT_OUTPUT = ROOT / "reports" / "language-certification.json"
DEFAULT_MARKDOWN = ROOT / "reports" / "language-certification.md"


def iso_now():
    return datetime.now(timezone.utc).isoformat()


def tail(text, limit=1200):
    text = (text or "").strip()
    return text if len(text) <= limit else "..." + text[-limit:]


def rel(path):
    """Display path relative to the repo (never an absolute machine path)."""
    try:
        return str(Path(path).resolve().relative_to(ROOT))
    except ValueError:
        return Path(path).name


def load_module(name, path):
    spec = importlib.util.spec_from_file_location(name, str(path))
    if spec is None or spec.loader is None:
        raise SystemExit("could not load %s" % path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def docker_platform():
    """Return the linux/<arch> platform of the Docker daemon (certified target)."""
    try:
        proc = subprocess.run(
            ["docker", "info", "--format", "{{.OSType}}/{{.Architecture}}"],
            capture_output=True, text=True, timeout=60,
        )
        value = (proc.stdout or "").strip()
        if "/" in value:
            os_name, arch = value.split("/", 1)
            arch = {"aarch64": "arm64", "x86_64": "amd64", "armv7l": "arm"}.get(arch, arch)
            return "%s/%s" % (os_name, arch)
    except Exception:
        pass
    machine = platform_module.machine()
    machine = {"aarch64": "arm64", "x86_64": "amd64"}.get(machine, machine)
    return "linux/%s" % machine


def load_config(path):
    config = json.loads(Path(path).read_text(encoding="utf-8"))
    if config.get("backend") != "docker":
        raise SystemExit("certification config backend must be docker")
    if not isinstance(config.get("languages"), list) or not config["languages"]:
        raise SystemExit("certification config has no languages")
    return config


def config_records(config):
    """Flatten config into ordered (language_entry, fixture) records, validating names."""
    records = []
    seen = set()
    for entry in config["languages"]:
        for fixture in entry.get("fixtures", []):
            if fixture in seen:
                raise SystemExit("duplicate Tier-1 fixture in config: %s" % fixture)
            seen.add(fixture)
            records.append((entry, fixture))
    return records


def load_manifest(path):
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    return {entry["fixture"]: entry for entry in data["fixtures"]}


def certified_image(lang_entry, fixture, manifest_entry):
    override = (lang_entry.get("fixture_images") or {}).get(fixture)
    if override:
        return override
    if manifest_entry.get("docker_mode") == "override" and manifest_entry.get("override_image"):
        return manifest_entry["override_image"]
    return manifest_entry["default_image"]


def parse_shard(spec):
    try:
        index, count = spec.split("/", 1)
        index, count = int(index), int(count)
    except Exception:
        raise SystemExit("--shard expects INDEX/COUNT, e.g. 0/8")
    if count < 1 or index < 0 or index >= count:
        raise SystemExit("--shard index must satisfy 0 <= INDEX < COUNT")
    return index, count


def select_records(records, fixtures_spec, shard_spec):
    selected = list(records)
    if fixtures_spec:
        wanted = [item.strip() for item in fixtures_spec.split(",") if item.strip()]
        known = {fixture for _, fixture in records}
        missing = [name for name in wanted if name not in known]
        if missing:
            raise SystemExit("unknown Tier-1 --fixtures entries: %s (valid: %s)" % (", ".join(missing), ", ".join(sorted(known))))
        selected = [(entry, fixture) for entry, fixture in records if fixture in wanted]
    shard_info = None
    if shard_spec:
        index, count = parse_shard(shard_spec)
        selected = [record for position, record in enumerate(selected) if position % count == index]
        shard_info = {"index": index, "count": count}
    return selected, shard_info


def run_command(cmd, env, cwd, timeout):
    started = time.monotonic()
    try:
        proc = subprocess.run(
            cmd, env=env, cwd=str(cwd), text=True,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=timeout,
        )
        return {
            "returncode": proc.returncode,
            "stdout": proc.stdout or "",
            "stderr": proc.stderr or "",
            "timed_out": False,
            "wall_ms": round((time.monotonic() - started) * 1000),
        }
    except subprocess.TimeoutExpired as error:
        return {
            "returncode": None,
            "stdout": error.stdout or "",
            "stderr": error.stderr or "",
            "timed_out": True,
            "wall_ms": round((time.monotonic() - started) * 1000),
        }
    except Exception as error:  # pragma: no cover - defensive
        return {"returncode": None, "stdout": "", "stderr": str(error), "timed_out": False, "wall_ms": 0}


def parse_json(text):
    try:
        value = json.loads(text or "{}")
        return value if isinstance(value, dict) else {}
    except Exception:
        return {}


def build_env(work, fixture):
    env = os.environ.copy()
    for key in ("LINGOPACK_CONTAINER_IMAGE", "LINGOPACK_TEST_BACKEND", "LINGOPACK_SECURITY_PROFILE",
                "LINGOPACK_NETWORK", "LINGOPACK_PLATFORM", "LINGOPACK_ARCHITECTURE"):
        env.pop(key, None)
    env.update({
        "LINGOPACK_BACKEND": "docker",
        "LINGOPACK_CACHE_DIR": str(work / "cache" / fixture),
        "LINGOPACK_STATE_DIR": str(work / "state"),
        "LINGOPACK_SIGNING_KEY_FILE": str(work / "signing.key"),
        "LINGOPACK_IMAGE_PULL": "missing",
    })
    if Path("/tmp").is_dir():
        env["TMPDIR"] = "/tmp"
    return env


def docker_rmi(tag):
    subprocess.run(["docker", "rmi", "-f", tag], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def docker_image_info(tag):
    try:
        proc = subprocess.run(
            ["docker", "image", "inspect", tag, "--format", "{{.Id}}|{{.Architecture}}|{{.Os}}"],
            capture_output=True, text=True, timeout=60,
        )
        if proc.returncode == 0 and proc.stdout.strip():
            parts = proc.stdout.strip().split("|")
            return {
                "id": parts[0] if len(parts) > 0 else None,
                "architecture": parts[1] if len(parts) > 1 else None,
                "os": parts[2] if len(parts) > 2 else None,
            }
    except Exception:
        pass
    return {"id": None, "architecture": None, "os": None}


def build_args(binary, project, out_dir, tag, image, manifest_entry, timeout):
    cmd = [
        str(binary), "build", str(project),
        "--backend", "docker",
        "--format", "directory",
    ]
    # Fixtures whose manifest entry sets docker_image_export=false have no
    # single runtime command (multi-service / artifact-smoke only) and cannot
    # be exported as a Docker image. Requesting docker-daemon for them makes
    # the build fail before artifact assembly; the directory artifact and
    # offline artifact smoke are their certification path.
    if manifest_entry.get("docker_image_export") is not False:
        cmd.extend(["--format", "docker-daemon", "--docker-tag", tag])
    cmd.extend([
        "--output", str(out_dir),
        "--json", "--progress", "none",
        "--timeout", str(timeout),
    ])
    if image and image != manifest_entry.get("default_image"):
        cmd.extend(["--image", image])
    return cmd


def summarise_build(result):
    data = parse_json(result["stdout"])
    ok = (not result["timed_out"]) and result["returncode"] == 0 and data.get("success") is True
    return data, ok


def run_verify(binary, out_dir, env):
    result = run_command([str(binary), "verify", str(out_dir), "--json"], env, out_dir.parent, 180)
    data = parse_json(result["stdout"])
    verification = data.get("verification") or {}
    ok = (
        result["returncode"] == 0
        and data.get("success") is True
        and bool(verification.get("signature_verified"))
        and bool(verification.get("checksums_verified"))
        and bool(verification.get("provenance_verified"))
    )
    evidence = {
        "exit_code": result["returncode"],
        "signature_verified": verification.get("signature_verified"),
        "checksums_verified": verification.get("checksums_verified"),
        "provenance_verified": verification.get("provenance_verified"),
        "artifact_digest": verification.get("artifact_digest"),
        "files_checked": verification.get("files_checked"),
    }
    if not ok:
        evidence["error"] = tail(result["stderr"] or result["stdout"], 800)
    return ok, evidence


def run_smoke(catalog, e2e, fixture, manifest_entry, out_dir, tag, build_data, env, smoke_timeout):
    artifact_dir = out_dir / "artifact"
    smoke_mode = manifest_entry.get("smoke_mode") or "docker"
    if smoke_mode == "docker":
        contract = catalog.read_contract(out_dir)
        if contract is None:
            return {"mode": "docker", "ok": False, "evidence": "deployment-contract.json missing", "expected": manifest_entry.get("expected_stdout")}
        ok, evidence = catalog.run_docker_smoke(
            tag, artifact_dir, contract, manifest_entry.get("expected_stdout"), smoke_timeout,
            writable=bool(manifest_entry.get("smoke_writable")),
        )
        if ok is None:
            # No portable runtime command: record an explicit failure, never a pass.
            return {"mode": "docker", "ok": False, "evidence": str(evidence), "expected": manifest_entry.get("expected_stdout")}
        return {"mode": "docker", "ok": bool(ok), "evidence": evidence, "expected": manifest_entry.get("expected_stdout")}
    primary = ((build_data.get("export") or {}).get("primary_artifact") or {}).get("path")
    ok, evidence = catalog.run_artifact_smoke(e2e, fixture, artifact_dir, primary, env, smoke_timeout)
    return {"mode": "artifact", "ok": ok is True, "evidence": evidence, "expected": manifest_entry.get("expected_stdout")}


def run_reproducibility(binary, build_id, env, timeout):
    result = run_command(
        [str(binary), "verify-reproducibility", str(build_id), "--json"],
        env, ROOT, timeout,
    )
    data = parse_json(result["stdout"])
    identical = data.get("identical")
    ok = result["returncode"] == 0 and identical is True and data.get("digest_a") == data.get("digest_b")
    evidence = {
        "checked": True,
        "ok": bool(ok),
        "identical": identical,
        "digest_a": data.get("digest_a"),
        "digest_b": data.get("digest_b"),
        "differing_files": data.get("differing_files"),
        "sboms_match": data.get("sboms_match"),
        "toolchains_match": data.get("toolchains_match"),
        "cache_used_for_rebuild": data.get("cache_used_for_rebuild"),
        "exit_code": result["returncode"],
        "wall_ms": result["wall_ms"],
    }
    if not ok:
        evidence["error"] = tail(result["stderr"] or result["stdout"], 800)
    return evidence


def run_fixture(binary, catalog, e2e, lang_entry, fixture, manifest_entry, image, work_root, args):
    fixture_work = work_root / fixture
    fixture_work.mkdir(parents=True, exist_ok=True)
    env = build_env(fixture_work, fixture)
    project = ROOT / manifest_entry["path"]
    tag = "lp-cert-%s:latest" % fixture.lower().replace("_", "-")
    cold_out = fixture_work / "out-cold"
    warm_out = fixture_work / "out-warm"
    started = time.monotonic()
    record = {
        "fixture": fixture,
        "language": lang_entry["language"],
        "language_id": lang_entry.get("id"),
        "backend": "docker",
        "platform": None,
        "project_shapes": lang_entry.get("project_shapes", []),
        "image": image,
        "image_default": manifest_entry.get("default_image"),
        "image_id": None,
        "image_architecture": None,
        "smoke_mode": manifest_entry.get("smoke_mode"),
        "expected_stdout": manifest_entry.get("expected_stdout"),
        "build_ok": False,
        "build_id": None,
        "artifact_digest": None,
        "verify_ok": False,
        "verify": None,
        "runtime_smoke": None,
        "cache_warm_hit": False,
        "warm": None,
        "reproducibility": None,
        "reproducibility_required": (lang_entry.get("reproducibility") == "required"),
        "digest_stable": None,
        "passed": False,
        "failures": [],
        "error": None,
        "wall_ms": None,
    }
    docker_rmi(tag)
    try:
        cold = run_command(build_args(binary, project, cold_out, tag, image, manifest_entry, args.timeout),
                           env, fixture_work, args.timeout + 90)
        cold_data, build_ok = summarise_build(cold)
        record["build_ok"] = bool(build_ok)
        record["build_id"] = cold_data.get("build_id")
        record["artifact_digest"] = cold_data.get("artifact_digest")
        record["cold_wall_ms"] = cold["wall_ms"]
        record["cold_cache"] = cold_data.get("cache")
        if not build_ok:
            record["error"] = tail(cold_data.get("error") if isinstance(cold_data.get("error"), str) else (cold["stderr"] or cold["stdout"]), 1500)
            record["failures"].append("build failed")
            return record
        image_info = docker_image_info(tag)
        record["image_id"] = image_info["id"]
        record["image_architecture"] = image_info["architecture"]
        if image_info["id"]:
            record["platform"] = "%s/%s" % (image_info["os"] or "linux", image_info["architecture"] or "unknown")
        else:
            # Artifact-only fixtures do not export a Docker image; record the
            # certified architecture of the Docker backend that ran the build.
            record["platform"] = docker_platform()

        verify_ok, verify_evidence = run_verify(binary, cold_out, env)
        record["verify_ok"] = bool(verify_ok)
        record["verify"] = verify_evidence
        record["digest_matches_verify"] = verify_evidence.get("artifact_digest") == record["artifact_digest"]
        if not verify_ok:
            record["failures"].append("verify failed")
        if not record["digest_matches_verify"]:
            record["failures"].append("verify digest does not match build artifact_digest")

        smoke = run_smoke(catalog, e2e, fixture, manifest_entry, cold_out, tag, cold_data, env, args.smoke_timeout)
        record["runtime_smoke"] = smoke
        if smoke.get("ok") is not True:
            record["failures"].append("runtime smoke failed")

        # Warm rebuild: same cache, separate output dir and the same image tag.
        warm = run_command(build_args(binary, project, warm_out, tag, image, manifest_entry, args.timeout),
                           env, fixture_work, args.timeout + 90)
        warm_data, warm_build_ok = summarise_build(warm)
        warm_cache = warm_data.get("cache") or {}
        warm_hits = int(warm_cache.get("hits") or 0)
        warm_misses = int(warm_cache.get("misses") or 0)
        warm_digest = warm_data.get("artifact_digest")
        digest_stable = warm_digest == record["artifact_digest"]
        record["cache_warm_hit"] = bool(warm_build_ok and warm_hits >= 1)
        record["digest_stable"] = bool(digest_stable)
        record["warm"] = {
            "build_ok": bool(warm_build_ok),
            "hits": warm_hits,
            "misses": warm_misses,
            "artifact_digest": warm_digest,
            "digest_stable": bool(digest_stable),
            "wall_ms": warm["wall_ms"],
            "stage_cache": [s.get("cache") for s in (warm_data.get("stage_results") or [])],
        }
        if not record["cache_warm_hit"]:
            record["failures"].append("warm rebuild did not report a cache hit")
        if not digest_stable:
            record["failures"].append("warm rebuild artifact digest differs from cold build")

        # Reproducibility (where supported): the flag skips nothing silently; it is recorded.
        if args.reproducibility != "off" and lang_entry.get("reproducibility") != "not-supported":
            if record["build_id"]:
                repro = run_reproducibility(binary, record["build_id"], env, args.timeout + 120)
                repro["required"] = record["reproducibility_required"]
                record["reproducibility"] = repro
                if record["reproducibility_required"] and not repro.get("ok"):
                    record["failures"].append("required reproducibility check failed")
            else:
                record["reproducibility"] = {"checked": False, "ok": False, "required": record["reproducibility_required"],
                                             "error": "build_id missing"}
                if record["reproducibility_required"]:
                    record["failures"].append("required reproducibility check could not run")
        else:
            record["reproducibility"] = {"checked": False, "ok": None, "required": record["reproducibility_required"],
                                         "skipped": "disabled by flag or language config"}

        record["passed"] = len(record["failures"]) == 0
        return record
    except Exception as error:  # pragma: no cover - defensive
        record["error"] = "%s: %s" % (type(error).__name__, error)
        record["failures"].append("runner exception")
        return record
    finally:
        record["wall_ms"] = round((time.monotonic() - started) * 1000)
        docker_rmi(tag)
        if not args.keep_work_dir:
            shutil.rmtree(fixture_work, ignore_errors=True)


def render_markdown(report, config):
    lines = []
    lines.append("# Tier-1 language certification report")
    lines.append("")
    lines.append("Generated: `%s`" % report.get("generated_at"))
    lines.append("")
    lines.append("- Config: [`certification/tier1.json`](../certification/tier1.json)")
    lines.append("- Runner: [`tests/language_certification.py`](../tests/language_certification.py)")
    lines.append("- Backend: `docker`; certified platform(s): `%s`" % ", ".join(config.get("platforms", [])))
    lines.append("- Platform observed: `%s` (certified: %s)" % (report.get("platform"), report.get("platform_certified")))
    lines.append("- Scope: `%s`; complete: `%s`" % (report.get("scope"), report.get("complete")))
    lines.append("- Binary: `%s`" % report.get("binary"))
    lines.append("")
    lines.append("## Summary")
    lines.append("")
    lines.append("- Tier-1 languages: %d; Tier-1 fixtures: %d" % (len(config["languages"]), report.get("total_tier1", 0)))
    lines.append("- Selected: %d; passed: %d; failed: %d" % (report.get("selected", 0), report.get("passed", 0), report.get("failed", 0)))
    lines.append("- Non-certified fixtures retained in config: %d (pending: %d, excluded: %d)" % (
        len(config.get("non_certified", [])),
        sum(1 for n in config.get("non_certified", []) if n.get("status") == "pending"),
        sum(1 for n in config.get("non_certified", []) if n.get("status") == "excluded"),
    ))
    if report.get("shards"):
        lines.append("- Shards merged: %d" % len(report["shards"]))
    lines.append("")
    lines.append("## Certification checks")
    lines.append("")
    lines.append("| Language | Fixture | Image | Build | Verify | Digest | Smoke | Warm cache | Reproducible | Result |")
    lines.append("| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |")
    for check in report.get("checks", []):
        digest = check.get("artifact_digest") or ""
        digest_short = digest.replace("sha256:", "")[:12] if digest else "-"
        smoke = check.get("runtime_smoke") or {}
        smoke_label = "pass" if smoke.get("ok") is True else ("fail" if smoke else "-")
        smoke_label += " (%s)" % (smoke.get("mode") or "-")
        warm = check.get("warm") or {}
        warm_label = "pass" if check.get("cache_warm_hit") else "fail"
        warm_label += " (%d hit/%d miss)" % (warm.get("hits", 0), warm.get("misses", 0))
        repro = check.get("reproducibility") or {}
        if repro.get("checked"):
            repro_label = ("pass" if repro.get("ok") else "FAIL") + (" [required]" if repro.get("required") else " [observed]")
        else:
            repro_label = "not run"
        result = "PASS" if check.get("passed") else "FAIL"
        lines.append("| %s | `%s` | `%s` | %s | %s | `%s` | %s | %s | %s | **%s** |" % (
            check.get("language"), check.get("fixture"), check.get("image"),
            "pass" if check.get("build_ok") else "FAIL",
            "pass" if check.get("verify_ok") else "FAIL",
            digest_short, smoke_label, warm_label, repro_label, result,
        ))
    lines.append("")
    lines.append("`Digest` is the first 12 hex characters of the artifact digest recorded in the JSON report.")
    lines.append("")
    failures = [c for c in report.get("checks", []) if not c.get("passed")]
    if failures:
        lines.append("## Failures")
        lines.append("")
        for check in failures:
            lines.append("### `%s` (%s)" % (check.get("fixture"), check.get("language")))
            lines.append("")
            lines.append("- Image: `%s`; image id: `%s`" % (check.get("image"), check.get("image_id")))
            lines.append("- Failures: %s" % "; ".join(check.get("failures") or []))
            if check.get("error"):
                lines.append("- Error: `%s`" % str(check.get("error")).replace("`", "'").replace("\n", " ")[:1000])
            if check.get("runtime_smoke") and check["runtime_smoke"].get("ok") is not True:
                lines.append("- Smoke evidence: `%s`" % str(check["runtime_smoke"].get("evidence"))[:500])
            lines.append("")
    lines.append("## Evidence method")
    lines.append("")
    for key, value in (config.get("evidence_expectations") or {}).items():
        lines.append("- **%s**: %s" % (key, value))
    lines.append("")
    lines.append("## Non-certified fixtures retained")
    lines.append("")
    lines.append("All other fixtures remain in `tests/docker_fixture_manifest.json` and the full 97-fixture catalog is unchanged.")
    lines.append("`certification/tier1.json` lists each non-certified fixture with `status` (`pending` or `excluded`) and a reason.")
    lines.append("")
    lines.append("## Reproduce")
    lines.append("")
    lines.append("```bash")
    lines.append("python3 tests/language_certification.py --binary target/release/lingopack   # full Tier-1 matrix")
    lines.append("python3 tests/language_certification.py --shard 0/8 --output reports/language-certification-shard-0.json")
    lines.append("python3 tests/language_certification.py --merge reports/language-certification-shard-*.json")
    lines.append("```")
    lines.append("")
    return "\n".join(lines)


def write_reports(report, config, output, markdown):
    output = Path(output)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    if markdown:
        markdown = Path(markdown)
        markdown.parent.mkdir(parents=True, exist_ok=True)
        markdown.write_text(render_markdown(report, config) + "\n", encoding="utf-8")
    return output


def base_report(config, platform, scope):
    return {
        "schema_version": 1,
        "tier": config.get("tier", "tier-1"),
        "generated_at": iso_now(),
        "config": "certification/tier1.json",
        "binary": "target/release/lingopack",
        "backend": "docker",
        "platform": platform,
        "certified_platforms": config.get("platforms", []),
        "platform_certified": platform in config.get("platforms", []),
        "scope": scope,
    }


def merge_reports(paths, config, args, platform):
    records = config_records(config)
    order = [fixture for _, fixture in records]
    by_fixture = {}
    shard_meta = []
    source_reports = []
    for path in paths:
        try:
            data = json.loads(Path(path).read_text(encoding="utf-8"))
        except Exception as error:
            raise SystemExit("could not read shard report %s: %s" % (path, error))
        source_reports.append(data)
        shard_meta.append({
            "file": Path(path).name,
            "scope": data.get("scope"),
            "shard": data.get("shard"),
            "selected": data.get("selected"),
            "passed": data.get("passed"),
            "failed": data.get("failed"),
        })
        for check in data.get("checks", []):
            fixture = check.get("fixture")
            if fixture in by_fixture:
                raise SystemExit("duplicate fixture across shard reports: %s" % fixture)
            if fixture not in order:
                raise SystemExit("shard report contains non-Tier-1 fixture: %s" % fixture)
            by_fixture[fixture] = check
    missing = [fixture for fixture in order if fixture not in by_fixture]
    checks = [by_fixture[fixture] for fixture in order if fixture in by_fixture]
    failed = [check for check in checks if not check.get("passed")]
    observed_platforms = sorted({check.get("platform") for check in checks if check.get("platform")})
    report = base_report(config, observed_platforms[0] if len(observed_platforms) == 1 else (observed_platforms or platform), "merged")
    report["shards"] = shard_meta
    report["total_tier1"] = len(order)
    report["selected"] = len(checks)
    report["passed"] = sum(1 for check in checks if check.get("passed"))
    report["failed"] = len(failed)
    report["missing"] = missing
    report["complete"] = bool(not missing and not failed and report["platform_certified"])
    if missing:
        report.setdefault("failures", []).append("missing Tier-1 fixtures: " + ", ".join(missing))
    if not report["platform_certified"]:
        report.setdefault("failures", []).append("platform %s is not in certified platforms" % report["platform"])
    report["checks"] = checks
    write_reports(report, config, args.output, args.markdown)
    print("MERGED selected=%d passed=%d failed=%d missing=%d platform=%s complete=%s -> %s" % (
        report["selected"], report["passed"], report["failed"], len(missing), report["platform"], report["complete"], args.output))
    return 0 if report["complete"] else 1


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--config", default=str(DEFAULT_CONFIG))
    parser.add_argument("--manifest", default=str(DEFAULT_MANIFEST))
    parser.add_argument("--binary", default=str(DEFAULT_BINARY))
    parser.add_argument("--fixtures", default="", help="comma-separated Tier-1 fixture subset")
    parser.add_argument("--shard", default="", help="shard spec INDEX/COUNT (0-based), e.g. 0/8")
    parser.add_argument("--merge", nargs="+", default=None, metavar="SHARD_REPORT",
                        help="merge shard reports into the final report and gate on completeness")
    parser.add_argument("--output", default=str(DEFAULT_OUTPUT))
    parser.add_argument("--markdown", default=str(DEFAULT_MARKDOWN), help="markdown report path (empty to skip)")
    parser.add_argument("--timeout", type=int, default=900, help="per-build timeout seconds (default 900)")
    parser.add_argument("--smoke-timeout", type=int, default=120, help="per-smoke timeout seconds (default 120)")
    parser.add_argument("--reproducibility", choices=["auto", "off"], default="auto",
                        help="auto runs verify-reproducibility where the language entry allows it; off skips")
    parser.add_argument("--work-dir", default="", help="working directory for caches/output (default: temp dir)")
    parser.add_argument("--keep-work-dir", action="store_true")
    parser.add_argument("--list", action="store_true", help="list Tier-1 fixtures and exit")
    args = parser.parse_args(argv)

    config = load_config(args.config)
    records = config_records(config)
    if args.list:
        for entry, fixture in records:
            print("%s\t%s" % (fixture, entry["language"]))
        print("tier1 languages=%d fixtures=%d" % (len(config["languages"]), len(records)))
        return 0

    platform = docker_platform()
    if args.merge:
        return merge_reports(args.merge, config, args, platform)

    binary = Path(args.binary).resolve()
    if not binary.is_file():
        raise SystemExit("lingopack binary not found: %s (build target/release/lingopack first)" % args.binary)
    manifest = load_manifest(args.manifest)
    selected, shard_info = select_records(records, args.fixtures, args.shard)
    missing_manifest = [fixture for _, fixture in selected if fixture not in manifest]
    if missing_manifest:
        raise SystemExit("Tier-1 fixtures missing from docker fixture manifest: %s" % ", ".join(missing_manifest))
    if not selected:
        raise SystemExit("no Tier-1 fixtures selected")

    catalog = load_module("lingopack_docker_full_catalog", ROOT / "tests" / "docker_full_catalog.py")
    e2e = catalog.load_run_e2e_smoke()

    scope = "shard" if shard_info else ("full" if len(selected) == len(records) else "subset")
    report = base_report(config, platform, scope)
    report["shard"] = shard_info
    report["total_tier1"] = len(records)
    report["selected"] = len(selected)
    if not args.work_dir:
        work_root = Path(tempfile.mkdtemp(prefix="lingopack-certification-", dir="/tmp" if Path("/tmp").is_dir() else None))
        cleanup_root = True
    else:
        work_root = Path(args.work_dir)
        work_root.mkdir(parents=True, exist_ok=True)
        cleanup_root = False

    checks = []
    started_all = time.monotonic()
    try:
        for position, (lang_entry, fixture) in enumerate(selected, 1):
            manifest_entry = manifest[fixture]
            image = certified_image(lang_entry, fixture, manifest_entry)
            print("[%d/%d] %s (%s) image=%s" % (position, len(selected), fixture, lang_entry["language"], image), flush=True)
            check = run_fixture(binary, catalog, e2e, lang_entry, fixture, manifest_entry, image, work_root, args)
            checks.append(check)
            print(("PASS " if check["passed"] else "FAIL ") + "%s digest=%s warm_hit=%s smoke=%s repro=%s (%sms)" % (
                fixture, check.get("artifact_digest"), check.get("cache_warm_hit"),
                (check.get("runtime_smoke") or {}).get("ok"), (check.get("reproducibility") or {}).get("ok"), check.get("wall_ms"),
            ), flush=True)
            if not check["passed"]:
                print("     failures: " + "; ".join(check.get("failures") or []), flush=True)
                if check.get("error"):
                    print("     error: " + str(check["error"])[:500].replace("\n", " "), flush=True)
    finally:
        if cleanup_root and not args.keep_work_dir:
            shutil.rmtree(work_root, ignore_errors=True)
        elif args.keep_work_dir:
            print("work directory kept at %s" % work_root)

    report["duration_ms"] = round((time.monotonic() - started_all) * 1000)
    report["passed"] = sum(1 for check in checks if check["passed"])
    report["failed"] = len(checks) - report["passed"]
    report["complete"] = bool(scope == "full" and report["failed"] == 0 and report["platform_certified"])
    report["checks"] = checks
    write_reports(report, config, args.output, args.markdown)
    print("SUMMARY selected=%d passed=%d failed=%d platform=%s complete=%s -> %s" % (
        report["selected"], report["passed"], report["failed"], report["platform"], report["complete"], args.output))
    return 0 if report["failed"] == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
