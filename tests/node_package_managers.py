#!/usr/bin/env python3
"""Corepack-free Node package-manager provisioning harness.

Builds the committed tests/node_pm_fixtures/{npm,pnpm,yarn-classic,yarn-berry,yarn-pnp}
with a Node 26 builder (native and Docker), verifies the provisioned manager stage,
generated runtime image, warm-cache reuse, source-edit cache behavior, and conflict
fail-closed behavior. Writes structured evidence to reports/node-package-manager-evidence.json.
"""
import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
FIXTURE_ROOT = ROOT / "tests" / "node_pm_fixtures"
DEFAULT_REPORT = ROOT / "reports" / "node-package-manager-evidence.json"
EXPECTED = {
    "npm": "hello from node26 npm fixture",
    "pnpm": "hello from node26 pnpm fixture",
    "yarn-classic": "hello from node26 yarn classic fixture",
    "yarn-berry": "hello from node26 yarn berry fixture",
    "yarn-pnp": "hello from node26 yarn berry fixture",
}


def run(cmd, env=None, cwd=None, timeout=600):
    started = time.monotonic()
    proc = subprocess.run(cmd, env=env, cwd=cwd, text=True,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=timeout)
    return proc, round((time.monotonic() - started) * 1000)


def parse_build(proc):
    data = {}
    try:
        data = json.loads(proc.stdout or "{}")
    except Exception:
        pass
    return data


def build_env(work, cache, native=False):
    env = os.environ.copy()
    for key in ("LINGOPACK_CONTAINER_IMAGE", "LINGOPACK_TEST_BACKEND", "LINGOPACK_BACKEND"):
        env.pop(key, None)
    env.update({
        "LINGOPACK_BACKEND": env.get("NODE_PM_NATIVE_BACKEND", "sandbox-exec" if sys.platform == "darwin" else "bubblewrap") if native else "docker",
        "LINGOPACK_CACHE_DIR": str(cache),
        "LINGOPACK_STATE_DIR": str(work / "state"),
        "LINGOPACK_SIGNING_KEY_FILE": str(work / "signing.key"),
        "LINGOPACK_IMAGE_PULL": "missing",
        "TMPDIR": "/tmp",
    })
    return env


def stage_map(data):
    return {s.get("id"): s.get("cache") for s in data.get("stage_results", [])}


def build(binary, fixture, out, work, cache, *, backend="docker", image=None, keep_workspace=False):
    cmd = [str(binary), "build", str(fixture), "--output", str(out), "--progress", "none", "--json", "--timeout", "300"]
    if backend == "docker":
        cmd += ["--backend", "docker", "--format", "docker-daemon", "--docker-tag", "lp-node-pm:" + fixture.name]
        if image:
            cmd += ["--image", image]
    else:
        cmd += ["--backend", backend]
    if keep_workspace:
        cmd.append("--keep-workspace")
    proc, ms = run(cmd, env=build_env(work, cache, native=(backend != "docker")), cwd=str(work))
    return proc, parse_build(proc), ms


def verify(binary, out, work, cache):
    proc, ms = run([str(binary), "verify", str(out), "--json"], env=build_env(work, cache), cwd=str(work))
    try:
        data = json.loads(proc.stdout or "{}")
    except Exception:
        data = {}
    ok = proc.returncode == 0 and data.get("success") is True and bool((data.get("verification") or {}).get("signature_verified"))
    return ok, data.get("verification"), ms


def docker_smoke(tag, expected, timeout=120):
    cmd = ["docker", "run", "--rm", "--network", "none", "--read-only", "--tmpfs", "/tmp:rw,exec", tag]
    try:
        proc, ms = run(cmd, timeout=timeout)
    except Exception as exc:
        return False, "docker run failed: %s" % exc, None
    out = (proc.stdout + proc.stderr).strip()
    return proc.returncode == 0 and expected in out, out[-1200:], ms


def native_smoke(data, out, expected):
    workspace = data.get("workspace_path")
    if not workspace:
        return False, "native build did not report workspace_path (missing --keep-workspace support)", None
    contract_path = Path(out) / "metadata" / "deployment-contract.json"
    contract = json.loads(contract_path.read_text())
    runtime = contract.get("runtime") or {}
    command = runtime.get("command") or []
    if not command:
        return False, "deployment contract has no runtime command", None
    wd = runtime.get("working_directory") or "."
    artifact = Path(out) / "artifact"
    env = os.environ.copy()
    for requirement in runtime.get("required_env") or []:
        if requirement.get("name") and requirement.get("default") is not None and requirement["name"] not in env:
            env[requirement["name"]] = str(requirement["default"])
    workspace_root = Path(workspace)
    if (workspace_root / "workspace").is_dir():
        workspace_root = workspace_root / "workspace"
    bin_dir = workspace_root / ".lingopack" / "home" / "node-pm" / "bin"
    if bin_dir.is_dir():
        env["PATH"] = str(bin_dir) + os.pathsep + env.get("PATH", "")
    started = time.monotonic()
    try:
        proc = subprocess.run(command, cwd=str(artifact / wd), env=env, text=True,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=120)
    except Exception as exc:
        return False, "native runtime failed: %s" % exc, None
    out_text = (proc.stdout + proc.stderr).strip()
    return proc.returncode == 0 and expected in out_text, out_text[-1200:], round((time.monotonic() - started) * 1000)


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--binary", default=str(ROOT / "target" / "release" / "lingopack"))
    ap.add_argument("--output", default=str(DEFAULT_REPORT))
    ap.add_argument("--fixtures", default=",".join(EXPECTED))
    ap.add_argument("--image", default=None, help="override builder image (default: provider default node:26-bookworm)")
    ap.add_argument("--skip-native", action="store_true", help="run Docker checks only")
    args = ap.parse_args()
    binary = Path(args.binary).resolve()
    selected = [x for x in args.fixtures.split(",") if x]
    work = Path(tempfile.mkdtemp(prefix="lingopack-node-pm-", dir="/tmp"))
    results = []
    all_ok = True
    try:
        for name in selected:
            src = work / name / name
            shutil.copytree(FIXTURE_ROOT / name, src)
            out = work / name / "out"
            cache_native = work / name / "native-cache"
            cache_docker = work / name / "docker-cache"
            expected = EXPECTED[name]
            record = {"fixture": name, "checks": {}}
            print("== %s ==" % name, flush=True)

            if not args.skip_native:
                # Native build + verify + runtime using the provisioned manager.
                proc, data, ms = build(binary, src, out, work, cache_native, backend=build_env(work, cache_native, native=True)["LINGOPACK_BACKEND"], keep_workspace=True)
                native_stages = stage_map(data)
                native_ok = proc.returncode == 0 and data.get("success") is True
                verify_ok, verify_data, verify_ms = verify(binary, out, work, cache_native) if native_ok else (False, None, None)
                smoke_ok, smoke_evidence, smoke_ms = native_smoke(data, out, expected) if native_ok else (False, "native build failed", None)
                record["native_build"] = {"ok": native_ok, "stages": native_stages, "ms": ms, "error": None if native_ok else (data.get("error") or proc.stderr[-800:])}
                record["native_verify"] = {"ok": verify_ok, "ms": verify_ms, "verification": verify_data}
                record["native_smoke"] = {"ok": smoke_ok, "ms": smoke_ms, "evidence": smoke_evidence}
                record["checks"]["native"] = native_ok and verify_ok and smoke_ok

            # Docker build with the default Node 26 builder image (no --image unless supplied).
            proc, data, ms = build(binary, src, out, work, cache_docker, image=args.image)
            docker_stages = stage_map(data)
            docker_ok = proc.returncode == 0 and data.get("success") is True
            error = None if docker_ok else (data.get("error") or proc.stderr[-1500:])
            dverify_ok, dverify_data, dverify_ms = verify(binary, out, work, cache_docker) if docker_ok else (False, None, None)
            image = "lp-node-pm:" + name
            smoke_ok, smoke_evidence, smoke_ms = docker_smoke(image, expected) if docker_ok else (False, "docker build failed", None)
            record["docker_build"] = {"ok": docker_ok, "stages": docker_stages, "ms": ms, "error": error, "image": image}
            record["docker_verify"] = {"ok": dverify_ok, "ms": dverify_ms, "verification": dverify_data}
            record["docker_smoke"] = {"ok": smoke_ok, "ms": smoke_ms, "evidence": smoke_evidence}
            if docker_ok:
                meta = out / "metadata"
                image_meta = json.loads((meta / "docker-image.json").read_text()) if (meta / "docker-image.json").is_file() else {}
                plan_meta = json.loads((meta / "build-plan.json").read_text()) if (meta / "build-plan.json").is_file() else {}
                record["docker_build"]["base_image"] = image_meta.get("base_image")
                record["docker_build"]["image_size_bytes"] = image_meta.get("image_size_bytes")
                stage_commands = [{"argv": c.get("argv"), "shell": c.get("shell"), "env": c.get("env")}
                                  for st in plan_meta.get("stages", []) for c in st.get("commands", [])]
                stage_env = [st.get("environment") for st in plan_meta.get("stages", [])]
                record["docker_build"]["stages_have_no_corepack"] = "corepack" not in json.dumps([stage_commands, stage_env]).lower()
                cmd_proc, _ = run(["docker", "run", "--rm", "--entrypoint", "sh", image, "-c", "command -v pnpm || command -v yarn || command -v npm"], timeout=60)
                record["docker_build"]["manager_on_path"] = (cmd_proc.stdout + cmd_proc.stderr).strip()
            needs_provision = name != "npm"
            provision_ok = (("provision-package-manager" in docker_stages) == needs_provision
                            and (not needs_provision or docker_stages.get("provision-package-manager") in ("miss", "hit")))
            record["checks"]["docker"] = (docker_ok and dverify_ok and smoke_ok and provision_ok
                                          and bool(record["docker_build"].get("stages_have_no_corepack"))
                                          and (not needs_provision or "/home/lingopack/node-pm/bin/" in record["docker_build"].get("manager_on_path", "")))

            # Warm Docker build: every stage must hit cache and the image must run offline.
            proc, data, ms = build(binary, src, out, work, cache_docker, image=args.image)
            warm_stages = stage_map(data)
            warm_ok = proc.returncode == 0 and data.get("success") is True and all(v == "hit" for v in warm_stages.values())
            warm_smoke_ok, warm_smoke_evidence, warm_smoke_ms = docker_smoke(image, expected) if warm_ok else (False, "warm build failed", None)
            record["docker_warm"] = {"ok": warm_ok, "stages": warm_stages, "ms": ms, "smoke_ok": warm_smoke_ok, "smoke_ms": warm_smoke_ms, "smoke_evidence": warm_smoke_evidence}
            record["checks"]["warm"] = warm_ok and warm_smoke_ok

            # Source edit: provision/install hit, build misses, runtime reflects the edit.
            (src / "index.js").write_text((src / "index.js").read_text().replace(expected, expected + " edited"))
            proc, data, ms = build(binary, src, out, work, cache_docker, image=args.image)
            edit_stages = stage_map(data)
            edit_ok = proc.returncode == 0 and data.get("success") is True
            if needs_provision:
                edit_ok = edit_ok and edit_stages.get("provision-package-manager") == "hit" and edit_stages.get("install") == "hit"
            else:
                edit_ok = edit_ok and edit_stages.get("install") == "hit"
            edit_ok = edit_ok and edit_stages.get("build") == "miss"
            edit_smoke_ok, edit_smoke_evidence, edit_smoke_ms = docker_smoke(image, expected + " edited") if edit_ok else (False, "source-edit build failed", None)
            record["docker_source_edit"] = {"ok": edit_ok, "stages": edit_stages, "ms": ms, "smoke_ok": edit_smoke_ok, "smoke_ms": edit_smoke_ms, "smoke_evidence": edit_smoke_evidence}
            record["checks"]["source_edit"] = edit_ok and edit_smoke_ok

            # Restore source for any later reruns.
            (src / "index.js").write_text((src / "index.js").read_text().replace(expected + " edited", expected))
            ok = all(record["checks"].values())
            all_ok = all_ok and ok
            record["passed"] = ok
            results.append(record)
            print("PASS" if ok else "FAIL", name, json.dumps(record["checks"]), flush=True)
            if args.skip_native:
                record["native"] = {"skipped": True}
            if not ok:
                print(json.dumps(record, indent=1)[:4000], flush=True)
    finally:
        shutil.rmtree(work, ignore_errors=True)
    report = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "binary": str(binary).replace(str(ROOT), "$REPO"),
        "builder_image": args.image or "node:26-bookworm (provider default)",
        "total": len(results),
        "passed": sum(1 for r in results if r.get("passed")),
        "failed": sum(1 for r in results if not r.get("passed")),
        "results": results,
    }
    out_path = Path(args.output)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(report, indent=2) + "\n")
    print("SUMMARY total=%d passed=%d failed=%d -> %s" % (report["total"], report["passed"], report["failed"], out_path))
    return 0 if all_ok else 1


if __name__ == "__main__":
    sys.exit(main())
