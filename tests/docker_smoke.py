#!/usr/bin/env python3
"""Container backend smoke test: build Node fixture in Docker, export a Docker
image archive, load it and run the resulting container."""
import json
import os
import shutil
import subprocess
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BIN = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else ROOT / "target" / "release" / "lingopack"
IMAGES = {e["const"]: e["value"] for e in json.loads((ROOT / "tools/upgrade-config.json").read_text(encoding="utf-8"))["images"]}
IMAGE = sys.argv[2] if len(sys.argv) > 2 else IMAGES["NODE_IMAGE"]
REPORT = Path(sys.argv[3]).resolve() if len(sys.argv) > 3 else ROOT / "reports" / "docker-smoke-evidence.json"

def main():
    work = Path(tempfile.mkdtemp(prefix="lingopack-docker-smoke-"))
    env = {k: os.environ[k] for k in ["PATH", "HOME", "USER", "DOCKER_HOST", "DOCKER_CONFIG"] if k in os.environ}
    env.update({
        "LINGOPACK_BACKEND": "docker",
        "LINGOPACK_CACHE_DIR": str(work / "cache"),
        "LINGOPACK_STATE_DIR": str(work / "state"),
        "LINGOPACK_SIGNING_KEY_FILE": str(work / "signing.key"),
        "LINGOPACK_CONTAINER_IMAGE": IMAGE,
    })
    out = work / "out"
    proc = subprocess.run([str(BIN), "build", str(ROOT / "tests" / "fixtures" / "node-cli"), "--backend", "docker", "--image", IMAGE, "--format", "docker", "--output", str(out), "--json", "--progress", "none", "--timeout", "240"], env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=360)
    data = {}
    try: data = json.loads(proc.stdout)
    except Exception: pass
    checks = []
    def check(name, ok, evidence):
        checks.append({"name": name, "passed": bool(ok), "evidence": evidence})
        print(("PASS " if ok else "FAIL ") + name + " — " + evidence)
    check("build_in_docker_container", proc.returncode == 0 and data.get("success") is True and data.get("backend") == "docker", "exit=%d success=%s backend=%s error=%s" % (proc.returncode, data.get("success"), data.get("backend"), (data.get("error") or {}).get("message", "")))
    image_ref = None
    archive = out / "image.tar"
    meta_path = out / "metadata" / "docker-image.json"
    meta = {}
    if meta_path.exists():
        meta = json.loads(meta_path.read_text())
        image_ref = meta.get("image_ref")
    check("docker_image_archive_exported", archive.is_file() and image_ref is not None, "archive=%s image_ref=%s size=%s" % (archive.is_file(), image_ref, archive.stat().st_size if archive.exists() else 0))
    verify = subprocess.run([str(BIN), "verify", str(out), "--json"], env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    check("artifact_verify_includes_docker_archive", verify.returncode == 0, "verify_exit=%d" % verify.returncode)
    loaded = subprocess.run(["docker", "load", "-i", str(archive)], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    check("docker_load_accepts_archive", loaded.returncode == 0 and "Loaded image" in (loaded.stdout + loaded.stderr), (loaded.stdout + loaded.stderr).strip().splitlines()[-1] if (loaded.stdout + loaded.stderr).strip() else "no output")
    if image_ref:
        run = subprocess.run(["docker", "run", "--rm", "--network", "none", image_ref], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=60)
        check("exported_image_runs_and_prints_expected_output", run.returncode == 0 and "hello from node fixture" in run.stdout, "exit=%d stdout=%r stderr=%r" % (run.returncode, run.stdout.strip()[:200], run.stderr.strip()[:200]))
    else:
        check("exported_image_runs_and_prints_expected_output", False, "no image_ref")
    report = {"generated_at": datetime.now(timezone.utc).isoformat(), "binary": str(BIN), "image": IMAGE, "total": len(checks), "passed": sum(1 for c in checks if c["passed"]), "checks": checks}
    REPORT.parent.mkdir(parents=True, exist_ok=True)
    REPORT.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    shutil.rmtree(work, ignore_errors=True)
    print("%d/%d docker checks passed; evidence: %s" % (report["passed"], report["total"], REPORT))
    if report["passed"] != report["total"]:
        sys.exit(1)

if __name__ == "__main__":
    main()
