#!/usr/bin/env python3
"""Internal LingoQL-ecosystem readiness checks (not part of the standalone product surface)."""
import json, os, shutil, socket, subprocess, sys, tempfile, time, urllib.request
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
BIN = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else ROOT / "target/internal-release/release/lingopack"
REPORT = Path(sys.argv[2]).resolve() if len(sys.argv) > 2 else Path(__file__).resolve().parent / "evidence" / "docker-readiness.json"
CHECKS = []

def record(name, ok, evidence):
    CHECKS.append({"name": name, "passed": bool(ok), "evidence": evidence})
    print(("PASS " if ok else "FAIL ") + name + " — " + evidence)

def run(argv, env=None, timeout=300, input_text=None):
    return subprocess.run(argv, env=env, input=input_text, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=timeout)

def free_port():
    s = socket.socket(); s.bind(("127.0.0.1", 0)); p = s.getsockname()[1]; s.close(); return p

def probe(name, image, expect, read_only=False):
    subprocess.run(["docker", "rm", "-f", name], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    port = free_port()
    cmd = ["docker", "run", "-d", "--name", name, "--cap-drop", "ALL", "--security-opt", "no-new-privileges=true", "--memory", "512m", "--memory-swap", "512m", "--cpus", "1", "--pids-limit", "256", "-p", "127.0.0.1:%d:3000" % port, "-e", "PORT=3000", "-e", "HOST=0.0.0.0"]
    if read_only: cmd += ["--read-only", "--tmpfs", "/tmp:rw,size=64m"]
    cmd.append(image)
    started = run(cmd, timeout=60)
    if started.returncode != 0: return False, "docker run failed: %s" % started.stderr.strip()[:300]
    body = None
    for _ in range(40):
        try:
            with urllib.request.urlopen("http://127.0.0.1:%d/" % port, timeout=1) as r: body = r.read().decode("utf-8", errors="replace"); break
        except Exception: time.sleep(0.5)
    state = run(["docker", "inspect", "-f", "{{.State.Status}} exit={{.State.ExitCode}}", name]).stdout.strip()
    logs = run(["docker", "logs", name])
    subprocess.run(["docker", "rm", "-f", name], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    if body is None: return False, "probe failed state=%s logs=%s" % (state, (logs.stdout + logs.stderr).strip()[-300:])
    return expect in body, "GET / -> %r; state=%s" % (body.strip()[:120], state)

def main():
    work = Path(tempfile.mkdtemp(prefix="lingopack-internal-readiness-"))
    env = {k: os.environ[k] for k in ["PATH", "HOME", "USER", "DOCKER_HOST", "DOCKER_CONFIG", "TMPDIR", "LANG"] if k in os.environ}
    env.update({"LINGOPACK_BACKEND": "docker", "LINGOPACK_CACHE_DIR": str(work / "cache"), "LINGOPACK_STATE_DIR": str(work / "state"), "LINGOPACK_SIGNING_KEY_FILE": str(work / "signing.key")})

    node_files = {"package.json": (ROOT / "tests/services/node-http/package.json").read_text(), "server.js": (ROOT / "tests/services/node-http/server.js").read_text()}
    job = "lingoql-readiness-job-1"
    req = {"action": "RainbowBuild", "rainbow_build": {"job_id": job, "files": node_files, "framework": "node", "cache_key": "client-ignored", "is_static": False, "memory_mb": 2048, "cpu_millis": 1000, "timeout_secs": 120}}
    req_path = work / "node.json"; req_path.write_text(json.dumps(req))
    result_path = work / "node-result.json"; out = work / "node-out"
    proc = run([str(BIN), "lingoql", "build-request", str(req_path), "--output", str(out), "--result", str(result_path), "--docker", "--image", "node:22-bookworm"], env=env)
    result = json.loads(result_path.read_text()) if result_path.exists() else {}
    tag = "rainbow-build-%s:latest" % job
    meta = json.loads((out / "metadata/docker-image.json").read_text()) if (out / "metadata/docker-image.json").exists() else {}
    record("adapter_node_http_build_default_tag", proc.returncode == 0 and result.get("success") is True and result.get("job_id") == job and meta.get("image_ref") == tag and meta.get("format") == "docker-daemon", "exit=%d success=%s image=%s format=%s" % (proc.returncode, result.get("success"), meta.get("image_ref"), meta.get("format")))
    ok, ev = probe("lp-internal-node", tag, "hello from node http")
    record("adapter_node_http_image_run_and_probe", ok, ev)

    static_job = "lingoql-readiness-static-1"
    static_files = {"index.html": "<!doctype html><html><head><title>LingoQL internal static</title></head><body><h1>Static export</h1></body></html>", "assets/app.css": "body{color:#222}"}
    sreq = {"job_id": static_job, "files": static_files, "framework": "static", "is_static": True, "memory_mb": 1024, "cpu_millis": 500, "timeout_secs": 120}
    spath = work / "static.json"; spath.write_text(json.dumps(sreq))
    sresult = work / "static-result.json"; sout = work / "static-out"
    proc = run([str(BIN), "lingoql", "build-request", str(spath), "--output", str(sout), "--result", str(sresult), "--docker", "--image", "nginx:1.27-alpine"], env=env)
    result = json.loads(sresult.read_text()) if sresult.exists() else {}
    stag = "rainbow-build-%s:latest" % static_job
    meta = json.loads((sout / "metadata/docker-image.json").read_text()) if (sout / "metadata/docker-image.json").exists() else {}
    record("adapter_static_build_default_tag", proc.returncode == 0 and result.get("success") is True and meta.get("image_ref") == stag, "exit=%d success=%s image=%s base=%s" % (proc.returncode, result.get("success"), meta.get("image_ref"), meta.get("base_image")))
    export_dir = work / "export"; export_dir.mkdir()
    created = run(["docker", "create", "--name", "lp-internal-static-export", stag], timeout=30)
    copied = run(["docker", "cp", "lp-internal-static-export:/app/.", str(export_dir)], timeout=30)
    subprocess.run(["docker", "rm", "-f", "lp-internal-static-export"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    exported = sorted(str(p.relative_to(export_dir)) for p in export_dir.rglob("*") if p.is_file())
    record("adapter_static_files_exportable_from_app", created.returncode == 0 and copied.returncode == 0 and (export_dir / "index.html").exists() and (export_dir / "assets/app.css").exists(), "docker cp /app/. files=%s" % exported)
    ok, ev = probe("lp-internal-static", stag, "Static export", read_only=True)
    record("adapter_static_image_run_and_probe", ok, ev)

    escape_path = work / "delegated-escape.txt"
    bad = {"job_id": "security-job-1", "files": {"../delegated-escape.txt": "bad", "index.html": "<h1>x</h1>"}, "framework": "static", "is_static": True, "memory_mb": 256, "cpu_millis": 500, "timeout_secs": 60}
    proc = run([str(BIN), "lingoql", "build-request", "-", "--output", str(work / "bad-out")], env=env, input_text=json.dumps(bad))
    try: data = json.loads(proc.stdout)
    except Exception: data = {}
    record("adapter_path_traversal_rejected", proc.returncode != 0 and data.get("success") is False and not escape_path.exists(), "exit=%d success=%s escape_exists=%s" % (proc.returncode, data.get("success"), escape_path.exists()))

    for t in [tag, stag]:
        subprocess.run(["docker", "image", "rm", "-f", t], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    report = {"generated_at": datetime.now(timezone.utc).isoformat(), "binary": str(BIN).replace(str(ROOT), "$REPO"), "total": len(CHECKS), "passed": sum(1 for c in CHECKS if c["passed"]), "checks": CHECKS}
    REPORT.parent.mkdir(parents=True, exist_ok=True); REPORT.write_text(json.dumps(report, indent=2) + "\n")
    print("\n%d/%d internal adapter readiness checks passed; evidence: %s" % (report["passed"], report["total"], REPORT.parent.relative_to(ROOT)))
    shutil.rmtree(work, ignore_errors=True)
    if report["passed"] != report["total"]: sys.exit(1)

if __name__ == "__main__":
    main()
