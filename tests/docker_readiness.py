#!/usr/bin/env python3
"""End-to-end container readiness tests for LingoPack.

Covers: Docker CLI image archive, daemon-only tagged image, Node HTTP service
build+run+probe, Python HTTP service build+run+probe, static nginx image
build+run+probe, and the LingoQL RainbowBuild adapter producing a runnable
Docker image under the LingoQL-compatible tag.
"""
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BIN = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else ROOT / "target" / "release" / "lingopack"
REPORT = Path(sys.argv[2]).resolve() if len(sys.argv) > 2 else ROOT / "reports" / "docker-readiness-evidence.json"
CHECKS = []

def record(name, ok, evidence):
    CHECKS.append({"name": name, "passed": bool(ok), "evidence": evidence})
    print(("PASS " if ok else "FAIL ") + name + " — " + evidence)

def run(argv, env=None, timeout=240):
    return subprocess.run(argv, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=timeout)

def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port

def probe_container(name, image, path="/", read_only=False):
    subprocess.run(["docker", "rm", "-f", name], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    port = free_port()
    cmd = ["docker", "run", "-d", "--name", name, "--cap-drop", "ALL", "--security-opt", "no-new-privileges=true", "--memory", "512m", "--memory-swap", "512m", "--cpus", "1", "--pids-limit", "256", "-p", "127.0.0.1:%d:3000" % port, "-e", "PORT=3000", "-e", "HOST=0.0.0.0"]
    if read_only:
        cmd += ["--read-only", "--tmpfs", "/tmp:rw,size=64m"]
    cmd.append(image)
    started = run(cmd, timeout=60)
    if started.returncode != 0:
        return False, "docker run failed: %s" % started.stderr.strip()[:300]
    body = None
    for _ in range(40):
        try:
            with urllib.request.urlopen("http://127.0.0.1:%d%s" % (port, path), timeout=1) as response:
                body = response.read().decode("utf-8", errors="replace")
                break
        except Exception:
            time.sleep(0.5)
    state = run(["docker", "inspect", "-f", "{{.State.Status}} exit={{.State.ExitCode}}", name], timeout=20).stdout.strip()
    logs = run(["docker", "logs", name], timeout=20)
    subprocess.run(["docker", "rm", "-f", name], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    if body is None:
        return False, "probe failed (port=%d state=%s logs=%s)" % (port, state, (logs.stdout + logs.stderr).strip()[-300:])
    return True, "GET http://127.0.0.1:%d%s -> %r; state=%s" % (port, path, body.strip()[:160], state)

def base_env(work):
    env = {k: os.environ[k] for k in ["PATH", "HOME", "USER", "DOCKER_HOST", "DOCKER_CONFIG", "TMPDIR", "LANG"] if k in os.environ}
    env.update({
        "LINGOPACK_BACKEND": "docker",
        "LINGOPACK_CACHE_DIR": str(work / "cache"),
        "LINGOPACK_STATE_DIR": str(work / "state"),
        "LINGOPACK_SIGNING_KEY_FILE": str(work / "signing.key"),
    })
    return env

def main():
    work = Path(tempfile.mkdtemp(prefix="lingopack-docker-readiness-"))
    env = base_env(work)

    # 1. Node CLI: archive export, verify, load, run
    out = work / "node-cli-out"
    proc = run([str(BIN), "build", str(ROOT / "tests/fixtures/node-cli"), "--backend", "docker", "--image", "node:22-bookworm", "--format", "docker", "--output", str(out), "--json", "--progress", "none"], env=env)
    try: data = json.loads(proc.stdout)
    except Exception: data = {}
    meta = json.loads((out / "metadata/docker-image.json").read_text()) if (out / "metadata/docker-image.json").exists() else {}
    record("node_cli_container_build", proc.returncode == 0 and data.get("success") is True and data.get("backend") == "docker", "exit=%d backend=%s image=%s" % (proc.returncode, data.get("backend"), meta.get("image_ref")))
    verify = run([str(BIN), "verify", str(out), "--json"], env=env)
    record("node_cli_image_archive_verify", verify.returncode == 0, "verify exit=%d archive=%d bytes" % (verify.returncode, (out / "image.tar").stat().st_size if (out / "image.tar").exists() else 0))
    load = run(["docker", "load", "-i", str(out / "image.tar")])
    record("node_cli_image_archive_load", load.returncode == 0, (load.stdout + load.stderr).strip().splitlines()[-1] if (load.stdout + load.stderr).strip() else "")
    cli_run = run(["docker", "run", "--rm", "--network", "none", "lingopack/node-cli:latest"], timeout=60)
    record("node_cli_image_run", cli_run.returncode == 0 and "hello from node fixture" in cli_run.stdout, "exit=%d stdout=%r" % (cli_run.returncode, cli_run.stdout.strip()))

    # 2. Node HTTP service: daemon-only custom tag, run, probe
    out = work / "node-http-out"
    tag = "rainbow-build-node-http-test:latest"
    proc = run([str(BIN), "build", str(ROOT / "tests/services/node-http"), "--backend", "docker", "--image", "node:22-bookworm", "--format", "docker-daemon", "--docker-tag", tag, "--output", str(out), "--json", "--progress", "none"], env=env)
    try: data = json.loads(proc.stdout)
    except Exception: data = {}
    meta = json.loads((out / "metadata/docker-image.json").read_text()) if (out / "metadata/docker-image.json").exists() else {}
    record("node_http_daemon_tag_build", proc.returncode == 0 and data.get("success") is True and meta.get("image_ref") == tag and meta.get("format") == "docker-daemon" and not (out / "image.tar").exists(), "exit=%d image=%s format=%s archive_present=%s" % (proc.returncode, meta.get("image_ref"), meta.get("format"), (out / "image.tar").exists()))
    ok, evidence = probe_container("lp-ready-node-http", tag)
    record("node_http_image_run_and_probe", ok and "hello from node http" in evidence, evidence)

    # 3. Python HTTP service: daemon-only custom tag, run, probe
    out = work / "python-http-out"
    tag = "rainbow-build-python-http-test:latest"
    proc = run([str(BIN), "build", str(ROOT / "tests/services/python-http"), "--backend", "docker", "--image", "python:3.12-bookworm", "--format", "docker-daemon", "--docker-tag", tag, "--output", str(out), "--json", "--progress", "none"], env=env)
    try: data = json.loads(proc.stdout)
    except Exception: data = {}
    meta = json.loads((out / "metadata/docker-image.json").read_text()) if (out / "metadata/docker-image.json").exists() else {}
    record("python_http_daemon_tag_build", proc.returncode == 0 and data.get("success") is True and meta.get("image_ref") == tag, "exit=%d image=%s base=%s" % (proc.returncode, meta.get("image_ref"), meta.get("base_image")))
    ok, evidence = probe_container("lp-ready-python-http", tag)
    record("python_http_image_run_and_probe", ok and "hello from python http" in evidence, evidence)

    # 4. Static site: nginx image, read-only container, probe index
    out = work / "static-out"
    tag = "rainbow-build-static-test:latest"
    proc = run([str(BIN), "build", str(ROOT / "tests/fixtures/static-site"), "--backend", "docker", "--format", "docker-daemon", "--docker-tag", tag, "--output", str(out), "--json", "--progress", "none"], env=env)
    try: data = json.loads(proc.stdout)
    except Exception: data = {}
    meta = json.loads((out / "metadata/docker-image.json").read_text()) if (out / "metadata/docker-image.json").exists() else {}
    record("static_site_nginx_image_build", proc.returncode == 0 and data.get("success") is True and meta.get("base_image") == "nginx:1.27-alpine", "exit=%d image=%s base=%s" % (proc.returncode, meta.get("image_ref"), meta.get("base_image")))
    ok, evidence = probe_container("lp-ready-static", tag, read_only=True)
    record("static_site_image_run_and_probe", ok and "LingoPack static fixture" in evidence, evidence)

    # 5. LingoQL RainbowBuild adapter producing a runnable Docker image
    job_id = "lingoql-readiness-job-1"
    req = {
        "action": "RainbowBuild",
        "rainbow_build": {
            "job_id": job_id,
            "files": {
                "package.json": (ROOT / "tests/services/node-http/package.json").read_text(),
                "server.js": (ROOT / "tests/services/node-http/server.js").read_text(),
            },
            "framework": "node",
            "cache_key": "client-supplied-ignored",
            "is_static": False,
            "memory_mb": 2048,
            "cpu_millis": 1000,
            "timeout_secs": 120,
        },
    }
    req_path = work / "request.json"
    req_path.write_text(json.dumps(req))
    result_path = work / "result.json"
    out = work / "adapter-out"
    proc = run([str(BIN), "lingoql", "build-request", str(req_path), "--output", str(out), "--result", str(result_path), "--docker", "--image", "node:22-bookworm"], env=env, timeout=300)
    try: result = json.loads(result_path.read_text()) if result_path.exists() else {}
    except Exception: result = {}
    record("lingoql_adapter_docker_build", proc.returncode == 0 and result.get("success") is True and result.get("job_id") == job_id, "exit=%d success=%s message=%r" % (proc.returncode, result.get("success"), result.get("message")))
    adapter_tag = "rainbow-build-%s:latest" % job_id
    meta = json.loads((out / "metadata/docker-image.json").read_text()) if (out / "metadata/docker-image.json").exists() else {}
    record("lingoql_adapter_uses_expected_image_tag", meta.get("image_ref") == adapter_tag, "image_ref=%s expected=%s" % (meta.get("image_ref"), adapter_tag))
    ok, evidence = probe_container("lp-ready-lingoql", adapter_tag)
    record("lingoql_adapter_image_run_and_probe", ok and "hello from node http" in evidence, evidence)

    # Cleanup test images to mimic LingoQL Deploy cleanup.
    for tag in ["lingopack/node-cli:latest", "rainbow-build-node-http-test:latest", "rainbow-build-python-http-test:latest", "rainbow-build-static-test:latest", adapter_tag]:
        subprocess.run(["docker", "image", "rm", "-f", tag], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    report = {"generated_at": datetime.now(timezone.utc).isoformat(), "binary": str(BIN).replace(str(ROOT), "$REPO"), "total": len(CHECKS), "passed": sum(1 for c in CHECKS if c["passed"]), "checks": CHECKS}
    REPORT.parent.mkdir(parents=True, exist_ok=True)
    REPORT.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print("\n%d/%d docker readiness checks passed; evidence: %s" % (report["passed"], report["total"], REPORT))
    shutil.rmtree(work, ignore_errors=True)
    if report["passed"] != report["total"]:
        sys.exit(1)

if __name__ == "__main__":
    main()
