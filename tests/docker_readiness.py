#!/usr/bin/env python3
"""End-to-end container readiness tests for standalone LingoPack.

Covers: Docker CLI image archive, daemon-only tagged image, Node HTTP service
build+run+probe, Python HTTP service build+run+probe, static nginx image
build+run+probe, and extraction of static files from /app for object-storage
(S3/R2/GCS) uploads.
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
IMAGES = {e["const"]: e["value"] for e in json.loads((ROOT / "tools/upgrade-config.json").read_text(encoding="utf-8"))["images"]}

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
    proc = run([str(BIN), "build", str(ROOT / "tests/fixtures/node-cli"), "--backend", "docker", "--format", "docker", "--output", str(out), "--json", "--progress", "none"], env=env)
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
    tag = "demo-node-http-test:latest"
    proc = run([str(BIN), "build", str(ROOT / "tests/services/node-http"), "--backend", "docker", "--format", "docker-daemon", "--docker-tag", tag, "--output", str(out), "--json", "--progress", "none"], env=env)
    try: data = json.loads(proc.stdout)
    except Exception: data = {}
    meta = json.loads((out / "metadata/docker-image.json").read_text()) if (out / "metadata/docker-image.json").exists() else {}
    record("node_http_daemon_tag_build", proc.returncode == 0 and data.get("success") is True and meta.get("image_ref") == tag and meta.get("format") == "docker-daemon" and not (out / "image.tar").exists(), "exit=%d image=%s format=%s archive_present=%s" % (proc.returncode, meta.get("image_ref"), meta.get("format"), (out / "image.tar").exists()))
    ok, evidence = probe_container("lp-ready-node-http", tag)
    record("node_http_image_run_and_probe", ok and "hello from node http" in evidence, evidence)

    # 3. Python HTTP service: daemon-only custom tag, run, probe
    out = work / "python-http-out"
    tag = "demo-python-http-test:latest"
    proc = run([str(BIN), "build", str(ROOT / "tests/services/python-http"), "--backend", "docker", "--format", "docker-daemon", "--docker-tag", tag, "--output", str(out), "--json", "--progress", "none"], env=env)
    try: data = json.loads(proc.stdout)
    except Exception: data = {}
    meta = json.loads((out / "metadata/docker-image.json").read_text()) if (out / "metadata/docker-image.json").exists() else {}
    record("python_http_daemon_tag_build", proc.returncode == 0 and data.get("success") is True and meta.get("image_ref") == tag, "exit=%d image=%s base=%s" % (proc.returncode, meta.get("image_ref"), meta.get("base_image")))
    ok, evidence = probe_container("lp-ready-python-http", tag)
    record("python_http_image_run_and_probe", ok and "hello from python http" in evidence, evidence)

    # 4. Static site: nginx image, read-only container, probe index
    out = work / "static-out"
    tag = "demo-static-test:latest"
    proc = run([str(BIN), "build", str(ROOT / "tests/fixtures/static-site"), "--backend", "docker", "--format", "docker-daemon", "--docker-tag", tag, "--output", str(out), "--json", "--progress", "none"], env=env)
    try: data = json.loads(proc.stdout)
    except Exception: data = {}
    meta = json.loads((out / "metadata/docker-image.json").read_text()) if (out / "metadata/docker-image.json").exists() else {}
    record("static_site_nginx_image_build", proc.returncode == 0 and data.get("success") is True and meta.get("base_image") == IMAGES["STATIC_IMAGE"], "exit=%d image=%s base=%s" % (proc.returncode, meta.get("image_ref"), meta.get("base_image")))
    ok, evidence = probe_container("lp-ready-static", tag, read_only=True)
    record("static_site_image_run_and_probe", ok and "LingoPack static fixture" in evidence, evidence)

    # 5. Static site image: files must also be available at /app for S3-style exports.
    export_tag = "demo-static-test:latest"
    export_dir = work / "static-export"
    export_dir.mkdir()
    created = run(["docker", "create", "--name", "lp-ready-static-export", export_tag], timeout=30)
    copied = run(["docker", "cp", "lp-ready-static-export:/app/.", str(export_dir)], timeout=30)
    subprocess.run(["docker", "rm", "-f", "lp-ready-static-export"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    exported_files = sorted(str(p.relative_to(export_dir)) for p in export_dir.rglob("*") if p.is_file())
    html_ok = (export_dir / "index.html").exists() and "LingoPack static fixture" in (export_dir / "index.html").read_text(errors="replace")
    css_ok = (export_dir / "style.css").exists()
    config_leaked = any(name.endswith("nginx.conf") or name.startswith(".lingopack") for name in exported_files)
    record("static_site_files_exportable_for_object_storage", created.returncode == 0 and copied.returncode == 0 and html_ok and css_ok and not config_leaked, "docker cp /app/. files=%s html=%s css=%s config_leaked=%s" % (exported_files, html_ok, css_ok, config_leaked))
    shutil.rmtree(export_dir, ignore_errors=True)

    # 6. A directory-format static build has an uploadable payload root (out/artifact/).
    out = work / "static-dir-out"
    proc = run([str(BIN), "build", str(ROOT / "tests/fixtures/static-site"), "--backend", "docker", "--format", "static-directory", "--output", str(out), "--json", "--progress", "none"], env=env)
    try: data = json.loads(proc.stdout)
    except Exception: data = {}
    payload_ok = (out / "artifact/index.html").exists() and (out / "artifact/style.css").exists()
    record("static_site_directory_payload_for_upload", proc.returncode == 0 and data.get("success") is True and payload_ok, "exit=%d artifact/index.html=%s artifact/style.css=%s (upload root: %s/artifact/)" % (proc.returncode, (out / "artifact/index.html").exists(), (out / "artifact/style.css").exists(), out.name))

    # Cleanup test images.
    for tag in ["lingopack/node-cli:latest", "demo-node-http-test:latest", "demo-python-http-test:latest", "demo-static-test:latest"]:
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
