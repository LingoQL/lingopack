#!/usr/bin/env python3
"""Docker backend checks: the default Go, Rust and Java images can build and run
their fixtures, and cancelling a build removes its container.

Usage: docker_toolchains.py [lingopack-binary]
Images must be pulled first: golang:1-bookworm, rust:1-bookworm,
eclipse-temurin:21-jdk.
"""
import json
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BIN = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else ROOT / "target" / "release" / "lingopack"
CHECKS = []


def record(name, ok, evidence):
    CHECKS.append(bool(ok))
    print(("PASS " if ok else "FAIL ") + name + " - " + evidence, flush=True)


def run(argv, env=None, timeout=360):
    return subprocess.run(argv, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=timeout)


def build_containers():
    out = run(["docker", "ps", "-a", "--filter", "name=^/?lingopack-[0-9a-f]{12}$", "--format", "{{.Names}}"], timeout=30)
    return set(out.stdout.split())


def check_fixture(language, env, work):
    tag = "lingopack-test-%s:%d" % (language, os.getpid())
    proc = run([str(BIN), "build", str(ROOT / "tests" / "fixtures" / (language + "-cli")), "--backend", "docker",
                "--format", "docker-daemon", "--docker-tag", tag, "--output", str(work / (language + "-out")),
                "--json", "--progress", "none", "--timeout", "240"], env=env)
    try:
        data = json.loads(proc.stdout)
    except ValueError:
        data = {}
    ok = proc.returncode == 0 and data.get("success") is True
    detail = "" if ok else " " + json.dumps(data.get("error")) + " " + proc.stderr[-1500:]
    record(language + "_default_image_build", ok, "exit=%d%s" % (proc.returncode, detail))
    if ok:
        ran = run(["docker", "run", "--rm", "--network", "none", tag], timeout=60)
        record(language + "_exported_image_run", ran.returncode == 0 and "hello from %s fixture" % language in ran.stdout,
               "exit=%d stdout=%r stderr=%r" % (ran.returncode, ran.stdout.strip()[:200], ran.stderr.strip()[-300:]))
        run(["docker", "image", "rm", "-f", tag], timeout=60)


def check_cancel(env, work):
    project = work / "slow"
    project.mkdir()
    (project / "lingopack.toml").write_text(
        '[application]\nname = "slow"\n[build]\ncommand = "sleep 120"\n'
        '[artifacts]\ndirectory = "out"\n[start]\ncommand = "out/run"\nkind = "cli"\n', encoding="utf-8")
    before = build_containers()
    proc = subprocess.Popen([str(BIN), "build", str(project), "--backend", "docker", "--image", "golang:1-bookworm",
                             "--output", str(work / "slow-out"), "--json", "--progress", "none"],
                            env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    started = set()
    deadline = time.monotonic() + 30
    while not started and proc.poll() is None and time.monotonic() < deadline:
        time.sleep(0.2)
        started = build_containers() - before
    time.sleep(1)
    proc.send_signal(signal.SIGINT)
    try:
        out, err = proc.communicate(timeout=30)
    except subprocess.TimeoutExpired:
        proc.kill()
        out, err = proc.communicate()
    left = build_containers() & started
    record("cancel_removes_container", started and proc.returncode not in (0, -signal.SIGKILL) and not left,
           "started=%d exit=%s left_running=%d%s" % (len(started), proc.returncode, len(left), "" if started else " " + (out + err)[-800:]))
    for name in left:
        run(["docker", "rm", "-f", name], timeout=60)


def main():
    work = Path(tempfile.mkdtemp(prefix="lingopack-docker-toolchains-"))
    env = {k: os.environ[k] for k in ["PATH", "HOME", "USER", "DOCKER_HOST", "DOCKER_CONFIG", "XDG_RUNTIME_DIR"] if k in os.environ}
    env.update({
        "LINGOPACK_CACHE_DIR": str(work / "cache"),
        "LINGOPACK_STATE_DIR": str(work / "state"),
        "LINGOPACK_SIGNING_KEY_FILE": str(work / "signing.key"),
    })
    try:
        for language in ("go", "rust", "java"):
            check_fixture(language, env, work)
        check_cancel(env, work)
    finally:
        shutil.rmtree(work, ignore_errors=True)
    print("%d/%d docker toolchain checks passed" % (sum(CHECKS), len(CHECKS)))
    sys.exit(0 if all(CHECKS) else 1)


if __name__ == "__main__":
    main()
