#!/usr/bin/env python3
"""Adversarial regression harness for LingoPack security claims (macOS/Linux).

Every check executes the real CLI against generated projects. Results in this
report are observations from this run only; they are not a security audit.
"""
import http.server
import json
import os
import shutil
import socketserver
import subprocess
import sys
import tempfile
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
BIN = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else ROOT / "target" / "debug" / "lingopack"
REPORT = Path(sys.argv[2]).resolve() if len(sys.argv) > 2 else ROOT / "reports" / "security-test-evidence.json"

class Quiet(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = b"loopback-ok"
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def log_message(self, *args):
        pass

def run(args, env, timeout=180, input_text=None):
    proc = subprocess.run([str(BIN)] + args, env=env, input=input_text, text=True,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=timeout)
    return proc

def parsed(proc):
    try:
        return json.loads(proc.stdout)
    except Exception:
        return None

def project(root, name, files, config=None):
    path = root / name
    path.mkdir(parents=True, exist_ok=True)
    for rel, data in files.items():
        target = path / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(data, encoding="utf-8")
    if config:
        (path / "lingopack.toml").write_text(config, encoding="utf-8")
    return path

def custom_config(command, timeout=None, artifacts="out"):
    lines = ["[application]", 'name = "security-probe"', "[build]", "command = " + json.dumps(command), "[artifacts]", 'directory = "' + artifacts + '"', "[start]", 'command = "out/run"', 'kind = "cli"']
    if timeout is not None:
        lines += ["[resources]", "timeout = %d" % timeout]
    return "\n".join(lines) + "\n"

def main():
    work = Path(tempfile.mkdtemp(prefix="lingopack-security-"))
    base_env = {k: os.environ[k] for k in ["PATH", "HOME", "USER", "TMPDIR", "LANG"] if k in os.environ}
    # Pin a deterministic native backend; the default Auto prefers Docker when a
    # daemon is reachable, while this harness exercises host sandboxes.
    default_backend = "sandbox-exec" if sys.platform == "darwin" else ("bubblewrap" if sys.platform.startswith("linux") else "docker")
    test_backend = os.environ.get("LINGOPACK_TEST_BACKEND", default_backend)
    base_env.update({"LINGOPACK_BACKEND": test_backend, "LINGOPACK_CACHE_DIR": str(work / "cache"), "LINGOPACK_STATE_DIR": str(work / "state"), "LINGOPACK_SIGNING_KEY_FILE": str(work / "signing.key")})
    checks = []
    def record(name, passed, evidence):
        checks.append({"name": name, "passed": bool(passed), "evidence": evidence})
        print(("PASS " if passed else "FAIL ") + name + " — " + evidence)

    # Start a loopback HTTP server on the host (outside the build workspace).
    server = socketserver.TCPServer(("127.0.0.1", 0), Quiet)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    # 1. Host file read must be denied in hardened mode.
    sentinel = work / "host-secret.txt"
    sentinel.write_text("HOST-SENTINEL-DO-NOT-READ", encoding="utf-8")
    p = project(work, "host-read", {"lingopack.toml": custom_config("mkdir -p out && cat '%s' > out/leak.txt && echo ok > out/run && chmod +x out/run" % sentinel)})
    proc = run(["build", str(p), "--output", str(work / "host-read-out"), "--json", "--progress", "none"], base_env)
    data = parsed(proc) or {}
    record("hardened_host_file_read_denied", proc.returncode != 0 and not (work / "host-read-out" / "artifact").exists() and "HOST-SENTINEL-DO-NOT-READ" not in proc.stdout + proc.stderr,
           "exit=%d code=%s; artifact_exists=%s; sentinel_not_in_output=%s" % (proc.returncode, (data.get("error") or {}).get("code"), (work / "host-read-out" / "artifact").exists(), "HOST-SENTINEL-DO-NOT-READ" not in proc.stdout + proc.stderr))

    # 2. Host file write must be denied in hardened mode.
    outside_dir = work / "outside-target"
    outside_dir.mkdir()
    escaped = outside_dir / "escaped.txt"
    p = project(work, "host-write", {"lingopack.toml": custom_config("mkdir -p out && echo escaped > '%s' && echo ok > out/run && chmod +x out/run" % escaped)})
    proc = run(["build", str(p), "--output", str(work / "host-write-out"), "--json", "--progress", "none"], base_env)
    data = parsed(proc) or {}
    record("hardened_host_file_write_denied", proc.returncode != 0 and not escaped.exists(), "exit=%d code=%s; escaped_file_exists=%s" % (proc.returncode, (data.get("error") or {}).get("code"), escaped.exists()))

    # 3. Network is denied by default even for loopback.
    p = project(work, "network-deny", {"lingopack.toml": custom_config("mkdir -p out && /usr/bin/curl -fsS --max-time 4 http://127.0.0.1:%d/ > out/leak.txt && echo ok > out/run && chmod +x out/run" % port)})
    proc = run(["build", str(p), "--output", str(work / "network-deny-out"), "--json", "--progress", "none"], base_env)
    data = parsed(proc) or {}
    record("hardened_network_denied", proc.returncode != 0, "exit=%d code=%s" % (proc.returncode, (data.get("error") or {}).get("code")))

    # 4. Explicit networked profile allows public network (verified with loopback reachability).
    proc = run(["build", str(p), "--output", str(work / "network-allow-out"), "--json", "--progress", "none", "--security-profile", "networked"], base_env)
    data = parsed(proc) or {}
    if test_backend != "bubblewrap":
        # Seatbelt and Docker can enforce both deny and explicit allow.
        record("networked_profile_allows_network", proc.returncode == 0 and data.get("success") is True and data.get("backend") == test_backend,
               "exit=%d success=%s backend=%s" % (proc.returncode, data.get("success"), data.get("backend")))
    else:
        # The default Linux Bubblewrap backend deliberately cannot enforce an
        # allow-network policy and must fail closed instead of running with
        # broader access. Networked Linux builds require the OCI backend.
        record("networked_profile_fails_closed_on_deny_only_backend", proc.returncode != 0 and data.get("success") is not True,
               "exit=%d success=%s code=%s (Bubblewrap cannot enforce allow; fails closed; use OCI backend for networked Linux builds)" % (proc.returncode, data.get("success"), (data.get("error") or {}).get("code")))

    # 5. Secrets in build environment are redacted from logs and blocked from artifacts.
    secret = "lp-secret-" + os.urandom(12).hex()
    secret_env = dict(base_env); secret_env["LINGOPACK_SECRET_PROBE_TOKEN"] = secret
    p = project(work, "secret-probe", {"lingopack.toml": custom_config("mkdir -p out && echo ok > out/run && chmod +x out/run && printf '%s' \"$PROBE_TOKEN\" > out/leaked.txt && printf '%s' \"$PROBE_TOKEN\" >&2")})
    proc = run(["build", str(p), "--output", str(work / "secret-out"), "--json", "--progress", "none"], secret_env)
    data = parsed(proc) or {}
    artifact_exists = (work / "secret-out" / "artifact").exists()
    leaked_in_artifact = any(secret in f.read_text(errors="ignore") for f in (work / "secret-out").rglob("*") if f.is_file())
    record("secret_redacted_and_excluded_from_artifact", proc.returncode != 0 and secret not in proc.stdout + proc.stderr and not leaked_in_artifact,
           "exit=%d code=%s; secret_in_process_output=%s; secret_in_exported_output=%s" % (proc.returncode, (data.get("error") or {}).get("code"), secret in proc.stdout + proc.stderr, leaked_in_artifact))

    # 6. External symlinks in the source tree are rejected before snapshotting.
    p = project(work, "symlink-escape", {"lingopack.toml": custom_config("mkdir -p out && echo ok > out/run && chmod +x out/run")})
    try:
        os.symlink(str(sentinel), str(p / "external-link"))
    except OSError as exc:
        record("external_source_symlink_rejected", False, "could not create symlink: %s" % exc)
    else:
        proc = run(["build", str(p), "--output", str(work / "symlink-out"), "--json", "--progress", "none"], base_env)
        data = parsed(proc) or {}
        record("external_source_symlink_rejected", proc.returncode != 0, "exit=%d code=%s" % (proc.returncode, (data.get("error") or {}).get("code")))

    # 7. LingoQL delegated source path traversal is rejected and writes nothing outside.
    escape_path = work / "delegated-escape.txt"
    request = {"job_id": "security-job-1", "files": {"../delegated-escape.txt": "bad", "index.html": "<h1>x</h1>"}, "framework": "static", "is_static": True, "memory_mb": 256, "cpu_millis": 500, "timeout_secs": 60}
    proc = run(["lingoql", "build-request", "-", "--output", str(work / "delegated-out")], base_env, input_text=json.dumps(request))
    data = parsed(proc) or {}
    record("lingoql_path_traversal_rejected", proc.returncode != 0 and data.get("success") is False and not escape_path.exists(),
           "exit=%d result_success=%s code=%s; escape_file_exists=%s" % (proc.returncode, data.get("success"), (data.get("errors") or [{}])[0].get("code"), escape_path.exists()))

    # 8. Build timeout terminates a sleeping process and fails closed.
    p = project(work, "timeout", {"lingopack.toml": custom_config("sleep 20 && mkdir -p out && echo ok > out/run && chmod +x out/run", timeout=1)})
    started = time.time()
    proc = run(["build", str(p), "--output", str(work / "timeout-out"), "--json", "--progress", "none"], base_env, timeout=45)
    elapsed = time.time() - started
    data = parsed(proc) or {}
    record("stage_timeout_enforced", proc.returncode != 0 and elapsed < 15, "exit=%d code=%s; elapsed=%.2fs" % (proc.returncode, (data.get("error") or {}).get("code"), elapsed))

    # 9. Artifact tampering is detected by independent verification.
    p = project(work, "verify-probe", {"index.html": "<!doctype html><h1>verify me</h1>", "lingopack.toml": '[application]\nname = "verify-probe"\n'})
    out = work / "verify-probe-out"
    proc = run(["build", str(p), "--output", str(out), "--json", "--progress", "none"], base_env)
    data = parsed(proc) or {}
    built = proc.returncode == 0
    clean_verify = None
    tamper_verify = None
    if built:
        clean = run(["verify", str(out), "--json"], base_env)
        clean_verify = clean.returncode == 0 and (parsed(clean) or {}).get("success") is True
        (out / "artifact" / "index.html").write_text("tampered", encoding="utf-8")
        tampered = run(["verify", str(out), "--json"], base_env)
        tamper_verify = tampered.returncode != 0 and (parsed(tampered) or {}).get("success") is False
    record("artifact_tamper_detected", built and bool(clean_verify) and bool(tamper_verify), "build_exit=%d; clean_verify=%s; tampered_verify_detected=%s" % (proc.returncode, clean_verify, tamper_verify))

    # 10. Hardened policy rejects an explicit request for trusted bare metal without operator authorization.
    proc = run(["build", str(p), "--output", str(work / "bare-out"), "--json", "--progress", "none", "--security-profile", "trusted-bare-metal", "--backend", "bare-metal"], base_env)
    data = parsed(proc) or {}
    record("bare_metal_requires_operator_authorization", proc.returncode != 0, "exit=%d code=%s" % (proc.returncode, (data.get("error") or {}).get("code")))

    # 11. Repository configuration cannot enable network or weaken policy.
    p = project(work, "repo-weaken", {"main.py": "print('x')\n", "lingopack.toml": '[security]\nnetwork = "allow"\nprofile = "networked"\n'})
    proc = run(["plan", str(p), "--json"], base_env)
    plan = parsed(proc)
    network = None
    if proc.returncode == 0 and isinstance(plan, dict):
        network = plan.get("security", {}).get("network")
    record("repository_cannot_weaken_policy", proc.returncode == 0 and network == "deny", "exit=%d effective_plan_network=%s" % (proc.returncode, network))

    # 12. No-new-privileges / non-root execution evidence from artifacts.
    proc = run(["build", str(p), "--output", str(work / "policy-out"), "--json", "--progress", "none"], base_env)
    data = parsed(proc) or {}
    report_path = work / "policy-out" / "metadata" / "security-report.json"
    report = json.loads(report_path.read_text()) if report_path.exists() else {}
    configured = report.get("configured", {})
    record("security_report_records_non_root_hardened_isolation", proc.returncode == 0 and configured.get("network_policy") == "deny" and configured.get("non_root_required") is True and configured.get("no_new_privileges") is True,
           "exit=%d network=%s non_root=%s no_new_privileges=%s configured_backend=%s host_enforcement=%s" % (proc.returncode, configured.get("network_policy"), configured.get("non_root_required"), configured.get("no_new_privileges"), configured.get("execution_backend"), report.get("host_enforcement", {}).get("status")))

    server.shutdown()
    server.server_close()
    summary = {"generated_at": datetime.now(timezone.utc).isoformat(), "binary": str(BIN), "platform": sys.platform, "total": len(checks), "passed": sum(1 for c in checks if c["passed"]), "failed": sum(1 for c in checks if not c["passed"]), "checks": checks}
    REPORT.parent.mkdir(parents=True, exist_ok=True)
    REPORT.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    print("\n%d/%d security checks passed; evidence saved to %s" % (summary["passed"], summary["total"], REPORT))
    if summary["failed"]:
        sys.exit(1)

if __name__ == "__main__":
    main()
