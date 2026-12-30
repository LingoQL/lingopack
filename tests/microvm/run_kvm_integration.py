#!/usr/bin/env python3
"""Linux KVM integration harness for the LingoPack Firecracker backend.

This script is intentionally gated on real KVM (/dev/kvm) and provisioning
(Firecracker binary, kernel, rootfs with guest-init). It validates boot,
command execution, artifact export/verification, timeout termination,
cancellation cleanup, host isolation and resource bounds. Run it on a
KVM-capable Linux runner; macOS developers can only run unit tests.
"""
from __future__ import annotations

import argparse
import json
import os
import platform
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import uuid
from pathlib import Path


def run(cmd, *, env=None, timeout=240, cwd=None):
    started = time.monotonic()
    proc = subprocess.run(
        cmd,
        cwd=cwd,
        env=env,
        text=True,
        capture_output=True,
        timeout=timeout,
    )
    return proc, time.monotonic() - started


def firecracker_processes():
    proc = subprocess.run(
        ["pgrep", "-af", "lingopack-vm-"],
        text=True,
        capture_output=True,
    )
    if proc.returncode != 0:
        return []
    return [line for line in proc.stdout.splitlines() if "firecracker" in line]


def write_project(path: Path, command: str) -> None:
    path.mkdir(parents=True, exist_ok=True)
    (path / "lingopack.toml").write_text(
        "\n".join(
            [
                "schema_version = 1",
                "[application]",
                'name = "microvm-smoke"',
                'version = "1.0.0"',
                'kind = "cli"',
                "[build]",
                f"command = {json.dumps(command)}",
                "[artifacts]",
                'directory = "out"',
                'include = ["out/**"]',
                "[start]",
                'command = "out/result.txt"',
                'kind = "cli"',
                "[security]",
                'profile = "hardened"',
                'network = "deny"',
            ]
        )
        + "\n",
        encoding="utf-8",
    )


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--binary", default="target/release/lingopack")
    parser.add_argument("--firecracker", default=os.environ.get("LINGOPACK_FIRECRACKER_BIN", "firecracker"))
    parser.add_argument("--kernel", default=os.environ.get("LINGOPACK_MICROVM_KERNEL", ""))
    parser.add_argument("--rootfs", default=os.environ.get("LINGOPACK_MICROVM_ROOTFS", ""))
    parser.add_argument("--require", action="store_true", help="fail instead of skipping when KVM prerequisites are absent")
    parser.add_argument("--output", default="")
    args = parser.parse_args()

    report = {"suite": "microvm-kvm-integration", "platform": platform.platform(), "tests": [], "skipped": False}
    missing = []
    if not sys.platform.startswith("linux"):
        missing.append("Linux host required")
    if not Path("/dev/kvm").exists():
        missing.append("/dev/kvm not present")
    elif not os.access("/dev/kvm", os.R_OK | os.W_OK):
        missing.append("/dev/kvm not readable/writable")
    binary = shutil.which(args.binary) if os.sep not in args.binary else args.binary
    if not binary or not Path(binary).is_file():
        missing.append(f"lingopack binary not found: {args.binary}")
    firecracker = shutil.which(args.firecracker) or args.firecracker
    if not Path(firecracker).is_file():
        missing.append(f"firecracker binary not found: {args.firecracker}")
    if not args.kernel or not Path(args.kernel).is_file():
        missing.append("kernel image missing (--kernel or LINGOPACK_MICROVM_KERNEL)")
    if not args.rootfs or not Path(args.rootfs).is_file():
        missing.append("rootfs image missing (--rootfs or LINGOPACK_MICROVM_ROOTFS)")
    if missing:
        report["skipped"] = True
        report["skip_reasons"] = missing
        print(json.dumps(report, indent=2))
        if args.output:
            Path(args.output).write_text(json.dumps(report, indent=2) + "\n")
        return 1 if args.require else 0

    sandbox = Path(tempfile.mkdtemp(prefix="lingopack-kvm-suite-"))
    env = os.environ.copy()
    env.update(
        {
            "LINGOPACK_FIRECRACKER_BIN": firecracker,
            "LINGOPACK_MICROVM_KERNEL": args.kernel,
            "LINGOPACK_MICROVM_ROOTFS": args.rootfs,
            "LINGOPACK_MICROVM_GUEST_AGENT": "v1",
            "LINGOPACK_MICROVM_VCPUS": "2",
            "LINGOPACK_MICROVM_MEMORY_MIB": "2048",
            "LINGOPACK_STATE_DIR": str(sandbox / "state"),
            "LINGOPACK_CACHE_DIR": str(sandbox / "cache"),
            "LINGOPACK_SIGNING_KEY_FILE": str(sandbox / "signing.key"),
        }
    )
    host_sentinel = f"/tmp/lingopack-host-sentinel-{uuid.uuid4().hex}"
    Path(host_sentinel).write_text("host-secret-should-never-be-visible-in-guest", encoding="utf-8")

    def record(name, ok, detail, duration):
        report["tests"].append({"name": name, "passed": bool(ok), "detail": detail, "duration_seconds": round(duration, 3)})
        print(f"{'PASS' if ok else 'FAIL'} {name}: {detail}", flush=True)

    def build(project: Path, out_dir: Path, extra=None, timeout=240, background=False):
        cmd = [
            binary,
            "build",
            str(project),
            "--backend",
            "microvm",
            "--security-profile",
            "hardened",
            "--network",
            "deny",
            "--output",
            str(out_dir),
            "--json",
            "--progress",
            "none",
        ]
        cmd.extend(extra or [])
        if background:
            return subprocess.Popen(cmd, env=env, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True)
        return run(cmd, env=env, timeout=timeout)

    try:
        # 1. Boot, execute, mount workspace and export an artifact, then verify it.
        project = sandbox / "project-smoke"
        write_project(
            project,
            f"mkdir -p out && test ! -e '{host_sentinel}' && test \"$(ls /sys/class/net)\" = lo && printf 'microvm-ok' > out/result.txt",
        )
        out_dir = sandbox / "out-smoke"
        proc, elapsed = build(project, out_dir)
        parsed = {}
        try:
            parsed = json.loads(proc.stdout.strip().splitlines()[-1]) if proc.stdout.strip() else {}
        except Exception:
            parsed = {}
        artifact_ok = False
        artifact_file = out_dir / "artifact" / "out" / "result.txt"
        if artifact_file.is_file():
            artifact_ok = artifact_file.read_text(encoding="utf-8") == "microvm-ok"
        verify_ok = False
        if parsed.get("success") and out_dir.exists():
            verify, _ = run([binary, "verify", str(out_dir), "--json"], env=env, timeout=60)
            verify_ok = verify.returncode == 0
        record(
            "boot-execute-export-verify",
            proc.returncode == 0 and parsed.get("success") is True and artifact_ok and verify_ok,
            f"exit={proc.returncode} artifact={artifact_ok} verify={verify_ok} stderr={proc.stderr[-400:]}",
            elapsed,
        )

        # 2. Guest disk quota is independent of guest cooperation: a 64 MiB write under a 32 MiB --disk must stop at quota.
        project_disk = sandbox / "project-disk"
        write_project(
            project_disk,
            "mkdir -p out && (dd if=/dev/zero of=/workspace/out/big bs=1M count=64 2>/dev/null || true) && stat -c%s /workspace/out/big > out/result.txt && printf done > out/done.txt",
        )
        out_disk = sandbox / "out-disk"
        proc, elapsed = build(project_disk, out_disk, extra=["--disk", "32MiB", "--timeout", "120"])
        disk_ok = False
        try:
            payload = json.loads(proc.stdout.strip().splitlines()[-1])
            if proc.returncode == 0 and payload.get("success"):
                size = int((out_disk / "artifact" / "out" / "result.txt").read_text().strip())
                disk_ok = 0 < size <= 32 * 1024 * 1024
        except Exception:
            disk_ok = False
        record("disk-quota-enforced", disk_ok, f"exit={proc.returncode} stderr={proc.stderr[-400:]}", elapsed)

        # 3. Output flood is bounded and timeout kills the VM with no leftover process.
        project_flood = sandbox / "project-flood"
        write_project(project_flood, "while true; do head -c 65536 /dev/zero | tr '\\0' x; done")
        out_flood = sandbox / "out-flood"
        proc, elapsed = build(project_flood, out_flood, extra=["--timeout", "3"])
        leftovers = firecracker_processes()
        record(
            "timeout-output-flood-cleanup",
            proc.returncode != 0 and elapsed < 45 and not leftovers,
            f"exit={proc.returncode} elapsed={elapsed:.2f}s leftovers={leftovers}",
            elapsed,
        )

        # 4. Cancelling the CLI kills the VM and leaves no temp process behind.
        project_cancel = sandbox / "project-cancel"
        write_project(project_cancel, "sleep 120")
        child = build(project_cancel, sandbox / "out-cancel", extra=["--timeout", "180"], background=True)
        started = time.monotonic()
        saw_vm = False
        while time.monotonic() - started < 15:
            if firecracker_processes():
                saw_vm = True
                break
            if child.poll() is not None:
                break
            time.sleep(0.1)
        os.killpg(child.pid, signal.SIGINT)
        try:
            child.communicate(timeout=20)
        except subprocess.TimeoutExpired:
            os.killpg(child.pid, signal.SIGKILL)
            child.communicate()
        time.sleep(0.5)
        leftovers = firecracker_processes()
        record(
            "cancellation-cleanup",
            saw_vm and child.returncode != 0 and not leftovers,
            f"exit={child.returncode} saw_vm={saw_vm} leftovers={leftovers}",
            time.monotonic() - started,
        )

        # 5. No network device and no host sentinel visible inside the guest (smoke also checks sentinel).
        project_net = sandbox / "project-network"
        write_project(project_net, "mkdir -p out && (ls /sys/class/net > out/interfaces.txt) && (test ! -e /sys/class/net/eth0 && echo no-eth0 > out/noeth0.txt) || true")
        proc, elapsed = build(project_net, sandbox / "out-network")
        net_ok = False
        try:
            payload = json.loads(proc.stdout.strip().splitlines()[-1])
            if proc.returncode == 0 and payload.get("success"):
                net_ok = (sandbox / "out-network" / "artifact" / "out" / "noeth0.txt").is_file()
        except Exception:
            net_ok = False
        record("no-network-device", net_ok, f"exit={proc.returncode} stderr={proc.stderr[-300:]}", elapsed)
    finally:
        try:
            os.unlink(host_sentinel)
        except OSError:
            pass
        shutil.rmtree(sandbox, ignore_errors=True)

    passed = sum(1 for t in report["tests"] if t["passed"])
    report["passed"] = passed
    report["failed"] = len(report["tests"]) - passed
    report["all_passed"] = report["failed"] == 0
    print(json.dumps(report, indent=2))
    if args.output:
        Path(args.output).write_text(json.dumps(report, indent=2) + "\n")
    return 0 if report["all_passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
