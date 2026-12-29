#!/usr/bin/env python3
"""Standalone fail-closed checks for adapters that cannot run end-to-end here.

These two adapters are deliberately NOT part of tests/run_e2e.py's passing
fixture set on this macOS arm64 host:

* Earthly is rejected at plan time because it requires a container runtime
  socket, which LingoPack deliberately does not expose to untrusted builds.
* Nix cannot be installed on this host without root: /nix is missing, the
  root filesystem is read-only, sudo needs a password, and the official Nix
  2.36.1 installer refuses single-user (--no-daemon) installs on Darwin.

The script runs the real CLI on throwaway Earthfile/flake projects and records
the exact error codes, messages and host facts. It does not weaken or change
the sandbox, and it is not invoked by tests/run_e2e.py.

Usage:
    python3 tests/adapter_blockers.py [path/to/lingopack] [--json-out PATH]

Exit code 0 only when every expectation below is confirmed.
"""
import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def host_env(work):
    default_backend = "sandbox-exec" if sys.platform == "darwin" else ("bubblewrap" if sys.platform.startswith("linux") else "docker")
    env = {k: os.environ[k] for k in ["PATH", "HOME", "USER", "TMPDIR", "LANG"] if k in os.environ}
    env["TMPDIR"] = "/tmp" if Path("/tmp").is_dir() else env.get("TMPDIR", "/tmp")
    env.update({
        "LINGOPACK_BACKEND": os.environ.get("LINGOPACK_TEST_BACKEND", default_backend),
        "LINGOPACK_CACHE_DIR": str(work / "cache"),
        "LINGOPACK_STATE_DIR": str(work / "state"),
        "LINGOPACK_SIGNING_KEY_FILE": str(work / "signing.key"),
    })
    return env


def run_build(binary, project, out_dir, env):
    proc = subprocess.run(
        [str(binary), "build", str(project), "--output", str(out_dir), "--json", "--progress", "none", "--timeout", "120"],
        env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=300,
    )
    try:
        data = json.loads(proc.stdout)
    except Exception:
        data = None
    return proc, data


def write_project(path, files):
    path.mkdir(parents=True, exist_ok=True)
    for name, text in files.items():
        (path / name).write_text(text, encoding="utf-8")
    return path


def earthly_check(binary, work, env):
    project = write_project(work / "earthly-build-system", {
        "Earthfile": "\n".join([
            "VERSION 0.8",
            "",
            "all:",
            "    FROM alpine:3.20",
            "    WORKDIR /app",
            "    COPY app.sh .",
            "    RUN mkdir -p out && cp app.sh out/run && chmod +x out/run",
            "    SAVE ARTIFACT out/run AS LOCAL out/run",
            "",
        ]),
        "app.sh": "#!/bin/sh\necho \"hello from earthly build-system fixture\"\n",
        "lingopack.toml": "\n".join([
            "[application]",
            'name = "earthly-build-system-fixture"',
            "",
            "[artifacts]",
            'include = ["out/run"]',
            "auto_discover = false",
            "",
            "[start]",
            'command = "sh run"',
            'kind = "cli"',
            "",
        ]),
    })
    out_dir = work / "earthly-out"
    proc, data = run_build(binary, project, out_dir, env)
    error = (data or {}).get("error") or {}
    message = error.get("message") or ""
    evidence = {
        "project": str(project),
        "cli_exit_code": proc.returncode,
        "error_code": error.get("code"),
        "error_message": message,
        "output_dir_created": out_dir.exists(),
        "stage_results": (data or {}).get("stage_results"),
        "earthly_binary": shutil.which("earthly"),
    }
    passed = (
        proc.returncode == 2
        and error.get("code") == "invalid_plan"
        and "Earthly requires access to a container runtime socket" in message
        and "deliberately does not expose" in message
        and not out_dir.exists()
        and not (data or {}).get("stage_results")
    )
    return {"name": "earthly_rejected_at_plan_time", "passed": passed, "evidence": evidence}


def nix_host_blocker():
    """Record why Nix cannot be installed on this host, without needing root."""
    nix_binary = shutil.which("nix")
    nix_dir = Path("/nix")
    facts = {
        "nix_on_path": nix_binary,
        "nix_store_dir_exists": nix_dir.exists(),
        "root_read_only": not os.access("/", os.W_OK),
    }
    if not nix_dir.exists():
        try:
            os.mkdir(nix_dir)
            facts["mkdir_nix_result"] = "created"
            os.rmdir(nix_dir)
        except OSError as exc:
            facts["mkdir_nix_result"] = "failed: %s" % (exc.strerror or exc)
    else:
        facts["mkdir_nix_result"] = "not attempted: /nix already exists"
    try:
        sudo = subprocess.run(["sudo", "-n", "true"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=10)
        facts["sudo_noninteractive"] = {"exit_code": sudo.returncode, "stderr": sudo.stderr.strip()[:200]}
    except Exception as exc:
        facts["sudo_noninteractive"] = {"error": str(exc)}
    facts["notes"] = (
        "The official Nix 2.36.1 aarch64-darwin installer (nixos.org/nix/install) rejects "
        "`--no-daemon` with 'Error: --no-daemon installs are no-longer supported on Darwin/macOS!' "
        "and the only supported multi-user install needs sudo (diskutil /nix volume, "
        "LaunchDaemon, dscl build users). Without root there is no /nix store to write."
    )
    return facts


def nix_check(binary, work, env, blocker):
    project = write_project(work / "nix-build-system", {
        "flake.nix": "\n".join([
            "{",
            '  description = "LingoPack Nix build-system fixture";',
            "",
            "  outputs = { self }:",
            "    let system = \"aarch64-darwin\"; in {",
            "      packages.${system}.default = derivation {",
            '        name = "nix-build-system-fixture";',
            "        inherit system;",
            '        builder = "/bin/sh";',
            '        args = [ "-c" "mkdir -p $out && cp app.sh $out/run && chmod +x $out/run" ];',
            "        app = ./app.sh;",
            "      };",
            "    };",
            "}",
            "",
        ]),
        "app.sh": "#!/bin/sh\necho \"hello from nix build-system fixture\"\n",
        "lingopack.toml": "\n".join([
            "[application]",
            'name = "nix-build-system-fixture"',
            "",
            "[artifacts]",
            'include = [".lingopack/out/run"]',
            "auto_discover = false",
            "",
            "[start]",
            'command = "sh run"',
            'kind = "cli"',
            "",
        ]),
    })
    out_dir = work / "nix-out"
    proc, data = run_build(binary, project, out_dir, env)
    error = (data or {}).get("error") or {}
    message = error.get("message") or ""
    evidence = {
        "project": str(project),
        "cli_exit_code": proc.returncode,
        "error_code": error.get("code"),
        "error_message": message,
        "output_dir_created": out_dir.exists(),
        "stage_results": (data or {}).get("stage_results"),
    }
    # Fail closed: without a nix executable the toolchain resolution must stop
    # before any build stage, and no output directory may be created.
    passed = (
        proc.returncode == 5
        and error.get("code") == "toolchain_error"
        and "required executable 'nix' for toolchain 'nix' was not found" in message
        and not out_dir.exists()
        and not (data or {}).get("stage_results")
    )
    return {"name": "nix_build_fails_closed_without_toolchain", "passed": passed, "evidence": evidence}


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("binary", nargs="?", default=str(ROOT / "target" / "release" / "lingopack"))
    parser.add_argument("--json-out", default=str(ROOT / "reports" / "adapter-blockers.json"), help="report path ('-' for stdout only)")
    args = parser.parse_args()
    binary = Path(args.binary).resolve()
    if not binary.is_file():
        print("error: lingopack binary not found: %s" % binary, file=sys.stderr)
        return 2
    work = Path(tempfile.mkdtemp(prefix="lingopack-adapter-blockers-", dir="/tmp" if Path("/tmp").is_dir() else None))
    try:
        env = host_env(work)
        blocker = nix_host_blocker()
        checks = [
            earthly_check(binary, work, env),
            {"name": "nix_host_blocker_confirmed", "passed": bool(blocker["nix_on_path"] is None and not blocker["nix_store_dir_exists"] and blocker["mkdir_nix_result"].startswith("failed:")), "evidence": blocker},
            nix_check(binary, work, env, blocker),
        ]
    finally:
        shutil.rmtree(work, ignore_errors=True)
    for check in checks:
        print(("PASS " if check["passed"] else "FAIL ") + check["name"] + " — " + json.dumps(check["evidence"], ensure_ascii=False)[:600])
    report = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "platform": "%s-%s" % ("macos" if sys.platform == "darwin" else sys.platform, os.uname().machine),
        "binary": "lingopack",
        "all_passed": all(check["passed"] for check in checks),
        "checks": checks,
    }
    # Do not record host-specific absolute paths in the public evidence report.
    sanitized = json.dumps(report, indent=2).replace(str(binary), "lingopack").replace(str(work), "<work>")
    if args.json_out != "-":
        out = Path(args.json_out)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(sanitized + "\n", encoding="utf-8")
        print("report: %s" % out)
    print("%d/%d adapter blocker checks passed" % (sum(1 for c in checks if c["passed"]), len(checks)))
    return 0 if report["all_passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
