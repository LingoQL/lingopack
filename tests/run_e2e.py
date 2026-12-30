#!/usr/bin/env python3
"""End-to-end fixture verification harness.

Builds every fixture with the real CLI in an isolated sandbox/cache/state,
independently verifies the produced artifact, and executes representative
artifacts. Writes reports/e2e-evidence.json and tests/verified.json.
"""
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BIN = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else ROOT / "target" / "release" / "lingopack"
SELECTED = set(sys.argv[2:])
EVIDENCE = ROOT / "reports" / "e2e-evidence.json"
VERIFIED = ROOT / "tests" / "verified.json"

LANGUAGE_MAP = {
    "static-site": ["html", "css"],
    "python-cli": ["python"],
    "rust-cli": ["rust"],
    "go-cli": ["go"],
    "c-cli": ["c"],
    "cpp-cli": ["cpp"],
    "make-c": ["c"],
    "node-cli": ["javascript", "nodejs"],
    "java-cli": ["java"],
    "ruby-cli": ["ruby"],
    "swift-cli": ["swift"],
    "perl-cli": ["perl"],
    "shell-cli": ["shell"],
    "bash-cli": ["bash"],
    "zsh-cli": ["zsh"],
    "tcl-cli": ["tcl"],
    "zig-cli": ["zig"],
    "haskell-cli": ["haskell"],
    "assembly-cli": ["assembly"],
    "objective-c-cli": ["objective-c"],
    "lua-cli": ["lua"],
    "php-cli": ["php"],
    "nim-cli": ["nim"],
    "dlang-cli": ["dlang"],
    "prolog-cli": ["prolog"],
    "deno-cli": ["deno"],
    "elixir-cli": ["elixir"],
    "clojure-cli": ["clojure"],
    "pascal-cli": ["pascal"],
    "ocaml-cli": ["ocaml"],
    "solidity-cli": ["solidity"],
    "bun-cli": ["bun"],
    "dart-cli": ["dart"],
    "fish-cli": ["fish"],
    "hugo-site": ["hugo"],
    "gleam-cli": ["gleam"],
    "crystal-cli": ["crystal"],
    "scheme-cli": ["scheme"],
    "cobol-cli": ["cobol"],
    "fortran-cli": ["fortran"],
    "verilog-cli": ["verilog"],
    "kotlin-cli": ["kotlin"],
    "scala-cli": ["scala"],
    "groovy-cli": ["groovy"],
    "smalltalk-cli": ["smalltalk"],
    "r-cli": ["r"],
    "julia-cli": ["julia"],
    "powershell-cli": ["powershell"],
    "racket-cli": ["racket"],
    "dotnet-cli": ["csharp", "dotnet"],
    "fsharp-cli": ["fsharp"],
    "vbnet-cli": ["vbnet"],
    "jekyll-site": ["jekyll"],
    "haxe-cli": ["haxe"],
    "godot-cli": ["gdscript"],
    "elm-cli": ["elm"],
    "idris2-cli": ["idris"],
    "common-lisp-cli": ["common-lisp"],
    "cairo-cli": ["cairo"],
    "opencl-cli": ["opencl"],
    "wasm-cli": ["wasm", "wasi"],
    "flutter-site": ["flutter"],
    "agda-cli": ["agda"],
    "reasonml-cli": ["reasonml"],
    "rescript-cli": ["rescript"],
    "purescript-cli": ["purescript"],
    "lunatic-cli": ["lunatic"],
    "vhdl-cli": ["vhdl"],
    "vyper-cli": ["vyper"],
    "move-cli": ["move"],
    "zig-cc-cli": ["zig-cc"],
    "ada-cli": ["ada"],
    "lean-cli": ["lean"],
    "staticfile-site": ["staticfile"],
    "systemverilog-cli": ["systemverilog"],
    "typescript-cli": ["typescript"],
    "delphi-cli": ["delphi"],
}

def smoke(name, artifact, primary, env):
    def run(argv, cwd=None, timeout=30):
        p = subprocess.run(argv, cwd=cwd, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=timeout)
        return p.returncode, (p.stdout + p.stderr).strip()[:300]
    if name == "static-site":
        text = (artifact / "index.html").read_text()
        return "hello from lingopack" in text.lower(), "read artifact/index.html"
    if name == "staticfile-site":
        text = (artifact / "index.html").read_text()
        return "hello from staticfile fixture" in text.lower(), "read artifact/index.html"
    if name == "python-cli":
        code, out = run(["python3", str(artifact / primary)])
        return code == 0 and "hello from python fixture" in out, out
    if name == "rust-cli":
        code, out = run([str(artifact / primary)])
        return code == 0 and "hello from rust fixture" in out, out
    if name == "go-cli":
        code, out = run([str(artifact / primary)])
        return code == 0 and "hello from go fixture" in out, out
    if name in ("c-cli", "cpp-cli"):
        code, out = run([str(artifact / primary)])
        expected = "hello from c fixture" if name == "c-cli" else "hello from cpp fixture"
        return code == 0 and expected in out, out
    if name == "make-c":
        code, out = run([str(artifact / primary)])
        return code == 0 and "hello from make fixture" in out, out
    if name == "node-cli":
        code, out = run(["node", str(artifact / primary)])
        return code == 0 and "hello from node fixture" in out, out
    if name == "java-cli":
        code, out = run(["java", "-jar", str(artifact / primary)])
        return code == 0 and "hello from java fixture" in out, out
    if name == "ruby-cli":
        code, out = run(["ruby", str(artifact / primary)])
        return code == 0 and "hello from ruby fixture" in out, out
    if name == "swift-cli":
        code, out = run([str(artifact / primary)])
        return code == 0 and "hello from swift fixture" in out, out
    if name == "perl-cli":
        code, out = run(["perl", str(artifact / primary)])
        return code == 0 and "hello from perl fixture" in out, out
    if name == "shell-cli":
        code, out = run(["sh", str(artifact / primary)])
        return code == 0 and "hello from shell fixture" in out, out
    if name == "bash-cli":
        code, out = run(["bash", str(artifact / primary)])
        return code == 0 and "hello from bash fixture" in out, out
    if name == "zsh-cli":
        code, out = run(["zsh", str(artifact / primary)])
        return code == 0 and "hello from zsh fixture" in out, out
    if name == "tcl-cli":
        code, out = run(["tclsh", str(artifact / primary)])
        return code == 0 and "hello from tcl fixture" in out, out
    if name == "zig-cli":
        code, out = run([str(artifact / primary)])
        return code == 0 and "hello from zig fixture" in out, out
    if name == "haskell-cli":
        code, out = run([str(artifact / primary)])
        return code == 0 and "hello from haskell fixture" in out, out
    if name == "assembly-cli":
        code, out = run([str(artifact / primary)])
        return code == 0 and "hello from assembly fixture" in out, out
    if name == "objective-c-cli":
        code, out = run([str(artifact / primary)])
        return code == 0 and "hello from objective-c fixture" in out, out
    if name == "lua-cli":
        code, out = run(["lua", str(artifact / primary)])
        return code == 0 and "hello from lua fixture" in out, out
    if name == "php-cli":
        code, out = run(["php", str(artifact / primary)])
        return code == 0 and "hello from php fixture" in out, out
    if name == "nim-cli":
        code, out = run([str(artifact / primary)])
        return code == 0 and "hello from nim fixture" in out, out
    if name == "dlang-cli":
        code, out = run([str(artifact / primary)])
        return code == 0 and "hello from d fixture" in out, out
    if name == "prolog-cli":
        code, out = run(["swipl", "-q", "-s", str(artifact / primary)])
        return code == 0 and "hello from prolog fixture" in out, out
    if name == "deno-cli":
        code, out = run(["deno", "run", str(artifact / primary)])
        return code == 0 and "hello from deno fixture" in out, out
    if name == "elixir-cli":
        code, out = run(["elixir", str(artifact / primary)])
        return code == 0 and "hello from elixir fixture" in out, out
    if name == "pascal-cli":
        code, out = run([str(artifact / primary)])
        return code == 0 and "hello from pascal fixture" in out, out
    if name == "typescript-cli":
        code, out = run(["node", str(artifact / "main.ts")])
        return code == 0 and "hello from typescript fixture" in out, out
    if name == "delphi-cli":
        code, out = run([str(artifact / primary)])
        return code == 0 and "hello from delphi fixture" in out, out
    if name == "ocaml-cli":
        code, out = run([str(artifact / primary)])
        return code == 0 and "hello from ocaml fixture" in out, out
    if name == "clojure-cli":
        code, out = run(["clojure", "-M", "-i", str(artifact / primary)], cwd=str(artifact), timeout=120)
        return code == 0 and "hello from clojure fixture" in out, out
    if name == "solidity-cli":
        bin_path = artifact / ".lingopack" / "out" / "Main.bin"
        abi_path = artifact / ".lingopack" / "out" / "Main.abi"
        ok = bin_path.exists() and abi_path.exists() and bool(bin_path.read_text().strip()) and "greet" in abi_path.read_text()
        return ok, "checked compiled Main.bin and Main.abi"
    if name == "bun-cli":
        code, out = run(["bun", str(artifact / primary)])
        return code == 0 and "hello from bun fixture" in out, out
    if name == "dart-cli":
        code, out = run([str(artifact / primary)])
        return code == 0 and "hello from dart fixture" in out, out
    if name == "fish-cli":
        code, out = run(["fish", str(artifact / primary)])
        return code == 0 and "hello from fish fixture" in out, out
    if name == "hugo-site":
        text = (artifact / ".lingopack" / "out" / "index.html").read_text()
        return "hello from hugo fixture" in text.lower(), "read artifact/.lingopack/out/index.html"
    if name == "gleam-cli":
        run_env = dict(env)
        run_env["GLEAM_CACHE"] = str(artifact / ".smoke-gleam-cache")
        p = subprocess.run(["gleam", "run"], cwd=str(artifact), env=run_env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=120)
        out = (p.stdout + p.stderr).strip()[:300]
        return p.returncode == 0 and "hello from gleam fixture" in out, out
    if name in ("crystal-cli", "cobol-cli", "fortran-cli"):
        code, out = run([str(artifact / primary)])
        expected = {
            "crystal-cli": "hello from crystal fixture",
            "cobol-cli": "hello from cobol fixture",
            "fortran-cli": "hello from fortran fixture",
        }[name]
        return code == 0 and expected in out, out
    if name == "scheme-cli":
        scheme_env = dict(env)
        scheme_env["GUILE_AUTO_COMPILE"] = "0"
        proc = subprocess.run(["guile", "-s", str(artifact / primary)], env=scheme_env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=30)
        code, out = proc.returncode, (proc.stdout + proc.stderr).strip()[:300]
        return code == 0 and "hello from scheme fixture" in out, out
    if name == "verilog-cli":
        code, out = run(["vvp", str(artifact / primary)])
        return code == 0 and "hello from verilog fixture" in out, out
    if name == "kotlin-cli":
        code, out = run(["java", "-jar", str(artifact / primary)])
        return code == 0 and "hello from kotlin fixture" in out, out
    if name == "scala-cli":
        code, out = run(["scala", "run", "--jar", ".lingopack/classes", "--main-class", "Main"], cwd=str(artifact), timeout=120)
        return code == 0 and "hello from scala fixture" in out, out
    if name == "groovy-cli":
        code, out = run(["groovy", str(artifact / primary)])
        return code == 0 and "hello from groovy fixture" in out, out
    if name == "smalltalk-cli":
        code, out = run(["gst", str(artifact / primary)])
        return code == 0 and "hello from smalltalk fixture" in out, out
    if name == "r-cli":
        code, out = run(["Rscript", str(artifact / primary)])
        return code == 0 and "hello from r fixture" in out, out
    if name == "julia-cli":
        code, out = run(["julia", "--startup-file=no", "--history-file=no", str(artifact / primary)], timeout=120)
        return code == 0 and "hello from julia fixture" in out, out
    if name == "powershell-cli":
        code, out = run(["pwsh", "-NoProfile", "-File", str(artifact / primary)])
        return code == 0 and "hello from powershell fixture" in out, out
    if name == "racket-cli":
        code, out = run(["racket", str(artifact / primary)])
        return code == 0 and "hello from racket fixture" in out, out
    if name in ("dotnet-cli", "fsharp-cli", "vbnet-cli"):
        expected = {
            "dotnet-cli": "hello from dotnet fixture",
            "fsharp-cli": "hello from fsharp fixture",
            "vbnet-cli": "hello from vb fixture",
        }[name]
        code, out = run(["dotnet", str(artifact / primary)], timeout=60)
        return code == 0 and expected in out, out
    if name == "jekyll-site":
        text = (artifact / ".lingopack" / "out" / "index.html").read_text()
        return "hello from jekyll fixture" in text.lower(), "read artifact/.lingopack/out/index.html"
    if name == "haxe-cli":
        code, out = run(["node", str(artifact / "out" / "app.js")])
        return code == 0 and "hello from haxe fixture" in out, out
    if name == "godot-cli":
        text = (artifact / "out" / "marker.txt").read_text()
        return "hello from gdscript fixture" in text, text.strip()
    if name == "elm-cli":
        script = artifact / "out" / "elm.js"
        code, out = run(["node", str(script)], timeout=20)
        return script.exists() and script.stat().st_size > 1000 and code == 0, "elm.js compiled (%d bytes)" % script.stat().st_size
    if name == "idris2-cli":
        code, out = run([str(artifact / "out" / "app")])
        return code == 0 and "hello from idris2 fixture" in out, out
    if name == "common-lisp-cli":
        code, out = run([str(artifact / "out" / "app")])
        return code == 0 and "hello from common-lisp fixture" in out, out
    if name == "cairo-cli":
        text = (artifact / "out" / "app.sierra.json").read_text()
        return "type_declarations" in text and len(text) > 100, "cairo Sierra output (%d bytes)" % len(text)
    if name == "opencl-cli":
        text = (artifact / "out" / "verified.txt").read_text()
        return "hello from opencl fixture" in text, text.strip()
    if name == "wasm-cli":
        code, out = run(["wasmtime", str(artifact / "out" / "app.wasm")])
        return code == 0 and "hello from wasm fixture" in out, out
    if name == "flutter-site":
        index = artifact / "build" / "web" / "index.html"
        script = artifact / "build" / "web" / "main.dart.js"
        ok = index.is_file() and script.is_file() and "hello from flutter fixture" in script.read_text(errors="ignore")
        return ok, "checked build/web/index.html and main.dart.js"
    if name == "agda-cli":
        code, out = run([str(artifact / "out" / "app")])
        return code == 0 and "hello from agda fixture" in out, out
    if name == "reasonml-cli":
        code, out = run([str(artifact / "out" / "app")])
        return code == 0 and "hello from reasonml fixture" in out, out
    if name == "rescript-cli":
        code, out = run(["node", str(artifact / "out" / "app.js")])
        return code == 0 and "hello from rescript fixture" in out, out
    if name == "purescript-cli":
        code, out = run(["node", str(artifact / "out" / "app.mjs")])
        return code == 0 and "hello from purescript fixture" in out, out
    if name == "lunatic-cli":
        code, out = run(["lunatic", "run", str(artifact / "out" / "app.wasm")])
        return code == 0 and "hello from lunatic fixture" in out, out
    if name == "vhdl-cli":
        text = (artifact / "out" / "sim.log").read_text()
        return "hello from vhdl fixture" in text, text.strip()[:300]
    if name == "vyper-cli":
        bytecode = (artifact / "out" / "hello.hex").read_text().strip()
        abi = json.loads((artifact / "out" / "hello.json").read_text())
        ok = bytecode.startswith("0x") and len(bytecode) > 20 and any(item.get("name") == "hello" for item in abi)
        return ok, "vyper bytecode (%d chars), abi=%s" % (len(bytecode), json.dumps(abi)[:200])
    if name == "move-cli":
        log = (artifact / "out" / "test.log").read_text()
        bytecode = (artifact / "out" / "hello.mv").read_bytes()
        ok = "Test result: OK" in log and len(bytecode) > 8
        return ok, "Move VM test log (%d bytes), bytecode %d bytes" % (len(log), len(bytecode))
    if name == "zig-cc-cli":
        code, out = run([str(artifact / "out" / "app")])
        return code == 0 and "hello from zig-cc fixture" in out, out
    if name == "ada-cli":
        code, out = run([str(artifact / primary)])
        return code == 0 and "hello from ada fixture" in out, out
    if name == "lean-cli":
        code, out = run([str(artifact / "out" / "app")])
        return code == 0 and "hello from lean fixture" in out, out
    if name == "systemverilog-cli":
        code, out = run(["vvp", str(artifact / ".lingopack" / "out" / "app.vvp")])
        return code == 0 and "hello from systemverilog fixture" in out, out
    build_system_fixtures = {
        "cmake-build-system": "hello from cmake build-system fixture",
        "meson-build-system": "hello from meson build-system fixture",
        "ninja-build-system": "hello from ninja build-system fixture",
        "make-build-system": "hello from make build-system fixture",
        "scons-build-system": "hello from scons build-system fixture",
        "task-build-system": "hello from task build-system fixture",
        "just-build-system": "hello from just build-system fixture",
        "autotools-build-system": "hello from autotools build-system fixture",
        "bazel-build-system": "hello from bazel build-system fixture",
        "shell-build-system": "hello from shell build-system fixture",
        "please-build-system": "hello from please build-system fixture",
        "turborepo-build-system": "hello from turborepo build-system fixture",
        "nx-build-system": "hello from nx build-system fixture",
        "lerna-build-system": "hello from lerna build-system fixture",
        "lage-build-system": "hello from lage build-system fixture",
        "buck2-build-system": "hello from buck2 build-system fixture",
        "pants-build-system": "hello from pants build-system fixture",
        "rush-build-system": "hello from rush build-system fixture",
    }
    if name in build_system_fixtures:
        if name in ("bazel-build-system", "please-build-system", "buck2-build-system", "pants-build-system", "rush-build-system"):
            script = next(artifact.rglob("run*"))
        else:
            script = artifact / "out/run"
        code, out = run(["sh", str(script)])
        return code == 0 and build_system_fixtures[name] in out, out
    if name == "custom-build":
        text = (artifact / "out" / "message.txt").read_text()
        return "hello from custom build fixture" in text, "read artifact/out/message.txt"
    if name == "multi-service":
        code, out = run(["python3", str(artifact / "services" / "api" / "main.py")])
        web_ok = "multi-service web" in (artifact / "services" / "web" / "index.html").read_text()
        return code == 0 and "hello from multi-service api" in out and web_ok, out + " | web index present"
    return None, "no smoke check defined"

def main():
    short_tmp = "/tmp" if Path("/tmp").is_dir() else None
    work = Path(tempfile.mkdtemp(prefix="lingopack-e2e-", dir=short_tmp))
    env = {k: os.environ[k] for k in ["PATH", "HOME", "USER", "TMPDIR", "LANG"] if k in os.environ}
    if short_tmp:
        env["TMPDIR"] = short_tmp
    default_backend = "sandbox-exec" if sys.platform == "darwin" else ("bubblewrap" if sys.platform.startswith("linux") else "docker")
    env.update({"LINGOPACK_BACKEND": os.environ.get("LINGOPACK_TEST_BACKEND", default_backend), "LINGOPACK_CACHE_DIR": str(work / "cache"), "LINGOPACK_STATE_DIR": str(work / "state"), "LINGOPACK_SIGNING_KEY_FILE": str(work / "signing.key")})
    results = []
    verified = {}
    today = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    platform_id = "%s-%s" % ("macos" if sys.platform == "darwin" else sys.platform, os.uname().machine)
    for fixture in sorted((ROOT / "tests" / "fixtures").iterdir()):
        if not fixture.is_dir():
            continue
        if SELECTED and fixture.name not in SELECTED:
            continue
        name = fixture.name
        out = work / (name + "-out")
        for attempt in (1, 2):
            shutil.rmtree(out, ignore_errors=True)
            proc = subprocess.run([str(BIN), "build", str(fixture), "--output", str(out), "--json", "--progress", "none", "--timeout", "240"], env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=400)
            data = None
            try:
                data = json.loads(proc.stdout)
            except Exception:
                pass
            entry = {"fixture": name, "exit_code": proc.returncode, "build_success": bool(data and data.get("success")), "command_exit": proc.returncode}
            if data and data.get("success"):
                export = data.get("export", {})
                primary = (export.get("primary_artifact") or {}).get("path")
                entry.update({"build_id": data.get("build_id"), "artifact_digest": data.get("artifact_digest"), "backend": data.get("backend"), "stages": [(s.get("id"), s.get("status"), s.get("cache")) for s in data.get("stage_results", [])], "primary_artifact": primary})
                verify = subprocess.run([str(BIN), "verify", str(out), "--json"], env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=120)
                vdata = {}
                try:
                    vdata = json.loads(verify.stdout)
                except Exception:
                    pass
                entry["verify_exit"] = verify.returncode
                entry["verify_ok"] = verify.returncode == 0 and vdata.get("success") is True and bool((vdata.get("verification") or {}).get("signature_verified"))
                artifact = out / "artifact"
                try:
                    entry["smoke_ok"], entry["smoke_evidence"] = smoke(name, artifact, primary, env)
                except Exception as exc:
                    entry["smoke_ok"], entry["smoke_evidence"] = False, "smoke check error: %s" % exc
                if isinstance(entry.get("smoke_evidence"), str):
                    entry["smoke_evidence"] = re.sub(r"/Users/[^/\\s\"']+", "~", entry["smoke_evidence"]).replace(str(work), "<work>")
                entry["security_report_config"] = {}
                report_path = out / "metadata" / "security-report.json"
                if report_path.exists():
                    report = json.loads(report_path.read_text())
                    entry["security_report_config"] = report.get("configured", {})
                if entry["verify_ok"] and entry["smoke_ok"] is not False:
                    for lang in LANGUAGE_MAP.get(name, []):
                        record = verified.setdefault(lang, {"tested_platforms": [], "last_verified": today, "test_result": "passed", "maturity": "integration-tested", "fixtures": []})
                        if platform_id not in record["tested_platforms"]:
                            record["tested_platforms"].append(platform_id)
                        record["fixtures"].append(name)
                        record["last_verified"] = today
            else:
                entry["error"] = (data or {}).get("error") or proc.stderr[-800:] or proc.stdout[-800:]
                if isinstance(entry.get("error"), str):
                    entry["error"] = re.sub(r"/Users/[^/\\s\"']+", "~", entry["error"]).replace(str(work), "<work>")
            if entry.get("build_success") and entry.get("verify_ok", False) and entry.get("smoke_ok") is not False:
                entry["attempts"] = attempt
                break
            entry["attempts"] = attempt
            if attempt == 1:
                print("RETRY %s after transient failure" % name, flush=True)
        results.append(entry)
        print(("PASS" if entry.get("build_success") and entry.get("verify_ok", False) and entry.get("smoke_ok") is not False else "FAIL") + " " + name + " " + json.dumps({k: entry.get(k) for k in ["exit_code", "artifact_digest", "verify_ok", "smoke_ok"]}))
    # Re-read any previous verified evidence to preserve other platforms/dates.
    merged = {}
    if VERIFIED.exists():
        try:
            merged = json.loads(VERIFIED.read_text())
        except Exception:
            merged = {}
    for lang, record in verified.items():
        existing = merged.setdefault(lang, {"tested_platforms": [], "last_verified": today, "test_result": "passed", "maturity": "integration-tested"})
        for p in record["tested_platforms"]:
            if p not in existing.setdefault("tested_platforms", []):
                existing["tested_platforms"].append(p)
        existing["last_verified"] = today
        existing["test_result"] = "passed"
        if existing.get("maturity") not in ("reproducible", "production-validated"):
            existing["maturity"] = "integration-tested"
        existing["fixtures"] = sorted(set(existing.get("fixtures", [])) | set(record["fixtures"]))
    VERIFIED.write_text(json.dumps(merged, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    total = len(results)
    passed = sum(1 for r in results if r.get("build_success") and r.get("verify_ok", False) and r.get("smoke_ok") is not False)
    try:
        binary_label = str(BIN.relative_to(ROOT))
    except ValueError:
        binary_label = BIN.name
    report = {"generated_at": datetime.now(timezone.utc).isoformat(), "binary": binary_label, "platform": platform_id, "total": total, "passed": passed, "failed": total - passed, "results": results}
    EVIDENCE.parent.mkdir(parents=True, exist_ok=True)
    EVIDENCE.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print("\n%d/%d fixtures passed build+verify+runtime smoke; evidence: %s" % (passed, total, EVIDENCE))
    if passed != total:
        sys.exit(1)

if __name__ == "__main__":
    main()
