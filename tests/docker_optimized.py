#!/usr/bin/env python3
"""Compare standard vs --optimized Docker image size and verify optimized runtime."""
import json, os, pathlib, socket, subprocess, sys, tempfile, time, urllib.request
ROOT = pathlib.Path(__file__).resolve().parents[1]
BIN = pathlib.Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else ROOT / "target/release/lingopack"
REPORT = ROOT / "reports" / "docker-optimization-evidence.json"
IMAGES = {e["const"]: e["value"] for e in json.loads((ROOT / "tools/upgrade-config.json").read_text(encoding="utf-8"))["images"]}
FIXTURES = [("node-http", "tests/services/node-http", "hello from node http", IMAGES["NODE_OPTIMIZED_IMAGE"], IMAGES["NODE_IMAGE"]), ("python-http", "tests/services/python-http", "hello from python http", IMAGES["PYTHON_OPTIMIZED_IMAGE"], IMAGES["PYTHON_IMAGE"])]
CHECKS = []
def run(args, env=None, timeout=240):
    return subprocess.run(args, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=timeout)
def probe(tag):
    name = "lp-optimized-probe"; subprocess.run(["docker", "rm", "-f", name], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    s = socket.socket(); s.bind(("127.0.0.1", 0)); port = s.getsockname()[1]; s.close()
    p = run(["docker", "run", "-d", "--name", name, "--cap-drop", "ALL", "--security-opt", "no-new-privileges=true", "--memory", "256m", "--memory-swap", "256m", "--cpus", "1", "--pids-limit", "128", "-p", "127.0.0.1:%d:3000" % port, "-e", "PORT=3000", "-e", "HOST=0.0.0.0", tag], timeout=60)
    if p.returncode != 0: return False, p.stderr[-300:]
    body = None
    for _ in range(40):
        try:
            with urllib.request.urlopen("http://127.0.0.1:%d/" % port, timeout=1) as r: body = r.read().decode("utf-8", "replace"); break
        except Exception: time.sleep(0.5)
    state = run(["docker", "inspect", "-f", "{{.State.Status}} exit={{.State.ExitCode}}", name]).stdout.strip()
    subprocess.run(["docker", "rm", "-f", name], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    return body is not None, "GET -> %r state=%s" % ((body or "").strip()[:120], state)
def main():
    work = pathlib.Path(tempfile.mkdtemp(prefix="lingopack-optimized-"))
    env = {k: os.environ[k] for k in ["PATH", "HOME", "USER", "DOCKER_HOST", "DOCKER_CONFIG", "TMPDIR", "LANG"] if k in os.environ}
    env.update({"LINGOPACK_BACKEND": "docker", "LINGOPACK_CACHE_DIR": str(work/"cache"), "LINGOPACK_STATE_DIR": str(work/"state"), "LINGOPACK_SIGNING_KEY_FILE": str(work/"key")})
    for fixture, rel, expected, expected_base, std_base in FIXTURES:
        rows = {}
        for label, extra in [("standard", []), ("optimized", ["--optimized"])]:
            tag = "lp-opt-%s-%s:latest" % (fixture, label)
            out = work / ("%s-%s" % (fixture, label))
            proc = run([str(BIN), "build", str(ROOT/rel), "--backend", "docker", "--format", "docker-daemon", "--docker-tag", tag] + extra + ["--output", str(out), "--progress", "none", "--json"], env=env)
            meta_path = out / "metadata" / "docker-image.json"
            meta = json.loads(meta_path.read_text()) if meta_path.exists() else {}
            rows[label] = {"tag": tag, "success": proc.returncode == 0, "base_image": meta.get("base_image"), "image_size_bytes": meta.get("image_size_bytes"), "optimized": meta.get("optimized")}
        prober = rows["optimized"]["tag"]
        ok, ev = probe(prober)
        record = {"fixture": fixture, "expected_optimized_base": expected_base, "standard": rows["standard"], "optimized": rows["optimized"], "optimized_runtime_probe": ev}
        std, opt = rows["standard"]["image_size_bytes"], rows["optimized"]["image_size_bytes"]
        passed = rows["standard"]["success"] and rows["optimized"]["success"] and rows["optimized"]["optimized"] is True and rows["standard"]["optimized"] is False and rows["optimized"]["base_image"] == expected_base and rows["standard"]["base_image"] == std_base and isinstance(std, int) and isinstance(opt, int) and opt < std and ok and expected in ev
        record["size_reduction_bytes"] = (std - opt) if isinstance(std,int) and isinstance(opt,int) else None
        record["size_reduction_percent"] = round((1 - opt/std)*100, 1) if isinstance(std,int) and isinstance(opt,int) and std else None
        record["passed"] = bool(passed); CHECKS.append(record)
        print(("PASS" if passed else "FAIL"), fixture, "standard", std, "optimized", opt, "reduction", record["size_reduction_percent"], "%", ev)
        for t in [rows["standard"]["tag"], rows["optimized"]["tag"]]:
            subprocess.run(["docker", "image", "rm", "-f", t], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    report = {"binary": str(BIN).replace(str(ROOT), "$REPO"), "total": len(CHECKS), "passed": sum(1 for c in CHECKS if c["passed"]), "checks": CHECKS}
    REPORT.write_text(json.dumps(report, indent=2) + "\n")
    print("%d/%d optimization checks passed; %s" % (report["passed"], report["total"], REPORT.name))
    if report["passed"] != report["total"]: sys.exit(1)
if __name__ == "__main__": main()
