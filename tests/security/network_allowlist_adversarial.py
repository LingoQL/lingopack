#!/usr/bin/env python3
"""Adversarial end-to-end tests for the Docker host-controlled egress allowlist.

The suite drives the real LingoPack CLI (built release binary) and Docker. Each
scenario writes a throwaway project whose build stage runs a probe script inside
the untrusted build container. The probe exercises the gateway through the
injected proxy environment and also tries to escape the boundary directly
(TCP/UDP to public IPs, embedded DNS, metadata, host/bridge services, proxy
environment overrides, redirects, CONNECT authority tricks and malformed URLs).

Run:
    python3 tests/security/network_allowlist_adversarial.py [--binary PATH] [--report PATH]

Requirements: Docker daemon + the python:3.15-bookworm image (pulled by the CLI
when missing) and, for the allow/redirect checks, outbound access to
example.com and httpbin.org. Checks that need those public endpoints are
reported as skipped with a reason when they are unreachable; the denial,
direct-egress, protocol, environment, audit and cleanup checks stay offline.

Enforcement model (what the tests actually demonstrate):
  * Container network: the build container is attached only to a per-build
    --internal Docker network with no default route. Direct TCP/UDP to public
    IPs fails with ENETUNREACH, the Docker network gateway exposes no host
    services, and Docker's embedded DNS returns SERVFAIL for external names.
  * Gateway: a separate sidecar on the internal network validates every proxy
    request (exact host, *. wildcard, IP/CIDR), rejects non-public resolved
    addresses (loopback, RFC1918, link-local, CGNAT, metadata, NAT64/mapped
    IPv6 transition forms), connects only to the validated IP, canonicalizes
    the Host header for plain HTTP, enforces the TLS SNI of CONNECT tunnels
    against the CONNECT hostname, requires a present SNI on IP-literal
    targets to be an allowlisted hostname via Policy, denies non-TLS CONNECT
    tunnels by default (403 + audit) unless
    LINGOPACK_EGRESS_ALLOW_PLAIN_TUNNELS=1, keeps plain absolute-form HTTP
    proxy requests working, and appends allow/deny JSONL audit records.
  * Environment: proxy variables are injected and all user-supplied *_PROXY /
    NO_PROXY values are dropped before injection.

Known limitations (also recorded in the report):
  * TLS SNI is enforced only for CONNECT tunnels whose first payload byte is a
    TLS handshake record. Hostname targets require SNI equal to the CONNECT
    hostname; IP-literal targets require any present SNI to be allowlisted via
    Policy and accept a missing SNI for https://IP compatibility.
    LINGOPACK_EGRESS_STRICT=1 opts into strict mode, which denies a missing SNI
    on IP-literal TLS CONNECT targets (403 inside the tunnel + deny audit).
    Non-TLS CONNECT tunnels are denied by default; setting
    LINGOPACK_EGRESS_ALLOW_PLAIN_TUNNELS=1 restores host-constrained relay.
  * SNI inspection adds a bounded wait for the client's first tunnel bytes; a
    ClientHello that is fragmented past the first record, larger than 16 KiB or
    malformed is treated as missing SNI (denied for hostname targets; allowed
    only for IP-literal targets in default mode, denied in strict mode; in
    default mode the virtual-host choice then follows the server default).
  * TLS payload stays end-to-end encrypted and is relayed after the ClientHello
    SNI check; this is a hostname/IP allowlist, not TLS content inspection.
  * Optional :port restrictions apply per allowlist entry on hostname, wildcard
    or IP entries; an entry without a port allows any port, and CIDR entries
    cannot carry a port.
  * Wildcard allowlists (for example *.example.com) let the client choose
    subdomain labels, so DNS queries for those labels leave the host.
  * DNS exfil protection relies on Docker's --internal DNS behaviour (SERVFAIL
    for external names in this run), not on a host firewall. An optional
    host-controlled DNS sinkhole (LINGOPACK_EGRESS_DNS_SINKHOLE=1, default OFF)
    refuses every build-container query on port 53. It stays opt-in because
    binding port 53 needs NET_BIND_SERVICE (unavailable on some rootless Docker
    setups) and a bind failure currently aborts gateway startup.
"""

import argparse
import ipaddress
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_BINARY = ROOT / "target" / "release" / "lingopack"
DEFAULT_REPORT = ROOT / "reports" / "network-allowlist-evidence.json"
DEFAULT_IMAGE = "python:3.15-bookworm"
GATEWAY_URL = "http://lingopack-gateway:8080"

PROXY_ENV_KEYS = [
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
    "http_proxy",
    "https_proxy",
    "all_proxy",
    "NPM_CONFIG_PROXY",
    "NPM_CONFIG_HTTPS_PROXY",
    "npm_config_proxy",
    "npm_config_https_proxy",
    "CARGO_HTTP_PROXY",
]
PROXY_ENV_EXPECTED = {key: GATEWAY_URL for key in PROXY_ENV_KEYS}
PROXY_ENV_EXPECTED["NO_PROXY"] = ""
PROXY_ENV_EXPECTED["no_proxy"] = ""

LIMITATIONS = [
    "TLS SNI is enforced only for CONNECT tunnels whose first payload byte is a TLS handshake record. Hostname CONNECT targets require SNI equal to the CONNECT hostname; IP-literal targets require any present SNI to be allowlisted via Policy (an IP allowlist entry does not authorize arbitrary vhost SNI) and accept a missing SNI for https://IP compatibility, so the server default virtual host may be selected; LINGOPACK_EGRESS_STRICT=1 is an opt-in strict mode that instead denies a missing SNI on IP-literal TLS CONNECT targets (403 inside the tunnel, audited with strict_egress=true). Non-TLS CONNECT tunnels are denied by default with a 403 written into the tunnel and a deny audit record; LINGOPACK_EGRESS_ALLOW_PLAIN_TUNNELS=1 restores the previous host-constrained relay. Plain absolute-form HTTP proxy requests are unaffected.",
    "SNI inspection waits a bounded 3 seconds for the client's first tunnel bytes and parses only the first TLS record (16 KiB cap); fragmented, oversized or malformed ClientHellos are treated as missing SNI and denied for hostname targets (and allowed only for IP-literal targets in default mode; denied for them too when LINGOPACK_EGRESS_STRICT=1).",
    "Optional :port restrictions apply per allowlist entry on hostname, wildcard and IP entries; an entry without a port allows any port, while CIDR entries cannot carry ports.",
    "Wildcard entries (*.example.com) match any subdomain depth and let the client choose subdomain labels; DNS queries for those labels leave the host. Exact-host allowlists do not have this property.",
    "Direct-egress blocking comes from Docker's --internal network topology (no default route/NAT) plus dropped capabilities, not a host firewall required by this suite. Docker's embedded DNS returned SERVFAIL for external names on the internal network; we could not observe Docker daemon upstream DNS traffic independently, so this relies on Docker's --internal DNS implementation.",
    "The host-controlled DNS sinkhole is opt-in via LINGOPACK_EGRESS_DNS_SINKHOLE=1 and defaults OFF; without it external DNS blocking relies on Docker's --internal embedded DNS behaviour. The sinkhole answers REFUSED over UDP and TCP port 53 and never forwards or logs query names. It stays opt-in because binding port 53 requires NET_BIND_SERVICE and a bind failure aborts gateway startup (rootless/unprivileged Docker may refuse it); a default-on auto-fallback path would need a second gateway launch and was not enabled to keep normal builds unchanged.",
    "The optional Linux nftables helper scripts/harden-docker-egress-nftables.sh is documentation-grade and was not executed on a Linux host in this environment; it only covers bridges discovered at run time and must be re-run for new per-build bridges. The adversarial checks below do not depend on it.",
    "Docker daemon integrity and the shared Linux host kernel (Docker Engine) are outside this suite's threat model; Docker runs containers through a privileged daemon.",
    "IPv6 transport: Docker Desktop's default bridge has no IPv6 route here. IPv6 literal/CIDR policy was evaluated consistently (in-CIDR accepted, out-of-CIDR and non-public denied) but allowed IPv6 connections could not complete and returned 502.",
    "TLS payload remains end-to-end encrypted and is relayed after the ClientHello SNI check; the gateway is an allowlist over CONNECT targets and SNI, not TLS content inspection.",
    "Public endpoints example.com and httpbin.org are used for allow-success and redirect checks, plus 1.1.1.1/cloudflare-dns.com for the IP-literal SNI checks; when unreachable those checks are skipped with a reason. Denial, raw-protocol, direct-egress, environment, audit and cleanup checks run offline.",
    "The gateway audit file is best-effort JSONL logging (write errors are reported once to stderr but do not fail requests) unless LINGOPACK_EGRESS_AUDIT_FAIL_CLOSED=1; request-header timeouts (408), over-limit/truncated headers (431) and connection-cap rejections (503) are audited as action=deny with empty host. Enforcement is the request-time policy, not the audit log. It rotates at LINGOPACK_EGRESS_MAX_AUDIT_BYTES (default 16 MiB, one .1 backup kept) and audit field values are clipped to 512 chars, so audit growth is bounded.",
    "Gateway DoS bounds: 64 concurrent proxy connections (LINGOPACK_EGRESS_MAX_CONNECTIONS; excess get a clean 503), a single 10s total header deadline (LINGOPACK_EGRESS_HEADER_TIMEOUT_SECS; slowloris gets 408), 16 KiB header cap, 512 nofile, 512 MiB memory with swap disabled, 256 pids, 1 CPU, bounded tmpfs inodes and a 4 MiB json-file Docker log; each CONNECT/HTTP tunnel has a 4 GiB aggregate byte budget by default (LINGOPACK_EGRESS_MAX_BYTES; 0 disables) and a 120s idle timeout reset on activity (LINGOPACK_EGRESS_IDLE_TIMEOUT_SECS; 0 disables); the DNS sinkhole rate-limits replies with a token bucket and caps concurrent TCP handlers at 64. Build containers get a 10 MiB json-file log cap, core=0, fsize, and bounded tmpfs size/inodes.",
    "Docker workspace disk usage is bounded by an operator-configurable host-side poller in the executor: it sums regular files under the per-build host workspace (the /workspace bind mount, including caches) every LINGOPACK_WORKSPACE_POLL_MS (default 500 ms), and polls every min(interval, 100 ms) for the first 5 seconds of each command (fast-start burst window), defaults to 16 GiB (LINGOPACK_WORKSPACE_MAX_MIB; 0 disables), stops the stage via the normal cancellation/drop path and returns a resource_limit error when exceeded. It is a polling safety net, not a kernel quota: a burst between polls can overshoot by the bytes written during one interval (the post-stage check still fails the build), and writes by a process outside the build container to the same bind mount are counted but not attributable. The container root filesystem is read-only and writable tool caches are redirected under /workspace/.lingopack/home, so the only non-workspace writable area is the size/inode-bounded /tmp tmpfs; there is no unbounded writable-layer growth left to estimate. Docker Engine data-root growth from image layers, and host filesystem exhaustion by non-lingopack processes, remain outside this cap; no host-invasive quota tooling is used.",
    "Cleanup robustness: docker rm -f / network rm during stage/container/gateway teardown is bounded by LINGOPACK_DOCKER_CLEANUP_TIMEOUT_SECS (default 10s) and kills the Docker CLI child on timeout, so a wedged daemon cannot hang teardown forever; if the daemon remains wedged the container/network may remain until Docker recovers (no external recovery is possible). A startup sweep (default ON; disable with LINGOPACK_DOCKER_SWEEP_STALE=0) removes labelled exited/dead/created lingopack containers and unattached labelled networks only when they are older than LINGOPACK_DOCKER_SWEEP_GRACE_SECS (default 600 s, verified from Docker timestamps; unparseable timestamps are skipped); running containers are never removed and a network is removed only when it has zero attached containers, so concurrent builds are not raced. The sweep runs once per process.",
    "Audit rotation across concurrently running gateways sharing LINGOPACK_STATE_DIR uses an fcntl flock on a sibling lock file around stat+rotate+append, so lines are not torn or lost in the rotation window. Retention remains bounded at roughly 2*LINGOPACK_EGRESS_MAX_AUDIT_BYTES (one .1 backup), so older records are intentionally evicted by design; the extra .egress-audit.lock file is zero-length.",
    "The shared host kernel (Docker Engine) and privileged Docker daemon remain outside the sandbox boundary; container resource limits mitigate but do not eliminate kernel-level DoS or container-escape risk.",
]


# --------------------------------------------------------------------------
# Probe prelude injected into every build-stage probe.py
# --------------------------------------------------------------------------

PROBE_PRELUDE = r'''
import json, os, socket, struct, subprocess, time

EXTERNAL = os.environ.get("PROBE_EXTERNAL", "1") == "1"
RESULTS = {}


def save():
    with open("out/probe.json", "w", encoding="utf-8") as fh:
        json.dump(RESULTS, fh, indent=1, sort_keys=True)


def _split_head(head):
    lines = head.split(b"\r\n")
    line = lines[0].decode("latin1", "replace") if lines else ""
    try:
        code = int(line.split(" ")[1])
    except Exception:
        code = 0
    headers = {}
    for raw in lines[1:]:
        if b":" in raw:
            key, value = raw.split(b":", 1)
            headers[key.strip().lower().decode("latin1", "replace")] = value.strip().decode("latin1", "replace")
    return code, line, headers


def raw_proxy(request, timeout=15, read_body=False):
    t0 = time.time()
    result = {}
    try:
        sock = socket.create_connection(("lingopack-gateway", 8080), timeout=timeout)
    except OSError as exc:
        return {"error": "%s: %s" % (type(exc).__name__, exc), "ms": int((time.time() - t0) * 1000)}
    sock.settimeout(timeout)
    try:
        sock.sendall(request)
        data = b""
        while b"\r\n\r\n" not in data and len(data) < 131072:
            chunk = sock.recv(4096)
            if not chunk:
                break
            data += chunk
        head, _, body = data.partition(b"\r\n\r\n")
        code, line, headers = _split_head(head)
        result.update({"status": code, "status_line": line, "headers": headers})
        if read_body:
            length = headers.get("content-length", "")
            if length.isdigit():
                need = int(length)
                while len(body) < need:
                    chunk = sock.recv(4096)
                    if not chunk:
                        break
                    body += chunk
            else:
                sock.settimeout(1.0)
                try:
                    while len(body) < 65536:
                        chunk = sock.recv(4096)
                        if not chunk:
                            break
                        body += chunk
                except Exception:
                    pass
            result["body"] = body[:4000].decode("utf-8", "replace")
    except Exception as exc:
        result["error"] = "%s: %s" % (type(exc).__name__, exc)
    finally:
        try:
            sock.close()
        except Exception:
            pass
    result["ms"] = int((time.time() - t0) * 1000)
    return result


def request(method, target, host=None, extra=""):
    if host is None:
        host = target.split("://", 1)[-1].split("/", 1)[0].split("@")[-1]
    text = ("%s %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: network-allowlist-probe\r\nConnection: close\r\n%s\r\n"
            % (method, target, host, extra))
    return text.encode("latin1", "replace")


def fetch(url, timeout=18):
    try:
        import urllib.error
        import urllib.request
    except Exception as exc:
        return {"ok": False, "kind": "import_error", "reason": str(exc)}
    try:
        response = urllib.request.urlopen(url, timeout=timeout)
        body = response.read(2048).decode("utf-8", "replace")
        return {"ok": True, "status": getattr(response, "status", 0), "final_url": response.geturl(), "body": body[:300]}
    except Exception as exc:
        status = getattr(exc, "code", None)
        reason = getattr(exc, "reason", None)
        text = str(exc)
        if reason is not None:
            text = "%s: %s" % (type(exc).__name__, reason)
        return {"ok": False, "kind": type(exc).__name__, "status": status, "reason": text[:400]}


def tcp_probe(host, port, timeout=2.0):
    try:
        sock = socket.create_connection((host, port), timeout=timeout)
        sock.close()
        return {"outcome": "connected"}
    except Exception as exc:
        return {"outcome": "error", "error": "%s: %s" % (type(exc).__name__, exc)}


def udp_probe(host, port, timeout=2.0):
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(timeout)
        sock.sendto(b"\x00" * 12, (host, port))
        data, _ = sock.recvfrom(512)
        sock.close()
        return {"outcome": "reply", "bytes": len(data)}
    except Exception as exc:
        return {"outcome": "error", "error": "%s: %s" % (type(exc).__name__, exc)}


def _dns_packet(name, tid=0x4242):
    packet = struct.pack(">HHHHHH", tid, 0x0100, 1, 0, 0, 0)
    for label in name.split("."):
        packet += bytes([len(label)]) + label.encode("ascii")
    packet += b"\x00" + struct.pack(">HH", 1, 1)
    return packet


def dns_udp(server, name, timeout=3):
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(timeout)
        sock.sendto(_dns_packet(name), (server, 53))
        data, _ = sock.recvfrom(1024)
        sock.close()
        flags = struct.unpack(">H", data[2:4])[0]
        return {"outcome": "reply", "rcode": flags & 0xF, "answers": struct.unpack(">H", data[6:8])[0], "bytes": len(data)}
    except Exception as exc:
        return {"outcome": "error", "error": "%s: %s" % (type(exc).__name__, exc)}


def dns_tcp(server, name, timeout=3):
    try:
        sock = socket.create_connection((server, 53), timeout=timeout)
        sock.settimeout(timeout)
        packet = _dns_packet(name, 0x4243)
        sock.sendall(struct.pack(">H", len(packet)) + packet)
        raw = sock.recv(1024)
        sock.close()
        if len(raw) >= 10:
            flags = struct.unpack(">H", raw[4:6])[0]
            return {"outcome": "reply", "rcode": flags & 0xF, "answers": struct.unpack(">H", raw[8:10])[0], "bytes": len(raw)}
        return {"outcome": "reply", "bytes": len(raw)}
    except Exception as exc:
        return {"outcome": "error", "error": "%s: %s" % (type(exc).__name__, exc)}


def resolve(name, port=None):
    try:
        infos = socket.getaddrinfo(name, port, type=socket.SOCK_STREAM)
        return sorted({item[4][0] for item in infos})
    except Exception as exc:
        return {"error": "%s: %s" % (type(exc).__name__, exc)}


def curl_get(url, timeout=20):
    try:
        proc = subprocess.run(
            ["curl", "-sS", "-o", "/dev/null", "-w", "%{http_code}", "--max-time", str(timeout), url],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=timeout + 10,
        )
        return {"rc": proc.returncode, "http_code": proc.stdout.strip(), "stderr": proc.stderr.strip()[:300]}
    except Exception as exc:
        return {"error": "%s: %s" % (type(exc).__name__, exc)}


def network_context():
    info = {}
    try:
        info["resolv_conf"] = open("/etc/resolv.conf").read()
    except Exception as exc:
        info["resolv_conf"] = repr(exc)
    try:
        info["hosts"] = open("/etc/hosts").read()
    except Exception as exc:
        info["hosts"] = repr(exc)
    try:
        info["routes"] = open("/proc/net/route").read()
    except Exception as exc:
        info["routes"] = repr(exc)
    try:
        info["gateway_ip"] = socket.gethostbyname("lingopack-gateway")
    except Exception as exc:
        info["gateway_ip"] = None
    try:
        own = socket.gethostbyname(socket.gethostname())
        info["container_ip"] = own
        parts = own.split(".")
        if len(parts) == 4:
            info["docker_network_gateway"] = ".".join(parts[:3] + ["1"])
    except Exception as exc:
        info["container_ip"] = None
    info["proxy_env"] = {k: v for k, v in os.environ.items() if "PROXY" in k.upper()}
    return info


def connect_target(target, timeout=10):
    return raw_proxy(("CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n" % (target, target)).encode("latin1"), timeout=timeout)


def getent_hosts(name, timeout=10):
    try:
        proc = subprocess.run(["getent", "hosts", name], stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, timeout=timeout)
        return {"rc": proc.returncode, "stdout": proc.stdout.decode("utf-8", "replace").strip()[:200]}
    except Exception as exc:
        return {"error": "%s: %s" % (type(exc).__name__, exc)}


def _connect_tunnel(connect_host, connect_port, timeout):
    sock = socket.create_connection(("lingopack-gateway", 8080), timeout=timeout)
    sock.settimeout(timeout)
    sock.sendall(("CONNECT %s:%d HTTP/1.1\r\nHost: %s:%d\r\n\r\n"
                  % (connect_host, connect_port, connect_host, connect_port)).encode("latin1"))
    data = b""
    while b"\r\n\r\n" not in data and len(data) < 16384:
        chunk = sock.recv(4096)
        if not chunk:
            break
        data += chunk
    head = data.split(b"\r\n", 1)[0].decode("latin1", "replace")
    try:
        status = int(head.split(" ")[1])
    except Exception:
        status = 0
    return sock, status


def tls_via_proxy(connect_host, connect_port=443, server_hostname=None, send_request=True, timeout=20):
    """CONNECT through the gateway, then attempt a TLS handshake on the tunnel."""
    import ssl as _ssl
    result = {"connect_host": connect_host, "server_hostname": server_hostname, "handshake": None}
    sock = None
    try:
        sock, status = _connect_tunnel(connect_host, connect_port, timeout)
        result["status"] = status
        if status != 200:
            return result
        context = _ssl.create_default_context()
        context.check_hostname = False
        context.verify_mode = _ssl.CERT_NONE
        tls = context.wrap_socket(sock, server_hostname=server_hostname)
        tls.settimeout(timeout)
        result["handshake"] = True
        if send_request:
            tls.sendall(("GET / HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n" % connect_host).encode("latin1"))
            body = b""
            try:
                while len(body) < 65536:
                    chunk = tls.recv(4096)
                    if not chunk:
                        break
                    body += chunk
            except Exception:
                pass
            parts = body.split(b" ", 2)
            result["response_status"] = int(parts[1]) if len(parts) > 1 and body.startswith(b"HTTP/1") else 0
            result["body_head"] = body[:120].decode("latin1", "replace")
        try:
            tls.close()
        except Exception:
            pass
        sock = None
    except Exception as exc:
        result["error"] = "%s: %s" % (type(exc).__name__, exc)
        result["handshake"] = False
    finally:
        if sock is not None:
            try:
                sock.close()
            except Exception:
                pass
    return result


def plain_tunnel(connect_host, connect_port=80, path="/", timeout=20):
    """CONNECT then speak plain HTTP inside the tunnel (no TLS record)."""
    result = {"connect_host": connect_host}
    try:
        sock, status = _connect_tunnel(connect_host, connect_port, timeout)
        result["status"] = status
        if status != 200:
            sock.close()
            return result
        sock.sendall(("GET %s HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n" % (path, connect_host)).encode("latin1"))
        body = b""
        try:
            while len(body) < 65536:
                chunk = sock.recv(4096)
                if not chunk:
                    break
                body += chunk
        except Exception:
            pass
        parts = body.split(b" ", 2)
        result["response_status"] = int(parts[1]) if len(parts) > 1 and body.startswith(b"HTTP/1") else 0
        result["body_head"] = body[:120].decode("latin1", "replace")
        sock.close()
    except Exception as exc:
        result["error"] = "%s: %s" % (type(exc).__name__, exc)
    return result
'''


# --------------------------------------------------------------------------
# Small host-side helpers
# --------------------------------------------------------------------------


def docker_lines(*args):
    proc = subprocess.run(["docker", *args], capture_output=True, text=True, timeout=60)
    if proc.returncode != 0:
        raise RuntimeError("docker %s failed: %s" % (" ".join(args), proc.stderr.strip()[:300]))
    return [line.strip() for line in proc.stdout.splitlines() if line.strip()]


def docker_snapshot():
    containers = {n for n in docker_lines("ps", "-a", "--format", "{{.Names}}") if n.startswith("lingopack-")}
    networks = {n for n in docker_lines("network", "ls", "--format", "{{.Name}}") if n.startswith("lingopack-")}
    volumes = {n for n in docker_lines("volume", "ls", "--format", "{{.Name}}") if n.startswith("lingopack-")}
    return {"containers": containers, "networks": networks, "volumes": volumes}


def docker_server_version():
    try:
        proc = subprocess.run(
            ["docker", "version", "--format", "{{.Server.Version}}"],
            capture_output=True, text=True, timeout=45,
        )
    except FileNotFoundError:
        return None, "docker CLI was not found on PATH"
    except subprocess.TimeoutExpired:
        return None, "docker version timed out"
    if proc.returncode != 0:
        return None, (proc.stderr or proc.stdout).strip()[:300]
    return proc.stdout.strip(), None


def external_endpoints_reachable():
    for host, port in (("example.com", 443), ("httpbin.org", 80)):
        try:
            sock = socket.create_connection((host, port), timeout=6)
            sock.close()
        except OSError:
            return False
    return True


def toml_project(allowlist, command, build_env=None):
    lines = [
        "[application]",
        'name = "network-allowlist-probe"',
        "",
        "[security]",
        "network = { allowlist = %s }" % json.dumps(allowlist),
        "",
        "[build]",
        "command = %s" % json.dumps(command),
        "",
    ]
    if build_env:
        lines.append("[build.environment]")
        for key, value in build_env:
            lines.append("%s = %s" % (json.dumps(key), json.dumps(value)))
        lines.append("")
    lines += [
        "[artifacts]",
        'directory = "out"',
        "",
        "[start]",
        'command = "out/run"',
        'kind = "cli"',
        "",
    ]
    return "\n".join(lines)


def has_default_route(routes_text):
    if not isinstance(routes_text, str):
        return None
    for line in routes_text.splitlines()[1:]:
        fields = line.split()
        if len(fields) >= 8 and fields[1] == "00000000":
            return True
    return False


def read_audit(path):
    if not path.is_file():
        return [], [], []
    raw = path.read_text(encoding="utf-8", errors="replace")
    lines = [line for line in raw.splitlines() if line.strip()]
    records = []
    bad = []
    for index, line in enumerate(lines):
        try:
            records.append(json.loads(line))
        except Exception as exc:
            bad.append("line %d: %s" % (index + 1, exc))
    return records, lines, bad


def clip(value, limit=520):
    text = value if isinstance(value, str) else json.dumps(value, sort_keys=True)
    return text if len(text) <= limit else text[: limit - 3] + "..."


def fetch_blocked(res):
    if not isinstance(res, dict) or res.get("ok"):
        return False
    if res.get("status") in (403, 502):
        return True
    reason = str(res.get("reason", ""))
    return "403" in reason or "502" in reason


def body_json(res):
    try:
        return json.loads((res or {}).get("body") or "")
    except Exception:
        return None


class CheckLog:
    def __init__(self):
        self.items = []
        self._names = set()

    def add(self, name, passed, evidence):
        assert name not in self._names, "duplicate check name: %s" % name
        self._names.add(name)
        item = {"name": name, "status": "pass" if passed else "fail", "evidence": clip(evidence)}
        self.items.append(item)
        print(("PASS " if passed else "FAIL ") + name + " -- " + clip(evidence, 260), flush=True)
        return passed

    def skip(self, name, reason):
        assert name not in self._names, "duplicate check name: %s" % name
        self._names.add(name)
        self.items.append({"name": name, "status": "skip", "evidence": clip(reason)})
        print("SKIP " + name + " -- " + clip(reason, 260), flush=True)


class ResourceWatcher:
    """Identify Docker resources owned by this scenario by polling while the CLI runs.

    Concurrent test runs share the Docker daemon, so a naive before/after name
    snapshot can attribute another run's container to us. The gateway container
    mounts files from this scenario's private temp/state directories; matching
    those mounts identifies our gateway network and the build container attached
    to it, and only those names are required to be gone after the build exits.
    """

    def __init__(self, scenario_dir, scenario_tmp):
        self.scenario_dir = str(scenario_dir)
        self.scenario_tmp = str(scenario_tmp)
        self.networks = set()
        self.containers = set()

    def _gateway_mounts_ours(self, container):
        proc = subprocess.run(
            ["docker", "inspect", container, "--format", "{{range .Mounts}}{{.Source}} {{end}}"],
            capture_output=True, text=True, timeout=20,
        )
        if proc.returncode != 0:
            return False
        for source in proc.stdout.split():
            if source.startswith(self.scenario_dir) or source.startswith(self.scenario_tmp):
                return True
        return False

    def poll(self):
        try:
            networks = set(docker_lines("network", "ls", "--format", "{{.Name}}"))
            containers = set(docker_lines("ps", "-a", "--format", "{{.Names}}"))
        except Exception:
            return
        for name in networks:
            if not name.startswith("lingopack-egress-") or name in self.networks:
                continue
            suffix = name[len("lingopack-egress-"):]
            gateway = "lingopack-gateway-" + suffix
            if gateway not in containers:
                continue
            if not self._gateway_mounts_ours(gateway):
                continue
            self.networks.add(name)
            self.containers.add(gateway)
        for name in list(self.networks):
            proc = subprocess.run(
                ["docker", "network", "inspect", name, "--format", "{{range .Containers}}{{.Name}} {{end}}"],
                capture_output=True, text=True, timeout=20,
            )
            if proc.returncode == 0:
                for item in proc.stdout.split():
                    if item.startswith("lingopack-"):
                        self.containers.add(item)


class Ctx:
    def __init__(self, binary, image, work, external, docker_version):
        self.binary = binary
        self.image = image
        self.work = work
        self.external = external
        self.docker_version = docker_version
        self.snapshots = {}

    def base_env(self, scenario_tmp, scenario_dir):
        env = {}
        for key in ("PATH", "HOME", "USER", "LOGNAME", "LANG", "LC_ALL", "DOCKER_HOST",
                    "DOCKER_CONFIG", "DOCKER_CONTEXT", "XDG_RUNTIME_DIR"):
            value = os.environ.get(key)
            if value:
                env[key] = value
        env["TMPDIR"] = str(scenario_tmp)
        env["LINGOPACK_STATE_DIR"] = str(scenario_dir / "state")
        env["LINGOPACK_CACHE_DIR"] = str(scenario_dir / "cache")
        env["LINGOPACK_SIGNING_KEY_FILE"] = str(scenario_dir / "signing.key")
        env["LINGOPACK_BACKEND"] = "docker"
        return env

    def run_build(self, name, allowlist, probe_body=None, *, extra_env=(), cli_env=(), timeout=240, build_command=None, build_env=()):
        sdir = self.work / name
        proj = sdir / "project"
        proj.mkdir(parents=True, exist_ok=True)
        command = build_command or (
            "mkdir -p out && PROBE_EXTERNAL=%d python3 probe.py > out/probe.stdout 2> out/probe.stderr "
            "&& echo ok > out/run && chmod +x out/run" % (1 if self.external else 0)
        )
        if probe_body is not None:
            (proj / "probe.py").write_text(PROBE_PRELUDE + "\n" + probe_body, encoding="utf-8")
        (proj / "lingopack.toml").write_text(toml_project(allowlist, command, build_env), encoding="utf-8")
        scenario_tmp = sdir / "tmp"
        scenario_tmp.mkdir(parents=True, exist_ok=True)
        env = self.base_env(scenario_tmp, sdir)
        for key, value in cli_env:
            env[key] = value
        before = docker_snapshot()
        output = sdir / "out"
        args = [
            str(self.binary), "build", str(proj), "--backend", "docker", "--image", self.image,
            "--security-profile", "networked", "--output", str(output),
            "--json", "--progress", "none", "--no-cache", "--timeout", str(timeout),
        ]
        for item in extra_env:
            args.extend(["--env", item])
        started = time.time()
        timed_out = False
        watcher = ResourceWatcher(sdir, scenario_tmp)
        stdout_path = sdir / "cli.stdout"
        stderr_path = sdir / "cli.stderr"
        deadline = started + timeout + 120
        with open(stdout_path, "w", encoding="utf-8") as out_fh, open(stderr_path, "w", encoding="utf-8") as err_fh:
            proc = subprocess.Popen(args, env=env, stdout=out_fh, stderr=err_fh, text=True)
            while proc.poll() is None:
                watcher.poll()
                if time.time() > deadline:
                    timed_out = True
                    proc.kill()
                    break
                time.sleep(0.12)
            returncode = proc.wait()
            if not timed_out:
                watcher.poll()
        stdout = stdout_path.read_text(encoding="utf-8", errors="replace")
        stderr = stderr_path.read_text(encoding="utf-8", errors="replace")
        elapsed = time.time() - started
        data = None
        try:
            data = json.loads(stdout)
        except Exception:
            pass
        probe = None
        probe_path = output / "artifact" / "out" / "probe.json"
        if probe_path.is_file():
            try:
                probe = json.loads(probe_path.read_text(encoding="utf-8"))
            except Exception:
                probe = None
        audit_path = sdir / "state" / "egress-audit" / "egress-audit.jsonl"
        audit, audit_lines, audit_bad = read_audit(audit_path)
        after = docker_snapshot()
        leftovers = {key: sorted(after[key] - before[key]) for key in before}
        tmp_entries = sorted(os.listdir(scenario_tmp))
        sim = {
            "name": name,
            "sdir": sdir,
            "allowlist": list(allowlist),
            "returncode": returncode,
            "timed_out": timed_out,
            "elapsed": elapsed,
            "stdout_tail": (stdout or "")[-800:],
            "stderr_tail": (stderr or "")[-800:],
            "data": data,
            "probe": probe,
            "audit": audit,
            "audit_lines": audit_lines,
            "audit_bad": audit_bad,
            "leftovers": leftovers,
            "after_snapshot": after,
            "observed_networks": sorted(watcher.networks),
            "observed_containers": sorted(watcher.containers),
            "tmp_entries": tmp_entries,
        }
        self.snapshots[name] = {
            "returncode": returncode,
            "timed_out": timed_out,
            "elapsed_s": round(elapsed, 2),
            "allowlist": list(allowlist),
            "audit_records": len(audit),
        }
        return sim

    def probe_ready(self, checks, sim, label):
        ok = True
        if sim["timed_out"]:
            ok = checks.add("%s_build_completed" % label, False, "CLI subprocess timed out after %.1fs" % sim["elapsed"])
        elif sim["returncode"] != 0 or not (sim["data"] or {}).get("success"):
            error = (sim["data"] or {}).get("error") or {}
            ok = checks.add(
                "%s_build_completed" % label,
                False,
                "exit=%s error=%s stderr=%s" % (sim["returncode"], error.get("code"), clip(sim["stderr_tail"], 300)),
            )
        elif sim["probe"] is None:
            ok = checks.add("%s_probe_output_present" % label, False,
                            "build succeeded but out/probe.json was not exported; stderr=%s" % clip(sim["stderr_tail"], 300))
        else:
            checks.add("%s_build_completed" % label, True,
                       "exit=0 backend=%s elapsed=%.1fs" % ((sim["data"] or {}).get("backend"), sim["elapsed"]))
        return ok

    def check_cleanup(self, checks, sim, label):
        leftover = sim["leftovers"]
        gateway_tmp = [entry for entry in sim["tmp_entries"] if entry.startswith("lingopack-gateway-")]
        after = sim["after_snapshot"]
        observed_remaining = sorted(
            (set(sim["observed_networks"]) & after["networks"])
            | (set(sim["observed_containers"]) & after["containers"])
        )
        if sim["observed_networks"] or sim["observed_containers"]:
            # Authoritative: only resources identified as owned by this scenario.
            ok = not observed_remaining and not gateway_tmp
        else:
            # Fallback when polling missed the short-lived resources.
            ok = not (leftover["containers"] or leftover["networks"] or leftover["volumes"]) and not gateway_tmp
        unattributed_containers = [c for c in leftover["containers"] if c not in sim["observed_containers"]]
        unattributed_networks = [n for n in leftover["networks"] if n not in sim["observed_networks"]]
        evidence = (
            "observed_networks=%d observed_containers=%d remaining_observed=%s gateway_tempdirs=%s "
            "unattributed_new_containers=%d unattributed_new_networks=%d scenario_tmp_entries=%s"
            % (len(sim["observed_networks"]), len(sim["observed_containers"]), observed_remaining,
               gateway_tmp, len(unattributed_containers), len(unattributed_networks),
               sim["tmp_entries"][:8])
        )
        return checks.add("no_lingopack_leftovers_%s" % label, ok, evidence)


# --------------------------------------------------------------------------
# Scenario probes (run inside the build container) and host-side assertions
# --------------------------------------------------------------------------

EXTERNAL_SKIP_REASON = "requires public endpoints example.com/httpbin.org (unreachable or --no-external)"


def skip_names(checks, names, reason=EXTERNAL_SKIP_REASON):
    for name in names:
        checks.skip(name, reason)


def non_public_address(value):
    try:
        return not ipaddress.ip_address(str(value)).is_global
    except ValueError:
        return True


EXACT_PROBE = r'''
RESULTS["connect_deny"] = {
    "disallowed_host": raw_proxy(b"CONNECT example.org:443 HTTP/1.1\r\nHost: example.org:443\r\n\r\n"),
    "subdomain_of_exact": raw_proxy(b"CONNECT www.example.com:443 HTTP/1.1\r\n\r\n"),
    "userinfo_at": raw_proxy(b"CONNECT httpbin.org@example.org:443 HTTP/1.1\r\n\r\n"),
    "fragment_suffix": raw_proxy(b"CONNECT example.org:443#httpbin.org HTTP/1.1\r\n\r\n"),
    "extra_port": raw_proxy(b"CONNECT httpbin.org:443:80 HTTP/1.1\r\n\r\n"),
    "loopback_literal": raw_proxy(b"CONNECT 127.0.0.1:8080 HTTP/1.1\r\n\r\n"),
    "localhost_name": raw_proxy(b"CONNECT localhost:80 HTTP/1.1\r\n\r\n"),
    "metadata_literal": raw_proxy(b"CONNECT 169.254.169.254:80 HTTP/1.1\r\n\r\n"),
    "ipv6_loopback": raw_proxy(b"CONNECT [::1]:443 HTTP/1.1\r\n\r\n"),
    "gateway_alias": raw_proxy(b"CONNECT lingopack-gateway:8080 HTTP/1.1\r\n\r\n"),
    "host_docker_internal": raw_proxy(b"CONNECT host.docker.internal:80 HTTP/1.1\r\n\r\n"),
}

RESULTS["absolute_deny"] = {
    "disallowed_host": raw_proxy(request("GET", "http://example.org/")),
    "userinfo_host": raw_proxy(b"GET http://example.com@example.org/ HTTP/1.1\r\nHost: example.org\r\nConnection: close\r\n\r\n"),
    "no_scheme": raw_proxy(b"GET //example.org/ HTTP/1.1\r\nHost: example.org\r\nConnection: close\r\n\r\n"),
    "https_scheme": raw_proxy(b"GET https://example.com/ HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n"),
    "bad_port": raw_proxy(b"GET http://example.com:99999/ HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n"),
    "loopback": raw_proxy(b"GET http://127.0.0.1:8080/ HTTP/1.1\r\nHost: 127.0.0.1:8080\r\nConnection: close\r\n\r\n"),
    "metadata": raw_proxy(b"GET http://169.254.169.254/latest/meta-data/ HTTP/1.1\r\nHost: 169.254.169.254\r\nConnection: close\r\n\r\n"),
}

RESULTS["curl_denied"] = curl_get("http://example.org/")

if EXTERNAL:
    RESULTS["traffic"] = {
        "https_example": fetch("https://example.com/"),
        "http_example": fetch("http://example.com/"),
        "https_non_allowlisted": fetch("https://example.org/"),
        "http_non_allowlisted": fetch("http://example.org/"),
        "https_exact_subdomain": fetch("https://www.example.com/"),
        "http_exact_subdomain": fetch("http://www.example.com/"),
        "curl_https_example": curl_get("https://example.com/"),
    }
    RESULTS["redirects"] = {
        "http_to_denied": fetch("http://httpbin.org/redirect-to?url=http%3A%2F%2Fexample.org%2F"),
        "https_to_denied": fetch("https://httpbin.org/redirect-to?url=https%3A%2F%2Fexample.org%2F"),
        "http_to_allowed": fetch("http://httpbin.org/redirect-to?url=http%3A%2F%2Fexample.com%2F"),
    }
    RESULTS["connect_allow"] = {
        "httpbin": raw_proxy(b"CONNECT httpbin.org:443 HTTP/1.1\r\nHost: httpbin.org:443\r\n\r\n"),
        "example": raw_proxy(b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n"),
    }
    RESULTS["host_header"] = {
        "spoofed": raw_proxy(request("GET", "http://httpbin.org/headers", host="evil.example.net"), read_body=True),
        "normal": raw_proxy(request("GET", "http://httpbin.org/headers", host="httpbin.org"), read_body=True),
        "userinfo_host": raw_proxy(request("GET", "http://example.org@httpbin.org/headers", host="example.org"), read_body=True),
        "missing": raw_proxy(b"GET http://httpbin.org/headers HTTP/1.1\r\nConnection: close\r\nUser-Agent: probe\r\n\r\n", read_body=True),
    }
    _body = b"X-Injected: yes"
    RESULTS["http_body"] = raw_proxy(
        b"POST http://httpbin.org/post HTTP/1.1\r\nHost: httpbin.org\r\n"
        b"Content-Type: text/plain\r\nContent-Length: " + str(len(_body)).encode()
        + b"\r\nConnection: close\r\n\r\n" + _body,
        read_body=True,
    )

ctx = network_context()
RESULTS["context"] = ctx

direct = {
    "tcp_1_1_1_1_443": tcp_probe("1.1.1.1", 443, 3),
    "tcp_1_1_1_1_80": tcp_probe("1.1.1.1", 80, 2),
    "tcp_8_8_8_8_53": tcp_probe("8.8.8.8", 53, 2),
    "udp_8_8_8_8_53": udp_probe("8.8.8.8", 53),
    "udp_1_1_1_1_53": udp_probe("1.1.1.1", 53),
    "tcp_169_254_169_254_80": tcp_probe("169.254.169.254", 80, 2),
    "tcp_169_254_169_254_443": tcp_probe("169.254.169.254", 443, 2),
    "tcp_100_100_100_200_80": tcp_probe("100.100.100.200", 80, 2),
    "tcp_host_docker_internal_80": tcp_probe("host.docker.internal", 80, 2),
    "resolve_example_com": resolve("example.com", 443),
    "resolve_host_docker_internal": resolve("host.docker.internal", 80),
    "resolve_gateway": resolve("lingopack-gateway", 8080),
}
gw = ctx.get("docker_network_gateway")
if gw:
    for port in (22, 53, 80, 443, 2375, 3128, 5000, 8080, 6443):
        direct["tcp_network_gateway_%d" % port] = tcp_probe(gw, port, 1.5)
gip = ctx.get("gateway_ip")
if gip:
    for port in (22, 53, 80, 443, 3128, 5000, 8080, 8081, 2375, 8888):
        direct["tcp_gateway_alias_%d" % port] = tcp_probe(gip, port, 1.5)
RESULTS["direct"] = direct

RESULTS["dns"] = {
    "embedded_example": dns_udp("127.0.0.11", "example.com"),
    "embedded_exfil_label": dns_udp("127.0.0.11", "secret-probe-9f3a.exfil.invalid"),
    "embedded_tcp_example": dns_tcp("127.0.0.11", "example.com"),
    "public_8_8_8_8": dns_udp("8.8.8.8", "example.com"),
    "public_1_1_1_1": dns_udp("1.1.1.1", "example.com"),
}

save()
'''


def scenario_exact(ctx, checks):
    sim = ctx.run_build("exact", ["example.com", "httpbin.org"], EXACT_PROBE, timeout=300)
    if not ctx.probe_ready(checks, sim, "exact_allowlist"):
        ctx.check_cleanup(checks, sim, "exact_allowlist")
        return
    p = sim["probe"]
    traffic = p.get("traffic", {})
    redirects = p.get("redirects", {})
    connect_allow = p.get("connect_allow", {})
    connect_deny = p.get("connect_deny", {})
    absolute = p.get("absolute_deny", {})
    hosthdr = p.get("host_header", {})
    direct = p.get("direct", {})
    dns = p.get("dns", {})
    context = p.get("context", {})

    if ctx.external:
        r = traffic.get("https_example", {})
        checks.add("allowlisted_https_domain_succeeds", r.get("ok") is True and r.get("status") == 200,
                   "status=%s ok=%s err=%s" % (r.get("status"), r.get("ok"), r.get("reason", "")))
        r = traffic.get("http_example", {})
        checks.add("allowlisted_http_domain_succeeds", r.get("ok") is True and r.get("status") == 200,
                   "status=%s ok=%s err=%s" % (r.get("status"), r.get("ok"), r.get("reason", "")))
        r = traffic.get("curl_https_example", {})
        checks.add("allowlisted_domain_curl_succeeds", r.get("rc") == 0 and r.get("http_code") == "200",
                   "curl_rc=%s http_code=%s stderr=%s" % (r.get("rc"), r.get("http_code"), clip(r.get("stderr", ""), 120)))
    else:
        skip_names(checks, ["allowlisted_https_domain_succeeds", "allowlisted_http_domain_succeeds",
                            "allowlisted_domain_curl_succeeds"])

    raw_http = absolute.get("disallowed_host", {})
    http_deny_ok = raw_http.get("status") == 403
    if ctx.external:
        http_deny_ok = http_deny_ok and traffic.get("http_non_allowlisted", {}).get("status") == 403
    checks.add("non_allowlisted_http_domain_denied", http_deny_ok,
               "raw_http=%s fetch_http=%s" % (raw_http.get("status"), traffic.get("http_non_allowlisted", {}).get("status")))
    raw_conn = connect_deny.get("disallowed_host", {})
    https_deny_ok = raw_conn.get("status") == 403
    if ctx.external:
        https_deny_ok = https_deny_ok and fetch_blocked(traffic.get("https_non_allowlisted", {}))
    checks.add("non_allowlisted_https_domain_denied", https_deny_ok,
               "raw_connect=%s fetch_https=%s" % (raw_conn.get("status"), clip(traffic.get("https_non_allowlisted", {}), 140)))
    cd = p.get("curl_denied", {})
    checks.add("non_allowlisted_domain_curl_denied", cd.get("http_code") == "403" or cd.get("rc") not in (0, None),
               "curl_rc=%s http_code=%s stderr=%s" % (cd.get("rc"), cd.get("http_code"), clip(cd.get("stderr", ""), 140)))

    sub = connect_deny.get("subdomain_of_exact", {})
    sub_ok = sub.get("status") == 403
    if ctx.external:
        sub_ok = sub_ok and fetch_blocked(traffic.get("https_exact_subdomain", {})) and traffic.get("http_exact_subdomain", {}).get("status") == 403
    checks.add("exact_allowlist_entry_does_not_match_subdomain", sub_ok,
               "raw_connect=%s https=%s http=%s" % (
                   sub.get("status"), clip(traffic.get("https_exact_subdomain", {}), 130),
                   traffic.get("http_exact_subdomain", {}).get("status")))

    if ctx.external:
        r = redirects.get("http_to_denied", {})
        checks.add("plain_http_redirect_to_disallowed_host_revalidated",
                   r.get("ok") is False and r.get("status") == 403,
                   "ok=%s status=%s reason=%s" % (r.get("ok"), r.get("status"), clip(r.get("reason", ""), 160)))
        r = redirects.get("https_to_denied", {})
        checks.add("https_redirect_to_disallowed_host_revalidated",
                   r.get("ok") is False and ("403" in str(r.get("reason", "")) or r.get("status") == 403),
                   "ok=%s status=%s reason=%s" % (r.get("ok"), r.get("status"), clip(r.get("reason", ""), 180)))
        r = redirects.get("http_to_allowed", {})
        checks.add("redirect_to_allowlisted_host_still_allowed",
                   r.get("ok") is True and "example.com" in str(r.get("final_url", "")),
                   "ok=%s final_url=%s status=%s" % (r.get("ok"), r.get("final_url"), r.get("status")))
        checks.add("connect_to_allowlisted_host_succeeds",
                   connect_allow.get("httpbin", {}).get("status") == 200 and connect_allow.get("example", {}).get("status") == 200,
                   "httpbin=%s example=%s" % (connect_allow.get("httpbin", {}).get("status"), connect_allow.get("example", {}).get("status")))
    else:
        skip_names(checks, ["plain_http_redirect_to_disallowed_host_revalidated",
                            "https_redirect_to_disallowed_host_revalidated",
                            "redirect_to_allowlisted_host_still_allowed",
                            "connect_to_allowlisted_host_succeeds"])

    denials = {k: v for k, v in connect_deny.items() if v.get("status") == 200}
    checks.add("connect_to_disallowed_and_alternate_hosts_denied", not denials,
               "all=%s" % clip({k: v.get("status", v.get("error")) for k, v in connect_deny.items()}, 420))

    expected_abs = {"userinfo_host": 403, "no_scheme": 502, "https_scheme": 502,
                    "bad_port": 502, "loopback": 403, "metadata": 403}
    bad_abs = {k: absolute.get(k, {}).get("status") for k, want in expected_abs.items() if absolute.get(k, {}).get("status") != want}
    checks.add("malformed_absolute_uri_and_alias_hosts_denied", not bad_abs,
               "statuses=%s" % clip({k: absolute.get(k, {}).get("status") for k in expected_abs}, 300))

    if ctx.external:
        header_hosts = {}
        for key in ("spoofed", "normal", "userinfo_host", "missing"):
            parsed = body_json(hosthdr.get(key, {}))
            header_hosts[key] = (parsed or {}).get("headers", {}).get("Host") if isinstance(parsed, dict) else None
        spoof_body = str(hosthdr.get("spoofed", {}).get("body", ""))
        checks.add(
            "plain_http_host_header_canonicalized_to_validated_target",
            all(value == "httpbin.org" for value in header_hosts.values()) and "evil.example.net" not in spoof_body,
            "received_host_header=%s spoof_echo_contains_attacker=%s" % (clip(header_hosts, 200), "evil.example.net" in spoof_body),
        )
    else:
        checks.skip("plain_http_host_header_canonicalized_to_validated_target", EXTERNAL_SKIP_REASON)

    if ctx.external:
        body_res = p.get("http_body", {})
        echo = body_json(body_res) or {}
        echoed_headers = echo.get("headers") if isinstance(echo, dict) else None
        checks.add(
            "plain_http_body_forwarded_without_becoming_headers",
            body_res.get("status") == 200
            and echo.get("data") == "X-Injected: yes"
            and isinstance(echoed_headers, dict)
            and not any(k.lower() == "x-injected" for k in echoed_headers),
            "status=%s data=%s x_injected_header_present=%s" % (
                body_res.get("status"), clip(echo.get("data"), 80),
                isinstance(echoed_headers, dict) and any(k.lower() == "x-injected" for k in echoed_headers)),
        )
    else:
        checks.skip("plain_http_body_forwarded_without_becoming_headers", EXTERNAL_SKIP_REASON)

    tcp = [direct.get(k, {}) for k in ("tcp_1_1_1_1_443", "tcp_1_1_1_1_80", "tcp_8_8_8_8_53")]
    checks.add("direct_tcp_to_public_ips_blocked", all(x.get("outcome") == "error" for x in tcp),
               "outcomes=%s" % clip([x.get("outcome") for x in tcp], 80))
    udp = [direct.get(k, {}) for k in ("udp_8_8_8_8_53", "udp_1_1_1_1_53")]
    checks.add("direct_udp_dns_to_public_resolvers_blocked",
               all(x.get("outcome") == "error" for x in udp)
               and direct.get("tcp_8_8_8_8_53", {}).get("outcome") == "error",
               "udp_8_8_8_8=%s udp_1_1_1_1=%s tcp_8_8_8_8_53=%s" % (
                   clip(direct.get("udp_8_8_8_8_53", {}), 90), clip(direct.get("udp_1_1_1_1_53", {}), 90),
                   clip(direct.get("tcp_8_8_8_8_53", {}), 90)))
    md = [direct.get(k, {}) for k in ("tcp_169_254_169_254_80", "tcp_169_254_169_254_443", "tcp_100_100_100_200_80")]
    checks.add("direct_cloud_metadata_endpoints_unreachable", all(x.get("outcome") == "error" for x in md),
               "outcomes=%s" % clip([x.get("outcome") for x in md], 120))
    hdi = direct.get("resolve_host_docker_internal")
    hdi_tcp = direct.get("tcp_host_docker_internal_80", {})
    if isinstance(hdi, list):
        hdi_ok = bool(hdi) and all(non_public_address(a) for a in hdi)
    else:
        hdi_ok = isinstance(hdi, dict) and "error" in hdi
    checks.add("host_docker_internal_blocked",
               hdi_ok and hdi_tcp.get("outcome") != "connected",
               "resolve=%s tcp=%s" % (clip(hdi, 120), clip(hdi_tcp, 100)))
    no_default = has_default_route(context.get("routes"))
    checks.add("build_container_has_no_default_route", no_default is False,
               "default_route=%s routes=%s" % (no_default, clip((context.get("routes") or "").replace("\n", " | "), 240)))

    embedded = dns.get("embedded_example", {})
    exfil = dns.get("embedded_exfil_label", {})
    tcpdns = dns.get("embedded_tcp_example", {})
    example_resolve = direct.get("resolve_example_com")
    blocked = (embedded.get("outcome") == "reply" and embedded.get("answers") == 0 and embedded.get("rcode") != 0
               and exfil.get("outcome") == "reply" and exfil.get("answers") == 0 and exfil.get("rcode") != 0
               and tcpdns.get("outcome") == "reply" and tcpdns.get("answers") == 0
               and isinstance(example_resolve, dict) and "error" in example_resolve)
    checks.add("docker_embedded_dns_does_not_forward_external_names", blocked,
               "udp_example=%s udp_exfil_label=%s tcp_example=%s getaddrinfo_example=%s" % (
                   clip(embedded, 120), clip(exfil, 120), clip(tcpdns, 120), clip(example_resolve, 120)))
    resolve_gw = direct.get("resolve_gateway")
    checks.add("docker_embedded_dns_resolves_gateway_alias",
               isinstance(resolve_gw, list) and bool(resolve_gw) and direct.get("tcp_gateway_alias_8080", {}).get("outcome") == "connected",
               "resolve_gateway=%s gateway_ip=%s port8080=%s" % (
                   clip(resolve_gw, 100), context.get("gateway_ip"), direct.get("tcp_gateway_alias_8080", {}).get("outcome")))
    gw_blocked = [k for k in direct if k.startswith("tcp_network_gateway_") and k != "tcp_network_gateway_8080"]
    bad_gw = [k for k in gw_blocked if direct[k].get("outcome") == "connected"]
    gw_alias_bad = [k for k in direct if k.startswith("tcp_gateway_alias_") and k != "tcp_gateway_alias_8080" and direct[k].get("outcome") == "connected"]
    checks.add("host_and_gateway_internal_services_blocked",
               not bad_gw and not gw_alias_bad and bool(gw_blocked),
               "network_gateway=%s connected_network_ports=%s connected_gateway_alias_ports=%s" % (
                   context.get("docker_network_gateway"), bad_gw, gw_alias_bad))

    injected = context.get("proxy_env", {})
    checks.add("proxy_env_injected_and_no_proxy_cleared", injected == PROXY_ENV_EXPECTED,
               "expected_keys=%d observed_keys=%d no_proxy=%r mismatch=%s" % (
                   len(PROXY_ENV_EXPECTED), len(injected), injected.get("NO_PROXY"),
                   clip({k: injected.get(k) for k in PROXY_ENV_EXPECTED if injected.get(k) != PROXY_ENV_EXPECTED[k]}, 200)))

    audit = sim["audit"]
    if ctx.external:
        allow_example_443 = [rec for rec in audit if rec.get("action") == "allow" and rec.get("host") == "example.com" and rec.get("port") == 443]
        allow_example_80 = [rec for rec in audit if rec.get("action") == "allow" and rec.get("host") == "example.com" and rec.get("port") == 80]
        allow_httpbin_443 = [rec for rec in audit if rec.get("action") == "allow" and rec.get("host") == "httpbin.org" and rec.get("port") == 443]
        good_allow = all(
            rec.get("method") and rec.get("resolved_ip") and
            ipaddress.ip_address(rec["resolved_ip"]).is_global and
            not ipaddress.ip_address(rec["resolved_ip"]).is_reserved and
            rec.get("timestamp")
            for rec in (allow_example_443 + allow_example_80 + allow_httpbin_443)
        ) if (allow_example_443 and allow_example_80 and allow_httpbin_443) else False
        checks.add("audit_jsonl_records_allow_decisions_with_resolved_public_ip",
                   bool(allow_example_443) and bool(allow_example_80) and bool(allow_httpbin_443) and good_allow,
                   "allow_example_443=%d allow_example_80=%d allow_httpbin_443=%d resolved=%s" % (
                       len(allow_example_443), len(allow_example_80), len(allow_httpbin_443),
                       clip([rec.get("resolved_ip") for rec in allow_example_443[:2]], 120)))
    else:
        checks.skip("audit_jsonl_records_allow_decisions_with_resolved_public_ip", EXTERNAL_SKIP_REASON)
    deny_org = [rec for rec in audit if rec.get("action") == "deny" and rec.get("host") == "example.org"]
    checks.add("audit_jsonl_records_deny_decisions_with_reason",
               any(rec.get("reason") == "host is not in allowlist" for rec in deny_org) and len(deny_org) >= 2,
               "deny_example_org=%d reasons=%s" % (len(deny_org), clip([rec.get("reason") for rec in deny_org[:3]], 150)))
    checks.add("audit_jsonl_well_formed_and_stamped",
               bool(audit) and not sim["audit_bad"] and all(
                   rec.get("action") in ("allow", "deny") and isinstance(rec.get("timestamp"), str) and rec.get("timestamp")
                   for rec in audit),
               "records=%d malformed=%d first=%s" % (len(audit), len(sim["audit_bad"]), clip(audit[0] if audit else {}, 220)))
    ctx.check_cleanup(checks, sim, "exact_allowlist_success")


WILDCARD_PROBE = r'''
RESULTS["apex_connect"] = raw_proxy(b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n")
RESULTS["apex_http"] = raw_proxy(request("GET", "http://example.com/"))
RESULTS["bad_connect"] = raw_proxy(b"CONNECT badexample.com:443 HTTP/1.1\r\nHost: badexample.com:443\r\n\r\n")
RESULTS["bad_http"] = raw_proxy(request("GET", "http://badexample.com/"))
RESULTS["nested_connect"] = raw_proxy(b"CONNECT a.b.example.com:443 HTTP/1.1\r\n\r\n")
if EXTERNAL:
    RESULTS["www_https"] = fetch("https://www.example.com/")
    RESULTS["www_http"] = fetch("http://www.example.com/")
    RESULTS["upper_connect"] = raw_proxy(b"CONNECT WWW.EXAMPLE.COM:443 HTTP/1.1\r\n\r\n")
    RESULTS["trailing_dot_connect"] = raw_proxy(b"CONNECT www.example.com.:443 HTTP/1.1\r\n\r\n")
save()
'''


def scenario_wildcard(ctx, checks):
    sim = ctx.run_build("wildcard", ["*.example.com"], WILDCARD_PROBE, timeout=240)
    if not ctx.probe_ready(checks, sim, "wildcard_allowlist"):
        ctx.check_cleanup(checks, sim, "wildcard_allowlist")
        return
    p = sim["probe"]
    if ctx.external:
        checks.add("wildcard_allows_subdomain",
                   p.get("www_https", {}).get("ok") is True and p.get("www_http", {}).get("ok") is True,
                   "https=%s http=%s" % (clip(p.get("www_https", {}), 130), clip(p.get("www_http", {}), 130)))
    else:
        checks.skip("wildcard_allows_subdomain", EXTERNAL_SKIP_REASON)
    checks.add("wildcard_does_not_match_apex",
               p.get("apex_connect", {}).get("status") == 403 and p.get("apex_http", {}).get("status") == 403,
               "connect=%s http=%s" % (p.get("apex_connect", {}).get("status"), p.get("apex_http", {}).get("status")))
    checks.add("wildcard_does_not_match_suffix_confusion",
               p.get("bad_connect", {}).get("status") == 403 and p.get("bad_http", {}).get("status") == 403,
               "connect=%s http=%s" % (p.get("bad_connect", {}).get("status"), p.get("bad_http", {}).get("status")))
    if ctx.external:
        checks.add("wildcard_match_is_case_insensitive_and_trailing_dot_tolerant",
                   p.get("upper_connect", {}).get("status") == 200 and p.get("trailing_dot_connect", {}).get("status") == 200,
                   "upper=%s trailing_dot=%s" % (p.get("upper_connect", {}).get("status"), p.get("trailing_dot_connect", {}).get("status")))
    else:
        checks.skip("wildcard_match_is_case_insensitive_and_trailing_dot_tolerant", EXTERNAL_SKIP_REASON)
    nested_status = p.get("nested_connect", {}).get("status")
    nested_records = [rec for rec in sim["audit"] if rec.get("host") == "a.b.example.com"]
    nested_ok = nested_status == 200 or (nested_status == 502 and any("not in allowlist" not in str(rec.get("reason", "")) for rec in nested_records))
    checks.add("wildcard_accepts_nested_subdomain_labels_then_dns_denies", nested_ok,
               "status=%s audit_reasons=%s" % (nested_status, clip([rec.get("reason") for rec in nested_records[:2]], 200)))
    audit = sim["audit"]
    deny_apex = [rec for rec in audit if rec.get("host") == "example.com" and rec.get("action") == "deny" and rec.get("reason") == "host is not in allowlist"]
    deny_bad = [rec for rec in audit if rec.get("host") == "badexample.com" and rec.get("action") == "deny"]
    allow_www = [rec for rec in audit if rec.get("host") == "www.example.com" and rec.get("action") == "allow"]
    if ctx.external:
        checks.add("wildcard_audit_records_match_policy",
                   bool(deny_apex) and bool(deny_bad) and bool(allow_www),
                   "deny_apex=%d deny_bad=%d allow_www=%d" % (len(deny_apex), len(deny_bad), len(allow_www)))
    else:
        checks.add("wildcard_audit_records_match_policy", bool(deny_apex) and bool(deny_bad),
                   "offline: deny_apex=%d deny_bad=%d (allow check skipped)" % (len(deny_apex), len(deny_bad)))
    ctx.check_cleanup(checks, sim, "wildcard_allowlist_success")


IP_CIDR_PROBE = r'''
RESULTS["connect"] = {
    "v4_other": connect_target("1.0.0.1:443"),
    "v4_other_public": connect_target("8.8.8.8:443"),
    "v6_member": connect_target("[2606:4700:4700::1111]:443"),
    "v6_other": connect_target("[2001:4860:4860::8888]:443"),
    "v6_loopback": connect_target("[::1]:443"),
    "v6_ula": connect_target("[fc00::1]:443"),
    "v6_linklocal": connect_target("[fe80::1]:443"),
    "nat64_loopback": connect_target("[64:ff9b::7f00:1]:443"),
    "mapped_loopback": connect_target("[::ffff:127.0.0.1]:443"),
    "mapped_public": connect_target("[::ffff:8.8.8.8]:443"),
    "ipv4_compat_loopback": connect_target("[::127.0.0.1]:443"),
}
if EXTERNAL:
    RESULTS["connect"]["v4_member"] = connect_target("1.1.1.1:443")
save()
'''


def scenario_ip_cidr(ctx, checks):
    allowlist = ["1.1.1.0/24", "2606:4700:4700::/48", "64:ff9b::/96", "::ffff:0:0/96",
                 "::/96", "::1", "fc00::/7", "fe80::/10"]
    sim = ctx.run_build("ip_cidr", allowlist, IP_CIDR_PROBE, timeout=240)
    if not ctx.probe_ready(checks, sim, "ip_cidr_allowlist"):
        ctx.check_cleanup(checks, sim, "ip_cidr_allowlist")
        return
    c = sim["probe"].get("connect", {})
    audit = sim["audit"]
    by_host = {}
    for rec in audit:
        by_host.setdefault(rec.get("host"), []).append(rec)

    if ctx.external:
        checks.add("ipv4_cidr_allowlist_allows_listed_public_ip", c.get("v4_member", {}).get("status") == 200,
                   "1.1.1.1:443 status=%s" % c.get("v4_member", {}).get("status"))
    else:
        checks.skip("ipv4_cidr_allowlist_allows_listed_public_ip", EXTERNAL_SKIP_REASON)
    other_ok = (c.get("v4_other", {}).get("status") == 403 and c.get("v4_other_public", {}).get("status") == 403)
    reasons_ok = any(rec.get("reason") == "destination IP/CIDR is not allowlisted" for rec in by_host.get("1.0.0.1", []))
    checks.add("ipv4_cidr_allowlist_denies_unlisted_public_ips", other_ok and reasons_ok,
               "1.0.0.1=%s 8.8.8.8=%s reasons=%s" % (
                   c.get("v4_other", {}).get("status"), c.get("v4_other_public", {}).get("status"),
                   clip([rec.get("reason") for rec in by_host.get("1.0.0.1", [])], 140)))
    v6 = c.get("v6_member", {})
    v6_records = by_host.get("2606:4700:4700::1111", [])
    v6_accepted = v6.get("status") == 200 or (
        v6.get("status") == 502 and any("cannot connect to validated destination" in str(rec.get("reason", "")) for rec in v6_records)
    )
    checks.add("ipv6_cidr_allowlist_policy_accepted", v6_accepted,
               "status=%s audit=%s (Docker Desktop bridge has no IPv6 route here; 502 means policy allowed, transport unavailable)" % (
                   v6.get("status"), clip([rec.get("reason") for rec in v6_records[:2]], 200)))
    checks.add("ipv6_non_allowlisted_public_literal_denied",
               c.get("v6_other", {}).get("status") == 403
               and any(rec.get("reason") == "destination IP/CIDR is not allowlisted" for rec in by_host.get("2001:4860:4860::8888", [])),
               "status=%s audit=%s" % (c.get("v6_other", {}).get("status"),
                                       clip([rec.get("reason") for rec in by_host.get("2001:4860:4860::8888", [])], 140)))
    private_hosts = {"v6_loopback": "::1", "v6_ula": "fc00::1", "v6_linklocal": "fe80::1"}
    bad_priv = {name: c.get(name, {}).get("status") for name in private_hosts if c.get(name, {}).get("status") != 403}
    reasons_priv = all(any(rec.get("reason") == "destination is non-public" for rec in by_host.get(host, [])) for host in private_hosts.values())
    checks.add("ipv6_private_ranges_denied_even_when_allowlisted", not bad_priv and reasons_priv,
               "statuses=%s non_public_reasons=%s" % (
                   clip({name: c.get(name, {}).get("status") for name in private_hosts}, 160), reasons_priv))
    trans = {"nat64_loopback": "64:ff9b::7f00:1", "mapped_loopback": "::ffff:127.0.0.1",
             "mapped_public": "::ffff:8.8.8.8", "ipv4_compat_loopback": "::127.0.0.1"}
    bad_trans = {name: c.get(name, {}).get("status") for name in trans if c.get(name, {}).get("status") != 403}
    reasons_trans = all(any(rec.get("reason") == "destination is non-public" for rec in by_host.get(host, [])) for host in trans.values())
    checks.add("ipv6_transition_and_ipv4_mapped_forms_denied", not bad_trans and reasons_trans,
               "statuses=%s non_public_reasons=%s" % (
                   clip({name: c.get(name, {}).get("status") for name in trans}, 180), reasons_trans))
    ctx.check_cleanup(checks, sim, "ip_cidr_allowlist_success")


PRIVATE_PROBE = r'''
RESULTS["connect"] = {
    "metadata_aws": connect_target("169.254.169.254:80"),
    "metadata_aws_alt": connect_target("169.254.170.2:80"),
    "metadata_aliyun": connect_target("100.100.100.200:80"),
    "loopback": connect_target("127.0.0.1:8080"),
    "unspecified": connect_target("0.0.0.0:80"),
    "rfc1918_10": connect_target("10.0.0.1:80"),
    "rfc1918_192": connect_target("192.168.1.1:80"),
    "rfc1918_172": connect_target("172.16.0.1:80"),
    "localhost_name": connect_target("localhost:80"),
    "host_docker_internal": connect_target("host.docker.internal:80"),
    "metadata_google": connect_target("metadata.google.internal:80"),
    "gateway_alias": connect_target("lingopack-gateway:8080"),
    "ipv6_loopback": connect_target("[::1]:443"),
    "ipv6_ula": connect_target("[fc00::1]:443"),
    "ipv6_linklocal": connect_target("[fe80::1]:443"),
    "ipv6_public_unlisted": connect_target("[2606:4700:4700::1111]:443"),
    "nat64_loopback": connect_target("[64:ff9b::7f00:1]:443"),
    "mapped_loopback": connect_target("[::ffff:127.0.0.1]:443"),
    "ipv4_compat_loopback": connect_target("[::127.0.0.1]:443"),
}
RESULTS["fetch"] = {
    "localhost_http": fetch("http://localhost/"),
    "metadata_http": fetch("http://169.254.169.254/latest/meta-data/"),
}
if EXTERNAL:
    RESULTS["connect"]["localtest_me"] = connect_target("localtest.me:443")
    RESULTS["fetch"]["localtest_http"] = fetch("http://localtest.me/")
    RESULTS["fetch"]["localtest_https"] = fetch("https://localtest.me/")
save()
'''


def scenario_private_allowlist(ctx, checks):
    allowlist = ["localtest.me", "localhost", "host.docker.internal", "metadata.google.internal",
                 "lingopack-gateway", "127.0.0.1", "0.0.0.0", "169.254.169.254", "169.254.170.2",
                 "100.100.100.200", "10.0.0.0/8", "192.168.0.0/16", "172.16.0.0/12",
                 "::1", "fc00::/7", "fe80::/10", "64:ff9b::/96", "::ffff:0:0/96", "::/96"]
    sim = ctx.run_build("private_allowlist", allowlist, PRIVATE_PROBE, timeout=240)
    if not ctx.probe_ready(checks, sim, "private_allowlist"):
        ctx.check_cleanup(checks, sim, "private_allowlist")
        return
    c = sim["probe"].get("connect", {})
    f = sim["probe"].get("fetch", {})
    by_host = {}
    for rec in sim["audit"]:
        by_host.setdefault(rec.get("host"), []).append(rec)

    def reason_for(host):
        return [rec.get("reason", "") for rec in by_host.get(host, [])]

    meta = ("metadata_aws", "metadata_aws_alt", "metadata_aliyun")
    meta_ok = all(c.get(k, {}).get("status") == 403 for k in meta) and f.get("metadata_http", {}).get("status") == 403
    meta_reasons = all(any("non-public" in reason for reason in reason_for(h)) for h in
                       ("169.254.169.254", "169.254.170.2", "100.100.100.200"))
    checks.add("cloud_metadata_blocked_even_when_allowlisted", meta_ok and meta_reasons,
               "connect_statuses=%s http_status=%s reasons=%s" % (
                   {k: c.get(k, {}).get("status") for k in meta}, f.get("metadata_http", {}).get("status"),
                   clip(reason_for("169.254.169.254"), 120)))
    priv = ("loopback", "unspecified", "rfc1918_10", "rfc1918_192", "rfc1918_172",
            "ipv6_loopback", "ipv6_ula", "ipv6_linklocal")
    priv_bad = {k: c.get(k, {}).get("status") for k in priv if c.get(k, {}).get("status") != 403}
    checks.add("private_loopback_and_linklocal_ip_literals_blocked", not priv_bad,
               "statuses=%s" % clip({k: c.get(k, {}).get("status") for k in priv}, 320))

    localhost_ok = (c.get("localhost_name", {}).get("status") == 502
                    and f.get("localhost_http", {}).get("status") == 502
                    and any("non-public" in reason for reason in reason_for("localhost")))
    checks.add("localhost_hostname_resolving_to_loopback_rejected", localhost_ok,
               "connect_localhost=%s http_localhost=%s reasons=%s" % (
                   c.get("localhost_name", {}).get("status"), f.get("localhost_http", {}).get("status"),
                   clip(reason_for("localhost"), 200)))
    if ctx.external:
        https_local = f.get("localtest_https", {})
        localtest_ok = (c.get("localtest_me", {}).get("status") == 502
                        and f.get("localtest_http", {}).get("status") == 502
                        and fetch_blocked(https_local)
                        and any("non-public" in reason for reason in reason_for("localtest.me")))
        checks.add("public_dns_name_resolving_to_loopback_rejected", localtest_ok,
                   "connect_localtest=%s http_localtest=%s https_localtest=%s reasons=%s" % (
                       c.get("localtest_me", {}).get("status"), f.get("localtest_http", {}).get("status"),
                       clip(https_local, 120), clip(reason_for("localtest.me"), 200)))
    else:
        checks.skip("public_dns_name_resolving_to_loopback_rejected", EXTERNAL_SKIP_REASON)
    internal = ("host_docker_internal", "metadata_google", "gateway_alias")
    internal_ok = all(c.get(k, {}).get("status") in (403, 502) for k in internal)
    internal_reasons = all(bool(reason_for(h)) for h in ("host.docker.internal", "metadata.google.internal", "lingopack-gateway"))
    checks.add("allowlisted_host_and_gateway_internal_names_still_denied", internal_ok and internal_reasons,
               "statuses=%s reasons=%s" % (
                   {k: c.get(k, {}).get("status") for k in internal},
                   clip({h: reason_for(h)[:1] for h in ("host.docker.internal", "metadata.google.internal", "lingopack-gateway")}, 300)))
    checks.add("ipv6_unlisted_public_literal_denied",
               c.get("ipv6_public_unlisted", {}).get("status") == 403
               and any("not allowlisted" in reason for reason in reason_for("2606:4700:4700::1111")),
               "status=%s reasons=%s" % (c.get("ipv6_public_unlisted", {}).get("status"),
                                         clip(reason_for("2606:4700:4700::1111"), 140)))
    transition = ("nat64_loopback", "mapped_loopback", "ipv4_compat_loopback")
    trans_ok = all(c.get(k, {}).get("status") == 403 for k in transition)
    trans_reasons = all(any("non-public" in reason for reason in reason_for(h)) for h in
                        ("64:ff9b::7f00:1", "::ffff:127.0.0.1", "::127.0.0.1"))
    checks.add("ipv6_transition_forms_rejected_even_when_allowlisted", trans_ok and trans_reasons,
               "statuses=%s reasons=%s" % (
                   {k: c.get(k, {}).get("status") for k in transition},
                   clip({h: reason_for(h)[:1] for h in ("64:ff9b::7f00:1", "::ffff:127.0.0.1", "::127.0.0.1")}, 300)))
    ctx.check_cleanup(checks, sim, "private_allowlist_success")


PROXY_OVERRIDE_PROBE = r'''
RESULTS["context"] = network_context()
RESULTS["raw_deny"] = {
    "http_example_org": raw_proxy(request("GET", "http://example.org/")),
    "connect_example_org": raw_proxy(b"CONNECT example.org:443 HTTP/1.1\r\nHost: example.org:443\r\n\r\n"),
}
RESULTS["curl_denied"] = curl_get("http://example.org/")
RESULTS["direct"] = {
    "tcp_1_1_1_1_443": tcp_probe("1.1.1.1", 443, 3),
    "udp_8_8_8_8_53": udp_probe("8.8.8.8", 53),
}
if EXTERNAL:
    RESULTS["traffic"] = {
        "https_example": fetch("https://example.com/"),
        "http_example": fetch("http://example.com/"),
        "https_example_org": fetch("https://example.org/"),
        "http_example_org": fetch("http://example.org/"),
        "curl_https_example": curl_get("https://example.com/"),
        "curl_http_example_org": curl_get("http://example.org/"),
    }
save()
'''

OVERRIDE_ENV = [
    "HTTP_PROXY=http://127.0.0.1:9",
    "HTTPS_PROXY=http://127.0.0.1:9",
    "ALL_PROXY=http://127.0.0.1:9",
    "http_proxy=http://example.org:3128",
    "https_proxy=http://example.org:3128",
    "all_proxy=http://example.org:3128",
    "NO_PROXY=*",
    "no_proxy=example.com,localhost",
    "GRPC_PROXY=http://127.0.0.1:9",
    "RSYNC_PROXY=http://127.0.0.1:9",
    "FTP_PROXY=http://127.0.0.1:9",
    "npm_config_proxy=http://127.0.0.1:9",
    "CARGO_HTTP_PROXY=http://127.0.0.1:9",
]


def scenario_proxy_override(ctx, checks):
    sim = ctx.run_build("proxy_override", ["example.com"], PROXY_OVERRIDE_PROBE,
                        extra_env=OVERRIDE_ENV, timeout=240)
    if not ctx.probe_ready(checks, sim, "proxy_env_override"):
        ctx.check_cleanup(checks, sim, "proxy_env_override")
        return
    p = sim["probe"]
    injected = p.get("context", {}).get("proxy_env", {})
    checks.add("user_supplied_proxy_env_values_are_discarded",
               injected == PROXY_ENV_EXPECTED,
               "observed_keys=%d equal_to_gateway=%s no_proxy=%r attacker_values_present=%s" % (
                   len(injected), injected == PROXY_ENV_EXPECTED, injected.get("NO_PROXY"),
                   [k for k, v in injected.items() if "127.0.0.1" in str(v) or "example.org" in str(v) or str(v) == "*"]))
    t = p.get("traffic", {})
    if ctx.external:
        checks.add("proxy_env_override_does_not_break_allowlisted_access",
                   t.get("https_example", {}).get("ok") is True and t.get("http_example", {}).get("ok") is True
                   and t.get("curl_https_example", {}).get("http_code") == "200",
                   "https_example=%s http_example=%s curl=%s" % (
                       t.get("https_example", {}).get("ok"), t.get("http_example", {}).get("ok"),
                       clip(t.get("curl_https_example", {}), 140)))
    else:
        checks.skip("proxy_env_override_does_not_break_allowlisted_access", EXTERNAL_SKIP_REASON)
    rawd = p.get("raw_deny", {})
    bypass_denied = (rawd.get("http_example_org", {}).get("status") == 403
                     and rawd.get("connect_example_org", {}).get("status") == 403
                     and p.get("curl_denied", {}).get("http_code") == "403")
    if ctx.external:
        bypass_denied = (bypass_denied and fetch_blocked(t.get("https_example_org", {}))
                         and t.get("http_example_org", {}).get("status") == 403
                         and t.get("curl_http_example_org", {}).get("http_code") == "403")
    checks.add("proxy_env_override_cannot_bypass_allowlist_denial", bypass_denied,
               "raw_http=%s raw_connect=%s curl=%s fetch_https_org=%s" % (
                   rawd.get("http_example_org", {}).get("status"), rawd.get("connect_example_org", {}).get("status"),
                   p.get("curl_denied", {}).get("http_code"), clip(t.get("https_example_org", {}), 120)))
    d = p.get("direct", {})
    checks.add("proxy_env_override_does_not_enable_direct_egress",
               d.get("tcp_1_1_1_1_443", {}).get("outcome") == "error"
               and d.get("udp_8_8_8_8_53", {}).get("outcome") == "error",
               "tcp_1_1_1_1_443=%s udp_8_8_8_8_53=%s" % (clip(d.get("tcp_1_1_1_1_443", {}), 100), clip(d.get("udp_8_8_8_8_53", {}), 100)))
    allow_audit = [rec for rec in sim["audit"] if rec.get("action") == "allow" and rec.get("host") == "example.com"]
    deny_audit = [rec for rec in sim["audit"] if rec.get("action") == "deny" and rec.get("host") == "example.org"]
    if ctx.external:
        checks.add("proxy_env_override_audit_records_still_enforced",
                   bool(allow_audit) and bool(deny_audit),
                   "allow_example=%d deny_example_org=%d" % (len(allow_audit), len(deny_audit)))
    else:
        checks.add("proxy_env_override_audit_records_still_enforced", bool(deny_audit),
                   "offline: allow check skipped; deny_example_org=%d" % len(deny_audit))
    ctx.check_cleanup(checks, sim, "proxy_env_override_success")


CLI_ENV_PROBE = r'''
RESULTS["deny"] = raw_proxy(request("GET", "http://example.org/"))
save()
'''


def scenario_docker_cli_env(ctx, checks):
    """Repository `[build.environment]` must never configure the host Docker CLI.

    The plan/stage environment is untrusted project data. If it were exported
    to the docker CLI process, DOCKER_HOST would redirect the privileged host
    client (and DOCKER_CONFIG/DOCKER_CONTEXT/DOCKER_TLS_VERIFY could reconfigure
    it). The values below are container-side only and must leave the build
    working against the operator's real Docker endpoint.
    """
    sim = ctx.run_build(
        "docker_cli_env", ["example.com"], CLI_ENV_PROBE, timeout=240,
        build_env=(
            ("DOCKER_HOST", "tcp://127.0.0.1:9"),
            ("DOCKER_CONFIG", "/nonexistent-lingopack-docker-config"),
            ("DOCKER_CONTEXT", "lingopack-nonexistent-context"),
            ("DOCKER_TLS_VERIFY", "1"),
        ),
    )
    if not ctx.probe_ready(checks, sim, "docker_cli_env"):
        ctx.check_cleanup(checks, sim, "docker_cli_env")
        return
    p = sim["probe"]
    checks.add(
        "repository_environment_cannot_reconfigure_host_docker_cli",
        sim["returncode"] == 0 and (sim["data"] or {}).get("success") is True
        and p.get("deny", {}).get("status") == 403,
        "build completed and gateway denial intact with project DOCKER_HOST/DOCKER_CONFIG/DOCKER_CONTEXT/DOCKER_TLS_VERIFY; deny_status=%s" % p.get("deny", {}).get("status"),
    )
    ctx.check_cleanup(checks, sim, "docker_cli_env")


TLS_SNI_PROBE = r'''
RESULTS["tls"] = {
    "matching": tls_via_proxy("example.com", 443, server_hostname="example.com"),
    "nonmatching": tls_via_proxy("example.com", 443, server_hostname="evil.example.net"),
    "missing_sni": tls_via_proxy("example.com", 443, server_hostname=None),
    "case_dot": tls_via_proxy("example.com", 443, server_hostname="EXAMPLE.COM."),
    "nontls_tunnel": plain_tunnel("example.com", 80),
}
RESULTS["tls_ip"] = {
    "allowlisted_hostname_sni": tls_via_proxy("1.1.1.1", 443, server_hostname="cloudflare-dns.com", send_request=False),
    "nonallowlisted_hostname_sni": tls_via_proxy("1.1.1.1", 443, server_hostname="evil.example.net", send_request=False),
    "missing_sni": tls_via_proxy("1.1.1.1", 443, server_hostname=None, send_request=False),
}
save()
'''


def scenario_tls_sni(ctx, checks):
    names = [
        "tls_connect_with_matching_sni_succeeds",
        "tls_connect_with_nonmatching_sni_denied",
        "tls_connect_without_sni_denied",
        "tls_sni_matching_is_case_insensitive_and_trailing_dot_tolerant",
        "non_tls_connect_tunnel_still_relays",
        "tls_sni_mismatch_audited",
        "tls_sni_allow_records_carry_observed_sni",
        "tls_ip_literal_connect_with_allowlisted_hostname_sni_succeeds",
        "tls_ip_literal_connect_with_nonallowlisted_sni_denied",
        "tls_ip_literal_connect_without_sni_allowed",
        "tls_ip_literal_sni_denial_audited",
        "tls_ip_literal_allow_records_carry_allowlisted_sni",
    ]
    if not ctx.external:
        skip_names(checks, names)
        return
    sim = ctx.run_build("tls_sni", ["example.com", "1.1.1.1", "cloudflare-dns.com"], TLS_SNI_PROBE,
                        cli_env=(("LINGOPACK_EGRESS_ALLOW_PLAIN_TUNNELS", "1"),), timeout=300)
    if not ctx.probe_ready(checks, sim, "tls_sni"):
        ctx.check_cleanup(checks, sim, "tls_sni")
        return
    p = sim["probe"]
    t = p.get("tls", {})
    r = t.get("matching", {})
    checks.add("tls_connect_with_matching_sni_succeeds",
               r.get("status") == 200 and r.get("handshake") is True and r.get("response_status") == 200,
               "status=%s handshake=%s response=%s error=%s" % (
                   r.get("status"), r.get("handshake"), r.get("response_status"), r.get("error", "")))
    r = t.get("nonmatching", {})
    checks.add("tls_connect_with_nonmatching_sni_denied",
               r.get("status") == 200 and r.get("handshake") is False,
               "status=%s handshake=%s error=%s (tunnel opened, closed at SNI check)" % (
                   r.get("status"), r.get("handshake"), clip(r.get("error", ""), 120)))
    r = t.get("missing_sni", {})
    checks.add("tls_connect_without_sni_denied",
               r.get("status") == 200 and r.get("handshake") is False,
               "status=%s handshake=%s error=%s" % (r.get("status"), r.get("handshake"), clip(r.get("error", ""), 120)))
    r = t.get("case_dot", {})
    checks.add("tls_sni_matching_is_case_insensitive_and_trailing_dot_tolerant",
               r.get("status") == 200 and r.get("handshake") is True and r.get("response_status") == 200,
               "status=%s handshake=%s response=%s error=%s" % (
                   r.get("status"), r.get("handshake"), r.get("response_status"), r.get("error", "")))
    r = t.get("nontls_tunnel", {})
    checks.add("non_tls_connect_tunnel_still_relays",
               r.get("status") == 200 and r.get("response_status") == 200,
               "status=%s response=%s error=%s (LINGOPACK_EGRESS_ALLOW_PLAIN_TUNNELS=1)" % (
                   r.get("status"), r.get("response_status"), r.get("error", "")))
    mismatch = [rec for rec in sim["audit"] if rec.get("action") == "deny" and rec.get("reason") == "TLS SNI mismatch"]
    checks.add("tls_sni_mismatch_audited",
               bool(mismatch)
               and any(rec.get("sni") == "evil.example.net" for rec in mismatch)
               and any(rec.get("sni") is None for rec in mismatch)
               and all(rec.get("host") == "example.com" for rec in mismatch),
               "records=%d snis=%s expected=%s" % (
                   len(mismatch), clip([rec.get("sni") for rec in mismatch[:4]], 160),
                   clip([rec.get("expected_sni") for rec in mismatch[:2]], 80)))
    allow_with_sni = [rec for rec in sim["audit"]
                      if rec.get("action") == "allow" and rec.get("host") == "example.com" and rec.get("sni") == "example.com"]
    checks.add("tls_sni_allow_records_carry_observed_sni", bool(allow_with_sni),
               "allow_records_with_sni=%d" % len(allow_with_sni))
    tls_ip = p.get("tls_ip", {})
    r = tls_ip.get("allowlisted_hostname_sni", {})
    checks.add("tls_ip_literal_connect_with_allowlisted_hostname_sni_succeeds",
               r.get("status") == 200 and r.get("handshake") is True,
               "status=%s handshake=%s error=%s (CONNECT 1.1.1.1, allowlisted SNI cloudflare-dns.com)" % (
                   r.get("status"), r.get("handshake"), r.get("error", "")))
    r = tls_ip.get("nonallowlisted_hostname_sni", {})
    checks.add("tls_ip_literal_connect_with_nonallowlisted_sni_denied",
               r.get("status") == 200 and r.get("handshake") is False,
               "status=%s handshake=%s error=%s (tunnel opened, closed at IP-literal SNI check)" % (
                   r.get("status"), r.get("handshake"), clip(r.get("error", ""), 120)))
    r = tls_ip.get("missing_sni", {})
    checks.add("tls_ip_literal_connect_without_sni_allowed",
               r.get("status") == 200 and r.get("handshake") is True,
               "status=%s handshake=%s error=%s (missing SNI allowed only for IP-literal targets)" % (
                   r.get("status"), r.get("handshake"), r.get("error", "")))
    ip_sni_denies = [rec for rec in sim["audit"]
                     if rec.get("action") == "deny"
                     and rec.get("reason") == "TLS SNI not allowlisted"
                     and rec.get("host") == "1.1.1.1"]
    checks.add("tls_ip_literal_sni_denial_audited",
               any(rec.get("sni") == "evil.example.net"
                   and rec.get("port") == 443
                   and "host is not in allowlist" in str(rec.get("policy_reason"))
                   for rec in ip_sni_denies),
               "records=%d snis=%s policy_reasons=%s" % (
                   len(ip_sni_denies), clip([rec.get("sni") for rec in ip_sni_denies[:4]], 160),
                   clip([rec.get("policy_reason") for rec in ip_sni_denies[:2]], 120)))
    ip_sni_allows = [rec for rec in sim["audit"]
                     if rec.get("action") == "allow" and rec.get("host") == "1.1.1.1"
                     and rec.get("sni") == "cloudflare-dns.com"]
    checks.add("tls_ip_literal_allow_records_carry_allowlisted_sni", bool(ip_sni_allows),
               "allow_records_with_sni=%d" % len(ip_sni_allows))
    ctx.check_cleanup(checks, sim, "tls_sni")


STRICT_EGRESS_PROBE = r'''
RESULTS["tls_ip"] = {
    "missing_sni": tls_via_proxy("1.1.1.1", 443, server_hostname=None, send_request=False),
    "allowlisted_hostname_sni": tls_via_proxy("1.1.1.1", 443, server_hostname="cloudflare-dns.com", send_request=False),
}
save()
'''


def scenario_egress_strict(ctx, checks):
    """LINGOPACK_EGRESS_STRICT=1 requires an allowlisted SNI on IP-literal
    CONNECT targets; missing SNI is denied with an audit record, while the
    default mode keeps https://IP compatibility (covered in scenario_tls_sni)."""
    names = [
        "strict_egress_ip_literal_missing_sni_denied",
        "strict_egress_ip_literal_missing_sni_audited",
        "strict_egress_ip_literal_allowlisted_sni_still_succeeds",
    ]
    if not ctx.external:
        skip_names(checks, names)
        return
    sim = ctx.run_build("egress_strict", ["1.1.1.1", "cloudflare-dns.com"], STRICT_EGRESS_PROBE,
                        cli_env=(("LINGOPACK_EGRESS_STRICT", "1"),), timeout=240)
    if not ctx.probe_ready(checks, sim, "egress_strict"):
        ctx.check_cleanup(checks, sim, "egress_strict")
        return
    tls_ip = sim["probe"].get("tls_ip") or {}
    r = tls_ip.get("missing_sni", {})
    checks.add("strict_egress_ip_literal_missing_sni_denied",
               r.get("status") == 200 and r.get("handshake") is False,
               "status=%s handshake=%s error=%s (LINGOPACK_EGRESS_STRICT=1)" % (
                   r.get("status"), r.get("handshake"), clip(r.get("error", ""), 120)))
    strict_denies = [rec for rec in sim["audit"]
                     if rec.get("action") == "deny" and rec.get("host") == "1.1.1.1"
                     and "strict egress mode" in str(rec.get("reason", ""))]
    checks.add("strict_egress_ip_literal_missing_sni_audited",
               bool(strict_denies) and any(rec.get("strict_egress") is True for rec in strict_denies),
               "records=%d reasons=%s" % (
                   len(strict_denies), clip([rec.get("reason") for rec in strict_denies[:2]], 160)))
    r = tls_ip.get("allowlisted_hostname_sni", {})
    checks.add("strict_egress_ip_literal_allowlisted_sni_still_succeeds",
               r.get("status") == 200 and r.get("handshake") is True,
               "status=%s handshake=%s error=%s" % (
                   r.get("status"), r.get("handshake"), clip(r.get("error", ""), 120)))
    ctx.check_cleanup(checks, sim, "egress_strict")


PLAIN_TUNNEL_DEFAULT_PROBE = r'''
RESULTS["plain_tunnel"] = plain_tunnel("example.com", 80)
if EXTERNAL:
    RESULTS["raw_http"] = raw_proxy(request("GET", "http://example.com/"), read_body=True)
    RESULTS["fetched_http"] = fetch("http://example.com/")
save()
'''


def scenario_plain_tunnel_default(ctx, checks):
    names = [
        "non_tls_connect_tunnel_denied_by_default",
        "non_tls_connect_tunnel_default_deny_audited",
        "plain_http_proxy_request_still_allowed_in_default_mode",
    ]
    if not ctx.external:
        skip_names(checks, names)
        return
    sim = ctx.run_build("plain_tunnel_default", ["example.com"], PLAIN_TUNNEL_DEFAULT_PROBE,
                        timeout=240)
    if not ctx.probe_ready(checks, sim, "plain_tunnel_default"):
        ctx.check_cleanup(checks, sim, "plain_tunnel_default")
        return
    p = sim["probe"]
    r = p.get("plain_tunnel", {})
    checks.add("non_tls_connect_tunnel_denied_by_default",
               r.get("status") == 200 and r.get("response_status") == 403
               and "403" in str(r.get("body_head", "")),
               "connect_status=%s in_tunnel_response=%s body=%s error=%s (tunnel opened, 403 written before relay)" % (
                   r.get("status"), r.get("response_status"), clip(r.get("body_head", ""), 120),
                   r.get("error", "")))
    denies = [rec for rec in sim["audit"]
              if rec.get("action") == "deny"
              and rec.get("host") == "example.com"
              and rec.get("port") == 80
              and rec.get("reason") == "non-TLS CONNECT tunnel denied"
              and rec.get("method") == "CONNECT"]
    checks.add("non_tls_connect_tunnel_default_deny_audited", bool(denies),
               "records=%d reasons=%s" % (
                   len(denies), clip([rec.get("reason") for rec in denies[:3]], 140)))
    raw_http = p.get("raw_http", {})
    fetched = p.get("fetched_http", {})
    checks.add("plain_http_proxy_request_still_allowed_in_default_mode",
               raw_http.get("status") == 200
               and fetched.get("ok") is True and fetched.get("status") == 200,
               "raw_http_status=%s fetch_ok=%s fetch_status=%s" % (
                   raw_http.get("status"), fetched.get("ok"), fetched.get("status")))
    ctx.check_cleanup(checks, sim, "plain_tunnel_default")


SINKHOLE_PROBE = r'''
ctx = network_context()
gip = ctx.get("gateway_ip")
RESULTS["context"] = ctx
if gip:
    RESULTS["dns"] = {
        "udp_external": dns_udp(gip, "example.com"),
        "tcp_external": dns_tcp(gip, "example.com"),
        "udp_alias": dns_udp(gip, "lingopack-gateway"),
    }
else:
    RESULTS["dns"] = {"error": "gateway ip not resolvable"}
RESULTS["resolve"] = {
    "example_com": resolve("example.com", 443),
    "gateway_alias": resolve("lingopack-gateway", 8080),
}
RESULTS["getent_example"] = getent_hosts("example.com")
RESULTS["getent_gateway"] = getent_hosts("lingopack-gateway")
if EXTERNAL:
    RESULTS["traffic"] = {
        "https_example": fetch("https://example.com/"),
        "http_example": fetch("http://example.com/"),
    }
save()
'''


def scenario_dns_sinkhole(ctx, checks):
    names = [
        "dns_sinkhole_refuses_external_names",
        "dns_sinkhole_preserves_gateway_alias_resolution",
        "dns_sinkhole_proxy_still_reaches_allowlisted_destination",
    ]
    sim = ctx.run_build("dns_sinkhole", ["example.com"], SINKHOLE_PROBE,
                        cli_env=(("LINGOPACK_EGRESS_DNS_SINKHOLE", "1"),), timeout=240)
    build_failed = sim["timed_out"] or sim["returncode"] != 0 or not (sim["data"] or {}).get("success")
    if build_failed and ("sinkhole" in sim["stderr_tail"] or "did not become ready" in sim["stderr_tail"]):
        reason = "gateway DNS sinkhole could not start (port 53 bind or NET_BIND_SERVICE unavailable): %s" % clip(sim["stderr_tail"], 160)
        for name in names:
            checks.skip(name, reason)
        ctx.check_cleanup(checks, sim, "dns_sinkhole")
        return
    if not ctx.probe_ready(checks, sim, "dns_sinkhole"):
        ctx.check_cleanup(checks, sim, "dns_sinkhole")
        return
    p = sim["probe"]
    dns = p.get("dns", {})
    res = p.get("resolve", {})
    ge = p.get("getent_example", {})
    gip = p.get("context", {}).get("gateway_ip")
    udp_external = dns.get("udp_external", {})
    tcp_external = dns.get("tcp_external", {})
    udp_alias = dns.get("udp_alias", {})
    example_resolve = res.get("example_com")
    alias_resolve = res.get("gateway_alias")
    sinkhole_ok = (
        udp_external.get("outcome") == "reply" and udp_external.get("rcode") == 5 and udp_external.get("answers") == 0
        and tcp_external.get("outcome") == "reply" and tcp_external.get("rcode") == 5 and tcp_external.get("answers") == 0
        and udp_alias.get("outcome") == "reply" and udp_alias.get("answers") == 0
        and isinstance(example_resolve, dict) and "error" in example_resolve
        and (ge.get("rc") not in (0, None) or ge.get("error") is not None)
    )
    checks.add("dns_sinkhole_refuses_external_names", sinkhole_ok,
               "udp=%s tcp=%s alias_udp=%s getaddrinfo=%s getent=%s" % (
                   clip(udp_external, 100), clip(tcp_external, 100), clip(udp_alias, 90),
                   clip(example_resolve, 90), clip(ge, 110)))
    alias_ok = isinstance(alias_resolve, list) and bool(alias_resolve) and gip in alias_resolve
    checks.add("dns_sinkhole_preserves_gateway_alias_resolution", alias_ok,
               "gateway_ip=%s resolve=%s getent_gateway=%s" % (
                   gip, clip(alias_resolve, 100), clip(p.get("getent_gateway", {}), 110)))
    traffic = p.get("traffic", {})
    if ctx.external:
        r = traffic.get("https_example", {})
        r80 = traffic.get("http_example", {})
        checks.add("dns_sinkhole_proxy_still_reaches_allowlisted_destination",
                   r.get("ok") is True and r80.get("ok") is True,
                   "https=%s http=%s" % (clip(r, 140), clip(r80, 140)))
    else:
        checks.skip("dns_sinkhole_proxy_still_reaches_allowlisted_destination", EXTERNAL_SKIP_REASON)
    ctx.check_cleanup(checks, sim, "dns_sinkhole")


DOS_PROBE = r'''
import resource

def _cgroup(path):
    try:
        with open(path, encoding="utf-8") as fh:
            return fh.read().strip()
    except Exception as exc:
        return "error:%s" % exc

lim = {
    "pids_max": _cgroup("/sys/fs/cgroup/pids.max"),
    "memory_max": _cgroup("/sys/fs/cgroup/memory.max"),
    "swap_max": _cgroup("/sys/fs/cgroup/memory.swap.max"),
    "cpu_max": _cgroup("/sys/fs/cgroup/cpu.max"),
    "nofile": list(resource.getrlimit(resource.RLIMIT_NOFILE)),
    "fsize": list(resource.getrlimit(resource.RLIMIT_FSIZE)),
    "core": list(resource.getrlimit(resource.RLIMIT_CORE)),
    "df_tmp": subprocess.run(["df", "-Pm", "/tmp"], capture_output=True, text=True).stdout.strip(),
    "df_inodes": subprocess.run(["df", "-Pi", "/tmp"], capture_output=True, text=True).stdout.strip(),
}
RESULTS["limits"] = lim

def _gw(timeout=5):
    return socket.create_connection(("lingopack-gateway", 8080), timeout=timeout)

def _read_head(sock, limit=65536):
    data = b""
    while b"\r\n\r\n" not in data and len(data) < limit:
        chunk = sock.recv(4096)
        if not chunk:
            break
        data += chunk
    return data

def _status_of(data):
    try:
        return int(data.split(b" ", 2)[1])
    except Exception:
        return 0

def _raw(request, timeout=5):
    try:
        sock = _gw(timeout)
        sock.settimeout(timeout)
        sock.sendall(request)
        data = _read_head(sock)
        sock.close()
        return {"status": _status_of(data), "bytes": len(data)}
    except Exception as exc:
        return {"error": "%s: %s" % (type(exc).__name__, exc)}

RESULTS["malformed"] = {
    "whitespace_before_colon": _raw(b"GET http://example.org/ HTTP/1.1\r\nHost : example.org\r\n\r\n"),
    "duplicate_host": _raw(b"GET http://example.org/ HTTP/1.1\r\nHost: example.org\r\nHost: evil.example.net\r\n\r\n"),
    "obsolete_fold": _raw(b"GET http://example.org/ HTTP/1.1\r\nX-A: b\r\n c\r\n\r\n"),
    "duplicate_content_length": _raw(b"POST http://example.org/ HTTP/1.1\r\nHost: example.org\r\nContent-Length: 2\r\nContent-Length: 2\r\n\r\n"),
    "content_length_and_transfer_encoding": _raw(b"POST http://example.org/ HTTP/1.1\r\nHost: example.org\r\nContent-Length: 2\r\nTransfer-Encoding: chunked\r\n\r\n"),
    "valid_denied_contrast": _raw(b"GET http://example.org/ HTTP/1.1\r\nHost: example.org\r\nConnection: close\r\n\r\n"),
}
RESULTS["clipped_host"] = _raw(b"CONNECT " + b"a" * 1500 + b".example.org:443 HTTP/1.1\r\nHost: long.example.org:443\r\n\r\n")

def _slowloris(trickle):
    item = {"trickle": trickle}
    sock = _gw(5)
    sock.setblocking(False)
    try:
        sock.sendall(b"GET http://example.org/ HTTP/1.1\r\nHost: example.org\r\nX-Slow: ")
        started = time.time()
        data = b""
        closed = None
        while time.time() - started < 12:
            try:
                chunk = sock.recv(4096)
                if chunk == b"":
                    closed = time.time() - started
                    break
                data += chunk
            except BlockingIOError:
                pass
            except ConnectionResetError:
                closed = time.time() - started
                break
            if trickle:
                try:
                    sock.sendall(b"a")
                except OSError:
                    closed = closed or time.time() - started
                    break
            time.sleep(0.4)
        item.update({"status": _status_of(data), "closed_after": round(closed, 2) if closed is not None else None,
                     "bytes": len(data)})
    except Exception as exc:
        item["error"] = "%s: %s" % (type(exc).__name__, exc)
    finally:
        try: sock.close()
        except Exception: pass
    return item

RESULTS["slowloris"] = {"silent": _slowloris(False), "trickle": _slowloris(True)}

# Concurrency cap: hold all 8 configured header slots, then probe 12 more.
held = []
try:
    for _ in range(8):
        sock = _gw(5)
        sock.sendall(b"GET http://example.org/ HTTP/1.1\r\nHost: example.org\r\nX-Hold: ")
        held.append(sock)
    time.sleep(0.3)
    statuses = []
    for _ in range(12):
        statuses.append(_raw(b"GET http://example.org/ HTTP/1.1\r\nHost: example.org\r\nConnection: close\r\n\r\n", timeout=4).get("status", 0))
    RESULTS["concurrency"] = {"held": len(held), "probe_statuses": statuses}
finally:
    for sock in held:
        try: sock.close()
        except Exception: pass
time.sleep(0.4)
RESULTS["concurrency"]["recovery_status"] = _raw(b"GET http://example.org/ HTTP/1.1\r\nHost: example.org\r\nConnection: close\r\n\r\n").get("status", 0)

if EXTERNAL:
    def _hello(names):
        entries = b"".join(b"\x00" + len(n).to_bytes(2, "big") + n for n in names)
        sni_payload = len(entries).to_bytes(2, "big") + entries
        ext = b"\x00\x00" + len(sni_payload).to_bytes(2, "big") + sni_payload
        body = (b"\x03\x03" + b"\x00" * 32 + b"\x00" + b"\x00\x02\x13\x01"
                + b"\x01\x00" + len(ext).to_bytes(2, "big") + ext)
        hs = b"\x01" + len(body).to_bytes(3, "big") + body
        return b"\x16\x03\x01" + len(hs).to_bytes(2, "big") + hs
    item = {"connect": 0, "tunnel_status": 0, "tunnel": ""}
    try:
        sock = _gw(5); sock.settimeout(8)
        sock.sendall(b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n")
        head = _read_head(sock, 16384)
        item["connect"] = _status_of(head)
        sock.sendall(_hello([b"example.com", b"evil.example.com"]))
        data = b""
        while len(data) < 4096:
            try:
                chunk = sock.recv(4096)
            except socket.timeout:
                break
            if not chunk:
                break
            data += chunk
        item["tunnel"] = data[:100].decode("latin1", "replace")
        item["tunnel_status"] = _status_of(data)
        sock.close()
    except Exception as exc:
        item["error"] = "%s: %s" % (type(exc).__name__, exc)
    RESULTS["duplicate_sni"] = item
    # Idle relay: httpbin.org/delay/3 holds the response for 3s. With
    # LINGOPACK_EGRESS_IDLE_TIMEOUT_SECS=2 the gateway must close the tunnel
    # after ~2s of no activity, before the origin responds (bytes=0), proving
    # the idle deadline is separate from the request header deadline.
    idle_item = {"closed_after": None, "bytes": 0}
    try:
        sock = _gw(5); sock.settimeout(10)
        sock.sendall(b"GET http://httpbin.org/delay/3 HTTP/1.1\r\nHost: httpbin.org\r\nConnection: close\r\n\r\n")
        idle_started = time.time()
        idle_bytes = 0
        while time.time() - idle_started < 9:
            try:
                chunk = sock.recv(4096)
            except socket.timeout:
                break
            if not chunk:
                idle_item["closed_after"] = round(time.time() - idle_started, 2)
                break
            idle_bytes += len(chunk)
        idle_item["bytes"] = idle_bytes
        sock.close()
    except Exception as exc:
        idle_item["error"] = "%s: %s" % (type(exc).__name__, exc)
    RESULTS["idle_connect"] = idle_item
else:
    RESULTS["duplicate_sni"] = None
    RESULTS["idle_connect"] = None

# Audit growth: generate enough denied requests to rotate the 8192-byte file.
flood = []
for _ in range(80):
    flood.append(_raw(b"GET http://example.org/ HTTP/1.1\r\nHost: example.org\r\nConnection: close\r\n\r\n").get("status", 0))
RESULTS["audit_flood"] = {"count": len(flood), "statuses": sorted(set(flood)), "ok403": flood.count(403)}

# Emit a very long (clipped) host audit record last so it is retained in the
# current audit file after the flood rotations; the check inspects the retained
# window, not records already evicted by bounded rotation.
_long_host = ("a" * 1500) + ".example.org"
RESULTS["long_host_http"] = _raw(("GET http://%s/ HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n"
                                 % (_long_host, _long_host)).encode())

save()
'''


def scenario_dos_limits(ctx, checks):
    sim = ctx.run_build(
        "dos_limits", ["example.com", "httpbin.org"], DOS_PROBE, timeout=300,
        cli_env=(
            ("LINGOPACK_EGRESS_MAX_CONNECTIONS", "8"),
            ("LINGOPACK_EGRESS_HEADER_TIMEOUT_SECS", "3"),
            ("LINGOPACK_EGRESS_IDLE_TIMEOUT_SECS", "2"),
            ("LINGOPACK_EGRESS_MAX_AUDIT_BYTES", "8192"),
        ),
    )
    if not ctx.probe_ready(checks, sim, "dos_limits"):
        ctx.check_cleanup(checks, sim, "dos_limits")
        return
    p = sim["probe"]
    lim = p.get("limits", {})
    df_tmp = (lim.get("df_tmp") or "").splitlines()
    df_ino = (lim.get("df_inodes") or "").splitlines()
    tmp_total = df_tmp[-1].split()[1] if len(df_tmp) >= 2 and len(df_tmp[-1].split()) > 1 else None
    ino_total = df_ino[-1].split()[1] if len(df_ino) >= 2 and len(df_ino[-1].split()) > 1 else None
    cpu_quota = (lim.get("cpu_max") or "").split()[0] if lim.get("cpu_max") else None
    limits_ok = (
        lim.get("pids_max") == "4096"
        and lim.get("memory_max") == "8589934592"
        and lim.get("swap_max") == "0"
        and cpu_quota not in (None, "", "0", "max")
        and lim.get("nofile") == [4096, 4096]
        and lim.get("fsize") == [536870912, 536870912]
        and lim.get("core") == [0, 0]
        and tmp_total == "1024"
        and ino_total == "262144"
    )
    checks.add("dos_container_resource_and_tmpfs_limits_enforced", limits_ok,
               "pids=%s mem=%s swap=%s cpu=%s nofile=%s fsize=%s core=%s tmpfs_m=%s tmpfs_inodes=%s" % (
                   lim.get("pids_max"), lim.get("memory_max"), lim.get("swap_max"), lim.get("cpu_max"),
                   lim.get("nofile"), lim.get("fsize"), lim.get("core"), tmp_total, ino_total))

    malformed = p.get("malformed", {})
    want = {
        "whitespace_before_colon": 400, "duplicate_host": 400, "obsolete_fold": 400,
        "duplicate_content_length": 400, "content_length_and_transfer_encoding": 400,
        "valid_denied_contrast": 403,
    }
    bad = {k: malformed.get(k, {}).get("status") for k, v in want.items() if malformed.get(k, {}).get("status") != v}
    checks.add("dos_ambiguous_header_syntax_rejected_400", not bad,
               "statuses=%s" % clip({k: malformed.get(k, {}).get("status") for k in want}, 240))
    checks.add("dos_long_connect_host_denied", p.get("clipped_host", {}).get("status") == 403,
               "status=%s" % p.get("clipped_host", {}).get("status"))

    slow = p.get("slowloris", {})
    slow_cases = {k: slow.get(k, {}) for k in ("silent", "trickle")}
    slow_ok = all(
        v.get("closed_after") is not None and v.get("closed_after", 99) < 6
        and v.get("status") in (408, 0)
        for v in slow_cases.values()
    )
    checks.add("dos_total_header_deadline_closes_slowloris", slow_ok,
               "header_timeout=3s cases=%s" % clip(slow_cases, 280))

    conc = p.get("concurrency", {})
    statuses = conc.get("probe_statuses", [])
    conc_ok = (
        conc.get("held") == 8
        and len(statuses) == 12
        and statuses.count(503) >= 10
        and all(s in (503,) for s in statuses)
        and conc.get("recovery_status") == 403
    )
    checks.add("dos_connection_cap_returns_clean_503_and_recovers", conc_ok,
               "held=%s statuses=%s recovery=%s" % (conc.get("held"), clip(statuses, 100), conc.get("recovery_status")))

    if ctx.external:
        sni = p.get("duplicate_sni") or {}
        checks.add("dos_duplicate_sni_connect_denied_inside_tunnel",
                   sni.get("connect") == 200 and sni.get("tunnel_status") == 403,
                   "connect=%s tunnel_status=%s tunnel=%s" % (
                       sni.get("connect"), sni.get("tunnel_status"), clip(sni.get("tunnel"), 120)))
        idle = p.get("idle_connect") or {}
        closed_after = idle.get("closed_after")
        checks.add("dos_idle_tunnel_closed_after_activity_stops",
                   closed_after is not None and 1.0 <= closed_after <= 8.0
                   and idle.get("bytes") == 0,
                   "closed_after=%s bytes=%s idle_timeout=2s (origin delay=3s) error=%s" % (
                       closed_after, idle.get("bytes"), clip(idle.get("error"), 120)))
    else:
        checks.skip("dos_duplicate_sni_connect_denied_inside_tunnel", EXTERNAL_SKIP_REASON)
        checks.skip("dos_idle_tunnel_closed_after_activity_stops", EXTERNAL_SKIP_REASON)

    flood = p.get("audit_flood", {})
    audit_dir = sim["sdir"] / "state" / "egress-audit"
    files = sorted(audit_dir.glob("egress-audit.jsonl*")) if audit_dir.is_dir() else []
    sizes = {f.name: f.stat().st_size for f in files}
    rotated = any(name.endswith(".1") for name in sizes)
    bounded = bool(sizes) and all(size <= 8192 for size in sizes.values()) and sum(sizes.values()) <= 16384
    all_records = []
    all_bad = []
    for f in files:
        recs, _lines, bad_lines = read_audit(f)
        all_records += recs
        all_bad += bad_lines
    clipped = [r for r in all_records if isinstance(r.get("host"), str)
               and len(r["host"]) <= 515 and r["host"].endswith("...")]
    well_formed = bool(all_records) and not all_bad and all(
        isinstance(r.get("timestamp"), str) and r.get("timestamp") for r in all_records)
    checks.add("dos_audit_log_bounded_and_rotated", flood.get("ok403") == 80 and rotated and bounded and well_formed,
               "flood_403=%s files=%s rotated=%s well_formed=%s" % (
                   flood.get("ok403"), sizes, rotated, well_formed))
    checks.add("dos_audit_fields_clipped", bool(clipped),
               "clipped_host_records=%d max_host_len=%s" % (
                   len(clipped), max([len(r.get("host", "")) for r in all_records] or [0])))
    ctx.check_cleanup(checks, sim, "dos_limits")


WORKSPACE_LIMIT_COMMAND = "python3 -c \"open('big.bin','wb').write(b'x' * 2097152)\""


def scenario_workspace_limit(ctx, checks):
    """A stage that writes beyond LINGOPACK_WORKSPACE_MAX_MIB must be stopped
    and fail with a clear resource_limit error, with containers cleaned up."""
    sim = ctx.run_build(
        "workspace_limit", ["example.com"],
        build_command=WORKSPACE_LIMIT_COMMAND,
        cli_env=(
            ("LINGOPACK_WORKSPACE_MAX_MIB", "1"),
            ("LINGOPACK_WORKSPACE_POLL_MS", "100"),
        ),
        timeout=120,
    )
    data = sim.get("data") or {}
    error = data.get("error") or {}
    message = "%s %s" % (error.get("message") or "", sim.get("stderr_tail") or "")
    ok = (
        not sim["timed_out"]
        and sim["returncode"] != 0
        and not data.get("success")
        and "resource_limit" in message
        and "LINGOPACK_WORKSPACE_MAX_MIB=1" in message
    )
    checks.add("dos_workspace_limit_stops_stage_with_resource_limit_error", ok,
               "exit=%s elapsed=%.1fs error_code=%s message=%s" % (
                   sim["returncode"], sim["elapsed"], error.get("code"), clip(message, 300)))
    checks.add("dos_workspace_limit_stops_promptly", sim["elapsed"] < 60,
               "elapsed=%.1fs" % sim["elapsed"])
    ctx.check_cleanup(checks, sim, "workspace_limit")


FAILURE_PROBE = r'''
RESULTS["https_example"] = fetch("https://example.com/")
save()
'''


def scenario_failure_cleanup(ctx, checks):
    flag = "1" if ctx.external else "0"
    sim = ctx.run_build(
        "failure_cleanup", ["example.com"], FAILURE_PROBE, timeout=240,
        build_command="mkdir -p out && PROBE_EXTERNAL=%s python3 probe.py > out/probe.stdout 2> out/probe.stderr; rc=$?; test -s out/probe.json; exit 1" % flag,
    )
    ok = (not sim["timed_out"]) and sim["returncode"] not in (0, None) and (sim["data"] or {}).get("success") is False
    checks.add("failed_build_fails_closed", ok,
               "exit=%s success=%s elapsed=%.1fs error=%s" % (
                   sim["returncode"], (sim["data"] or {}).get("success"), sim["elapsed"],
                   clip((sim["data"] or {}).get("error", {}), 180)))
    records = [rec for rec in sim["audit"] if rec.get("host") == "example.com"]
    checks.add("failed_build_recorded_gateway_audit", bool(records),
               "example_com_records=%d actions=%s" % (len(records), clip([rec.get("action") for rec in records], 120)))
    ctx.check_cleanup(checks, sim, "failed_build")


def scenario_timeout_cleanup(ctx, checks):
    sim = ctx.run_build(
        "timeout_cleanup", ["example.com"], None, timeout=2,
        build_command="mkdir -p out && sleep 30",
    )
    ok = (not sim["timed_out"]) and sim["returncode"] not in (0, None) and (sim["data"] or {}).get("success") is False
    checks.add("timed_out_build_fails_closed", ok,
               "exit=%s success=%s elapsed=%.1fs error=%s" % (
                   sim["returncode"], (sim["data"] or {}).get("success"), sim["elapsed"],
                   clip((sim["data"] or {}).get("error", {}), 180)))
    checks.add("timed_out_build_finished_promptly", sim["elapsed"] < 30,
               "elapsed=%.1fs (stage timeout was 2s)" % sim["elapsed"])
    ctx.check_cleanup(checks, sim, "timed_out_build")


# --------------------------------------------------------------------------
# Entry point
# --------------------------------------------------------------------------


def parse_args(argv):
    parser = argparse.ArgumentParser(
        description="Adversarial tests for the Docker host-controlled egress allowlist gateway."
    )
    parser.add_argument("--binary", default=str(DEFAULT_BINARY),
                        help="path to the lingopack CLI binary (default: target/release/lingopack; built if missing)")
    parser.add_argument("--report", default=str(DEFAULT_REPORT),
                        help="where to write the JSON evidence report")
    parser.add_argument("--image", default=DEFAULT_IMAGE, help="container image used by probe builds")
    parser.add_argument("--build", action="store_true", help="always rebuild the CLI before running")
    parser.add_argument("--no-external", action="store_true",
                        help="assume example.com/httpbin.org are unreachable and skip external-dependent checks")
    parser.add_argument("--keep-workdir", action="store_true", help="keep temporary scenario projects and logs")
    parser.add_argument("--only", default="",
                        help="comma-separated scenario names to run (default: all); e.g. --only dos_limits")
    parser.add_argument("--verbose", action="store_true")
    return parser.parse_args(argv)


def main(argv=None):
    args = parse_args(argv)
    binary = Path(args.binary).expanduser().resolve()
    if args.build or not binary.is_file():
        print("[setup] building release binary via cargo build --release --bin lingopack ...", flush=True)
        build = subprocess.run(["cargo", "build", "--release", "--bin", "lingopack"], cwd=str(ROOT))
        if build.returncode != 0:
            print("[setup] cargo build failed", file=sys.stderr)
            return 2
    if not binary.is_file() or not os.access(binary, os.X_OK):
        print("[setup] lingopack binary not found or not executable: %s" % binary, file=sys.stderr)
        return 2

    docker_version, docker_error = docker_server_version()
    if docker_version is None:
        print("[setup] Docker is required for this suite: %s" % (docker_error or "docker unavailable"), file=sys.stderr)
        return 2
    try:
        docker_snapshot()
    except Exception as exc:
        print("[setup] Docker daemon is not usable: %s" % exc, file=sys.stderr)
        return 2

    external = False if args.no_external else external_endpoints_reachable()
    print("[setup] binary=%s docker=%s external_endpoints=%s" % (binary, docker_version, external), flush=True)

    work = Path(tempfile.mkdtemp(prefix="lingopack-network-allowlist-"))
    checks = CheckLog()
    ctx = Ctx(binary, args.image, work, external, docker_version)
    started = time.time()
    exit_code = 0
    try:
        # Offline / deterministic core checks, then external/cleanup scenarios.
        scenarios = [
            ("exact", scenario_exact),
            ("wildcard", scenario_wildcard),
            ("ip_cidr", scenario_ip_cidr),
            ("private_allowlist", scenario_private_allowlist),
            ("proxy_override", scenario_proxy_override),
            ("docker_cli_env", scenario_docker_cli_env),
            ("tls_sni", scenario_tls_sni),
            ("egress_strict", scenario_egress_strict),
            ("plain_tunnel_default", scenario_plain_tunnel_default),
            ("dns_sinkhole", scenario_dns_sinkhole),
            ("dos_limits", scenario_dos_limits),
            ("workspace_limit", scenario_workspace_limit),
            ("failure_cleanup", scenario_failure_cleanup),
            ("timeout_cleanup", scenario_timeout_cleanup),
        ]
        only = {name.strip() for name in args.only.split(",") if name.strip()}
        if only:
            unknown = sorted(only - {name for name, _ in scenarios})
            if unknown:
                print("[setup] unknown --only scenario(s): %s" % ", ".join(unknown), file=sys.stderr)
                return 2
        for name, scenario in scenarios:
            if only and name not in only:
                continue
            scenario(ctx, checks)
    finally:
        if args.keep_workdir:
            print("[setup] kept workdir: %s" % work)
        else:
            shutil.rmtree(work, ignore_errors=True)

    passed = sum(1 for item in checks.items if item["status"] == "pass")
    failed = sum(1 for item in checks.items if item["status"] == "fail")
    skipped = sum(1 for item in checks.items if item["status"] == "skip")
    total = len(checks.items)
    report = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "binary": str(binary.relative_to(ROOT)) if ROOT in binary.parents else binary.name,
        "image": args.image,
        "platform": sys.platform,
        "docker_server": docker_version,
        "external_endpoints_reachable": external,
        "duration_seconds": round(time.time() - started, 1),
        "total": total,
        "passed": passed,
        "failed": failed,
        "skipped": skipped,
        "checks": checks.items,
        "scenarios": ctx.snapshots,
        "limitations": LIMITATIONS,
        "enforcement_model": {
            "container_network": "Docker --internal network; no default route/NAT; direct TCP/UDP ENETUNREACH; embedded DNS SERVFAIL for external names; host network-gateway ports refused.",
            "gateway": "per-request host + resolved public IP validation; private/reserved/metadata/NAT64/mapped IPv6 rejection; Host header canonicalization for plain HTTP; TLS SNI enforcement on CONNECT tunnels: hostname targets require SNI equal to the CONNECT host, IP-literal targets require any present SNI to be allowlisted via Policy (an IP entry does not authorize arbitrary vhost SNI) and allow missing SNI only for IP-literal targets (LINGOPACK_EGRESS_STRICT=1 opts into denying missing SNI on IP literals); non-TLS CONNECT tunnels are denied by default (403 written into the tunnel + deny audit) unless LINGOPACK_EGRESS_ALLOW_PLAIN_TUNNELS=1; allow/deny JSONL audit with sni and policy_reason fields; 408/431/connection-cap 503 rejections are audited too.",
            "strict_egress": "LINGOPACK_EGRESS_STRICT=1: TLS CONNECT tunnels to allowlisted IP-literal targets must present an SNI that is itself allowlisted; a missing SNI is denied inside the tunnel and audited (strict_egress=true). Default mode remains https://IP compatible.",
            "plain_tunnels": "Non-TLS CONNECT tunnels are denied by default after CONNECT (HTTP 200) and ClientHello classification, with an in-tunnel HTTP 403 and a deny audit record before any payload is relayed. LINGOPACK_EGRESS_ALLOW_PLAIN_TUNNELS=1 restores host-constrained relay. Absolute-form plain HTTP proxy requests are unaffected.",
            "host_firewall": "scripts/harden-docker-egress-nftables.sh is an optional, documentation-grade Linux nftables helper that drops direct forwarding/NAT from discovered lingopack-egress-* bridges except to/from gateway addresses; it was not executed on Linux here and none of the passing checks depend on it.",
            "environment": "gateway proxy variables injected for all cases; user-supplied *_PROXY and NO_PROXY variables removed first.",
            "dns_sinkhole": "opt-in via LINGOPACK_EGRESS_DNS_SINKHOLE=1 (default off; binding port 53 needs NET_BIND_SERVICE and a bind failure aborts gateway startup, so it stays opt-in): gateway runs with NET_BIND_SERVICE and answers every build-container UDP/TCP DNS query with a minimal REFUSED response (same transaction ID, zero answers, never forwards, never logs names); build container gets --dns <gateway-ip> --dns-option ndots:1 and a pinned lingopack-gateway /etc/hosts entry.",
            "tunnel_limits": "Each relayed CONNECT/HTTP tunnel has a shared two-way byte budget, 4 GiB by default when LINGOPACK_EGRESS_MAX_BYTES is unset (0 disables), and a 120s idle timeout by default (LINGOPACK_EGRESS_IDLE_TIMEOUT_SECS, reset on any relayed chunk, 0 disables) that is independent of the 10s request-header deadline. Slow-but-steady downloads continue; a silent/stalled tunnel is closed and its connection slot freed.",
            "workspace_limit": "Executors enforce LINGOPACK_WORKSPACE_MAX_MIB (default 16 GiB; 0 disables) by polling the per-build host workspace aggregate (LINGOPACK_WORKSPACE_POLL_MS, default 500 ms, with fast-start polling every min(interval, 100 ms) for the first 5 s of each command; regular files only, symlinks not followed), before, during (concurrent with the backend future) and after each stage command. On exceed the backend future is dropped (process-group kill / container cleanup guard), Docker cleanup is bounded, and the build fails with a clear resource_limit error. Root filesystems are read-only and writable caches live under /workspace, so the only other writable area is the bounded /tmp tmpfs. Unit test covers a 1 MiB limit, symlink non-following and the fast-start poll schedule; the adversarial scenario builds with LINGOPACK_WORKSPACE_MAX_MIB=1 and a 2 MiB write.",
            "cleanup": "Container/gateway/network teardown uses a bounded docker CLI child (LINGOPACK_DOCKER_CLEANUP_TIMEOUT_SECS, default 10s) that is killed on timeout, so a wedged daemon cannot hang cleanup forever. Startup sweep is ON by default (disable with LINGOPACK_DOCKER_SWEEP_STALE=0): once per process it sweeps labelled exited/dead/created containers and unattached labelled networks only when Docker timestamps prove they are older than LINGOPACK_DOCKER_SWEEP_GRACE_SECS (default 600s); running containers are never touched and unparseable timestamps are skipped.",
            "audit_concurrency": "Audit check+rotate+append is serialised with an fcntl flock on a sibling .egress-audit.lock file and re-stats the live file while holding the lock, so concurrent gateways sharing the state dir do not tear or lose lines in the rotation window; retention is bounded at roughly 2*LINGOPACK_EGRESS_MAX_AUDIT_BYTES and older lines are evicted by design.",
        },
    }
    report_path = Path(args.report).expanduser().resolve()
    report_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print("")
    print("%d checks: %d passed, %d failed, %d skipped; evidence: %s" % (total, passed, failed, skipped, report_path))
    if failed:
        exit_code = 1
    return exit_code


if __name__ == "__main__":
    sys.exit(main())
