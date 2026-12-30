//! Host-controlled egress allowlist gateway for container builds.
//!
//! The gateway is a separate, trusted container attached to an internal Docker
//! network. Build containers are attached only to that internal network (no
//! external route), and are pointed at the gateway over HTTP(S) proxy
//! variables. The gateway resolves each requested hostname once, rejects
//! non-public destinations (including cloud metadata, loopback, RFC1918 and
//! link-local ranges), validates every resolved address and connects only to a
//! validated IP. This keeps destination enforcement outside the untrusted
//! build container; package-manager configuration is not the security boundary.

use std::fs;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::Duration;

use lingopack_core::{LingoPackError, Result};

use crate::docker::{ensure_image, ImagePullPolicy};

const GATEWAY_IMAGE: &str = "python:3.15-bookworm";
const GATEWAY_NAME_PREFIX: &str = "lingopack-gateway-";
const NETWORK_PREFIX: &str = "lingopack-egress-";
const GATEWAY_ALIAS: &str = "lingopack-gateway";
const GATEWAY_PORT: u16 = 8080;

const GATEWAY_SCRIPT: &str = r#"#!/usr/bin/env python3
import argparse, asyncio, datetime, ipaddress, json, socket, sys

MAX_HEADER = 65536
CONNECTION_TIMEOUT = 15
METADATA_BLOCK = [ipaddress.ip_network(x) for x in (
    '169.254.0.0/16', 'fd00:ec2::254/128', '100.100.100.200/32', '100.64.0.0/10',
    '127.0.0.0/8', '10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16',
    '0.0.0.0/8', '224.0.0.0/4', '240.0.0.0/4', '::1/128', 'fc00::/7', 'fe80::/10',
    'ff00::/8', '::ffff:127.0.0.0/104', '::ffff:10.0.0.0/104', '::ffff:169.254.0.0/112',
    # IPv4-compatible/mapped, NAT64, 6to4, Teredo and SRv6 forms can embed or
    # translate to non-public IPv4 destinations while ipaddress still reports
    # some of them as globally reachable; never treat them as public egress.
    '::/96', '::ffff:0:0/96', '64:ff9b::/96', '64:ff9b:1::/48',
    '2001::/32', '2002::/16', '5f00::/16',
)]

def is_public_ip(addr):
    try:
        ip = ipaddress.ip_address(addr)
    except ValueError:
        return False
    for net in METADATA_BLOCK:
        if ip in net:
            return False
    return ip.is_global and not ip.is_reserved

class Policy:
    def __init__(self, entries):
        self.domains = []
        self.wildcards = []
        self.networks = []
        for raw in entries:
            value = raw.strip().lower().rstrip('.')
            if not value:
                continue
            host_part = value
            ports = None
            if value.startswith('['):
                end = value.find(']')
                if end >= 0:
                    host_part = value[1:end]
                    rest = value[end + 1:]
                    if rest.startswith(':') and rest[1:].isdigit():
                        ports = {int(rest[1:])}
            elif value.count(':') == 1:
                left, right = value.rsplit(':', 1)
                if right.isdigit():
                    host_part = left
                    ports = {int(right)}
            try:
                self.networks.append((ipaddress.ip_network(host_part, strict=False), ports))
                continue
            except ValueError:
                pass
            if host_part.startswith('*.'):
                self.wildcards.append((host_part[2:], ports))
            else:
                self.domains.append((host_part, ports))
    def port_ok(self, ports, port):
        return ports is None or port in ports
    def allowed_host(self, host, port):
        host = host.strip().lower().rstrip('.')
        if host.startswith('[') and host.endswith(']'):
            host = host[1:-1]
        try:
            ip = ipaddress.ip_address(host)
            if not is_public_ip(str(ip)):
                return 'destination is non-public'
            match = [entry_ports for net, entry_ports in self.networks if ip in net]
            if not match:
                return 'destination IP/CIDR is not allowlisted'
            if any(not self.port_ok(entry_ports, port) for entry_ports in match):
                return 'destination port is not allowlisted'
            return None
        except ValueError:
            pass
        if (not host or len(host) > 253 or host.startswith('.') or host.endswith('.')
                or '..' in host or any(c.isspace() for c in host)):
            return 'invalid host'
        for domain, entry_ports in self.domains:
            if host == domain:
                if not self.port_ok(entry_ports, port):
                    return 'destination port is not allowlisted'
                return None
        for suffix, entry_ports in self.wildcards:
            if host.endswith('.' + suffix) and host != suffix:
                if not self.port_ok(entry_ports, port):
                    return 'destination port is not allowlisted'
                return None
        return 'host is not in allowlist'

def resolve_public(host, port):
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        return [], 'DNS resolution failed: %s' % exc
    ips = []
    for family, _, _, _, sockaddr in infos:
        addr = sockaddr[0]
        if not is_public_ip(addr):
            return [], 'DNS resolved to non-public address %s' % addr
        if addr not in ips:
            ips.append(addr)
    if not ips:
        return [], 'DNS returned no addresses'
    return ips, None

def connect_public(host, port):
    ips, err = resolve_public(host, port)
    if err:
        raise RuntimeError(err)
    last = None
    for ip in ips:
        try:
            return socket.create_connection((ip, port), timeout=20), ip
        except OSError as exc:
            last = exc
    raise RuntimeError('cannot connect to validated destination: %s' % last)

def parse_authority(target, default_port):
    target = target.strip()
    if target.startswith('['):
        end = target.find(']')
        if end < 0:
            raise ValueError('invalid IPv6 authority')
        host = target[1:end]
        rest = target[end + 1:]
        port = int(rest[1:]) if rest.startswith(':') else default_port
        return host, port
    if ':' in target:
        host, raw_port = target.rsplit(':', 1)
        return host, int(raw_port)
    return target, default_port

def canonical_authority(host, port):
    """Host header value for a validated request target (RFC 7230 5.4)."""
    authority = '[' + host + ']' if ':' in host else host
    if port != 80:
        authority += ':%d' % port
    return authority

async def read_headers_bounded(reader, limit):
    data = bytearray()
    while True:
        chunk = await asyncio.wait_for(reader.read(4096), timeout=CONNECTION_TIMEOUT)
        if not chunk:
            return bytes(data), -1
        data.extend(chunk)
        position = data.find(b'\r\n\r\n')
        if position >= 0:
            return bytes(data), position + 4
        if len(data) > limit:
            return bytes(data), -1

class Proxy:
    def __init__(self, policy, audit_path, max_bytes=0, audit_fail_closed=False):
        self.policy = policy
        self.audit_path = audit_path
        self.max_bytes = max_bytes
        self.audit_fail_closed = audit_fail_closed
        self.audit_failed = False
    def audit(self, record):
        record['timestamp'] = datetime.datetime.now(datetime.timezone.utc).isoformat()
        line = json.dumps(record, sort_keys=True) + '\n'
        if self.audit_path:
            try:
                with open(self.audit_path, 'a', encoding='utf-8') as f:
                    f.write(line)
            except OSError:
                if self.audit_fail_closed:
                    self.audit_failed = True
        print(line, end='', flush=True)
    async def handle(self, reader, writer):
        host = ''
        port = 0
        if self.audit_fail_closed and self.audit_failed:
            writer.write(b'HTTP/1.1 503 Service Unavailable\r\nConnection: close\r\n\r\n')
            await writer.drain()
            writer.close()
            return
        try:
            head, header_end = await read_headers_bounded(reader, MAX_HEADER)
        except Exception:
            writer.close()
            return
        if header_end < 0:
            writer.write(b'HTTP/1.1 431 Request Header Fields Too Large\r\nConnection: close\r\n\r\n')
            await writer.drain()
            writer.close()
            return
        lines = head.split(b'\r\n')
        try:
            method, target, version = lines[0].decode('latin1').split(' ', 2)
        except ValueError:
            writer.write(b'HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n')
            writer.close()
            return
        try:
            if method.upper() == 'CONNECT':
                host, port = parse_authority(target, 443)
                denial = self.policy.allowed_host(host, port)
                if denial:
                    self.audit({'action':'deny','host':host,'port':port,'reason':denial})
                    writer.write(b'HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n')
                    await writer.drain()
                    writer.close()
                    return
                remote, ip = await asyncio.to_thread(connect_public, host, port)
                self.audit({'action':'allow','host':host,'port':port,'resolved_ip':ip,'method':'CONNECT'})
                writer.write(b'HTTP/1.1 200 Connection Established\r\n\r\n')
                await writer.drain()
                await self.relay(reader, writer, remote, self.max_bytes)
                return
            # Plain HTTP proxy request with absolute-form URI.
            from urllib.parse import urlsplit
            parsed = urlsplit(target)
            if parsed.scheme.lower() != 'http' or not parsed.hostname:
                raise ValueError('proxy requests must use absolute http:// or CONNECT')
            host = parsed.hostname.rstrip('.')
            port = parsed.port or 80
            denial = self.policy.allowed_host(host, port)
            if denial:
                self.audit({'action':'deny','host':host,'port':port,'reason':denial})
                writer.write(b'HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n')
                await writer.drain()
                writer.close()
                return
            remote, ip = await asyncio.to_thread(connect_public, host, port)
            path = parsed.path or '/'
            if parsed.query:
                path += '?' + parsed.query
            headers = []
            for line in lines[1:]:
                if not line: continue
                lower = line.lower()
                if lower.startswith((b'proxy-connection:', b'proxy-authorization:', b'connection:', b'host:')):
                    continue
                headers.append(line)
            # RFC 7230 5.4: a proxy receiving an absolute-form request must
            # replace (not forward verbatim) the Host header with the validated
            # request-target authority. Otherwise a client could keep the
            # allowlisted IP but select a different virtual host / CDN origin.
            headers.append(b'Host: ' + canonical_authority(host, port).encode('ascii'))
            headers.append(b'Connection: close')
            request = [('%s %s %s' % (method, path, 'HTTP/1.1')).encode('latin1')] + headers
            remote.sendall(b'\r\n'.join(request) + b'\r\n\r\n')
            self.audit({'action':'allow','host':host,'port':port,'resolved_ip':ip,'method':method})
            await self.relay(reader, writer, remote, self.max_bytes)
        except Exception as exc:
            self.audit({'action':'deny','host':host,'port':port,'reason':str(exc)})
            try:
                writer.write(b'HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n')
                await writer.drain()
            except Exception:
                pass
            try: writer.close()
            except Exception: pass
    async def relay(self, reader, writer, remote, max_bytes=0):
        async def from_socket(remote_sock):
            total = 0
            try:
                while True:
                    data = await asyncio.to_thread(remote_sock.recv, 65536)
                    if not data: break
                    total += len(data)
                    if max_bytes and total > max_bytes:
                        break
                    writer.write(data)
                    await writer.drain()
            except Exception:
                pass
        async def to_socket(remote_sock):
            total = 0
            try:
                while True:
                    data = await reader.read(65536)
                    if not data: break
                    total += len(data)
                    if max_bytes and total > max_bytes:
                        break
                    await asyncio.to_thread(remote_sock.sendall, data)
            except Exception:
                pass
        tasks = [asyncio.create_task(to_socket(remote)), asyncio.create_task(from_socket(remote))]
        try:
            done, pending = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
            for task in pending:
                task.cancel()
            await asyncio.gather(*pending, return_exceptions=True)
        finally:
            try: remote.shutdown(socket.SHUT_RDWR)
            except Exception: pass
            try: remote.close()
            except Exception: pass
            try: writer.close()
            except Exception: pass

async def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--port', type=int, default=8080)
    parser.add_argument('--audit', default='')
    parser.add_argument('--allow', action='append', default=[])
    parser.add_argument('--max-bytes', type=int, default=0)
    parser.add_argument('--audit-fail-closed', action='store_true')
    args = parser.parse_args()
    policy = Policy(args.allow)
    proxy = Proxy(policy, args.audit, args.max_bytes, args.audit_fail_closed)
    server = await asyncio.start_server(proxy.handle, '0.0.0.0', args.port)
    async with server:
        await server.serve_forever()

if __name__ == '__main__':
    asyncio.run(main())
"#;

struct CleanupGuard {
    docker: PathBuf,
    gateway: String,
    network: String,
    temp: Option<tempfile::TempDir>,
}

impl Drop for CleanupGuard {
    fn drop(&mut self) {
        let _ = Command::new(&self.docker)
            .args(["rm", "-f", &self.gateway])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        let _ = Command::new(&self.docker)
            .args(["network", "rm", &self.network])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        if let Some(temp) = self.temp.take() {
            let _ = temp.close();
        }
    }
}

pub struct GatewaySetup {
    pub network: String,
    audit_path: PathBuf,
    _guard: CleanupGuard,
}

impl GatewaySetup {
    pub fn proxy_env(&self) -> Vec<(String, String)> {
        let proxy = format!("http://{GATEWAY_ALIAS}:{GATEWAY_PORT}");
        let mut values = Vec::new();
        for key in [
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
        ] {
            values.push((key.to_string(), proxy.clone()));
        }
        for key in ["NO_PROXY", "no_proxy"] {
            values.push((key.to_string(), String::new()));
        }
        values
    }
    pub fn audit_path(&self) -> &Path {
        &self.audit_path
    }
}

fn gateway_audit_dir() -> PathBuf {
    if let Some(dir) = std::env::var_os("LINGOPACK_STATE_DIR") {
        return PathBuf::from(dir);
    }
    if let Some(dir) = std::env::var_os("XDG_STATE_HOME") {
        return PathBuf::from(dir).join("lingopack");
    }
    if let Some(home) = std::env::var_os("HOME") {
        return PathBuf::from(home).join(".local/state/lingopack");
    }
    std::env::temp_dir().join("lingopack-state")
}

fn run_docker(docker: &Path, args: &[String], what: &str) -> Result<String> {
    let output = Command::new(docker)
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .map_err(|e| LingoPackError::Backend(format!("cannot run docker {what}: {e}")))?;
    if !output.status.success() {
        return Err(LingoPackError::Backend(format!(
            "docker {what} failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        )));
    }
    Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
}

/// Start an allowlist gateway sidecar and return the network/env to attach to
/// the build container. Cleanup runs synchronously on drop, including
/// cancellation and timeout paths.
pub fn start_gateway(
    docker: &Path,
    _workspace: &Path,
    allowlist: &[String],
) -> Result<GatewaySetup> {
    if allowlist.is_empty() {
        return Err(LingoPackError::Policy(
            "network allowlist must not be empty".into(),
        ));
    }
    ensure_image(GATEWAY_IMAGE, ImagePullPolicy::Missing)?;
    let suffix = uuid::Uuid::new_v4().simple().to_string();
    let suffix = &suffix[..12];
    let gateway = format!("{GATEWAY_NAME_PREFIX}{suffix}");
    let network = format!("{NETWORK_PREFIX}{suffix}");
    let temp = tempfile::Builder::new()
        .prefix("lingopack-gateway-")
        .tempdir()
        .map_err(|e| LingoPackError::Backend(format!("cannot create gateway temp dir: {e}")))?;
    let script = temp.path().join("gateway.py");
    fs::write(&script, GATEWAY_SCRIPT)
        .map_err(|e| LingoPackError::Backend(format!("cannot write gateway script: {e}")))?;
    let audit_dir = gateway_audit_dir().join("egress-audit");
    let _ = fs::create_dir_all(&audit_dir);
    let audit = audit_dir.join("egress-audit.jsonl");
    let guard = CleanupGuard {
        docker: docker.to_path_buf(),
        gateway: gateway.clone(),
        network: network.clone(),
        temp: Some(temp),
    };
    let net_args: Vec<String> = vec![
        "network".into(),
        "create".into(),
        "--internal".into(),
        "--label".into(),
        "lingopack.egress=gateway".into(),
        network.clone(),
    ];
    run_docker(docker, &net_args, "network create")?;
    let mut run_args: Vec<String> = Vec::new();
    run_args.extend(["run".into(), "-d".into()]);
    #[cfg(unix)]
    {
        let uid = unsafe { libc::getuid() };
        let gid = unsafe { libc::getgid() };
        run_args.extend(["--user".into(), format!("{uid}:{gid}")]);
    }
    run_args.extend([
        "--rm".into(),
        "--name".into(),
        gateway.clone(),
        "--cap-drop".into(),
        "ALL".into(),
        "--security-opt".into(),
        "no-new-privileges:true".into(),
        "--read-only".into(),
        "--tmpfs".into(),
        "/tmp:rw,nosuid,nodev,noexec,size=16m".into(),
        "--pids-limit".into(),
        "256".into(),
        "--memory".into(),
        "512m".into(),
        "--cpus".into(),
        "1".into(),
        "--network".into(),
        "bridge".into(),
        "--volume".into(),
        format!(
            "{}:/gateway.py:ro",
            guard
                .temp
                .as_ref()
                .unwrap()
                .path()
                .join("gateway.py")
                .display()
        ),
        "--volume".into(),
        format!("{}:/audit:rw", audit_dir.display()),
        "--entrypoint".into(),
        "python3".into(),
        GATEWAY_IMAGE.into(),
        "-u".into(),
        "/gateway.py".into(),
        "--port".into(),
        GATEWAY_PORT.to_string(),
        "--audit".into(),
        "/audit/egress-audit.jsonl".into(),
    ]);
    if std::env::var("LINGOPACK_EGRESS_AUDIT_FAIL_CLOSED")
        .map(|value| matches!(value.as_str(), "1" | "true" | "yes" | "on"))
        .unwrap_or(false)
    {
        run_args.push("--audit-fail-closed".into());
    }
    if let Some(max_bytes) = std::env::var("LINGOPACK_EGRESS_MAX_BYTES")
        .ok()
        .and_then(|value| value.trim().parse::<u64>().ok())
    {
        run_args.push("--max-bytes".into());
        run_args.push(max_bytes.to_string());
    }
    for entry in allowlist {
        run_args.push("--allow".into());
        run_args.push(entry.clone());
    }
    run_docker(docker, &run_args, "run gateway")?;
    let connect_args: Vec<String> = vec![
        "network".into(),
        "connect".into(),
        "--alias".into(),
        GATEWAY_ALIAS.into(),
        network.clone(),
        gateway.clone(),
    ];
    run_docker(docker, &connect_args, "network connect")?;
    // Wait for the proxy listener before starting the untrusted build.
    let mut ready = false;
    for _ in 0..50 {
        let probe = Command::new(docker)
            .args([
                "exec",
                &gateway,
                "python3",
                "-c",
                "import socket; s=socket.create_connection(('127.0.0.1', 8080), 0.2); s.close()",
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        if probe.map(|s| s.success()).unwrap_or(false) {
            ready = true;
            break;
        }
        thread::sleep(Duration::from_millis(100));
    }
    if !ready {
        return Err(LingoPackError::Backend(
            "network egress gateway did not become ready".into(),
        ));
    }
    let _ = audit;
    Ok(GatewaySetup {
        network,
        audit_path: audit,
        _guard: guard,
    })
}

/// Validate a single allowlist entry in host configuration. Domain wildcards
/// are limited to a leading `*.`; IP/CIDR entries must parse as IP networks.
/// A single optional `:port` suffix (1-65535) restricts the destination port
/// for hostname, wildcard and IP entries; CIDR entries cannot carry ports.
pub fn validate_allowlist_entry(entry: &str) -> std::result::Result<(), String> {
    let value = entry.trim();
    if value.is_empty()
        || value == "*"
        || value.contains(char::is_whitespace)
        || value.contains("://")
        || value.contains('@')
    {
        return Err(format!("invalid allowlist host '{entry}'"));
    }
    let (host_without_port, port) = if value.starts_with('[') {
        let Some(end) = value.find(']') else {
            return Err(format!("invalid allowlist host '{entry}'"));
        };
        let host = &value[1..end];
        let rest = &value[end + 1..];
        if rest.is_empty() {
            (host.to_string(), None)
        } else if let Some(raw_port) = rest.strip_prefix(':') {
            let port: u16 = raw_port
                .parse()
                .map_err(|_| format!("invalid allowlist port '{entry}'"))?;
            if port == 0 {
                return Err(format!("invalid allowlist port '{entry}'"));
            }
            (host.to_string(), Some(port))
        } else {
            return Err(format!("invalid allowlist host '{entry}'"));
        }
    } else if value.contains('/') {
        (value.to_string(), None)
    } else if value.matches(':').count() == 1 {
        match value.rsplit_once(':') {
            Some((host, raw_port))
                if !raw_port.is_empty() && raw_port.chars().all(|c| c.is_ascii_digit()) =>
            {
                let port: u16 = raw_port
                    .parse()
                    .map_err(|_| format!("invalid allowlist port '{entry}'"))?;
                if port == 0 {
                    return Err(format!("invalid allowlist port '{entry}'"));
                }
                (host.to_string(), Some(port))
            }
            _ => (value.to_string(), None),
        }
    } else {
        (value.to_string(), None)
    };
    let value = host_without_port.as_str();
    if port.is_some() && value.contains('/') {
        return Err(format!("invalid allowlist network '{entry}'"));
    }
    if value.contains('/') {
        let mut parts = value.split('/');
        let (Some(addr), Some(prefix), None) = (parts.next(), parts.next(), parts.next()) else {
            return Err(format!("invalid allowlist network '{entry}'"));
        };
        let ip: IpAddr = addr
            .parse()
            .map_err(|_| format!("invalid allowlist network '{entry}'"))?;
        let prefix: u8 = prefix
            .parse()
            .map_err(|_| format!("invalid allowlist network '{entry}'"))?;
        let max = if ip.is_ipv4() { 32 } else { 128 };
        if prefix > max {
            return Err(format!("invalid allowlist network '{entry}'"));
        }
        return Ok(());
    }
    if value.parse::<IpAddr>().is_ok() {
        return Ok(());
    }
    let host = value.strip_prefix("*.").unwrap_or(value);
    if host.is_empty() || host.starts_with('.') || host.ends_with('.') || host.contains("..") {
        return Err(format!("invalid allowlist host '{entry}'"));
    }
    if host.split('.').any(|label| {
        label.is_empty()
            || label.len() > 63
            || !label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
            || label.starts_with('-')
            || label.ends_with('-')
    }) {
        return Err(format!("invalid allowlist host '{entry}'"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::validate_allowlist_entry;

    #[test]
    fn allowlist_entry_validation_accepts_supported_forms() {
        for entry in [
            "registry.npmjs.org",
            "EXAMPLE.COM",
            "*.githubusercontent.com",
            "203.0.113.10",
            "203.0.113.0/24",
            "2606:4700:4700::1111",
            "2001:db8::/32",
            "registry.npmjs.org:443",
            "*.githubusercontent.com:443",
            "203.0.113.10:443",
            "[2001:db8::1]:443",
            " example.com ",
        ] {
            assert!(validate_allowlist_entry(entry).is_ok(), "{entry}");
        }
    }

    #[test]
    fn allowlist_entry_validation_rejects_malformed_entries() {
        for entry in [
            "",
            "*",
            "https://example.com",
            "user@example.com",
            "example..com",
            "*.com.",
            "example.com.",
            "203.0.113.0/33",
            "not-an-ip/24",
            "example.com:0",
            "example.com:65536",
            "example.com:443:8443",
            "*.",
            "..example.com",
            "exa mple.com",
        ] {
            assert!(validate_allowlist_entry(entry).is_err(), "{entry}");
        }
    }
}
