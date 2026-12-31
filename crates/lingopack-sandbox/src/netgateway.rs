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
import argparse, asyncio, datetime, ipaddress, json, socket, sys, time

MAX_HEADER = 65536
CONNECTION_TIMEOUT = 15
SNI_MAX = 16384
SNI_TIMEOUT = 3
DNS_COUNTER_MAX = 10 ** 9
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

def split_header_block(data, limit):
    """Split a buffered request prefix into (header_block, leftover, header_end).

    Returns header_end -1 for an incomplete or over-limit header block. Bytes
    after the terminator are opaque request body (or pipelined payload) and are
    never re-parsed as header lines by the caller.
    """
    position = data.find(b'\r\n\r\n')
    if position < 0:
        return data, b'', -1
    end = position + 4
    if end > limit:
        return data[:end], b'', -1
    return data[:end], data[end:], end

async def read_headers_bounded(reader, limit):
    data = bytearray()
    while True:
        chunk = await asyncio.wait_for(reader.read(4096), timeout=CONNECTION_TIMEOUT)
        if not chunk:
            return bytes(data), -1, b''
        data.extend(chunk)
        position = data.find(b'\r\n\r\n')
        if position >= 0:
            head, leftover, end = split_header_block(bytes(data), limit)
            if end < 0:
                return head, -1, b''
            # Return only the header block; bytes read past the header
            # terminator are request body (or a pipelined payload) and must be
            # forwarded as opaque bytes, never re-parsed as header lines.
            return head, end, leftover
        if len(data) > limit:
            return bytes(data), -1, b''

def parse_server_name_list(ext_data):
    """Return the first host_name from a TLS server_name extension payload."""
    if len(ext_data) < 2:
        return None
    claimed = 2 + int.from_bytes(ext_data[:2], 'big')
    if claimed > len(ext_data):
        return None
    cursor = 2
    while cursor + 3 <= claimed:
        name_type = ext_data[cursor]
        name_len = int.from_bytes(ext_data[cursor + 1:cursor + 3], 'big')
        if cursor + 3 + name_len > claimed:
            return None
        name = ext_data[cursor + 3:cursor + 3 + name_len]
        if name_type == 0 and name:
            try:
                text = name.decode('ascii')
            except UnicodeDecodeError:
                return None
            if text:
                return text.lower().rstrip('.')
        cursor += 3 + name_len
    return None

def tls_client_hello_sni(data):
    """Extract the SNI host name from the first TLS ClientHello record.

    Returns the normalized SNI (lowercased, trailing dot stripped) or None
    when the data does not start with a TLS handshake record, is not a
    ClientHello, or carries no parseable host_name server_name entry.
    Malformed lengths never raise; they yield None (fail closed upstream).
    """
    if len(data) < 5 or data[0] != 0x16:
        return None
    record_len = int.from_bytes(data[3:5], 'big')
    hello = data[5:5 + record_len]
    if len(hello) < 4 or hello[0] != 0x01:
        return None
    handshake_len = int.from_bytes(hello[1:4], 'big')
    body = hello[4:4 + handshake_len]
    if len(body) < 38:  # legacy_version(2) + random(32) + session(1) + suites(2) + compression(1)
        return None
    pos = 34
    sid_len = body[pos]
    pos += 1 + sid_len
    if pos + 2 > len(body):
        return None
    suites_len = int.from_bytes(body[pos:pos + 2], 'big')
    pos += 2 + suites_len
    if pos + 1 > len(body):
        return None
    comp_len = body[pos]
    pos += 1 + comp_len
    if pos + 2 > len(body):
        return None
    ext_len = int.from_bytes(body[pos:pos + 2], 'big')
    pos += 2
    end = min(pos + ext_len, len(body))
    while pos + 4 <= end:
        ext_type = int.from_bytes(body[pos:pos + 2], 'big')
        ext_size = int.from_bytes(body[pos + 2:pos + 4], 'big')
        ext_data = body[pos + 4:pos + 4 + ext_size]
        if ext_type == 0:
            sni = parse_server_name_list(ext_data)
            if sni is not None:
                return sni
        pos += 4 + ext_size
    return None

def sni_matches_target(sni, target_host):
    """Case-insensitive SNI-to-CONNECT-host equality with optional trailing dot."""
    if sni is None:
        return False
    return sni.strip().lower().rstrip('.') == target_host.strip().lower().rstrip('.')

def is_ip_literal(host):
    try:
        ipaddress.ip_address(host.strip())
        return True
    except ValueError:
        return False

def ip_literal_sni_denial(policy, host, port, sni):
    """Validate a *present* SNI on an IP-literal CONNECT target.

    The CONNECT IP itself was already checked against the allowlist and the
    public-address policy. Missing SNI is allowed only for IP-literal targets
    (handled by the caller): normal https://IP clients often omit SNI. A
    present SNI must be allowlisted as a hostname via Policy; an IP allowlist
    entry does not authorize arbitrary vhost SNIs. An IP-literal SNI is
    accepted only when it names the CONNECT IP itself.
    """
    if sni is None:
        return None
    candidate = sni.strip()
    if candidate.startswith('[') and candidate.endswith(']'):
        candidate = candidate[1:-1]
    if is_ip_literal(candidate):
        try:
            if ipaddress.ip_address(candidate) == ipaddress.ip_address(host.strip()):
                return None
        except ValueError:
            pass
        return 'TLS SNI IP does not match CONNECT IP'
    return policy.allowed_host(candidate, port)

async def read_client_prefix(reader, initial=b''):
    """Read the client's first tunnel bytes after CONNECT (bounded).

    Enough bytes to parse the first TLS record (up to SNI_MAX) are read with
    a short overall deadline so a silent or trickling client cannot stall the
    handler. Timeouts and EOF return whatever was buffered; callers treat an
    empty prefix as a non-TLS tunnel and a partial 0x16 record as an
    unparseable (therefore failing) ClientHello.

    `initial` carries bytes that arrived in the same read as the CONNECT
    header block; they are part of the same client byte stream and must go
    through SNI validation and relay like any other first-tunnel bytes.
    """
    data = bytearray(initial)
    deadline = time.monotonic() + SNI_TIMEOUT
    try:
        while len(data) < 5:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            chunk = await asyncio.wait_for(reader.read(5 - len(data)), timeout=remaining)
            if not chunk:
                break
            data.extend(chunk)
        if len(data) < 5 or data[0] != 0x16:
            return bytes(data)
        record_len = int.from_bytes(data[3:5], 'big')
        if record_len > SNI_MAX:
            return bytes(data)
        while len(data) < 5 + record_len and len(data) < SNI_MAX:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            want = min(4096, 5 + record_len - len(data))
            chunk = await asyncio.wait_for(reader.read(want), timeout=remaining)
            if not chunk:
                break
            data.extend(chunk)
    except (asyncio.TimeoutError, ConnectionError, OSError):
        pass
    return bytes(data)

# Optional DNS sinkhole: every query on UDP/TCP port 53 is answered with a
# minimal well-formed REFUSED response. Nothing is ever forwarded and query
# names are never logged; only a bounded query counter is printed.
SINKHOLE_STATS = {'udp': 0, 'tcp': 0}
SINKHOLE_UDP = None
SINKHOLE_TCP = None

def sinkhole_bump(kind):
    if SINKHOLE_STATS[kind] < DNS_COUNTER_MAX:
        SINKHOLE_STATS[kind] += 1

def dns_refused_reply(transaction_id):
    """Minimal well-formed DNS response: same ID, QR=1, RD=1, REFUSED, no answers."""
    flags = 0x8000 | 0x0100 | 0x0005
    return transaction_id[:2] + flags.to_bytes(2, 'big') + b'\x00' * 8

class DnsSinkholeUdp(asyncio.DatagramProtocol):
    def __init__(self):
        self.transport = None
    def connection_made(self, transport):
        self.transport = transport
    def datagram_received(self, data, addr):
        sinkhole_bump('udp')
        try:
            if self.transport is not None and len(data) >= 2:
                self.transport.sendto(dns_refused_reply(data), addr)
        except Exception:
            pass

async def dns_tcp_handle(reader, writer):
    sinkhole_bump('tcp')
    try:
        head = await asyncio.wait_for(reader.read(4), timeout=5)
        transaction_id = head[2:4] if len(head) >= 4 else b'\x00\x00'
        reply = dns_refused_reply(transaction_id)
        writer.write(len(reply).to_bytes(2, 'big') + reply)
        await writer.drain()
    except Exception:
        pass
    finally:
        try: writer.close()
        except Exception: pass

async def sinkhole_stats_printer():
    last = time.monotonic()
    while True:
        await asyncio.sleep(60)
        now = time.monotonic()
        print(json.dumps({'action': 'sinkhole', 'udp_queries': SINKHOLE_STATS['udp'],
                          'tcp_queries': SINKHOLE_STATS['tcp'],
                          'seconds': int(now - last)}, sort_keys=True), flush=True)
        last = now

async def start_dns_sinkhole():
    """Bind UDP and TCP DNS listeners on port 53; raises OSError on failure."""
    global SINKHOLE_UDP, SINKHOLE_TCP
    loop = asyncio.get_running_loop()
    SINKHOLE_UDP, _ = await loop.create_datagram_endpoint(
        DnsSinkholeUdp, local_addr=('0.0.0.0', 53))
    SINKHOLE_TCP = await asyncio.start_server(dns_tcp_handle, '0.0.0.0', 53)
    asyncio.create_task(SINKHOLE_TCP.serve_forever())
    asyncio.create_task(sinkhole_stats_printer())
    print(json.dumps({'action': 'start', 'sinkhole': 'dns', 'udp': True, 'tcp': True},
                     sort_keys=True), flush=True)

class Proxy:
    def __init__(self, policy, audit_path, max_bytes=0, audit_fail_closed=False,
                 allow_plain_tunnels=False):
        self.policy = policy
        self.audit_path = audit_path
        self.max_bytes = max_bytes
        self.audit_fail_closed = audit_fail_closed
        self.allow_plain_tunnels = allow_plain_tunnels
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
            head, header_end, leftover = await read_headers_bounded(reader, MAX_HEADER)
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
                record = {'action':'allow','host':host,'port':port,'resolved_ip':ip,'method':'CONNECT'}
                writer.write(b'HTTP/1.1 200 Connection Established\r\n\r\n')
                await writer.drain()
                prefix = await read_client_prefix(reader, leftover)
                if prefix[:1] != b'\x16':
                    if not self.allow_plain_tunnels:
                        # Non-TLS CONNECT tunnels can carry arbitrary
                        # protocols past hostname policy, so deny them by
                        # default. The CONNECT response was already sent;
                        # the 403 is written inside the established tunnel
                        # before any client payload is relayed.
                        record['action'] = 'deny'
                        record['reason'] = 'non-TLS CONNECT tunnel denied'
                        await self.reject_tunnel(writer, remote, record)
                        return
                    self.audit(record)
                    await self.relay(reader, writer, remote, self.max_bytes, prefix=prefix)
                    return
                sni = tls_client_hello_sni(prefix)
                if is_ip_literal(host):
                    # The CONNECT IP is allowlisted above. A present SNI must
                    # itself be allowlisted as a hostname; missing SNI is
                    # allowed only for IP-literal targets so normal https://IP
                    # clients (which commonly omit SNI) keep working.
                    if sni is not None:
                        record['sni'] = sni
                        denial = ip_literal_sni_denial(self.policy, host, port, sni)
                        if denial is not None:
                            deny = dict(record)
                            deny.update({'action':'deny',
                                         'reason':'TLS SNI not allowlisted',
                                         'policy_reason':denial})
                            await self.reject_tunnel(writer, remote, deny)
                            return
                else:
                    expected = host.strip().lower().rstrip('.')
                    if sni is not None:
                        record['sni'] = sni
                    if not sni_matches_target(sni, host):
                        await self.reject_tunnel(
                            writer, remote,
                            {'action':'deny','host':host,'port':port,
                             'reason':'TLS SNI mismatch','sni':sni,'expected_sni':expected})
                        return
                    denial = self.policy.allowed_host(sni, port)
                    if denial:
                        await self.reject_tunnel(
                            writer, remote,
                            {'action':'deny','host':host,'port':port,
                             'reason':'TLS SNI mismatch','sni':sni,'expected_sni':expected,
                             'policy_reason':denial})
                        return
                self.audit(record)
                await self.relay(reader, writer, remote, self.max_bytes, prefix=prefix)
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
            await self.relay(reader, writer, remote, self.max_bytes, prefix=leftover)
        except Exception as exc:
            self.audit({'action':'deny','host':host,'port':port,'reason':str(exc)})
            try:
                writer.write(b'HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n')
                await writer.drain()
            except Exception:
                pass
            try: writer.close()
            except Exception: pass
    async def reject_tunnel(self, writer, remote, record):
        self.audit(record)
        try:
            writer.write(b'HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n')
            await writer.drain()
        except Exception:
            pass
        try: remote.close()
        except Exception: pass
        try: writer.close()
        except Exception: pass
    async def relay(self, reader, writer, remote, max_bytes=0, prefix=b''):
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
            pending = prefix
            try:
                while True:
                    if pending:
                        data = pending
                        pending = b''
                    else:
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
    parser.add_argument('--dns-sinkhole', action='store_true',
                        help='answer every DNS query on UDP/TCP port 53 with REFUSED')
    parser.add_argument('--allow-plain-tunnels', action='store_true',
                        help='allow non-TLS CONNECT tunnels (denied by default)')
    args = parser.parse_args()
    if args.dns_sinkhole:
        try:
            await start_dns_sinkhole()
        except OSError as exc:
            print('dns sinkhole startup failed: %s' % exc, file=sys.stderr, flush=True)
            raise SystemExit(1)
    policy = Policy(args.allow)
    proxy = Proxy(policy, args.audit, args.max_bytes, args.audit_fail_closed,
                  args.allow_plain_tunnels)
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
    gateway_ip: Option<String>,
    dns_sinkhole: bool,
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
    /// Docker run flags that point the build container's resolver at the
    /// gateway sinkhole while keeping the `lingopack-gateway` alias
    /// resolvable through /etc/hosts (the embedded DNS server is replaced
    /// when --dns is given). Empty when the sinkhole is disabled.
    pub fn dns_args(&self) -> Vec<String> {
        if !self.dns_sinkhole {
            return Vec::new();
        }
        let Some(ip) = &self.gateway_ip else {
            return Vec::new();
        };
        vec![
            "--dns".into(),
            ip.clone(),
            "--dns-option".into(),
            "ndots:1".into(),
            "--add-host".into(),
            format!("{GATEWAY_ALIAS}:{ip}"),
        ]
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

fn env_flag_enabled(value: Option<&str>) -> bool {
    value
        .map(|value| matches!(value, "1" | "true" | "yes" | "on"))
        .unwrap_or(false)
}

fn env_flag(name: &str) -> bool {
    let value = std::env::var(name).ok();
    env_flag_enabled(value.as_deref())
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
    let sinkhole = env_flag("LINGOPACK_EGRESS_DNS_SINKHOLE");
    // Non-TLS CONNECT tunnels are rejected unless this explicit opt-out is
    // set; plain absolute-form HTTP proxy requests are unaffected.
    let allow_plain_tunnels = env_flag("LINGOPACK_EGRESS_ALLOW_PLAIN_TUNNELS");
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
    ]);
    if sinkhole {
        // The DNS sinkhole listener must bind port 53; everything else in
        // the gateway container stays fully capability-dropped.
        run_args.extend(["--cap-add".into(), "NET_BIND_SERVICE".into()]);
    }
    run_args.extend([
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
    if sinkhole {
        run_args.push("--dns-sinkhole".into());
    }
    if env_flag("LINGOPACK_EGRESS_AUDIT_FAIL_CLOSED") {
        run_args.push("--audit-fail-closed".into());
    }
    if let Some(max_bytes) = std::env::var("LINGOPACK_EGRESS_MAX_BYTES")
        .ok()
        .and_then(|value| value.trim().parse::<u64>().ok())
    {
        run_args.push("--max-bytes".into());
        run_args.push(max_bytes.to_string());
    }
    if allow_plain_tunnels {
        run_args.push("--allow-plain-tunnels".into());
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
    // With the sinkhole enabled the build container's resolver is pointed at
    // this gateway container, so we need its address on the internal network.
    let gateway_ip = if sinkhole {
        let format = format!("{{{{range $net, $cfg := .NetworkSettings.Networks}}}}{{{{if eq $net \"{network}\"}}}}{{{{$cfg.IPAddress}}}}{{{{end}}}}{{{{end}}}}");
        let ip = run_docker(
            docker,
            &["inspect".into(), "--format".into(), format, gateway.clone()],
            "inspect gateway ip",
        )?;
        if !ip.parse::<IpAddr>().is_ok() {
            return Err(LingoPackError::Backend(format!("gateway container has no usable IP address on the internal network (docker inspect returned '{ip}')")));
        }
        Some(ip)
    } else {
        None
    };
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
        let detail = run_docker(
            docker,
            &["logs".into(), "--tail".into(), "5".into(), gateway.clone()],
            "gateway logs",
        )
        .map(|log| format!(" (gateway logs: {log})"))
        .unwrap_or_default();
        return Err(LingoPackError::Backend(format!(
            "network egress gateway did not become ready{detail}"
        )));
    }
    let _ = audit;
    Ok(GatewaySetup {
        network,
        gateway_ip,
        dns_sinkhole: sinkhole,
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
    use std::process::Command;

    use super::{env_flag_enabled, validate_allowlist_entry, GATEWAY_SCRIPT};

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

    #[test]
    fn egress_env_flags_are_enabled_only_for_explicit_truthy_values() {
        for value in ["1", "true", "yes", "on"] {
            assert!(env_flag_enabled(Some(value)), "{value:?}");
        }
        for value in [
            None,
            Some(""),
            Some("0"),
            Some("false"),
            Some("no"),
            Some("off"),
            Some("TRUE"),
            Some(" 1 "),
        ] {
            assert!(!env_flag_enabled(value), "{value:?}");
        }
    }

    // ------------------------------------------------------------------
    // Gateway script (embedded Python) unit tests. The script is written to
    // a temp file and exercised with python3; tests skip when python3 is
    // not installed.
    // ------------------------------------------------------------------

    fn python3_available() -> bool {
        Command::new("python3")
            .arg("--version")
            .output()
            .map(|output| output.status.success())
            .unwrap_or(false)
    }

    const PY_DRIVER: &str = concat!(
        "import sys, json\n",
        "path, func, raw = sys.argv[1], sys.argv[2], sys.argv[3]\n",
        "ns = {}\n",
        "exec(compile(open(path, 'rb').read(), path, 'exec'), ns)\n",
        "args = json.loads(raw)\n",
        "def convert(value):\n",
        "    if isinstance(value, str) and value.startswith('hex:'):\n",
        "        return bytes.fromhex(value[4:])\n",
        "    if isinstance(value, str) and value.startswith('policy:'):\n",
        "        return ns['Policy'](json.loads(value[7:]))\n",
        "    return value\n",
        "print(repr(ns[func](*[convert(a) for a in args])))\n",
    );

    fn run_gateway_script(func: &str, args_json: &str) -> String {
        let temp = tempfile::tempdir().expect("create temp dir");
        let script = temp.path().join("gateway.py");
        std::fs::write(&script, GATEWAY_SCRIPT).expect("write gateway script");
        let output = Command::new("python3")
            .arg("-c")
            .arg(PY_DRIVER)
            .arg(&script)
            .arg(func)
            .arg(args_json)
            .output()
            .expect("run python3 driver");
        assert!(
            output.status.success(),
            "python driver failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8_lossy(&output.stdout).trim().to_string()
    }

    fn hex_bytes(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    fn python_bytes_repr(bytes: &[u8]) -> String {
        let mut out = String::from("b'");
        for &byte in bytes {
            match byte {
                b'\\' => out.push_str("\\\\"),
                b'\'' => out.push_str("\\'"),
                0x20..=0x7e => out.push(byte as char),
                b'\r' => out.push_str("\\r"),
                b'\n' => out.push_str("\\n"),
                b'\t' => out.push_str("\\t"),
                other => out.push_str(&format!("\\x{other:02x}")),
            }
        }
        out.push('\'');
        out
    }

    fn u16be(value: usize) -> [u8; 2] {
        [(value >> 8) as u8, (value & 0xff) as u8]
    }

    fn u24be(value: usize) -> [u8; 3] {
        [
            (value >> 16) as u8,
            ((value >> 8) & 0xff) as u8,
            (value & 0xff) as u8,
        ]
    }

    fn tls_extension(ext_type: usize, payload: &[u8]) -> Vec<u8> {
        let mut ext = Vec::new();
        ext.extend_from_slice(&u16be(ext_type));
        ext.extend_from_slice(&u16be(payload.len()));
        ext.extend_from_slice(payload);
        ext
    }

    fn sni_extension(name: &str) -> Vec<u8> {
        let mut entry = vec![0u8];
        entry.extend_from_slice(&u16be(name.len()));
        entry.extend_from_slice(name.as_bytes());
        let mut list = Vec::new();
        list.extend_from_slice(&u16be(entry.len()));
        list.extend_from_slice(&entry);
        tls_extension(0, &list)
    }

    fn server_name_with_entry(name_type: u8, name: &[u8]) -> Vec<u8> {
        let mut entry = vec![name_type];
        entry.extend_from_slice(&u16be(name.len()));
        entry.extend_from_slice(name);
        let mut list = Vec::new();
        list.extend_from_slice(&u16be(entry.len()));
        list.extend_from_slice(&entry);
        tls_extension(0, &list)
    }

    /// Minimal TLS 1.3 ClientHello record with the given extensions.
    fn client_hello(extensions: &[u8]) -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(&u16be(0x0303)); // legacy version
        body.extend_from_slice(&[0u8; 32]); // random
        body.push(0); // session id length
        body.extend_from_slice(&u16be(2)); // cipher suites length
        body.extend_from_slice(&u16be(0x1301)); // TLS_AES_128_GCM_SHA256
        body.push(1); // compression methods length
        body.push(0); // null
        body.extend_from_slice(&u16be(extensions.len()));
        body.extend_from_slice(extensions);
        let mut hello = vec![0x01u8];
        hello.extend_from_slice(&u24be(body.len()));
        hello.extend_from_slice(&body);
        let mut record = vec![0x16u8, 0x03, 0x01];
        record.extend_from_slice(&u16be(hello.len()));
        record.extend_from_slice(&hello);
        record
    }

    #[test]
    fn gateway_script_extracts_sni_from_valid_client_hellos() {
        if !python3_available() {
            eprintln!("python3 not found; skipping gateway script test");
            return;
        }
        let supported_groups = tls_extension(0x000a, &[0x00, 0x02, 0x00, 0x1d]);
        let cases: &[(&[u8], Option<&str>)] = &[
            (
                &client_hello(&sni_extension("example.com")),
                Some("example.com"),
            ),
            (
                &client_hello(
                    &[supported_groups.clone(), sni_extension("WWW.Example.COM.")].concat(),
                ),
                Some("www.example.com"),
            ),
            (
                &client_hello(&sni_extension("a.b-c.example.com")),
                Some("a.b-c.example.com"),
            ),
            (&client_hello(&[]), None),
            (&client_hello(&supported_groups), None),
        ];
        for (payload, expected) in cases {
            let got = run_gateway_script(
                "tls_client_hello_sni",
                &format!(r#"["hex:{}"]"#, hex_bytes(payload)),
            );
            let want = match expected {
                Some(name) => format!("'{name}'"),
                None => "None".to_string(),
            };
            assert_eq!(got, want, "payload {}", hex_bytes(payload));
        }
    }

    #[test]
    fn gateway_script_sni_parser_rejects_malformed_client_hellos() {
        if !python3_available() {
            eprintln!("python3 not found; skipping gateway script test");
            return;
        }
        let mut payloads: Vec<Vec<u8>> = Vec::new();
        let valid = client_hello(&sni_extension("example.com"));
        for cut in 1..valid.len() {
            payloads.push(valid[..cut].to_vec());
        }
        let mut wrong_type = valid.clone();
        wrong_type[0] = 0x17; // application data record, not a handshake
        payloads.push(wrong_type);
        let mut wrong_handshake = valid.clone();
        wrong_handshake[5] = 0x02; // not a ClientHello message
        payloads.push(wrong_handshake);
        payloads.push(b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n".to_vec());
        payloads.push(client_hello(&server_name_with_entry(1, b"ignore")));
        payloads.push(client_hello(&server_name_with_entry(0, b"")));
        payloads.push(client_hello(&server_name_with_entry(0, &[0xc3, 0xa9])));
        for payload in &payloads {
            let got = run_gateway_script(
                "tls_client_hello_sni",
                &format!(r#"["hex:{}"]"#, hex_bytes(payload)),
            );
            assert_eq!(got, "None", "payload {}", hex_bytes(payload));
        }
    }

    #[test]
    fn gateway_script_sni_target_matching_rules() {
        if !python3_available() {
            eprintln!("python3 not found; skipping gateway script test");
            return;
        }
        let cases: &[(&str, Option<&str>, bool)] = &[
            ("example.com", Some("example.com"), true),
            ("example.com", Some("EXAMPLE.COM"), true),
            ("example.com", Some("example.com."), true),
            ("example.com.", Some("Example.COM."), true),
            ("example.com", Some("www.example.com"), false),
            ("example.com", None, false),
            ("example.com", Some(""), false),
            ("example.com", Some("evil.example.com"), false),
        ];
        for (target, sni, expected) in cases {
            let sni_json = match sni {
                Some(name) => format!("{name:?}"),
                None => "null".to_string(),
            };
            let args = format!(r#"[{sni_json}, "{target}"]"#);
            let got = run_gateway_script("sni_matches_target", &args);
            assert_eq!(
                got,
                if *expected { "True" } else { "False" },
                "{target} {sni:?}"
            );
        }
    }

    #[test]
    fn gateway_script_detects_ip_literal_hosts() {
        if !python3_available() {
            eprintln!("python3 not found; skipping gateway script test");
            return;
        }
        for (host, expected) in [
            ("1.1.1.1", true),
            ("8.8.8.8", true),
            ("2606:4700:4700::1111", true),
            ("[::1]", false),
            ("example.com", false),
            ("192.168.1.1", true),
            ("", false),
        ] {
            let got = run_gateway_script("is_ip_literal", &format!(r#"["{host}"]"#));
            assert_eq!(got, if expected { "True" } else { "False" }, "{host}");
        }
    }

    #[test]
    fn gateway_script_ip_literal_sni_policy_rules() {
        if !python3_available() {
            eprintln!("python3 not found; skipping gateway script test");
            return;
        }
        type SniCase<'a> = (&'a str, &'a str, u16, Option<&'a str>, Option<&'a str>);
        let cases: &[SniCase] = &[
            (
                r#"["1.1.1.1", "cloudflare-dns.com"]"#,
                "1.1.1.1",
                443,
                Some("cloudflare-dns.com"),
                None,
            ),
            (
                r#"["1.1.1.1"]"#,
                "1.1.1.1",
                443,
                Some("cloudflare-dns.com"),
                Some("host is not in allowlist"),
            ),
            (
                r#"["1.1.1.1", "cloudflare-dns.com:8443"]"#,
                "1.1.1.1",
                443,
                Some("cloudflare-dns.com"),
                Some("destination port is not allowlisted"),
            ),
            (
                r#"["1.1.1.1", "*.example.com"]"#,
                "1.1.1.1",
                443,
                Some("foo.example.com"),
                None,
            ),
            (r#"["1.1.1.1"]"#, "1.1.1.1", 443, None, None),
            (
                r#"["1.1.1.1", "8.8.8.8"]"#,
                "1.1.1.1",
                443,
                Some("8.8.8.8"),
                Some("TLS SNI IP does not match CONNECT IP"),
            ),
            (r#"["1.1.1.1"]"#, "1.1.1.1", 443, Some("1.1.1.1"), None),
            (
                r#"["1.1.1.1"]"#,
                "1.1.1.1",
                443,
                Some("evil.example.net"),
                Some("host is not in allowlist"),
            ),
            (
                r#"["2606:4700:4700::1111", "cloudflare-dns.com"]"#,
                "2606:4700:4700::1111",
                443,
                Some("cloudflare-dns.com"),
                None,
            ),
        ];
        for (entries, host, port, sni, expected) in cases {
            let policy_arg = format!("{:?}", format!("policy:{entries}"));
            let sni_json = match sni {
                Some(name) => format!("{name:?}"),
                None => "null".to_string(),
            };
            let args = format!("[{policy_arg}, {host:?}, {port}, {sni_json}]");
            let got = run_gateway_script("ip_literal_sni_denial", &args);
            let want = match expected {
                Some(reason) => format!("'{reason}'"),
                None => "None".to_string(),
            };
            assert_eq!(got, want, "{entries} {host} {port} {sni:?}");
        }
    }

    #[test]
    fn gateway_script_dns_refused_reply_is_minimal_and_well_formed() {
        if !python3_available() {
            eprintln!("python3 not found; skipping gateway script test");
            return;
        }
        let got = run_gateway_script("dns_refused_reply", r#"["hex:cafe"]"#);
        assert_eq!(
            got,
            "b'\\xca\\xfe\\x81\\x05\\x00\\x00\\x00\\x00\\x00\\x00\\x00\\x00'"
        );
    }

    #[test]
    fn gateway_script_header_split_keeps_body_bytes_out_of_headers() {
        if !python3_available() {
            eprintln!("python3 not found; skipping gateway script test");
            return;
        }
        let head = b"POST http://example.com/post HTTP/1.1\r\nHost: example.com\r\nContent-Length: 15\r\n\r\n";
        let body = b"X-Injected: yes";
        let mut raw = head.to_vec();
        raw.extend_from_slice(body);
        let got = run_gateway_script(
            "split_header_block",
            &format!(r#"["hex:{}", 65536]"#, hex_bytes(&raw)),
        );
        let want = format!(
            "({}, {}, {})",
            python_bytes_repr(head),
            python_bytes_repr(body),
            head.len()
        );
        assert_eq!(got, want, "body bytes must not be part of the header block");

        // A terminator that only fits when the whole block exceeds the limit
        // must be rejected (431) rather than accepted as oversized headers.
        let small = run_gateway_script(
            "split_header_block",
            &format!(r#"["hex:{}", {}]"#, hex_bytes(&raw), head.len() - 1),
        );
        assert_eq!(small, format!("({}, b'', -1)", python_bytes_repr(head)));

        let incomplete = run_gateway_script(
            "split_header_block",
            &format!(r#"["hex:{}", 65536]"#, hex_bytes(&raw[..20])),
        );
        assert_eq!(
            incomplete,
            format!("({}, b'', -1)", python_bytes_repr(&raw[..20]))
        );
    }

    #[test]
    fn gateway_script_is_valid_python() {
        if !python3_available() {
            eprintln!("python3 not found; skipping gateway script test");
            return;
        }
        let temp = tempfile::tempdir().expect("create temp dir");
        let script = temp.path().join("gateway.py");
        std::fs::write(&script, GATEWAY_SCRIPT).expect("write gateway script");
        let output = Command::new("python3")
            .arg("-m")
            .arg("py_compile")
            .arg(&script)
            .output()
            .expect("run py_compile");
        assert!(
            output.status.success(),
            "py_compile failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
}
