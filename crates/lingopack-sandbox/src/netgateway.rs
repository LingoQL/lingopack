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
//!
//! Operator configuration (environment variables, all optional):
//! - `LINGOPACK_EGRESS_STRICT=1`: strict egress mode. TLS CONNECT tunnels to an
//!   allowlisted IP-literal target must present an SNI that is itself
//!   allowlisted. The default is https://IP compatible: a missing SNI on an
//!   IP-literal CONNECT is accepted (a present SNI is always validated).
//! - `LINGOPACK_EGRESS_DNS_SINKHOLE=1`: opt-in DNS sinkhole on the gateway
//!   (binds UDP/TCP 53 and answers REFUSED). Kept opt-in because binding a
//!   privileged port needs NET_BIND_SERVICE, which rootless/unprivileged
//!   Docker daemons may refuse; a bind failure currently fails gateway
//!   startup, so enabling it by default could break normal builds. Without it
//!   external DNS is blocked by Docker's --internal embedded resolver.
//! - `LINGOPACK_EGRESS_ALLOW_PLAIN_TUNNELS=1`: allow non-TLS CONNECT tunnels.
//! - `LINGOPACK_EGRESS_MAX_CONNECTIONS`, `LINGOPACK_EGRESS_HEADER_TIMEOUT_SECS`,
//!   `LINGOPACK_EGRESS_IDLE_TIMEOUT_SECS`, `LINGOPACK_EGRESS_MAX_BYTES`,
//!   `LINGOPACK_EGRESS_MAX_AUDIT_BYTES`: gateway DoS / audit bounds.
//! - `LINGOPACK_EGRESS_AUDIT_FAIL_CLOSED=1`: deny requests when the audit
//!   file cannot be written. Without it the audit is best-effort JSONL.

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
/// Gateway stdout log cap: audit JSONL is echoed to stdout and also written to
/// the bounded host audit file, so the Docker log must not be a second
/// unbounded copy.
const GATEWAY_LOG_MAX_SIZE: &str = "4m";

const GATEWAY_SCRIPT: &str = r#"#!/usr/bin/env python3
import argparse, asyncio, datetime, ipaddress, json, os, socket, sys, time
try:
    import fcntl
except ImportError:  # Windows
    fcntl = None
try:
    import msvcrt
except ImportError:
    msvcrt = None

MAX_HEADER = 65536
CONNECTION_TIMEOUT = 15
# Hard wall-clock deadline for the whole request header block (not per read),
# so a slowloris client trickling one byte per read cannot hold a slot forever.
HEADER_TOTAL_TIMEOUT = 10
# Per-CONNECT-tunnel byte budget when the operator does not configure one.
# Generous enough for normal package downloads; an explicit --max-bytes 0
# (LINGOPACK_EGRESS_MAX_BYTES=0) disables the cap. The budget is shared by
# both relay directions so one tunnel cannot move more than this many bytes.
DEFAULT_MAX_BYTES = 4 * 1024 * 1024 * 1024
# Idle timeout for an established tunnel after the request header deadline
# has been met. Reset on every relayed chunk, so slow-but-steady downloads
# keep working while a silent/stalled tunnel is closed and its slot freed.
EGRESS_IDLE_TIMEOUT = 120.0
# Concurrent client connections accepted by the proxy. Excess connections get
# an immediate clean 503 and are closed instead of growing tasks/file handles.
MAX_CONNECTIONS = 64
# Bounded audit trail: rotate once at the cap and clip oversized fields.
AUDIT_MAX_BYTES = 16 * 1024 * 1024
AUDIT_FIELD_MAX = 512
# DNS sinkhole safeguards: concurrent TCP handlers and token-bucket reply rates.
DNS_TCP_MAX_CONNECTIONS = 64
DNS_UDP_RATE = 2000.0
DNS_UDP_BURST = 4000.0
DNS_TCP_RATE = 200.0
DNS_TCP_BURST = 400.0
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
    if not target or any(c.isspace() or c in '/@?#\\' for c in target):
        raise ValueError('invalid authority')
    if target.startswith('['):
        end = target.find(']')
        if end < 0:
            raise ValueError('invalid IPv6 authority')
        host = target[1:end]
        rest = target[end + 1:]
        if rest and not rest.startswith(':'):
            raise ValueError('invalid IPv6 authority')
        port = int(rest[1:]) if rest.startswith(':') else default_port
        if not 0 < port <= 65535:
            raise ValueError('invalid port')
        return host, port
    if ':' in target:
        host, raw_port = target.rsplit(':', 1)
        port = int(raw_port)
    else:
        host, port = target, default_port
    if not host or ':' in host or '[' in host or ']' in host:
        raise ValueError('invalid authority')
    if not 0 < port <= 65535:
        raise ValueError('invalid port')
    return host, port

def validate_authority_error(target, default_port=443):
    """Test helper: None when the CONNECT authority is accepted, else reason."""
    try:
        parse_authority(target, default_port)
    except ValueError as exc:
        return str(exc)
    return None

def canonical_authority(host, port):
    """Host header value for a validated request target (RFC 7230 5.4)."""
    authority = '[' + host + ']' if ':' in host else host
    if port != 80:
        authority += ':%d' % port
    return authority

_TCHAR = frozenset("!#$%&'*+-.^_`|~0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ")

def _is_http_token(text):
    return bool(text) and all(c in _TCHAR for c in text)

def parse_request_head(head):
    """Strictly parse an HTTP/1.x request head, raising ValueError on ambiguity.

    Rejects whitespace before a header colon, obsolete line folding, bare
    CR/LF/NUL, duplicate Host/Content-Length headers, unsupported or duplicate
    Transfer-Encoding, and Content-Length plus Transfer-Encoding framing
    ambiguity. A single Host header that disagrees with an absolute-form
    request target is tolerated because the proxy never forwards it: it emits
    a canonical Host derived from the validated target (RFC 7230 5.4).
    """
    if not head.endswith(b'\r\n\r\n') or b'\x00' in head:
        raise ValueError('incomplete or NUL-containing request head')
    without_crlf = head[:-4].replace(b'\r\n', b'')
    if b'\r' in without_crlf or b'\n' in without_crlf:
        raise ValueError('bare CR/LF in request head')
    lines = head[:-4].split(b'\r\n')
    try:
        request_line = lines[0].decode('latin1')
    except Exception:
        raise ValueError('malformed request line')
    parts = request_line.split(' ')
    if len(parts) != 3:
        raise ValueError('malformed request line')
    method, target, version = parts
    if not _is_http_token(method) or not target or version not in ('HTTP/1.1', 'HTTP/1.0'):
        raise ValueError('malformed request line')
    if any(ord(c) <= 0x20 or ord(c) == 0x7f for c in target):
        raise ValueError('invalid request target')
    headers = []
    host_count = 0
    content_lengths = []
    transfer_encodings = []
    for line in lines[1:]:
        if not line:
            raise ValueError('empty header line')
        if line[:1] in (b' ', b'\t'):
            raise ValueError('obsolete header line folding')
        if b':' not in line:
            raise ValueError('malformed header line')
        raw_name, raw_value = line.split(b':', 1)
        try:
            name = raw_name.decode('ascii')
        except UnicodeDecodeError:
            raise ValueError('invalid header name')
        if not _is_http_token(name):
            raise ValueError('invalid header name (whitespace before colon or bad token)')
        if any(byte < 0x20 and byte != 0x09 for byte in raw_value) or 0x7f in raw_value:
            raise ValueError('invalid header value')
        lower = name.lower()
        if lower == 'host':
            host_count += 1
            if host_count > 1:
                raise ValueError('duplicate Host header')
        elif lower == 'content-length':
            content_lengths.append(raw_value.strip())
        elif lower == 'transfer-encoding':
            transfer_encodings.append(raw_value.strip().lower())
        headers.append((lower, line))
    if len(content_lengths) > 1:
        raise ValueError('duplicate Content-Length header')
    if content_lengths and (not content_lengths[0].isdigit() or len(content_lengths[0]) > 19):
        raise ValueError('invalid Content-Length header')
    if len(transfer_encodings) > 1:
        raise ValueError('duplicate Transfer-Encoding header')
    if transfer_encodings and transfer_encodings[0] != b'chunked':
        raise ValueError('unsupported Transfer-Encoding')
    if content_lengths and transfer_encodings:
        raise ValueError('ambiguous Content-Length and Transfer-Encoding')
    return {'method': method, 'target': target, 'version': version, 'headers': headers}

def validate_request_head_error(head):
    """Test helper: None when the request head is accepted, else the reason."""
    try:
        parse_request_head(head)
    except ValueError as exc:
        return str(exc)
    return None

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

async def read_headers_bounded(reader, limit, total_timeout=HEADER_TOTAL_TIMEOUT):
    """Read one request head with a single total deadline for all reads.

    The old per-read timeout let a slowloris client occupy a connection until
    the per-build gateway was torn down. Returns (head, header_end, leftover)
    where header_end is -2 on total-deadline expiry, -1 on EOF/truncation or
    an over-limit header block, and the header length on success.
    """
    data = bytearray()
    deadline = time.monotonic() + total_timeout
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return bytes(data), -2, b''
        try:
            chunk = await asyncio.wait_for(reader.read(4096), timeout=remaining)
        except asyncio.TimeoutError:
            return bytes(data), -2, b''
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

def parse_server_name_hosts(ext_data):
    """Parse a server_name extension into (host_name list, malformed flag).

    host_name entries are normalized (ASCII lower-case, trailing dot removed).
    Any truncation, non-ASCII name, or trailing garbage sets malformed.
    """
    if len(ext_data) < 2:
        return [], True
    claimed = 2 + int.from_bytes(ext_data[:2], 'big')
    if claimed > len(ext_data):
        return [], True
    cursor = 2
    hosts = []
    malformed = False
    while cursor + 3 <= claimed:
        name_type = ext_data[cursor]
        name_len = int.from_bytes(ext_data[cursor + 1:cursor + 3], 'big')
        if cursor + 3 + name_len > claimed:
            malformed = True
            break
        name = ext_data[cursor + 3:cursor + 3 + name_len]
        if name_type == 0:
            if not name:
                malformed = True
            else:
                try:
                    text = name.decode('ascii')
                except UnicodeDecodeError:
                    malformed = True
                else:
                    if text:
                        hosts.append(text.lower().rstrip('.'))
                    else:
                        malformed = True
        cursor += 3 + name_len
    if cursor != claimed:
        malformed = True
    return hosts, malformed

def parse_server_name_list(ext_data):
    """Return the first host_name from a TLS server_name extension payload."""
    hosts, _malformed = parse_server_name_hosts(ext_data)
    return hosts[0] if hosts else None

def tls_client_hello_sni_checked(data):
    """Extract SNI and flag ambiguity in the first TLS ClientHello record.

    Returns (sni, ambiguous). ambiguous is True when the ClientHello carries
    more than one server_name extension, more than one host_name entry (even
    duplicates of the same name), a malformed server_name list, or trailing
    bytes after the extension block. Callers must fail closed on ambiguity
    instead of treating it as a missing SNI, which IP-literal CONNECT targets
    accept for compatibility.
    """
    if len(data) < 5 or data[0] != 0x16:
        return None, False
    record_len = int.from_bytes(data[3:5], 'big')
    hello = data[5:5 + record_len]
    if len(hello) < 4 or hello[0] != 0x01:
        return None, False
    handshake_len = int.from_bytes(hello[1:4], 'big')
    body = hello[4:4 + handshake_len]
    if len(body) < 38:  # legacy_version(2) + random(32) + session(1) + suites(2) + compression(1)
        return None, False
    pos = 34
    sid_len = body[pos]
    pos += 1 + sid_len
    if pos + 2 > len(body):
        return None, False
    suites_len = int.from_bytes(body[pos:pos + 2], 'big')
    pos += 2 + suites_len
    if pos + 1 > len(body):
        return None, False
    comp_len = body[pos]
    pos += 1 + comp_len
    if pos + 2 > len(body):
        return None, False
    ext_len = int.from_bytes(body[pos:pos + 2], 'big')
    pos += 2
    end = min(pos + ext_len, len(body))
    ambiguous = pos + ext_len > len(body)  # truncated extension block
    sni = None
    server_name_extensions = 0
    while pos + 4 <= end:
        ext_type = int.from_bytes(body[pos:pos + 2], 'big')
        ext_size = int.from_bytes(body[pos + 2:pos + 4], 'big')
        if pos + 4 + ext_size > end:
            ambiguous = True
            break
        ext_data = body[pos + 4:pos + 4 + ext_size]
        if ext_type == 0:
            server_name_extensions += 1
            if server_name_extensions > 1:
                ambiguous = True
            hosts, malformed = parse_server_name_hosts(ext_data)
            if malformed:
                ambiguous = True
            if len(hosts) > 1:
                ambiguous = True
            for host in hosts:
                if sni is None:
                    sni = host
                elif host != sni:
                    ambiguous = True
        pos += 4 + ext_size
    if pos != end:
        ambiguous = True
    return sni, ambiguous

def tls_client_hello_sni(data):
    """Extract the SNI host name from the first TLS ClientHello record.

    Returns the normalized SNI (lowercased, trailing dot stripped) or None
    when the data does not start with a TLS handshake record, is not a
    ClientHello, or carries no parseable host_name server_name entry.
    Malformed lengths never raise; they yield None (fail closed upstream).
    Duplicate or malformed SNI lists are reported by tls_client_hello_sni_checked.
    """
    sni, _ambiguous = tls_client_hello_sni_checked(data)
    return sni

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

def ip_literal_missing_sni_denial(strict_egress):
    """Reason to deny a missing SNI on an IP-literal CONNECT target.

    Default (non-strict) mode returns None so normal https://IP clients that
    omit SNI keep working. LINGOPACK_EGRESS_STRICT=1 enables strict mode: a
    TLS CONNECT to an allowlisted IP literal must present a server_name,
    which is then validated by ip_literal_sni_denial above.
    """
    if strict_egress:
        return 'TLS SNI is required for IP-literal CONNECT targets in strict egress mode'
    return None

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
DNS_TCP_ACTIVE = 0

class TokenBucket:
    """Monotonic-clock token bucket used to cap sinkhole reply work."""
    def __init__(self, rate, burst):
        self.rate = float(rate)
        self.burst = float(burst)
        self.tokens = float(burst)
        self.updated = time.monotonic()
    def allow(self, cost=1.0):
        now = time.monotonic()
        elapsed = max(0.0, now - self.updated)
        self.updated = now
        self.tokens = min(self.burst, self.tokens + elapsed * self.rate)
        if self.tokens >= cost:
            self.tokens -= cost
            return True
        return False

SINKHOLE_UDP_BUCKET = TokenBucket(DNS_UDP_RATE, DNS_UDP_BURST)
SINKHOLE_TCP_BUCKET = TokenBucket(DNS_TCP_RATE, DNS_TCP_BURST)

def token_bucket_probe(rate, burst, count):
    """Test helper: how many immediate calls a fresh bucket allows."""
    bucket = TokenBucket(rate, burst)
    return sum(1 for _ in range(count) if bucket.allow())

def gateway_limits():
    """Test helper: expose the bounded-limit defaults to the Rust suite."""
    return {
        'max_header': MAX_HEADER,
        'header_total_timeout': HEADER_TOTAL_TIMEOUT,
        'max_connections': MAX_CONNECTIONS,
        'audit_max_bytes': AUDIT_MAX_BYTES,
        'audit_field_max': AUDIT_FIELD_MAX,
        'dns_tcp_max_connections': DNS_TCP_MAX_CONNECTIONS,
        'dns_udp_rate': DNS_UDP_RATE,
        'dns_tcp_rate': DNS_TCP_RATE,
        'default_max_bytes': DEFAULT_MAX_BYTES,
        'idle_timeout': EGRESS_IDLE_TIMEOUT,
    }

def audit_concurrency_writer(audit_path, worker, count, audit_max_bytes=8192):
    """Test helper: write audit records through the locked rotation path."""
    proxy = Proxy(Policy([]), audit_path, audit_max_bytes=audit_max_bytes)
    for i in range(int(count)):
        proxy.audit({'action': 'deny', 'host': 'rotation-probe-%s-%s' % (worker, i),
                     'port': 443, 'reason': 'concurrent rotation probe'})
    return int(count)

async def relay_probe(max_bytes, idle_timeout):
    """Test helper: exercise relay() against a local socketpair (no network)."""
    holder = {}
    connected = asyncio.Event()
    async def handler(reader, writer):
        holder['reader'] = reader
        holder['writer'] = writer
        connected.set()
        try:
            await writer.wait_closed()
        except Exception:
            pass
    server = await asyncio.start_server(handler, '127.0.0.1', 0)
    port = server.sockets[0].getsockname()[1]
    client_reader, client_writer = await asyncio.open_connection('127.0.0.1', port)
    await asyncio.wait_for(connected.wait(), timeout=3)
    remote_sock, peer_sock = socket.socketpair()
    proxy = Proxy(Policy([]), '', max_bytes=max_bytes, idle_timeout=idle_timeout)
    peer_sock.sendall(b'0123456789')
    started = time.monotonic()
    task = asyncio.create_task(proxy.relay(
        holder['reader'], holder['writer'], remote_sock, max_bytes, b'', idle_timeout))
    received = bytearray()
    eof = False
    try:
        while True:
            chunk = await asyncio.wait_for(client_reader.read(4096), timeout=6)
            if not chunk:
                eof = True
                break
            received.extend(chunk)
    except Exception:
        pass
    elapsed = time.monotonic() - started
    try:
        await asyncio.wait_for(task, timeout=3)
    except Exception:
        pass
    for obj in (client_writer, peer_sock):
        try: obj.close()
        except Exception: pass
    try:
        server.close()
        await server.wait_closed()
    except Exception:
        pass
    return {'received': received.decode('latin1'), 'eof': eof,
            'elapsed': round(elapsed, 2), 'bytes': len(received)}

def relay_probe_sync(max_bytes, idle_timeout):
    return asyncio.run(relay_probe(max_bytes, idle_timeout))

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
            # Rate-limit replies so a query flood cannot drive unbounded
            # gateway CPU/socket work; excess datagrams are dropped silently.
            if (self.transport is not None and len(data) >= 2
                    and SINKHOLE_UDP_BUCKET.allow()):
                self.transport.sendto(dns_refused_reply(data), addr)
        except Exception:
            pass

async def dns_tcp_handle(reader, writer):
    global DNS_TCP_ACTIVE
    sinkhole_bump('tcp')
    try:
        # Bound concurrent TCP handlers and their accept rate: each handler
        # waits up to 5s for a 4-byte length prefix, so unlimited handlers or
        # slowloris connections could exhaust gateway fds/tasks.
        if DNS_TCP_ACTIVE >= DNS_TCP_MAX_CONNECTIONS or not SINKHOLE_TCP_BUCKET.allow():
            return
        DNS_TCP_ACTIVE += 1
        try:
            head = await asyncio.wait_for(reader.read(4), timeout=5)
            transaction_id = head[2:4] if len(head) >= 4 else b'\x00\x00'
            reply = dns_refused_reply(transaction_id)
            writer.write(len(reply).to_bytes(2, 'big') + reply)
            await writer.drain()
        finally:
            DNS_TCP_ACTIVE -= 1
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
    def __init__(self, policy, audit_path, max_bytes=DEFAULT_MAX_BYTES,
                 audit_fail_closed=False,
                 allow_plain_tunnels=False, max_connections=MAX_CONNECTIONS,
                 header_timeout=HEADER_TOTAL_TIMEOUT,
                 audit_max_bytes=AUDIT_MAX_BYTES,
                 idle_timeout=EGRESS_IDLE_TIMEOUT,
                 strict_egress=False):
        self.policy = policy
        self.audit_path = audit_path
        self.max_bytes = max(0, int(max_bytes))
        self.idle_timeout = max(0.0, float(idle_timeout))
        self.strict_egress = bool(strict_egress)
        self.audit_fail_closed = audit_fail_closed
        self.allow_plain_tunnels = allow_plain_tunnels
        self.audit_failed = False
        self.audit_warned = False
        self.max_connections = max(1, int(max_connections))
        self.header_timeout = max(0.1, float(header_timeout))
        self.audit_max_bytes = max(256, int(audit_max_bytes))
        self.active_connections = 0
        self.audit_size = 0
        if audit_path:
            try:
                self.audit_size = os.path.getsize(audit_path)
            except OSError:
                self.audit_size = 0

    @staticmethod
    def _clip_audit_value(value):
        if isinstance(value, str) and len(value) > AUDIT_FIELD_MAX:
            return value[:AUDIT_FIELD_MAX] + '...'
        return value

    def audit(self, record):
        record = {key: self._clip_audit_value(value) for key, value in record.items()}
        record['timestamp'] = datetime.datetime.now(datetime.timezone.utc).isoformat()
        line = json.dumps(record, sort_keys=True) + '\n'
        encoded = line.encode('utf-8')
        if self.audit_path:
            try:
                # Multiple gateways in different containers can share the
                # bind-mounted audit directory. Serialise check+rotate+append
                # with an advisory flock on a sibling lock file, and re-stat
                # the live file while holding the lock: without this a second
                # gateway could overwrite/rotate based on a stale size and
                # drop lines from the other gateway's rotation window.
                lock_path = os.path.join(os.path.dirname(self.audit_path),
                                         '.egress-audit.lock')
                with open(lock_path, 'a+', encoding='utf-8') as lock_file:
                    if fcntl is not None:
                        fcntl.flock(lock_file.fileno(), fcntl.LOCK_EX)
                    elif msvcrt is not None:
                        lock_file.seek(0, os.SEEK_END)
                        if lock_file.tell() == 0:
                            lock_file.write(' ')
                            lock_file.flush()
                        lock_file.seek(0)
                        while True:
                            try:
                                msvcrt.locking(lock_file.fileno(), msvcrt.LK_NBLCK, 1)
                                break
                            except OSError:
                                time.sleep(0.005)
                    try:
                        try:
                            current = os.path.getsize(self.audit_path)
                        except OSError:
                            current = 0
                        if (self.audit_max_bytes
                                and current + len(encoded) > self.audit_max_bytes):
                            # One previous generation is kept: bounded at
                            # roughly 2 * cap. Rotation is only performed while
                            # the exclusive lock is held, so no append can be
                            # lost or split across the rename.
                            if os.path.exists(self.audit_path):
                                os.replace(self.audit_path, self.audit_path + '.1')
                            current = 0
                        with open(self.audit_path, 'a', encoding='utf-8') as f:
                            f.write(line)
                            f.flush()
                        self.audit_size = current + len(encoded)
                    finally:
                        if fcntl is not None:
                            fcntl.flock(lock_file.fileno(), fcntl.LOCK_UN)
                        elif msvcrt is not None:
                            lock_file.seek(0)
                            msvcrt.locking(lock_file.fileno(), msvcrt.LK_UNLCK, 1)
            except OSError as exc:
                if self.audit_fail_closed:
                    self.audit_failed = True
                if not self.audit_warned:
                    self.audit_warned = True
                    try:
                        print('egress audit write failed: %s' % exc,
                              file=sys.stderr, flush=True)
                    except Exception:
                        pass
        print(line, end='', flush=True)

    async def handle(self, reader, writer):
        # Hard cap on concurrent handlers: reject excess clients immediately
        # with a clean 503 rather than growing tasks/fds without limit.
        if self.active_connections >= self.max_connections:
            self.audit({'action':'deny','host':'','port':0,
                         'reason':'connection cap reached'})
            try:
                writer.write(b'HTTP/1.1 503 Service Unavailable\r\n'
                             b'Connection: close\r\nRetry-After: 1\r\n'
                             b'Content-Length: 0\r\n\r\n')
                await writer.drain()
            except Exception:
                pass
            finally:
                try: writer.close()
                except Exception: pass
            return
        self.active_connections += 1
        try:
            await self.handle_request(reader, writer)
        except Exception:
            pass
        finally:
            self.active_connections -= 1
            try: writer.close()
            except Exception: pass

    async def handle_request(self, reader, writer):
        host = ''
        port = 0
        remote = None
        if self.audit_fail_closed and self.audit_failed:
            writer.write(b'HTTP/1.1 503 Service Unavailable\r\nConnection: close\r\n\r\n')
            await writer.drain()
            writer.close()
            return
        try:
            head, header_end, leftover = await read_headers_bounded(
                reader, MAX_HEADER, self.header_timeout)
        except Exception:
            writer.close()
            return
        if header_end == -2:
            self.audit({'action':'deny','host':'','port':0,
                         'reason':'request header deadline exceeded (incomplete header)'})
            try:
                writer.write(b'HTTP/1.1 408 Request Timeout\r\nConnection: close\r\n\r\n')
                await writer.drain()
            except Exception:
                pass
            try: writer.close()
            except Exception: pass
            return
        if header_end < 0:
            self.audit({'action':'deny','host':'','port':0,
                         'reason':'request header block missing, truncated, or over %d bytes' % MAX_HEADER})
            try:
                writer.write(b'HTTP/1.1 431 Request Header Fields Too Large\r\nConnection: close\r\n\r\n')
                await writer.drain()
            except Exception:
                pass
            try: writer.close()
            except Exception: pass
            return
        try:
            parsed_head = parse_request_head(head)
        except ValueError as exc:
            self.audit({'action':'deny','host':'','port':0,'reason':'malformed request: %s' % exc})
            try:
                writer.write(b'HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n')
                await writer.drain()
            except Exception:
                pass
            try: writer.close()
            except Exception: pass
            return
        method = parsed_head['method']
        target = parsed_head['target']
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
                    await self.relay(reader, writer, remote, self.max_bytes,
                                     prefix=prefix, idle_timeout=self.idle_timeout)
                    return
                sni, sni_ambiguous = tls_client_hello_sni_checked(prefix)
                if sni_ambiguous:
                    # Duplicate/conflicting SNI server_name entries (or a
                    # malformed list) are rejected for every target type.
                    # Treating them as "missing SNI" would let an IP-literal
                    # CONNECT select an arbitrary virtual host on the origin.
                    await self.reject_tunnel(
                        writer, remote,
                        {'action':'deny','host':host,'port':port,
                         'reason':'ambiguous TLS SNI (duplicate or malformed server_name)',
                         'sni':sni})
                    return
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
                        missing_denial = ip_literal_missing_sni_denial(self.strict_egress)
                        if missing_denial is not None:
                            deny = dict(record)
                            deny.update({'action':'deny',
                                         'reason':missing_denial,
                                         'strict_egress':True})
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
                await self.relay(reader, writer, remote, self.max_bytes,
                                 prefix=prefix, idle_timeout=self.idle_timeout)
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
            for lower, line in parsed_head['headers']:
                if lower in ('proxy-connection', 'proxy-authorization', 'connection', 'host'):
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
            await self.relay(reader, writer, remote, self.max_bytes,
                             prefix=leftover, idle_timeout=self.idle_timeout)
        except Exception as exc:
            self.audit({'action':'deny','host':host,'port':port,'reason':str(exc)})
            if remote is not None:
                try: remote.close()
                except Exception: pass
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
    async def relay(self, reader, writer, remote, max_bytes=DEFAULT_MAX_BYTES,
                    prefix=b'', idle_timeout=EGRESS_IDLE_TIMEOUT):
        """Relay a tunnel with a shared byte budget and activity-reset idle deadline.

        The byte budget is aggregate across both directions (a connection may
        move at most max_bytes total). The idle deadline is reset whenever any
        chunk moves in either direction, so slow-but-steady uploads/downloads
        are not cut off; a tunnel that stays silent for idle_timeout is closed.
        """
        loop = asyncio.get_running_loop()
        last_activity = loop.time()
        used = 0
        idle = max(0.0, float(idle_timeout))

        async def with_idle(awaitable):
            nonlocal last_activity
            if not idle:
                return await awaitable
            remaining = max(0.05, idle - (loop.time() - last_activity))
            return await asyncio.wait_for(awaitable, timeout=remaining)

        def mark_activity():
            nonlocal last_activity
            last_activity = loop.time()

        async def from_socket(remote_sock):
            nonlocal used
            try:
                while True:
                    data = await with_idle(asyncio.to_thread(remote_sock.recv, 65536))
                    if not data: break
                    if max_bytes:
                        room = max_bytes - used
                        if room <= 0: break
                        if len(data) > room:
                            data = data[:room]
                    used += len(data)
                    mark_activity()
                    writer.write(data)
                    await with_idle(writer.drain())
                    if max_bytes and used >= max_bytes: break
            except Exception:
                pass
        async def to_socket(remote_sock):
            nonlocal used
            pending = prefix
            try:
                while True:
                    if pending:
                        data = pending
                        pending = b''
                    else:
                        data = await with_idle(reader.read(65536))
                        if not data: break
                    if max_bytes:
                        room = max_bytes - used
                        if room <= 0: break
                        if len(data) > room:
                            data = data[:room]
                    used += len(data)
                    mark_activity()
                    await with_idle(asyncio.to_thread(remote_sock.sendall, data))
                    if max_bytes and used >= max_bytes: break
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
    parser.add_argument('--max-bytes', type=int, default=DEFAULT_MAX_BYTES,
                        help='per-tunnel relay byte budget (0 disables)')
    parser.add_argument('--idle-timeout', type=float, default=EGRESS_IDLE_TIMEOUT,
                        help='seconds a silent established tunnel may stay open')
    parser.add_argument('--audit-fail-closed', action='store_true')
    parser.add_argument('--dns-sinkhole', action='store_true',
                        help='answer every DNS query on UDP/TCP port 53 with REFUSED')
    parser.add_argument('--allow-plain-tunnels', action='store_true',
                        help='allow non-TLS CONNECT tunnels (denied by default)')
    parser.add_argument('--strict-egress', action='store_true',
                        help='require TLS SNI on IP-literal CONNECT targets (default: allow missing SNI)')
    parser.add_argument('--max-connections', type=int, default=MAX_CONNECTIONS,
                        help='maximum concurrent proxy connections (default 64)')
    parser.add_argument('--header-timeout', type=float, default=HEADER_TOTAL_TIMEOUT,
                        help='total seconds allowed for one request header block')
    parser.add_argument('--audit-max-bytes', type=int, default=AUDIT_MAX_BYTES,
                        help='rotate the audit JSONL at this size (one backup kept)')
    args = parser.parse_args()
    if args.dns_sinkhole:
        try:
            await start_dns_sinkhole()
        except OSError as exc:
            print('dns sinkhole startup failed: %s' % exc, file=sys.stderr, flush=True)
            raise SystemExit(1)
    policy = Policy(args.allow)
    proxy = Proxy(policy, args.audit, args.max_bytes, args.audit_fail_closed,
                  args.allow_plain_tunnels, args.max_connections,
                  args.header_timeout, args.audit_max_bytes,
                  idle_timeout=args.idle_timeout,
                  strict_egress=args.strict_egress)
    server = await asyncio.start_server(proxy.handle, '0.0.0.0', args.port,
                                        backlog=max(16, args.max_connections * 2))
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
        // Bounded, kill-on-timeout cleanup: a wedged Docker daemon must never
        // block cancellation/timeout cleanup forever.
        let timeout = crate::docker::docker_cleanup_timeout();
        let _ =
            crate::docker::run_docker_bounded(&self.docker, &["rm", "-f", &self.gateway], timeout);
        let _ = crate::docker::run_docker_bounded(
            &self.docker,
            &["network", "rm", &self.network],
            timeout,
        );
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
    // Opt-in strict egress: TLS CONNECT tunnels to IP-literal targets must
    // present an allowlisted SNI. Default stays https://IP compatible (missing
    // SNI on an IP literal is accepted).
    let strict_egress = env_flag("LINGOPACK_EGRESS_STRICT");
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
        "--label".into(),
        "lingopack.managed=true".into(),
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
        "--restart".into(),
        "no".into(),
        "--name".into(),
        gateway.clone(),
        "--label".into(),
        "lingopack.managed=true".into(),
        "--label".into(),
        "lingopack.kind=gateway".into(),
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
        "/tmp:rw,nosuid,nodev,noexec,size=16m,nr_inodes=4096,mode=1777".into(),
        "--pids-limit".into(),
        "256".into(),
        "--memory".into(),
        "512m".into(),
        "--memory-swap".into(),
        "512m".into(),
        "--cpus".into(),
        "1".into(),
        "--ulimit".into(),
        "nofile=512:512".into(),
        "--ulimit".into(),
        "core=0:0".into(),
        "--log-driver".into(),
        "json-file".into(),
        "--log-opt".into(),
        format!("max-size={GATEWAY_LOG_MAX_SIZE}"),
        "--log-opt".into(),
        "max-file=1".into(),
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
    if strict_egress {
        run_args.push("--strict-egress".into());
    }
    if let Some(value) = std::env::var("LINGOPACK_EGRESS_MAX_CONNECTIONS")
        .ok()
        .and_then(|value| value.trim().parse::<u32>().ok())
    {
        run_args.push("--max-connections".into());
        run_args.push(value.clamp(1, 4096).to_string());
    }
    if let Some(value) = std::env::var("LINGOPACK_EGRESS_HEADER_TIMEOUT_SECS")
        .ok()
        .and_then(|value| value.trim().parse::<f64>().ok())
        .filter(|value| value.is_finite())
    {
        run_args.push("--header-timeout".into());
        run_args.push(format!("{:.1}", value.clamp(0.5, 120.0)));
    }
    if let Some(value) = std::env::var("LINGOPACK_EGRESS_IDLE_TIMEOUT_SECS")
        .ok()
        .and_then(|value| value.trim().parse::<f64>().ok())
        .filter(|value| value.is_finite())
    {
        // 0 disables the idle watchdog; otherwise 0.2s..1h keeps tests fast
        // and production tunnels bounded.
        let clamped = if value <= 0.0 {
            0.0
        } else {
            value.clamp(0.2, 3600.0)
        };
        run_args.push("--idle-timeout".into());
        run_args.push(format!("{clamped:.2}"));
    }
    if let Some(value) = std::env::var("LINGOPACK_EGRESS_MAX_AUDIT_BYTES")
        .ok()
        .and_then(|value| value.trim().parse::<u64>().ok())
    {
        run_args.push("--audit-max-bytes".into());
        run_args.push(value.clamp(4096, 1_073_741_824).to_string());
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
            "python driver failed for {func} {args_json}: {}",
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
    fn gateway_script_ip_literal_missing_sni_strict_mode() {
        if !python3_available() {
            eprintln!("python3 not found; skipping gateway script test");
            return;
        }
        // Default compatibility mode: missing SNI on an IP literal is allowed.
        assert_eq!(
            run_gateway_script("ip_literal_missing_sni_denial", "[false]"),
            "None"
        );
        // Strict egress mode: missing SNI on an IP literal is denied with an
        // auditable reason, while an allowlisted SNI still reaches the
        // existing ip_literal_sni_denial validation (None = accepted).
        let strict = run_gateway_script("ip_literal_missing_sni_denial", "[true]");
        assert!(
            strict.contains("strict egress mode"),
            "unexpected strict missing-SNI reason: {strict}"
        );
        assert_eq!(
            run_gateway_script(
                "ip_literal_sni_denial",
                r#"["policy:[\"1.1.1.1\", \"cloudflare-dns.com\"]", "1.1.1.1", 443, "cloudflare-dns.com"]"#
            ),
            "None"
        );
        // The Rust launcher must expose the opt-in env switch and pass the flag.
        assert!(GATEWAY_SCRIPT.contains("--strict-egress"));
        assert!(GATEWAY_SCRIPT.contains("self.strict_egress"));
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

    // ------------------------------------------------------------------
    // DoS / parser-hardening tests added by the bounded-gateway audit.
    // ------------------------------------------------------------------

    fn sni_extensions(entries: &[&str]) -> Vec<u8> {
        let mut list = Vec::new();
        for name in entries {
            let mut entry = vec![0u8];
            entry.extend_from_slice(&u16be(name.len()));
            entry.extend_from_slice(name.as_bytes());
            list.extend_from_slice(&entry);
        }
        let mut payload = Vec::new();
        payload.extend_from_slice(&u16be(list.len()));
        payload.extend_from_slice(&list);
        tls_extension(0, &payload)
    }

    #[test]
    fn gateway_script_rejects_ambiguous_request_header_syntax() {
        if !python3_available() {
            eprintln!("python3 not found; skipping gateway script test");
            return;
        }
        let bad: &[(&str, &str)] = &[
            (
                "whitespace_before_colon",
                "GET http://example.com/ HTTP/1.1\r\nHost : example.com\r\n\r\n",
            ),
            (
                "tab_before_colon",
                "GET http://example.com/ HTTP/1.1\r\nHost\t: example.com\r\n\r\n",
            ),
            (
                "obs_fold",
                "GET http://example.com/ HTTP/1.1\r\nX-A: b\r\n c\r\n\r\n",
            ),
            (
                "duplicate_host",
                "GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\nHost: evil.example.net\r\n\r\n",
            ),
            (
                "duplicate_content_length",
                "POST http://example.com/ HTTP/1.1\r\nHost: example.com\r\nContent-Length: 3\r\nContent-Length: 3\r\n\r\n",
            ),
            (
                "content_length_and_transfer_encoding",
                "POST http://example.com/ HTTP/1.1\r\nHost: example.com\r\nContent-Length: 3\r\nTransfer-Encoding: chunked\r\n\r\n",
            ),
            (
                "unsupported_transfer_encoding",
                "POST http://example.com/ HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: gzip\r\n\r\n",
            ),
            (
                "double_space_request_line",
                "GET  http://example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\n",
            ),
            (
                "request_target_with_space",
                "GET http://example.com/a b HTTP/1.1\r\nHost: example.com\r\n\r\n",
            ),
            (
                "bare_lf_line_endings",
                "GET http://example.com/ HTTP/1.1\nHost: example.com\n\n",
            ),
            (
                "leading_whitespace_header",
                "GET http://example.com/ HTTP/1.1\r\n Host: example.com\r\n\r\n",
            ),
            (
                "nul_in_header_value",
                "GET http://example.com/ HTTP/1.1\r\nX-Bad: a\u{0}b\r\n\r\n",
            ),
            (
                "missing_colon",
                "GET http://example.com/ HTTP/1.1\r\nHost example.com\r\n\r\n",
            ),
        ];
        for (name, raw) in bad {
            let got = run_gateway_script(
                "validate_request_head_error",
                &format!(r#"["hex:{}"]"#, hex_bytes(raw.as_bytes())),
            );
            assert_ne!(got, "None", "{name} must be rejected: {got}");
        }
        let good = [
            "GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n",
            "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n",
            "CONNECT www.example.com.:443 HTTP/1.1\r\n\r\n",
            "GET http://example.com/ HTTP/1.1\r\nHost: evil.example.net\r\n\r\n",
            "POST http://httpbin.org/post HTTP/1.1\r\nHost: httpbin.org\r\nContent-Type: text/plain\r\nContent-Length: 15\r\nConnection: close\r\n\r\n",
            "POST http://example.com/x HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: chunked\r\n\r\n",
        ];
        for raw in good {
            let got = run_gateway_script(
                "validate_request_head_error",
                &format!(r#"["hex:{}"]"#, hex_bytes(raw.as_bytes())),
            );
            assert_eq!(got, "None", "valid request must be accepted: {raw}");
        }
    }

    #[test]
    fn gateway_script_rejects_ambiguous_duplicate_sni() {
        if !python3_available() {
            eprintln!("python3 not found; skipping gateway script test");
            return;
        }
        // (payload, expected repr of (sni, ambiguous)).
        let duplicate_conflicting =
            client_hello(&sni_extensions(&["example.com", "evil.example.com"]));
        let duplicate_identical = client_hello(&sni_extensions(&["example.com", "example.com"]));
        let duplicate_extension =
            client_hello(&[sni_extension("example.com"), sni_extension("example.com")].concat());
        let non_ascii = client_hello(&server_name_with_entry(0, &[0xc3, 0xa9]));
        let malformed_trailing = {
            let mut list = vec![0u8, 0u8, 1u8, 0x00, 0x01, b'a'];
            // Lying list length (claims 10 bytes, only 6 present).
            list[0] = 0;
            list[1] = 10;
            client_hello(&tls_extension(0, &list))
        };
        let cases: Vec<(Vec<u8>, &str)> = vec![
            (
                client_hello(&sni_extension("example.com")),
                "('example.com', False)",
            ),
            (client_hello(&[]), "(None, False)"),
            (duplicate_conflicting, "('example.com', True)"),
            (duplicate_identical, "('example.com', True)"),
            (duplicate_extension, "('example.com', True)"),
            (non_ascii, "(None, True)"),
            (malformed_trailing, "(None, True)"),
        ];
        for (payload, want) in cases {
            let got = run_gateway_script(
                "tls_client_hello_sni_checked",
                &format!(r#"["hex:{}"]"#, hex_bytes(&payload)),
            );
            assert_eq!(got, want, "payload {}", hex_bytes(&payload));
        }
    }

    #[test]
    fn gateway_script_rejects_malformed_connect_authority() {
        if !python3_available() {
            eprintln!("python3 not found; skipping gateway script test");
            return;
        }
        for bad in [
            "example.com:0",
            "example.com:65536",
            "user@example.com:443",
            "example.com/path:443",
            "example.com:",
            "::1:443",
            "[::1",
        ] {
            let got = run_gateway_script("validate_authority_error", &format!(r#"["{bad}"]"#));
            assert_ne!(got, "None", "{bad} must be rejected: {got}");
        }
        for good in [
            "example.com:443",
            "example.com",
            "[2606:4700:4700::1111]:443",
            "[::1]:443",
        ] {
            let got = run_gateway_script("validate_authority_error", &format!(r#"["{good}"]"#));
            assert_eq!(got, "None", "{good} must be accepted: {got}");
        }
    }

    #[test]
    fn gateway_script_bounded_limits_and_token_bucket() {
        if !python3_available() {
            eprintln!("python3 not found; skipping gateway script test");
            return;
        }
        let limits = run_gateway_script("gateway_limits", "[]");
        for expected in [
            "'max_header': 65536",
            "'header_total_timeout': 10",
            "'max_connections': 64",
            "'audit_max_bytes': 16777216",
            "'dns_tcp_max_connections': 64",
            "'dns_udp_rate': 2000.0",
            "'dns_tcp_rate': 200.0",
            "'default_max_bytes': 4294967296",
            "'idle_timeout': 120.0",
        ] {
            assert!(limits.contains(expected), "missing {expected} in {limits}");
        }
        let got = run_gateway_script("token_bucket_probe", "[0.0, 2, 5]");
        assert_eq!(got, "2");
    }

    #[test]
    fn gateway_script_relay_enforces_shared_budget_and_idle_timeout() {
        if !python3_available() {
            eprintln!("python3 not found; skipping gateway script test");
            return;
        }
        // 10 bytes offered, budget 4: only 4 bytes may cross the tunnel.
        let budget = run_gateway_script("relay_probe_sync", "[4, 30.0]");
        assert!(budget.contains("'received': '0123'"), "{budget}");
        assert!(budget.contains("'bytes': 4"), "{budget}");
        assert!(budget.contains("'eof': True"), "{budget}");

        // No data after the initial chunk: relay must close after ~0.5s idle,
        // not wait for the peer to close.
        let idle = run_gateway_script("relay_probe_sync", "[0, 0.5]");
        assert!(idle.contains("'received': '0123456789'"), "{idle}");
        assert!(idle.contains("'eof': True"), "{idle}");
        let elapsed = idle
            .split("'elapsed': ")
            .nth(1)
            .and_then(|rest| rest.split([',', '}']).next())
            .and_then(|raw| raw.trim().parse::<f64>().ok())
            .expect("elapsed in relay probe output");
        assert!(
            (0.3..3.0).contains(&elapsed),
            "idle relay closed after {elapsed}s: {idle}"
        );
    }

    #[test]
    #[cfg(not(windows))] // the gateway runs in a Linux container; Windows Python lacks flock semantics
    fn gateway_script_audit_rotation_is_locked_across_processes() {
        if !python3_available() {
            eprintln!("python3 not found; skipping gateway script test");
            return;
        }
        let temp = tempfile::tempdir().expect("tempdir");
        let script = temp.path().join("gateway.py");
        std::fs::write(&script, GATEWAY_SCRIPT).expect("write script");

        let run_workers = |audit: &std::path::Path, cap: u64, count: usize, workers: usize| {
            let mut children = Vec::new();
            for worker in 0..workers {
                let args = format!(
                    "[{:?}, {}, {}, {}]",
                    audit.to_string_lossy(),
                    worker,
                    count,
                    cap
                );
                children.push(
                    Command::new("python3")
                        .arg("-c")
                        .arg(PY_DRIVER)
                        .arg(&script)
                        .arg("audit_concurrency_writer")
                        .arg(args)
                        .stdout(std::process::Stdio::null())
                        .stderr(std::process::Stdio::piped())
                        .spawn()
                        .expect("spawn audit writer"),
                );
            }
            for child in children {
                let output = child.wait_with_output().expect("wait audit writer");
                assert!(
                    output.status.success(),
                    "audit writer failed: {}",
                    String::from_utf8_lossy(&output.stderr)
                );
            }
        };
        let read_records = |audit: &std::path::Path| -> Vec<serde_json::Value> {
            let mut records = Vec::new();
            let mut backup = audit.as_os_str().to_os_string();
            backup.push(".1");
            // Older generation first so a worker's sequence stays ordered.
            for path in [std::path::PathBuf::from(backup), audit.to_path_buf()] {
                let Ok(text) = std::fs::read_to_string(&path) else {
                    continue;
                };
                for line in text.lines().filter(|line| !line.trim().is_empty()) {
                    let record: serde_json::Value = serde_json::from_str(line)
                        .expect("every rotated audit line is complete JSON");
                    assert!(record["timestamp"].is_string(), "record missing timestamp");
                    records.push(record);
                }
            }
            records
        };

        // Phase 1: large cap (no rotation). Every line from every concurrent
        // writer must survive exactly once - the lock must not lose appends.
        let audit = temp.path().join("phase1.jsonl");
        run_workers(&audit, 1_048_576, 25, 4);
        let records = read_records(&audit);
        assert_eq!(records.len(), 100, "concurrent appends lost lines");
        let mut hosts: Vec<String> = records
            .iter()
            .map(|record| record["host"].as_str().unwrap_or_default().to_string())
            .collect();
        hosts.sort();
        hosts.dedup();
        assert_eq!(hosts.len(), 100, "concurrent writers duplicated lines");

        // Phase 2: small cap forces rotation while four writers race. The
        // audit stays bounded at ~2*cap, every retained line is complete JSON,
        // and a worker's records remain in sequence (no torn/interleaved bytes).
        let audit = temp.path().join("phase2.jsonl");
        run_workers(&audit, 2048, 30, 4);
        let main = std::fs::metadata(&audit).expect("main audit").len();
        let backup = std::fs::metadata(audit.with_file_name("phase2.jsonl.1"))
            .expect("rotated backup")
            .len();
        assert!(main <= 2048, "main audit unbounded: {main}");
        assert!(backup <= 2048, "rotated audit unbounded: {backup}");
        let records = read_records(&audit);
        assert!(!records.is_empty(), "rotation dropped everything");
        for worker in 0..4 {
            let mut seqs: Vec<u64> = records
                .iter()
                .filter_map(|record| {
                    let host = record["host"].as_str()?;
                    let suffix = host.strip_prefix(&format!("rotation-probe-{worker}-"))?;
                    suffix.parse::<u64>().ok()
                })
                .collect();
            let original = seqs.clone();
            seqs.sort_unstable();
            assert_eq!(
                seqs, original,
                "worker {worker} records were reordered or torn"
            );
        }
    }
}
