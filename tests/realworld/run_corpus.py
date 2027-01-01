#!/usr/bin/env python3
"""Real-world compatibility and reproducibility harness for LingoPack.

Curated real public applications live in manifest.json; every case is pinned
to an immutable commit SHA. The harness can also run a deterministic bundled
Node HTTP fixture (--smoke) that exercises the same phases without network.

Modes:
  python3 tests/realworld/run_corpus.py --manifest tests/realworld/manifest.json
  python3 tests/realworld/run_corpus.py --case fastify-realworld --json report.json
  python3 tests/realworld/run_corpus.py --filter '^(Next.js|Nuxt)$' --limit 2
  python3 tests/realworld/run_corpus.py --smoke --binary target/release/lingopack

Only stdlib is used. See README.md for the phase descriptions, limitations and
honest execution status.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import secrets
import shlex
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parents[1]
DEFAULT_MANIFEST = HERE / 'manifest.json'
DEFAULT_SMOKE_MANIFEST = HERE / 'smoke' / 'manifest.json'
DEFAULT_BINARY = REPO_ROOT / 'target' / 'release' / 'lingopack'
DEFAULT_WORKDIR = Path(os.environ.get('LINGOPACK_REALWORLD_WORKDIR') or (Path(tempfile.gettempdir()) / 'lingopack-realworld-corpus'))
SAFE_ID = re.compile(r'^[a-z0-9][a-z0-9._-]{0,63}$')
SECRET_ENV_NAME = re.compile(r'^[A-Za-z_][A-Za-z0-9_]*$')


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec='seconds').replace('+00:00', 'Z')


def stamp() -> str:
    return datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, 'rb') as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b''):
            digest.update(chunk)
    return 'sha256:' + digest.hexdigest()


def tail_text(text, limit=2500) -> str:
    if text is None:
        return ''
    if not isinstance(text, str):
        text = str(text)
    text = text.strip()
    return text if len(text) <= limit else '...' + text[-limit:]


def parse_json_text(text):
    if not isinstance(text, str):
        return None
    text = text.strip()
    if not text:
        return None
    try:
        return json.loads(text)
    except Exception:
        pass
    lines = [line.strip() for line in text.splitlines() if line.strip().startswith('{')]
    for line in reversed(lines):
        try:
            return json.loads(line)
        except Exception:
            continue
    start = text.find('{')
    end = text.rfind('}')
    if start != -1 and end > start:
        try:
            return json.loads(text[start:end + 1])
        except Exception:
            return None
    return None


def safe_relative(root: Path, target: Path) -> bool:
    try:
        target.resolve().relative_to(root.resolve())
        return True
    except Exception:
        return False


def safe_rmtree(target: Path, allowed_root: Path) -> None:
    if not safe_relative(allowed_root, target) or target.resolve() == allowed_root.resolve():
        raise RuntimeError('refusing to remove path outside harness work directory')
    if target.is_symlink():
        target.unlink()
        return
    shutil.rmtree(target, ignore_errors=True)


class Sanitizer:
    def __init__(self, workdir: Path, binary: Path, secret_values=None):
        self.replacements = []
        candidates = [
            (str(workdir), '<workdir>'),
            (str(workdir.resolve()), '<workdir>'),
            (str(REPO_ROOT), '<repo>'),
            (str(REPO_ROOT.resolve()), '<repo>'),
            (str(Path.home()), '<home>'),
            (str(Path.home().resolve()), '<home>'),
            (str(Path(tempfile.gettempdir())), '<tmp>'),
            (str(binary), '<binary>'),
        ]
        seen = set()
        for old, new in candidates:
            if old and old != '/' and len(old) > 1 and old not in seen:
                seen.add(old)
                self.replacements.append((old, new))
        # `/private/tmp/...` and `/tmp/...` are the same directory on macOS but
        # build-tool output can use either spelling; redact both.
        for spelling in (str(workdir), str(workdir.resolve())):
            for variant in (spelling, spelling[len('/private'):] if spelling.startswith('/private/') else '/private' + spelling):
                if variant and variant != '/' and variant not in seen:
                    seen.add(variant)
                    self.replacements.append((variant, '<workdir>'))
        if '/tmp' not in seen:
            self.replacements.append(('/tmp', '<tmp>'))
        self.replacements.sort(key=lambda pair: len(pair[0]), reverse=True)
        self.home = str(Path.home())
        self.username = Path.home().name
        # Declared host secrets must never reach a report or log.
        self.secret_values = sorted(
            {str(value) for value in (secret_values or []) if isinstance(value, str) and len(value) >= 8},
            key=len, reverse=True)

    def text(self, value):
        if not isinstance(value, str):
            return value
        out = value
        for secret in self.secret_values:
            if secret in out:
                out = out.replace(secret, '<redacted-secret>')
        for old, new in self.replacements:
            if old in out:
                out = out.replace(old, new)
        out = re.sub(r'/(?:Users|home)/[^/\s"\'\\]+', '~', out)
        out = re.sub(r'[A-Za-z]:\\Users\\[^\\\s"\']+', '~', out)
        if self.username and len(self.username) > 2:
            out = out.replace('/' + self.username + '/', '~/')
        return out

    def value(self, value, depth=0):
        if depth > 12:
            return '<max-depth>'
        if isinstance(value, str):
            return self.text(value)
        if isinstance(value, list):
            return [self.value(item, depth + 1) for item in value]
        if isinstance(value, dict):
            return {str(key): self.value(item, depth + 1) for key, item in value.items()}
        return value


def run_process(argv, env=None, cwd=None, timeout=120, stdin_text=None):
    start = time.monotonic()
    try:
        proc = subprocess.Popen(
            [str(a) for a in argv],
            cwd=str(cwd) if cwd else None,
            env=env,
            stdin=subprocess.PIPE if stdin_text is not None else subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            errors='replace',
            start_new_session=(os.name == 'posix'),
        )
    except OSError as exc:
        return {'exit_code': None, 'duration_ms': int((time.monotonic() - start) * 1000),
                'stdout': '', 'stderr': str(exc), 'timed_out': False}
    timed_out = False
    try:
        stdout, stderr = proc.communicate(stdin_text, timeout=timeout)
    except subprocess.TimeoutExpired:
        timed_out = True
        try:
            os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
        except Exception:
            try:
                proc.kill()
            except Exception:
                pass
        stdout, stderr = proc.communicate()
    return {
        'exit_code': proc.returncode,
        'duration_ms': int((time.monotonic() - start) * 1000),
        'stdout': stdout or '',
        'stderr': stderr or '',
        'timed_out': timed_out,
    }


def stop_process(proc, grace=5.0):
    if proc is None or proc.poll() is not None:
        return
    try:
        if os.name == 'posix':
            os.killpg(os.getpgid(proc.pid), signal.SIGTERM)
        else:
            proc.terminate()
    except Exception:
        try:
            proc.terminate()
        except Exception:
            return
    try:
        proc.wait(timeout=grace)
    except Exception:
        try:
            if os.name == 'posix':
                os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
            else:
                proc.kill()
        except Exception:
            pass
        try:
            proc.wait(timeout=2)
        except Exception:
            pass


def find_free_port() -> int:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind(('127.0.0.1', 0))
    port = sock.getsockname()[1]
    sock.close()
    return port


def probe_docker():
    result = run_process(['docker', 'version', '--format', '{{.Server.Version}}'], timeout=20)
    if result['exit_code'] == 0 and result['stdout'].strip():
        return {'available': True, 'version': result['stdout'].strip().splitlines()[-1]}
    return {'available': False, 'version': None, 'error': tail_text(result['stderr'], 500)}


def probe_network(host='github.com', port=443, timeout=4.0):
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return {'available': True}
    except Exception as exc:
        return {'available': False, 'error': str(exc)}


def probe_git():
    result = run_process(['git', '--version'], timeout=15)
    return {'available': result['exit_code'] == 0, 'version': result['stdout'].strip() or None}


SERVICE_NAME = re.compile(r'^[a-z0-9][a-z0-9_-]{0,31}$')
SERVICE_TEMPLATE = re.compile(r'\{([a-z0-9][a-z0-9_-]*)\.([a-z0-9_]+)\}')
SERVICE_KINDS = {
    'postgres': {'image': 'postgres:16-alpine', 'port': 5432},
    'mysql': {'image': 'mysql:8', 'port': 3306},
    'redis': {'image': 'redis:7-alpine', 'port': 6379},
    'memcached': {'image': 'memcached:1.6-alpine', 'port': 11211},
}
# Build stages run in their own containers on the default Docker bridge, so
# host-published service ports are addressed through host.docker.internal on
# Docker Desktop. Override for a host where that name is unavailable.
SERVICE_BUILD_HOST = os.environ.get('LINGOPACK_REALWORLD_BUILD_SERVICE_HOST', 'host.docker.internal')


def service_identity(defn, env):
    """Credentials a service exports to the case (from the manifest or image defaults)."""
    kind = str(defn.get('kind') or 'generic')
    if kind == 'postgres':
        user = defn.get('user') or env.get('POSTGRES_USER') or 'postgres'
        password = defn.get('password') or env.get('POSTGRES_PASSWORD') or ''
        database = defn.get('database') or env.get('POSTGRES_DB') or user
    elif kind == 'mysql':
        user = defn.get('user') or env.get('MYSQL_USER') or 'root'
        password = (defn.get('password') or env.get('MYSQL_PASSWORD')
                    or env.get('MYSQL_ROOT_PASSWORD') or '')
        database = defn.get('database') or env.get('MYSQL_DATABASE') or 'mysql'
    else:
        user = defn.get('user')
        password = defn.get('password')
        database = defn.get('database')
    return {'kind': kind, 'user': user, 'password': password, 'database': database}


def service_exports(info, host, port):
    """Connection exports for one service, expanding {name.field} placeholders."""
    exports = {'host': str(host), 'port': str(port)}
    kind = info.get('kind')
    if kind == 'postgres':
        user = info.get('user') or 'postgres'
        password = info.get('password') or ''
        database = info.get('database') or user
        exports.update(user=user, password=password, database=database)
        exports['url'] = 'postgresql://%s:%s@%s:%s/%s' % (
            urllib.parse.quote(user, safe=''), urllib.parse.quote(password, safe=''), host, port,
            urllib.parse.quote(database, safe=''))
        exports['jdbc_url'] = 'jdbc:postgresql://%s:%s/%s' % (host, port, database)
    elif kind == 'mysql':
        user = info.get('user') or 'root'
        password = info.get('password') or ''
        database = info.get('database') or 'mysql'
        exports.update(user=user, password=password, database=database)
        exports['url'] = 'mysql://%s:%s@%s:%s/%s' % (
            urllib.parse.quote(user, safe=''), urllib.parse.quote(password, safe=''), host, port,
            urllib.parse.quote(database, safe=''))
        exports['jdbc_url'] = 'jdbc:mysql://%s:%s/%s' % (host, port, database)
    elif kind == 'redis':
        exports['url'] = 'redis://%s:%s' % (host, port)
    elif kind == 'memcached':
        exports['address'] = '%s:%s' % (host, port)
    return exports


def service_ready_command(defn, info):
    """Return the exec argv used to decide a provisioned service is ready, or None for TCP."""
    if defn.get('ready_command'):
        return [str(x) for x in defn['ready_command']]
    kind = info.get('kind')
    if kind == 'postgres':
        return ['pg_isready', '-U', str(info.get('user') or 'postgres'), '-d', str(info.get('database') or 'postgres')]
    if kind == 'mysql':
        return ['sh', '-c', 'mysql -h 127.0.0.1 -uroot -p"$MYSQL_ROOT_PASSWORD" -e "SELECT 1" >/dev/null 2>&1']
    if kind == 'redis':
        return ['redis-cli', 'ping']
    return None


def read_json_file(path: Path):
    try:
        return json.loads(path.read_text(encoding='utf-8'))
    except Exception:
        return None


def read_text_file(path: Path, limit=4000) -> str:
    try:
        return tail_text(path.read_text(encoding='utf-8', errors='replace'), limit)
    except Exception:
        return ''


def http_get(url, token=None, timeout=3.0):
    request = urllib.request.Request(url, method='GET')
    if token:
        request.add_header('Authorization', 'Bearer ' + token)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(request, timeout=timeout) as response:
            body = response.read(2 * 1024 * 1024)
            try:
                parsed = json.loads(body.decode('utf-8', 'replace'))
            except Exception:
                parsed = None
            return response.status, parsed, body.decode('utf-8', 'replace')
    except urllib.error.HTTPError as exc:
        try:
            raw = exc.read().decode('utf-8', 'replace')
        except Exception:
            raw = ''
        return exc.code, None, raw
    except Exception as exc:
        return None, None, str(exc)


def wait_tcp(port, timeout=30.0) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with socket.create_connection(('127.0.0.1', port), timeout=0.5):
                return True
        except OSError:
            time.sleep(0.2)
    return False


def worker_count_from_payload(payload):
    if isinstance(payload, list):
        return payload
    if isinstance(payload, dict):
        for key in ('workers', 'items'):
            if isinstance(payload.get(key), list):
                return payload[key]
    return []


def now_ms():
    return int(time.monotonic() * 1000)


class CaseRun:
    def __init__(self, case, ctx):
        self.case = case
        self.ctx = ctx
        self.args = ctx['args']
        self.id = case['id']
        self.case_run = ctx['run_dir'] / 'cases' / self.id
        self.checkout = None
        self.app_dir = None
        self.env = {k: v for k, v in ctx['base_env'].items()}
        self.checks = {}
        self.failures = []
        self.skips = []
        self.skip_case_reason = None
        self.tracked_overlays = []
        self.start = time.monotonic()
        self.cold = None
        self.warm = None
        self.build_timeout = int((case.get('timeouts') or {}).get('build_seconds', ctx['args'].timeout))
        self.health_timeout = int((case.get('timeouts') or {}).get('health_seconds', 120))
        self.coord_timeout = int((case.get('timeouts') or {}).get('coordinator_seconds', ctx['args'].coordinator_timeout))
        self.capabilities = ctx.get('capabilities') or {}
        self.services = {}
        self.service_order = []
        self.service_network = None
        self.service_offline_network = None
        self.services_ok = False

    # ---- report helpers ----
    def add(self, name, status, **fields):
        self.checks[name] = {'status': status, **fields}

    def skip(self, name, reason, **fields):
        fields['reason'] = reason
        self.checks[name] = {'status': 'skipped', **fields}
        self.skips.append('%s: %s' % (name, reason))

    def fail(self, name, error, **fields):
        error = tail_text(str(error), 1600)
        fields['error'] = error
        self.checks[name] = {'status': 'failed', **fields}
        self.failures.append('%s: %s' % (name, error))

    def _duration(self):
        return int((time.monotonic() - self.start) * 1000)

    # ---- checkout ----
    def _git(self, *args, timeout=300):
        return run_process(['git', '-C', str(self.checkout)] + [str(a) for a in args],
                           env=self.ctx['base_env'], timeout=timeout)

    def _checkout_head(self):
        result = self._git('rev-parse', 'HEAD', timeout=30)
        if result['exit_code'] != 0:
            return None
        return result['stdout'].strip().splitlines()[-1] if result['stdout'].strip() else None

    def _git_clean(self):
        result = self._git('status', '--porcelain', timeout=60)
        return result['exit_code'] == 0 and not result['stdout'].strip()

    def _git_clean_ignoring_tracked_overlays(self):
        """Clean check that tolerates harness overlays of tracked files.

        A tracked overlay is a documented, temporary repair of a broken pinned
        input (for example an invalid lockfile). It is restored to the pinned
        blob by finalize() before the final tree check. Until then, edit-phase
        restore checks must not treat that deliberate harness modification as
        an un-restored source edit.
        """
        result = self._git('status', '--porcelain', timeout=60)
        if result['exit_code'] != 0:
            return False
        allowed = set(self.tracked_overlays)
        for line in result['stdout'].splitlines():
            path = line[3:].strip()
            if path in allowed:
                continue
            return False
        return True

    def _fresh_checkout(self, clone_url, commit, ref):
        if self.checkout.exists():
            safe_rmtree(self.checkout, self.ctx['workdir'] / 'checkouts')
        self.checkout.mkdir(parents=True, exist_ok=True)
        started = time.monotonic()
        init = run_process(['git', 'init', '-q', '-b', 'main'], env=self.ctx['base_env'], cwd=self.checkout, timeout=60)
        if init['exit_code'] != 0:
            return {'ok': False, 'error': tail_text(init['stderr'], 800), 'duration_ms': int((time.monotonic() - started) * 1000)}
        add = run_process(['git', '-C', str(self.checkout), 'remote', 'add', 'origin', clone_url], env=self.ctx['base_env'], timeout=60)
        if add['exit_code'] != 0:
            return {'ok': False, 'error': tail_text(add['stderr'], 800), 'duration_ms': int((time.monotonic() - started) * 1000)}
        method = 'sha'
        fetch = self._git('fetch', '--depth', '1', '--no-tags', 'origin', commit, timeout=600)
        checkout = None
        if fetch['exit_code'] == 0:
            checkout = self._git('checkout', '-q', '--detach', 'FETCH_HEAD', timeout=300)
        else:
            method = 'ref-then-sha'
            fetch_ref = self._git('fetch', '--depth', '1', '--no-tags', 'origin', ref, timeout=600)
            if fetch_ref['exit_code'] == 0:
                checkout = self._git('checkout', '-q', '--detach', commit, timeout=300)
            if checkout is None or checkout['exit_code'] != 0:
                method = 'unshallow'
                if fetch_ref['exit_code'] == 0:
                    self._git('fetch', '--unshallow', '--no-tags', 'origin', ref, timeout=900)
                checkout = self._git('checkout', '-q', '--detach', commit, timeout=300)
        duration_ms = int((time.monotonic() - started) * 1000)
        head = self._checkout_head()
        ok = bool(checkout and checkout['exit_code'] == 0 and head == commit)
        error = None
        if not ok:
            error = tail_text((checkout or {}).get('stderr') or fetch['stderr'] or 'checkout failed', 1200)
        return {'ok': ok, 'head': head, 'method': method, 'duration_ms': duration_ms, 'error': error,
                'fetch_stderr_tail': tail_text(fetch['stderr'], 500) if fetch['exit_code'] != 0 else None}

    def apply_secret_env(self):
        """Resolve manifest-declared host secrets for ephemeral build-stage delivery.

        ``build.secret_env_from_host`` maps a build-stage variable name to the
        name of a host environment variable. Values are read in memory only and
        handed to child builds through the CLI's documented ``LINGOPACK_SECRET_*``
        channel (never argv/plans/caches/artifacts); reports redact them.
        """
        mapping = (self.case.get('build') or {}).get('secret_env_from_host') or {}
        if not isinstance(mapping, dict):
            self.fail('secret_env', 'build.secret_env_from_host must be an object')
            return False
        provided = []
        missing = []
        for target, host_var in sorted(mapping.items()):
            if (not isinstance(target, str) or not SECRET_ENV_NAME.match(target)
                    or not isinstance(host_var, str) or not SECRET_ENV_NAME.match(host_var)):
                self.fail('secret_env', 'invalid build.secret_env_from_host entry')
                return False
            value = os.environ.get(host_var)
            if not isinstance(value, str) or not value:
                missing.append(host_var)
                continue
            self.env['LINGOPACK_SECRET_' + target] = value
            provided.append(target)
        if missing:
            self.fail('secret_env', 'missing required host environment variable(s): ' + ', '.join(missing),
                      variables=provided)
            return False
        if mapping:
            self.add('secret_env', 'passed', variables=provided, source='host environment',
                     delivery='LINGOPACK_SECRET_* ephemeral build-stage environment')
        return True

    def prepare(self):
        self.case_run.mkdir(parents=True, exist_ok=True)
        for name in ('cache', 'state', 'tmp', 'logs'):
            (self.case_run / name).mkdir(parents=True, exist_ok=True)
        self.env.update({
            'LINGOPACK_CACHE_DIR': str(self.case_run / 'cache'),
            'LINGOPACK_STATE_DIR': str(self.case_run / 'state'),
            'LINGOPACK_SIGNING_KEY_FILE': str(self.case_run / 'signing.key'),
            'LINGOPACK_TELEMETRY': '0',
            'TMPDIR': str(self.ctx['workdir'] / 'tmp'),
        })
        if self.args.backend:
            self.env['LINGOPACK_BACKEND'] = self.args.backend
        if not self.apply_secret_env():
            return False
        if self.case.get('needs_network', True) and not self.ctx['probes']['network']['available']:
            self.skip_case_reason = 'network unavailable: %s' % self.ctx['probes']['network'].get('error', 'probe failed')
            return False
        source = self.case.get('source') or {}
        clone_url = self.case['repository']
        if source.get('kind') == 'local_fixture':
            try:
                origin = materialize_smoke_origin(self.case, self.ctx['workdir'])
            except Exception as exc:
                self.fail('checkout', 'smoke fixture setup failed: %s' % exc)
                return False
            clone_url = str(origin)
        self.checkout = self.ctx['workdir'] / 'checkouts' / self.id
        (self.ctx['workdir'] / 'checkouts').mkdir(parents=True, exist_ok=True)
        reused = False
        started = time.monotonic()
        if self.checkout.exists() and not self.args.refresh:
            head = self._checkout_head()
            if head == self.case['commit'] and self._git_clean():
                reused = True
                checkout_fields = {'reused': True, 'head': head, 'head_matches_commit': True, 'method': 'reuse',
                                   'duration_ms': int((time.monotonic() - started) * 1000)}
                self.add('checkout', 'passed', **checkout_fields)
            else:
                result = self._fresh_checkout(clone_url, self.case['commit'], self.case['ref'])
        else:
            result = self._fresh_checkout(clone_url, self.case['commit'], self.case['ref'])
        if not reused:
            if result.get('ok'):
                self.add('checkout', 'passed', reused=False, head=result['head'], head_matches_commit=True,
                         method=result.get('method'), duration_ms=result.get('duration_ms'))
            else:
                self.fail('checkout', result.get('error') or 'checkout did not match pinned commit',
                          head=result.get('head'), expected_commit=self.case['commit'],
                          head_matches_commit=False, method=result.get('method'),
                          duration_ms=result.get('duration_ms'),
                          fetch_stderr_tail=result.get('fetch_stderr_tail'))
                return False
        subpath = self.case.get('app_subpath') or '.'
        self.app_dir = self.checkout if subpath in ('', '.') else (self.checkout / subpath)
        if not self.app_dir.is_dir():
            self.fail('checkout', 'app_subpath does not exist in checkout: %s' % subpath)
            return False
        try:
            self._apply_overlay_files()
        except Exception as exc:
            self.fail('overlay_files', 'could not apply overlay files: %s' % exc)
            return False
        return True

    def _apply_overlay_files(self):
        specs = self.case.get('overlay_files') or []
        if not specs:
            return
        applied = []
        exclude_lines = []
        for spec in specs:
            if not isinstance(spec, dict):
                raise RuntimeError('overlay_files entries must be objects')
            rel = spec.get('path')
            content = spec.get('content')
            if not isinstance(rel, str) or not rel or not isinstance(content, str):
                raise RuntimeError('overlay_files entries need string path and content')
            target = self.checkout / rel
            if not safe_relative(self.checkout, target):
                raise RuntimeError('overlay file path escapes the checkout: %s' % rel)
            data = content.encode('utf-8')
            restore_tracked = spec.get('restore_tracked') is True
            if restore_tracked:
                tracked_check = self._git('ls-files', '--error-unmatch', '--', rel, timeout=30)
                if tracked_check['exit_code'] != 0:
                    raise RuntimeError(
                        'overlay file %s is marked restore_tracked but is not tracked in the pinned checkout' % rel)
                if rel not in self.tracked_overlays:
                    self.tracked_overlays.append(rel)
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)
            applied.append({'path': rel, 'bytes': len(data),
                            'sha256': 'sha256:' + hashlib.sha256(data).hexdigest(),
                            'restore_tracked': restore_tracked})
            if not restore_tracked:
                exclude_lines.append(rel)
        # Overlay files are untracked build inputs (for example a config file
        # copied from a committed .example); mark them ignored so the pinned
        # tree check still verifies that no tracked file changed.
        exclude_path = self.checkout / '.git' / 'info' / 'exclude'
        try:
            existing = exclude_path.read_text(encoding='utf-8') if exclude_path.is_file() else ''
            known = set(existing.splitlines())
            missing = [line for line in exclude_lines if line not in known]
            if missing:
                exclude_path.parent.mkdir(parents=True, exist_ok=True)
                with open(exclude_path, 'a', encoding='utf-8') as handle:
                    if existing and not existing.endswith('\n'):
                        handle.write('\n')
                    handle.write('# lingopack-realworld overlay files\n')
                    for line in missing:
                        handle.write(line + '\n')
        except Exception as exc:
            raise RuntimeError('could not update .git/info/exclude: %s' % exc)
        self.add('overlay_files', 'passed', files=applied)

    # ---- provisioned local Docker services ----
    def _service_exports(self, mode='runtime'):
        exports = {}
        for name, info in self.services.items():
            if mode == 'runtime':
                host, port = name, info['container_port']
            else:
                host, port = SERVICE_BUILD_HOST, info['host_port']
            exports[name] = service_exports(info, host, port)
        return exports

    def _expand_template(self, value, mode='runtime'):
        if not isinstance(value, str) or '{' not in value:
            return value
        exports = self._service_exports(mode)

        def replace(match):
            found = (exports.get(match.group(1)) or {}).get(match.group(2))
            return str(found) if found is not None else match.group(0)

        return SERVICE_TEMPLATE.sub(replace, value)

    def _expand_env_map(self, mapping, mode='runtime'):
        return {str(key): self._expand_template(str(value), mode=mode) for key, value in (mapping or {}).items()}

    def _network_name(self, suffix):
        token = hashlib.sha1((self.ctx['run_id'] + ':' + self.id).encode('utf-8')).hexdigest()[:10]
        return 'lprw-' + token + '-' + suffix

    def _runtime_command(self, runtime):
        raw = runtime.get('container_command') or runtime.get('docker_command')
        if not raw:
            return []
        if isinstance(raw, str):
            return shlex.split(raw)
        return [str(x) for x in raw]

    def _service_fields(self):
        return [{'name': info['name'], 'kind': info['kind'], 'image': info['image'],
                 'container_port': info['container_port'], 'host_port': info['host_port'],
                 'ready_ms': info.get('ready_ms'), 'ready_attempts': info.get('ready_attempts')}
                for info in self.services.values()]

    def _start_service(self, defn):
        if not isinstance(defn, dict):
            raise RuntimeError('service declaration must be an object')
        name = str(defn.get('name') or '')
        if not SERVICE_NAME.match(name) or name in self.services:
            raise RuntimeError('invalid or duplicate service name: %r' % name)
        kind = str(defn.get('kind') or 'generic')
        spec = SERVICE_KINDS.get(kind, {})
        image = defn.get('image') or spec.get('image')
        if not image:
            raise RuntimeError('service %s: no image declared for kind %s' % (name, kind))
        container_port = int(defn.get('port') or spec.get('port') or 0)
        if container_port <= 0:
            raise RuntimeError('service %s: no container port declared' % name)
        env = self._expand_env_map(defn.get('env') or {}, mode='runtime')
        host_port = find_free_port()
        container = self._container_name('svc-' + name)
        argv = ['docker', 'run', '-d', '--name', container,
                '--label', 'lingopack.realworld=1', '--label', 'lingopack.realworld.run=' + self.ctx['run_id'],
                '--network', self.service_network, '--network-alias', name,
                '-p', '127.0.0.1:%d:%d' % (host_port, container_port)]
        for key, value in env.items():
            argv += ['-e', '%s=%s' % (key, value)]
        for extra in (defn.get('docker_args') or []):
            argv.append(str(extra))
        argv.append(str(image))
        for part in (defn.get('command') or []):
            argv.append(str(part))
        launch = run_process(argv, env=self.ctx['base_env'], timeout=600)
        if launch['exit_code'] != 0:
            raise RuntimeError('service %s docker run failed: %s' % (
                name, tail_text((launch['stderr'] or '') + (launch['stdout'] or ''), 700)))
        info = {'name': name, 'kind': kind, 'image': str(image), 'container': container,
                'container_port': container_port, 'host_port': host_port, 'env': env}
        info.update(service_identity(defn, env))
        info['ready_ms'] = None
        info['ready_attempts'] = 0
        self.services[name] = info
        self.service_order.append(name)
        self._wait_service_ready(defn, info)
        for index, command in enumerate(defn.get('init') or []):
            argv = shlex.split(command) if isinstance(command, str) else [str(x) for x in command]
            # postgres:16-alpine briefly accepts connections on its temporary
            # init server before restarting the real server, so pg_isready can
            # succeed while an immediate init command still races "the
            # database system is starting up" (psql exit 2). Retry transient
            # init failures; every step must still eventually exit 0.
            attempts = 0
            while True:
                attempts += 1
                result = run_process(['docker', 'exec', container] + argv, timeout=120)
                if result['exit_code'] == 0:
                    break
                if attempts >= 5:
                    raise RuntimeError('service %s init step %d failed after %d attempts: %s' % (name, index, attempts, tail_text(
                        (result['stderr'] or '') + (result['stdout'] or ''), 500)))
                time.sleep(2.0)
        return info

    def _wait_service_ready(self, defn, info):
        timeout = int(defn.get('ready_timeout_seconds') or 120)
        started = time.monotonic()
        deadline = started + timeout
        attempts = 0
        last_error = 'no readiness probe attempted'
        while time.monotonic() < deadline:
            running = run_process(['docker', 'inspect', '-f', '{{.State.Running}}', info['container']], timeout=20)
            if running['exit_code'] != 0 or running['stdout'].strip() != 'true':
                logs = run_process(['docker', 'logs', '--tail', '40', info['container']], timeout=30)
                raise RuntimeError('service %s exited before readiness: %s' % (info['name'], tail_text(
                    (logs.get('stdout') or '') + (logs.get('stderr') or ''), 700)))
            attempts += 1
            command = service_ready_command(defn, info)
            if command:
                result = run_process(['docker', 'exec', info['container']] + command, timeout=30)
                if result['exit_code'] == 0:
                    info['ready_ms'] = int((time.monotonic() - started) * 1000)
                    info['ready_attempts'] = attempts
                    return
                last_error = tail_text((result['stderr'] or '') + (result['stdout'] or ''), 300)
            else:
                try:
                    with socket.create_connection(('127.0.0.1', info['host_port']), timeout=0.5):
                        info['ready_ms'] = int((time.monotonic() - started) * 1000)
                        info['ready_attempts'] = attempts
                        return
                except OSError as exc:
                    last_error = str(exc)
            time.sleep(0.5)
        logs = run_process(['docker', 'logs', '--tail', '40', info['container']], timeout=30)
        raise RuntimeError('service %s not ready after %ds: %s | %s' % (info['name'], timeout, last_error,
            tail_text((logs.get('stdout') or '') + (logs.get('stderr') or ''), 600)))

    def start_services(self):
        declarations = self.case.get('services') or []
        if not declarations:
            return True
        if self.args.no_services:
            self.skip('services', 'disabled by --no-services')
            return False
        docker = self.ctx['probes']['docker']
        if not docker.get('available'):
            self.skip('services', 'Docker not available on host: %s' % (docker.get('error') or 'docker version failed'))
            return False
        started = time.monotonic()
        try:
            network = self._network_name('svc')
            result = run_process(['docker', 'network', 'create', '--label', 'lingopack.realworld=1', network],
                                 env=self.ctx['base_env'], timeout=60)
            if result['exit_code'] != 0:
                raise RuntimeError('docker network create failed: ' + tail_text(result['stderr'] or result['stdout'], 500))
            self.service_network = network
            for defn in declarations:
                self._start_service(defn)
            offline = self._network_name('svc-offline')
            result = run_process(['docker', 'network', 'create', '--internal', '--label', 'lingopack.realworld=1', offline],
                                 env=self.ctx['base_env'], timeout=60)
            if result['exit_code'] != 0:
                raise RuntimeError('docker internal network create failed: ' + tail_text(result['stderr'] or result['stdout'], 500))
            self.service_offline_network = offline
            for name in self.service_order:
                result = run_process(['docker', 'network', 'connect', '--alias', name, offline,
                                      self.services[name]['container']], env=self.ctx['base_env'], timeout=60)
                if result['exit_code'] != 0:
                    raise RuntimeError('docker network connect failed for %s: %s' % (
                        name, tail_text(result['stderr'] or result['stdout'], 500)))
            self.services_ok = True
            self.add('services', 'passed', duration_ms=int((time.monotonic() - started) * 1000),
                     network=network, offline_network=offline, services=self._service_fields())
            return True
        except Exception as exc:
            self.fail('services', 'service orchestration failed: %s' % exc,
                      duration_ms=int((time.monotonic() - started) * 1000), services=self._service_fields())
            self.stop_services()
            return False

    def stop_services(self):
        if not self.services and not self.service_network and not self.service_offline_network:
            return
        removed = []
        errors = []
        for name in reversed(self.service_order):
            container = (self.services.get(name) or {}).get('container')
            if not container:
                continue
            result = run_process(['docker', 'rm', '-f', container], env=self.ctx['base_env'], timeout=60)
            if result['exit_code'] == 0:
                removed.append(container)
            else:
                errors.append('rm %s: %s' % (container, tail_text(result['stderr'] or result['stdout'], 300)))
        removed_networks = []
        for network in (self.service_offline_network, self.service_network):
            if not network:
                continue
            result = run_process(['docker', 'network', 'rm', network], env=self.ctx['base_env'], timeout=60)
            if result['exit_code'] == 0:
                removed_networks.append(network)
            else:
                errors.append('network rm %s: %s' % (network, tail_text(result['stderr'] or result['stdout'], 300)))
        self.services, self.service_order = {}, []
        self.service_network = None
        self.service_offline_network = None
        self.services_ok = False
        if 'services' in self.checks:
            self.checks['services']['teardown'] = {'removed_containers': len(removed),
                                                   'removed_networks': len(removed_networks),
                                                   'errors': errors}

    def _execute_setup_steps(self, container, steps):
        results = []
        ok = True
        started = time.monotonic()
        for index, step in enumerate(steps or []):
            if isinstance(step, dict):
                argv = step.get('argv') or step.get('command') or []
                timeout = int(step.get('timeout_seconds') or 180)
                description = step.get('description')
                optional = bool(step.get('optional'))
            else:
                argv, timeout, description, optional = step, 180, None, False
            if isinstance(argv, str):
                argv = shlex.split(argv)
            argv = [str(x) for x in argv]
            if not argv:
                results.append({'index': index, 'argv': [], 'exit_code': None, 'error': 'empty command',
                                'optional': optional, 'description': description})
                ok = False
                if not optional:
                    break
                continue
            result = run_process(['docker', 'exec', container] + argv, timeout=timeout)
            results.append({'index': index, 'argv': argv, 'exit_code': result['exit_code'],
                            'duration_ms': result['duration_ms'], 'timed_out': result['timed_out'],
                            'stdout_tail': tail_text(result['stdout'], 800),
                            'stderr_tail': tail_text(result['stderr'], 800),
                            'optional': optional, 'description': description})
            if result['exit_code'] != 0 and not optional:
                ok = False
                break
        return ok, results, int((time.monotonic() - started) * 1000)

    def run_runtime_setup(self, container, runtime, check_name='runtime_setup'):
        steps = runtime.get('setup') or []
        if not steps:
            return True
        ok, results, duration_ms = self._execute_setup_steps(container, steps)
        fields = {'duration_ms': duration_ms, 'steps': results}
        if ok:
            self.add(check_name, 'passed', **fields)
        else:
            failed = next((step for step in results if step.get('exit_code') not in (0, None) or step.get('error')),
                          results[-1] if results else {})
            detail = (failed.get('stderr_tail') or '') + ' ' + (failed.get('stdout_tail') or '')
            self.fail(check_name, 'runtime setup step failed: ' + tail_text(detail.strip() or 'no output', 800), **fields)
        return ok

    # ---- build ----
    def _build_fields(self, data, result, out_dir):
        stage_cache = {}
        stage_durations = {}
        for stage in ((data or {}).get('stage_results') or []):
            if isinstance(stage, dict) and stage.get('id'):
                stage_cache[stage['id']] = stage.get('cache')
                stage_durations[stage['id']] = stage.get('duration_ms')
        cache = (data or {}).get('cache') or {}
        security = (data or {}).get('security') or {}
        return {
            'exit_code': result['exit_code'],
            'duration_ms': result['duration_ms'],
            'build_id': (data or {}).get('build_id'),
            'artifact_digest': (data or {}).get('artifact_digest'),
            'plan_digest': (data or {}).get('plan_digest'),
            'backend': (data or {}).get('backend'),
            'security_profile': security.get('profile'),
            'network': security.get('network'),
            'stage_cache': stage_cache,
            'stage_durations_ms': stage_durations,
            'cache': {
                'hits': cache.get('hits'), 'misses': cache.get('misses'),
                'bytes_restored': cache.get('bytes_restored'), 'bytes_stored': cache.get('bytes_stored'),
            },
            'output_artifact_present': (Path(out_dir) / 'artifact').is_dir(),
            'timed_out': result['timed_out'],
        }

    def _build_argv(self, out_dir, fmt=None, tag=None, backend=None):
        build = self.case.get('build') or {}
        argv = [str(self.ctx['binary']), 'build', str(self.app_dir), '--output', str(out_dir),
                '--json', '--progress', 'none', '--timeout', str(self.build_timeout)]
        for key, value in (build.get('env') or {}).items():
            argv += ['--env', '%s=%s' % (key, self._expand_template(value, mode='build'))]
        for item in (build.get('extra_args') or []):
            argv.append(str(item))
        if backend:
            argv += ['--backend', backend]
        if fmt:
            argv += ['--format', fmt]
        if tag:
            argv += ['--docker-tag', tag]
        return argv

    def run_build(self, name, out_dir, *, fmt=None, tag=None, backend=None, timeout=None):
        argv = self._build_argv(out_dir, fmt=fmt, tag=tag, backend=backend)
        result = run_process(argv, env=self.env, cwd=self.case_run,
                             timeout=(timeout or self.build_timeout) + 180)
        data = parse_json_text(result['stdout'])
        fields = self._build_fields(data, result, out_dir)
        ok = result['exit_code'] == 0 and isinstance(data, dict) and data.get('success') is True
        if ok:
            self.add(name, 'passed', **fields)
        else:
            error = None
            if isinstance(data, dict):
                error = data.get('error') or data.get('message')
            if not error:
                error = tail_text(result['stderr'], 1200) or tail_text(result['stdout'], 1200) or ('exit code %s' % result['exit_code'])
            fields['stderr_tail'] = tail_text(result['stderr'], 1200)
            fields['stdout_tail'] = None if isinstance(data, dict) else tail_text(result['stdout'], 800)
            self.fail(name, error, **fields)
        return {'ok': ok, 'data': data, 'fields': fields, 'result': result}

    def run_verify(self, out_dir):
        result = run_process([str(self.ctx['binary']), 'verify', str(out_dir), '--json'],
                             env=self.env, cwd=self.case_run, timeout=180)
        data = parse_json_text(result['stdout'])
        verification = (data or {}).get('verification') or {}
        ok = result['exit_code'] == 0 and isinstance(data, dict) and data.get('success') is True
        fields = {
            'exit_code': result['exit_code'], 'duration_ms': result['duration_ms'],
            'artifact_digest': verification.get('artifact_digest'),
            'checksums_verified': verification.get('checksums_verified'),
            'signature_verified': verification.get('signature_verified'),
            'provenance_verified': verification.get('provenance_verified'),
            'files_checked': verification.get('files_checked'),
            'warnings': verification.get('warnings') or [],
        }
        if ok:
            self.add('artifact_verify', 'passed', **fields)
        else:
            fields['stderr_tail'] = tail_text(result['stderr'], 1000)
            self.fail('artifact_verify', (data or {}).get('error') or tail_text(result['stderr'], 800) or 'verify failed', **fields)
        return ok

    def run_reproducibility(self, build_id):
        started = time.monotonic()
        result = run_process([str(self.ctx['binary']), 'verify-reproducibility', build_id, '--json'],
                             env=self.env, cwd=self.case_run, timeout=self.build_timeout + 300)
        data = parse_json_text(result['stdout']) or {}
        payload_identical = data.get('identical') is True
        reproducible = data.get('reproducible') is True
        ok = result['exit_code'] == 0 and reproducible
        fields = {
            'exit_code': result['exit_code'], 'duration_ms': int((time.monotonic() - started) * 1000),
            'reproducible': reproducible, 'payload_identical': payload_identical,
            'identical': data.get('identical'), 'toolchains_match': data.get('toolchains_match'),
            'sboms_match': data.get('sboms_match'), 'source_digest_verified': data.get('source_digest_verified'),
            'cache_used_for_rebuild': data.get('cache_used_for_rebuild'),
            'reproducible_build_plan': data.get('reproducible_build_plan'),
            'digest_a': data.get('digest_a'), 'digest_b': data.get('digest_b'),
            'differing_files': data.get('differing_files') or [],
            'rebuild_build_id': data.get('rebuild_build_id'),
        }
        if ok:
            self.add('reproducibility', 'passed', **fields)
        else:
            error = data.get('error') or ('reproducibility check reported reproducible=false' if data else 'reproducibility check failed to produce JSON')
            fields['stderr_tail'] = tail_text(result['stderr'], 1000)
            self.fail('reproducibility', error, **fields)
        return data


    # ---- Docker image build, health and offline runtime ----
    def _rm_container(self, name):
        try:
            run_process(['docker', 'rm', '-f', name], timeout=30)
        except Exception:
            pass

    def _container_name(self, suffix):
        token = hashlib.sha1((self.ctx['run_id'] + ':' + self.id).encode('utf-8')).hexdigest()[:10]
        return 'lprw-' + token + '-' + suffix

    def _http_probe(self, url, timeout=5.0):
        status, _parsed, raw = http_get(url, timeout=timeout)
        return status, raw or ''

    def docker_phases(self):
        reasons = []
        if self.args.no_docker:
            for name in ('docker_image', 'docker_load', 'runtime_health', 'offline_runtime'):
                self.skip(name, 'disabled by --no-docker')
            return
        docker = self.ctx['probes']['docker']
        if not docker.get('available'):
            reason = 'Docker not available on host: %s' % (docker.get('error') or 'docker version failed')
            for name in ('docker_image', 'docker_load', 'runtime_health', 'offline_runtime'):
                self.skip(name, reason)
            return
        if self.args.backend and self.args.backend not in ('auto', 'docker'):
            reason = 'backend override %s cannot export/run Docker images' % self.args.backend
            for name in ('docker_image', 'docker_load', 'runtime_health', 'offline_runtime'):
                self.skip(name, reason)
            return
        if not self.cold or not self.cold.get('build_id'):
            reason = 'cold build did not succeed'
            for name in ('docker_image', 'docker_load', 'runtime_health', 'offline_runtime'):
                self.skip(name, reason)
            return
        tag = 'lingopack-realworld/%s:%s' % (self.id, self.case['commit'][:12])
        docker_out = self.case_run / 'docker-out'
        build = self.run_build('docker_image', docker_out, fmt='docker', tag=tag, backend='docker')
        metadata = read_json_file(docker_out / 'metadata' / 'docker-image.json') or {}
        image_ref = metadata.get('image_ref') or tag
        archive = docker_out / 'image.tar'
        if not build['ok'] or not archive.is_file():
            self.checks.get('docker_image', {}).update({'image_ref': image_ref, 'archive_present': archive.is_file()})
            reason = 'docker image build did not produce image.tar' if build['ok'] else 'docker image build failed'
            for name in ('docker_load', 'runtime_health', 'offline_runtime'):
                self.skip(name, reason)
            return
        self.checks['docker_image'].update({'image_ref': image_ref, 'archive_present': True,
                                           'base_image': metadata.get('base_image'),
                                           'image_size_bytes': metadata.get('image_size_bytes')})
        load = run_process(['docker', 'load', '-i', str(archive)], env=self.ctx['base_env'], timeout=600)
        inspect = run_process(['docker', 'image', 'inspect', image_ref, '--format', '{{.Id}}'], env=self.ctx['base_env'], timeout=60)
        image_id = inspect['stdout'].strip() or None
        load_ok = load['exit_code'] == 0 and inspect['exit_code'] == 0 and bool(image_id)
        load_fields = {'exit_code': load['exit_code'], 'duration_ms': load['duration_ms'],
                       'image_ref': image_ref, 'image_id': image_id,
                       'loaded_output': tail_text(load['stdout'], 500),
                       'stderr_tail': tail_text(load['stderr'], 800) if not load_ok else None}
        if load_ok:
            self.add('docker_load', 'passed', **load_fields)
        else:
            self.fail('docker_load', 'docker load/inspect failed', **load_fields)
            for name in ('runtime_health', 'offline_runtime'):
                self.skip(name, 'docker image could not be loaded')
            return
        runtime = self.case.get('runtime') or {}
        requires = runtime.get('requires_services') or []
        skip_reason = runtime.get('skip_reason')
        if requires and not skip_reason:
            if self.services_ok:
                pass  # the manifest's provisioned services satisfy these requirements
            elif self.case.get('services'):
                skip_reason = 'declared services were not provisioned: ' + ', '.join(requires)
            else:
                skip_reason = 'external services not provisioned: ' + ', '.join(requires)
        if not runtime or not runtime.get('health'):
            skip_reason = skip_reason or 'no runtime health contract declared in manifest'
        if skip_reason:
            self.skip('runtime_health', skip_reason)
            self.skip('offline_runtime', skip_reason)
            return
        health = runtime.get('health') or {}
        path = health.get('path') or '/'
        expect_raw = health.get('expect_status', [200])
        expected = [int(expect_raw)] if isinstance(expect_raw, int) else [int(x) for x in expect_raw]
        contains = health.get('expect_contains')
        timeout = min(int(health.get('timeout_seconds') or self.health_timeout), self.health_timeout)
        port = int(runtime.get('port') or 3000)
        renv = self._expand_env_map(runtime.get('env') or {}, mode='runtime')
        container_port = int(renv.get('PORT') or port)
        renv['PORT'] = str(container_port)
        host_port = find_free_port()
        name = self._container_name('on')
        run_argv = ['docker', 'run', '-d', '--name', name, '--label', 'lingopack.realworld=1',
                    '-p', '127.0.0.1:%d:%d' % (host_port, container_port)]
        if self.services_ok and self.service_network:
            run_argv += ['--network', self.service_network]
        for key, value in renv.items():
            run_argv += ['-e', '%s=%s' % (key, value)]
        for extra in (runtime.get('docker_args') or []):
            run_argv.append(str(extra))
        run_argv.append(image_ref)
        run_argv += self._runtime_command(runtime)
        started = time.monotonic()
        attempts = 0
        status_code = None
        body = ''
        last_error = None
        success = False
        try:
            launch = run_process(run_argv, env=self.ctx['base_env'], timeout=120)
            if launch['exit_code'] != 0:
                last_error = 'docker run failed: ' + tail_text(launch['stderr'] or launch['stdout'], 800)
            else:
                if runtime.get('setup'):
                    self.run_runtime_setup(name, runtime)
                health_url = 'http://127.0.0.1:%d%s' % (host_port, path if path.startswith('/') else '/' + path)
                deadline = time.monotonic() + timeout
                while time.monotonic() < deadline:
                    running = run_process(['docker', 'inspect', '-f', '{{.State.Running}}', name], timeout=20)
                    if running['stdout'].strip() != 'true':
                        last_error = 'container exited before health check passed'
                        break
                    attempts += 1
                    sc, raw = self._http_probe(health_url, timeout=5.0)
                    if sc is not None:
                        status_code, body = sc, raw
                        if sc in expected and (contains is None or contains in raw):
                            success = True
                            break
                        last_error = 'health endpoint returned HTTP %s' % sc
                    else:
                        last_error = 'health endpoint not reachable yet: ' + tail_text(raw, 200)
                    time.sleep(0.75)
                if not success and time.monotonic() >= deadline:
                    last_error = last_error or ('health check timed out after %ds' % timeout)
            logs = run_process(['docker', 'logs', '--tail', '60', name], timeout=30)
            logs_tail = tail_text((logs.get('stdout') or '') + (logs.get('stderr') or ''), 1500)
        finally:
            self._rm_container(name)
        fields = {'duration_ms': int((time.monotonic() - started) * 1000), 'host_port': host_port,
                  'container_port': container_port, 'path': path, 'attempts': attempts,
                  'status_code': status_code, 'expected_status': expected, 'expect_contains': contains,
                  'body_snippet': tail_text(body, 400), 'logs_tail': logs_tail}
        if success:
            self.add('runtime_health', 'passed', **fields)
        else:
            self.fail('runtime_health', last_error or 'health check failed', **fields)
            self.skip('offline_runtime', 'online runtime health check failed')
            return
        self._offline_runtime(image_ref, path, expected, contains, container_port, renv, runtime, timeout)

    def _offline_runtime(self, image_ref, path, expected, contains, container_port, renv, runtime, timeout):
        spec = runtime.get('offline_probe')
        url = 'http://127.0.0.1:%d%s' % (container_port, path if path.startswith('/') else '/' + path)
        probe_desc = None
        if spec:
            argv = [str(x).replace('{url}', url).replace('{port}', str(container_port))
                        .replace('{path}', path if path.startswith('/') else '/' + path)
                    for x in spec.get('argv', [])]
            probe_contains = spec.get('expect_contains')
            probe_desc = 'manifest'
            if not argv:
                self.skip('offline_runtime', 'runtime.offline_probe has empty argv')
                return
        else:
            ecosystem = (self.case.get('ecosystem') or '').lower()
            if ecosystem == 'node':
                js = ('const S=%s;const C=%s;fetch(%s).then(r=>r.text().then(t=>{console.log("STATUS="+r.status);'
                      'console.log(t.slice(0,300));const ok=S.includes(r.status)&&(C===null||t.includes(C));process.exit(ok?0:1)})).catch(e=>{console.error(String(e));process.exit(1)})')
                script = js % (json.dumps(expected), json.dumps(contains), json.dumps(url))
                argv = ['node', '-e', script]
                probe_desc = 'node-fetch'
            elif ecosystem == 'python':
                py = ('import sys,urllib.request; r=urllib.request.urlopen(%s, timeout=10); t=r.read().decode("utf-8","replace"); '
                      'print("STATUS=%%d" %% r.status); print(t[:300]); sys.exit(0 if r.status in %s and (%s is None or %s in t) else 1)')
                # json.dumps(None) is 'null', which is not valid Python; emit None.
                contains_py = 'None' if contains is None else json.dumps(contains)
                script = py % (json.dumps(url), json.dumps(expected), contains_py, contains_py)
                argv = ['python3', '-c', script]
                probe_desc = 'python3-urllib'
            else:
                self.skip('offline_runtime', 'no automatic offline probe for ecosystem %r; set runtime.offline_probe in the manifest' % ecosystem)
                return
            probe_contains = None
        name = self._container_name('off')
        offline_network = self.service_offline_network if (self.services_ok and self.service_offline_network) else 'none'
        run_argv = ['docker', 'run', '-d', '--name', name, '--label', 'lingopack.realworld=1',
                    '--network', offline_network]
        for key, value in renv.items():
            run_argv += ['-e', '%s=%s' % (key, value)]
        for extra in (runtime.get('docker_args') or []):
            run_argv.append(str(extra))
        run_argv.append(image_ref)
        run_argv += self._runtime_command(runtime)
        started = time.monotonic()
        attempts = 0
        status_code = None
        stdout = ''
        last_error = None
        success = False
        logs_tail = ''
        setup_fields = {}
        try:
            launch = run_process(run_argv, env=self.ctx['base_env'], timeout=120)
            if launch['exit_code'] != 0:
                last_error = 'docker run --network %s failed: ' % offline_network + tail_text(launch['stderr'] or launch['stdout'], 800)
            else:
                if runtime.get('offline_setup'):
                    steps = runtime.get('setup') or [] if runtime.get('offline_setup') is True else runtime.get('offline_setup')
                    if isinstance(steps, dict):
                        steps = [steps]
                    setup_ok, setup_results, setup_ms = self._execute_setup_steps(name, steps)
                    setup_fields = {'setup_steps': setup_results, 'setup_ok': setup_ok, 'setup_duration_ms': setup_ms}
                deadline = time.monotonic() + timeout
                while time.monotonic() < deadline:
                    running = run_process(['docker', 'inspect', '-f', '{{.State.Running}}', name], timeout=20)
                    if running['stdout'].strip() != 'true':
                        last_error = 'offline container exited before probe passed'
                        break
                    attempts += 1
                    probe = run_process(['docker', 'exec', name] + argv, timeout=25)
                    stdout = probe['stdout'] or ''
                    if probe['exit_code'] == 0 and (probe_contains is None or probe_contains in stdout):
                        success = True
                        match = re.search(r'STATUS=(\d+)', stdout)
                        if match:
                            status_code = int(match.group(1))
                        break
                    last_error = 'offline probe exit=%s: %s' % (probe['exit_code'], tail_text((probe['stderr'] or '') + stdout, 500))
                    time.sleep(0.75)
                if not success and time.monotonic() >= deadline:
                    last_error = last_error or ('offline probe timed out after %ds' % timeout)
            logs = run_process(['docker', 'logs', '--tail', '40', name], timeout=30)
            logs_tail = tail_text((logs.get('stdout') or '') + (logs.get('stderr') or ''), 1200)
        finally:
            self._rm_container(name)
        fields = {'duration_ms': int((time.monotonic() - started) * 1000), 'network': offline_network,
                  'probe': probe_desc, 'attempts': attempts, 'status_code': status_code,
                  'expected_status': expected, 'stdout_tail': tail_text(stdout, 500), 'logs_tail': logs_tail}
        fields.update(setup_fields)
        if success:
            self.add('offline_runtime', 'passed', **fields)
        else:
            self.fail('offline_runtime', last_error or 'offline runtime probe failed', **fields)


    def _pinned_build_image(self):
        """Return the case's build --image pin, if it declares one.

        Distributed verify forwards only --reproducible to workers and does not
        carry the build record's container image, so the harness passes the pin
        to coordinator worker processes as LINGOPACK_CONTAINER_IMAGE.
        """
        extra = [str(item) for item in ((self.case.get('build') or {}).get('extra_args') or [])]
        for index, item in enumerate(extra):
            if item == '--image' and index + 1 < len(extra):
                return extra[index + 1]
            if item.startswith('--image=') and item.split('=', 1)[1]:
                return item.split('=', 1)[1]
        return None

    # ---- cross-worker coordinator reproducibility ----
    def _detect_worker_cli(self):
        binary = str(self.ctx['binary'])
        help_result = run_process([binary, 'verify-reproducibility', '--help'], env=self.ctx['base_env'], timeout=30)
        helper = (help_result['stdout'] or '') + (help_result['stderr'] or '')
        token_help = run_process([binary, 'coordinator', 'token', '--help'], env=self.ctx['base_env'], timeout=30)
        token_text = (token_help['stdout'] or '') + (token_help['stderr'] or '')
        return {
            'workers_flag': '--workers' in helper,
            'verify_token': '--token' in helper,
            'coordinator_auth': token_help['exit_code'] == 0 and 'worker' in token_text,
        }

    def _coord_attempt(self, auth, caps, coord_dir):
        binary = str(self.ctx['binary'])
        coord_dir.mkdir(parents=True, exist_ok=True)
        port = find_free_port()
        url = 'http://127.0.0.1:%d' % port
        cenv = dict(self.ctx['base_env'])
        cenv['LINGOPACK_TELEMETRY'] = '0'
        procs = []
        handles = []
        worker_ids = ['realworld-w1', 'realworld-w2']
        secret = secrets.token_hex(24) if auth else None
        admin_token = None
        client_token = None
        worker_tokens = {}
        coord_log = coord_dir / 'coordinator.log'
        try:
            if auth:
                cenv['LINGOPACK_COORDINATOR_AUTH_SECRET'] = secret
                def mint(extra):
                    token_result = run_process([binary, 'coordinator', 'token'] + extra + ['--json'], env=cenv, timeout=30)
                    token_data = parse_json_text(token_result['stdout'])
                    if token_result['exit_code'] != 0 or not isinstance(token_data, dict) or not token_data.get('token'):
                        raise RuntimeError('token mint failed: ' + tail_text(token_result['stderr'] or token_result['stdout'], 500))
                    return token_data['token']
                admin_token = mint(['admin'])
                client_token = mint(['client', '--tenant', 'realworld'])
                for wid in worker_ids:
                    worker_tokens[wid] = mint(['worker', '--worker-id', wid, '--tenant', 'realworld'])
            serve_argv = [binary, 'coordinator', 'serve', '--listen', '127.0.0.1:%d' % port]
            if not auth:
                serve_argv.append('--insecure-dev')
            coord_handle = open(coord_log, 'w', encoding='utf-8')
            handles.append(coord_handle)
            coordinator = subprocess.Popen(serve_argv, env=cenv, stdout=coord_handle, stderr=subprocess.STDOUT,
                                           text=True, start_new_session=True)
            procs.append(coordinator)
            if not wait_tcp(port, 30):
                raise RuntimeError('coordinator did not listen: ' + read_text_file(coord_log, 400))
            for wid in worker_ids:
                wdir = coord_dir / wid
                (wdir / 'work').mkdir(parents=True, exist_ok=True)
                wenv = dict(self.env)
                # Distributed verification only forwards --reproducible to the
                # workers; the recorded request's --image pin is not part of the
                # job request. Pass the case's pin through the documented
                # container-image environment override so remote rebuilds use the
                # same builder image as the cold build.
                pinned_image = self._pinned_build_image()
                if pinned_image:
                    wenv['LINGOPACK_CONTAINER_IMAGE'] = pinned_image
                wenv['LINGOPACK_CACHE_DIR'] = str(wdir / 'cache')
                wenv['LINGOPACK_STATE_DIR'] = str(wdir / 'state')
                wenv['LINGOPACK_SIGNING_KEY_FILE'] = str(wdir / 'signing.key')
                wenv['LINGOPACK_TELEMETRY'] = '0'
                if auth:
                    wenv['LINGOPACK_COORDINATOR_TOKEN'] = worker_tokens[wid]
                worker_log = wdir / 'worker.log'
                handle = open(worker_log, 'w', encoding='utf-8')
                handles.append(handle)
                worker_argv = [binary, 'coordinator', 'worker', '--coordinator', url, '--worker-id', wid,
                               '--work-dir', str(wdir / 'work'), '--cache-project', self.id,
                               '--lingopack', binary, '--max-concurrency', '1']
                worker = subprocess.Popen(worker_argv, env=wenv, stdout=handle, stderr=subprocess.STDOUT,
                                          text=True, start_new_session=True)
                procs.append(worker)
            deadline = time.monotonic() + 45
            registered = []
            while time.monotonic() < deadline:
                status, payload, _raw = http_get(url + '/workers', token=admin_token, timeout=3)
                if status == 200:
                    registered = worker_count_from_payload(payload) or []
                    if len(registered) >= 2:
                        break
                if any(proc.poll() is not None for proc in procs):
                    break
                time.sleep(0.4)
            if len(registered) < 2:
                details = ' | '.join(read_text_file(coord_dir / wid / 'worker.log', 400) for wid in worker_ids)
                raise RuntimeError('workers did not register: ' + details + ' | ' + read_text_file(coord_log, 400))
            verify_argv = [binary, 'verify-reproducibility', str(self.cold['build_id'])]
            if caps.get('workers_flag'):
                verify_argv += ['--workers', ','.join(worker_ids)]
            verify_argv += ['--coordinator', url, '--remote-project', str(self.app_dir),
                            '--timeout-seconds', str(self.coord_timeout), '--json']
            if not caps.get('workers_flag'):
                verify_argv += worker_ids
            verify_env = dict(self.env)
            if auth:
                verify_env['LINGOPACK_COORDINATOR_TOKEN'] = client_token
            started = time.monotonic()
            verify_result = run_process(verify_argv, env=verify_env, cwd=self.case_run,
                                        timeout=self.coord_timeout + 240)
            data = parse_json_text(verify_result['stdout']) or {}
            enriched = []
            for worker_entry in (data.get('workers') or []):
                entry = dict(worker_entry) if isinstance(worker_entry, dict) else {'value': worker_entry}
                execution_id = entry.get('execution_id')
                if execution_id and isinstance(execution_id, str):
                    job_status, job_payload, _raw = http_get(url + '/jobs/' + execution_id,
                                                              token=admin_token or client_token, timeout=3)
                    if job_status == 200 and isinstance(job_payload, dict):
                        metadata = ((job_payload.get('result') or {}).get('metadata') or {})
                        if isinstance(metadata, dict):
                            stage_cache = {}
                            for stage in (metadata.get('stage_results') or []):
                                if isinstance(stage, dict) and stage.get('id'):
                                    stage_cache[stage['id']] = stage.get('cache')
                            entry['cache'] = {'hits': (metadata.get('cache') or {}).get('hits'),
                                              'misses': (metadata.get('cache') or {}).get('misses')}
                            entry['stage_cache'] = stage_cache
                            entry['plan_digest'] = metadata.get('plan_digest')
                            entry['duration_ms'] = metadata.get('duration_ms')
                enriched.append(entry)
            digests = [entry.get('artifact_digest') for entry in enriched]
            cold_digest = (self.cold or {}).get('artifact_digest')
            fields = {
                'exit_code': verify_result['exit_code'],
                'duration_ms': int((time.monotonic() - started) * 1000),
                'mode': 'auth' if auth else 'insecure-dev',
                'workers': enriched,
                'artifact_digest': data.get('artifact_digest'),
                'distributed': data.get('distributed'),
                'identical': data.get('identical'),
                'plan_identical': data.get('plan_identical'),
                'reproducible': data.get('reproducible'),
                'digests_all_equal': bool(digests) and all(d is not None for d in digests) and len(set(digests)) == 1,
                'workers_match_cold': bool(cold_digest) and bool(digests) and all(d == cold_digest for d in digests),
                'remote_error': data.get('error'),
                'stderr_tail': tail_text(verify_result['stderr'], 800),
            }
            ok = (verify_result['exit_code'] == 0 and data.get('reproducible') is True
                  and data.get('identical') is True and data.get('plan_identical') is True
                  and fields['workers_match_cold'] is True)
            if ok:
                self.add('cross_worker', 'passed', **fields)
            else:
                self.fail('cross_worker', data.get('error') or tail_text(verify_result['stderr'], 800) or 'distributed reproducibility failed', **fields)
            return {'ok': ok, 'stage': 'verify'}
        finally:
            for proc in reversed(procs):
                stop_process(proc)
            for handle in handles:
                try:
                    handle.close()
                except Exception:
                    pass

    def cross_worker(self):
        if self.args.no_coordinator or (self.case.get('coordinator') or {}).get('enabled', True) is False:
            self.skip('cross_worker', 'disabled by flag or manifest')
            return
        if not self.cold or not self.cold.get('build_id'):
            self.skip('cross_worker', 'cold build did not produce a build id')
            return
        try:
            caps = self._detect_worker_cli()
        except Exception as exc:
            self.fail('cross_worker', 'could not probe coordinator CLI: %s' % exc)
            return
        coord_dir = self.case_run / 'coordinator'
        modes = ['auth', 'insecure'] if (caps.get('coordinator_auth') and caps.get('verify_token')) else ['insecure']
        errors = []
        for mode in modes:
            try:
                outcome = self._coord_attempt(mode == 'auth', caps, coord_dir / mode)
            except Exception as exc:
                errors.append('%s: %s' % (mode, tail_text(str(exc), 900)))
                continue
            if outcome.get('ok') or outcome.get('stage') == 'verify':
                return
        self.fail('cross_worker', 'coordinator cross-worker attempt failed: ' + ' | '.join(errors), attempts=errors)

    # ---- source / dependency edits ----
    def _apply_edit(self, edit):
        file_path = self.checkout / edit['file']
        if not safe_relative(self.checkout, file_path):
            raise RuntimeError('edit path escapes the checkout: %s' % edit['file'])
        if not file_path.is_file():
            raise RuntimeError('edit file does not exist: %s' % edit['file'])
        before = file_path.read_bytes()
        before_sha = hashlib.sha256(before).hexdigest()
        if 'append' in edit:
            after = before + edit['append'].encode('utf-8')
            mode = 'append'
        elif 'insert_before' in edit:
            marker = edit['insert_before'].encode('utf-8')
            index = before.rfind(marker)
            if index < 0:
                raise RuntimeError('insert_before marker not found in %s' % edit['file'])
            after = before[:index] + edit.get('text', '').encode('utf-8') + before[index:]
            mode = 'insert_before'
        else:
            raise RuntimeError('edit has neither append nor insert_before')
        if after == before:
            raise RuntimeError('edit produced no byte change in %s' % edit['file'])
        file_path.write_bytes(after)
        return {'file': edit['file'], 'mode': mode, 'description': edit.get('description', ''),
                'bytes_before': len(before), 'bytes_after': len(after),
                'sha256_before': 'sha256:' + before_sha,
                'sha256_after': 'sha256:' + hashlib.sha256(after).hexdigest()}

    def _restore_edit(self, edit):
        restore = self._git('checkout', '--', edit['file'], timeout=90)
        clean = self._git_clean_ignoring_tracked_overlays()
        return {'restore_exit_code': restore['exit_code'], 'restored_clean': clean and restore['exit_code'] == 0,
                'restore_stderr_tail': tail_text(restore['stderr'], 500) if restore['exit_code'] != 0 else None}

    def edit_phase(self, kind, check_name):
        edit = (self.case.get('edits') or {}).get(kind)
        if not edit:
            self.skip(check_name, 'no %s edit declared in manifest' % kind)
            return
        if not self.cold:
            self.skip(check_name, 'cold build did not succeed')
            return
        try:
            applied = self._apply_edit(edit)
        except Exception as exc:
            self.fail(check_name, 'could not apply %s edit: %s' % (kind, exc))
            return
        build = self.run_build(check_name, self.case_run / ('%s-edit-out' % kind))
        self.checks[check_name].update(applied)
        if build['ok']:
            warm_cache = (self.warm or {}).get('stage_cache') or {}
            current = build['fields'].get('stage_cache') or {}
            changes = {}
            for stage in sorted(set(warm_cache) | set(current)):
                if warm_cache.get(stage) != current.get(stage):
                    changes[stage] = {'before': warm_cache.get(stage), 'after': current.get(stage)}
            self.checks[check_name]['cache_changes_vs_warm'] = changes
            self.checks[check_name]['artifact_digest_changed_vs_cold'] = (
                build['fields'].get('artifact_digest') != (self.cold or {}).get('artifact_digest'))
        restore = self._restore_edit(edit)
        self.checks[check_name]['restore'] = restore
        if not restore['restored_clean']:
            self.failures.append('%s: working tree not clean after restoring %s edit' % (check_name, kind))
            self.checks[check_name]['status'] = 'failed'
            if not self.checks[check_name].get('error'):
                self.checks[check_name]['error'] = 'working tree not clean after restore'

    # ---- final tree + report ----
    def finalize(self):
        if not self.checkout:
            return
        restored_tracked = []
        if self.tracked_overlays:
            restore = self._git('checkout', '--', *self.tracked_overlays, timeout=90)
            restored_tracked = list(self.tracked_overlays)
            self.add('tracked_overlay_restore', 'passed' if restore['exit_code'] == 0 else 'failed',
                     files=restored_tracked, exit_code=restore['exit_code'],
                     stderr_tail=tail_text(restore['stderr'], 500) if restore['exit_code'] != 0 else None)
            if restore['exit_code'] != 0:
                self.failures.append('tracked_overlay_restore: could not restore tracked overlay files')
        head = self._checkout_head()
        clean = self._git_clean()
        fields = {'head': head, 'head_matches_commit': head == self.case['commit'], 'clean': clean,
                  'restored_tracked_overlays': restored_tracked}
        if fields['head_matches_commit'] and clean:
            self.add('final_tree', 'passed', **fields)
        else:
            self.fail('final_tree', 'HEAD differs from pinned commit or working tree is not clean', **fields)

    def report(self):
        failed = [name for name, check in self.checks.items() if check.get('status') == 'failed']
        skipped = [name for name, check in self.checks.items() if check.get('status') == 'skipped']
        if self.skip_case_reason and not self.checks:
            status = 'skipped'
        elif failed:
            status = 'failed'
        elif skipped:
            status = 'partial'
        else:
            status = 'passed'
        digests = {}
        for name in ('cold_build', 'warm_build', 'source_edit', 'dependency_edit', 'docker_image', 'cross_worker'):
            check = self.checks.get(name) or {}
            if check.get('artifact_digest'):
                digests[name] = check['artifact_digest']
        repro = self.checks.get('reproducibility') or {}
        if repro.get('digest_a'):
            digests['reproducibility_digest_a'] = repro['digest_a']
        if repro.get('digest_b'):
            digests['reproducibility_digest_b'] = repro['digest_b']
        timings = {}
        for name, check in self.checks.items():
            if isinstance(check, dict) and check.get('duration_ms') is not None:
                timings[name] = check['duration_ms']
        timings['total'] = self._duration()
        report = {
            'id': self.id,
            'category': self.case.get('category'),
            'title': self.case.get('title'),
            'repository': self.case.get('repository'),
            'commit': self.case.get('commit'),
            'license': self.case.get('license'),
            'app_subpath': self.case.get('app_subpath'),
            'language': self.case.get('language'),
            'framework': self.case.get('framework'),
            'size_tier': self.case.get('size_tier'),
            'status': status,
            'skip_reason': self.skip_case_reason,
            'failures': self.failures,
            'skips': self.skips,
            'digests': digests,
            'timings_ms': timings,
            'checks': self.checks,
        }
        if self.ctx.get('smoke'):
            report['self_test'] = smoke_self_test(self.checks)
        return report

    def run(self):
        if not self.prepare():
            self.finalize()
            return self.report()
        try:
            self.start_services()
            self._run_phases()
        finally:
            self.stop_services()
        self.finalize()
        return self.report()

    def _run_phases(self):
        cold = self.run_build('cold_build', self.case_run / 'cold-out')
        self.cold = cold['fields'] if cold['ok'] else None
        if cold['ok']:
            self.run_verify(self.case_run / 'cold-out')
            warm = self.run_build('warm_build', self.case_run / 'warm-out')
            if warm['ok']:
                self.warm = warm['fields']
                matches = warm['fields'].get('artifact_digest') == cold['fields'].get('artifact_digest')
                self.checks['warm_build']['digest_matches_cold'] = matches
                if not matches:
                    self.checks['warm_build']['status'] = 'failed'
                    self.checks['warm_build']['error'] = 'warm artifact digest differs from cold build'
                    self.failures.append('warm_build: warm artifact digest differs from cold build')
            self.run_reproducibility(cold['fields']['build_id'])
            self.docker_phases()
            self.cross_worker()
            self.edit_phase('source', 'source_edit')
            self.edit_phase('dependency', 'dependency_edit')
        else:
            for name in ('artifact_verify', 'warm_build', 'reproducibility', 'docker_image', 'docker_load',
                         'runtime_health', 'offline_runtime', 'cross_worker', 'source_edit', 'dependency_edit'):
                self.skip(name, 'cold build failed')


def materialize_smoke_origin(case, workdir):
    source = case.get('source') or {}
    fixture = (HERE / source.get('path', '')).resolve()
    if not fixture.is_dir():
        raise RuntimeError('smoke fixture directory is missing')
    smoke_root = workdir / 'smoke'
    smoke_root.mkdir(parents=True, exist_ok=True)
    origin = smoke_root / 'origin'
    expected = case['commit']
    def git_env():
        env = {k: os.environ.get(k, '') for k in ('PATH', 'HOME', 'USER', 'TMPDIR', 'LANG')}
        env.update({
            'GIT_CONFIG_NOSYSTEM': '1',
            'GIT_CONFIG_GLOBAL': os.devnull,
            'GIT_AUTHOR_NAME': 'LingoPack Realworld Corpus',
            'GIT_AUTHOR_EMAIL': 'realworld@example.invalid',
            'GIT_COMMITTER_NAME': 'LingoPack Realworld Corpus',
            'GIT_COMMITTER_EMAIL': 'realworld@example.invalid',
            'GIT_AUTHOR_DATE': '2026-01-01T00:00:00Z',
            'GIT_COMMITTER_DATE': '2026-01-01T00:00:00Z',
            'GIT_TERMINAL_PROMPT': '0',
            'LC_ALL': 'C',
        })
        return env
    if origin.exists() and (origin / '.git').is_dir():
        env = git_env()
        head = run_process(['git', '-C', str(origin), 'rev-parse', 'HEAD'], env=env, timeout=30)
        clean = run_process(['git', '-C', str(origin), 'status', '--porcelain'], env=env, timeout=30)
        if head['exit_code'] == 0 and head['stdout'].strip() == expected and clean['exit_code'] == 0 and not clean['stdout'].strip():
            return origin
    if origin.exists():
        safe_rmtree(origin, smoke_root)
    shutil.copytree(fixture, origin, symlinks=False)
    env = git_env()
    git_base = ['git', '-C', str(origin), '-c', 'user.name=LingoPack Realworld Corpus',
                '-c', 'user.email=realworld@example.invalid', '-c', 'commit.gpgsign=false',
                '-c', 'core.autocrlf=false', '-c', 'core.hooksPath=' + os.devnull]
    steps = [
        ['git', 'init', '-q', '-b', 'main'],
        git_base + ['add', '-A'],
        git_base + ['commit', '-q', '-m', 'Add real-world corpus smoke fixture'],
    ]
    for argv in steps:
        result = run_process(argv, env=env, cwd=origin if argv[1:2] == ['init'] else None, timeout=120)
        if result['exit_code'] != 0:
            raise RuntimeError('smoke git step failed: %s' % tail_text(result['stderr'] or result['stdout'], 600))
    actual = run_process(['git', '-C', str(origin), 'rev-parse', 'HEAD'], env=env, timeout=30)['stdout'].strip()
    if actual != expected:
        raise RuntimeError('smoke fixture commit mismatch: manifest pins %s but materialized %s (update smoke/manifest.json if the fixture changed)' % (expected, actual))
    return origin


def smoke_self_test(checks):
    assertions = []
    def add(name, passed, detail=''):
        assertions.append({'name': name, 'passed': bool(passed), 'detail': tail_text(detail, 400)})
    def chk(name):
        return checks.get(name) or {}
    checkout = chk('checkout')
    add('checkout_pinned_commit', checkout.get('status') == 'passed' and checkout.get('head_matches_commit') is True,
        'head=%s' % checkout.get('head'))
    cold = chk('cold_build')
    add('cold_build_passed', cold.get('status') == 'passed' and bool(cold.get('artifact_digest')),
        'artifact=%s' % cold.get('artifact_digest'))
    verify = chk('artifact_verify')
    add('artifact_verify_passed', verify.get('status') == 'passed' and verify.get('signature_verified') is True
        and verify.get('checksums_verified') is True,
        'signature=%s checksums=%s' % (verify.get('signature_verified'), verify.get('checksums_verified')))
    warm = chk('warm_build')
    cache = warm.get('cache') or {}
    add('warm_build_cache_hits', warm.get('status') == 'passed' and cache.get('misses') == 0 and (cache.get('hits') or 0) > 0,
        'hits=%s misses=%s' % (cache.get('hits'), cache.get('misses')))
    add('warm_digest_matches_cold', warm.get('digest_matches_cold') is True,
        'warm=%s' % warm.get('artifact_digest'))
    repro = chk('reproducibility')
    add('reproducibility_check_ran', repro.get('status') in ('passed', 'failed')
        and repro.get('source_digest_verified') is True and repro.get('payload_identical') is True
        and repro.get('toolchains_match') is True,
        'reproducible=%s sboms_match=%s identical=%s' % (repro.get('reproducible'), repro.get('sboms_match'), repro.get('identical')))
    source = chk('source_edit')
    source_changes = source.get('cache_changes_vs_warm') or {}
    warm_cache = warm.get('stage_cache') or {}
    source_install_after = (source_changes.get('install') or {}).get('after', warm_cache.get('install'))
    install_preserved = ('install' not in warm_cache) or source_install_after == 'hit'
    add('source_edit_rebuilds_with_install_cache', source.get('status') == 'passed'
        and (source_changes.get('build') or {}).get('after') == 'miss' and install_preserved
        and bool((source.get('restore') or {}).get('restored_clean'))
        and source.get('artifact_digest_changed_vs_cold') is True,
        'build=%s install=%s digest_changed=%s' % ((source_changes.get('build') or {}).get('after'),
                                                   source_install_after,
                                                   source.get('artifact_digest_changed_vs_cold')))
    dep = chk('dependency_edit')
    dep_changes = dep.get('cache_changes_vs_warm') or {}
    add('dependency_edit_invalidates_install', dep.get('status') == 'passed'
        and (dep_changes.get('install') or {}).get('after') == 'miss'
        and bool((dep.get('restore') or {}).get('restored_clean')),
        'install=%s' % (dep_changes.get('install') or {}).get('after'))
    docker_image = chk('docker_image')
    docker_load = chk('docker_load')
    add('docker_image_built_and_loaded', docker_image.get('status') == 'passed' and docker_load.get('status') == 'passed'
        and bool(docker_load.get('image_id')), 'image=%s' % docker_load.get('image_ref'))
    health = chk('runtime_health')
    add('runtime_health_passed', health.get('status') == 'passed' and health.get('status_code') == 200,
        'status=%s' % health.get('status_code'))
    offline = chk('offline_runtime')
    add('offline_runtime_passed', offline.get('status') == 'passed' and offline.get('network') == 'none'
        and offline.get('status_code') == 200, 'network=%s status=%s' % (offline.get('network'), offline.get('status_code')))
    cross = chk('cross_worker')
    add('cross_worker_reproducible', cross.get('status') == 'passed' and cross.get('identical') is True
        and cross.get('plan_identical') is True and cross.get('workers_match_cold') is True
        and len(cross.get('workers') or []) >= 2,
        'identical=%s plan_identical=%s workers=%d' % (cross.get('identical'), cross.get('plan_identical'), len(cross.get('workers') or [])))
    final = chk('final_tree')
    add('final_tree_clean', final.get('status') == 'passed' and final.get('clean') is True,
        'clean=%s' % final.get('clean'))
    return {'passed': all(item['passed'] for item in assertions), 'assertions': assertions}


def build_base_env(workdir: Path):
    env = {k: v for k, v in os.environ.items() if not k.startswith('LINGOPACK_') and not k.startswith('LINGOQL_')}
    env['LINGOPACK_TELEMETRY'] = '0'
    env['TMPDIR'] = str(workdir / 'tmp')
    env['NO_COLOR'] = '1'
    env['CLICOLOR'] = '0'
    return env


def host_secret_values(cases):
    """Host secret values declared by the manifest, for report redaction only."""
    values = []
    for case in cases or []:
        mapping = ((case.get('build') or {}).get('secret_env_from_host') or {})
        if isinstance(mapping, dict):
            for host_var in mapping.values():
                if isinstance(host_var, str):
                    value = os.environ.get(host_var)
                    if isinstance(value, str) and value:
                        values.append(value)
    for key, value in os.environ.items():
        if key.startswith('LINGOPACK_SECRET_') and isinstance(value, str) and value:
            values.append(value)
    return values


def binary_label(binary: Path) -> str:
    try:
        return str(binary.resolve().relative_to(REPO_ROOT))
    except Exception:
        return binary.name


def parse_args(argv=None):
    parser = argparse.ArgumentParser(
        description='LingoPack real-world compatibility and reproducibility harness (see README.md).',
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument('--manifest', default=None, help='Manifest JSON path (default: tests/realworld/manifest.json)')
    parser.add_argument('--case', action='append', default=[], metavar='ID', help='Run one case id; repeatable')
    parser.add_argument('--filter', action='append', default=[], metavar='REGEX', help='Run cases whose id/category/repo/language matches; repeatable')
    parser.add_argument('--binary', default=None, help='lingopack binary (default: target/release/lingopack)')
    parser.add_argument('--workdir', default=None, help='Scratch workspace (default: system temp/lingopack-realworld-corpus)')
    parser.add_argument('--limit', type=int, default=None, help='Run at most N selected cases')
    parser.add_argument('--json', nargs='?', const='-', default=None, metavar='PATH',
                        help='Write sanitized JSON report to PATH; omit PATH or use - for stdout')
    parser.add_argument('--smoke', '--self-test', dest='smoke', action='store_true',
                        help='Run the deterministic bundled smoke manifest and validate harness logic')
    parser.add_argument('--list', action='store_true', help='List selected cases and exit')
    parser.add_argument('--refresh', action='store_true', help='Discard cached checkouts before cloning')
    parser.add_argument('--backend', default=None, help='Set LINGOPACK_BACKEND for builds (e.g. docker, sandbox-exec)')
    parser.add_argument('--timeout', type=int, default=1800, help='Per-build timeout seconds when a case has none (default 1800)')
    parser.add_argument('--coordinator-timeout', type=int, default=1800, help='Cross-worker verification timeout seconds (default 1800)')
    parser.add_argument('--no-docker', action='store_true', help='Skip Docker image build/load/health/offline phases')
    parser.add_argument('--no-package-store', action='store_true', help='Disable the shared package-download store for this run (LINGOPACK_SHARED_PACKAGE_STORE_DIR="") to test per-case caches only')
    parser.add_argument('--no-services', action='store_true', help='Do not provision per-case Docker services declared in the manifest; cases that need them skip runtime/offline')
    parser.add_argument('--no-coordinator', action='store_true', help='Skip the cross-worker coordinator phase')
    parser.add_argument('--no-network-check', action='store_true', help='Do not preflight-probe github.com:443')
    parser.add_argument('--strict', action='store_true', help='Exit 1 if any case is partial or skipped')
    return parser.parse_args(argv)


def select_cases(cases, args):
    selected = []
    filters = []
    for pattern in args.filter:
        try:
            filters.append(re.compile(pattern, re.IGNORECASE))
        except re.error as exc:
            raise SystemExit('invalid --filter regex %r: %s' % (pattern, exc))
    wanted = set(args.case)
    for case in cases:
        haystack = ' '.join(str(case.get(k, '')) for k in ('id', 'category', 'title', 'repository', 'language', 'framework'))
        if wanted and case.get('id') not in wanted:
            continue
        if filters and not any(pattern.search(haystack) for pattern in filters):
            continue
        selected.append(case)
    if wanted and wanted - {c.get('id') for c in cases}:
        raise SystemExit('unknown --case id(s): %s' % ', '.join(sorted(wanted - {c.get('id') for c in cases})))
    if args.limit is not None:
        if args.limit < 0:
            raise SystemExit('--limit must be >= 0')
        selected = selected[:args.limit]
    return selected


def main(argv=None):
    import platform
    args = parse_args(argv)
    manifest_path = Path(args.manifest) if args.manifest else (DEFAULT_SMOKE_MANIFEST if args.smoke else DEFAULT_MANIFEST)
    manifest_path = manifest_path.expanduser().resolve()
    if not manifest_path.is_file():
        print('manifest not found: %s' % manifest_path, file=sys.stderr)
        return 2
    try:
        manifest = json.loads(manifest_path.read_text(encoding='utf-8'))
        cases = list(manifest.get('cases') or [])
    except Exception as exc:
        print('could not read manifest: %s' % exc, file=sys.stderr)
        return 2
    if not cases:
        print('manifest has no cases: %s' % manifest_path, file=sys.stderr)
        return 2
    seen_ids = set()
    for case in cases:
        cid = case.get('id')
        if not isinstance(cid, str) or not SAFE_ID.match(cid) or cid in seen_ids:
            print('invalid or duplicate case id: %r' % cid, file=sys.stderr)
            return 2
        seen_ids.add(cid)
    try:
        selected = select_cases(cases, args)
    except SystemExit as exc:
        print(str(exc), file=sys.stderr)
        return 2
    if args.list:
        for case in selected:
            print('%s\t%s\t%s' % (case['id'], case.get('category', ''), case.get('commit', '')))
        return 0
    if not selected:
        print('no cases matched the selection', file=sys.stderr)
        return 2
    binary_raw = args.binary or str(DEFAULT_BINARY)
    binary = Path(binary_raw).expanduser()
    if not binary.is_absolute():
        cwd_candidate = (Path.cwd() / binary)
        binary = cwd_candidate if cwd_candidate.exists() else (REPO_ROOT / binary)
    binary = binary.resolve()
    if not binary.is_file() or not os.access(binary, os.X_OK):
        print('lingopack binary not found or not executable: %s' % binary_raw, file=sys.stderr)
        return 2
    workdir_raw = args.workdir or os.environ.get('LINGOPACK_REALWORLD_WORKDIR') or str(DEFAULT_WORKDIR)
    workdir = Path(workdir_raw).expanduser().resolve()
    if workdir in (Path('/'), Path.home().resolve(), REPO_ROOT):
        print('refusing to use %s as --workdir' % workdir, file=sys.stderr)
        return 2
    for sub in ('runs', 'checkouts', 'reports', 'tmp', 'smoke'):
        (workdir / sub).mkdir(parents=True, exist_ok=True)
    run_id = stamp() + '-' + secrets.token_hex(3)
    run_dir = workdir / 'runs' / run_id
    run_dir.mkdir(parents=True, exist_ok=True)
    base_env = build_base_env(workdir)
    if args.no_package_store:
        base_env['LINGOPACK_SHARED_PACKAGE_STORE_DIR'] = ''
    probes = {
        'docker': probe_docker(),
        'git': probe_git(),
        'network': {'available': True, 'skipped': True} if args.no_network_check else probe_network(),
    }
    if not probes['git'].get('available'):
        print('git is required but not available', file=sys.stderr)
        return 2
    version_result = run_process([str(binary), 'version', '--json'], env=base_env, timeout=30)
    version_data = parse_json_text(version_result['stdout']) or {}
    sanitizer = Sanitizer(workdir, binary, secret_values=host_secret_values(cases))
    ctx = {
        'binary': binary, 'workdir': workdir, 'run_id': run_id, 'run_dir': run_dir,
        'base_env': base_env, 'probes': probes, 'args': args, 'smoke': bool(args.smoke),
    }
    reports = []
    total = len(selected)
    for index, case in enumerate(selected, 1):
        print('[%d/%d] %s ...' % (index, total, case['id']), file=sys.stderr, flush=True)
        try:
            runner = CaseRun(case, ctx)
            report = runner.run()
        except Exception as exc:
            report = {
                'id': case.get('id'), 'category': case.get('category'), 'title': case.get('title'),
                'repository': case.get('repository'), 'commit': case.get('commit'),
                'status': 'failed', 'failures': ['harness exception: ' + tail_text(repr(exc), 1000)],
                'skips': [], 'checks': {}, 'digests': {}, 'timings_ms': {},
            }
        reports.append(report)
        print('[%d/%d] %s: %s%s' % (index, total, case['id'], report.get('status', '?').upper(),
                                    (' (' + report['failures'][0][:160] + ')') if report.get('failures') else ''),
              file=sys.stderr, flush=True)
    counts = {'passed': 0, 'partial': 0, 'failed': 0, 'skipped': 0}
    for report in reports:
        counts[report.get('status', 'failed')] = counts.get(report.get('status', 'failed'), 0) + 1
    summary = {'total': len(reports), **counts}
    top = {
        'schema_version': 1,
        'harness': 'tests/realworld/run_corpus.py',
        'mode': 'smoke' if args.smoke else 'corpus',
        'run_id': run_id,
        'generated_at': utc_now(),
        'manifest': manifest_path.name,
        'manifest_sha256': sha256_file(manifest_path),
        'binary': {
            'path': binary_label(binary),
            'version': version_data.get('version') if isinstance(version_data, dict) else None,
        },
        'platform': {'os': sys.platform, 'machine': platform.machine(), 'python': platform.python_version()},
        'host': probes,
        'selection': {'case_ids': [case['id'] for case in selected], 'filter': args.filter,
                      'limit': args.limit, 'backend': args.backend,
                      'services': not args.no_services, 'package_store': not args.no_package_store},
        'summary': summary,
        'cases': reports,
    }
    if args.smoke:
        smoke_checks = [report.get('self_test') or {} for report in reports]
        top['self_test'] = {
            'passed': all(bool(item.get('passed')) for item in smoke_checks) and bool(smoke_checks),
            'assertions': [assertion for item in smoke_checks for assertion in (item.get('assertions') or [])],
        }
    top = sanitizer.value(top)
    serialized = json.dumps(top, indent=2, ensure_ascii=False) + '\n'
    leak_checks = [str(workdir), str(REPO_ROOT), str(Path.home())]
    leak_checks += [str(workdir.resolve()), str(REPO_ROOT.resolve()), str(Path.home().resolve())]
    for leak in leak_checks:
        if leak and len(leak) > 3 and leak in serialized:
            serialized = serialized.replace(leak, '<redacted-path>')
    report_file = run_dir / 'report.json'
    report_file.write_text(serialized, encoding='utf-8')
    json_mode = args.json
    if json_mode == '-':
        sys.stdout.write(serialized)
        sys.stdout.flush()
    else:
        if json_mode:
            json_path = Path(json_mode).expanduser()
            json_path = (json_path if json_path.is_absolute() else (Path.cwd() / json_path)).resolve()
            json_path.parent.mkdir(parents=True, exist_ok=True)
            json_path.write_text(serialized, encoding='utf-8')
        for report in reports:
            status = (report.get('status') or '?').upper()
            print('%-8s %-40s %s' % (status, report.get('id'), report.get('category') or ''))
            for failure in report.get('failures') or []:
                print('         - %s' % tail_text(failure, 300))
        print('')
        print('summary: total=%d passed=%d partial=%d failed=%d skipped=%d' % (
            summary['total'], summary['passed'], summary['partial'], summary['failed'], summary['skipped']))
        if args.smoke and 'self_test' in top:
            print('self_test: %s (%d assertions)' % ('PASSED' if top['self_test']['passed'] else 'FAILED',
                                                     len(top['self_test']['assertions'])))
            for assertion in top['self_test']['assertions']:
                if not assertion.get('passed'):
                    print('  FAIL %s: %s' % (assertion.get('name'), assertion.get('detail')))
        print('report: %s' % report_file)
    if args.smoke:
        return 0 if top.get('self_test', {}).get('passed') else 1
    if summary.get('failed', 0):
        return 1
    if args.strict and (summary.get('partial', 0) or summary.get('skipped', 0)):
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
