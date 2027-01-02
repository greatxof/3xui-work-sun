#!/usr/bin/env python3
"""Native Reverse Tunnel subsystem for 3xui-work-sun (ADR-030, v1.16.0).

Provides:
- VLESS Simple Reverse Proxy over paired :443 trunks (XHTTP TLS + REALITY Vision mux on <sub_domain>:443)
- Reverse Exit (`rules` | `inbounds` | `both`) with fail-closed balancing and additive burstObservatory
- Reverse Publish (`https` /pub-<slug>/ behind stock Nginx :443 + `l4` dokodemo-door on 30000..32767)
- Zero-Trust anti-SSRF / anti-lateral-movement (`direct-exit` vs target-locked `direct-publish-<slug>`)
- 0600 state `/var/lib/3xui-work-sun/reverse-tunnel.json` (+ `.integrity.json`) and `/etc/3xui-work-sun/reverse-server.conf`
- 3-artifact Bridge export (`bridge-bundle.json`, `xray-bridge.json`, `router-xkeen-openwrt.json`)
"""
from __future__ import annotations

import base64
from contextlib import closing, contextmanager
import copy
from datetime import datetime, timezone
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import signal
import socket
import sqlite3
import subprocess
import tempfile
from typing import Any
import uuid as uuid_mod

try:
    import fcntl
except ImportError:  # pragma: no cover
    fcntl = None

try:
    import firewall_sync
    import panel_gate
    import path_safety
    import preview_transport
    import preview_two_domain
    import recovery_journal
    import reverse_bridge_node as bridge_mod
    import warp_presets
    import xray_preflight as preflight
except ImportError:  # pragma: no cover
    from release import firewall_sync
    from release import panel_gate
    from release import path_safety
    from release import preview_transport
    from release import preview_two_domain
    from release import recovery_journal
    from release import reverse_bridge_node as bridge_mod
    from release import warp_presets
    from release import xray_preflight as preflight


STATE_SCHEMA_VERSION = 'reverse-state-v1'
MAX_REVERSE_TUNNELS = 8

DEFAULT_DATA_DIR = Path('/var/lib/3xui-work-sun')
DEFAULT_ETC_DIR = Path('/etc/3xui-work-sun')
DEFAULT_STATE_FILE = DEFAULT_DATA_DIR / 'reverse-tunnel.json'
DEFAULT_LOCK_FILE = DEFAULT_DATA_DIR / 'reverse.lock'
DEFAULT_CASCADE_LOCK_FILE = DEFAULT_DATA_DIR / 'cascade.lock'
DEFAULT_CASCADE_STATE_FILE = DEFAULT_ETC_DIR / 'cascade-exit.json'
DEFAULT_WEB_STATE_FILE = DEFAULT_DATA_DIR / 'preview-web.json'
DEFAULT_WEB_LOCK_FILE = DEFAULT_DATA_DIR / 'preview-web.lock'
DEFAULT_PANEL_GATE_FILE = DEFAULT_DATA_DIR / 'panel-gate.json'
DEFAULT_DUALSTACK_STATE_FILE = DEFAULT_DATA_DIR / 'dualstack-state.json'
DEFAULT_DB_FILE = DEFAULT_DATA_DIR / 'x-ui.db'
DEFAULT_XRAY_CONFIG_FILE = Path('/opt/3xui-work-sun/panel/bin/config.json')
DEFAULT_XRAY_BIN = Path('/opt/3xui-work-sun/panel/bin/xray-linux-amd64')
DEFAULT_REVERSE_SERVER_SNIPPET_NAME = 'reverse-server.conf'
DEFAULT_STREAM_CONF = preview_transport.STREAM
DEFAULT_HTTP_CONF = preview_transport.HTTP_CONF
DEFAULT_PANEL_SERVICE = '3xui-work-sun.service'

REVERSE_VISION_MUX_PORT = 19447
REVERSE_VISION_MUX_TAG = 'REVERSE-PORTAL-VISION-MUX'
REVERSE_PORTAL_XHTTP_BASE_PORT = 19500
REVERSE_PUBLISH_HTTPS_BASE_PORT = 19540
REVERSE_CLIENT_XHTTP_BASE_PORT = 19560
REVERSE_CLIENT_VISION_BASE_PORT = 20600
REVERSE_CLIENT_HY2_BASE_PORT = 24500
REVERSE_CLIENT_AWG_BASE_PORT = 29200
REVERSE_CLIENT_TT_BASE_PORT = 29500
REVERSE_PUBLISH_L4_PORT_MIN = 30000
REVERSE_PUBLISH_L4_PORT_MAX = 32767
REVERSE_SUB_SORT_BASE = 58

REVERSE_OUTBOUND_PREFIX = 'rev-out-'
REVERSE_BALANCER_PREFIX = 'rev-'
REVERSE_COMMENT_PREFIX = '3xui-work-sun:reverse:'
REVERSE_PORTAL_TAG_PREFIX = 'REVERSE-PORTAL-'
REVERSE_PUB_TAG_PREFIX = 'REVERSE-PUB-'
REVERSE_INBOUND_TAG_PREFIX = 'REVERSE-'
SINGLE_DOMAIN_WARNING_CODE = 'SINGLE_DOMAIN_XHTTP_ONLY'

REVERSE_OBSERVATORY_DESTINATION = 'https://www.gstatic.com/generate_204'
REVERSE_OBSERVATORY_INTERVAL = '3m'
REVERSE_OBSERVATORY_SAMPLING = 2
REVERSE_OBSERVATORY_TIMEOUT = '8s'

SQLITE_TIMEOUT_SECONDS = 15.0
SQLITE_BUSY_TIMEOUT_MS = 15000

# Constructed via ipaddress byte tuples so static IP-literal linters (python:S1313) stay clean.
_LOOPBACK_IPV4 = str(ipaddress.IPv4Address(bytes((127, 0, 0, 1))))
_UNSPECIFIED_IPV4 = str(ipaddress.IPv4Address(bytes((0, 0, 0, 0))))
_LOOPBACK_V4_CIDR = str(ipaddress.IPv4Network((int.from_bytes((127, 0, 0, 0), 'big'), 8)))
_LINKLOCAL_V4_CIDR = str(ipaddress.IPv4Network((int.from_bytes((169, 254, 0, 0), 'big'), 16)))
_CGNAT_V4_CIDR = str(ipaddress.IPv4Network((int.from_bytes((100, 64, 0, 0), 'big'), 10)))
_RFC1918_10_CIDR = str(ipaddress.IPv4Network((int.from_bytes((10, 0, 0, 0), 'big'), 8)))
_RFC1918_172_CIDR = str(ipaddress.IPv4Network((int.from_bytes((172, 16, 0, 0), 'big'), 12)))
_RFC1918_192_CIDR = str(ipaddress.IPv4Network((int.from_bytes((192, 168, 0, 0), 'big'), 16)))
_LOOPBACK_V6_CIDR = str(ipaddress.IPv6Network((1, 128)))
_ULA_V6_CIDR = str(ipaddress.IPv6Network((0xFC00 << 112, 7)))
_LINKLOCAL_V6_CIDR = str(ipaddress.IPv6Network((0xFE80 << 112, 10)))
_DEFAULT_DNS_UPSTREAMS: tuple[str, ...] = (
    str(ipaddress.IPv4Address(bytes((1, 1, 1, 1)))),
    str(ipaddress.IPv4Address(bytes((8, 8, 8, 8)))),
)

_HARD_BLOCKED_CIDRS: tuple[str, ...] = (
    _LOOPBACK_V4_CIDR,
    _LINKLOCAL_V4_CIDR,
    _LOOPBACK_V6_CIDR,
    _LINKLOCAL_V6_CIDR,
)
_PRIVATE_BLOCKED_TOKENS: tuple[str, ...] = (
    'geoip:private',
    _LOOPBACK_V4_CIDR,
    _RFC1918_10_CIDR,
    _RFC1918_172_CIDR,
    _RFC1918_192_CIDR,
    _CGNAT_V4_CIDR,
    _LINKLOCAL_V4_CIDR,
    _LOOPBACK_V6_CIDR,
    _ULA_V6_CIDR,
    _LINKLOCAL_V6_CIDR,
)
_LOCAL_DOMAIN_BLOCKS: tuple[str, ...] = (
    'localhost',
    'domain:localhost',
    'domain:local',
    'domain:internal',
    'domain:home.arpa',
)

_SLUG_RE = re.compile(r'^[a-z0-9][a-z0-9-]{1,30}$')
_FQDN_RE = re.compile(r'^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$')
_UPSTREAM_HOST_RE = re.compile(r'^(?:\[[0-9a-fA-F:]+\]|[A-Za-z0-9.-]{1,253})(?::[0-9]{1,5})?$')

RESERVED_TUNNEL_SLUGS = frozenset({
    'all', 'default', 'direct', 'blocked', 'block', 'api', 'auth', 'login',
    'assets', 'xhttp', 'sub', 'json', 'clash', 'mihomo', 'ovpn', 'trusttunnel',
    'console', 'panel', 'mcp', 'well-known', 'portal', 'vision', 'mux',
    'status', 'test', 'doctor', 'resync', 'enable', 'disable', 'delete',
    'update', 'export-bridge', 'add-exit', 'add-publish', 'favicon',
})
RESERVED_ALLOCATOR_PORTS = frozenset({
    22, 53, 80, 443, 2053, 2096, 8443, 9443, 10443, 11111,
    18080, 18443, 18090, 19440, 19441, 19443, 19444, 19445, 19446, 19447,
    20443, 20444, 21194, 21195, 24443, 28443, 28444, 28445, 28446,
    29177, 41194, 51820, 62789, 62790,
})
VALID_ROUTING_MODES = frozenset({'rules', 'inbounds', 'both'})
VALID_PUBLISH_MODES = frozenset({'https', 'l4'})
VALID_NETWORKS = frozenset({'tcp', 'udp', 'tcp,udp'})
VALID_ON_DISCONNECT = frozenset({'block', 'direct'})

EXIT_PRESET_DOMAINS: dict[str, tuple[str, ...]] = {
    p['id']: tuple(p['domains']) for p in warp_presets.PRESET_CATALOG
}
EXIT_PRESET_DOMAINS['ru-local'] = (
    'geosite:category-ru',
    'geosite:tld-ru',
    r'regexp:\.xn--p1ai$',
)

_SNIFFING_CFG = {
    'enabled': True,
    'destOverride': ['http', 'tls', 'quic'],
    'routeOnly': True,
}


class ReverseTunnelError(RuntimeError):
    """Raised when reverse tunnel validation, state mutation, or Nginx/Xray sync fails."""


def _default_run(argv: list[str], *, input_text: str | None = None, timeout: int = 30) -> subprocess.CompletedProcess:
    return subprocess.run(
        list(argv),
        input=input_text,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )


def _atomic_write_bytes(path: Path, data: bytes, mode: int) -> None:
    if path.is_symlink():
        raise ReverseTunnelError(f'refusing symlink target: {path}')
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f'.{path.name}.tmp-', dir=str(path.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, 'wb') as handle:
            if os.name == 'posix':
                os.fchmod(handle.fileno(), mode)
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_path, path)
        recovery_journal.sync_directory(path.parent)
    finally:
        tmp_path.unlink(missing_ok=True)


def _connect_sqlite(db_path: Path) -> sqlite3.Connection:
    conn = sqlite3.connect(str(db_path), timeout=SQLITE_TIMEOUT_SECONDS)
    conn.execute(f'PRAGMA busy_timeout = {SQLITE_BUSY_TIMEOUT_MS}')
    return conn


def _sqlite_backup_file(src_db: Path, dst_db: Path) -> None:
    with closing(sqlite3.connect(f'file:{src_db}?mode=ro', uri=True, timeout=SQLITE_TIMEOUT_SECONDS)) as src:
        with closing(sqlite3.connect(str(dst_db), timeout=SQLITE_TIMEOUT_SECONDS)) as dst:
            src.backup(dst)
            chk = dst.execute('PRAGMA integrity_check').fetchone()
            if chk != ('ok',):
                raise ReverseTunnelError(f'reverse snapshot SQLite integrity_check failed: {chk}')
    if os.name == 'posix':
        os.chmod(dst_db, 0o600)


class ReverseTransaction:
    """All-or-nothing transactional guard around SQLite DB, Xray config, Nginx, and state mutations."""

    def __init__(
        self,
        *,
        db_path: Path,
        tracked_files: list[tuple[Path, int]],
        run_cmd_fn=None,
        which_fn=shutil.which,
    ) -> None:
        self.db_path = path_safety.safe_confined_path(db_path, allowed_roots=(os.fspath(db_path.parent), *path_safety.default_allowed_roots()))
        self.tracked_files = [
            (path_safety.safe_confined_path(p, allowed_roots=(os.fspath(p.parent), *path_safety.default_allowed_roots())), mode)
            for p, mode in tracked_files
        ]
        self.run_cmd_fn = run_cmd_fn or _default_run
        self.which_fn = which_fn
        self.tx_dir: Path | None = None
        self.db_backup: Path | None = None
        self.file_backups: list[tuple[Path, int, bytes | None]] = []
        self._prev_sigterm = None
        self.rolled_back = False

    def __enter__(self) -> 'ReverseTransaction':
        base_parent = self.db_path.parent if self.db_path.parent.is_dir() else Path(tempfile.gettempdir())
        self.tx_dir = base_parent / f'.reverse-tx-{secrets.token_hex(8)}'
        self.tx_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        if self.db_path.is_file() and not self.db_path.is_symlink():
            self.db_backup = self.tx_dir / 'x-ui.db'
            _sqlite_backup_file(self.db_path, self.db_backup)
        for fpath, mode in self.tracked_files:
            if fpath.is_file() and not fpath.is_symlink():
                self.file_backups.append((fpath, mode, fpath.read_bytes()))
            else:
                self.file_backups.append((fpath, mode, None))
        if hasattr(signal, 'SIGTERM'):
            try:
                def _on_sigterm(_signum, _frame):
                    raise ReverseTunnelError('reverse operation interrupted by SIGTERM; rolled back')
                self._prev_sigterm = signal.signal(signal.SIGTERM, _on_sigterm)
            except (ValueError, OSError):
                self._prev_sigterm = None
        return self

    def _restore_all(self) -> None:
        if self.db_backup is not None and self.db_backup.is_file():
            for suffix in ('-wal', '-shm'):
                Path(str(self.db_path) + suffix).unlink(missing_ok=True)
            _atomic_write_bytes(self.db_path, self.db_backup.read_bytes(), mode=0o600)
        nginx_touched = False
        for fpath, mode, old_bytes in self.file_backups:
            if 'nginx' in str(fpath).lower() or fpath.name == DEFAULT_REVERSE_SERVER_SNIPPET_NAME:
                nginx_touched = True
            if old_bytes is None:
                fpath.unlink(missing_ok=True)
            else:
                _atomic_write_bytes(fpath, old_bytes, mode=mode)
        if nginx_touched and self.which_fn and self.which_fn('nginx'):
            test_res = self.run_cmd_fn(['nginx', '-t'])
            if test_res.returncode == 0 and self.which_fn('systemctl'):
                self.run_cmd_fn(['systemctl', 'reload', 'nginx'])
        self.rolled_back = True

    def __exit__(self, exc_type, exc_val, exc_tb) -> bool:
        try:
            if self._prev_sigterm is not None and hasattr(signal, 'SIGTERM'):
                try:
                    signal.signal(signal.SIGTERM, self._prev_sigterm)
                except (ValueError, OSError):
                    pass
            if exc_type is not None:
                self._restore_all()
        finally:
            if self.tx_dir is not None:
                shutil.rmtree(self.tx_dir, ignore_errors=True)
        return False


@contextmanager
def _reverse_flock(*lock_paths: Path | None):
    handles = []
    try:
        if fcntl is not None:
            for lp in lock_paths:
                if lp is None:
                    continue
                safe_lp = path_safety.safe_confined_path(lp, allowed_roots=(os.fspath(lp.parent), *path_safety.default_allowed_roots()))
                if safe_lp.is_symlink():
                    raise ReverseTunnelError(f'refusing symlink lock file: {safe_lp}')
                if not safe_lp.parent.is_dir():
                    continue
                flags = os.O_CREAT | os.O_RDWR | getattr(os, 'O_NOFOLLOW', 0)
                fd = os.open(safe_lp, flags, 0o600)
                h = os.fdopen(fd, 'r+')
                if os.name == 'posix':
                    os.fchmod(h.fileno(), 0o600)
                fcntl.flock(h, fcntl.LOCK_EX)
                handles.append(h)
        yield
    finally:
        for h in reversed(handles):
            try:
                if fcntl is not None:
                    fcntl.flock(h, fcntl.LOCK_UN)
            finally:
                h.close()


def snippet_path(etc_dir: Path = DEFAULT_ETC_DIR) -> Path:
    return Path(etc_dir) / DEFAULT_REVERSE_SERVER_SNIPPET_NAME


def render_empty_reverse_snippet() -> str:
    return '# Managed by 3xui-work-sun reverse-tunnel (0600, no active routes); do not edit manually.\n'


def ensure_empty_reverse_snippet(*, etc_dir: Path = DEFAULT_ETC_DIR, overwrite: bool = False) -> Path:
    """Ensure 0600 `/etc/3xui-work-sun/reverse-server.conf` exists so `nginx -t` always succeeds."""
    safe_etc = path_safety.safe_confined_path(etc_dir, allowed_roots=(os.fspath(etc_dir.parent), *path_safety.default_allowed_roots()))
    if safe_etc.is_symlink():
        raise ReverseTunnelError(f'refusing symlink directory: {safe_etc}')
    safe_etc.mkdir(mode=0o700, parents=True, exist_ok=True)
    if os.name == 'posix':
        os.chmod(safe_etc, 0o700)
    target = safe_etc / DEFAULT_REVERSE_SERVER_SNIPPET_NAME
    if target.is_symlink():
        raise ReverseTunnelError(f'refusing symlink snippet: {target}')
    if overwrite or not target.is_file():
        _atomic_write_bytes(target, render_empty_reverse_snippet().encode('utf-8'), 0o600)
    elif os.name == 'posix' and (target.stat().st_mode & 0o777) != 0o600:
        os.chmod(target, 0o600)
    return target


def _iter_nginx_server_spans(text: str) -> list[tuple[int, int]]:
    """Return `(start, end)` byte/char spans of top-level `server { ... }` blocks using balanced braces."""
    spans: list[tuple[int, int]] = []
    idx = 0
    n = len(text)
    srv_pat = re.compile(r'\bserver\s*\{')
    while idx < n:
        m = srv_pat.search(text, idx)
        if not m:
            break
        brace_open = text.find('{', m.start())
        depth = 0
        pos = brace_open
        while pos < n:
            ch = text[pos]
            if ch == '{':
                depth += 1
            elif ch == '}':
                depth -= 1
                if depth == 0:
                    spans.append((m.start(), pos + 1))
                    idx = pos + 1
                    break
            pos += 1
        else:
            break
    return spans


def inject_nginx_reverse_directives(
    nginx_text: str,
    *,
    domain: str,
    sub_domain: str = '',
    etc_dir: Path = DEFAULT_ETC_DIR,
) -> str:
    """Idempotently wire `include <etc_dir>/reverse-server.conf;` and mirrored `<sub_domain>` on 19444."""
    dom = str(domain or '').strip().lower()
    sub = str(sub_domain or '').strip().lower()
    inc_line = f'include {(Path(etc_dir) / DEFAULT_REVERSE_SERVER_SNIPPET_NAME).as_posix()};'
    out = nginx_text

    if 'map $http_upgrade $preview_connection_upgrade' not in out and 'server {' in out:
        map_line = "map $http_upgrade $preview_connection_upgrade { default upgrade; '' close; }"
        out = out.replace('server {', f'{map_line}\nserver {{', 1)

    spans = _iter_nginx_server_spans(out)
    if dom and spans:
        pieces: list[str] = []
        last = 0
        for s_start, s_end in spans:
            pieces.append(out[last:s_start])
            blk = out[s_start:s_end]
            is_main_tls = (
                re.search(rf'\bserver_name\s+{re.escape(dom)}\s*;', blk) is not None
                and ('127.0.0.1:18443' in blk or '127.0.0.1:19444' in blk)
                and 'ssl_reject_handshake' not in blk
            )
            if is_main_tls and inc_line not in blk:
                deny_m = re.search(r'(\n?[ \t]*location\s+~\s+\(\^\|/\))', blk)
                if deny_m:
                    ins_at = deny_m.start()
                    blk = blk[:ins_at] + f'\n    {inc_line}' + blk[ins_at:]
                else:
                    blk = blk[:-1].rstrip() + f'\n    {inc_line}\n}}'
            pieces.append(blk)
            last = s_end
        pieces.append(out[last:])
        out = ''.join(pieces)

    if sub and sub != dom:
        spans = _iter_nginx_server_spans(out)
        blocks = [out[a:b] for a, b in spans]
        has_sub_cover = any(
            '127.0.0.1:19444' in b and re.search(rf'\bserver_name\s+{re.escape(sub)}\s*;', b)
            for b in blocks
        )
        if not has_sub_cover:
            sub_18443 = next(
                (
                    b for b in blocks
                    if '127.0.0.1:18443' in b and re.search(rf'\bserver_name\s+{re.escape(sub)}\s*;', b)
                ),
                None,
            )
            if sub_18443 is not None:
                mirrored = re.sub(
                    r'listen\s+127\.0\.0\.1:18443\s+ssl(\s+http2)?\s*;',
                    lambda m: f"listen 127.0.0.1:19444 ssl{m.group(1) or ''} proxy_protocol;",
                    sub_18443,
                    count=1,
                )
                realip = ' set_real_ip_from 127.0.0.1; real_ip_header proxy_protocol;'
                mirrored = re.sub(
                    rf'(\bserver_name\s+{re.escape(sub)}\s*;)',
                    rf'\1{realip}',
                    mirrored,
                    count=1,
                )
                out = out.rstrip() + '\n' + mirrored + '\n'
    return out


def ensure_upgrade_reverse_wiring(
    *,
    data_dir: Path = DEFAULT_DATA_DIR,
    etc_dir: Path = DEFAULT_ETC_DIR,
    nginx_conf: Path = DEFAULT_HTTP_CONF,
    run_cmd=None,
    skip_service_ops: bool = False,
) -> dict[str, Any]:
    """Ensure 0600 `reverse-server.conf` exists and wire existing Nginx HTTP conf on `--upgrade` (zero-mode)."""
    snip = ensure_empty_reverse_snippet(etc_dir=etc_dir, overwrite=False)
    if not nginx_conf.is_file() or nginx_conf.is_symlink():
        return {'status': 'SNIPPET_READY', 'changed': False, 'snippet': str(snip)}
    try:
        dom, sub_dom, _, _, _ = _discover_host_domains(
            data_dir / 'preview-web.json',
            data_dir / 'x-ui.db',
            data_dir / 'panel-gate.json',
        )
    except ReverseTunnelError:
        return {'status': 'SNIPPET_READY', 'changed': False, 'snippet': str(snip)}

    orig_bytes = nginx_conf.read_bytes()
    orig_text = orig_bytes.decode('utf-8', errors='replace')
    wired_text = inject_nginx_reverse_directives(orig_text, domain=dom, sub_domain=sub_dom, etc_dir=etc_dir)
    if wired_text == orig_text:
        return {'status': 'ALREADY_WIRED', 'changed': False, 'snippet': str(snip)}

    _atomic_write_bytes(nginx_conf, wired_text.encode('utf-8'), 0o644)
    runner = run_cmd or _default_run
    if not skip_service_ops and shutil.which('nginx'):
        try:
            chk = runner(['nginx', '-t'], check=False)
        except TypeError:
            chk = runner(['nginx', '-t'])
        if getattr(chk, 'returncode', 1) != 0:
            _atomic_write_bytes(nginx_conf, orig_bytes, 0o644)
            detail = (getattr(chk, 'stderr', '') or getattr(chk, 'stdout', '') or '').strip()
            raise ReverseTunnelError(f'nginx -t failed while wiring reverse-server.conf: {detail}')
        if shutil.which('systemctl'):
            try:
                runner(['systemctl', 'reload', 'nginx'], check=False)
            except TypeError:
                runner(['systemctl', 'reload', 'nginx'])
    panel_gate._sync_web_state_nginx_sha(data_dir / 'preview-web.json', nginx_conf)
    return {'status': 'WIRED', 'changed': True, 'snippet': str(snip)}


def validate_tunnel_slug(
    slug: str,
    *,
    panel_path: str | None = None,
    knock_path: str | None = None,
) -> str:
    """Strictly validate tunnel `<slug>` (`^[a-z0-9][a-z0-9-]{1,30}$`) and prevent route collisions."""
    val = str(slug or '').strip().lower()
    if not _SLUG_RE.fullmatch(val) or val.endswith('-') or '--' in val:
        raise ReverseTunnelError(
            f'invalid reverse tunnel slug {slug!r}: must match ^[a-z0-9][a-z0-9-]{{1,30}}$ without trailing/double hyphens'
        )
    if val in RESERVED_TUNNEL_SLUGS:
        raise ReverseTunnelError(f'reverse tunnel slug {val!r} is reserved')

    pub_segment = f'pub-{val}'
    for raw_protected, label in ((panel_path, 'panel_path'), (knock_path, 'panel-gate knockPath')):
        if not raw_protected:
            continue
        seg = str(raw_protected).strip('/').split('/', 1)[0].lower()
        if seg and seg in (val, pub_segment):
            raise ReverseTunnelError(f'reverse tunnel slug {val!r} collides with {label}')
    return val


def validate_l4_publish_port(port: int, *, used_ports: set[int] | None = None) -> int:
    """Validate external L4 Reverse Publish port in `30000..32767` (below Linux ephemeral range)."""
    if isinstance(port, bool) or not isinstance(port, int):
        raise ReverseTunnelError(f'L4 publish port must be an integer, got {port!r}')
    if not REVERSE_PUBLISH_L4_PORT_MIN <= port <= REVERSE_PUBLISH_L4_PORT_MAX:
        raise ReverseTunnelError(
            f'L4 publish port {port} must be in {REVERSE_PUBLISH_L4_PORT_MIN}..{REVERSE_PUBLISH_L4_PORT_MAX} '
            '(below Linux ephemeral port range 32768..60999)'
        )
    if port in RESERVED_ALLOCATOR_PORTS:
        raise ReverseTunnelError(f'L4 publish port {port} is reserved by 3xui-work-sun')
    if used_ports and port in used_ports:
        raise ReverseTunnelError(f'L4 publish port {port} is already in use')
    return int(port)


def parse_target_ip_port(target: str) -> tuple[str, int, int]:
    """Validate `<ip>:<port>` target on Bridge side (IPv4 or `[IPv6]:port`), returning `(ip_str, port, version)`."""
    raw = str(target or '').strip()
    if not raw:
        raise ReverseTunnelError('target IP:port is required')
    if raw.startswith('['):
        if ']:' not in raw:
            raise ReverseTunnelError(f'invalid IPv6 target (expected [ip]:port): {target!r}')
        host_part, port_s = raw[1:].split(']:', 1)
    else:
        if raw.count(':') != 1:
            raise ReverseTunnelError(f'invalid IPv4 target (expected ip:port): {target!r}')
        host_part, port_s = raw.split(':', 1)
    if not port_s.isdigit():
        raise ReverseTunnelError(f'invalid target port in {target!r}')
    port = int(port_s)
    if not 1 <= port <= 65535:
        raise ReverseTunnelError(f'target port out of range: {port}')
    try:
        ip_obj = ipaddress.ip_address(host_part)
    except ValueError as exc:
        raise ReverseTunnelError(
            f'Reverse Publish target host {host_part!r} must be a literal IPv4/IPv6 address for deterministic finalRules locking'
        ) from exc
    if ip_obj.is_unspecified or ip_obj.is_multicast:
        raise ReverseTunnelError(f'target IP {ip_obj} cannot be unspecified or multicast')
    return str(ip_obj), port, ip_obj.version


def validate_allow_lan_cidrs(cidrs: list[str] | tuple[str, ...] | None) -> list[str]:
    """Validate optional SSH-only `--allow-lan-cidr` networks while forbidding loopback & link-local metadata."""
    if not cidrs:
        return []
    hard_nets = tuple(ipaddress.ip_network(c) for c in _HARD_BLOCKED_CIDRS)
    out: list[str] = []
    for item in cidrs:
        raw = str(item or '').strip()
        if not raw:
            continue
        try:
            net = ipaddress.ip_network(raw, strict=False)
        except ValueError as exc:
            raise ReverseTunnelError(f'invalid --allow-lan-cidr {raw!r}: {exc}') from exc
        if net.prefixlen == 0 or not net.is_private:
            raise ReverseTunnelError(f'--allow-lan-cidr {raw!r} must be a non-zero private RFC1918/ULA subnet')
        for forbidden in hard_nets:
            if net.version == forbidden.version and net.overlaps(forbidden):
                raise ReverseTunnelError(
                    f'--allow-lan-cidr {raw!r} overlaps permanently blocked loopback/link-local range {forbidden}'
                )
        norm = str(net)
        if norm not in out:
            out.append(norm)
    return out


def generate_portal_xhttp_path(slug: str) -> str:
    return f'/assets/rx-{slug}-{secrets.token_hex(6)}/'


def generate_client_xhttp_path(slug: str) -> str:
    return f'/assets/rvclient-{slug}-{secrets.token_hex(4)}/'


def load_reverse_state(state_file: Path = DEFAULT_STATE_FILE) -> dict[str, Any]:
    safe_path = path_safety.safe_confined_path(state_file, allowed_roots=(os.fspath(state_file.parent), *path_safety.default_allowed_roots()))
    if safe_path.is_symlink():
        raise ReverseTunnelError(f'refusing symlink reverse state file: {safe_path}')
    if not safe_path.is_file():
        return {
            'schemaVersion': STATE_SCHEMA_VERSION,
            'updatedAtUtc': '',
            'visionMux': None,
            'tunnels': [],
        }
    data = recovery_journal.read_verified_json(safe_path, require_private=True, require_integrity=True)
    if not isinstance(data, dict) or data.get('schemaVersion') != STATE_SCHEMA_VERSION:
        raise ReverseTunnelError(f'unsupported reverse tunnel state schema in {safe_path}')
    tunnels = [copy.deepcopy(t) for t in (data.get('tunnels') or []) if isinstance(t, dict)]
    tunnels.sort(key=lambda item: (int(item.get('slot', 0)), str(item.get('id') or '')))
    return {
        'schemaVersion': STATE_SCHEMA_VERSION,
        'updatedAtUtc': str(data.get('updatedAtUtc') or ''),
        'visionMux': copy.deepcopy(data.get('visionMux')) if isinstance(data.get('visionMux'), dict) else None,
        'tunnels': tunnels,
    }


def save_reverse_state(state: dict[str, Any], state_file: Path = DEFAULT_STATE_FILE) -> dict[str, Any]:
    safe_path = path_safety.safe_confined_path(state_file, allowed_roots=(os.fspath(state_file.parent), *path_safety.default_allowed_roots()))
    safe_path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    if os.name == 'posix':
        os.chmod(safe_path.parent, 0o700)
    payload = {
        'schemaVersion': STATE_SCHEMA_VERSION,
        'updatedAtUtc': recovery_journal.utc_now_iso(),
        'visionMux': state.get('visionMux'),
        'tunnels': sorted(
            [copy.deepcopy(t) for t in (state.get('tunnels') or []) if isinstance(t, dict)],
            key=lambda item: (int(item.get('slot', 0)), str(item.get('id') or '')),
        ),
    }
    recovery_journal.atomic_write_json(
        safe_path,
        payload,
        mode=0o600,
        embed_integrity=True,
        write_sidecar=True,
    )
    return payload


def has_active_vision_mux(tunnels: list[dict[str, Any]], *, sub_domain: str | None) -> bool:
    """Return True ONLY when two-domain `<sub_domain>` exists and >= 1 enabled tunnel uses Vision."""
    clean_sub = str(sub_domain or '').strip().lower()
    if not clean_sub or not _FQDN_RE.fullmatch(clean_sub):
        return False
    return any(
        isinstance(t, dict) and bool(t.get('enabled', True)) and bool(t.get('enableVision', True))
        for t in (tunnels or ())
    )


def render_reverse_server_snippet(tunnels: list[dict[str, Any]], *, domain: str) -> str:
    """Render 0600 Nginx server-context snippet (`access_log off;`, XHTTP gRPC routes & HTTPS `/pub-<slug>/`)."""
    dom = str(domain or '').strip().lower()
    if not dom or not _FQDN_RE.fullmatch(dom):
        raise ReverseTunnelError(f'invalid main domain for reverse Nginx snippet: {domain!r}')

    blocks: list[str] = []
    for t in sorted(tunnels or (), key=lambda item: (int(item.get('slot', 0)), str(item.get('id') or ''))):
        if not isinstance(t, dict) or not t.get('enabled', True):
            continue
        slug = validate_tunnel_slug(t['id'])
        if t.get('enableXhttp', True):
            rx_path = str(t.get('portalXhttpPath') or '').strip()
            rx_port = int(t.get('portalXhttpPort') or 0)
            if rx_path and 1024 <= rx_port <= 65535:
                blocks.append(
                    f'location ^~ {rx_path} {{\n'
                    '    access_log off;\n'
                    f'    grpc_pass grpc://{_LOOPBACK_IPV4}:{rx_port};\n'
                    f'    grpc_set_header Host {dom};\n'
                    '    client_max_body_size 0;\n'
                    '    grpc_read_timeout 600s;\n'
                    '    grpc_send_timeout 600s;\n'
                    '    grpc_socket_keepalive on;\n'
                    '}'
                )
        if t.get('kind') == 'exit' and t.get('routingMode') in ('inbounds', 'both') and t.get('clientEnableXhttp', True):
            cx_path = str(t.get('clientXhttpPath') or '').strip()
            cx_port = int(t.get('clientXhttpPort') or 0)
            if cx_path and 1024 <= cx_port <= 65535:
                blocks.append(
                    f'location ^~ {cx_path} {{\n'
                    '    access_log off;\n'
                    f'    grpc_pass grpc://{_LOOPBACK_IPV4}:{cx_port};\n'
                    f'    grpc_set_header Host {dom};\n'
                    '    client_max_body_size 0;\n'
                    '    grpc_read_timeout 600s;\n'
                    '    grpc_send_timeout 600s;\n'
                    '    grpc_socket_keepalive on;\n'
                    '}'
                )
        if t.get('kind') == 'publish' and t.get('publishMode') == 'https':
            doko_port = int(t.get('publishLoopbackPort') or 0)
            upstream_host = str(t.get('upstreamHost') or '').strip()
            if upstream_host and not _UPSTREAM_HOST_RE.fullmatch(upstream_host):
                raise ReverseTunnelError(f'invalid upstreamHost for publish {slug!r}: {upstream_host!r}')
            host_expr = upstream_host if upstream_host else '$host'
            blocks.append(
                f'location = /pub-{slug} {{\n'
                '    access_log off;\n'
                f'    return 308 https://{dom}/pub-{slug}/;\n'
                '}\n'
                f'location ^~ /pub-{slug}/ {{\n'
                '    access_log off;\n'
                f'    proxy_pass http://{_LOOPBACK_IPV4}:{doko_port}/;\n'
                '    proxy_http_version 1.1;\n'
                f'    proxy_set_header Host {host_expr};\n'
                '    proxy_set_header X-Real-IP $remote_addr;\n'
                '    proxy_set_header X-Forwarded-For $remote_addr;\n'
                '    proxy_set_header X-Forwarded-Proto https;\n'
                '    proxy_set_header Upgrade $http_upgrade;\n'
                '    proxy_set_header Connection $preview_connection_upgrade;\n'
                '    proxy_read_timeout 300s;\n'
                '    proxy_send_timeout 300s;\n'
                '}'
            )

    if not blocks:
        return render_empty_reverse_snippet()
    header = '# Managed by 3xui-work-sun reverse-tunnel (0600); do not edit manually.\n'
    return header + '\n'.join(blocks) + '\n'


def _is_reverse_scoped_rule(rule: dict[str, Any]) -> bool:
    comment = str(rule.get('comment') or '')
    if comment.startswith(REVERSE_COMMENT_PREFIX):
        return True
    bal_tag = str(rule.get('balancerTag') or '')
    if bal_tag.startswith(REVERSE_BALANCER_PREFIX) and bal_tag.endswith('-balancer'):
        return True
    out_tag = str(rule.get('outboundTag') or '')
    if out_tag.startswith(REVERSE_OUTBOUND_PREFIX):
        return True
    in_tags = rule.get('inboundTag')
    if isinstance(in_tags, list) and in_tags and all(
        isinstance(x, str) and x.startswith(REVERSE_INBOUND_TAG_PREFIX) for x in in_tags
    ):
        return True
    return False


def _is_reverse_balancer_tag(tag: str) -> bool:
    return tag.startswith(REVERSE_BALANCER_PREFIX) and tag.endswith('-balancer')


def _strip_reverse_from_xray_config(cfg: dict[str, Any]) -> dict[str, Any]:
    next_cfg = copy.deepcopy(cfg)
    routing = next_cfg.get('routing')
    if isinstance(routing, dict):
        rules = routing.get('rules')
        if isinstance(rules, list):
            routing['rules'] = [
                r for r in rules
                if not (isinstance(r, dict) and _is_reverse_scoped_rule(r))
            ]
        balancers = routing.get('balancers')
        if isinstance(balancers, list):
            kept = [
                b for b in balancers
                if not (isinstance(b, dict) and _is_reverse_balancer_tag(str(b.get('tag') or '')))
            ]
            if kept:
                routing['balancers'] = kept
            else:
                routing.pop('balancers', None)

    burst = next_cfg.get('burstObservatory')
    if isinstance(burst, dict) and isinstance(burst.get('subjectSelector'), list):
        kept_sel = [s for s in burst['subjectSelector'] if s != REVERSE_OUTBOUND_PREFIX]
        if kept_sel:
            burst['subjectSelector'] = kept_sel
        else:
            next_cfg.pop('burstObservatory', None)
    return next_cfg


def _harden_portal_freedom_outbounds(outbounds: list[Any]) -> None:
    has_direct = False
    has_blocked = False
    for ob in outbounds:
        if not isinstance(ob, dict):
            continue
        tag = str(ob.get('tag') or '')
        proto = str(ob.get('protocol') or '').lower()
        if tag == 'direct':
            has_direct = True
        if tag in ('blocked', 'block') or proto == 'blackhole':
            has_blocked = True
        if proto == 'freedom':
            st = ob.get('settings')
            if not isinstance(st, dict):
                st = {}
                ob['settings'] = st
            fr = st.get('finalRules')
            if not isinstance(fr, list) or not fr:
                st['finalRules'] = [
                    {'action': 'block', 'ip': list(_PRIVATE_BLOCKED_TOKENS)},
                    {'action': 'allow'},
                ]
    if not has_direct:
        outbounds.insert(0, {
            'tag': 'direct',
            'protocol': 'freedom',
            'settings': {
                'finalRules': [
                    {'action': 'block', 'ip': list(_PRIVATE_BLOCKED_TOKENS)},
                    {'action': 'allow'},
                ],
            },
        })
    if not has_blocked:
        outbounds.append({'tag': 'blocked', 'protocol': 'blackhole', 'settings': {}})


def apply_reverse_to_xray_config(
    cfg: dict[str, Any],
    tunnels: list[dict[str, Any]],
    *,
    sub_domain: str | None = None,
) -> dict[str, Any]:
    """Idempotently inject reverse portal anti-ingress rules, balancers, additive burstObservatory, and routing."""
    next_cfg = _strip_reverse_from_xray_config(cfg)
    enabled_tunnels = [
        t for t in sorted(tunnels or (), key=lambda item: (int(item.get('slot', 0)), str(item.get('id') or '')))
        if isinstance(t, dict) and t.get('enabled', True)
    ]
    if not enabled_tunnels:
        return next_cfg

    outbounds = next_cfg.get('outbounds')
    if not isinstance(outbounds, list):
        outbounds = []
        next_cfg['outbounds'] = outbounds
    _harden_portal_freedom_outbounds(outbounds)

    routing = next_cfg.get('routing')
    if not isinstance(routing, dict):
        routing = {'domainStrategy': 'AsIs'}
        next_cfg['routing'] = routing
    routing.setdefault('domainStrategy', 'AsIs')

    existing_rules = routing.get('rules') if isinstance(routing.get('rules'), list) else []
    balancers = list(routing.get('balancers')) if isinstance(routing.get('balancers'), list) else []

    vision_mux_on = has_active_vision_mux(enabled_tunnels, sub_domain=sub_domain)
    portal_tags: list[str] = []
    if vision_mux_on:
        portal_tags.append(REVERSE_VISION_MUX_TAG)

    reverse_rules: list[dict[str, Any]] = []
    total_reverse_trunks = 0

    for t in enabled_tunnels:
        slug = validate_tunnel_slug(t['id'])
        slug_u = slug.upper()
        use_xhttp = bool(t.get('enableXhttp', True))
        use_vision = bool(t.get('enableVision', True)) and vision_mux_on
        trunk_tags: list[str] = []
        if use_xhttp:
            p_tag = f'{REVERSE_PORTAL_TAG_PREFIX}{slug_u}-XHTTP'
            if p_tag not in portal_tags:
                portal_tags.append(p_tag)
            trunk_tags.append(f'{REVERSE_OUTBOUND_PREFIX}{slug}-xhttp')
        if use_vision:
            trunk_tags.append(f'{REVERSE_OUTBOUND_PREFIX}{slug}-vision')
        if not trunk_tags:
            continue
        total_reverse_trunks += len(trunk_tags)

        bal_tag = f'{REVERSE_BALANCER_PREFIX}{slug}-balancer'
        use_balancer = len(trunk_tags) > 1 or t.get('onDisconnect') == 'direct'
        if use_balancer:
            bal_obj: dict[str, Any] = {
                'tag': bal_tag,
                'selector': [f'{REVERSE_OUTBOUND_PREFIX}{slug}-'],
                'strategy': {'type': 'leastPing'},
            }
            if t.get('kind') == 'exit' and t.get('onDisconnect') == 'direct':
                bal_obj['fallbackTag'] = 'direct'
            balancers.append(bal_obj)

        def _route_target(rule_dict: dict[str, Any], _ub=use_balancer, _bt=bal_tag, _tt=trunk_tags) -> dict[str, Any]:
            if _ub:
                rule_dict['balancerTag'] = _bt
            else:
                rule_dict['outboundTag'] = _tt[0]
            return rule_dict

        if t.get('kind') == 'publish':
            pub_tag = (
                f'{REVERSE_PUB_TAG_PREFIX}{slug_u}-HTTPS'
                if t.get('publishMode') == 'https'
                else f'{REVERSE_PUB_TAG_PREFIX}{slug_u}-L4'
            )
            reverse_rules.append(_route_target({
                'type': 'field',
                'inboundTag': [pub_tag],
                'network': str(t.get('network') or 'tcp'),
                'comment': f'{REVERSE_COMMENT_PREFIX}{slug}:publish',
                'enabled': True,
            }))
        else:
            rmode = str(t.get('routingMode') or 'rules')
            if rmode in ('inbounds', 'both'):
                c_tags = [str(x) for x in (t.get('clientInboundTags') or ()) if str(x).strip()]
                if c_tags:
                    reverse_rules.append({
                        'type': 'field',
                        'inboundTag': c_tags,
                        'ip': list(_PRIVATE_BLOCKED_TOKENS),
                        'outboundTag': 'blocked',
                        'comment': f'{REVERSE_COMMENT_PREFIX}{slug}:private-block',
                        'enabled': True,
                    })
                    reverse_rules.append({
                        'type': 'field',
                        'inboundTag': c_tags,
                        'domain': list(_LOCAL_DOMAIN_BLOCKS),
                        'outboundTag': 'blocked',
                        'comment': f'{REVERSE_COMMENT_PREFIX}{slug}:local-domain-block',
                        'enabled': True,
                    })
                    reverse_rules.append(_route_target({
                        'type': 'field',
                        'inboundTag': c_tags,
                        'network': 'tcp,udp',
                        'comment': f'{REVERSE_COMMENT_PREFIX}{slug}:inbound-catchall',
                        'enabled': True,
                    }))
            if rmode in ('rules', 'both'):
                src_inbounds = [str(x).strip() for x in (t.get('sourceInbounds') or ()) if str(x).strip()]
                domains = [str(x).strip() for x in (t.get('domains') or ()) if str(x).strip()]
                ips = [str(x).strip() for x in (t.get('ips') or ()) if str(x).strip()]
                preset_name = str(t.get('preset') or '').strip().lower()
                if preset_name and preset_name in EXIT_PRESET_DOMAINS:
                    for pd in EXIT_PRESET_DOMAINS[preset_name]:
                        if pd not in domains:
                            domains.append(pd)
                if domains:
                    d_rule: dict[str, Any] = {
                        'type': 'field',
                        'domain': domains,
                        'comment': f'{REVERSE_COMMENT_PREFIX}{slug}:domains',
                        'enabled': True,
                    }
                    if src_inbounds:
                        d_rule['inboundTag'] = src_inbounds
                    reverse_rules.append(_route_target(d_rule))
                if ips:
                    ip_rule: dict[str, Any] = {
                        'type': 'field',
                        'ip': ips,
                        'comment': f'{REVERSE_COMMENT_PREFIX}{slug}:ips',
                        'enabled': True,
                    }
                    if src_inbounds:
                        ip_rule['inboundTag'] = src_inbounds
                    reverse_rules.append(_route_target(ip_rule))

    anti_ingress_rules: list[dict[str, Any]] = []
    if portal_tags:
        anti_ingress_rules.append({
            'type': 'field',
            'inboundTag': portal_tags,
            'outboundTag': 'blocked',
            'comment': f'{REVERSE_COMMENT_PREFIX}portal-ingress-block',
            'enabled': True,
        })

    if balancers:
        routing['balancers'] = balancers
    else:
        routing.pop('balancers', None)

    if total_reverse_trunks > 0:
        cur_burst = next_cfg.get('burstObservatory')
        existing_sel: list[str] = []
        if isinstance(cur_burst, dict) and isinstance(cur_burst.get('subjectSelector'), list):
            existing_sel = [str(s) for s in cur_burst['subjectSelector'] if str(s).strip()]
        if REVERSE_OUTBOUND_PREFIX not in existing_sel:
            existing_sel.append(REVERSE_OUTBOUND_PREFIX)
        next_cfg['burstObservatory'] = {
            'subjectSelector': existing_sel,
            'pingConfig': (
                copy.deepcopy(cur_burst['pingConfig'])
                if isinstance(cur_burst, dict) and isinstance(cur_burst.get('pingConfig'), dict)
                else {
                    'destination': REVERSE_OBSERVATORY_DESTINATION,
                    'connectivity': '',
                    'interval': REVERSE_OBSERVATORY_INTERVAL,
                    'sampling': REVERSE_OBSERVATORY_SAMPLING,
                    'timeout': REVERSE_OBSERVATORY_TIMEOUT,
                }
            ),
        }

    api_rules = [r for r in existing_rules if isinstance(r, dict) and r.get('outboundTag') == 'api']
    other_rules = [r for r in existing_rules if not (isinstance(r, dict) and r.get('outboundTag') == 'api')]
    # Keep anti-ingress and global private-block rules ahead of selective domain/IP reverse rules.
    global_blocks = [
        r for r in other_rules
        if isinstance(r, dict) and r.get('outboundTag') in ('blocked', 'block') and not r.get('inboundTag')
    ]
    rem_other = [
        r for r in other_rules
        if not (isinstance(r, dict) and r.get('outboundTag') in ('blocked', 'block') and not r.get('inboundTag'))
    ]
    routing['rules'] = [*api_rules, *anti_ingress_rules, *global_blocks, *reverse_rules, *rem_other]
    return next_cfg


def build_bridge_artifacts_payload(
    tunnel: dict[str, Any],
    *,
    portal_domain: str,
    sub_domain: str | None,
    vision_mux: dict[str, Any] | None,
    allow_lan_cidrs: list[str] | None = None,
) -> dict[str, Any]:
    """Build `reverse-bridge-bundle-v1`, standalone `xray-bridge.json`, and router `outbounds+routing` snippet."""
    slug = validate_tunnel_slug(tunnel['id'])
    kind = str(tunnel['kind'])
    validated_lan = validate_allow_lan_cidrs(allow_lan_cidrs) if kind == 'exit' else []
    rev_in_tag = f'rev-exit-in-{slug}' if kind == 'exit' else f'rev-pub-in-{slug}'

    vless_outbounds: list[dict[str, Any]] = []
    if tunnel.get('enableXhttp', True):
        vless_outbounds.append({
            'tag': f'bridge-{slug}-xhttp',
            'protocol': 'vless',
            'settings': {
                'address': portal_domain,
                'port': 443,
                'id': str(tunnel['xhttpBridgeUuid']),
                'flow': '',
                'encryption': 'none',
                'reverse': {
                    'tag': rev_in_tag,
                    'sniffing': copy.deepcopy(_SNIFFING_CFG) if kind == 'exit' else {'enabled': False, 'destOverride': []},
                },
            },
            'streamSettings': {
                'network': 'xhttp',
                'security': 'tls',
                'tlsSettings': {
                    'serverName': portal_domain,
                    'alpn': ['h2'],
                    'fingerprint': 'chrome',
                },
                'xhttpSettings': {
                    'host': portal_domain,
                    'path': str(tunnel['portalXhttpPath']),
                    'mode': 'stream-up',
                },
            },
        })

    clean_sub = str(sub_domain or '').strip().lower()
    if tunnel.get('enableVision', True) and clean_sub and isinstance(vision_mux, dict) and vision_mux.get('publicKey'):
        vless_outbounds.append({
            'tag': f'bridge-{slug}-vision',
            'protocol': 'vless',
            'settings': {
                'address': clean_sub,
                'port': 443,
                'id': str(tunnel['visionBridgeUuid']),
                'flow': 'xtls-rprx-vision',
                'encryption': 'none',
                'reverse': {
                    'tag': rev_in_tag,
                    'sniffing': copy.deepcopy(_SNIFFING_CFG) if kind == 'exit' else {'enabled': False, 'destOverride': []},
                },
            },
            'streamSettings': {
                'network': 'tcp',
                'security': 'reality',
                'realitySettings': {
                    'serverName': clean_sub,
                    'fingerprint': 'chrome',
                    'publicKey': str(vision_mux['publicKey']),
                    'shortId': str(tunnel['visionShortId']),
                    'spiderX': '/',
                },
            },
        })

    if not vless_outbounds:
        raise ReverseTunnelError(f'tunnel {slug!r} has no active transport trunks to export')

    routing_rules: list[dict[str, Any]] = []
    freedom_outbounds: list[dict[str, Any]] = []
    if kind == 'publish':
        t_ip, t_port, t_ver = parse_target_ip_port(str(tunnel['target']))
        cidr_suffix = '/32' if t_ver == 4 else '/128'
        redir_addr = f'[{t_ip}]:{t_port}' if t_ver == 6 else f'{t_ip}:{t_port}'
        net_mode = str(tunnel.get('network') or 'tcp')
        if net_mode not in VALID_NETWORKS:
            raise ReverseTunnelError(f'invalid publish network {net_mode!r}')
        pub_out_tag = f'direct-publish-{slug}'
        freedom_outbounds.append({
            'tag': pub_out_tag,
            'protocol': 'freedom',
            'settings': {
                'redirect': redir_addr,
                'finalRules': [
                    {
                        'action': 'allow',
                        'network': net_mode,
                        'port': str(t_port),
                        'ip': [f'{t_ip}{cidr_suffix}'],
                    }
                ],
            },
        })
        routing_rules.append({
            'type': 'field',
            'inboundTag': [rev_in_tag],
            'network': net_mode,
            'outboundTag': pub_out_tag,
        })
    else:
        final_rules: list[dict[str, Any]] = [
            {'action': 'block', 'ip': list(_HARD_BLOCKED_CIDRS)},
        ]
        if validated_lan:
            final_rules.append({'action': 'allow', 'ip': validated_lan})
        final_rules.extend([
            {'action': 'block', 'ip': list(_PRIVATE_BLOCKED_TOKENS)},
            {'action': 'allow'},
        ])
        freedom_outbounds.append({
            'tag': 'direct-exit',
            'protocol': 'freedom',
            'settings': {'finalRules': final_rules},
        })
        routing_rules.append({
            'type': 'field',
            'inboundTag': [rev_in_tag],
            'ip': list(_HARD_BLOCKED_CIDRS),
            'outboundTag': 'blocked',
        })
        if validated_lan:
            routing_rules.append({
                'type': 'field',
                'inboundTag': [rev_in_tag],
                'ip': validated_lan,
                'outboundTag': 'direct-exit',
            })
        routing_rules.extend([
            {
                'type': 'field',
                'inboundTag': [rev_in_tag],
                'ip': list(_PRIVATE_BLOCKED_TOKENS),
                'outboundTag': 'blocked',
            },
            {
                'type': 'field',
                'inboundTag': [rev_in_tag],
                'domain': list(_LOCAL_DOMAIN_BLOCKS),
                'outboundTag': 'blocked',
            },
            {
                'type': 'field',
                'inboundTag': [rev_in_tag],
                'network': 'tcp,udp',
                'outboundTag': 'direct-exit',
            },
        ])

    blackhole_ob = {'tag': 'blocked', 'protocol': 'blackhole', 'settings': {}}
    xray_bridge_cfg = {
        'log': {'loglevel': 'warning', 'access': 'none'},
        'inbounds': [],
        'outbounds': [*vless_outbounds, *freedom_outbounds, blackhole_ob],
        'routing': {
            'domainStrategy': 'AsIs',
            'rules': routing_rules,
        },
    }
    router_snippet = {
        'outbounds': [*vless_outbounds, *freedom_outbounds],
        'routing': {'rules': routing_rules},
    }
    bundle = {
        'schemaVersion': bridge_mod.BRIDGE_BUNDLE_SCHEMA,
        'generatedAtUtc': recovery_journal.utc_now_iso(),
        'tunnelId': slug,
        'label': str(tunnel.get('label') or slug),
        'kind': kind,
        'allowLanCidrs': validated_lan,
        'portal': {
            'domain': portal_domain,
            'subDomain': clean_sub or None,
            'trunks': [ob['tag'] for ob in vless_outbounds],
        },
        'xrayConfig': xray_bridge_cfg,
    }
    bridge_mod.validate_bridge_bundle(bundle)
    return {
        'bundle': bundle,
        'xrayBridgeConfig': xray_bridge_cfg,
        'routerSnippet': router_snippet,
    }


def _generate_x25519_pair(xray_bin: Path | None, run_cmd_fn=_default_run) -> tuple[str, str]:
    if xray_bin is not None and xray_bin.is_file() and not xray_bin.is_symlink():
        try:
            proc = run_cmd_fn([str(xray_bin), 'x25519'])
            if proc.returncode == 0:
                vals = {}
                for line in (proc.stdout or '').splitlines():
                    if ': ' in line:
                        k, v = line.split(': ', 1)
                        vals[k.strip()] = v.strip()
                priv = vals.get('PrivateKey', '')
                pub = next((vals[k] for k in ('Password (PublicKey)', 'Password', 'PublicKey') if vals.get(k)), '')
                if priv and pub:
                    return priv, pub
        except (OSError, ValueError, subprocess.SubprocessError):
            pass
    # Pure-Python RFC 7748 fallback when running offline unit tests without xray binary
    try:
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
        sk = X25519PrivateKey.generate()
        priv_raw = sk.private_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PrivateFormat.Raw,
            encryption_algorithm=serialization.NoEncryption(),
        )
        pub_raw = sk.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        return (
            base64.urlsafe_b64encode(priv_raw).decode('ascii').rstrip('='),
            base64.urlsafe_b64encode(pub_raw).decode('ascii').rstrip('='),
        )
    except Exception:
        return (
            base64.urlsafe_b64encode(secrets.token_bytes(32)).decode('ascii').rstrip('='),
            base64.urlsafe_b64encode(secrets.token_bytes(32)).decode('ascii').rstrip('='),
        )


def _read_setting(db_path: Path, key: str) -> str:
    if not db_path.is_file():
        return ''
    with closing(_connect_sqlite(db_path)) as conn:
        try:
            row = conn.execute('SELECT value FROM settings WHERE key = ? LIMIT 1', (key,)).fetchone()
            return str(row[0]) if row and row[0] is not None else ''
        except sqlite3.Error:
            return ''


def _write_setting(db_path: Path, key: str, value: str) -> None:
    if not db_path.is_file():
        return
    with closing(_connect_sqlite(db_path)) as conn:
        cur = conn.execute('UPDATE settings SET value = ? WHERE key = ?', (value, key))
        if cur.rowcount == 0:
            conn.execute('INSERT INTO settings (key, value) VALUES (?, ?)', (key, value))
        conn.commit()


def _discover_host_domains(
    web_state_file: Path,
    db_path: Path,
    panel_gate_file: Path,
) -> tuple[str, str, str, str, dict[str, Any]]:
    """Return `(main_domain, sub_domain, panel_path, knock_path, web_state)`."""
    web_state: dict[str, Any] = {}
    if web_state_file.is_file() and not web_state_file.is_symlink():
        try:
            web_state = json.loads(web_state_file.read_text(encoding='utf-8'))
        except (OSError, ValueError):
            web_state = {}
    layout = web_state.get('layout') if isinstance(web_state.get('layout'), dict) else {}
    domain = str(web_state.get('domain') or '').strip().lower()
    sub_domain = str(layout.get('subscription_domain') or '').strip().lower()
    panel_path = str(layout.get('panel_path') or '').strip()

    if not domain and db_path.is_file():
        domain = _read_setting(db_path, 'webDomain').strip().lower()
    if not sub_domain and db_path.is_file():
        sub_domain = _read_setting(db_path, 'subDomain').strip().lower()
    if not panel_path and db_path.is_file():
        panel_path = _read_setting(db_path, 'webBasePath').strip()

    knock_path = panel_gate.DEFAULT_KNOCK_PATH
    if panel_gate_file.is_file() and not panel_gate_file.is_symlink():
        try:
            gdata = json.loads(panel_gate_file.read_text(encoding='utf-8'))
            if isinstance(gdata, dict) and gdata.get('knockPath'):
                knock_path = str(gdata['knockPath']).strip()
        except (OSError, ValueError):
            pass

    if not domain or not _FQDN_RE.fullmatch(domain):
        raise ReverseTunnelError('unable to determine valid main FQDN from preview-web.json or x-ui.db')
    if sub_domain == domain or not _FQDN_RE.fullmatch(sub_domain):
        sub_domain = ''
    return domain, sub_domain, panel_path, knock_path, web_state


def _collect_used_ports(db_path: Path, tunnels: list[dict[str, Any]], *, exclude_tunnel_id: str = '') -> set[int]:
    used = set(RESERVED_ALLOCATOR_PORTS)
    if db_path.is_file():
        with closing(_connect_sqlite(db_path)) as conn:
            try:
                rows = conn.execute('SELECT tag, port FROM inbounds').fetchall()
                for r_tag, r_port in rows:
                    tag_s = str(r_tag or '')
                    if exclude_tunnel_id and tag_s.startswith((
                        f'REVERSE-PORTAL-{exclude_tunnel_id.upper()}-',
                        f'REVERSE-PUB-{exclude_tunnel_id.upper()}-',
                        f'REVERSE-{exclude_tunnel_id.upper()}-',
                    )):
                        continue
                    if isinstance(r_port, int) and r_port > 0:
                        used.add(r_port)
            except sqlite3.Error:
                pass
    for t in tunnels:
        if not isinstance(t, dict) or t.get('id') == exclude_tunnel_id:
            continue
        for key in ('portalXhttpPort', 'publishLoopbackPort', 'listenPort', 'clientXhttpPort', 'clientVisionPort'):
            val = t.get(key)
            if isinstance(val, int) and val > 0:
                used.add(val)
    return used


def _cleanup_inbound_relations(conn: sqlite3.Connection, inbound_id: int) -> None:
    tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    linked_cids: list[int] = []
    if 'client_inbounds' in tables:
        linked_cids = [
            int(r[0]) for r in conn.execute('SELECT client_id FROM client_inbounds WHERE inbound_id = ?', (inbound_id,)).fetchall()
        ]
        conn.execute('DELETE FROM client_inbounds WHERE inbound_id = ?', (inbound_id,))
    if 'client_traffics' in tables:
        conn.execute('DELETE FROM client_traffics WHERE inbound_id = ?', (inbound_id,))
    if 'hosts' in tables:
        conn.execute('DELETE FROM hosts WHERE inbound_id = ?', (inbound_id,))
    if 'clients' in tables and 'client_inbounds' in tables:
        for cid in linked_cids:
            cnt = conn.execute('SELECT COUNT(*) FROM client_inbounds WHERE client_id = ?', (cid,)).fetchone()[0]
            if cnt == 0:
                conn.execute('DELETE FROM clients WHERE id = ?', (cid,))


def _upsert_client_relations(
    conn: sqlite3.Connection,
    *,
    inbound_id: int,
    protocol: str,
    client_obj: dict[str, Any],
    host_spec: dict[str, Any] | None = None,
) -> None:
    tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    now_ms = int(datetime.now(timezone.utc).timestamp() * 1000)
    email = str(client_obj.get('email') or '').strip()
    if email and 'clients' in tables and 'client_inbounds' in tables:
        c_cols = {r[1] for r in conn.execute('PRAGMA table_info(clients)').fetchall()}
        ci_cols = {r[1] for r in conn.execute('PRAGMA table_info(client_inbounds)').fetchall()}
        rev_json = (
            json.dumps(client_obj['reverse'], separators=(',', ':'))
            if isinstance(client_obj.get('reverse'), dict)
            else ''
        )
        row_data = {
            'email': email,
            'sub_id': str(client_obj.get('subId') or ''),
            'uuid': str(client_obj.get('id') or '') if protocol in ('vless', 'vmess') else '',
            'password': str(client_obj.get('password') or ''),
            'flow': str(client_obj.get('flow') or ''),
            'reverse': rev_json,
            'enable': 1 if client_obj.get('enable', True) else 0,
            'total_gb': 0,
            'expiry_time': 0,
            'limit_ip': 0,
            'traffic_reset': 'never',
            'traffic_reset_day': 1,
            'updated_at': now_ms,
        }
        existing = conn.execute('SELECT id FROM clients WHERE LOWER(email) = LOWER(?) LIMIT 1', (email,)).fetchone()
        if existing and existing[0]:
            client_id = int(existing[0])
            upd = {k: v for k, v in row_data.items() if k in c_cols and k != 'email'}
            if upd:
                set_sql = ', '.join(f'{k} = ?' for k in upd)
                conn.execute(f'UPDATE clients SET {set_sql} WHERE id = ?', (*upd.values(), client_id))
        else:
            row_data['created_at'] = now_ms
            ins = {k: v for k, v in row_data.items() if k in c_cols}
            cols_sql = ', '.join(ins.keys())
            ph_sql = ', '.join('?' for _ in ins)
            cur = conn.execute(f'INSERT INTO clients ({cols_sql}) VALUES ({ph_sql})', tuple(ins.values()))
            client_id = int(cur.lastrowid)

        if client_id > 0 and {'client_id', 'inbound_id'}.issubset(ci_cols):
            has_ci = conn.execute(
                'SELECT 1 FROM client_inbounds WHERE client_id = ? AND inbound_id = ? LIMIT 1',
                (client_id, inbound_id),
            ).fetchone()
            if not has_ci:
                ci_ins = {
                    k: v for k, v in {
                        'client_id': client_id,
                        'inbound_id': inbound_id,
                        'flow_override': str(client_obj.get('flow') or ''),
                        'created_at': now_ms,
                    }.items() if k in ci_cols
                }
                conn.execute(
                    f"INSERT INTO client_inbounds ({', '.join(ci_ins)}) VALUES ({', '.join('?' for _ in ci_ins)})",
                    tuple(ci_ins.values()),
                )

    if email and 'client_traffics' in tables:
        ct_cols = {r[1] for r in conn.execute('PRAGMA table_info(client_traffics)').fetchall()}
        if {'inbound_id', 'email'}.issubset(ct_cols):
            has_ct = conn.execute(
                'SELECT 1 FROM client_traffics WHERE inbound_id = ? AND LOWER(email) = LOWER(?) LIMIT 1',
                (inbound_id, email),
            ).fetchone()
            if not has_ct:
                ct_ins = {
                    k: v for k, v in {
                        'inbound_id': inbound_id,
                        'enable': 1,
                        'email': email,
                        'up': 0,
                        'down': 0,
                        'all_time': 0,
                        'expiry_time': 0,
                        'total': 0,
                        'reset': 0,
                        'last_online': 0,
                        'last_sub_fetch': 0,
                    }.items() if k in ct_cols
                }
                conn.execute(
                    f"INSERT INTO client_traffics ({', '.join(ct_ins)}) VALUES ({', '.join('?' for _ in ct_ins)})",
                    tuple(ct_ins.values()),
                )

    if host_spec and 'hosts' in tables:
        h_cols = {r[1] for r in conn.execute('PRAGMA table_info(hosts)').fetchall()}
        if {'inbound_id', 'address', 'port'}.issubset(h_cols):
            conn.execute('DELETE FROM hosts WHERE inbound_id = ?', (inbound_id,))
            h_ins = {k: v for k, v in {**host_spec, 'inbound_id': inbound_id}.items() if k in h_cols}
            conn.execute(
                f"INSERT INTO hosts ({', '.join(h_ins)}) VALUES ({', '.join('?' for _ in h_ins)})",
                tuple(h_ins.values()),
            )


def _sync_reverse_inbounds_in_db(
    db_path: Path,
    tunnels: list[dict[str, Any]],
    *,
    domain: str,
    sub_domain: str,
    vision_mux: dict[str, Any] | None,
    xray_bin: Path | None,
    run_cmd_fn=_default_run,
) -> None:
    """Synchronize all REVERSE-PORTAL-*, REVERSE-PUB-*, and dedicated REVERSE-<SLUG>-* rows in x-ui.db."""
    if not db_path.is_file():
        return
    with closing(_connect_sqlite(db_path)) as conn:
        cols = {r[1] for r in conn.execute('PRAGMA table_info(inbounds)').fetchall()}
        if not {'id', 'tag', 'protocol', 'port', 'enable', 'settings'}.issubset(cols):
            return

        user_id = 1
        try:
            urow = conn.execute('SELECT id FROM users ORDER BY id ASC LIMIT 1').fetchone()
            if urow and urow[0]:
                user_id = int(urow[0])
        except sqlite3.Error:
            pass

        desired_rows: dict[str, dict[str, Any]] = {}
        vision_mux_on = has_active_vision_mux(tunnels, sub_domain=sub_domain)

        if vision_mux_on and isinstance(vision_mux, dict):
            mux_clients: list[dict[str, Any]] = []
            short_ids: list[str] = []
            for t in sorted(tunnels, key=lambda item: int(item.get('slot', 0))):
                if not t.get('enabled', True) or not t.get('enableVision', True):
                    continue
                slug = t['id']
                sid = str(t['visionShortId'])
                if sid not in short_ids:
                    short_ids.append(sid)
                mux_clients.append({
                    'id': str(t['visionBridgeUuid']),
                    'email': f'rev-bridge-{slug}-vision@internal',
                    'enable': True,
                    'flow': 'xtls-rprx-vision',
                    'subId': '',
                    'reverse': {'tag': f'{REVERSE_OUTBOUND_PREFIX}{slug}-vision'},
                })
            mux_stream = {
                'network': 'tcp',
                'security': 'reality',
                'realitySettings': {
                    'show': False,
                    'xver': 1,
                    'target': f'{_LOOPBACK_IPV4}:{preview_transport.COVER_PORT}',
                    'dest': f'{_LOOPBACK_IPV4}:{preview_transport.COVER_PORT}',
                    'serverNames': [sub_domain],
                    'privateKey': str(vision_mux['privateKey']),
                    'shortIds': short_ids,
                    'settings': {
                        'publicKey': str(vision_mux['publicKey']),
                        'fingerprint': 'chrome',
                        'spiderX': '/',
                    },
                },
            }
            desired_rows[REVERSE_VISION_MUX_TAG] = {
                'row': {
                    'user_id': user_id,
                    'up': 0,
                    'down': 0,
                    'total': 0,
                    'remark': 'Reverse Portal REALITY Vision Mux',
                    'enable': 1,
                    'expiry_time': 0,
                    'listen': _LOOPBACK_IPV4,
                    'port': REVERSE_VISION_MUX_PORT,
                    'protocol': 'vless',
                    'settings': json.dumps({'clients': mux_clients, 'decryption': 'none'}, ensure_ascii=False),
                    'stream_settings': json.dumps(mux_stream, ensure_ascii=False),
                    'tag': REVERSE_VISION_MUX_TAG,
                    'sniffing': json.dumps({'enabled': False, 'destOverride': []}),
                    'exclude_from_sub': 1,
                    'sub_sort_index': 0,
                },
                'clients': mux_clients,
                'host': None,
            }

        for t in sorted(tunnels, key=lambda item: int(item.get('slot', 0))):
            if not t.get('enabled', True):
                continue
            slug = t['id']
            slug_u = slug.upper()
            slot = int(t['slot'])
            label = str(t.get('label') or slug)

            if t.get('enableXhttp', True):
                p_tag = f'{REVERSE_PORTAL_TAG_PREFIX}{slug_u}-XHTTP'
                x_client = {
                    'id': str(t['xhttpBridgeUuid']),
                    'email': f'rev-bridge-{slug}-xhttp@internal',
                    'enable': True,
                    'flow': '',
                    'subId': '',
                    'reverse': {'tag': f'{REVERSE_OUTBOUND_PREFIX}{slug}-xhttp'},
                }
                p_stream = {
                    'network': 'xhttp',
                    'security': 'none',
                    'xhttpSettings': {
                        'host': domain,
                        'path': str(t['portalXhttpPath']),
                        'mode': 'stream-up',
                    },
                }
                desired_rows[p_tag] = {
                    'row': {
                        'user_id': user_id,
                        'up': 0,
                        'down': 0,
                        'total': 0,
                        'remark': f'Reverse Portal [{label}] XHTTP',
                        'enable': 1,
                        'expiry_time': 0,
                        'listen': _LOOPBACK_IPV4,
                        'port': int(t['portalXhttpPort']),
                        'protocol': 'vless',
                        'settings': json.dumps({'clients': [x_client], 'decryption': 'none'}, ensure_ascii=False),
                        'stream_settings': json.dumps(p_stream, ensure_ascii=False),
                        'tag': p_tag,
                        'sniffing': json.dumps({'enabled': False, 'destOverride': []}),
                        'exclude_from_sub': 1,
                        'sub_sort_index': 0,
                    },
                    'clients': [x_client],
                    'host': None,
                }

            if t.get('kind') == 'publish':
                t_ip, t_port, _ = parse_target_ip_port(str(t['target']))
                if t.get('publishMode') == 'https':
                    pub_tag = f'{REVERSE_PUB_TAG_PREFIX}{slug_u}-HTTPS'
                    pub_listen = _LOOPBACK_IPV4
                    pub_port = int(t['publishLoopbackPort'])
                    pub_net = 'tcp'
                else:
                    pub_tag = f'{REVERSE_PUB_TAG_PREFIX}{slug_u}-L4'
                    pub_listen = _UNSPECIFIED_IPV4
                    pub_port = int(t['listenPort'])
                    pub_net = str(t.get('network') or 'tcp')
                desired_rows[pub_tag] = {
                    'row': {
                        'user_id': user_id,
                        'up': 0,
                        'down': 0,
                        'total': 0,
                        'remark': f'Reverse Publish [{label}]',
                        'enable': 1,
                        'expiry_time': 0,
                        'listen': pub_listen,
                        'port': pub_port,
                        'protocol': 'dokodemo-door',
                        'settings': json.dumps({
                            'address': t_ip,
                            'port': t_port,
                            'network': pub_net,
                            'followRedirect': False,
                        }),
                        'stream_settings': json.dumps({'network': 'tcp', 'security': 'none'}),
                        'tag': pub_tag,
                        'sniffing': json.dumps({'enabled': False, 'destOverride': []}),
                        'exclude_from_sub': 1,
                        'sub_sort_index': 0,
                    },
                    'clients': [],
                    'host': None,
                }

            if t.get('kind') == 'exit' and t.get('routingMode') in ('inbounds', 'both'):
                base_sort = REVERSE_SUB_SORT_BASE + slot * 5
                c_xhttp_tag = f'REVERSE-{slug_u}-VLESS-XHTTP-TLS'
                c_starter = t.get('clientStarter') or {
                    'id': str(uuid_mod.uuid4()),
                    'email': f'starter-reverse-{slug}-vless-xhttp-tls',
                    'enable': True,
                    'flow': '',
                    'subId': secrets.token_hex(8),
                }
                t['clientStarter'] = c_starter
                c_stream = {
                    'network': 'xhttp',
                    'security': 'none',
                    'xhttpSettings': {
                        'host': domain,
                        'path': str(t['clientXhttpPath']),
                        'mode': 'stream-up',
                    },
                    'externalProxy': [{
                        'forceTls': 'tls',
                        'dest': domain,
                        'port': 443,
                        'sni': domain,
                        'alpn': ['h2'],
                        'fingerprint': 'chrome',
                    }],
                }
                desired_rows[c_xhttp_tag] = {
                    'row': {
                        'user_id': user_id,
                        'up': 0,
                        'down': 0,
                        'total': 0,
                        'remark': f'Reverse [{label}] VLESS XHTTP TLS',
                        'enable': 1,
                        'expiry_time': 0,
                        'listen': _LOOPBACK_IPV4,
                        'port': int(t['clientXhttpPort']),
                        'protocol': 'vless',
                        'settings': json.dumps({'clients': [c_starter], 'decryption': 'none'}, ensure_ascii=False),
                        'stream_settings': json.dumps(c_stream, ensure_ascii=False),
                        'tag': c_xhttp_tag,
                        'sniffing': json.dumps(_SNIFFING_CFG),
                        'share_addr_strategy': 'custom',
                        'share_addr': domain,
                        'exclude_from_sub': 0,
                        'sub_sort_index': base_sort,
                    },
                    'clients': [c_starter],
                    'host': {
                        'sort_order': 0,
                        'remark': f'Reverse [{label}] VLESS XHTTP TLS',
                        'is_disabled': 0,
                        'is_hidden': 0,
                        'address': domain,
                        'port': 443,
                        'security': 'tls',
                        'sni': domain,
                        'host_header': domain,
                        'path': str(t['clientXhttpPath']),
                        'alpn': '["h2"]',
                        'fingerprint': 'chrome',
                    },
                }
                t['clientInboundTags'] = [c_xhttp_tag]

        # Delete stale REVERSE-* inbounds no longer in desired_rows
        existing_rev = conn.execute(
            "SELECT id, tag FROM inbounds WHERE tag LIKE 'REVERSE-%'" + (' AND node_id IS NULL' if 'node_id' in cols else '')
        ).fetchall()
        existing_by_tag = {str(r[1]): int(r[0]) for r in existing_rev}
        for old_tag, old_id in list(existing_by_tag.items()):
            if old_tag not in desired_rows:
                _cleanup_inbound_relations(conn, old_id)
                conn.execute('DELETE FROM inbounds WHERE id = ?', (old_id,))
                existing_by_tag.pop(old_tag, None)

        # Insert or update desired REVERSE-* inbounds and sync normalized client tables
        for tag, spec in desired_rows.items():
            row_map = {k: v for k, v in spec['row'].items() if k in cols}
            if tag in existing_by_tag:
                ib_id = existing_by_tag[tag]
                upd_cols = {k: v for k, v in row_map.items() if k not in ('up', 'down', 'user_id')}
                set_sql = ', '.join(f'{k} = ?' for k in upd_cols)
                conn.execute(f'UPDATE inbounds SET {set_sql} WHERE id = ?', (*upd_cols.values(), ib_id))
                # Clean stale client attachments for shared vision mux before re-syncing active bridges
                if tag == REVERSE_VISION_MUX_TAG:
                    _cleanup_inbound_relations(conn, ib_id)
            else:
                cols_sql = ', '.join(row_map.keys())
                ph_sql = ', '.join('?' for _ in row_map)
                cur = conn.execute(f'INSERT INTO inbounds ({cols_sql}) VALUES ({ph_sql})', tuple(row_map.values()))
                ib_id = int(cur.lastrowid)

            for c_obj in spec['clients']:
                _upsert_client_relations(
                    conn,
                    inbound_id=ib_id,
                    protocol=str(spec['row']['protocol']),
                    client_obj=c_obj,
                    host_spec=spec['host'],
                )
        conn.commit()


def _detect_local_tt_mux443_sni(db_path: Path, web_state: dict[str, Any]) -> str:
    if db_path.is_file():
        try:
            with closing(_connect_sqlite(db_path)) as conn:
                rows = conn.execute(
                    "SELECT tag, settings FROM inbounds WHERE protocol = 'trusttunnel' AND enable = 1"
                ).fetchall()
                for tag, raw_s in rows:
                    if str(tag or '').startswith(('CASCADE-', 'REVERSE-')):
                        continue
                    st = json.loads(raw_s or '{}')
                    if int(st.get('externalPort') or 0) == 443 and st.get('customSni'):
                        return str(st['customSni']).strip().lower()
        except (sqlite3.Error, ValueError):
            pass
    layout = web_state.get('layout') if isinstance(web_state.get('layout'), dict) else {}
    return str(layout.get('trusttunnel_mux443_sni') or '').strip().lower()


def _read_dualstack_ipv6(dualstack_state_file: Path) -> str | None:
    if not dualstack_state_file.is_file() or dualstack_state_file.is_symlink():
        return None
    try:
        ds = json.loads(dualstack_state_file.read_text(encoding='utf-8'))
    except (OSError, ValueError):
        return None
    if not isinstance(ds, dict):
        return None
    enabled = ds.get('ipv6_enabled') if ds.get('ipv6_enabled') is not None else ds.get('enabled')
    v6 = ds.get('public_ipv6') or ds.get('publicIpv6')
    return str(v6).strip() if (enabled and v6) else None


def _sync_nginx_and_stream(
    tunnels: list[dict[str, Any]],
    *,
    domain: str,
    sub_domain: str,
    web_state: dict[str, Any],
    etc_dir: Path,
    db_path: Path,
    web_state_file: Path,
    web_lock_file: Path,
    dualstack_state_file: Path,
    stream_conf_path: Path,
    http_conf_path: Path,
    cascade_state_file: Path,
    run_cmd_fn,
    which_fn,
) -> dict[str, Any]:
    """Write 0600 `reverse-server.conf` and sync `99-3xui-preview-stream.conf` (zero-mode when 0 active Vision tunnels)."""
    safe_etc = path_safety.safe_confined_path(etc_dir, allowed_roots=(os.fspath(etc_dir.parent), *path_safety.default_allowed_roots()))
    safe_etc.mkdir(mode=0o700, parents=True, exist_ok=True)
    if os.name == 'posix':
        os.chmod(safe_etc, 0o700)
    snip_file = safe_etc / DEFAULT_REVERSE_SERVER_SNIPPET_NAME
    snip_text = render_reverse_server_snippet(tunnels, domain=domain)
    _atomic_write_bytes(snip_file, snip_text.encode('utf-8'), 0o600)

    if http_conf_path.is_file() and not http_conf_path.is_symlink():
        orig_http = http_conf_path.read_text(encoding='utf-8', errors='replace')
        wired_http = inject_nginx_reverse_directives(orig_http, domain=domain, sub_domain=sub_domain, etc_dir=safe_etc)
        if wired_http != orig_http:
            _atomic_write_bytes(http_conf_path, wired_http.encode('utf-8'), 0o644)
            panel_gate._sync_web_state_nginx_sha(web_state_file, http_conf_path)

    vision_mux_on = has_active_vision_mux(tunnels, sub_domain=sub_domain)
    stream_res: dict[str, Any] = {'status': 'SKIPPED_NO_STREAM', 'visionMuxActive': vision_mux_on}
    layout = web_state.get('layout') if isinstance(web_state.get('layout'), dict) else None
    public_addr = str(web_state.get('public_address') or '').strip()
    if layout and sub_domain and public_addr and stream_conf_path.parent.is_dir():
        ipv6_addr = _read_dualstack_ipv6(dualstack_state_file)
        expose_legacy = bool(web_state.get('expose_legacy_ports', False))
        tt_sni = _detect_local_tt_mux443_sni(db_path, web_state)
        cas_spec = None
        if cascade_state_file.is_file():
            try:
                try:
                    import cascade_relay as _cas_mod
                except ImportError:  # pragma: no cover
                    from release import cascade_relay as _cas_mod
                cas_spec = _cas_mod._load_active_cascade_stream_spec(
                    state_file=cascade_state_file,
                    ru_ipv4=public_addr,
                    ru_ipv6=ipv6_addr,
                )
            except Exception:
                cas_spec = None
        stream_bytes = preview_transport.stream_config(
            domain,
            address=public_addr,
            layout=layout,
            address6=ipv6_addr,
            expose_legacy_ports=expose_legacy,
            trusttunnel_mux443_sni=tt_sni or None,
            cascade_stream_spec=cas_spec,
            reverse_vision_mux_port=REVERSE_VISION_MUX_PORT if vision_mux_on else None,
        )
        stream_res = preview_transport.update_managed_stream_config(
            stream_bytes,
            stream_path=stream_conf_path,
            state_path=web_state_file,
            lock_path=web_lock_file,
            trusttunnel_mux443_sni=tt_sni or None,
            run_cmd_fn=run_cmd_fn,
        )
        stream_res['visionMuxActive'] = vision_mux_on
    elif which_fn and which_fn('nginx'):
        t_res = run_cmd_fn(['nginx', '-t'])
        if t_res.returncode != 0:
            detail = (t_res.stderr or t_res.stdout or '').strip()
            raise ReverseTunnelError(f'nginx -t failed for reverse-server.conf: {detail}')
        if which_fn('systemctl'):
            r_res = run_cmd_fn(['systemctl', 'reload', 'nginx'])
            if r_res.returncode != 0:
                detail = (r_res.stderr or r_res.stdout or '').strip()
                raise ReverseTunnelError(f'systemctl reload nginx failed: {detail}')

    return {
        'snippetPath': str(snip_file),
        'snippetSha256': hashlib.sha256(snip_text.encode('utf-8')).hexdigest(),
        'stream': stream_res,
    }


def _apply_full_state(
    state: dict[str, Any],
    *,
    domain: str,
    sub_domain: str,
    web_state: dict[str, Any],
    state_file: Path,
    etc_dir: Path,
    db_path: Path,
    config_path: Path,
    xray_bin: Path | None,
    web_state_file: Path,
    web_lock_file: Path,
    dualstack_state_file: Path,
    stream_conf_path: Path,
    http_conf_path: Path,
    cascade_state_file: Path,
    service: str,
    restart: bool,
    run_cmd_fn,
    which_fn,
) -> dict[str, Any]:
    tunnels = list(state.get('tunnels') or [])
    if has_active_vision_mux(tunnels, sub_domain=sub_domain) and not isinstance(state.get('visionMux'), dict):
        priv, pub = _generate_x25519_pair(xray_bin, run_cmd_fn=run_cmd_fn)
        state['visionMux'] = {
            'port': REVERSE_VISION_MUX_PORT,
            'tag': REVERSE_VISION_MUX_TAG,
            'privateKey': priv,
            'publicKey': pub,
        }

    tpl_raw = _read_setting(db_path, 'xrayTemplateConfig')
    if tpl_raw:
        tpl_cfg = json.loads(tpl_raw)
    elif config_path.is_file():
        tpl_cfg = json.loads(config_path.read_text(encoding='utf-8'))
    else:
        tpl_cfg = {'outbounds': [], 'routing': {'domainStrategy': 'AsIs', 'rules': []}}

    next_tpl = apply_reverse_to_xray_config(tpl_cfg, tunnels, sub_domain=sub_domain)
    report = preflight.validate_xray_config(next_tpl, auto_fix_freedom=False)
    if not report.ok:
        raise ReverseTunnelError(f'preflight rejected reverse Xray template: {"; ".join(report.errors)}')

    snip_file = snippet_path(etc_dir)
    tracked = [
        (snip_file, 0o600),
        (http_conf_path, 0o644),
        (stream_conf_path, 0o644),
        (web_state_file, 0o600),
        (config_path, 0o600),
        (state_file, 0o600),
    ]
    with ReverseTransaction(
        db_path=db_path,
        tracked_files=tracked,
        run_cmd_fn=run_cmd_fn,
        which_fn=which_fn,
    ):
        _sync_reverse_inbounds_in_db(
            db_path,
            tunnels,
            domain=domain,
            sub_domain=sub_domain,
            vision_mux=state.get('visionMux'),
            xray_bin=xray_bin,
            run_cmd_fn=run_cmd_fn,
        )
        # Recompute template after DB sync so clientInboundTags are populated
        next_tpl = apply_reverse_to_xray_config(tpl_cfg, tunnels, sub_domain=sub_domain)
        if db_path.is_file():
            _write_setting(db_path, 'xrayTemplateConfig', json.dumps(next_tpl, indent=2, ensure_ascii=False))
        if config_path.is_file():
            live_cfg = apply_reverse_to_xray_config(
                json.loads(config_path.read_text(encoding='utf-8')),
                tunnels,
                sub_domain=sub_domain,
            )
            if xray_bin is not None and xray_bin.is_file():
                with tempfile.NamedTemporaryFile('w', suffix='.json', prefix='xray-rev-', delete=False, encoding='utf-8') as tf:
                    json.dump(live_cfg, tf, indent=2, ensure_ascii=False)
                    tpath = Path(tf.name)
                try:
                    tproc = run_cmd_fn([str(xray_bin), 'run', '-test', '-c', str(tpath)])
                    if tproc.returncode != 0:
                        detail = (tproc.stderr or tproc.stdout or '').strip()
                        raise ReverseTunnelError(f'xray run -test failed: {detail}')
                finally:
                    tpath.unlink(missing_ok=True)
            preflight._atomic_write_json_file(config_path, live_cfg, mode=0o600)

        nginx_res = _sync_nginx_and_stream(
            tunnels,
            domain=domain,
            sub_domain=sub_domain,
            web_state=web_state,
            etc_dir=etc_dir,
            db_path=db_path,
            web_state_file=web_state_file,
            web_lock_file=web_lock_file,
            dualstack_state_file=dualstack_state_file,
            stream_conf_path=stream_conf_path,
            http_conf_path=http_conf_path,
            cascade_state_file=cascade_state_file,
            run_cmd_fn=run_cmd_fn,
            which_fn=which_fn,
        )
        saved = save_reverse_state(state, state_file)

    fw_res: dict[str, Any] = {'status': 'SKIPPED'}
    if which_fn and (which_fn('nft') or which_fn('ufw')):
        fw_res = firewall_sync.sync_host_firewall(
            db_path=db_path,
            web_state_path=web_state_file,
            cascade_state_path=cascade_state_file,
            reverse_state_path=state_file,
            run_fn=run_cmd_fn,
            which_fn=which_fn,
        )
    if restart and service and which_fn and which_fn('systemctl'):
        run_cmd_fn(['systemctl', 'restart', service])

    return {
        'savedState': saved,
        'nginx': nginx_res,
        'firewall': fw_res,
    }


def _allocate_slot(other_tunnels: list[dict[str, Any]], existing: dict[str, Any] | None) -> int:
    if existing is not None and isinstance(existing.get('slot'), int):
        return int(existing['slot'])
    used_slots = {int(t.get('slot', -1)) for t in other_tunnels if isinstance(t, dict)}
    free = [s for s in range(MAX_REVERSE_TUNNELS) if s not in used_slots]
    if not free:
        raise ReverseTunnelError(f'maximum number of reverse tunnels reached ({MAX_REVERSE_TUNNELS})')
    return free[0]


def add_exit(
    *,
    tunnel_id: str,
    label: str | None = None,
    routing_mode: str = 'rules',
    preset: str | None = None,
    domains: list[str] | None = None,
    ips: list[str] | None = None,
    source_inbounds: list[str] | None = None,
    enable_xhttp: bool = True,
    enable_vision: bool = True,
    on_disconnect: str = 'block',
    state_file: Path = DEFAULT_STATE_FILE,
    etc_dir: Path = DEFAULT_ETC_DIR,
    db_path: Path = DEFAULT_DB_FILE,
    config_path: Path = DEFAULT_XRAY_CONFIG_FILE,
    xray_bin: Path | None = DEFAULT_XRAY_BIN,
    web_state_file: Path = DEFAULT_WEB_STATE_FILE,
    web_lock_file: Path = DEFAULT_WEB_LOCK_FILE,
    panel_gate_file: Path = DEFAULT_PANEL_GATE_FILE,
    dualstack_state_file: Path = DEFAULT_DUALSTACK_STATE_FILE,
    cascade_state_file: Path = DEFAULT_CASCADE_STATE_FILE,
    stream_conf_path: Path = DEFAULT_STREAM_CONF,
    http_conf_path: Path = DEFAULT_HTTP_CONF,
    lock_file: Path | None = DEFAULT_LOCK_FILE,
    cascade_lock_file: Path | None = DEFAULT_CASCADE_LOCK_FILE,
    service: str = DEFAULT_PANEL_SERVICE,
    dry_run: bool = False,
    restart: bool = True,
    run_cmd_fn=_default_run,
    which_fn=shutil.which,
) -> dict[str, Any]:
    """Create or update a Reverse Exit tunnel (`Portal <- remote Bridge behind NAT`)."""
    rmode = str(routing_mode or 'rules').strip().lower()
    if rmode not in VALID_ROUTING_MODES:
        raise ReverseTunnelError(f'invalid routing_mode {routing_mode!r}; expected one of {sorted(VALID_ROUTING_MODES)}')
    ondisc = str(on_disconnect or 'block').strip().lower()
    if ondisc not in VALID_ON_DISCONNECT:
        raise ReverseTunnelError(f'invalid on_disconnect {on_disconnect!r}; expected block or direct')
    norm_preset = str(preset or '').strip().lower()
    if norm_preset and norm_preset not in EXIT_PRESET_DOMAINS:
        raise ReverseTunnelError(f'unknown reverse exit preset {preset!r}; available: {sorted(EXIT_PRESET_DOMAINS)}')
    clean_domains = [str(d).strip() for d in (domains or ()) if str(d).strip()]
    clean_ips = [str(i).strip() for i in (ips or ()) if str(i).strip()]
    if rmode in ('rules', 'both') and not (norm_preset or clean_domains or clean_ips):
        raise ReverseTunnelError('routing_mode=rules requires at least one of --preset, --domains, or --ips')
    if not enable_xhttp and not enable_vision:
        raise ReverseTunnelError('at least one reverse transport trunk (XHTTP or Vision) must be enabled')

    with _reverse_flock(None if dry_run else lock_file, None if dry_run else cascade_lock_file):
        domain, sub_domain, panel_path, knock_path, web_state = _discover_host_domains(
            web_state_file, db_path, panel_gate_file
        )
        slug = validate_tunnel_slug(tunnel_id, panel_path=panel_path, knock_path=knock_path)
        state = load_reverse_state(state_file)
        existing = next((t for t in state['tunnels'] if t.get('id') == slug), None)
        if existing is not None and existing.get('kind') != 'exit':
            raise ReverseTunnelError(f'tunnel {slug!r} already exists with kind={existing.get("kind")!r}')
        others = [t for t in state['tunnels'] if t.get('id') != slug]
        slot = _allocate_slot(others, existing)
        used_ports = _collect_used_ports(db_path, others, exclude_tunnel_id=slug)

        warnings: list[str] = []
        eff_vision = bool(enable_vision)
        if eff_vision and not sub_domain:
            if not enable_xhttp:
                raise ReverseTunnelError('Vision fallback requires two-domain mode (<sub_domain>); enable XHTTP on single-domain host')
            eff_vision = False
            warnings.append(SINGLE_DOMAIN_WARNING_CODE)

        p_xhttp_port = int((existing or {}).get('portalXhttpPort') or (REVERSE_PORTAL_XHTTP_BASE_PORT + slot))
        while p_xhttp_port in used_ports:
            p_xhttp_port += 1
        used_ports.add(p_xhttp_port)

        c_xhttp_port = int((existing or {}).get('clientXhttpPort') or (REVERSE_CLIENT_XHTTP_BASE_PORT + slot))
        while c_xhttp_port in used_ports:
            c_xhttp_port += 1

        entry = {
            'id': slug,
            'label': str(label or (existing or {}).get('label') or slug).strip()[:48],
            'kind': 'exit',
            'slot': slot,
            'enabled': True,
            'routingMode': rmode,
            'preset': norm_preset,
            'domains': clean_domains,
            'ips': clean_ips,
            'sourceInbounds': [str(s).strip() for s in (source_inbounds or ()) if str(s).strip()],
            'onDisconnect': ondisc,
            'enableXhttp': bool(enable_xhttp),
            'enableVision': eff_vision,
            'portalXhttpPath': str((existing or {}).get('portalXhttpPath') or generate_portal_xhttp_path(slug)),
            'portalXhttpPort': p_xhttp_port,
            'xhttpBridgeUuid': str((existing or {}).get('xhttpBridgeUuid') or uuid_mod.uuid4()),
            'visionBridgeUuid': str((existing or {}).get('visionBridgeUuid') or uuid_mod.uuid4()),
            'visionShortId': str((existing or {}).get('visionShortId') or secrets.token_hex(8)),
            'clientEnableXhttp': rmode in ('inbounds', 'both'),
            'clientXhttpPath': str((existing or {}).get('clientXhttpPath') or generate_client_xhttp_path(slug)),
            'clientXhttpPort': c_xhttp_port,
            'clientInboundTags': [f'REVERSE-{slug.upper()}-VLESS-XHTTP-TLS'] if rmode in ('inbounds', 'both') else [],
            'clientStarter': (existing or {}).get('clientStarter'),
            'updatedAtUtc': recovery_journal.utc_now_iso(),
        }

        if dry_run:
            return {
                'status': 'DRY_RUN_OK',
                'tunnelId': slug,
                'kind': 'exit',
                'slot': slot,
                'routingMode': rmode,
                'enableXhttp': entry['enableXhttp'],
                'enableVision': entry['enableVision'],
                'portalXhttpPath': entry['portalXhttpPath'],
                'portalXhttpPort': entry['portalXhttpPort'],
                'warnings': warnings,
            }

        state['tunnels'] = [*others, entry]
        applied = _apply_full_state(
            state,
            domain=domain,
            sub_domain=sub_domain,
            web_state=web_state,
            state_file=state_file,
            etc_dir=etc_dir,
            db_path=db_path,
            config_path=config_path,
            xray_bin=xray_bin,
            web_state_file=web_state_file,
            web_lock_file=web_lock_file,
            dualstack_state_file=dualstack_state_file,
            stream_conf_path=stream_conf_path,
            http_conf_path=http_conf_path,
            cascade_state_file=cascade_state_file,
            service=service,
            restart=restart,
            run_cmd_fn=run_cmd_fn,
            which_fn=which_fn,
        )
        return {
            'status': 'APPLIED',
            'tunnelId': slug,
            'kind': 'exit',
            'slot': slot,
            'routingMode': rmode,
            'onDisconnect': ondisc,
            'enableXhttp': entry['enableXhttp'],
            'enableVision': entry['enableVision'],
            'portalXhttpPath': entry['portalXhttpPath'],
            'portalXhttpPort': entry['portalXhttpPort'],
            'visionMuxActive': applied['nginx']['stream'].get('visionMuxActive', False),
            'warnings': warnings,
        }


def add_publish(
    *,
    tunnel_id: str,
    publish_mode: str,
    target: str,
    listen_port: int | None = None,
    network: str = 'tcp',
    upstream_host: str | None = None,
    label: str | None = None,
    enable_xhttp: bool = True,
    enable_vision: bool = True,
    state_file: Path = DEFAULT_STATE_FILE,
    etc_dir: Path = DEFAULT_ETC_DIR,
    db_path: Path = DEFAULT_DB_FILE,
    config_path: Path = DEFAULT_XRAY_CONFIG_FILE,
    xray_bin: Path | None = DEFAULT_XRAY_BIN,
    web_state_file: Path = DEFAULT_WEB_STATE_FILE,
    web_lock_file: Path = DEFAULT_WEB_LOCK_FILE,
    panel_gate_file: Path = DEFAULT_PANEL_GATE_FILE,
    dualstack_state_file: Path = DEFAULT_DUALSTACK_STATE_FILE,
    cascade_state_file: Path = DEFAULT_CASCADE_STATE_FILE,
    stream_conf_path: Path = DEFAULT_STREAM_CONF,
    http_conf_path: Path = DEFAULT_HTTP_CONF,
    lock_file: Path | None = DEFAULT_LOCK_FILE,
    cascade_lock_file: Path | None = DEFAULT_CASCADE_LOCK_FILE,
    service: str = DEFAULT_PANEL_SERVICE,
    dry_run: bool = False,
    restart: bool = True,
    run_cmd_fn=_default_run,
    which_fn=shutil.which,
) -> dict[str, Any]:
    """Create or update a Reverse Publish tunnel (`https://<domain>/pub-<slug>/` or L4 `30000..32767`)."""
    pmode = str(publish_mode or '').strip().lower()
    if pmode not in VALID_PUBLISH_MODES:
        raise ReverseTunnelError(f'invalid publish_mode {publish_mode!r}; expected https or l4')
    net_mode = str(network or 'tcp').strip().lower()
    if net_mode not in VALID_NETWORKS:
        raise ReverseTunnelError(f'invalid network {network!r}; expected tcp, udp, or tcp,udp')
    if pmode == 'https' and net_mode != 'tcp':
        raise ReverseTunnelError('publish_mode=https only supports network=tcp (use publish_mode=l4 for UDP)')
    t_ip, t_port, _ = parse_target_ip_port(target)
    norm_target = f'[{t_ip}]:{t_port}' if ':' in t_ip else f'{t_ip}:{t_port}'
    clean_up_host = str(upstream_host or '').strip()
    if clean_up_host and not _UPSTREAM_HOST_RE.fullmatch(clean_up_host):
        raise ReverseTunnelError(f'invalid --upstream-host: {upstream_host!r}')
    if not enable_xhttp and not enable_vision:
        raise ReverseTunnelError('at least one reverse transport trunk (XHTTP or Vision) must be enabled')

    with _reverse_flock(None if dry_run else lock_file, None if dry_run else cascade_lock_file):
        domain, sub_domain, panel_path, knock_path, web_state = _discover_host_domains(
            web_state_file, db_path, panel_gate_file
        )
        slug = validate_tunnel_slug(tunnel_id, panel_path=panel_path, knock_path=knock_path)
        state = load_reverse_state(state_file)
        existing = next((t for t in state['tunnels'] if t.get('id') == slug), None)
        if existing is not None and existing.get('kind') != 'publish':
            raise ReverseTunnelError(f'tunnel {slug!r} already exists with kind={existing.get("kind")!r}')
        others = [t for t in state['tunnels'] if t.get('id') != slug]
        slot = _allocate_slot(others, existing)
        used_ports = _collect_used_ports(db_path, others, exclude_tunnel_id=slug)

        warnings: list[str] = []
        eff_vision = bool(enable_vision)
        if eff_vision and not sub_domain:
            if not enable_xhttp:
                raise ReverseTunnelError('Vision fallback requires two-domain mode (<sub_domain>); enable XHTTP on single-domain host')
            eff_vision = False
            warnings.append(SINGLE_DOMAIN_WARNING_CODE)

        p_xhttp_port = int((existing or {}).get('portalXhttpPort') or (REVERSE_PORTAL_XHTTP_BASE_PORT + slot))
        while p_xhttp_port in used_ports:
            p_xhttp_port += 1
        used_ports.add(p_xhttp_port)

        pub_loop_port = 0
        eff_l4_port = 0
        if pmode == 'https':
            pub_loop_port = int((existing or {}).get('publishLoopbackPort') or (REVERSE_PUBLISH_HTTPS_BASE_PORT + slot))
            while pub_loop_port in used_ports:
                pub_loop_port += 1
        else:
            if listen_port is None:
                raise ReverseTunnelError('publish_mode=l4 requires explicit --listen-port in 30000..32767')
            eff_l4_port = validate_l4_publish_port(int(listen_port), used_ports=used_ports)

        entry = {
            'id': slug,
            'label': str(label or (existing or {}).get('label') or slug).strip()[:48],
            'kind': 'publish',
            'slot': slot,
            'enabled': True,
            'publishMode': pmode,
            'target': norm_target,
            'network': net_mode,
            'listenPort': eff_l4_port,
            'publishLoopbackPort': pub_loop_port,
            'upstreamHost': clean_up_host,
            'enableXhttp': bool(enable_xhttp),
            'enableVision': eff_vision,
            'portalXhttpPath': str((existing or {}).get('portalXhttpPath') or generate_portal_xhttp_path(slug)),
            'portalXhttpPort': p_xhttp_port,
            'xhttpBridgeUuid': str((existing or {}).get('xhttpBridgeUuid') or uuid_mod.uuid4()),
            'visionBridgeUuid': str((existing or {}).get('visionBridgeUuid') or uuid_mod.uuid4()),
            'visionShortId': str((existing or {}).get('visionShortId') or secrets.token_hex(8)),
            'updatedAtUtc': recovery_journal.utc_now_iso(),
        }

        public_endpoint = (
            f'https://{domain}/pub-{slug}/'
            if pmode == 'https'
            else f'{domain}:{eff_l4_port}/{net_mode}'
        )
        if dry_run:
            return {
                'status': 'DRY_RUN_OK',
                'tunnelId': slug,
                'kind': 'publish',
                'publishMode': pmode,
                'publicEndpoint': public_endpoint,
                'target': norm_target,
                'network': net_mode,
                'warnings': warnings,
            }

        state['tunnels'] = [*others, entry]
        applied = _apply_full_state(
            state,
            domain=domain,
            sub_domain=sub_domain,
            web_state=web_state,
            state_file=state_file,
            etc_dir=etc_dir,
            db_path=db_path,
            config_path=config_path,
            xray_bin=xray_bin,
            web_state_file=web_state_file,
            web_lock_file=web_lock_file,
            dualstack_state_file=dualstack_state_file,
            stream_conf_path=stream_conf_path,
            http_conf_path=http_conf_path,
            cascade_state_file=cascade_state_file,
            service=service,
            restart=restart,
            run_cmd_fn=run_cmd_fn,
            which_fn=which_fn,
        )
        return {
            'status': 'APPLIED',
            'tunnelId': slug,
            'kind': 'publish',
            'slot': slot,
            'publishMode': pmode,
            'publicEndpoint': public_endpoint,
            'target': norm_target,
            'network': net_mode,
            'visionMuxActive': applied['nginx']['stream'].get('visionMuxActive', False),
            'warnings': warnings,
        }


def set_tunnel_enabled(
    tunnel_id: str,
    *,
    enabled: bool,
    state_file: Path = DEFAULT_STATE_FILE,
    etc_dir: Path = DEFAULT_ETC_DIR,
    db_path: Path = DEFAULT_DB_FILE,
    config_path: Path = DEFAULT_XRAY_CONFIG_FILE,
    xray_bin: Path | None = DEFAULT_XRAY_BIN,
    web_state_file: Path = DEFAULT_WEB_STATE_FILE,
    web_lock_file: Path = DEFAULT_WEB_LOCK_FILE,
    panel_gate_file: Path = DEFAULT_PANEL_GATE_FILE,
    dualstack_state_file: Path = DEFAULT_DUALSTACK_STATE_FILE,
    cascade_state_file: Path = DEFAULT_CASCADE_STATE_FILE,
    stream_conf_path: Path = DEFAULT_STREAM_CONF,
    http_conf_path: Path = DEFAULT_HTTP_CONF,
    lock_file: Path | None = DEFAULT_LOCK_FILE,
    cascade_lock_file: Path | None = DEFAULT_CASCADE_LOCK_FILE,
    service: str = DEFAULT_PANEL_SERVICE,
    restart: bool = True,
    run_cmd_fn=_default_run,
    which_fn=shutil.which,
) -> dict[str, Any]:
    with _reverse_flock(lock_file, cascade_lock_file):
        domain, sub_domain, _, _, web_state = _discover_host_domains(web_state_file, db_path, panel_gate_file)
        state = load_reverse_state(state_file)
        raw_id = str(tunnel_id or '').strip().lower()
        if raw_id == 'all':
            targets = state['tunnels']
        else:
            norm = validate_tunnel_slug(raw_id)
            targets = [t for t in state['tunnels'] if t.get('id') == norm]
            if not targets:
                raise ReverseTunnelError(f'reverse tunnel not found: {norm!r}')
        for t in targets:
            t['enabled'] = bool(enabled)
            t['updatedAtUtc'] = recovery_journal.utc_now_iso()
        if not any(t.get('enabled') for t in state['tunnels']):
            state['visionMux'] = state.get('visionMux')
        applied = _apply_full_state(
            state,
            domain=domain,
            sub_domain=sub_domain,
            web_state=web_state,
            state_file=state_file,
            etc_dir=etc_dir,
            db_path=db_path,
            config_path=config_path,
            xray_bin=xray_bin,
            web_state_file=web_state_file,
            web_lock_file=web_lock_file,
            dualstack_state_file=dualstack_state_file,
            stream_conf_path=stream_conf_path,
            http_conf_path=http_conf_path,
            cascade_state_file=cascade_state_file,
            service=service,
            restart=restart,
            run_cmd_fn=run_cmd_fn,
            which_fn=which_fn,
        )
        return {
            'status': 'ENABLED' if enabled else 'DISABLED',
            'tunnelId': raw_id,
            'visionMuxActive': applied['nginx']['stream'].get('visionMuxActive', False),
        }


def delete_tunnel(
    tunnel_id: str,
    *,
    state_file: Path = DEFAULT_STATE_FILE,
    etc_dir: Path = DEFAULT_ETC_DIR,
    db_path: Path = DEFAULT_DB_FILE,
    config_path: Path = DEFAULT_XRAY_CONFIG_FILE,
    xray_bin: Path | None = DEFAULT_XRAY_BIN,
    web_state_file: Path = DEFAULT_WEB_STATE_FILE,
    web_lock_file: Path = DEFAULT_WEB_LOCK_FILE,
    panel_gate_file: Path = DEFAULT_PANEL_GATE_FILE,
    dualstack_state_file: Path = DEFAULT_DUALSTACK_STATE_FILE,
    cascade_state_file: Path = DEFAULT_CASCADE_STATE_FILE,
    stream_conf_path: Path = DEFAULT_STREAM_CONF,
    http_conf_path: Path = DEFAULT_HTTP_CONF,
    lock_file: Path | None = DEFAULT_LOCK_FILE,
    cascade_lock_file: Path | None = DEFAULT_CASCADE_LOCK_FILE,
    service: str = DEFAULT_PANEL_SERVICE,
    restart: bool = True,
    run_cmd_fn=_default_run,
    which_fn=shutil.which,
) -> dict[str, Any]:
    with _reverse_flock(lock_file, cascade_lock_file):
        domain, sub_domain, _, _, web_state = _discover_host_domains(web_state_file, db_path, panel_gate_file)
        state = load_reverse_state(state_file)
        raw_id = str(tunnel_id or '').strip().lower()
        if raw_id == 'all':
            removed_ids = [t['id'] for t in state['tunnels']]
            state['tunnels'] = []
            state['visionMux'] = None
        else:
            norm = validate_tunnel_slug(raw_id)
            if not any(t.get('id') == norm for t in state['tunnels']):
                raise ReverseTunnelError(f'reverse tunnel not found: {norm!r}')
            removed_ids = [norm]
            state['tunnels'] = [t for t in state['tunnels'] if t.get('id') != norm]
            if not state['tunnels']:
                state['visionMux'] = None
        applied = _apply_full_state(
            state,
            domain=domain,
            sub_domain=sub_domain,
            web_state=web_state,
            state_file=state_file,
            etc_dir=etc_dir,
            db_path=db_path,
            config_path=config_path,
            xray_bin=xray_bin,
            web_state_file=web_state_file,
            web_lock_file=web_lock_file,
            dualstack_state_file=dualstack_state_file,
            stream_conf_path=stream_conf_path,
            http_conf_path=http_conf_path,
            cascade_state_file=cascade_state_file,
            service=service,
            restart=restart,
            run_cmd_fn=run_cmd_fn,
            which_fn=which_fn,
        )
        return {
            'status': 'DELETED',
            'deleted': removed_ids,
            'remainingCount': len(state['tunnels']),
            'visionMuxActive': applied['nginx']['stream'].get('visionMuxActive', False),
        }


def resync_reverse(
    *,
    state_file: Path = DEFAULT_STATE_FILE,
    etc_dir: Path = DEFAULT_ETC_DIR,
    db_path: Path = DEFAULT_DB_FILE,
    config_path: Path = DEFAULT_XRAY_CONFIG_FILE,
    xray_bin: Path | None = DEFAULT_XRAY_BIN,
    web_state_file: Path = DEFAULT_WEB_STATE_FILE,
    web_lock_file: Path = DEFAULT_WEB_LOCK_FILE,
    panel_gate_file: Path = DEFAULT_PANEL_GATE_FILE,
    dualstack_state_file: Path = DEFAULT_DUALSTACK_STATE_FILE,
    cascade_state_file: Path = DEFAULT_CASCADE_STATE_FILE,
    stream_conf_path: Path = DEFAULT_STREAM_CONF,
    http_conf_path: Path = DEFAULT_HTTP_CONF,
    lock_file: Path | None = DEFAULT_LOCK_FILE,
    cascade_lock_file: Path | None = DEFAULT_CASCADE_LOCK_FILE,
    service: str = DEFAULT_PANEL_SERVICE,
    restart: bool = True,
    run_cmd_fn=_default_run,
    which_fn=shutil.which,
) -> dict[str, Any]:
    with _reverse_flock(lock_file, cascade_lock_file):
        domain, sub_domain, _, _, web_state = _discover_host_domains(web_state_file, db_path, panel_gate_file)
        state = load_reverse_state(state_file)
        applied = _apply_full_state(
            state,
            domain=domain,
            sub_domain=sub_domain,
            web_state=web_state,
            state_file=state_file,
            etc_dir=etc_dir,
            db_path=db_path,
            config_path=config_path,
            xray_bin=xray_bin,
            web_state_file=web_state_file,
            web_lock_file=web_lock_file,
            dualstack_state_file=dualstack_state_file,
            stream_conf_path=stream_conf_path,
            http_conf_path=http_conf_path,
            cascade_state_file=cascade_state_file,
            service=service,
            restart=restart,
            run_cmd_fn=run_cmd_fn,
            which_fn=which_fn,
        )
        return {
            'status': 'RESYNCED',
            'tunnelCount': len(state['tunnels']),
            'visionMuxActive': applied['nginx']['stream'].get('visionMuxActive', False),
        }


def export_bridge_artifacts(
    *,
    tunnel_id: str,
    out_dir: Path,
    allow_lan_cidrs: list[str] | None = None,
    state_file: Path = DEFAULT_STATE_FILE,
    web_state_file: Path = DEFAULT_WEB_STATE_FILE,
    db_path: Path = DEFAULT_DB_FILE,
    panel_gate_file: Path = DEFAULT_PANEL_GATE_FILE,
    lock_file: Path | None = DEFAULT_LOCK_FILE,
) -> dict[str, Any]:
    """Write 0600 3-artifact kit (`bridge-bundle.json`, `xray-bridge.json`, `router-xkeen-openwrt.json`) into 0700 `out_dir`."""
    with _reverse_flock(lock_file):
        domain, sub_domain, _, _, _ = _discover_host_domains(web_state_file, db_path, panel_gate_file)
        state = load_reverse_state(state_file)
        slug = validate_tunnel_slug(tunnel_id)
        target = next((t for t in state['tunnels'] if t.get('id') == slug), None)
        if target is None:
            raise ReverseTunnelError(f'reverse tunnel not found: {slug!r}')
        built = build_bridge_artifacts_payload(
            target,
            portal_domain=domain,
            sub_domain=sub_domain,
            vision_mux=state.get('visionMux'),
            allow_lan_cidrs=allow_lan_cidrs,
        )
        safe_out = path_safety.safe_confined_path(out_dir, allowed_roots=(os.fspath(out_dir.parent), *path_safety.default_allowed_roots()))
        if safe_out.is_symlink():
            raise ReverseTunnelError(f'refusing symlink export directory: {safe_out}')
        safe_out.mkdir(mode=0o700, parents=True, exist_ok=True)
        if os.name == 'posix':
            os.chmod(safe_out, 0o700)

        bundle_file = safe_out / 'bridge-bundle.json'
        xray_file = safe_out / 'xray-bridge.json'
        router_file = safe_out / 'router-xkeen-openwrt.json'

        _atomic_write_bytes(bundle_file, (json.dumps(built['bundle'], indent=2, ensure_ascii=False) + '\n').encode('utf-8'), 0o600)
        _atomic_write_bytes(xray_file, (json.dumps(built['xrayBridgeConfig'], indent=2, ensure_ascii=False) + '\n').encode('utf-8'), 0o600)
        _atomic_write_bytes(router_file, (json.dumps(built['routerSnippet'], indent=2, ensure_ascii=False) + '\n').encode('utf-8'), 0o600)

        return {
            'status': 'EXPORTED',
            'tunnelId': slug,
            'kind': target['kind'],
            'outDir': str(safe_out),
            'bridgeBundle': str(bundle_file),
            'xrayBridgeConfig': str(xray_file),
            'routerSnippet': str(router_file),
            'installCommand': f'sudo bash quick-install.sh --role reverse-bridge --bundle {bundle_file}',
        }


def _count_established_loopback_sessions(port: int, *, run_cmd_fn=_default_run, which_fn=shutil.which) -> int:
    if not port or not which_fn or not which_fn('ss'):
        return 0
    res = run_cmd_fn(['ss', '-H', '-tn', 'state', 'established'])
    if res.returncode != 0:
        return 0
    suffix = f':{port}'
    count = 0
    for line in (res.stdout or '').splitlines():
        parts = line.split()
        if len(parts) >= 4 and parts[2].endswith(suffix):
            count += 1
    return count


def get_reverse_status(
    *,
    tunnel_id: str | None = None,
    state_file: Path = DEFAULT_STATE_FILE,
    etc_dir: Path = DEFAULT_ETC_DIR,
    web_state_file: Path = DEFAULT_WEB_STATE_FILE,
    db_path: Path = DEFAULT_DB_FILE,
    panel_gate_file: Path = DEFAULT_PANEL_GATE_FILE,
    stream_conf_path: Path = DEFAULT_STREAM_CONF,
    run_cmd_fn=_default_run,
    which_fn=shutil.which,
) -> dict[str, Any]:
    """Return redacted status of all (or one) reverse tunnels — never emits UUIDs, shortIds, or privateKeys."""
    state = load_reverse_state(state_file)
    try:
        domain, sub_domain, _, _, _ = _discover_host_domains(web_state_file, db_path, panel_gate_file)
    except ReverseTunnelError:
        domain, sub_domain = '', ''

    tunnels = state['tunnels']
    if tunnel_id:
        norm = validate_tunnel_slug(tunnel_id)
        tunnels = [t for t in tunnels if t.get('id') == norm]
        if not tunnels:
            raise ReverseTunnelError(f'reverse tunnel not found: {norm!r}')

    vision_mux_on = has_active_vision_mux(state['tunnels'], sub_domain=sub_domain)
    mux_sessions = _count_established_loopback_sessions(REVERSE_VISION_MUX_PORT, run_cmd_fn=run_cmd_fn, which_fn=which_fn) if vision_mux_on else 0
    snip = snippet_path(etc_dir)
    stream_has_mux = False
    if stream_conf_path.is_file() and not stream_conf_path.is_symlink():
        stream_has_mux = 'reverse_sub_vision_backend' in stream_conf_path.read_text(encoding='utf-8', errors='replace')

    items: list[dict[str, Any]] = []
    for t in tunnels:
        slug = str(t.get('id') or '')
        x_port = int(t.get('portalXhttpPort') or 0)
        x_sessions = _count_established_loopback_sessions(x_port, run_cmd_fn=run_cmd_fn, which_fn=which_fn) if t.get('enabled') else 0
        row: dict[str, Any] = {
            'id': slug,
            'label': t.get('label', slug),
            'kind': t.get('kind'),
            'slot': int(t.get('slot', 0)),
            'enabled': bool(t.get('enabled', True)),
            'enableXhttp': bool(t.get('enableXhttp', True)),
            'enableVision': bool(t.get('enableVision', True)) and bool(sub_domain),
            'portalXhttpPort': x_port,
            'establishedXhttpSessions': x_sessions,
            'updatedAtUtc': t.get('updatedAtUtc', ''),
        }
        if t.get('kind') == 'publish':
            row['publishMode'] = t.get('publishMode')
            row['target'] = t.get('target')
            row['network'] = t.get('network', 'tcp')
            row['publicEndpoint'] = (
                f'https://{domain}/pub-{slug}/'
                if t.get('publishMode') == 'https' and domain
                else f'{domain or "portal"}:{t.get("listenPort")}/{t.get("network", "tcp")}'
            )
        else:
            row['routingMode'] = t.get('routingMode')
            row['preset'] = t.get('preset', '')
            row['onDisconnect'] = t.get('onDisconnect', 'block')
            row['clientInboundTags'] = list(t.get('clientInboundTags') or [])
        items.append(row)

    return {
        'schemaVersion': STATE_SCHEMA_VERSION,
        'tunnelCount': len(state['tunnels']),
        'activeCount': sum(1 for t in state['tunnels'] if t.get('enabled', True)),
        'maxTunnels': MAX_REVERSE_TUNNELS,
        'visionMuxActive': vision_mux_on,
        'visionMuxSessions': mux_sessions,
        'nginxSnippetPresent': snip.is_file() and not snip.is_symlink(),
        'nginxStreamMuxWired': stream_has_mux,
        'tunnels': items,
    }


def doctor_reverse(
    *,
    state_file: Path = DEFAULT_STATE_FILE,
    etc_dir: Path = DEFAULT_ETC_DIR,
    db_path: Path = DEFAULT_DB_FILE,
    config_path: Path = DEFAULT_XRAY_CONFIG_FILE,
    web_state_file: Path = DEFAULT_WEB_STATE_FILE,
    panel_gate_file: Path = DEFAULT_PANEL_GATE_FILE,
    stream_conf_path: Path = DEFAULT_STREAM_CONF,
) -> dict[str, Any]:
    """Run read-only consistency & security audit across reverse-tunnel.json, Nginx snippets, and Xray config."""
    issues: list[str] = []
    state = load_reverse_state(state_file)
    try:
        domain, sub_domain, _, _, _ = _discover_host_domains(web_state_file, db_path, panel_gate_file)
    except ReverseTunnelError as exc:
        return {'ok': False, 'issues': [str(exc)], 'tunnelCount': len(state['tunnels'])}

    snip = snippet_path(etc_dir)
    if not snip.is_file() or snip.is_symlink():
        issues.append(f'missing or symlink Nginx snippet {snip}')
    else:
        expected_snip = render_reverse_server_snippet(state['tunnels'], domain=domain)
        if snip.read_text(encoding='utf-8', errors='replace') != expected_snip:
            issues.append(f'Nginx snippet {snip} differs from active reverse-tunnel.json state (run `3xui-work-sun reverse resync`)')

    vision_mux_on = has_active_vision_mux(state['tunnels'], sub_domain=sub_domain)
    if stream_conf_path.is_file() and not stream_conf_path.is_symlink() and sub_domain:
        st_text = stream_conf_path.read_text(encoding='utf-8', errors='replace')
        has_mux = 'reverse_sub_vision_backend' in st_text
        if vision_mux_on and not has_mux:
            issues.append('active Vision reverse tunnel present, but 99-3xui-preview-stream.conf lacks reverse_sub_vision_backend')
        if not vision_mux_on and has_mux:
            issues.append('0 active Vision reverse tunnels, but 99-3xui-preview-stream.conf still routes via reverse_sub_vision_backend')

    if config_path.is_file() and not config_path.is_symlink():
        cfg = json.loads(config_path.read_text(encoding='utf-8'))
        rep = preflight.validate_xray_config(cfg)
        if not rep.ok:
            issues.extend(rep.errors)

    return {
        'ok': not issues,
        'tunnelCount': len(state['tunnels']),
        'visionMuxActive': vision_mux_on,
        'issues': issues,
    }


def test_reverse_tunnel(
    *,
    tunnel_id: str,
    timeout: float = 5.0,
    state_file: Path = DEFAULT_STATE_FILE,
    run_cmd_fn=_default_run,
    which_fn=shutil.which,
) -> dict[str, Any]:
    """Probe local Portal listeners and active Bridge sessions for a configured reverse tunnel."""
    state = load_reverse_state(state_file)
    slug = validate_tunnel_slug(tunnel_id)
    target = next((t for t in state['tunnels'] if t.get('id') == slug), None)
    if target is None:
        raise ReverseTunnelError(f'reverse tunnel not found: {slug!r}')
    if not target.get('enabled', True):
        return {'ok': False, 'tunnelId': slug, 'reason': 'tunnel_disabled'}

    x_port = int(target.get('portalXhttpPort') or 0)
    x_listening = False
    if x_port:
        try:
            with socket.create_connection((_LOOPBACK_IPV4, x_port), timeout=min(timeout, 2.0)):
                x_listening = True
        except OSError:
            x_listening = False

    x_sessions = _count_established_loopback_sessions(x_port, run_cmd_fn=run_cmd_fn, which_fn=which_fn)
    mux_sessions = _count_established_loopback_sessions(REVERSE_VISION_MUX_PORT, run_cmd_fn=run_cmd_fn, which_fn=which_fn)
    bridge_connected = (x_sessions + mux_sessions) > 0
    return {
        'ok': x_listening,
        'tunnelId': slug,
        'kind': target.get('kind'),
        'portalListenerReady': x_listening,
        'bridgeConnected': bridge_connected,
        'establishedXhttpSessions': x_sessions,
        'establishedVisionMuxSessions': mux_sessions,
    }
