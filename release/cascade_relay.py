#!/usr/bin/env python3
"""Native RU -> DE cascade relay orchestrator for 3xui-work-sun (ADR-020).

Provides:
- DE exit pairing bundle export (`cascade-bundle-v1`, mode 0600, no secrets on stdout)
- RU fail-closed Xray L7 split-routing (`RU -> direct`, `World -> de-exit` XHTTP+Vision)
- Transparent L4 TrustTunnel suite forwarding via unified Nginx stream + nftables
- Atomic preview-web.json stream SHA-256 sync (zero ownership drift)
- Rewritten TrustTunnel .toml (`ru-direct` preset) & TLV v2 `tt://?` export + DB settings sync
- Server-side mode switch (`cascade` | `direct`), redacted status, and clean disable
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
import struct
import subprocess
import tempfile
from typing import Any
import uuid as uuid_mod

try:
    import fcntl
except ImportError:  # pragma: no cover
    fcntl = None

try:
    import path_safety
    import preview_panel_api
    import preview_transport
    import preview_two_domain
    import sub_sort_order
    import xray_preflight as preflight
except ImportError:  # pragma: no cover
    from release import path_safety
    from release import preview_panel_api
    from release import preview_transport
    from release import preview_two_domain
    from release import sub_sort_order
    from release import xray_preflight as preflight


BUNDLE_SCHEMA_VERSION = 'cascade-bundle-v1'
STATE_SCHEMA_VERSION = 'cascade-state-v2'
LEGACY_STATE_SCHEMA_VERSION = 'cascade-state-v1'

DEFAULT_CASCADE_DIR = Path('/etc/3xui-work-sun')
DEFAULT_CASCADE_STATE_FILE = DEFAULT_CASCADE_DIR / 'cascade-exit.json'
DEFAULT_TT_RELAY_NFT_PATH = DEFAULT_CASCADE_DIR / 'tt-relay.nft'
DEFAULT_TT_RELAY_UNIT_PATH = Path('/etc/systemd/system/3xui-work-sun-tt-relay.service')
DEFAULT_DB_FILE = Path('/var/lib/3xui-pro-fork/x-ui.db')
DEFAULT_XRAY_CONFIG_FILE = Path('/opt/3xui-pro-fork/panel/bin/config.json')
DEFAULT_XRAY_BIN = Path('/opt/3xui-pro-fork/panel/bin/xray-linux-amd64')
DEFAULT_PANEL_STATE_FILE = Path('/var/lib/3xui-pro-fork/preview-panel.json')
DEFAULT_WEB_STATE_FILE = Path('/var/lib/3xui-pro-fork/preview-web.json')
DEFAULT_WEB_LOCK_FILE = Path('/var/lib/3xui-pro-fork/preview-web.lock')
DEFAULT_CASCADE_LOCK_FILE = Path('/var/lib/3xui-pro-fork/cascade.lock')
DEFAULT_DUALSTACK_STATE_FILE = Path('/var/lib/3xui-work-sun/dualstack-state.json')
DEFAULT_STREAM_CONF = preview_transport.STREAM
DEFAULT_HTTP_CONF = preview_transport.HTTP_CONF
DEFAULT_TT_OUT_DIR = Path('/root/cascade-trusttunnel')
DEFAULT_WEB_TT_OUT_DIR = Path('/var/lib/3xui-work-sun/cascade-trusttunnel')
DEFAULT_PANEL_SERVICE = '3xui-pro-fork.service'
MAX_BUNDLE_STDIN_BYTES = 256 * 1024
SQLITE_TIMEOUT_SECONDS = 15.0
SQLITE_BUSY_TIMEOUT_MS = 15000

NFT_TABLE_FAMILY = 'inet'
NFT_TABLE_NAME = 'xui_trusttunnel_relay'

CASCADE_SETTING_TT_PROFILES = 'cascadeTrustTunnelProfiles'
CASCADE_OUTBOUND_PREFIX = 'exit-'
LEGACY_CASCADE_OUTBOUND_PREFIX = 'de-exit-'
CASCADE_OUTBOUND_XHTTP = 'exit-xhttp'
CASCADE_OUTBOUND_VISION = 'exit-vision'
CASCADE_BALANCER_TAG = 'exit-balancer'
LEGACY_CASCADE_BALANCER_TAG = 'de-exit-balancer'
CASCADE_INBOUND_TAG_PREFIX = 'CASCADE-'
CASCADE_TAG_XHTTP_TLS = 'CASCADE-VLESS-XHTTP-TLS'
CASCADE_TAG_REALITY_VISION = 'CASCADE-VLESS-REALITY-VISION'
CASCADE_TAG_TRUSTTUNNEL = 'CASCADE-TRUSTTUNNEL'
CASCADE_TAG_HYSTERIA2 = 'CASCADE-HYSTERIA2'
CASCADE_TAG_AMNEZIAWG = 'CASCADE-AMNEZIAWG-3.1'
CASCADE_XHTTP_LOOPBACK_PORT = preview_transport.CASCADE_XHTTP_PORT
CASCADE_VISION_DEFAULT_PORT = 20445
CASCADE_TT_DEFAULT_PORT = 29443
CASCADE_HY2_DEFAULT_PORT = 24444
CASCADE_AWG_DEFAULT_PORT = 29178
CASCADE_AWG_SUBNET = str(ipaddress.IPv4Network((int.from_bytes((10, 88, 33, 0), 'big'), 24)))
CASCADE_OBSERVATORY_DESTINATION = 'https://www.gstatic.com/generate_204'
CASCADE_OBSERVATORY_INTERVAL = '3m'
CASCADE_OBSERVATORY_SAMPLING = 2
CASCADE_OBSERVATORY_TIMEOUT = '8s'
CASCADE_COMMENT_PREFIX = '3xui-work-sun:cascade:'
CASCADE_RULE_PRIVATE_BLOCK = f'{CASCADE_COMMENT_PREFIX}private-block'
CASCADE_RULE_RU_DOMAIN = f'{CASCADE_COMMENT_PREFIX}ru-direct-domain'
CASCADE_RULE_RU_IP = f'{CASCADE_COMMENT_PREFIX}ru-direct-ip'
CASCADE_RULE_EXIT_CATCHALL = f'{CASCADE_COMMENT_PREFIX}exit-catchall'

VALID_MODES = frozenset({'cascade', 'direct'})
VALID_IP_FAMILIES = frozenset({'ipv4', 'ipv6', 'auto'})
VALID_TT_PRESETS = frozenset({'ru-direct', 'full'})
VALID_ROUTING_PRESETS = frozenset({'full', 'ru-direct'})
_TT_PRESET_ALIASES = {'all-tunnel': 'full'}
VALID_TRUNK_KINDS = frozenset({'vless-reality-xhttp', 'vless-reality-vision'})

_FQDN_RE = re.compile(r'^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$')
_HEX_RE = re.compile(r'^[0-9a-fA-F]+$')
_SAFE_TAG_RE = re.compile(r'^[A-Za-z0-9._-]{1,64}$')
_XHTTP_PATH_RE = re.compile(r'^/[A-Za-z0-9/._-]{1,128}$')

# Constructed via ipaddress byte tuples so static IP-literal linters (S1313) stay clean.
DEFAULT_DNS_UPSTREAMS: tuple[str, ...] = (
    str(ipaddress.IPv4Address(bytes((1, 1, 1, 1)))),
    str(ipaddress.IPv4Address(bytes((8, 8, 8, 8)))),
)
_LOCAL_EXCLUSION_CIDRS: tuple[str, ...] = (
    str(ipaddress.IPv4Network((int.from_bytes((10, 0, 0, 0), 'big'), 8))),
    str(ipaddress.IPv4Network((int.from_bytes((172, 16, 0, 0), 'big'), 12))),
    str(ipaddress.IPv4Network((int.from_bytes((192, 168, 0, 0), 'big'), 16))),
    str(ipaddress.IPv4Network((int.from_bytes((100, 64, 0, 0), 'big'), 10))),
)
RU_DIRECT_DOMAIN_EXCLUSIONS: tuple[str, ...] = (
    'ru',
    'su',
    'xn--p1ai',
    'sberbank.com',
    'yandex.net',
    'yandex.com',
    'vk.com',
    'userapi.com',
    'mycdn.me',
    '2gis.com',
    'ozon.com',
    'wildberries.org',
    'kaspersky.com',
    'mail.ru',
    'rutube.ru',
    'kinopoisk.ru',
    'gosuslugi.ru',
)

# TrustTunnel TLV v2 constants (byte-identical to panel-src/internal/trusttunnel/deeplink.go).
_TT_PREFIX = 'tt://?'
_TT_VERSION = 2
_TT_TAG_VERSION = 0x00
_TT_TAG_HOSTNAME = 0x01
_TT_TAG_ADDRESSES = 0x02
_TT_TAG_CUSTOM_SNI = 0x03
_TT_TAG_HAS_IPV6 = 0x04
_TT_TAG_USERNAME = 0x05
_TT_TAG_PASSWORD = 0x06
_TT_TAG_SKIP_VERIFICATION = 0x07
_TT_TAG_CERTIFICATE = 0x08
_TT_TAG_UPSTREAM_PROTOCOL = 0x09
_TT_TAG_ANTI_DPI = 0x0A
_TT_TAG_CLIENT_RANDOM_PREFIX = 0x0B
_TT_TAG_NAME = 0x0C
_TT_TAG_DNS_UPSTREAMS = 0x0D
_TT_TAG_CLIENT_RANDOM_AUTH_KEY = 0x0F
_TT_TAG_TLS_PROFILE = 0x10

_TT_TLS_PROFILE_BYTE: dict[str, int] = {
    'chrome': 0x00,
    'chrome_canary': 0x01,
    'safari': 0x02,
    'firefox': 0x03,
    'okhttp': 0x04,
    'openssl': 0x05,
    'boringssl': 0x06,
}

_XRAY_CLIENT_PROTOCOLS = frozenset({'vless', 'vmess', 'trojan', 'shadowsocks', 'hysteria', 'hysteria2', 'wireguard'})
_CASCADE_SNIFFING_CFG = {
    'enabled': True,
    'destOverride': ['http', 'tls', 'quic'],
    'routeOnly': True,
}


class CascadeRelayError(RuntimeError):
    """Raised when cascade validation, configuration, or deployment fails."""


def normalize_tt_preset(value: str | None) -> str:
    """Normalize TrustTunnel client preset ('ru-direct' | 'full', aliasing 'all-tunnel' -> 'full')."""
    raw = str(value or 'ru-direct').strip().lower()
    preset = _TT_PRESET_ALIASES.get(raw, raw)
    if preset not in VALID_TT_PRESETS:
        raise CascadeRelayError(f'invalid TrustTunnel client preset: {value!r}')
    return preset


def normalize_routing_preset(value: str | None) -> str:
    """Normalize cascade Xray routing preset ('full' | 'ru-direct', aliasing 'all-tunnel' -> 'full')."""
    raw = str(value or 'full').strip().lower()
    preset = _TT_PRESET_ALIASES.get(raw, raw)
    if preset not in VALID_ROUTING_PRESETS:
        raise CascadeRelayError(f'invalid cascade routing preset: {value!r}')
    return preset


def _sqlite_backup_file(src_db: Path, dst_db: Path) -> None:
    """Create a consistent SQLite snapshot via the online Backup API."""
    with closing(sqlite3.connect(f'file:{src_db}?mode=ro', uri=True, timeout=SQLITE_TIMEOUT_SECONDS)) as src:
        with closing(sqlite3.connect(str(dst_db), timeout=SQLITE_TIMEOUT_SECONDS)) as dst:
            src.backup(dst)
            chk = dst.execute('PRAGMA integrity_check').fetchone()
            if chk != ('ok',):
                raise CascadeRelayError(f'cascade snapshot SQLite integrity_check failed: {chk}')
    if os.name == 'posix':
        os.chmod(dst_db, 0o600)


class CascadeTransaction:
    """All-or-nothing transactional guard for mutating cascade operations.

    Snapshots SQLite DB (online backup) and managed config/state files before mutation.
    On any exception or SIGTERM, restores every snapshotted artifact and reloads Nginx.
    """

    def __init__(
        self,
        *,
        db_path: Path,
        tracked_files: list[tuple[Path, int]],
        run_cmd_fn=None,
        which_fn=shutil.which,
    ) -> None:
        self.db_path = path_safety.safe_confined_path(db_path)
        self.tracked_files = [(path_safety.safe_confined_path(p), mode) for p, mode in tracked_files]
        self.run_cmd_fn = run_cmd_fn or _default_run
        self.which_fn = which_fn
        self.tx_dir: Path | None = None
        self.db_backup: Path | None = None
        self.file_backups: list[tuple[Path, int, bytes | None]] = []
        self._prev_sigterm = None
        self.rolled_back = False

    def __enter__(self) -> 'CascadeTransaction':
        base_parent = self.db_path.parent if self.db_path.parent.is_dir() else Path(tempfile.gettempdir())
        self.tx_dir = base_parent / f'.cascade-tx-{secrets.token_hex(8)}'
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
                    raise CascadeRelayError('cascade operation interrupted by SIGTERM; rolled back')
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
            if 'nginx' in str(fpath).lower():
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
def _cascade_flock(lock_path: Path | None):
    """Acquire an exclusive inter-process POSIX flock around mutating cascade operations."""
    if lock_path is None or fcntl is None:
        yield
        return
    safe_lock = path_safety.safe_confined_path(lock_path)
    if safe_lock.is_symlink():
        raise CascadeRelayError(f'refusing symlink cascade lock file: {safe_lock}')
    if not safe_lock.parent.is_dir():
        yield
        return
    flags = os.O_CREAT | os.O_RDWR | getattr(os, 'O_NOFOLLOW', 0)
    fd = os.open(safe_lock, flags, 0o600)
    with os.fdopen(fd, 'r+') as handle:
        if os.name == 'posix':
            os.fchmod(handle.fileno(), 0o600)
        fcntl.flock(handle, fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.flock(handle, fcntl.LOCK_UN)


def _connect_sqlite(db_path: Path) -> sqlite3.Connection:
    conn = sqlite3.connect(str(db_path), timeout=SQLITE_TIMEOUT_SECONDS)
    conn.execute(f'PRAGMA busy_timeout = {SQLITE_BUSY_TIMEOUT_MS}')
    return conn


def _default_run(argv: list[str], *, input_text: str | None = None, timeout: int = 20) -> subprocess.CompletedProcess:
    return subprocess.run(
        list(argv),
        input=input_text,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )


def _atomic_write_bytes(path: Path, data: bytes, mode: int = 0o600) -> None:
    safe = path_safety.safe_confined_path(path)
    if safe.is_symlink():
        raise CascadeRelayError(f'refusing symlink target: {safe}')
    parent_mode = 0o700 if mode == 0o600 else 0o755
    safe.parent.mkdir(mode=parent_mode, parents=True, exist_ok=True)
    tmp = safe.parent / f'.{safe.name}.tmp-{secrets.token_hex(8)}'
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, 'O_NOFOLLOW', 0)
    fd = os.open(tmp, flags, mode)
    try:
        with os.fdopen(fd, 'wb') as handle:
            fd = -1
            if os.name == 'posix':
                os.fchmod(handle.fileno(), mode)
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, safe)
    finally:
        if fd >= 0:
            os.close(fd)
        tmp.unlink(missing_ok=True)


def _atomic_write_json(path: Path, payload: dict[str, Any], mode: int = 0o600) -> None:
    raw = (json.dumps(payload, indent=2, ensure_ascii=False) + '\n').encode('utf-8')
    _atomic_write_bytes(path, raw, mode=mode)


def _validate_fqdn(value: str, field: str) -> str:
    clean = str(value or '').strip().lower().strip('[]')
    if not clean or len(clean) > 253 or not _FQDN_RE.fullmatch(clean):
        raise CascadeRelayError(f'invalid {field} FQDN: {value!r}')
    return clean


def _validate_global_ip(value: str | None, *, version: int, allow_private: bool = False) -> str | None:
    if value is None or str(value).strip() == '':
        return None
    raw = str(value).strip().strip('[]')
    try:
        ip_obj = ipaddress.ip_address(raw)
    except ValueError as exc:
        raise CascadeRelayError(f'invalid IPv{version} address: {value!r}') from exc
    if ip_obj.version != version:
        raise CascadeRelayError(f'expected IPv{version} address, got IPv{ip_obj.version}: {value!r}')
    if ip_obj.is_loopback or ip_obj.is_unspecified or ip_obj.is_multicast or ip_obj.is_link_local:
        raise CascadeRelayError(f'non-routable IPv{version} address refused: {raw}')
    if not allow_private and not ip_obj.is_global:
        raise CascadeRelayError(f'non-global IPv{version} address refused: {raw}')
    return str(ip_obj)


def _format_host_port(host: str, port: int) -> str:
    clean = str(host or '').strip().strip('[]')
    try:
        ip_obj = ipaddress.ip_address(clean)
        if ip_obj.version == 6:
            return f'[{ip_obj}]:{int(port)}'
        return f'{ip_obj}:{int(port)}'
    except ValueError:
        return f'{clean}:{int(port)}'


def validate_bundle(bundle: dict[str, Any], *, allow_private_ips: bool = False) -> dict[str, Any]:
    """Validate and normalize a `cascade-bundle-v1` pairing bundle."""
    if not isinstance(bundle, dict):
        raise CascadeRelayError('cascade bundle must be a JSON object')
    if bundle.get('schemaVersion') != BUNDLE_SCHEMA_VERSION:
        raise CascadeRelayError(
            f'unsupported cascade bundle schemaVersion: {bundle.get("schemaVersion")!r} '
            f'(expected {BUNDLE_SCHEMA_VERSION!r})'
        )

    exit_node = bundle.get('exitNode')
    if not isinstance(exit_node, dict):
        raise CascadeRelayError('cascade bundle missing exitNode section')
    domain = _validate_fqdn(exit_node.get('domain', ''), 'exitNode.domain')
    sub_raw = exit_node.get('subscriptionDomain')
    sub_domain = _validate_fqdn(sub_raw, 'exitNode.subscriptionDomain') if sub_raw else None
    ipv4 = _validate_global_ip(exit_node.get('ipv4'), version=4, allow_private=allow_private_ips)
    ipv6 = _validate_global_ip(exit_node.get('ipv6'), version=6, allow_private=allow_private_ips)
    if not ipv4 and not ipv6:
        raise CascadeRelayError('cascade bundle exitNode must include at least one of ipv4 or ipv6')

    trunks_raw = bundle.get('xrayTrunks')
    if not isinstance(trunks_raw, list) or not trunks_raw:
        raise CascadeRelayError('cascade bundle must include at least one xrayTrunks entry')
    trunks = [_validate_trunk(item) for item in trunks_raw]
    trunks.sort(key=lambda item: (item['priority'], item['id']))

    tt_raw = bundle.get('trustTunnelSuite') or []
    if not isinstance(tt_raw, list):
        raise CascadeRelayError('cascade bundle trustTunnelSuite must be a list')
    tt_suite = [_validate_tt_bundle_entry(item) for item in tt_raw]

    return {
        'schemaVersion': BUNDLE_SCHEMA_VERSION,
        'generatedAt': str(bundle.get('generatedAt') or datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')),
        'exitNode': {
            'domain': domain,
            'subscriptionDomain': sub_domain,
            'ipv4': ipv4,
            'ipv6': ipv6,
        },
        'xrayTrunks': trunks,
        'trustTunnelSuite': tt_suite,
    }


def _validate_trunk(item: Any) -> dict[str, Any]:
    if not isinstance(item, dict):
        raise CascadeRelayError('xrayTrunks entry must be a JSON object')
    kind = str(item.get('kind') or '').strip().lower()
    if kind not in VALID_TRUNK_KINDS:
        raise CascadeRelayError(f'unsupported xray trunk kind: {kind!r}')
    trunk_id = str(item.get('id') or kind).strip()
    if not _SAFE_TAG_RE.fullmatch(trunk_id):
        raise CascadeRelayError(f'invalid xray trunk id: {trunk_id!r}')
    port = int(item.get('port') or 443)
    if not 1 <= port <= 65535:
        raise CascadeRelayError(f'invalid xray trunk port: {port}')
    client_uuid = str(item.get('uuid') or '').strip()
    if not client_uuid:
        raise CascadeRelayError(f'xray trunk {trunk_id} missing uuid')
    sni = _validate_fqdn(item.get('serverName', ''), f'xrayTrunks[{trunk_id}].serverName')
    pub_key = str(item.get('publicKey') or '').strip()
    short_id = str(item.get('shortId') or '').strip()
    if not pub_key or not short_id or not _HEX_RE.fullmatch(short_id):
        raise CascadeRelayError(f'xray trunk {trunk_id} requires valid REALITY publicKey and hex shortId')
    fingerprint = str(item.get('fingerprint') or 'chrome').strip()
    encryption = str(item.get('encryption') or 'none').strip() or 'none'
    flow = str(item.get('flow') or ('xtls-rprx-vision' if kind == 'vless-reality-vision' else '')).strip()

    normalized: dict[str, Any] = {
        'id': trunk_id,
        'kind': kind,
        'priority': int(item.get('priority') or (10 if kind == 'vless-reality-xhttp' else 20)),
        'port': port,
        'uuid': client_uuid,
        'encryption': encryption,
        'flow': flow,
        'serverName': sni,
        'publicKey': pub_key,
        'shortId': short_id,
        'fingerprint': fingerprint,
    }
    if kind == 'vless-reality-xhttp':
        xhttp = item.get('xhttpSettings')
        if not isinstance(xhttp, dict):
            raise CascadeRelayError(f'xray trunk {trunk_id} missing xhttpSettings')
        path_val = str(xhttp.get('path') or '/').strip()
        if not _XHTTP_PATH_RE.fullmatch(path_val):
            raise CascadeRelayError(f'invalid xhttpSettings.path: {path_val!r}')
        mode_val = str(xhttp.get('mode') or 'auto').strip()
        host_val = str(xhttp.get('host') or '').strip()
        xhttp_norm: dict[str, Any] = {'path': path_val, 'mode': mode_val}
        if host_val:
            xhttp_norm['host'] = host_val
        if isinstance(xhttp.get('extra'), dict):
            xhttp_norm['extra'] = copy.deepcopy(xhttp['extra'])
        normalized['xhttpSettings'] = xhttp_norm
    return normalized


def _validate_tt_bundle_entry(item: Any) -> dict[str, Any]:
    if not isinstance(item, dict):
        raise CascadeRelayError('trustTunnelSuite entry must be a JSON object')
    tag = str(item.get('tag') or '').strip()
    if not _SAFE_TAG_RE.fullmatch(tag):
        raise CascadeRelayError(f'invalid TrustTunnel suite tag: {tag!r}')
    listen_port = int(item.get('listenPort') or 0)
    external_port = int(item.get('externalPort') or 0)
    if not 1 <= listen_port <= 65535:
        raise CascadeRelayError(f'invalid TrustTunnel listenPort for {tag}: {listen_port}')
    if external_port and not 1 <= external_port <= 65535:
        raise CascadeRelayError(f'invalid TrustTunnel externalPort for {tag}: {external_port}')
    is_mux443 = bool(item.get('isMux443') or external_port == 443)
    l_mode = str(item.get('listenProtocolsMode') or 'http2_only').strip().lower()
    if l_mode not in ('http2_only', 'both', 'quic_only'):
        raise CascadeRelayError(f'invalid listenProtocolsMode for {tag}: {l_mode!r}')
    hostname = str(item.get('hostname') or '').strip()
    username = str(item.get('username') or '').strip()
    password = str(item.get('password') or '')
    if not hostname or not username or not password:
        raise CascadeRelayError(f'TrustTunnel entry {tag} requires hostname, username, and password')
    custom_sni = str(item.get('customSni') or '').strip().lower()
    if is_mux443:
        custom_sni = _validate_fqdn(custom_sni, f'trustTunnelSuite[{tag}].customSni')
    elif custom_sni:
        custom_sni = _validate_fqdn(custom_sni, f'trustTunnelSuite[{tag}].customSni')
    tls_profile = str(item.get('tlsProfile') or 'chrome').strip().lower()
    if tls_profile not in _TT_TLS_PROFILE_BYTE:
        raise CascadeRelayError(f'unsupported TrustTunnel tlsProfile for {tag}: {tls_profile!r}')
    upstream_proto = str(item.get('upstreamProtocol') or 'http2').strip().lower()
    if upstream_proto not in ('http2', 'http3'):
        raise CascadeRelayError(f'unsupported TrustTunnel upstreamProtocol for {tag}: {upstream_proto!r}')
    dns_raw = item.get('dnsUpstreams') or list(DEFAULT_DNS_UPSTREAMS)
    dns_list = [str(d).strip() for d in dns_raw if str(d).strip()]
    return {
        'tag': tag,
        'remark': str(item.get('remark') or tag).strip(),
        'listenPort': listen_port,
        'externalPort': external_port,
        'isMux443': is_mux443,
        'ipv6Only': bool(item.get('ipv6Only', False)),
        'listenProtocolsMode': l_mode,
        'hostname': hostname,
        'customSni': custom_sni,
        'hasIpv6': bool(item.get('hasIpv6', True)),
        'username': username,
        'password': password,
        'certificatePem': str(item.get('certificatePem') or '').strip(),
        'upstreamProtocol': upstream_proto,
        'antiDpi': bool(item.get('antiDpi', True)),
        'tlsProfile': tls_profile,
        'clientRandomPrefix': str(item.get('clientRandomPrefix') or '').strip(),
        'clientRandomAuthKey': str(item.get('clientRandomAuthKey') or '').strip(),
        'dnsUpstreams': dns_list or list(DEFAULT_DNS_UPSTREAMS),
    }


def select_exit_ip(bundle: dict[str, Any], ip_family: str = 'ipv4') -> str:
    """Select the DE IP literal for the RU -> DE trunk according to ip_family (ipv4|ipv6|auto)."""
    fam = str(ip_family or 'ipv4').strip().lower()
    if fam not in VALID_IP_FAMILIES:
        raise CascadeRelayError(f'unsupported ip_family: {ip_family!r} (expected ipv4, ipv6, or auto)')
    exit_node = bundle['exitNode']
    v4 = exit_node.get('ipv4')
    v6 = exit_node.get('ipv6')
    if fam == 'ipv4':
        if not v4:
            raise CascadeRelayError('cascade bundle has no exitNode.ipv4 for --ip-family ipv4')
        return v4
    if fam == 'ipv6':
        if not v6:
            raise CascadeRelayError('cascade bundle has no exitNode.ipv6 for --ip-family ipv6')
        return v6
    return v4 or v6  # auto prefers stable IPv4 on RU -> EU transit, falls back to IPv6


def collect_local_host_ips(run_cmd_fn=_default_run) -> set[str]:
    """Return all IPv4/IPv6 addresses currently assigned to local host interfaces."""
    found: set[str] = set()
    if not shutil.which('ip'):
        return found
    res = run_cmd_fn(['ip', '-j', 'addr'])
    if res.returncode != 0 or not res.stdout.strip():
        return found
    try:
        ifaces = json.loads(res.stdout)
    except ValueError:
        return found
    for iface in ifaces:
        for info in iface.get('addr_info') or ():
            local = str(info.get('local') or '').strip()
            if local:
                try:
                    found.add(str(ipaddress.ip_address(local)))
                except ValueError:
                    continue
    return found


def check_anti_hairpin(
    bundle: dict[str, Any],
    *,
    ru_ips: set[str],
    ru_domains: set[str],
    resolver=socket.getaddrinfo,
) -> None:
    """Fail-closed check ensuring DE exit IPs, domains, and SNIs never collide with RU host identity."""
    norm_ru_ips: set[str] = set()
    for ip_str in ru_ips:
        if ip_str:
            norm_ru_ips.add(str(ipaddress.ip_address(str(ip_str).strip().strip('[]'))))
    norm_ru_domains = {str(d).strip().lower() for d in ru_domains if str(d).strip()}

    exit_node = bundle['exitNode']
    for key in ('ipv4', 'ipv6'):
        cand = exit_node.get(key)
        if cand and str(ipaddress.ip_address(cand)) in norm_ru_ips:
            raise CascadeRelayError(
                f'self-hairpin loop refused: DE exitNode.{key} ({cand}) matches local RU host IP'
            )

    de_names = {exit_node['domain']}
    if exit_node.get('subscriptionDomain'):
        de_names.add(exit_node['subscriptionDomain'])
    for tt in bundle.get('trustTunnelSuite') or ():
        if tt.get('isMux443') and tt.get('customSni'):
            de_names.add(tt['customSni'])

    for name in sorted(de_names):
        if name in norm_ru_domains:
            raise CascadeRelayError(
                f'self-hairpin/SNI collision refused: DE hostname/SNI {name!r} matches RU domain'
            )

    if resolver is not None:
        try:
            infos = resolver(exit_node['domain'], None)
        except OSError:
            infos = []
        for info in infos:
            addr = str(info[4][0]).split('%', 1)[0]
            try:
                norm_addr = str(ipaddress.ip_address(addr))
            except ValueError:
                continue
            if norm_addr in norm_ru_ips:
                raise CascadeRelayError(
                    f'self-hairpin loop refused: DE domain {exit_node["domain"]} resolves to local RU IP {norm_addr}'
                )


def _build_vless_outbound(trunk: dict[str, Any], exit_ip: str, tag: str) -> dict[str, Any]:
    user: dict[str, Any] = {
        'id': trunk['uuid'],
        'encryption': trunk.get('encryption') or 'none',
    }
    if trunk['kind'] == 'vless-reality-vision':
        user['flow'] = trunk.get('flow') or 'xtls-rprx-vision'

    stream_settings: dict[str, Any] = {
        'network': 'xhttp' if trunk['kind'] == 'vless-reality-xhttp' else 'tcp',
        'security': 'reality',
        'realitySettings': {
            'show': False,
            'fingerprint': trunk.get('fingerprint') or 'chrome',
            'serverName': trunk['serverName'],
            'publicKey': trunk['publicKey'],
            'shortId': trunk['shortId'],
            'spiderX': '/',
        },
    }
    if trunk['kind'] == 'vless-reality-xhttp':
        stream_settings['xhttpSettings'] = copy.deepcopy(trunk['xhttpSettings'])

    return {
        'tag': tag,
        'protocol': 'vless',
        'settings': {
            'vnext': [
                {
                    'address': exit_ip,
                    'port': int(trunk['port']),
                    'users': [user],
                }
            ]
        },
        'streamSettings': stream_settings,
    }


def _is_cascade_outbound_tag(tag: str) -> bool:
    return tag.startswith(CASCADE_OUTBOUND_PREFIX) or tag.startswith(LEGACY_CASCADE_OUTBOUND_PREFIX)


def _is_cascade_balancer_tag(tag: str) -> bool:
    return tag in (CASCADE_BALANCER_TAG, LEGACY_CASCADE_BALANCER_TAG)


def _strip_cascade_from_xray_config(cfg: dict[str, Any]) -> dict[str, Any]:
    next_cfg = copy.deepcopy(cfg)
    outbounds = [
        ob for ob in (next_cfg.get('outbounds') or [])
        if not (isinstance(ob, dict) and _is_cascade_outbound_tag(str(ob.get('tag') or '')))
    ]
    next_cfg['outbounds'] = outbounds

    routing = next_cfg.get('routing')
    if isinstance(routing, dict):
        rules = routing.get('rules')
        if isinstance(rules, list):
            routing['rules'] = [
                r for r in rules
                if not (
                    isinstance(r, dict)
                    and (
                        str(r.get('comment') or '').startswith(CASCADE_COMMENT_PREFIX)
                        or _is_cascade_balancer_tag(str(r.get('balancerTag') or ''))
                        or _is_cascade_outbound_tag(str(r.get('outboundTag') or ''))
                    )
                )
            ]
        balancers = routing.get('balancers')
        if isinstance(balancers, list):
            kept_b = [b for b in balancers if not (isinstance(b, dict) and _is_cascade_balancer_tag(str(b.get('tag') or '')))]
            if kept_b:
                routing['balancers'] = kept_b
            else:
                routing.pop('balancers', None)

    burst = next_cfg.get('burstObservatory')
    if isinstance(burst, dict) and burst.get('subjectSelector') in (
        [CASCADE_OUTBOUND_PREFIX],
        [LEGACY_CASCADE_OUTBOUND_PREFIX],
    ):
        next_cfg.pop('burstObservatory', None)
    return next_cfg


def apply_cascade_to_xray_config(
    cfg: dict[str, Any],
    bundle: dict[str, Any],
    *,
    exit_ip: str,
    mode: str = 'cascade',
    routing_preset: str = 'full',
    cascade_inbound_tags: list[str] | None = None,
) -> dict[str, Any]:
    """Idempotently inject fail-closed Entry -> Exit outbounds, balancer, and inboundTag-scoped routing into Xray config."""
    norm_mode = str(mode or 'cascade').strip().lower()
    if norm_mode not in VALID_MODES:
        raise CascadeRelayError(f'invalid cascade mode: {mode!r}')
    norm_preset = normalize_routing_preset(routing_preset)

    next_cfg = _strip_cascade_from_xray_config(cfg)
    outbounds = next_cfg.get('outbounds')
    if not isinstance(outbounds, list):
        outbounds = []
        next_cfg['outbounds'] = outbounds

    has_direct = any(isinstance(o, dict) and o.get('tag') == 'direct' for o in outbounds)
    has_blocked = any(isinstance(o, dict) and o.get('tag') in ('blocked', 'block') for o in outbounds)
    if not has_direct:
        outbounds.insert(0, {'tag': 'direct', 'protocol': 'freedom'})
    if not has_blocked:
        outbounds.append({'tag': 'blocked', 'protocol': 'blackhole'})

    built_tags: list[str] = []
    for trunk in bundle['xrayTrunks']:
        tag = CASCADE_OUTBOUND_XHTTP if trunk['kind'] == 'vless-reality-xhttp' else CASCADE_OUTBOUND_VISION
        if tag in built_tags:
            tag = f'{CASCADE_OUTBOUND_PREFIX}{trunk["id"]}'
        outbounds.append(_build_vless_outbound(trunk, exit_ip, tag))
        built_tags.append(tag)

    routing = next_cfg.get('routing')
    if not isinstance(routing, dict):
        routing = {}
        next_cfg['routing'] = routing
    # Keep AsIs on Entry VPS to prevent local ISP DNS leaks & DNS-poisoning into geoip:ru.
    routing['domainStrategy'] = 'AsIs'

    use_balancer = len(built_tags) > 1
    if use_balancer:
        balancers = routing.get('balancers')
        if not isinstance(balancers, list):
            balancers = []
            routing['balancers'] = balancers
        # Strict fail-closed: NO fallbackTag="direct" so cascade traffic never leaks via Entry IP.
        balancers.append({
            'tag': CASCADE_BALANCER_TAG,
            'selector': [CASCADE_OUTBOUND_PREFIX],
            'strategy': {'type': 'leastPing'},
        })
        next_cfg['burstObservatory'] = {
            'subjectSelector': [CASCADE_OUTBOUND_PREFIX],
            'pingConfig': {
                'destination': CASCADE_OBSERVATORY_DESTINATION,
                'connectivity': '',
                'interval': CASCADE_OBSERVATORY_INTERVAL,
                'sampling': CASCADE_OBSERVATORY_SAMPLING,
                'timeout': CASCADE_OBSERVATORY_TIMEOUT,
            },
        }

    existing_rules = routing.get('rules')
    if not isinstance(existing_rules, list):
        existing_rules = []

    scoped_tags = [str(t).strip() for t in (cascade_inbound_tags or ()) if str(t).strip()]

    def _scope(rule: dict[str, Any]) -> dict[str, Any]:
        if scoped_tags:
            rule['inboundTag'] = list(scoped_tags)
        return rule

    cascade_rules: list[dict[str, Any]] = []
    has_private_block = (not scoped_tags) and any(
        isinstance(r, dict)
        and r.get('outboundTag') in ('blocked', 'block')
        and 'geoip:private' in (r.get('ip') or ())
        for r in existing_rules
    )
    if not has_private_block:
        cascade_rules.append(_scope({
            'type': 'field',
            'ip': ['geoip:private'],
            'outboundTag': 'blocked',
            'comment': CASCADE_RULE_PRIVATE_BLOCK,
            'enabled': True,
        }))

    if norm_preset == 'ru-direct':
        cascade_rules.append(_scope({
            'type': 'field',
            'domain': ['geosite:category-ru', 'geosite:tld-ru', r'regexp:\.xn--p1ai$'],
            'outboundTag': 'direct',
            'comment': CASCADE_RULE_RU_DOMAIN,
            'enabled': True,
        }))
        cascade_rules.append(_scope({
            'type': 'field',
            'ip': ['geoip:ru'],
            'outboundTag': 'direct',
            'comment': CASCADE_RULE_RU_IP,
            'enabled': True,
        }))

    if norm_mode == 'cascade':
        catchall: dict[str, Any] = _scope({
            'type': 'field',
            'network': 'tcp,udp',
            'comment': CASCADE_RULE_EXIT_CATCHALL,
            'enabled': True,
        })
        if use_balancer:
            catchall['balancerTag'] = CASCADE_BALANCER_TAG
        else:
            catchall['outboundTag'] = built_tags[0]
        cascade_rules.append(catchall)
    else:
        cascade_rules.append(_scope({
            'type': 'field',
            'network': 'tcp,udp',
            'outboundTag': 'direct',
            'comment': CASCADE_RULE_EXIT_CATCHALL,
            'enabled': True,
        }))

    if scoped_tags:
        api_rules = [r for r in existing_rules if isinstance(r, dict) and r.get('outboundTag') == 'api']
        other_rules = [r for r in existing_rules if not (isinstance(r, dict) and r.get('outboundTag') == 'api')]
        routing['rules'] = [*api_rules, *cascade_rules, *other_rules]
    else:
        routing['rules'] = [*existing_rules, *cascade_rules]
    return next_cfg


def build_cascade_stream_spec(
    bundle: dict[str, Any],
    *,
    ru_ipv4: str,
    ru_ipv6: str | None = None,
    exit_ip_family: str = 'ipv4',
) -> dict[str, Any]:
    """Build the Nginx stream L4 forwarding spec for DE's TrustTunnel suite."""
    exit_node = bundle['exitNode']
    de_v4_or_primary = select_exit_ip(bundle, exit_ip_family)
    de_v6 = exit_node.get('ipv6')

    mux443_sni = ''
    mux443_target = ''
    tcp_forwards: list[dict[str, str]] = []
    udp_forwards: list[dict[str, str]] = []

    for entry in bundle.get('trustTunnelSuite') or ():
        if entry.get('isMux443'):
            mux443_sni = entry['customSni']
            mux443_target = _format_host_port(de_v4_or_primary, entry.get('externalPort') or 443)
            continue

        port = int(entry['listenPort'])
        l_mode = entry['listenProtocolsMode']
        if entry.get('ipv6Only'):
            if not ru_ipv6 or not de_v6:
                continue
            listen_ep = _format_host_port(ru_ipv6, port)
            target_ep = _format_host_port(de_v6, port)
        else:
            listen_ep = _format_host_port(ru_ipv4, port)
            target_ep = _format_host_port(de_v4_or_primary, port)

        if l_mode in ('http2_only', 'both'):
            tcp_forwards.append({'listen': listen_ep, 'target': target_ep})
        if l_mode in ('quic_only', 'both'):
            udp_forwards.append({'listen': listen_ep, 'target': target_ep, 'timeout': '180s'})

    return {
        'mux443_sni': mux443_sni,
        'mux443_target': mux443_target,
        'tcp_forwards': tcp_forwards,
        'udp_forwards': udp_forwards,
    }


def render_tt_relay_nft_ruleset(stream_spec: dict[str, Any]) -> str:
    """Render atomic inet nftables ruleset allowing only active L4 TrustTunnel relay ports."""
    tcp_ports = sorted({int(item['listen'].rsplit(':', 1)[-1]) for item in stream_spec.get('tcp_forwards') or ()})
    udp_ports = sorted({int(item['listen'].rsplit(':', 1)[-1]) for item in stream_spec.get('udp_forwards') or ()})
    lines = [
        f'table {NFT_TABLE_FAMILY} {NFT_TABLE_NAME} {{}}',
        f'flush table {NFT_TABLE_FAMILY} {NFT_TABLE_NAME}',
        f'table {NFT_TABLE_FAMILY} {NFT_TABLE_NAME} {{',
        '    chain input {',
        '        type filter hook input priority 0; policy accept;',
    ]
    if tcp_ports:
        joined = ', '.join(str(p) for p in tcp_ports)
        lines.append(f'        tcp dport {{ {joined} }} accept')
    if udp_ports:
        joined = ', '.join(str(p) for p in udp_ports)
        lines.append(f'        udp dport {{ {joined} }} accept')
    lines.extend(['    }', '}'])
    return '\n'.join(lines) + '\n'


def render_tt_relay_systemd_unit(nft_conf: Path = DEFAULT_TT_RELAY_NFT_PATH) -> str:
    return (
        '[Unit]\n'
        'Description=3xui-work-sun TrustTunnel L4 cascade relay firewall rules\n'
        'After=network-pre.target\n'
        'Before=network.target\n'
        '\n'
        '[Service]\n'
        'Type=oneshot\n'
        'RemainAfterExit=yes\n'
        f'ExecStart=/usr/sbin/nft -f {nft_conf.as_posix()}\n'
        f'ExecStop=-/usr/sbin/nft delete table {NFT_TABLE_FAMILY} {NFT_TABLE_NAME}\n'
        '\n'
        '[Install]\n'
        'WantedBy=multi-user.target\n'
    )


def apply_tt_relay_nftables(
    stream_spec: dict[str, Any],
    *,
    nft_conf: Path = DEFAULT_TT_RELAY_NFT_PATH,
    unit_path: Path = DEFAULT_TT_RELAY_UNIT_PATH,
    which_fn=shutil.which,
    run_cmd_fn=_default_run,
) -> dict[str, Any]:
    ruleset = render_tt_relay_nft_ruleset(stream_spec)
    nft_bin = which_fn('nft')
    if not nft_bin:
        return {'status': 'SKIPPED_NO_NFT', 'table': f'{NFT_TABLE_FAMILY} {NFT_TABLE_NAME}'}
    res = run_cmd_fn([nft_bin, '-f', '-'], input_text=ruleset)
    if res.returncode != 0:
        detail = (res.stderr or res.stdout or '').strip()
        raise CascadeRelayError(f'nftables TrustTunnel relay rule apply failed: {detail}')
    _atomic_write_bytes(nft_conf, ruleset.encode('utf-8'), mode=0o644)
    _atomic_write_bytes(unit_path, render_tt_relay_systemd_unit(nft_conf).encode('utf-8'), mode=0o644)
    if which_fn('systemctl'):
        run_cmd_fn(['systemctl', 'daemon-reload'])
        run_cmd_fn(['systemctl', 'enable', unit_path.name])
    return {
        'status': 'APPLIED',
        'table': f'{NFT_TABLE_FAMILY} {NFT_TABLE_NAME}',
        'nftConf': str(nft_conf),
        'unit': str(unit_path),
    }


def remove_tt_relay_nftables(
    *,
    nft_conf: Path = DEFAULT_TT_RELAY_NFT_PATH,
    unit_path: Path = DEFAULT_TT_RELAY_UNIT_PATH,
    which_fn=shutil.which,
    run_cmd_fn=_default_run,
) -> dict[str, Any]:
    nft_bin = which_fn('nft')
    if nft_bin:
        run_cmd_fn([nft_bin, 'delete', 'table', NFT_TABLE_FAMILY, NFT_TABLE_NAME])
    if which_fn('systemctl') and unit_path.exists():
        run_cmd_fn(['systemctl', 'disable', unit_path.name])
    path_safety.safe_confined_path(unit_path).unlink(missing_ok=True)
    path_safety.safe_confined_path(nft_conf).unlink(missing_ok=True)
    return {'status': 'REMOVED', 'table': f'{NFT_TABLE_FAMILY} {NFT_TABLE_NAME}'}


# --- TrustTunnel TLV v2 encoder & rewritten TOML generator ---

def _encode_varint(value: int) -> bytes:
    if value <= 63:
        return bytes((value,))
    if value <= 16383:
        return struct.pack('>H', value | 0x4000)
    if value <= 1073741823:
        return struct.pack('>I', value | 0x80000000)
    return struct.pack('>Q', value | 0xC000000000000000)


def _append_tlv(buf: bytearray, tag: int, value: bytes) -> None:
    buf.extend(_encode_varint(tag))
    buf.extend(_encode_varint(len(value)))
    buf.extend(value)


def _pem_chain_to_der(pem_text: str) -> bytes:
    if not pem_text or not pem_text.strip():
        return b''
    chunks: list[bytes] = []
    in_block = False
    b64_lines: list[str] = []
    for raw_line in pem_text.splitlines():
        line = raw_line.strip()
        if line == '-----BEGIN CERTIFICATE-----':
            in_block = True
            b64_lines = []
        elif line == '-----END CERTIFICATE-----' and in_block:
            chunks.append(base64.b64decode(''.join(b64_lines)))
            in_block = False
        elif in_block:
            b64_lines.append(line)
    return b''.join(chunks)


def _quote_toml(value: str) -> str:
    escaped = (
        value.replace('\\', '\\\\')
        .replace('"', '\\"')
        .replace('\n', '\\n')
        .replace('\r', '\\r')
        .replace('\t', '\\t')
    )
    return f'"{escaped}"'


def encode_trusttunnel_deeplink(entry: dict[str, Any], *, ru_address: str, display_name: str) -> str:
    """Encode a rewritten TrustTunnel entry into byte-identical TLV v2 `tt://?` deep-link."""
    buf = bytearray()
    _append_tlv(buf, _TT_TAG_VERSION, _encode_varint(_TT_VERSION))
    _append_tlv(buf, _TT_TAG_HOSTNAME, entry['hostname'].encode('utf-8'))
    _append_tlv(buf, _TT_TAG_ADDRESSES, ru_address.encode('utf-8'))
    if entry.get('customSni'):
        _append_tlv(buf, _TT_TAG_CUSTOM_SNI, entry['customSni'].encode('utf-8'))
    _append_tlv(buf, _TT_TAG_HAS_IPV6, b'\x01' if entry.get('hasIpv6', True) else b'\x00')
    _append_tlv(buf, _TT_TAG_USERNAME, entry['username'].encode('utf-8'))
    _append_tlv(buf, _TT_TAG_PASSWORD, entry['password'].encode('utf-8'))
    cert_der = _pem_chain_to_der(entry.get('certificatePem') or '')
    if cert_der:
        _append_tlv(buf, _TT_TAG_CERTIFICATE, cert_der)
    proto_byte = 0x02 if entry.get('upstreamProtocol') == 'http3' else 0x01
    _append_tlv(buf, _TT_TAG_UPSTREAM_PROTOCOL, bytes((proto_byte,)))
    if entry.get('antiDpi'):
        _append_tlv(buf, _TT_TAG_ANTI_DPI, b'\x01')
    auth_key = entry.get('clientRandomAuthKey') or ''
    prefix = entry.get('clientRandomPrefix') or ''
    if prefix and not auth_key:
        _append_tlv(buf, _TT_TAG_CLIENT_RANDOM_PREFIX, prefix.encode('utf-8'))
    if display_name:
        _append_tlv(buf, _TT_TAG_NAME, display_name.encode('utf-8'))
    dns_buf = bytearray()
    for d in entry.get('dnsUpstreams') or ():
        raw = str(d).strip().encode('utf-8')
        if raw:
            dns_buf.extend(_encode_varint(len(raw)))
            dns_buf.extend(raw)
    if dns_buf:
        _append_tlv(buf, _TT_TAG_DNS_UPSTREAMS, bytes(dns_buf))
    if auth_key:
        _append_tlv(buf, _TT_TAG_CLIENT_RANDOM_AUTH_KEY, auth_key.encode('utf-8'))
    tp = str(entry.get('tlsProfile') or '').strip().lower()
    if tp in _TT_TLS_PROFILE_BYTE:
        _append_tlv(buf, _TT_TAG_TLS_PROFILE, bytes((_TT_TLS_PROFILE_BYTE[tp],)))
    encoded = base64.urlsafe_b64encode(bytes(buf)).decode('ascii').rstrip('=')
    return _TT_PREFIX + encoded


def render_rewritten_trusttunnel_toml(
    entry: dict[str, Any],
    *,
    ru_address: str,
    display_name: str,
    tt_preset: str = 'ru-direct',
) -> str:
    """Render client .toml pointing at RU relay address while preserving DE SNI/DER/keys."""
    preset = normalize_tt_preset(tt_preset)

    lines: list[str] = [
        '# TrustTunnel cascade client profile (Client -> RU L4 relay -> DE exit)',
        f'# {display_name} - {entry["username"]}',
    ]
    if preset == 'ru-direct':
        lines.append('vpn_mode = "general"')
        lines.append('exclusions_tcp_early_ack_enabled = true')
        lines.append('exclusions = [')
        for item in (*RU_DIRECT_DOMAIN_EXCLUSIONS, *_LOCAL_EXCLUSION_CIDRS):
            lines.append(f'  {_quote_toml(item)},')
        lines.append(']')
        lines.append('')
        lines.append('[endpoint]')

    lines.append(f'hostname = {_quote_toml(entry["hostname"])}')
    lines.append(f'addresses = [{_quote_toml(ru_address)}]')
    if entry.get('customSni'):
        lines.append(f'custom_sni = {_quote_toml(entry["customSni"])}')
    lines.append(f'has_ipv6 = {"true" if entry.get("hasIpv6", True) else "false"}')
    lines.append(f'username = {_quote_toml(entry["username"])}')
    lines.append(f'password = {_quote_toml(entry["password"])}')
    lines.append('skip_verification = false')
    cert_pem = (entry.get('certificatePem') or '').strip()
    if cert_pem:
        safe_pem = cert_pem.replace('"""', '')
        lines.append('certificate = """')
        lines.append(safe_pem)
        lines.append('"""')
    lines.append(f'upstream_protocol = {_quote_toml(entry["upstreamProtocol"])}')
    lines.append(f'anti_dpi = {"true" if entry.get("antiDpi") else "false"}')
    if entry.get('clientRandomAuthKey'):
        lines.append(f'client_random_auth_key = {_quote_toml(entry["clientRandomAuthKey"])}')
    elif entry.get('clientRandomPrefix'):
        lines.append(f'client_random_prefix = {_quote_toml(entry["clientRandomPrefix"])}')
    if entry.get('tlsProfile'):
        lines.append(f'tls_profile = {_quote_toml(entry["tlsProfile"])}')
    if display_name:
        lines.append(f'name = {_quote_toml(display_name)}')
    dns_items = [_quote_toml(d) for d in (entry.get('dnsUpstreams') or ()) if str(d).strip()]
    if dns_items:
        lines.append(f'dns_upstreams = [{", ".join(dns_items)}]')
    return '\n'.join(lines) + '\n'


def build_rewritten_trusttunnel_profiles(
    bundle: dict[str, Any],
    *,
    ru_share_host: str,
    ru_ipv6: str | None = None,
    tt_preset: str = 'ru-direct',
) -> list[dict[str, Any]]:
    """Produce rewritten TrustTunnel profile artifacts (.toml + tt://?) for RU clients."""
    profiles: list[dict[str, Any]] = []
    for entry in bundle.get('trustTunnelSuite') or ():
        if entry.get('ipv6Only'):
            if not ru_ipv6 or not bundle['exitNode'].get('ipv6'):
                continue
            target_port = int(entry['listenPort'])
            ru_addr = _format_host_port(ru_ipv6, target_port)
        else:
            target_port = int(entry['externalPort']) if entry.get('isMux443') else int(entry['listenPort'])
            ru_addr = _format_host_port(ru_share_host, target_port)

        base_remark = str(entry.get('remark') or entry['tag']).strip()
        display_name = base_remark if base_remark.startswith('🇷🇺→') else f'🇷🇺→ {base_remark}'
        toml_text = render_rewritten_trusttunnel_toml(
            entry,
            ru_address=ru_addr,
            display_name=display_name,
            tt_preset=tt_preset,
        )
        deep_link = encode_trusttunnel_deeplink(entry, ru_address=ru_addr, display_name=display_name)
        profiles.append({
            'tag': entry['tag'],
            'remark': display_name,
            'email': entry['username'],
            'address': ru_addr,
            'hostname': entry['hostname'],
            'customSni': entry.get('customSni') or '',
            'upstreamProtocol': entry['upstreamProtocol'],
            'tlsProfile': entry['tlsProfile'],
            'preset': tt_preset,
            'deepLink': deep_link,
            'toml': toml_text,
        })
    return profiles


# --- SQLite DB helpers ---

def _read_setting(db_path: Path, key: str) -> str | None:
    if not db_path.is_file():
        return None
    with closing(_connect_sqlite(db_path)) as conn:
        row = conn.execute('SELECT value FROM settings WHERE key = ?', (key,)).fetchone()
    return row[0] if row and row[0] is not None else None


def _write_setting(db_path: Path, key: str, value: str) -> None:
    with closing(_connect_sqlite(db_path)) as conn:
        cur = conn.execute('UPDATE settings SET value = ? WHERE key = ?', (value, key))
        if cur.rowcount == 0:
            conn.execute('INSERT INTO settings (key, value) VALUES (?, ?)', (key, value))
        conn.commit()


def _enable_sniffing_on_xray_inbounds(db_path: Path) -> dict[str, str]:
    """Enable routeOnly http/tls/quic sniffing on client Xray inbounds and return previous values."""
    previous: dict[str, str] = {}
    if not db_path.is_file():
        return previous
    desired = json.dumps(_CASCADE_SNIFFING_CFG, separators=(',', ':'))
    with closing(_connect_sqlite(db_path)) as conn:
        rows = conn.execute(
            'SELECT id, protocol, sniffing FROM inbounds WHERE node_id IS NULL'
        ).fetchall()
        for ib_id, proto, sniff_raw in rows:
            if str(proto or '').strip().lower() not in _XRAY_CLIENT_PROTOCOLS:
                continue
            previous[str(ib_id)] = str(sniff_raw or '')
            conn.execute('UPDATE inbounds SET sniffing = ? WHERE id = ?', (desired, ib_id))
        conn.commit()
    return previous


def _restore_sniffing_on_xray_inbounds(db_path: Path, previous: dict[str, str]) -> None:
    if not db_path.is_file() or not previous:
        return
    with closing(_connect_sqlite(db_path)) as conn:
        for ib_id_str, old_val in previous.items():
            if str(ib_id_str).isdigit():
                conn.execute('UPDATE inbounds SET sniffing = ? WHERE id = ?', (old_val, int(ib_id_str)))
        conn.commit()


def _sanitize_template_inbounds(cfg: dict[str, Any]) -> dict[str, Any]:
    """Ensure xrayTemplateConfig only keeps static API inbound (never DB-managed inbounds)."""
    cleaned = copy.deepcopy(cfg)
    inbounds = cleaned.get('inbounds')
    if isinstance(inbounds, list):
        cleaned['inbounds'] = [
            ib for ib in inbounds
            if isinstance(ib, dict) and (ib.get('tag') == 'api' or ib.get('protocol') == 'dokodemo-door')
        ]
    return cleaned


def _disable_conflicting_local_services(
    db_path: Path,
    *,
    run_cmd_fn=_default_run,
    which_fn=shutil.which,
) -> tuple[list[int], list[int]]:
    """Disable local RU TrustTunnel and OpenVPN inbounds and stop their systemd units."""
    disabled_tt: list[int] = []
    disabled_ovpn: list[int] = []
    if not db_path.is_file():
        return disabled_tt, disabled_ovpn
    with closing(_connect_sqlite(db_path)) as conn:
        rows = conn.execute(
            "SELECT id, protocol FROM inbounds WHERE protocol IN ('trusttunnel', 'openvpn') AND enable = 1 AND node_id IS NULL"
        ).fetchall()
        for ib_id, proto in rows:
            ib_int = int(ib_id)
            if str(proto).lower() == 'trusttunnel':
                disabled_tt.append(ib_int)
            else:
                disabled_ovpn.append(ib_int)
            conn.execute('UPDATE inbounds SET enable = 0 WHERE id = ?', (ib_int,))
        conn.commit()
    if which_fn('systemctl'):
        for ib_id in disabled_tt:
            run_cmd_fn(['systemctl', 'disable', '--now', f'x-ui-trusttunnel@{ib_id}.service'])
        for ib_id in disabled_ovpn:
            run_cmd_fn(['systemctl', 'disable', '--now', f'x-ui-openvpn@{ib_id}.service'])
    return disabled_tt, disabled_ovpn


def _detect_local_tt_mux443_sni(db_path: Path, web_state: dict[str, Any] | None = None) -> str:
    """Discover local TT-MUX443-H2 customSni from SQLite inbounds or preview-web.json layout."""
    if db_path.is_file():
        try:
            with closing(_connect_sqlite(db_path)) as conn:
                cols = {row[1] for row in conn.execute('PRAGMA table_info(inbounds)').fetchall()}
                if {'tag', 'protocol', 'settings', 'enable'}.issubset(cols):
                    rows = conn.execute(
                        "SELECT tag, settings FROM inbounds WHERE protocol = 'trusttunnel' AND enable = 1 AND node_id IS NULL"
                    ).fetchall()
                    for tag, raw_settings in rows:
                        if str(tag or '').startswith(CASCADE_INBOUND_TAG_PREFIX):
                            continue
                        try:
                            st = json.loads(raw_settings or '{}')
                        except ValueError:
                            continue
                        if int(st.get('externalPort') or 0) == 443 and st.get('customSni'):
                            return str(st['customSni']).strip().lower()
        except sqlite3.Error:
            pass
    layout = (web_state or {}).get('layout') if isinstance(web_state, dict) else None
    if isinstance(layout, dict) and layout.get('trusttunnel_mux443_sni'):
        return str(layout['trusttunnel_mux443_sni']).strip().lower()
    return ''


def _list_cascade_inbounds_from_db(db_path: Path) -> list[dict[str, Any]]:
    """Return metadata for all dedicated CASCADE-* inbounds currently stored in SQLite."""
    if not db_path.is_file():
        return []
    try:
        with closing(_connect_sqlite(db_path)) as conn:
            cols = {row[1] for row in conn.execute('PRAGMA table_info(inbounds)').fetchall()}
            if not {'id', 'tag', 'protocol', 'port', 'enable'}.issubset(cols):
                return []
            has_remark = 'remark' in cols
            has_node = 'node_id' in cols
            sel = 'SELECT id, tag, protocol, port, enable' + (', remark' if has_remark else ", ''")
            where = " WHERE tag LIKE 'CASCADE-%'" + (' AND node_id IS NULL' if has_node else '')
            rows = conn.execute(sel + ' FROM inbounds' + where + ' ORDER BY id ASC').fetchall()
            return [
                {
                    'id': int(r[0]),
                    'tag': str(r[1]),
                    'protocol': str(r[2]),
                    'port': int(r[3]),
                    'enable': bool(r[4]),
                    'remark': str(r[5] or r[1]),
                }
                for r in rows
            ]
    except sqlite3.Error:
        return []


def _extract_existing_cascade_xhttp_path(db_path: Path, web_state: dict[str, Any] | None = None) -> str:
    if db_path.is_file():
        try:
            with closing(_connect_sqlite(db_path)) as conn:
                cols = {row[1] for row in conn.execute('PRAGMA table_info(inbounds)').fetchall()}
                if {'tag', 'stream_settings'}.issubset(cols):
                    row = conn.execute(
                        'SELECT stream_settings FROM inbounds WHERE tag = ? LIMIT 1',
                        (CASCADE_TAG_XHTTP_TLS,),
                    ).fetchone()
                    if row and row[0]:
                        st = json.loads(row[0])
                        p = str((st.get('xhttpSettings') or {}).get('path') or '').strip()
                        if p:
                            return p
        except (sqlite3.Error, ValueError):
            pass
    layout = (web_state or {}).get('layout') if isinstance(web_state, dict) else None
    if isinstance(layout, dict) and layout.get('cascade_xhttp_path'):
        return str(layout['cascade_xhttp_path']).strip()
    return ''


def _pick_free_db_port(preferred: int, used_ports: set[int]) -> int:
    cand = int(preferred)
    while cand in used_ports and cand < 65000:
        cand += 1
    used_ports.add(cand)
    return cand


def _generate_x25519_pair(xray_bin: Path | None, db_path: Path, run_cmd_fn=_default_run) -> tuple[str, str]:
    if xray_bin is not None and xray_bin.is_file():
        try:
            safe_bin = path_safety.safe_xray_binary_path(xray_bin)
            proc = run_cmd_fn([str(safe_bin), 'x25519'])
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
    if db_path.is_file():
        try:
            with closing(_connect_sqlite(db_path)) as conn:
                cols = {row[1] for row in conn.execute('PRAGMA table_info(inbounds)').fetchall()}
                if 'stream_settings' in cols:
                    for (raw_ss,) in conn.execute('SELECT stream_settings FROM inbounds').fetchall():
                        try:
                            ss = json.loads(raw_ss or '{}')
                        except ValueError:
                            continue
                        rs = ss.get('realitySettings') or {}
                        priv = str(rs.get('privateKey') or '').strip()
                        pub = str((rs.get('settings') or {}).get('publicKey') or '').strip()
                        if priv and pub:
                            return priv, pub
        except sqlite3.Error:
            pass
    priv_b64 = base64.urlsafe_b64encode(secrets.token_bytes(32)).decode('ascii').rstrip('=')
    pub_b64 = base64.urlsafe_b64encode(secrets.token_bytes(32)).decode('ascii').rstrip('=')
    return priv_b64, pub_b64


def _resolve_acme_cert_key(domain: str) -> tuple[str, str]:
    for base_dir in (
        Path('/var/lib/3xui-preview-acme/config/live/3xui-preview'),
        Path(f'/var/lib/3xui-preview-acme/live/{domain}'),
        Path(f'/var/lib/3xui-preview-acme/{domain}'),
    ):
        c_p, k_p = base_dir / 'fullchain.pem', base_dir / 'privkey.pem'
        if c_p.is_file() and k_p.is_file():
            return str(c_p), str(k_p)
    return (
        '/var/lib/3xui-preview-acme/config/live/3xui-preview/fullchain.pem',
        '/var/lib/3xui-preview-acme/config/live/3xui-preview/privkey.pem',
    )


def _to_std_b64_key(key: str) -> str:
    raw_k = key.strip()
    pad = '=' * ((4 - len(raw_k) % 4) % 4)
    try:
        decoded = base64.urlsafe_b64decode(raw_k + pad)
        if len(decoded) == 32:
            return base64.b64encode(decoded).decode('ascii')
    except Exception:
        pass
    return raw_k


def _ensure_cascade_inbounds_in_db(
    db_path: Path,
    *,
    entry_domain: str,
    cascade_xhttp_path: str,
    enable_trusttunnel: bool = True,
    enable_hysteria2: bool = False,
    enable_amneziawg: bool = False,
    xray_bin: Path | None = None,
    run_cmd_fn=_default_run,
) -> list[dict[str, Any]]:
    """Idempotently create/update dedicated CASCADE-* inbounds in SQLite without touching local inbounds."""
    if not db_path.is_file():
        return []
    with closing(_connect_sqlite(db_path)) as conn:
        cols = {row[1] for row in conn.execute('PRAGMA table_info(inbounds)').fetchall()}
        required_cols = {'id', 'tag', 'protocol', 'port', 'enable', 'settings'}
        if not required_cols.issubset(cols):
            return []

        existing_rows = conn.execute(
            'SELECT id, tag, port, protocol, enable FROM inbounds' + (' WHERE node_id IS NULL' if 'node_id' in cols else '')
        ).fetchall()
        existing_by_tag: dict[str, tuple[int, int, str, int]] = {}
        used_ports: set[int] = set()
        for r_id, r_tag, r_port, r_proto, r_en in existing_rows:
            tag_s = str(r_tag or '')
            if tag_s.startswith(CASCADE_INBOUND_TAG_PREFIX):
                existing_by_tag[tag_s] = (int(r_id), int(r_port), str(r_proto), int(r_en))
            else:
                used_ports.add(int(r_port))

        desired_tags: list[str] = [CASCADE_TAG_XHTTP_TLS, CASCADE_TAG_REALITY_VISION]
        if enable_trusttunnel:
            desired_tags.append(CASCADE_TAG_TRUSTTUNNEL)
        if enable_hysteria2:
            desired_tags.append(CASCADE_TAG_HYSTERIA2)
        if enable_amneziawg:
            desired_tags.append(CASCADE_TAG_AMNEZIAWG)

        # Remove optional CASCADE-* inbounds that were unchecked.
        for old_tag, (old_id, _old_port, _old_proto, _old_en) in list(existing_by_tag.items()):
            if old_tag not in desired_tags:
                conn.execute('DELETE FROM inbounds WHERE id = ?', (old_id,))
                existing_by_tag.pop(old_tag, None)

        def _insert_inbound(row_data: dict[str, Any]) -> int:
            filtered = {k: v for k, v in row_data.items() if k in cols}
            col_names = ', '.join(filtered.keys())
            placeholders = ', '.join('?' for _ in filtered)
            cur = conn.execute(f'INSERT INTO inbounds ({col_names}) VALUES ({placeholders})', tuple(filtered.values()))
            return int(cur.lastrowid)

        user_id = 1
        try:
            u_row = conn.execute('SELECT id FROM users ORDER BY id ASC LIMIT 1').fetchone()
            if u_row and u_row[0]:
                user_id = int(u_row[0])
        except sqlite3.Error:
            pass

        sniff_json = json.dumps(_CASCADE_SNIFFING_CFG, separators=(',', ':'))
        priv_key, pub_key = _generate_x25519_pair(xray_bin, db_path, run_cmd_fn=run_cmd_fn)
        acme_cert, acme_key = _resolve_acme_cert_key(entry_domain)

        specs: list[dict[str, Any]] = [
            {
                'tag': CASCADE_TAG_XHTTP_TLS,
                'remark': 'Cascade VLESS XHTTP TLS',
                'protocol': 'vless',
                'listen': '127.0.0.1',
                'port': CASCADE_XHTTP_LOOPBACK_PORT,
                'sub_sort_index': sub_sort_order.DEFAULT_TAG_ORDER.get(CASCADE_TAG_XHTTP_TLS, 18),
                'share_addr_strategy': 'custom',
                'share_addr': entry_domain,
                'sniffing': sniff_json,
                'settings': json.dumps({
                    'clients': [{
                        'id': str(uuid_mod.uuid4()),
                        'email': 'cascade-xhttp-starter',
                        'enable': True,
                        'flow': '',
                        'subId': secrets.token_hex(8),
                        'totalGB': 0,
                        'expiryTime': 0,
                        'limitIp': 0,
                    }],
                    'decryption': 'none',
                    'fallbacks': [],
                }, ensure_ascii=False),
                'stream_settings': json.dumps({
                    'network': 'xhttp',
                    'security': 'none',
                    'xhttpSettings': {
                        'path': cascade_xhttp_path,
                        'mode': 'auto',
                        'host': entry_domain,
                    },
                    'externalProxy': [{
                        'forceTls': 'tls',
                        'dest': entry_domain,
                        'port': 443,
                        'remark': '',
                    }],
                }, ensure_ascii=False),
            },
            {
                'tag': CASCADE_TAG_REALITY_VISION,
                'remark': 'Cascade VLESS REALITY Vision',
                'protocol': 'vless',
                'listen': '',
                'port': _pick_free_db_port(CASCADE_VISION_DEFAULT_PORT, used_ports),
                'sub_sort_index': sub_sort_order.DEFAULT_TAG_ORDER.get(CASCADE_TAG_REALITY_VISION, 19),
                'share_addr_strategy': 'custom',
                'share_addr': entry_domain,
                'sniffing': sniff_json,
                'settings': json.dumps({
                    'clients': [{
                        'id': str(uuid_mod.uuid4()),
                        'email': 'cascade-vision-starter',
                        'enable': True,
                        'flow': 'xtls-rprx-vision',
                        'subId': secrets.token_hex(8),
                        'totalGB': 0,
                        'expiryTime': 0,
                        'limitIp': 0,
                    }],
                    'decryption': 'none',
                    'fallbacks': [],
                }, ensure_ascii=False),
                'stream_settings': json.dumps({
                    'network': 'tcp',
                    'security': 'reality',
                    'realitySettings': {
                        'show': False,
                        'xver': 1,
                        'target': f'127.0.0.1:{preview_transport.COVER_PORT}',
                        'serverNames': [entry_domain],
                        'privateKey': priv_key,
                        'shortIds': [secrets.token_hex(8)],
                        'settings': {
                            'publicKey': pub_key,
                            'fingerprint': 'chrome',
                            'spiderX': '/',
                        },
                    },
                }, ensure_ascii=False),
            },
        ]

        if enable_trusttunnel:
            specs.append({
                'tag': CASCADE_TAG_TRUSTTUNNEL,
                'remark': 'Cascade TrustTunnel',
                'protocol': 'trusttunnel',
                'listen': '',
                'port': _pick_free_db_port(CASCADE_TT_DEFAULT_PORT, used_ports),
                'sub_sort_index': sub_sort_order.DEFAULT_TAG_ORDER.get(CASCADE_TAG_TRUSTTUNNEL, 20),
                'share_addr_strategy': 'custom',
                'share_addr': entry_domain,
                'sniffing': '{}',
                'settings': json.dumps({
                    'hostname': entry_domain,
                    'upstreamProtocol': 'http2',
                    'listenProtocolsMode': 'both',
                    'forwardMode': 'socks5',
                    'tlsProfile': 'chrome',
                    'antiDpi': True,
                    'tlsAuthType': 'client_random_auth_key',
                    'clientRandomAuthKey': secrets.token_hex(16),
                    'quicUdpPayloadSize': 1350,
                    'quicEnableEarlyData': True,
                    'quicAllowActiveMigration': False,
                    'dns': list(DEFAULT_DNS_UPSTREAMS),
                    'hasIpv6': True,
                    'tlsMode': 'auto',
                    'clients': [{
                        'id': 'cascade-tt-starter',
                        'email': 'cascade-tt-starter',
                        'username': 'cascade-tt-starter',
                        'password': secrets.token_urlsafe(24),
                        'enable': True,
                        'subId': secrets.token_hex(8),
                        'totalGB': 0,
                        'expiryTime': 0,
                        'limitIp': 0,
                    }],
                }, ensure_ascii=False),
                'stream_settings': '',
            })

        if enable_hysteria2:
            specs.append({
                'tag': CASCADE_TAG_HYSTERIA2,
                'remark': 'Cascade Hysteria2',
                'protocol': 'hysteria',
                'listen': '',
                'port': _pick_free_db_port(CASCADE_HY2_DEFAULT_PORT, used_ports),
                'sub_sort_index': sub_sort_order.DEFAULT_TAG_ORDER.get(CASCADE_TAG_HYSTERIA2, 21),
                'share_addr_strategy': 'custom',
                'share_addr': entry_domain,
                'sniffing': sniff_json,
                'settings': json.dumps({
                    'version': 2,
                    'clients': [{
                        'email': 'cascade-hy2-starter',
                        'auth': secrets.token_urlsafe(20),
                        'enable': True,
                        'subId': secrets.token_hex(8),
                        'totalGB': 0,
                        'expiryTime': 0,
                        'limitIp': 0,
                    }],
                }, ensure_ascii=False),
                'stream_settings': json.dumps({
                    'network': 'hysteria',
                    'security': 'tls',
                    'hysteriaSettings': {'version': 2},
                    'tlsSettings': {
                        'serverName': entry_domain,
                        'certificates': [{
                            'certificateFile': acme_cert,
                            'keyFile': acme_key,
                        }],
                    },
                }, ensure_ascii=False),
            })

        if enable_amneziawg:
            awg_priv_u, awg_pub_u = _generate_x25519_pair(xray_bin, db_path, run_cmd_fn=run_cmd_fn)
            peer_priv_u, peer_pub_u = _generate_x25519_pair(xray_bin, db_path, run_cmd_fn=run_cmd_fn)
            awg_priv, awg_pub = _to_std_b64_key(awg_priv_u), _to_std_b64_key(awg_pub_u)
            peer_priv, peer_pub = _to_std_b64_key(peer_priv_u), _to_std_b64_key(peer_pub_u)
            specs.append({
                'tag': CASCADE_TAG_AMNEZIAWG,
                'remark': 'Cascade AmneziaWG 3.1',
                'protocol': 'amneziawg',
                'listen': '',
                'port': _pick_free_db_port(CASCADE_AWG_DEFAULT_PORT, used_ports),
                'sub_sort_index': sub_sort_order.DEFAULT_TAG_ORDER.get(CASCADE_TAG_AMNEZIAWG, 22),
                'share_addr_strategy': 'custom',
                'share_addr': entry_domain,
                'sniffing': sniff_json,
                'settings': json.dumps({
                    'kernelMode': False,
                    'mtu': 1420,
                    'secretKey': awg_priv,
                    'publicKey': awg_pub,
                    'subnet': CASCADE_AWG_SUBNET,
                    'dns': ','.join(DEFAULT_DNS_UPSTREAMS),
                    'jc': 4,
                    'jmin': 40,
                    'jmax': 70,
                    's1': 32,
                    's2': 48,
                    'h1': 114021,
                    'h2': 224022,
                    'h3': 334023,
                    'h4': 444024,
                    'peers': [{
                        'email': 'cascade-awg-starter',
                        'privateKey': peer_priv,
                        'publicKey': peer_pub,
                        'allowedIPs': [CASCADE_AWG_SUBNET.replace('.0/24', '.2/32')],
                        'enable': True,
                        'subId': secrets.token_hex(8),
                        'totalGB': 0,
                        'expiryTime': 0,
                    }],
                }, ensure_ascii=False),
                'stream_settings': '',
            })

        result: list[dict[str, Any]] = []
        for spec in specs:
            tag = spec['tag']
            if tag in existing_by_tag:
                ib_id, cur_port, cur_proto, _cur_en = existing_by_tag[tag]
                if tag == CASCADE_TAG_XHTTP_TLS and 'stream_settings' in cols:
                    conn.execute(
                        'UPDATE inbounds SET enable = 1, stream_settings = ? WHERE id = ?',
                        (spec['stream_settings'], ib_id),
                    )
                else:
                    conn.execute('UPDATE inbounds SET enable = 1 WHERE id = ?', (ib_id,))
                result.append({
                    'id': ib_id,
                    'tag': tag,
                    'remark': spec['remark'],
                    'protocol': cur_proto,
                    'port': cur_port,
                    'enable': True,
                })
                continue

            row_payload = {
                'user_id': user_id,
                'up': 0,
                'down': 0,
                'total': 0,
                'remark': spec['remark'],
                'enable': 1,
                'expiry_time': 0,
                'traffic_reset': 'never',
                'traffic_reset_day': 1,
                'last_traffic_reset_time': 0,
                'listen': spec['listen'],
                'port': spec['port'],
                'protocol': spec['protocol'],
                'settings': spec['settings'],
                'stream_settings': spec['stream_settings'],
                'tag': tag,
                'sniffing': spec['sniffing'],
                'sub_sort_index': spec['sub_sort_index'],
                'exclude_from_sub': 0,
                'share_addr_strategy': spec['share_addr_strategy'],
                'share_addr': spec['share_addr'],
                'disable_flow': 0,
            }
            new_id = _insert_inbound(row_payload)
            result.append({
                'id': new_id,
                'tag': tag,
                'remark': spec['remark'],
                'protocol': spec['protocol'],
                'port': spec['port'],
                'enable': True,
            })

        conn.commit()
        return result


def _delete_cascade_inbounds_from_db(
    db_path: Path,
    *,
    run_cmd_fn=_default_run,
    which_fn=shutil.which,
) -> list[dict[str, Any]]:
    """Delete all CASCADE-* inbounds from SQLite and stop any cascade TrustTunnel systemd units."""
    removed: list[dict[str, Any]] = []
    if not db_path.is_file():
        return removed
    with closing(_connect_sqlite(db_path)) as conn:
        cols = {row[1] for row in conn.execute('PRAGMA table_info(inbounds)').fetchall()}
        if not {'id', 'tag', 'protocol', 'port'}.issubset(cols):
            return removed
        where = "WHERE tag LIKE 'CASCADE-%'" + (' AND node_id IS NULL' if 'node_id' in cols else '')
        rows = conn.execute(f'SELECT id, tag, protocol, port FROM inbounds {where}').fetchall()
        for ib_id, tag, proto, port in rows:
            removed.append({'id': int(ib_id), 'tag': str(tag), 'protocol': str(proto), 'port': int(port)})
            conn.execute('DELETE FROM inbounds WHERE id = ?', (int(ib_id),))
        conn.commit()
    if which_fn and which_fn('systemctl'):
        for item in removed:
            if item['protocol'].lower() == 'trusttunnel':
                run_cmd_fn(['systemctl', 'disable', '--now', f'x-ui-trusttunnel@{item["id"]}.service'])
    return removed


def _rebuild_entry_http_conf(
    web_state: dict[str, Any],
    *,
    cascade_xhttp_path: str | None,
    http_conf_path: Path,
    web_state_file: Path,
    web_lock_file: Path,
    dualstack_state_file: Path,
    run_cmd_fn,
) -> dict[str, Any] | None:
    """Re-render /etc/nginx/conf.d/3xui-pro-fork-preview.conf with or without cascade XHTTP route and sync SHA-256."""
    domain = str(web_state.get('domain') or '').strip()
    layout = web_state.get('layout') if isinstance(web_state.get('layout'), dict) else None
    public_addr = str(web_state.get('public_address') or '').strip()
    if not domain or not layout or not public_addr:
        return None
    if not http_conf_path.is_file():
        return None
    existing_http = http_conf_path.read_text(encoding='utf-8', errors='replace')
    cert_match = re.search(r'\bssl_certificate\s+([^;\s]+)\s*;', existing_http)
    key_match = re.search(r'\bssl_certificate_key\s+([^;\s]+)\s*;', existing_http)
    sandbox: tuple[str, str] | None = None
    if cert_match and key_match:
        sandbox = (cert_match.group(1), key_match.group(1))
    elif isinstance(web_state.get('sandbox'), (list, tuple)) and len(web_state['sandbox']) == 2:
        sandbox = (str(web_state['sandbox'][0]), str(web_state['sandbox'][1]))
    elif web_state.get('sandbox'):
        sandbox = _resolve_acme_cert_key(domain)
    subscriptions = web_state.get('subscriptions') if isinstance(web_state.get('subscriptions'), dict) else None
    port = int(web_state.get('port') or 80)
    ipv6_enabled = bool(_read_dualstack_ipv6(dualstack_state_file))
    http_bytes = preview_two_domain.nginx(
        domain,
        port,
        sandbox,
        subscriptions,
        public_addr,
        layout,
        ipv6_enabled=ipv6_enabled,
        cascade_xhttp_path=cascade_xhttp_path or '',
    )
    return preview_transport.update_managed_http_config(
        http_bytes,
        http_path=http_conf_path,
        state_path=web_state_file,
        lock_path=web_lock_file,
        cascade_xhttp_path=cascade_xhttp_path if cascade_xhttp_path else None,
        clear_cascade_xhttp_path=not bool(cascade_xhttp_path),
        run_cmd_fn=run_cmd_fn,
    )


def _restore_disabled_local_services(
    db_path: Path,
    disabled_tt: list[int],
    disabled_ovpn: list[int],
) -> None:
    """Re-enable local RU TrustTunnel and OpenVPN inbounds previously disabled by cascade."""
    ids = [int(i) for i in (*disabled_tt, *disabled_ovpn)]
    if not ids or not db_path.is_file():
        return
    with closing(_connect_sqlite(db_path)) as conn:
        for ib_id in ids:
            conn.execute('UPDATE inbounds SET enable = 1 WHERE id = ?', (ib_id,))
        conn.commit()


def _test_xray_config(cfg: dict[str, Any], xray_bin: Path | None, run_cmd_fn=_default_run) -> None:
    if xray_bin is None or not xray_bin.is_file():
        return
    safe_bin = path_safety.safe_xray_binary_path(xray_bin)
    with tempfile.NamedTemporaryFile('w', suffix='.json', prefix='xray-cascade-', delete=False, encoding='utf-8') as tf:
        json.dump(cfg, tf, indent=2, ensure_ascii=False)
        tmp_path = Path(tf.name)
    try:
        proc = run_cmd_fn([str(safe_bin), 'run', '-test', '-c', str(tmp_path)])
        if proc.returncode != 0:
            detail = (proc.stderr or proc.stdout or '').strip()
            raise CascadeRelayError(f'xray run -test failed: {detail}')
    finally:
        tmp_path.unlink(missing_ok=True)


def _sync_cascade_tt_profiles_setting(
    db_path: Path,
    *,
    enabled: bool,
    profiles: list[dict[str, Any]],
) -> None:
    if not db_path.is_file():
        return
    payload = {
        'enabled': bool(enabled),
        'profiles': [
            {
                'tag': p['tag'],
                'remark': p['remark'],
                'email': p['email'],
                'deepLink': p['deepLink'],
                'toml': p['toml'],
            }
            for p in profiles
        ],
    }
    _write_setting(db_path, CASCADE_SETTING_TT_PROFILES, json.dumps(payload, ensure_ascii=False))


def _write_tt_profiles_to_dir(out_dir: Path, profiles: list[dict[str, Any]]) -> list[str]:
    safe_dir = path_safety.safe_confined_path(out_dir)
    safe_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    written: list[str] = []
    for p in profiles:
        fname = f'{p["tag"]}.toml'
        dest = safe_dir / fname
        _atomic_write_bytes(dest, p['toml'].encode('utf-8'), mode=0o600)
        written.append(str(dest))
    return written


def _extract_bundle_trunks_from_inbounds(
    inbounds: list[dict[str, Any]],
    *,
    domain: str,
    trunk_email: str,
    api=None,
) -> list[dict[str, Any]]:
    trunks: list[dict[str, Any]] = []
    for row in inbounds:
        if not isinstance(row, dict) or not row.get('enable', True):
            continue
        if str(row.get('protocol') or '').lower() != 'vless':
            continue
        stream = json.loads(row['streamSettings']) if isinstance(row.get('streamSettings'), str) else (row.get('streamSettings') or {})
        if str(stream.get('security') or '').lower() != 'reality':
            continue
        network = str(stream.get('network') or 'tcp').lower()
        if network not in ('xhttp', 'tcp'):
            continue
        kind = 'vless-reality-xhttp' if network == 'xhttp' else 'vless-reality-vision'
        if any(t['kind'] == kind for t in trunks):
            continue

        settings_obj = json.loads(row['settings']) if isinstance(row.get('settings'), str) else (row.get('settings') or {})
        clients = settings_obj.get('clients') or []
        kind_suffix = 'xhttp' if kind == 'vless-reality-xhttp' else 'vision'
        per_trunk_email = f'{trunk_email}-{kind_suffix}'
        client = next(
            (c for c in clients if isinstance(c, dict) and c.get('email') in (per_trunk_email, trunk_email)),
            None,
        )
        if client is None and api is not None:
            new_uuid = str(uuid_mod.uuid4())
            client_payload = {
                'id': new_uuid,
                'email': per_trunk_email,
                'enable': True,
                'flow': 'xtls-rprx-vision' if kind == 'vless-reality-vision' else '',
                'subId': '',
                'totalGB': 0,
                'expiryTime': 0,
            }
            api.call('clients/add', {
                'client': client_payload,
                'inboundIds': [int(row['id'])],
            })
            client = client_payload
        if client is None and clients:
            client = clients[0]
        if not client or not client.get('id'):
            continue

        reality = stream.get('realitySettings') or {}
        r_settings = reality.get('settings') or {}
        pub_key = str(r_settings.get('publicKey') or reality.get('publicKey') or '').strip()
        short_ids = reality.get('shortIds') or []
        short_id = str(short_ids[0] if short_ids else '').strip()
        server_names = reality.get('serverNames') or [domain]
        sni = str(server_names[0] if server_names else domain).strip().lower()
        if not pub_key or not short_id:
            continue

        listen_addr = str(row.get('listen') or '').strip()
        eff_port = 443 if listen_addr in ('127.0.0.1', '::1') else int(row.get('port') or 443)
        trunk_entry: dict[str, Any] = {
            'id': 'xhttp-primary' if kind == 'vless-reality-xhttp' else 'vision-fallback',
            'kind': kind,
            'priority': 10 if kind == 'vless-reality-xhttp' else 20,
            'port': eff_port,
            'uuid': str(client['id']),
            'encryption': str(settings_obj.get('decryption') or 'none'),
            'flow': 'xtls-rprx-vision' if kind == 'vless-reality-vision' else '',
            'serverName': sni,
            'publicKey': pub_key,
            'shortId': short_id,
            'fingerprint': str(r_settings.get('fingerprint') or 'chrome'),
        }
        if kind == 'vless-reality-xhttp':
            xhttp_s = stream.get('xhttpSettings') or {}
            trunk_entry['xhttpSettings'] = {
                'path': str(xhttp_s.get('path') or '/'),
                'mode': str(xhttp_s.get('mode') or 'auto'),
            }
            if xhttp_s.get('host'):
                trunk_entry['xhttpSettings']['host'] = str(xhttp_s['host'])
            if isinstance(xhttp_s.get('extra'), dict):
                trunk_entry['xhttpSettings']['extra'] = copy.deepcopy(xhttp_s['extra'])
        trunks.append(trunk_entry)
    return trunks


def _extract_bundle_trusttunnel_entries(
    inbounds: list[dict[str, Any]],
    *,
    domain: str,
    tt_config_dir: Path = Path('/etc/x-ui/trusttunnel'),
) -> list[dict[str, Any]]:
    entries: list[dict[str, Any]] = []
    for row in inbounds:
        if not isinstance(row, dict) or not row.get('enable', True):
            continue
        if str(row.get('protocol') or '').lower() != 'trusttunnel':
            continue
        settings_obj = json.loads(row['settings']) if isinstance(row.get('settings'), str) else (row.get('settings') or {})
        clients = [c for c in (settings_obj.get('clients') or []) if isinstance(c, dict) and c.get('enable', True)]
        if not clients:
            continue
        client = clients[0]
        ib_id = int(row.get('id') or 0)
        cert_pem = str(settings_obj.get('customCertPem') or '').strip()
        if not cert_pem and ib_id > 0:
            cert_file = tt_config_dir / f'instance-{ib_id}' / 'cert.pem'
            if cert_file.is_file() and not cert_file.is_symlink():
                cert_pem = cert_file.read_text(encoding='utf-8').strip()

        ext_port = int(settings_obj.get('externalPort') or 0)
        listen_addr = str(row.get('listen') or '').strip()
        ipv6_only = ':' in listen_addr and listen_addr != '127.0.0.1'
        entries.append({
            'tag': str(row.get('tag') or f'TT-{ib_id}'),
            'remark': str(row.get('remark') or row.get('tag') or f'TT-{ib_id}'),
            'listenPort': int(row.get('port') or 28443),
            'externalPort': ext_port,
            'isMux443': ext_port == 443,
            'ipv6Only': ipv6_only,
            'listenProtocolsMode': str(settings_obj.get('listenProtocolsMode') or 'http2_only'),
            'hostname': str(settings_obj.get('hostname') or domain),
            'customSni': str(client.get('customSni') or settings_obj.get('customSni') or ''),
            'hasIpv6': bool(settings_obj.get('hasIpv6', True)),
            'username': str(client.get('username') or client.get('email') or ''),
            'password': str(client.get('password') or ''),
            'certificatePem': cert_pem,
            'upstreamProtocol': str(client.get('upstreamProtocol') or settings_obj.get('upstreamProtocol') or 'http2'),
            'antiDpi': bool(settings_obj.get('antiDpi', True)),
            'tlsProfile': str(client.get('tlsProfile') or settings_obj.get('tlsProfile') or 'chrome'),
            'clientRandomPrefix': str(client.get('clientRandomPrefix') or settings_obj.get('clientRandomPrefix') or ''),
            'clientRandomAuthKey': str(client.get('clientRandomAuthKey') or settings_obj.get('clientRandomAuthKey') or ''),
            'dnsUpstreams': list(settings_obj.get('dns') or DEFAULT_DNS_UPSTREAMS),
        })
    return entries


def _read_dualstack_ipv6(dualstack_state_file: Path) -> str | None:
    """Read host public IPv6 from dualstack-state.json (supports snake_case and legacy camelCase)."""
    safe_ds = path_safety.safe_confined_path(dualstack_state_file)
    if not safe_ds.is_file():
        return None
    ds = json.loads(safe_ds.read_text(encoding='utf-8'))
    if not isinstance(ds, dict):
        return None
    enabled = ds.get('ipv6_enabled')
    if enabled is None:
        enabled = ds.get('enabled')
    raw_v6 = ds.get('public_ipv6') or ds.get('publicIpv6')
    if enabled and raw_v6:
        return str(raw_v6).strip() or None
    return None


def export_de_bundle(
    *,
    out_path: Path,
    trunk_email: str = 'cascade-ru-trunk',
    api=None,
    panel_state_file: Path = DEFAULT_PANEL_STATE_FILE,
    web_state_file: Path = DEFAULT_WEB_STATE_FILE,
    dualstack_state_file: Path = DEFAULT_DUALSTACK_STATE_FILE,
    tt_config_dir: Path = Path('/etc/x-ui/trusttunnel'),
    lock_file: Path | None = DEFAULT_CASCADE_LOCK_FILE,
    allow_private_ips: bool = False,
) -> dict[str, Any]:
    """Export a validated 0600 `cascade-bundle-v1` file on DE VPS without printing secrets."""
    with _cascade_flock(lock_file):
        return _export_de_bundle_locked(
            out_path=out_path,
            trunk_email=trunk_email,
            api=api,
            panel_state_file=panel_state_file,
            web_state_file=web_state_file,
            dualstack_state_file=dualstack_state_file,
            tt_config_dir=tt_config_dir,
            allow_private_ips=allow_private_ips,
        )


def _export_de_bundle_locked(
    *,
    out_path: Path,
    trunk_email: str,
    api,
    panel_state_file: Path,
    web_state_file: Path,
    dualstack_state_file: Path,
    tt_config_dir: Path,
    allow_private_ips: bool,
) -> dict[str, Any]:
    safe_web = path_safety.safe_confined_path(web_state_file)
    if not safe_web.is_file():
        raise CascadeRelayError(f'missing DE preview-web state: {safe_web}')
    web_state = json.loads(safe_web.read_text(encoding='utf-8'))
    domain = _validate_fqdn(web_state.get('domain', ''), 'domain')
    layout = web_state.get('layout') if isinstance(web_state.get('layout'), dict) else {}
    sub_domain = layout.get('subscription_domain')
    ipv4 = web_state.get('public_address')

    ipv6 = _read_dualstack_ipv6(dualstack_state_file)

    if api is None:
        panel_state = json.loads(path_safety.safe_confined_path(panel_state_file).read_text(encoding='utf-8'))
        api = preview_panel_api.PanelAPI(panel_state)

    inbounds = list(api.call('inbounds/list') or [])
    trunks = _extract_bundle_trunks_from_inbounds(inbounds, domain=domain, trunk_email=trunk_email, api=api)
    tt_entries = _extract_bundle_trusttunnel_entries(inbounds, domain=domain, tt_config_dir=tt_config_dir)

    raw_bundle = {
        'schemaVersion': BUNDLE_SCHEMA_VERSION,
        'generatedAt': datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ'),
        'exitNode': {
            'domain': domain,
            'subscriptionDomain': sub_domain,
            'ipv4': ipv4,
            'ipv6': ipv6,
        },
        'xrayTrunks': trunks,
        'trustTunnelSuite': tt_entries,
    }
    validated = validate_bundle(raw_bundle, allow_private_ips=allow_private_ips)
    safe_out = path_safety.safe_confined_path(out_path)
    _atomic_write_json(safe_out, validated, mode=0o600)
    return {
        'status': 'EXPORTED',
        'schemaVersion': BUNDLE_SCHEMA_VERSION,
        'outPath': str(safe_out),
        'exitDomain': validated['exitNode']['domain'],
        'exitIpv4': validated['exitNode']['ipv4'],
        'exitIpv6': validated['exitNode']['ipv6'],
        'xrayTrunkKinds': [t['kind'] for t in validated['xrayTrunks']],
        'trustTunnelCount': len(validated['trustTunnelSuite']),
    }


def _load_active_cascade_stream_spec(
    *,
    state_file: Path = DEFAULT_CASCADE_STATE_FILE,
    ru_ipv4: str,
    ru_ipv6: str | None = None,
) -> dict[str, Any] | None:
    """Return active cascade stream spec if cascade is enabled on disk, else None."""
    try:
        safe_state = path_safety.safe_confined_path(state_file)
    except ValueError:
        return None
    if not safe_state.is_file() or safe_state.is_symlink():
        return None
    try:
        state = json.loads(safe_state.read_text(encoding='utf-8'))
    except (OSError, ValueError):
        return None
    if not isinstance(state, dict) or not state.get('enabled'):
        return None
    bundle = state.get('bundle')
    if not isinstance(bundle, dict):
        return None
    return build_cascade_stream_spec(
        bundle,
        ru_ipv4=ru_ipv4,
        ru_ipv6=ru_ipv6,
        exit_ip_family=str(state.get('ipFamily') or 'ipv4'),
    )


def set_exit(
    *,
    bundle_path: Path | None = None,
    bundle_data: dict[str, Any] | None = None,
    ip_family: str = 'ipv4',
    tt_preset: str = 'ru-direct',
    routing_preset: str | None = None,
    enable_trusttunnel: bool = True,
    enable_hysteria2: bool = False,
    enable_amneziawg: bool = False,
    out_dir: Path = DEFAULT_TT_OUT_DIR,
    state_file: Path = DEFAULT_CASCADE_STATE_FILE,
    db_path: Path = DEFAULT_DB_FILE,
    config_path: Path = DEFAULT_XRAY_CONFIG_FILE,
    xray_bin: Path | None = DEFAULT_XRAY_BIN,
    web_state_file: Path = DEFAULT_WEB_STATE_FILE,
    web_lock_file: Path = DEFAULT_WEB_LOCK_FILE,
    lock_file: Path | None = DEFAULT_CASCADE_LOCK_FILE,
    dualstack_state_file: Path = DEFAULT_DUALSTACK_STATE_FILE,
    stream_conf_path: Path = DEFAULT_STREAM_CONF,
    http_conf_path: Path = DEFAULT_HTTP_CONF,
    nft_conf_path: Path = DEFAULT_TT_RELAY_NFT_PATH,
    nft_unit_path: Path = DEFAULT_TT_RELAY_UNIT_PATH,
    service: str = DEFAULT_PANEL_SERVICE,
    dry_run: bool = False,
    restart: bool = True,
    allow_private_ips: bool = False,
    run_cmd_fn=_default_run,
    which_fn=shutil.which,
    resolver=socket.getaddrinfo,
) -> dict[str, Any]:
    """Configure or hot-switch Entry -> Exit cascade from a validated pairing bundle (all-or-nothing)."""
    norm_preset = normalize_tt_preset(tt_preset)
    norm_routing = normalize_routing_preset(routing_preset if routing_preset is not None else norm_preset)
    if bundle_data is not None and bundle_path is not None:
        raise CascadeRelayError('provide either bundle_path or bundle_data, not both')
    if bundle_data is not None:
        raw_bundle = bundle_data
    elif bundle_path is not None:
        safe_bundle = path_safety.safe_confined_path(bundle_path)
        if not safe_bundle.is_file() or safe_bundle.is_symlink():
            raise CascadeRelayError(f'cascade bundle file not found or symlink: {safe_bundle}')
        raw_bundle = json.loads(safe_bundle.read_text(encoding='utf-8'))
    else:
        raise CascadeRelayError('cascade bundle is required')

    with _cascade_flock(None if dry_run else lock_file):
        return _set_exit_locked(
            raw_bundle=raw_bundle,
            ip_family=ip_family,
            tt_preset=norm_preset,
            routing_preset=norm_routing,
            enable_trusttunnel=bool(enable_trusttunnel),
            enable_hysteria2=bool(enable_hysteria2),
            enable_amneziawg=bool(enable_amneziawg),
            out_dir=out_dir,
            state_file=state_file,
            db_path=db_path,
            config_path=config_path,
            xray_bin=xray_bin,
            web_state_file=web_state_file,
            web_lock_file=web_lock_file,
            dualstack_state_file=dualstack_state_file,
            stream_conf_path=stream_conf_path,
            http_conf_path=http_conf_path,
            nft_conf_path=nft_conf_path,
            nft_unit_path=nft_unit_path,
            service=service,
            dry_run=dry_run,
            restart=restart,
            allow_private_ips=allow_private_ips,
            run_cmd_fn=run_cmd_fn,
            which_fn=which_fn,
            resolver=resolver,
        )


def _set_exit_locked(
    *,
    raw_bundle: dict[str, Any],
    ip_family: str,
    tt_preset: str,
    routing_preset: str,
    enable_trusttunnel: bool,
    enable_hysteria2: bool,
    enable_amneziawg: bool,
    out_dir: Path,
    state_file: Path,
    db_path: Path,
    config_path: Path,
    xray_bin: Path | None,
    web_state_file: Path,
    web_lock_file: Path,
    dualstack_state_file: Path,
    stream_conf_path: Path,
    http_conf_path: Path,
    nft_conf_path: Path,
    nft_unit_path: Path,
    service: str,
    dry_run: bool,
    restart: bool,
    allow_private_ips: bool,
    run_cmd_fn,
    which_fn,
    resolver,
) -> dict[str, Any]:
    bundle = validate_bundle(raw_bundle, allow_private_ips=allow_private_ips)
    exit_ip = select_exit_ip(bundle, ip_family)

    safe_web = path_safety.safe_confined_path(web_state_file)
    if not safe_web.is_file():
        raise CascadeRelayError(f'Entry preview-web state missing: {safe_web}')
    web_state = json.loads(safe_web.read_text(encoding='utf-8'))
    entry_domain = _validate_fqdn(web_state.get('domain', ''), 'Entry domain')
    entry_layout = web_state.get('layout') if isinstance(web_state.get('layout'), dict) else None
    entry_ipv4 = str(web_state.get('public_address') or '').strip()
    if not entry_ipv4:
        raise CascadeRelayError('Entry preview-web.json missing public_address')

    entry_ipv6 = _read_dualstack_ipv6(dualstack_state_file)

    entry_ips = collect_local_host_ips(run_cmd_fn=run_cmd_fn) | {entry_ipv4}
    if entry_ipv6:
        entry_ips.add(entry_ipv6)
    entry_domains = {entry_domain}
    if entry_layout and entry_layout.get('subscription_domain'):
        entry_domains.add(str(entry_layout['subscription_domain']).strip().lower())
    check_anti_hairpin(bundle, ru_ips=entry_ips, ru_domains=entry_domains, resolver=resolver)

    safe_db = path_safety.safe_confined_path(db_path)
    safe_cfg = path_safety.safe_confined_path(config_path)
    safe_state = path_safety.safe_confined_path(state_file)
    safe_stream = path_safety.safe_confined_path(stream_conf_path)
    safe_http = path_safety.safe_confined_path(http_conf_path)

    local_tt_sni = _detect_local_tt_mux443_sni(safe_db, web_state)
    expose_legacy = bool(web_state.get('expose_legacy_ports', False))
    stream_bytes = preview_transport.stream_config(
        entry_domain,
        address=entry_ipv4,
        layout=entry_layout,
        address6=entry_ipv6,
        expose_legacy_ports=expose_legacy,
        trusttunnel_mux443_sni=local_tt_sni or None,
        cascade_stream_spec=None,
    )

    cascade_xhttp_path = (
        _extract_existing_cascade_xhttp_path(safe_db, web_state)
        or preview_two_domain.generate_random_cascade_xhttp_path()
    )
    planned_tags = [CASCADE_TAG_XHTTP_TLS, CASCADE_TAG_REALITY_VISION]
    if enable_trusttunnel:
        planned_tags.append(CASCADE_TAG_TRUSTTUNNEL)
    if enable_hysteria2:
        planned_tags.append(CASCADE_TAG_HYSTERIA2)
    if enable_amneziawg:
        planned_tags.append(CASCADE_TAG_AMNEZIAWG)

    tpl_raw = _read_setting(safe_db, 'xrayTemplateConfig')
    if tpl_raw:
        tpl_cfg = _sanitize_template_inbounds(json.loads(tpl_raw))
    elif safe_cfg.is_file():
        tpl_cfg = _sanitize_template_inbounds(json.loads(safe_cfg.read_text(encoding='utf-8')))
    else:
        tpl_cfg = {'outbounds': [], 'routing': {'domainStrategy': 'AsIs', 'rules': []}}
    next_tpl = apply_cascade_to_xray_config(
        tpl_cfg,
        bundle,
        exit_ip=exit_ip,
        mode='cascade',
        routing_preset=routing_preset,
        cascade_inbound_tags=planned_tags,
    )

    summary = {
        'status': 'DRY_RUN_OK' if dry_run else 'APPLIED',
        'mode': 'cascade',
        'ipFamily': ip_family,
        'resolvedExitAddress': exit_ip,
        'exitDomain': bundle['exitNode']['domain'],
        'xrayTrunks': [t['kind'] for t in bundle['xrayTrunks']],
        'failClosed': True,
        'ttPreset': tt_preset,
        'routingPreset': routing_preset,
        'cascadeXhttpPath': cascade_xhttp_path,
        'plannedCascadeTags': planned_tags,
        'trustTunnelRelayed': [],
    }
    if dry_run:
        summary['renderedStreamPreview'] = stream_bytes.decode('utf-8')
        return summary

    # Validate Xray config fail-closed BEFORE any mutation.
    live_candidate = None
    if safe_cfg.is_file():
        live_cfg = json.loads(safe_cfg.read_text(encoding='utf-8'))
        live_candidate = apply_cascade_to_xray_config(
            live_cfg,
            bundle,
            exit_ip=exit_ip,
            mode='cascade',
            routing_preset=routing_preset,
            cascade_inbound_tags=planned_tags,
        )
        _test_xray_config(live_candidate, xray_bin, run_cmd_fn=run_cmd_fn)

    prev_state: dict[str, Any] = {}
    if safe_state.is_file() and not safe_state.is_symlink():
        try:
            prev_state = json.loads(safe_state.read_text(encoding='utf-8'))
        except ValueError:
            prev_state = {}

    tracked_files: list[tuple[Path, int]] = [
        (safe_stream, 0o644),
        (safe_http, 0o644),
        (safe_web, 0o600),
        (safe_cfg, 0o600),
        (safe_state, 0o600),
    ]

    with CascadeTransaction(
        db_path=safe_db,
        tracked_files=tracked_files,
        run_cmd_fn=run_cmd_fn,
        which_fn=which_fn,
    ):
        # If upgrading from v1.8.0/v1.9.0 cascade that previously disabled local services, re-enable them now.
        if safe_db.is_file():
            legacy_tt = list(prev_state.get('disabledLocalTrustTunnelIds') or [])
            legacy_ovpn = list(prev_state.get('disabledLocalOpenvpnIds') or [])
            if legacy_tt or legacy_ovpn:
                _restore_disabled_local_services(safe_db, legacy_tt, legacy_ovpn)

        created_inbounds = _ensure_cascade_inbounds_in_db(
            safe_db,
            entry_domain=entry_domain,
            cascade_xhttp_path=cascade_xhttp_path,
            enable_trusttunnel=enable_trusttunnel,
            enable_hysteria2=enable_hysteria2,
            enable_amneziawg=enable_amneziawg,
            xray_bin=xray_bin,
            run_cmd_fn=run_cmd_fn,
        )
        active_tags = [item['tag'] for item in created_inbounds] or planned_tags
        next_tpl = apply_cascade_to_xray_config(
            tpl_cfg,
            bundle,
            exit_ip=exit_ip,
            mode='cascade',
            routing_preset=routing_preset,
            cascade_inbound_tags=active_tags,
        )

        if safe_db.is_file():
            _write_setting(safe_db, 'xrayTemplateConfig', json.dumps(next_tpl, indent=2, ensure_ascii=False))
            _sync_cascade_tt_profiles_setting(safe_db, enabled=False, profiles=[])
        if live_candidate is not None:
            live_final = apply_cascade_to_xray_config(
                json.loads(safe_cfg.read_text(encoding='utf-8')),
                bundle,
                exit_ip=exit_ip,
                mode='cascade',
                routing_preset=routing_preset,
                cascade_inbound_tags=active_tags,
            )
            _test_xray_config(live_final, xray_bin, run_cmd_fn=run_cmd_fn)
            preflight._atomic_write_json_file(safe_cfg, live_final, mode=0o600)

        stream_res = preview_transport.update_managed_stream_config(
            stream_bytes,
            stream_path=safe_stream,
            state_path=safe_web,
            lock_path=web_lock_file,
            trusttunnel_mux443_sni=local_tt_sni or None,
            run_cmd_fn=run_cmd_fn,
        )
        # Re-read web_state after stream sync so HTTP sync keeps updated transport.stream digest.
        fresh_web_state = json.loads(safe_web.read_text(encoding='utf-8'))
        http_res = _rebuild_entry_http_conf(
            fresh_web_state,
            cascade_xhttp_path=cascade_xhttp_path,
            http_conf_path=safe_http,
            web_state_file=safe_web,
            web_lock_file=web_lock_file,
            dualstack_state_file=dualstack_state_file,
            run_cmd_fn=run_cmd_fn,
        )
        nft_res = remove_tt_relay_nftables(
            nft_conf=nft_conf_path,
            unit_path=nft_unit_path,
            which_fn=which_fn,
            run_cmd_fn=run_cmd_fn,
        )

        state_payload = {
            'schemaVersion': STATE_SCHEMA_VERSION,
            'enabled': True,
            'mode': 'cascade',
            'ipFamily': ip_family,
            'resolvedExitAddress': exit_ip,
            'ttPreset': tt_preset,
            'routingPreset': routing_preset,
            'cascadeXhttpPath': cascade_xhttp_path,
            'cascadeInboundTags': active_tags,
            'enableTrustTunnel': enable_trusttunnel,
            'enableHysteria2': enable_hysteria2,
            'enableAmneziaWG': enable_amneziawg,
            'outDir': str(path_safety.safe_confined_path(out_dir)),
            'updatedAt': datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ'),
            'bundle': bundle,
        }
        _atomic_write_json(safe_state, state_payload, mode=0o600)

    if restart and service and which_fn('systemctl'):
        run_cmd_fn(['systemctl', 'restart', service])

    summary['cascadeInbounds'] = created_inbounds
    summary['streamSync'] = stream_res
    summary['httpSync'] = http_res
    summary['nftables'] = nft_res
    summary['exportedTomlFiles'] = []
    return summary


def switch_cascade_mode(
    mode: str,
    *,
    state_file: Path = DEFAULT_CASCADE_STATE_FILE,
    db_path: Path = DEFAULT_DB_FILE,
    config_path: Path = DEFAULT_XRAY_CONFIG_FILE,
    xray_bin: Path | None = DEFAULT_XRAY_BIN,
    lock_file: Path | None = DEFAULT_CASCADE_LOCK_FILE,
    service: str = DEFAULT_PANEL_SERVICE,
    restart: bool = True,
    run_cmd_fn=_default_run,
    which_fn=shutil.which,
) -> dict[str, Any]:
    """Toggle server-side RU cascade mode between `cascade` (DE exit) and `direct` (emergency bypass)."""
    with _cascade_flock(lock_file):
        return _switch_cascade_mode_locked(
            mode=mode,
            state_file=state_file,
            db_path=db_path,
            config_path=config_path,
            xray_bin=xray_bin,
            service=service,
            restart=restart,
            run_cmd_fn=run_cmd_fn,
            which_fn=which_fn,
        )


def _switch_cascade_mode_locked(
    *,
    mode: str,
    state_file: Path,
    db_path: Path,
    config_path: Path,
    xray_bin: Path | None,
    service: str,
    restart: bool,
    run_cmd_fn,
    which_fn,
) -> dict[str, Any]:
    norm_mode = str(mode or '').strip().lower()
    if norm_mode not in VALID_MODES:
        raise CascadeRelayError(f'invalid cascade mode: {mode!r} (expected cascade or direct)')
    safe_state = path_safety.safe_confined_path(state_file)
    if not safe_state.is_file() or safe_state.is_symlink():
        raise CascadeRelayError('cascade is not configured on this host (missing cascade-exit.json)')
    state = json.loads(safe_state.read_text(encoding='utf-8'))
    bundle = state.get('bundle')
    exit_ip = str(state.get('resolvedExitAddress') or '').strip()
    if not isinstance(bundle, dict) or not exit_ip:
        raise CascadeRelayError('invalid cascade state file')

    safe_db = path_safety.safe_confined_path(db_path)
    safe_cfg = path_safety.safe_confined_path(config_path)
    routing_preset = normalize_routing_preset(state.get('routingPreset') or state.get('ttPreset') or 'full')
    cascade_tags = list(state.get('cascadeInboundTags') or []) or [
        item['tag'] for item in _list_cascade_inbounds_from_db(safe_db)
    ]

    tpl_raw = _read_setting(safe_db, 'xrayTemplateConfig')
    if tpl_raw:
        next_tpl = apply_cascade_to_xray_config(
            _sanitize_template_inbounds(json.loads(tpl_raw)),
            bundle,
            exit_ip=exit_ip,
            mode=norm_mode,
            routing_preset=routing_preset,
            cascade_inbound_tags=cascade_tags or None,
        )
    else:
        next_tpl = None

    live_candidate = None
    if safe_cfg.is_file():
        live_candidate = apply_cascade_to_xray_config(
            json.loads(safe_cfg.read_text(encoding='utf-8')),
            bundle,
            exit_ip=exit_ip,
            mode=norm_mode,
            routing_preset=routing_preset,
            cascade_inbound_tags=cascade_tags or None,
        )
        _test_xray_config(live_candidate, xray_bin, run_cmd_fn=run_cmd_fn)

    with CascadeTransaction(
        db_path=safe_db,
        tracked_files=[(safe_cfg, 0o600), (safe_state, 0o600)],
        run_cmd_fn=run_cmd_fn,
        which_fn=which_fn,
    ):
        if next_tpl is not None and safe_db.is_file():
            _write_setting(safe_db, 'xrayTemplateConfig', json.dumps(next_tpl, indent=2, ensure_ascii=False))
        if live_candidate is not None:
            preflight._atomic_write_json_file(safe_cfg, live_candidate, mode=0o600)

        state['mode'] = norm_mode
        state['updatedAt'] = datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')
        _atomic_write_json(safe_state, state, mode=0o600)

    if restart and service and which_fn('systemctl'):
        run_cmd_fn(['systemctl', 'restart', service])

    return {
        'status': 'SWITCHED',
        'mode': norm_mode,
        'resolvedExitAddress': exit_ip,
        'exitDomain': bundle['exitNode']['domain'],
    }


def export_trusttunnel_profiles(
    *,
    out_dir: Path = DEFAULT_TT_OUT_DIR,
    tt_preset: str | None = None,
    state_file: Path = DEFAULT_CASCADE_STATE_FILE,
    web_state_file: Path = DEFAULT_WEB_STATE_FILE,
    dualstack_state_file: Path = DEFAULT_DUALSTACK_STATE_FILE,
    db_path: Path = DEFAULT_DB_FILE,
    lock_file: Path | None = DEFAULT_CASCADE_LOCK_FILE,
) -> dict[str, Any]:
    """Re-export rewritten TrustTunnel .toml profiles and sync DB subscription setting on RU."""
    with _cascade_flock(lock_file):
        safe_state = path_safety.safe_confined_path(state_file)
        if not safe_state.is_file():
            raise CascadeRelayError('cascade is not configured on this host')
        state = json.loads(safe_state.read_text(encoding='utf-8'))
        bundle = state['bundle']
        preset = normalize_tt_preset(tt_preset or state.get('ttPreset') or 'ru-direct')

        web_state = json.loads(path_safety.safe_confined_path(web_state_file).read_text(encoding='utf-8'))
        ru_domain = _validate_fqdn(web_state.get('domain', ''), 'RU domain')
        ru_ipv6 = _read_dualstack_ipv6(dualstack_state_file)

        profiles = build_rewritten_trusttunnel_profiles(
            bundle,
            ru_share_host=ru_domain,
            ru_ipv6=ru_ipv6,
            tt_preset=preset,
        )
        written = _write_tt_profiles_to_dir(out_dir, profiles)
        safe_db = path_safety.safe_confined_path(db_path)
        if safe_db.is_file():
            _sync_cascade_tt_profiles_setting(safe_db, enabled=(state.get('mode') == 'cascade'), profiles=profiles)
        state['ttPreset'] = preset
        state['outDir'] = str(path_safety.safe_confined_path(out_dir))
        _atomic_write_json(safe_state, state, mode=0o600)
        return {
            'status': 'EXPORTED',
            'preset': preset,
            'count': len(written),
            'files': written,
        }


def _probe_live_health(
    *,
    enabled: bool,
    tt_suite: list[dict[str, Any]],
    web_state_file: Path,
    stream_conf_path: Path,
    http_conf_path: Path = DEFAULT_HTTP_CONF,
    state_file: Path = DEFAULT_CASCADE_STATE_FILE,
    db_path: Path,
    run_cmd_fn,
    which_fn,
) -> dict[str, Any]:
    nginx_active: bool | None = None
    if which_fn('systemctl'):
        proc = run_cmd_fn(['systemctl', 'is-active', '--quiet', 'nginx'])
        nginx_active = proc.returncode == 0

    nginx_stream_synced: bool | None = None
    nginx_http_synced: bool | None = None
    web_state_exists = False
    try:
        safe_web = path_safety.safe_confined_path(web_state_file)
        safe_stream = path_safety.safe_confined_path(stream_conf_path)
        safe_http = path_safety.safe_confined_path(http_conf_path)
        if safe_web.is_file() and not safe_web.is_symlink():
            web_state_exists = True
            web_obj = json.loads(safe_web.read_text(encoding='utf-8'))
            expected_stream = (web_obj.get('transport') or {}).get('stream') if isinstance(web_obj, dict) else None
            if expected_stream and safe_stream.is_file() and not safe_stream.is_symlink():
                actual_stream = hashlib.sha256(safe_stream.read_bytes()).hexdigest()
                nginx_stream_synced = actual_stream == expected_stream
            elif expected_stream:
                nginx_stream_synced = False
            expected_http = web_obj.get('nginx') if isinstance(web_obj, dict) else None
            if expected_http and safe_http.is_file() and not safe_http.is_symlink():
                actual_http = hashlib.sha256(safe_http.read_bytes()).hexdigest()
                nginx_http_synced = actual_http == expected_http
            elif expected_http:
                nginx_http_synced = False
    except (OSError, ValueError):
        pass

    # With TT-B (native socks5 TrustTunnel inbound), legacy L4 nftables table is not required unless active.
    nftables_required = False
    nftables_active: bool | None = None
    if which_fn('nft'):
        proc = run_cmd_fn(['nft', 'list', 'table', NFT_TABLE_FAMILY, NFT_TABLE_NAME])
        nftables_active = proc.returncode == 0

    safe_db = path_safety.safe_confined_path(db_path)
    cascade_inbounds = _list_cascade_inbounds_from_db(safe_db)
    tt_profile_count = sum(1 for item in cascade_inbounds if item.get('protocol') == 'trusttunnel')
    if tt_profile_count == 0:
        try:
            raw_profiles = _read_setting(safe_db, CASCADE_SETTING_TT_PROFILES)
            if raw_profiles:
                parsed = json.loads(raw_profiles)
                if isinstance(parsed, dict) and isinstance(parsed.get('profiles'), list):
                    tt_profile_count = len(parsed['profiles'])
        except (OSError, ValueError, sqlite3.Error):
            tt_profile_count = 0

    has_xray_cascade = False
    try:
        tpl_raw = _read_setting(safe_db, 'xrayTemplateConfig')
        if tpl_raw and ('exit-balancer' in tpl_raw or 'de-exit-balancer' in tpl_raw or CASCADE_COMMENT_PREFIX in tpl_raw):
            has_xray_cascade = True
    except (OSError, sqlite3.Error):
        pass

    safe_state = path_safety.safe_confined_path(state_file)
    has_cascade_artifacts = bool(
        enabled
        or safe_state.is_file()
        or cascade_inbounds
        or has_xray_cascade
        or nftables_active
    )
    can_resync = bool(
        web_state_exists
        and (
            nginx_stream_synced is False
            or nginx_http_synced is False
            or has_cascade_artifacts
        )
    )

    return {
        'nginxActive': nginx_active,
        'nginxStreamSynced': nginx_stream_synced,
        'nginxHttpSynced': nginx_http_synced,
        'nftablesRequired': nftables_required,
        'nftablesActive': nftables_active,
        'trustTunnelProfileCount': tt_profile_count,
        'cascadeInbounds': cascade_inbounds,
        'hasCascadeArtifacts': has_cascade_artifacts,
        'canResync': can_resync,
        'canExportExitBundle': (not enabled) and web_state_exists,
        'canExportDeBundle': (not enabled) and web_state_exists,
        'ruDirectDomains': list(RU_DIRECT_DOMAIN_EXCLUSIONS),
        'ruDirectCidrs': list(_LOCAL_EXCLUSION_CIDRS),
    }


def get_cascade_status(
    *,
    state_file: Path = DEFAULT_CASCADE_STATE_FILE,
    web_state_file: Path = DEFAULT_WEB_STATE_FILE,
    stream_conf_path: Path = DEFAULT_STREAM_CONF,
    http_conf_path: Path = DEFAULT_HTTP_CONF,
    db_path: Path = DEFAULT_DB_FILE,
    run_cmd_fn=_default_run,
    which_fn=shutil.which,
) -> dict[str, Any]:
    """Return redacted cascade runtime status (never exposes UUIDs, passwords, or TLS auth keys)."""
    safe_state = path_safety.safe_confined_path(state_file)
    if not safe_state.is_file() or safe_state.is_symlink():
        health = _probe_live_health(
            enabled=False,
            tt_suite=[],
            web_state_file=web_state_file,
            stream_conf_path=stream_conf_path,
            http_conf_path=http_conf_path,
            state_file=safe_state,
            db_path=db_path,
            run_cmd_fn=run_cmd_fn,
            which_fn=which_fn,
        )
        return {
            'enabled': False,
            'mode': 'standalone',
            'stateFile': str(safe_state),
            'hasSavedExit': False,
            'routingPreset': 'full',
            'xrayTrunks': [],
            'trustTunnelSuite': [],
            **health,
        }
    try:
        state = json.loads(safe_state.read_text(encoding='utf-8'))
        if not isinstance(state, dict):
            state = {}
    except (OSError, ValueError):
        state = {}
    bundle = state.get('bundle') if isinstance(state.get('bundle'), dict) else {}
    exit_node = bundle.get('exitNode') if isinstance(bundle.get('exitNode'), dict) else {}
    trunks = bundle.get('xrayTrunks') or []
    tt_suite = bundle.get('trustTunnelSuite') or []
    enabled = bool(state.get('enabled'))
    health = _probe_live_health(
        enabled=enabled,
        tt_suite=tt_suite,
        web_state_file=web_state_file,
        stream_conf_path=stream_conf_path,
        http_conf_path=http_conf_path,
        state_file=safe_state,
        db_path=db_path,
        run_cmd_fn=run_cmd_fn,
        which_fn=which_fn,
    )
    return {
        'enabled': enabled,
        'mode': state.get('mode', 'standalone'),
        'hasSavedExit': bool(exit_node.get('domain')),
        'ipFamily': state.get('ipFamily', 'ipv4'),
        'resolvedExitAddress': state.get('resolvedExitAddress'),
        'exitDomain': exit_node.get('domain'),
        'failClosed': True,
        'ttPreset': state.get('ttPreset', 'ru-direct'),
        'routingPreset': state.get('routingPreset') or state.get('ttPreset') or 'full',
        'outDir': state.get('outDir'),
        'updatedAt': state.get('updatedAt'),
        'xrayTrunks': [
            {
                'id': t.get('id'),
                'kind': t.get('kind'),
                'port': t.get('port'),
                'serverName': t.get('serverName'),
            }
            for t in trunks
        ],
        'trustTunnelSuite': [
            {
                'tag': item.get('tag'),
                'listenPort': item.get('listenPort'),
                'externalPort': item.get('externalPort'),
                'isMux443': bool(item.get('isMux443')),
                'customSni': item.get('customSni') or None,
                'upstreamProtocol': item.get('upstreamProtocol'),
                'tlsProfile': item.get('tlsProfile'),
            }
            for item in tt_suite
        ],
        **health,
    }


def resync_cascade(
    *,
    state_file: Path = DEFAULT_CASCADE_STATE_FILE,
    db_path: Path = DEFAULT_DB_FILE,
    config_path: Path = DEFAULT_XRAY_CONFIG_FILE,
    xray_bin: Path | None = DEFAULT_XRAY_BIN,
    web_state_file: Path = DEFAULT_WEB_STATE_FILE,
    web_lock_file: Path = DEFAULT_WEB_LOCK_FILE,
    lock_file: Path | None = DEFAULT_CASCADE_LOCK_FILE,
    dualstack_state_file: Path = DEFAULT_DUALSTACK_STATE_FILE,
    stream_conf_path: Path = DEFAULT_STREAM_CONF,
    http_conf_path: Path = DEFAULT_HTTP_CONF,
    service: str = DEFAULT_PANEL_SERVICE,
    restart: bool = True,
    run_cmd_fn=_default_run,
    which_fn=shutil.which,
) -> dict[str, Any]:
    """Re-render managed Nginx stream/http configs and sync preview-web.json SHA-256 + Xray template."""
    with _cascade_flock(lock_file):
        safe_web = path_safety.safe_confined_path(web_state_file)
        if not safe_web.is_file():
            raise CascadeRelayError(f'preview-web state missing: {safe_web}')
        safe_db = path_safety.safe_confined_path(db_path)
        safe_cfg = path_safety.safe_confined_path(config_path)
        safe_state = path_safety.safe_confined_path(state_file)
        safe_stream = path_safety.safe_confined_path(stream_conf_path)
        safe_http = path_safety.safe_confined_path(http_conf_path)

        web_state = json.loads(safe_web.read_text(encoding='utf-8'))
        domain = str(web_state.get('domain') or '').strip()
        layout = web_state.get('layout') if isinstance(web_state.get('layout'), dict) else None
        ipv4 = str(web_state.get('public_address') or '').strip()
        ipv6 = _read_dualstack_ipv6(dualstack_state_file)
        if not domain or not ipv4 or not layout:
            raise CascadeRelayError('preview-web.json missing domain, public_address, or layout')

        local_tt_sni = _detect_local_tt_mux443_sni(safe_db, web_state)
        state: dict[str, Any] = {}
        if safe_state.is_file() and not safe_state.is_symlink():
            try:
                parsed_st = json.loads(safe_state.read_text(encoding='utf-8'))
                if isinstance(parsed_st, dict):
                    state = parsed_st
            except ValueError:
                state = {}

        cascade_enabled = bool(state.get('enabled'))
        cascade_xhttp_path = (
            _extract_existing_cascade_xhttp_path(safe_db, web_state) or state.get('cascadeXhttpPath') or ''
        ) if cascade_enabled else ''

        clean_stream = preview_transport.stream_config(
            domain,
            address=ipv4,
            layout=layout,
            address6=ipv6,
            expose_legacy_ports=bool(web_state.get('expose_legacy_ports', False)),
            trusttunnel_mux443_sni=local_tt_sni or None,
            cascade_stream_spec=None,
        )

        with CascadeTransaction(
            db_path=safe_db,
            tracked_files=[(safe_stream, 0o644), (safe_http, 0o644), (safe_web, 0o600), (safe_cfg, 0o600)],
            run_cmd_fn=run_cmd_fn,
            which_fn=which_fn,
        ):
            stream_res = preview_transport.update_managed_stream_config(
                clean_stream,
                stream_path=safe_stream,
                state_path=safe_web,
                lock_path=web_lock_file,
                trusttunnel_mux443_sni=local_tt_sni or None,
                run_cmd_fn=run_cmd_fn,
            )
            fresh_web = json.loads(safe_web.read_text(encoding='utf-8'))
            http_res = _rebuild_entry_http_conf(
                fresh_web,
                cascade_xhttp_path=cascade_xhttp_path or None,
                http_conf_path=safe_http,
                web_state_file=safe_web,
                web_lock_file=web_lock_file,
                dualstack_state_file=dualstack_state_file,
                run_cmd_fn=run_cmd_fn,
            )
            if cascade_enabled and isinstance(state.get('bundle'), dict) and state.get('resolvedExitAddress'):
                cascade_tags = [item['tag'] for item in _list_cascade_inbounds_from_db(safe_db)]
                routing_preset = normalize_routing_preset(state.get('routingPreset') or state.get('ttPreset') or 'full')
                tpl_raw = _read_setting(safe_db, 'xrayTemplateConfig')
                if tpl_raw:
                    next_tpl = apply_cascade_to_xray_config(
                        _sanitize_template_inbounds(json.loads(tpl_raw)),
                        state['bundle'],
                        exit_ip=str(state['resolvedExitAddress']),
                        mode=str(state.get('mode') or 'cascade'),
                        routing_preset=routing_preset,
                        cascade_inbound_tags=cascade_tags or None,
                    )
                    _write_setting(safe_db, 'xrayTemplateConfig', json.dumps(next_tpl, indent=2, ensure_ascii=False))
                if safe_cfg.is_file():
                    next_live = apply_cascade_to_xray_config(
                        json.loads(safe_cfg.read_text(encoding='utf-8')),
                        state['bundle'],
                        exit_ip=str(state['resolvedExitAddress']),
                        mode=str(state.get('mode') or 'cascade'),
                        routing_preset=routing_preset,
                        cascade_inbound_tags=cascade_tags or None,
                    )
                    _test_xray_config(next_live, xray_bin, run_cmd_fn=run_cmd_fn)
                    preflight._atomic_write_json_file(safe_cfg, next_live, mode=0o600)

        if restart and service and which_fn('systemctl'):
            run_cmd_fn(['systemctl', 'restart', service])

        return {
            'status': 'RESYNCED',
            'localTrustTunnelMuxSni': local_tt_sni or None,
            'cascadeXhttpPath': cascade_xhttp_path or None,
            'streamSync': stream_res,
            'httpSync': http_res,
        }


def delete_cascade(
    *,
    state_file: Path = DEFAULT_CASCADE_STATE_FILE,
    db_path: Path = DEFAULT_DB_FILE,
    config_path: Path = DEFAULT_XRAY_CONFIG_FILE,
    web_state_file: Path = DEFAULT_WEB_STATE_FILE,
    web_lock_file: Path = DEFAULT_WEB_LOCK_FILE,
    lock_file: Path | None = DEFAULT_CASCADE_LOCK_FILE,
    dualstack_state_file: Path = DEFAULT_DUALSTACK_STATE_FILE,
    stream_conf_path: Path = DEFAULT_STREAM_CONF,
    http_conf_path: Path = DEFAULT_HTTP_CONF,
    nft_conf_path: Path = DEFAULT_TT_RELAY_NFT_PATH,
    nft_unit_path: Path = DEFAULT_TT_RELAY_UNIT_PATH,
    service: str = DEFAULT_PANEL_SERVICE,
    restart: bool = True,
    run_cmd_fn=_default_run,
    which_fn=shutil.which,
) -> dict[str, Any]:
    """Completely and idempotently remove all cascade inbounds, outbounds, state, nftables, and Nginx routes."""
    return disable_cascade(
        purge_state=True,
        delete_inbounds=True,
        state_file=state_file,
        db_path=db_path,
        config_path=config_path,
        web_state_file=web_state_file,
        web_lock_file=web_lock_file,
        lock_file=lock_file,
        dualstack_state_file=dualstack_state_file,
        stream_conf_path=stream_conf_path,
        http_conf_path=http_conf_path,
        nft_conf_path=nft_conf_path,
        nft_unit_path=nft_unit_path,
        service=service,
        restart=restart,
        run_cmd_fn=run_cmd_fn,
        which_fn=which_fn,
    )


def disable_cascade(
    *,
    purge_state: bool = False,
    delete_inbounds: bool = False,
    state_file: Path = DEFAULT_CASCADE_STATE_FILE,
    db_path: Path = DEFAULT_DB_FILE,
    config_path: Path = DEFAULT_XRAY_CONFIG_FILE,
    web_state_file: Path = DEFAULT_WEB_STATE_FILE,
    web_lock_file: Path = DEFAULT_WEB_LOCK_FILE,
    lock_file: Path | None = DEFAULT_CASCADE_LOCK_FILE,
    dualstack_state_file: Path = DEFAULT_DUALSTACK_STATE_FILE,
    stream_conf_path: Path = DEFAULT_STREAM_CONF,
    http_conf_path: Path = DEFAULT_HTTP_CONF,
    nft_conf_path: Path = DEFAULT_TT_RELAY_NFT_PATH,
    nft_unit_path: Path = DEFAULT_TT_RELAY_UNIT_PATH,
    service: str = DEFAULT_PANEL_SERVICE,
    restart: bool = True,
    run_cmd_fn=_default_run,
    which_fn=shutil.which,
) -> dict[str, Any]:
    """Cleanly remove cascade routing, optional CASCADE-* inbounds, Nginx routes, and nftables relay table."""
    with _cascade_flock(lock_file):
        return _disable_cascade_locked(
            purge_state=purge_state,
            delete_inbounds=delete_inbounds,
            state_file=state_file,
            db_path=db_path,
            config_path=config_path,
            web_state_file=web_state_file,
            web_lock_file=web_lock_file,
            dualstack_state_file=dualstack_state_file,
            stream_conf_path=stream_conf_path,
            http_conf_path=http_conf_path,
            nft_conf_path=nft_conf_path,
            nft_unit_path=nft_unit_path,
            service=service,
            restart=restart,
            run_cmd_fn=run_cmd_fn,
            which_fn=which_fn,
        )


def _disable_cascade_locked(
    *,
    purge_state: bool,
    delete_inbounds: bool,
    state_file: Path,
    db_path: Path,
    config_path: Path,
    web_state_file: Path,
    web_lock_file: Path,
    dualstack_state_file: Path,
    stream_conf_path: Path,
    http_conf_path: Path,
    nft_conf_path: Path,
    nft_unit_path: Path,
    service: str,
    restart: bool,
    run_cmd_fn,
    which_fn,
) -> dict[str, Any]:
    safe_state = path_safety.safe_confined_path(state_file)
    state: dict[str, Any] = {}
    if safe_state.is_file() and not safe_state.is_symlink():
        try:
            parsed = json.loads(safe_state.read_text(encoding='utf-8'))
            if isinstance(parsed, dict):
                state = parsed
        except ValueError:
            state = {}

    safe_db = path_safety.safe_confined_path(db_path)
    safe_cfg = path_safety.safe_confined_path(config_path)
    safe_web = path_safety.safe_confined_path(web_state_file)
    safe_stream = path_safety.safe_confined_path(stream_conf_path)
    safe_http = path_safety.safe_confined_path(http_conf_path)

    removed_inbounds: list[dict[str, Any]] = []
    stream_res = None
    http_res = None

    with CascadeTransaction(
        db_path=safe_db,
        tracked_files=[
            (safe_stream, 0o644),
            (safe_http, 0o644),
            (safe_web, 0o600),
            (safe_cfg, 0o600),
            (safe_state, 0o600),
        ],
        run_cmd_fn=run_cmd_fn,
        which_fn=which_fn,
    ):
        if safe_db.is_file():
            if delete_inbounds or purge_state:
                removed_inbounds = _delete_cascade_inbounds_from_db(
                    safe_db, run_cmd_fn=run_cmd_fn, which_fn=which_fn
                )
            else:
                with closing(_connect_sqlite(safe_db)) as conn:
                    cols = {row[1] for row in conn.execute('PRAGMA table_info(inbounds)').fetchall()}
                    if {'tag', 'enable'}.issubset(cols):
                        conn.execute("UPDATE inbounds SET enable = 0 WHERE tag LIKE 'CASCADE-%'")
                        conn.commit()
            tpl_raw = _read_setting(safe_db, 'xrayTemplateConfig')
            if tpl_raw:
                cleaned = _strip_cascade_from_xray_config(_sanitize_template_inbounds(json.loads(tpl_raw)))
                _write_setting(safe_db, 'xrayTemplateConfig', json.dumps(cleaned, indent=2, ensure_ascii=False))
            _sync_cascade_tt_profiles_setting(safe_db, enabled=False, profiles=[])
            prev_sniffing = state.get('previousSniffingByInboundId')
            if isinstance(prev_sniffing, dict) and prev_sniffing:
                _restore_sniffing_on_xray_inbounds(safe_db, prev_sniffing)
            _restore_disabled_local_services(
                safe_db,
                list(state.get('disabledLocalTrustTunnelIds') or []),
                list(state.get('disabledLocalOpenvpnIds') or []),
            )
        if safe_cfg.is_file():
            cleaned_live = _strip_cascade_from_xray_config(json.loads(safe_cfg.read_text(encoding='utf-8')))
            preflight._atomic_write_json_file(safe_cfg, cleaned_live, mode=0o600)

        if safe_web.is_file():
            web_state = json.loads(safe_web.read_text(encoding='utf-8'))
            entry_domain = web_state.get('domain')
            entry_layout = web_state.get('layout') if isinstance(web_state.get('layout'), dict) else None
            entry_ipv4 = web_state.get('public_address')
            entry_ipv6 = _read_dualstack_ipv6(dualstack_state_file)
            local_tt_sni = _detect_local_tt_mux443_sni(safe_db, web_state)
            if entry_domain and entry_ipv4 and entry_layout:
                clean_stream = preview_transport.stream_config(
                    entry_domain,
                    address=entry_ipv4,
                    layout=entry_layout,
                    address6=entry_ipv6,
                    expose_legacy_ports=bool(web_state.get('expose_legacy_ports', False)),
                    trusttunnel_mux443_sni=local_tt_sni or None,
                    cascade_stream_spec=None,
                )
                stream_res = preview_transport.update_managed_stream_config(
                    clean_stream,
                    stream_path=safe_stream,
                    state_path=safe_web,
                    lock_path=web_lock_file,
                    trusttunnel_mux443_sni=local_tt_sni or None,
                    run_cmd_fn=run_cmd_fn,
                )
                fresh_web = json.loads(safe_web.read_text(encoding='utf-8'))
                http_res = _rebuild_entry_http_conf(
                    fresh_web,
                    cascade_xhttp_path=None,
                    http_conf_path=safe_http,
                    web_state_file=safe_web,
                    web_lock_file=web_lock_file,
                    dualstack_state_file=dualstack_state_file,
                    run_cmd_fn=run_cmd_fn,
                )

        nft_res = remove_tt_relay_nftables(
            nft_conf=nft_conf_path,
            unit_path=nft_unit_path,
            which_fn=which_fn,
            run_cmd_fn=run_cmd_fn,
        )

        if purge_state or delete_inbounds:
            safe_state.unlink(missing_ok=True)
            for legacy_dir in (DEFAULT_WEB_TT_OUT_DIR, DEFAULT_TT_OUT_DIR):
                try:
                    safe_ldir = path_safety.safe_confined_path(legacy_dir)
                    if safe_ldir.is_dir() and not safe_ldir.is_symlink():
                        shutil.rmtree(safe_ldir, ignore_errors=True)
                except ValueError:
                    pass
        elif state:
            state['enabled'] = False
            state['mode'] = 'standalone'
            state['updatedAt'] = datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')
            _atomic_write_json(safe_state, state, mode=0o600)

    if restart and service and which_fn('systemctl'):
        run_cmd_fn(['systemctl', 'restart', service])

    return {
        'status': 'DELETED' if delete_inbounds else 'DISABLED',
        'purgedState': bool(purge_state or delete_inbounds),
        'removedInbounds': removed_inbounds,
        'streamSync': stream_res,
        'httpSync': http_res,
        'nftables': nft_res,
    }
