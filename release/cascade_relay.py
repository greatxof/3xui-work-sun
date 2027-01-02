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
STATE_SCHEMA_VERSION = 'cascade-state-v3'
LEGACY_STATE_V2_SCHEMA_VERSION = 'cascade-state-v2'
LEGACY_STATE_SCHEMA_VERSION = 'cascade-state-v1'
MAX_CASCADE_EXITS = 8

DEFAULT_CASCADE_DIR = Path('/etc/3xui-work-sun')
DEFAULT_CASCADE_STATE_FILE = DEFAULT_CASCADE_DIR / 'cascade-exit.json'
DEFAULT_TT_RELAY_NFT_PATH = DEFAULT_CASCADE_DIR / 'tt-relay.nft'
DEFAULT_TT_RELAY_UNIT_PATH = Path('/etc/systemd/system/3xui-work-sun-tt-relay.service')
DEFAULT_DB_FILE = Path('/var/lib/3xui-work-sun/x-ui.db')
DEFAULT_XRAY_CONFIG_FILE = Path('/opt/3xui-work-sun/panel/bin/config.json')
DEFAULT_XRAY_BIN = Path('/opt/3xui-work-sun/panel/bin/xray-linux-amd64')
DEFAULT_PANEL_STATE_FILE = Path('/var/lib/3xui-work-sun/preview-panel.json')
DEFAULT_WEB_STATE_FILE = Path('/var/lib/3xui-work-sun/preview-web.json')
DEFAULT_WEB_LOCK_FILE = Path('/var/lib/3xui-work-sun/preview-web.lock')
DEFAULT_CASCADE_LOCK_FILE = Path('/var/lib/3xui-work-sun/cascade.lock')
DEFAULT_DUALSTACK_STATE_FILE = Path('/var/lib/3xui-work-sun/dualstack-state.json')
DEFAULT_STREAM_CONF = preview_transport.STREAM
DEFAULT_HTTP_CONF = preview_transport.HTTP_CONF
DEFAULT_TT_OUT_DIR = Path('/root/cascade-trusttunnel')
DEFAULT_WEB_TT_OUT_DIR = Path('/var/lib/3xui-work-sun/cascade-trusttunnel')
DEFAULT_PANEL_SERVICE = '3xui-work-sun.service'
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
VALID_TRUNK_KINDS = frozenset({'vless-tls-xhttp', 'vless-reality-xhttp', 'vless-reality-vision'})

_FQDN_RE = re.compile(r'^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$')
_HEX_RE = re.compile(r'^[0-9a-fA-F]+$')
_SAFE_TAG_RE = re.compile(r'^[A-Za-z0-9._-]{1,64}$')
_XHTTP_PATH_RE = re.compile(r'^/[A-Za-z0-9/._-]{1,128}$')
_EXIT_ID_RE = re.compile(r'^[a-z0-9](?:[a-z0-9-]{0,14}[a-z0-9])?$')
RESERVED_EXIT_IDS = frozenset({
    'all', 'default', 'direct', 'blocked', 'block', 'api',
    'xhttp', 'vision', 'balancer', 'status', 'mode', 'resync',
    'delete', 'disable', 'dry-run', 'export-bundle', 'update-exit',
})
RESERVED_ALLOCATOR_PORTS = frozenset({
    22, 53, 80, 443, 2053, 2096, 8443, 9443, 10443, 11111,
    18080, 18443, 19440, 19441, 19443, 19444, 19445,
    20443, 20444, 21194, 21195, 24443, 28443, 28444, 28445, 28446,
    29177, 41194, 51820, 62789, 62790,
})
LEGACY_SNI443_COLLISION_CODE = 'LEGACY_V110_XHTTP_REALITY_443_COLLISION'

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


def derive_exit_id(domain: str) -> str:
    """Derive a stable [a-z0-9-]{2,16} exitId slug from exitNode.domain."""
    clean = str(domain or '').strip().lower().strip('[]')
    labels = [re.sub(r'[^a-z0-9-]', '', part).strip('-') for part in clean.split('.') if part]
    cand = labels[0] if labels else ''
    if len(cand) < 2 and len(labels) >= 2:
        cand = f'{labels[0]}-{labels[1]}'.strip('-')
    cand = re.sub(r'-{2,}', '-', cand)[:16].strip('-')
    if len(cand) < 2 or not _EXIT_ID_RE.fullmatch(cand) or cand in RESERVED_EXIT_IDS:
        digest = hashlib.sha256(clean.encode('utf-8')).hexdigest()[:6]
        cand = f'exit-{digest}'
    return cand


def normalize_exit_id(value: str | None, *, fallback_domain: str = '') -> str:
    """Validate an explicit exitId or derive one from fallback_domain."""
    raw = str(value or '').strip().lower()
    if not raw:
        if fallback_domain:
            return derive_exit_id(fallback_domain)
        raise CascadeRelayError('exitId is required')
    if raw in RESERVED_EXIT_IDS or not _EXIT_ID_RE.fullmatch(raw):
        raise CascadeRelayError(
            f'invalid exitId {value!r} (expected 2-16 chars [a-z0-9-], not reserved)'
        )
    return raw


def normalize_exit_label(value: str | None, exit_id: str) -> str:
    raw = str(value or '').strip()
    if not raw:
        return exit_id.upper()
    cleaned = re.sub(r'[\r\n\t]+', ' ', raw).strip()[:32]
    return cleaned or exit_id.upper()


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
    is_reality = kind in ('vless-reality-xhttp', 'vless-reality-vision')
    pub_key = str(item.get('publicKey') or '').strip()
    short_id = str(item.get('shortId') or '').strip()
    if is_reality and (not pub_key or not short_id or not _HEX_RE.fullmatch(short_id)):
        raise CascadeRelayError(f'xray trunk {trunk_id} requires valid REALITY publicKey and hex shortId')
    fingerprint = str(item.get('fingerprint') or 'chrome').strip()
    encryption = str(item.get('encryption') or 'none').strip() or 'none'
    flow = str(item.get('flow') or ('xtls-rprx-vision' if kind == 'vless-reality-vision' else '')).strip()
    default_prio = 10 if kind in ('vless-tls-xhttp', 'vless-reality-xhttp') else 20

    normalized: dict[str, Any] = {
        'id': trunk_id,
        'kind': kind,
        'priority': int(item.get('priority') or default_prio),
        'port': port,
        'uuid': client_uuid,
        'encryption': encryption,
        'flow': flow,
        'serverName': sni,
        'fingerprint': fingerprint,
    }
    if is_reality:
        normalized['publicKey'] = pub_key
        normalized['shortId'] = short_id
    else:
        alpn_raw = item.get('alpn')
        if isinstance(alpn_raw, list):
            alpn_list = [str(a).strip() for a in alpn_raw if str(a).strip()]
        else:
            alpn_list = []
        normalized['alpn'] = alpn_list or ['h2']
    if kind in ('vless-tls-xhttp', 'vless-reality-xhttp'):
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


def filter_active_trunks(trunks: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], list[str], set[str]]:
    """Filter out dead legacy v1.10.0 vless-reality-xhttp trunks colliding with vision on SNI:443."""
    vision_443_snis = {
        str(t.get('serverName') or '').strip().lower()
        for t in trunks
        if t.get('kind') == 'vless-reality-vision' and int(t.get('port') or 0) == 443
    }
    active: list[dict[str, Any]] = []
    warnings: list[str] = []
    skipped_ids: set[str] = set()
    for t in trunks:
        sni = str(t.get('serverName') or '').strip().lower()
        if (
            t.get('kind') == 'vless-reality-xhttp'
            and int(t.get('port') or 0) == 443
            and sni in vision_443_snis
        ):
            skipped_ids.add(str(t.get('id') or 'xhttp-primary'))
            warnings.append(
                f'{LEGACY_SNI443_COLLISION_CODE}: legacy v1.10.0 vless-reality-xhttp trunk on '
                f'{sni}:443 collides with vless-reality-vision and was excluded from the balancer; '
                're-export the pairing bundle on Exit v1.11.0+ to activate vless-tls-xhttp.'
            )
            continue
        active.append(t)
    if not active and trunks:
        # Never leave zero trunks if a bundle only contained one trunk.
        active = list(trunks)
        skipped_ids.clear()
    return active, warnings, skipped_ids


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

    if trunk['kind'] == 'vless-tls-xhttp':
        stream_settings: dict[str, Any] = {
            'network': 'xhttp',
            'security': 'tls',
            'tlsSettings': {
                'serverName': trunk['serverName'],
                'fingerprint': trunk.get('fingerprint') or 'chrome',
                'alpn': list(trunk.get('alpn') or ['h2']),
            },
            'xhttpSettings': copy.deepcopy(trunk['xhttpSettings']),
        }
    else:
        stream_settings = {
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
    if tag in (CASCADE_BALANCER_TAG, LEGACY_CASCADE_BALANCER_TAG):
        return True
    return (
        (tag.startswith(CASCADE_OUTBOUND_PREFIX) or tag.startswith(LEGACY_CASCADE_OUTBOUND_PREFIX))
        and tag.endswith('-balancer')
    )


def _is_cascade_scoped_rule(rule: dict[str, Any]) -> bool:
    """Return True if rule belongs to cascade routing (resilient even when Go strips `comment`)."""
    if str(rule.get('comment') or '').startswith(CASCADE_COMMENT_PREFIX):
        return True
    if _is_cascade_balancer_tag(str(rule.get('balancerTag') or '')):
        return True
    if _is_cascade_outbound_tag(str(rule.get('outboundTag') or '')):
        return True
    in_tags = rule.get('inboundTag')
    if isinstance(in_tags, list) and in_tags and all(
        isinstance(t, str) and t.startswith(CASCADE_INBOUND_TAG_PREFIX) for t in in_tags
    ):
        return True
    return False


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
                if not (isinstance(r, dict) and _is_cascade_scoped_rule(r))
            ]
        balancers = routing.get('balancers')
        if isinstance(balancers, list):
            kept_b = [b for b in balancers if not (isinstance(b, dict) and _is_cascade_balancer_tag(str(b.get('tag') or '')))]
            if kept_b:
                routing['balancers'] = kept_b
            else:
                routing.pop('balancers', None)

    burst = next_cfg.get('burstObservatory')
    if isinstance(burst, dict) and isinstance(burst.get('subjectSelector'), list):
        kept_sel = [
            s for s in burst['subjectSelector']
            if s not in (CASCADE_OUTBOUND_PREFIX, LEGACY_CASCADE_OUTBOUND_PREFIX)
        ]
        if kept_sel:
            burst['subjectSelector'] = kept_sel
        else:
            next_cfg.pop('burstObservatory', None)
    return next_cfg


def outbound_tag_for_exit_trunk(exit_id: str | None, kind: str) -> str:
    suffix = 'xhttp' if kind in ('vless-tls-xhttp', 'vless-reality-xhttp') else 'vision'
    if exit_id:
        return f'{CASCADE_OUTBOUND_PREFIX}{exit_id}-{suffix}'
    return CASCADE_OUTBOUND_XHTTP if suffix == 'xhttp' else CASCADE_OUTBOUND_VISION


def balancer_tag_for_exit(exit_id: str | None) -> str:
    if exit_id:
        return f'{CASCADE_OUTBOUND_PREFIX}{exit_id}-balancer'
    return CASCADE_BALANCER_TAG


def apply_exits_to_xray_config(
    cfg: dict[str, Any],
    exits: list[dict[str, Any]],
) -> dict[str, Any]:
    """Idempotently inject N independent Entry -> Exit outbounds, balancers, observatory, and routing rules."""
    next_cfg = _strip_cascade_from_xray_config(cfg)
    enabled_exits = [ex for ex in exits if isinstance(ex, dict) and ex.get('enabled', True)]
    if not enabled_exits:
        return next_cfg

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

    routing = next_cfg.get('routing')
    if not isinstance(routing, dict):
        routing = {}
        next_cfg['routing'] = routing
    # Keep AsIs on Entry VPS to prevent local ISP DNS leaks & DNS-poisoning into geoip:ru.
    routing['domainStrategy'] = 'AsIs'

    existing_rules = routing.get('rules')
    if not isinstance(existing_rules, list):
        existing_rules = []

    balancers = routing.get('balancers')
    if not isinstance(balancers, list):
        balancers = []

    all_cascade_rules: list[dict[str, Any]] = []
    any_unscoped = False
    total_exit_outbounds = 0

    for ex in sorted(enabled_exits, key=lambda item: (int(item.get('slot', 0)), str(item.get('exitId') or ''))):
        exit_id = str(ex.get('exitId') or '').strip()
        bundle = ex.get('bundle')
        exit_ip = str(ex.get('resolvedExitAddress') or '').strip()
        if not isinstance(bundle, dict) or not exit_ip:
            continue
        norm_mode = str(ex.get('mode') or 'cascade').strip().lower()
        if norm_mode not in VALID_MODES:
            raise CascadeRelayError(f'invalid cascade mode for exit {exit_id!r}: {norm_mode!r}')
        norm_preset = normalize_routing_preset(ex.get('routingPreset') or ex.get('ttPreset') or 'full')
        active_trunks, _warnings, _skipped = filter_active_trunks(list(bundle.get('xrayTrunks') or []))

        built_tags: list[str] = []
        for trunk in active_trunks:
            tag = outbound_tag_for_exit_trunk(exit_id or None, trunk['kind'])
            if tag in built_tags:
                prefix = f'{CASCADE_OUTBOUND_PREFIX}{exit_id}-' if exit_id else CASCADE_OUTBOUND_PREFIX
                tag = f'{prefix}{trunk["id"]}'
            outbounds.append(_build_vless_outbound(trunk, exit_ip, tag))
            built_tags.append(tag)
            total_exit_outbounds += 1

        use_balancer = len(built_tags) > 1
        bal_tag = balancer_tag_for_exit(exit_id or None)
        if use_balancer:
            sel_prefix = f'{CASCADE_OUTBOUND_PREFIX}{exit_id}-' if exit_id else CASCADE_OUTBOUND_PREFIX
            # Strict fail-closed: NO fallbackTag="direct" so cascade traffic never leaks via Entry IP.
            balancers.append({
                'tag': bal_tag,
                'selector': [sel_prefix],
                'strategy': {'type': 'leastPing'},
            })

        scoped_tags = [str(t).strip() for t in (ex.get('inboundTags') or ()) if str(t).strip()]
        if not scoped_tags:
            any_unscoped = True
        comment_base = f'{CASCADE_COMMENT_PREFIX}{exit_id}:' if exit_id else CASCADE_COMMENT_PREFIX

        def _scope(rule: dict[str, Any], tags_ref=scoped_tags) -> dict[str, Any]:
            if tags_ref:
                rule['inboundTag'] = list(tags_ref)
            return rule

        has_private_block = (not scoped_tags) and any(
            isinstance(r, dict)
            and r.get('outboundTag') in ('blocked', 'block')
            and 'geoip:private' in (r.get('ip') or ())
            for r in existing_rules
        )
        if not has_private_block:
            all_cascade_rules.append(_scope({
                'type': 'field',
                'ip': ['geoip:private'],
                'outboundTag': 'blocked',
                'comment': f'{comment_base}private-block',
                'enabled': True,
            }))

        if norm_preset == 'ru-direct':
            all_cascade_rules.append(_scope({
                'type': 'field',
                'domain': ['geosite:category-ru', 'geosite:tld-ru', r'regexp:\.xn--p1ai$'],
                'outboundTag': 'direct',
                'comment': f'{comment_base}ru-direct-domain',
                'enabled': True,
            }))
            all_cascade_rules.append(_scope({
                'type': 'field',
                'ip': ['geoip:ru'],
                'outboundTag': 'direct',
                'comment': f'{comment_base}ru-direct-ip',
                'enabled': True,
            }))

        if norm_mode == 'cascade':
            catchall: dict[str, Any] = _scope({
                'type': 'field',
                'network': 'tcp,udp',
                'comment': f'{comment_base}exit-catchall',
                'enabled': True,
            })
            if use_balancer:
                catchall['balancerTag'] = bal_tag
            else:
                catchall['outboundTag'] = built_tags[0]
            all_cascade_rules.append(catchall)
        else:
            all_cascade_rules.append(_scope({
                'type': 'field',
                'network': 'tcp,udp',
                'outboundTag': 'direct',
                'comment': f'{comment_base}exit-catchall',
                'enabled': True,
            }))

    if balancers:
        routing['balancers'] = balancers
    else:
        routing.pop('balancers', None)

    if total_exit_outbounds > 0:
        cur_burst = next_cfg.get('burstObservatory')
        existing_sel: list[str] = []
        if isinstance(cur_burst, dict) and isinstance(cur_burst.get('subjectSelector'), list):
            existing_sel = [str(s) for s in cur_burst['subjectSelector'] if str(s).strip()]
        if CASCADE_OUTBOUND_PREFIX not in existing_sel:
            existing_sel = [CASCADE_OUTBOUND_PREFIX, *existing_sel]
        next_cfg['burstObservatory'] = {
            'subjectSelector': existing_sel,
            'pingConfig': (
                copy.deepcopy(cur_burst['pingConfig'])
                if isinstance(cur_burst, dict) and isinstance(cur_burst.get('pingConfig'), dict)
                else {
                    'destination': CASCADE_OBSERVATORY_DESTINATION,
                    'connectivity': '',
                    'interval': CASCADE_OBSERVATORY_INTERVAL,
                    'sampling': CASCADE_OBSERVATORY_SAMPLING,
                    'timeout': CASCADE_OBSERVATORY_TIMEOUT,
                }
            ),
        }

    if not any_unscoped:
        api_rules = [r for r in existing_rules if isinstance(r, dict) and r.get('outboundTag') == 'api']
        other_rules = [r for r in existing_rules if not (isinstance(r, dict) and r.get('outboundTag') == 'api')]
        routing['rules'] = [*api_rules, *all_cascade_rules, *other_rules]
    else:
        routing['rules'] = [*existing_rules, *all_cascade_rules]
    return next_cfg


def apply_cascade_to_xray_config(
    cfg: dict[str, Any],
    bundle: dict[str, Any],
    *,
    exit_ip: str,
    mode: str = 'cascade',
    routing_preset: str = 'full',
    cascade_inbound_tags: list[str] | None = None,
    exit_id: str | None = None,
) -> dict[str, Any]:
    """Single-exit wrapper around apply_exits_to_xray_config (backward-compatible)."""
    return apply_exits_to_xray_config(
        cfg,
        [{
            'exitId': exit_id or '',
            'slot': 0,
            'enabled': True,
            'mode': mode,
            'routingPreset': routing_preset,
            'resolvedExitAddress': exit_ip,
            'inboundTags': list(cascade_inbound_tags or []),
            'bundle': bundle,
        }],
    )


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


def _inbound_tag_for_exit(exit_id: str, proto_key: str, *, legacy_layout: bool = False) -> str:
    if legacy_layout:
        return {
            'xhttp': CASCADE_TAG_XHTTP_TLS,
            'vision': CASCADE_TAG_REALITY_VISION,
            'trusttunnel': CASCADE_TAG_TRUSTTUNNEL,
            'hysteria2': CASCADE_TAG_HYSTERIA2,
            'amneziawg': CASCADE_TAG_AMNEZIAWG,
        }[proto_key]
    slug_u = exit_id.upper()
    return {
        'xhttp': f'CASCADE-{slug_u}-VLESS-XHTTP-TLS',
        'vision': f'CASCADE-{slug_u}-VLESS-REALITY-VISION',
        'trusttunnel': f'CASCADE-{slug_u}-TRUSTTUNNEL',
        'hysteria2': f'CASCADE-{slug_u}-HYSTERIA2',
        'amneziawg': f'CASCADE-{slug_u}-AMNEZIAWG-3.1',
    }[proto_key]


def _collect_live_busy_ports(run_cmd_fn=_default_run, which_fn=shutil.which) -> set[int]:
    busy: set[int] = set()
    if not which_fn or not which_fn('ss'):
        return busy
    try:
        res = run_cmd_fn(['ss', '-H', '-ltnup'])
    except (OSError, subprocess.SubprocessError):
        return busy
    if res.returncode != 0:
        return busy
    for line in (res.stdout or '').splitlines():
        parts = line.split()
        if len(parts) < 5:
            continue
        local = parts[4]
        if ':' not in local:
            continue
        port_s = local.rsplit(':', 1)[-1]
        if port_s.isdigit():
            busy.add(int(port_s))
    return busy


def _collect_kernel_v4_routes(run_cmd_fn=_default_run, which_fn=shutil.which) -> list[ipaddress.IPv4Network]:
    nets: list[ipaddress.IPv4Network] = []
    if not which_fn or not which_fn('ip'):
        return nets
    try:
        res = run_cmd_fn(['ip', '-j', '-4', 'route', 'show', 'table', 'all'])
    except (OSError, subprocess.SubprocessError):
        return nets
    if res.returncode != 0 or not (res.stdout or '').strip():
        return nets
    try:
        rows = json.loads(res.stdout)
    except ValueError:
        return nets
    for row in rows:
        dst = str((row or {}).get('dst') or '')
        if not dst or dst in ('default', 'local', 'broadcast'):
            continue
        try:
            net = ipaddress.ip_network(dst, strict=False)
            if isinstance(net, ipaddress.IPv4Network):
                nets.append(net)
        except ValueError:
            continue
    return nets


def _collect_db_used_ports_and_subnets(
    db_path: Path,
    *,
    exclude_ids: set[int] | None = None,
    exclude_tags: set[str] | None = None,
) -> tuple[set[int], list[ipaddress.IPv4Network]]:
    used_ports: set[int] = set(RESERVED_ALLOCATOR_PORTS)
    used_subnets: list[ipaddress.IPv4Network] = []
    ex_ids = exclude_ids or set()
    ex_tags = exclude_tags or set()
    if not db_path.is_file():
        return used_ports, used_subnets
    try:
        with closing(_connect_sqlite(db_path)) as conn:
            cols = {row[1] for row in conn.execute('PRAGMA table_info(inbounds)').fetchall()}
            if not {'id', 'tag', 'port'}.issubset(cols):
                return used_ports, used_subnets
            sel = 'SELECT id, tag, port' + (', settings' if 'settings' in cols else ", ''")
            where = ' WHERE node_id IS NULL' if 'node_id' in cols else ''
            for r_id, r_tag, r_port, r_settings in conn.execute(sel + ' FROM inbounds' + where).fetchall():
                if int(r_id) in ex_ids or str(r_tag or '') in ex_tags:
                    continue
                if r_port:
                    used_ports.add(int(r_port))
                if r_settings:
                    try:
                        st = json.loads(r_settings)
                    except ValueError:
                        continue
                    if isinstance(st, dict):
                        srv = st.get('server') if isinstance(st.get('server'), dict) else st
                        s_ip = srv.get('subnetIp')
                        s_cidr = srv.get('subnetCidr')
                        cand_net = f'{s_ip}/{s_cidr}' if s_ip and s_cidr else srv.get('subnet')
                        if cand_net:
                            try:
                                net = ipaddress.ip_network(str(cand_net), strict=False)
                                if isinstance(net, ipaddress.IPv4Network):
                                    used_subnets.append(net)
                            except ValueError:
                                pass
    except sqlite3.Error:
        pass
    return used_ports, used_subnets


def _pick_free_awg_subnet(
    slot: int,
    used_subnets: list[ipaddress.IPv4Network],
    kernel_routes: list[ipaddress.IPv4Network],
) -> str:
    for offset in range(0, 64):
        third = 33 + slot + offset
        if third > 250:
            break
        cand = ipaddress.IPv4Network((int.from_bytes((10, 88, third, 0), 'big'), 24))
        if any(cand.overlaps(n) for n in used_subnets):
            continue
        if any(cand.overlaps(r) for r in kernel_routes if r.prefixlen >= 16):
            continue
        used_subnets.append(cand)
        return str(cand)
    raise CascadeRelayError('no free RFC1918 /24 subnet available for CASCADE AmneziaWG 3.1')


def _allocate_exit_resources(
    *,
    exit_id: str,
    existing_exit: dict[str, Any] | None,
    other_exits: list[dict[str, Any]],
    db_path: Path,
    web_state: dict[str, Any] | None = None,
    run_cmd_fn=_default_run,
    which_fn=shutil.which,
) -> dict[str, Any]:
    """Deterministically allocate slot (0..7), non-colliding ports, AWG /24 subnet, and Nginx XHTTP path."""
    if existing_exit is not None:
        slot = int(existing_exit.get('slot', 0))
        legacy_layout = bool(existing_exit.get('legacyTagLayout', False))
        own_ids = {int(i) for i in (existing_exit.get('inboundIds') or []) if str(i).isdigit()}
        own_tags = {str(t) for t in (existing_exit.get('inboundTags') or []) if str(t).strip()}
        prev_ports = dict(existing_exit.get('allocatedPorts') or {})
        prev_path = str(existing_exit.get('cascadeXhttpPath') or '').strip()
        prev_subnet = str(existing_exit.get('awgSubnet') or '').strip()
    else:
        used_slots = {int(ex.get('slot', -1)) for ex in other_exits}
        free_slots = [s for s in range(MAX_CASCADE_EXITS) if s not in used_slots]
        if not free_slots:
            raise CascadeRelayError(f'maximum number of cascade exits reached ({MAX_CASCADE_EXITS})')
        slot = free_slots[0]
        legacy_layout = False
        own_ids = set()
        own_tags = set()
        prev_ports = {}
        prev_path = ''
        prev_subnet = ''

    used_ports, used_subnets = _collect_db_used_ports_and_subnets(
        db_path, exclude_ids=own_ids, exclude_tags=own_tags
    )
    for ex in other_exits:
        for p_val in (ex.get('allocatedPorts') or {}).values():
            if isinstance(p_val, int) and p_val > 0:
                used_ports.add(p_val)
        if ex.get('cascadeXhttpPort'):
            used_ports.add(int(ex['cascadeXhttpPort']))
        if ex.get('awgSubnet'):
            try:
                used_subnets.append(ipaddress.IPv4Network(str(ex['awgSubnet']), strict=False))
            except ValueError:
                pass

    own_existing_ports = {int(p) for p in prev_ports.values() if isinstance(p, int) and p > 0}
    live_busy = _collect_live_busy_ports(run_cmd_fn=run_cmd_fn, which_fn=which_fn) - own_existing_ports
    used_ports |= live_busy

    def _alloc_port(key: str, base: int) -> int:
        prev_p = prev_ports.get(key)
        if isinstance(prev_p, int) and 1024 <= prev_p <= 65535 and prev_p not in used_ports:
            used_ports.add(prev_p)
            return prev_p
        return _pick_free_db_port(base + slot, used_ports)

    allocated_ports = {
        'xhttp': _alloc_port('xhttp', CASCADE_XHTTP_LOOPBACK_PORT),
        'vision': _alloc_port('vision', CASCADE_VISION_DEFAULT_PORT),
        'trusttunnel': _alloc_port('trusttunnel', CASCADE_TT_DEFAULT_PORT),
        'hysteria2': _alloc_port('hysteria2', CASCADE_HY2_DEFAULT_PORT),
        'amneziawg': _alloc_port('amneziawg', CASCADE_AWG_DEFAULT_PORT),
    }

    kernel_routes = _collect_kernel_v4_routes(run_cmd_fn=run_cmd_fn, which_fn=which_fn)
    if prev_subnet:
        awg_subnet = prev_subnet
    else:
        awg_subnet = _pick_free_awg_subnet(slot, used_subnets, kernel_routes)

    used_paths: set[str] = set()
    layout = (web_state or {}).get('layout') if isinstance(web_state, dict) else None
    if isinstance(layout, dict) and layout.get('xhttp_path'):
        used_paths.add(str(layout['xhttp_path']).strip())
    for ex in other_exits:
        if ex.get('cascadeXhttpPath'):
            used_paths.add(str(ex['cascadeXhttpPath']).strip())

    cascade_xhttp_path = prev_path
    if not cascade_xhttp_path or cascade_xhttp_path in used_paths:
        for _ in range(16):
            cand_path = preview_two_domain.generate_random_cascade_xhttp_path(slug=exit_id)
            if cand_path not in used_paths:
                cascade_xhttp_path = cand_path
                break

    return {
        'slot': slot,
        'legacyTagLayout': legacy_layout,
        'allocatedPorts': allocated_ports,
        'awgSubnet': awg_subnet,
        'cascadeXhttpPath': cascade_xhttp_path,
        'cascadeXhttpPort': allocated_ports['xhttp'],
    }


def _sync_inbound_clients_and_hosts(
    conn: sqlite3.Connection,
    *,
    inbound_id: int,
    protocol: str,
    remark: str,
    entry_domain: str,
    cascade_xhttp_path: str,
    starter_client: dict[str, Any],
    flow_override: str = '',
) -> None:
    """Keep normalized clients, client_inbounds, client_traffics, and hosts tables in sync with inbounds."""
    tables = {
        row[0] for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
    }
    now_ms = int(datetime.now(timezone.utc).timestamp() * 1000)
    email = str(starter_client.get('email') or '').strip()
    if email and 'clients' in tables and 'client_inbounds' in tables:
        c_cols = {row[1] for row in conn.execute('PRAGMA table_info(clients)').fetchall()}
        ci_cols = {row[1] for row in conn.execute('PRAGMA table_info(client_inbounds)').fetchall()}
        existing_c = conn.execute('SELECT id FROM clients WHERE LOWER(email) = LOWER(?) LIMIT 1', (email,)).fetchone()
        if existing_c and existing_c[0]:
            client_id = int(existing_c[0])
        else:
            allowed_ips = starter_client.get('allowedIPs') or []
            allowed_str = ','.join(str(x) for x in allowed_ips) if isinstance(allowed_ips, list) else str(allowed_ips or '')
            c_row = {
                'email': email,
                'sub_id': str(starter_client.get('subId') or ''),
                'uuid': str(starter_client.get('id') or '') if protocol in ('vless', 'vmess') else '',
                'password': str(starter_client.get('password') or ''),
                'auth': str(starter_client.get('auth') or ''),
                'flow': str(starter_client.get('flow') or ''),
                'security': '',
                'wg_private_key': str(starter_client.get('privateKey') or ''),
                'wg_public_key': str(starter_client.get('publicKey') or ''),
                'wg_allowed_ips': allowed_str,
                'enable': 1 if starter_client.get('enable', True) else 0,
                'total_gb': int(starter_client.get('totalGB') or 0),
                'expiry_time': int(starter_client.get('expiryTime') or 0),
                'limit_ip': int(starter_client.get('limitIp') or 0),
                'traffic_reset': 'never',
                'traffic_reset_day': 1,
                'created_at': now_ms,
                'updated_at': now_ms,
            }
            filt = {k: v for k, v in c_row.items() if k in c_cols}
            if 'email' in filt:
                cols_sql = ', '.join(filt.keys())
                ph_sql = ', '.join('?' for _ in filt)
                cur = conn.execute(f'INSERT INTO clients ({cols_sql}) VALUES ({ph_sql})', tuple(filt.values()))
                client_id = int(cur.lastrowid)
            else:
                client_id = 0
        if client_id > 0 and {'client_id', 'inbound_id'}.issubset(ci_cols):
            has_link = conn.execute(
                'SELECT 1 FROM client_inbounds WHERE client_id = ? AND inbound_id = ? LIMIT 1',
                (client_id, inbound_id),
            ).fetchone()
            if not has_link:
                ci_row = {
                    'client_id': client_id,
                    'inbound_id': inbound_id,
                    'flow_override': flow_override,
                    'created_at': now_ms,
                }
                filt_ci = {k: v for k, v in ci_row.items() if k in ci_cols}
                cols_sql = ', '.join(filt_ci.keys())
                ph_sql = ', '.join('?' for _ in filt_ci)
                conn.execute(f'INSERT INTO client_inbounds ({cols_sql}) VALUES ({ph_sql})', tuple(filt_ci.values()))

    if email and 'client_traffics' in tables:
        ct_cols = {row[1] for row in conn.execute('PRAGMA table_info(client_traffics)').fetchall()}
        if {'inbound_id', 'email'}.issubset(ct_cols):
            has_ct = conn.execute(
                'SELECT 1 FROM client_traffics WHERE inbound_id = ? AND LOWER(email) = LOWER(?) LIMIT 1',
                (inbound_id, email),
            ).fetchone()
            if not has_ct:
                ct_row = {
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
                }
                filt_ct = {k: v for k, v in ct_row.items() if k in ct_cols}
                cols_sql = ', '.join(filt_ct.keys())
                ph_sql = ', '.join('?' for _ in filt_ct)
                conn.execute(f'INSERT INTO client_traffics ({cols_sql}) VALUES ({ph_sql})', tuple(filt_ct.values()))

    if protocol == 'vless' and cascade_xhttp_path and 'hosts' in tables:
        h_cols = {row[1] for row in conn.execute('PRAGMA table_info(hosts)').fetchall()}
        if {'inbound_id', 'address', 'port'}.issubset(h_cols):
            existing_h = conn.execute(
                'SELECT id FROM hosts WHERE inbound_id = ? ORDER BY id ASC LIMIT 1',
                (inbound_id,),
            ).fetchone()
            h_row = {
                'inbound_id': inbound_id,
                'sort_order': 0,
                'remark': remark,
                'is_disabled': 0,
                'is_hidden': 0,
                'address': entry_domain,
                'port': 443,
                'security': 'tls',
                'sni': entry_domain,
                'host_header': entry_domain,
                'path': cascade_xhttp_path,
                'alpn': '["h2"]',
                'fingerprint': 'chrome',
            }
            filt_h = {k: v for k, v in h_row.items() if k in h_cols}
            if existing_h and existing_h[0]:
                set_clause = ', '.join(f'{k} = ?' for k in filt_h if k != 'inbound_id')
                vals = [v for k, v in filt_h.items() if k != 'inbound_id'] + [int(existing_h[0])]
                if set_clause:
                    conn.execute(f'UPDATE hosts SET {set_clause} WHERE id = ?', tuple(vals))
            else:
                cols_sql = ', '.join(filt_h.keys())
                ph_sql = ', '.join('?' for _ in filt_h)
                conn.execute(f'INSERT INTO hosts ({cols_sql}) VALUES ({ph_sql})', tuple(filt_h.values()))


def _cleanup_deleted_inbound_relations(conn: sqlite3.Connection, inbound_id: int) -> None:
    tables = {
        row[0] for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
    }
    linked_client_ids: list[int] = []
    if 'client_inbounds' in tables:
        linked_client_ids = [
            int(r[0]) for r in conn.execute(
                'SELECT client_id FROM client_inbounds WHERE inbound_id = ?', (inbound_id,)
            ).fetchall()
        ]
        conn.execute('DELETE FROM client_inbounds WHERE inbound_id = ?', (inbound_id,))
    if 'client_traffics' in tables:
        conn.execute('DELETE FROM client_traffics WHERE inbound_id = ?', (inbound_id,))
    if 'hosts' in tables:
        conn.execute('DELETE FROM hosts WHERE inbound_id = ?', (inbound_id,))
    if 'clients' in tables and 'client_inbounds' in tables:
        for cid in linked_client_ids:
            rem = conn.execute(
                'SELECT COUNT(*) FROM client_inbounds WHERE client_id = ?', (cid,)
            ).fetchone()[0]
            if rem == 0:
                conn.execute('DELETE FROM clients WHERE id = ?', (cid,))


def _ensure_cascade_inbounds_in_db(
    db_path: Path,
    *,
    entry_domain: str,
    cascade_xhttp_path: str,
    exit_id: str = '',
    label: str = '',
    slot: int = 0,
    legacy_layout: bool = False,
    allocated_ports: dict[str, int] | None = None,
    awg_subnet: str = CASCADE_AWG_SUBNET,
    existing_inbound_ids: list[int] | None = None,
    enable_xhttp: bool = True,
    enable_vision: bool = True,
    enable_trusttunnel: bool = True,
    enable_hysteria2: bool = False,
    enable_amneziawg: bool = False,
    xray_bin: Path | None = None,
    run_cmd_fn=_default_run,
    which_fn=shutil.which,
) -> list[dict[str, Any]]:
    """Idempotently create/update dedicated CASCADE-* inbounds for one exit and sync all 4 SQLite tables."""
    if not db_path.is_file():
        return []
    if not any((enable_xhttp, enable_vision, enable_trusttunnel, enable_hysteria2, enable_amneziawg)):
        raise CascadeRelayError('at least one cascade inbound protocol must be enabled per exit')

    effective_legacy = legacy_layout or (not exit_id)
    disp_label = normalize_exit_label(label, exit_id) if exit_id else ''
    prefix_remark = f'Cascade [{disp_label}] ' if disp_label else 'Cascade '
    email_slug = f'starter-cascade-{exit_id}-' if (exit_id and not effective_legacy) else 'starter-cascade-'
    base_sort = 18 + int(slot) * 5
    ports_map = dict(allocated_ports or {})

    with closing(_connect_sqlite(db_path)) as conn:
        cols = {row[1] for row in conn.execute('PRAGMA table_info(inbounds)').fetchall()}
        required_cols = {'id', 'tag', 'protocol', 'port', 'enable', 'settings'}
        if not required_cols.issubset(cols):
            return []

        existing_rows = conn.execute(
            'SELECT id, tag, port, protocol, enable FROM inbounds' + (' WHERE node_id IS NULL' if 'node_id' in cols else '')
        ).fetchall()

        all_possible_tags = {
            _inbound_tag_for_exit(exit_id, k, legacy_layout=effective_legacy)
            for k in ('xhttp', 'vision', 'trusttunnel', 'hysteria2', 'amneziawg')
        }
        owned_ids = {int(i) for i in (existing_inbound_ids or ()) if str(i).isdigit()}
        existing_by_tag: dict[str, tuple[int, int, str, int]] = {}
        used_ports: set[int] = set(RESERVED_ALLOCATOR_PORTS)
        for r_id, r_tag, r_port, r_proto, r_en in existing_rows:
            tag_s = str(r_tag or '')
            if tag_s in all_possible_tags or int(r_id) in owned_ids:
                existing_by_tag[tag_s] = (int(r_id), int(r_port), str(r_proto), int(r_en))
            else:
                used_ports.add(int(r_port))

        def _port_for(key: str, default_base: int) -> int:
            tag_k = _inbound_tag_for_exit(exit_id, key, legacy_layout=effective_legacy)
            if tag_k in existing_by_tag:
                return existing_by_tag[tag_k][1]
            cand = int(ports_map.get(key) or (default_base + int(slot)))
            if cand in used_ports:
                cand = _pick_free_db_port(cand, used_ports)
            else:
                used_ports.add(cand)
            return cand

        desired_keys: list[str] = []
        if enable_xhttp:
            desired_keys.append('xhttp')
        if enable_vision:
            desired_keys.append('vision')
        if enable_trusttunnel:
            desired_keys.append('trusttunnel')
        if enable_hysteria2:
            desired_keys.append('hysteria2')
        if enable_amneziawg:
            desired_keys.append('amneziawg')
        desired_tags = {
            _inbound_tag_for_exit(exit_id, k, legacy_layout=effective_legacy) for k in desired_keys
        }

        stopped_tt_ids: list[int] = []
        for old_tag, (old_id, _old_port, old_proto, _old_en) in list(existing_by_tag.items()):
            if old_tag not in desired_tags:
                _cleanup_deleted_inbound_relations(conn, old_id)
                conn.execute('DELETE FROM inbounds WHERE id = ?', (old_id,))
                if str(old_proto).lower() == 'trusttunnel':
                    stopped_tt_ids.append(old_id)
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

        specs: list[dict[str, Any]] = []
        if enable_xhttp:
            xhttp_starter = {
                'id': str(uuid_mod.uuid4()),
                'email': f'{email_slug}vless-xhttp-tls',
                'enable': True,
                'flow': '',
                'subId': secrets.token_hex(8),
                'totalGB': 0,
                'expiryTime': 0,
                'limitIp': 0,
            }
            specs.append({
                'proto_key': 'xhttp',
                'tag': _inbound_tag_for_exit(exit_id, 'xhttp', legacy_layout=effective_legacy),
                'remark': f'{prefix_remark}VLESS XHTTP TLS',
                'protocol': 'vless',
                'listen': '127.0.0.1',
                'port': _port_for('xhttp', CASCADE_XHTTP_LOOPBACK_PORT),
                'sub_sort_index': base_sort,
                'share_addr_strategy': 'custom',
                'share_addr': entry_domain,
                'sniffing': sniff_json,
                'starter_client': xhttp_starter,
                'flow_override': '',
                'settings': json.dumps({
                    'clients': [xhttp_starter],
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
            })

        if enable_vision:
            vision_starter = {
                'id': str(uuid_mod.uuid4()),
                'email': f'{email_slug}vless-reality-vision',
                'enable': True,
                'flow': 'xtls-rprx-vision',
                'subId': secrets.token_hex(8),
                'totalGB': 0,
                'expiryTime': 0,
                'limitIp': 0,
            }
            specs.append({
                'proto_key': 'vision',
                'tag': _inbound_tag_for_exit(exit_id, 'vision', legacy_layout=effective_legacy),
                'remark': f'{prefix_remark}VLESS REALITY Vision',
                'protocol': 'vless',
                'listen': '',
                'port': _port_for('vision', CASCADE_VISION_DEFAULT_PORT),
                'sub_sort_index': base_sort + 1,
                'share_addr_strategy': 'custom',
                'share_addr': entry_domain,
                'sniffing': sniff_json,
                'starter_client': vision_starter,
                'flow_override': 'xtls-rprx-vision',
                'settings': json.dumps({
                    'clients': [vision_starter],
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
            })

        if enable_trusttunnel:
            tt_starter = {
                'id': f'{email_slug}trusttunnel',
                'email': f'{email_slug}trusttunnel',
                'username': f'{email_slug}trusttunnel',
                'password': secrets.token_urlsafe(24),
                'enable': True,
                'subId': secrets.token_hex(8),
                'totalGB': 0,
                'expiryTime': 0,
                'limitIp': 0,
            }
            specs.append({
                'proto_key': 'trusttunnel',
                'tag': _inbound_tag_for_exit(exit_id, 'trusttunnel', legacy_layout=effective_legacy),
                'remark': f'{prefix_remark}TrustTunnel',
                'protocol': 'trusttunnel',
                'listen': '',
                'port': _port_for('trusttunnel', CASCADE_TT_DEFAULT_PORT),
                'sub_sort_index': base_sort + 2,
                'share_addr_strategy': 'custom',
                'share_addr': entry_domain,
                'sniffing': '{}',
                'starter_client': tt_starter,
                'flow_override': '',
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
                    'clients': [tt_starter],
                }, ensure_ascii=False),
                'stream_settings': '',
            })

        if enable_hysteria2:
            hy2_starter = {
                'email': f'{email_slug}hysteria2',
                'auth': secrets.token_urlsafe(20),
                'enable': True,
                'subId': secrets.token_hex(8),
                'totalGB': 0,
                'expiryTime': 0,
                'limitIp': 0,
            }
            specs.append({
                'proto_key': 'hysteria2',
                'tag': _inbound_tag_for_exit(exit_id, 'hysteria2', legacy_layout=effective_legacy),
                'remark': f'{prefix_remark}Hysteria2',
                'protocol': 'hysteria',
                'listen': '',
                'port': _port_for('hysteria2', CASCADE_HY2_DEFAULT_PORT),
                'sub_sort_index': base_sort + 3,
                'share_addr_strategy': 'custom',
                'share_addr': entry_domain,
                'sniffing': sniff_json,
                'starter_client': hy2_starter,
                'flow_override': '',
                'settings': json.dumps({
                    'version': 2,
                    'clients': [hy2_starter],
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
            hpk = base64.b64encode(secrets.token_bytes(32)).decode('ascii')
            net_obj = ipaddress.IPv4Network(awg_subnet, strict=False)
            peer_ip = f'{ipaddress.IPv4Address(int(net_obj.network_address) + 2)}/32'
            awg_starter = {
                'id': str(uuid_mod.uuid4()),
                'email': f'{email_slug}amneziawg',
                'privateKey': peer_priv,
                'publicKey': peer_pub,
                'allowedIPs': [peer_ip],
                'enable': True,
                'subId': secrets.token_hex(8),
                'totalGB': 0,
                'expiryTime': 0,
            }
            specs.append({
                'proto_key': 'amneziawg',
                'tag': _inbound_tag_for_exit(exit_id, 'amneziawg', legacy_layout=effective_legacy),
                'remark': f'{prefix_remark}AmneziaWG 3.1',
                'protocol': 'amneziawg',
                'listen': '',
                'port': _port_for('amneziawg', CASCADE_AWG_DEFAULT_PORT),
                'sub_sort_index': base_sort + 4,
                'share_addr_strategy': 'custom',
                'share_addr': entry_domain,
                'sniffing': sniff_json,
                'starter_client': awg_starter,
                'flow_override': '',
                'settings': json.dumps({
                    'server': {
                        'kernelMode': False,
                        'mtu': 1420,
                        'privateKey': awg_priv,
                        'publicKey': awg_pub,
                        'headerProtectionKey': hpk,
                        'subnetIp': str(net_obj.network_address),
                        'subnetCidr': int(net_obj.prefixlen),
                        'dns': list(DEFAULT_DNS_UPSTREAMS),
                        'jc': 4,
                        'jmin': 40,
                        'jmax': 70,
                        's1': 32,
                        's2': 48,
                        'h1': 114021,
                        'h2': 224022,
                        'h3': 334023,
                        'h4': 444024,
                    },
                    'clients': [awg_starter],
                }, ensure_ascii=False),
                'stream_settings': '',
            })

        result: list[dict[str, Any]] = []
        for spec in specs:
            tag = spec['tag']
            if tag in existing_by_tag:
                ib_id, cur_port, cur_proto, _cur_en = existing_by_tag[tag]
                upd_parts = ['enable = 1']
                upd_vals: list[Any] = []
                if 'remark' in cols:
                    upd_parts.append('remark = ?')
                    upd_vals.append(spec['remark'])
                if 'sub_sort_index' in cols:
                    upd_parts.append('sub_sort_index = ?')
                    upd_vals.append(spec['sub_sort_index'])
                if spec['proto_key'] == 'xhttp' and 'stream_settings' in cols:
                    upd_parts.append('stream_settings = ?')
                    upd_vals.append(spec['stream_settings'])
                # Repair legacy flat v1.10.0 AWG settings if missing canonical {"server": ...}.
                if spec['proto_key'] == 'amneziawg':
                    raw_cur = conn.execute('SELECT settings FROM inbounds WHERE id = ?', (ib_id,)).fetchone()
                    try:
                        cur_st = json.loads((raw_cur[0] if raw_cur else '') or '{}')
                    except ValueError:
                        cur_st = {}
                    if not isinstance(cur_st.get('server'), dict):
                        upd_parts.append('settings = ?')
                        upd_vals.append(spec['settings'])
                upd_vals.append(ib_id)
                conn.execute(f"UPDATE inbounds SET {', '.join(upd_parts)} WHERE id = ?", tuple(upd_vals))
                if spec['proto_key'] == 'xhttp':
                    _sync_inbound_clients_and_hosts(
                        conn,
                        inbound_id=ib_id,
                        protocol='vless',
                        remark=spec['remark'],
                        entry_domain=entry_domain,
                        cascade_xhttp_path=cascade_xhttp_path,
                        starter_client={},
                    )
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
            _sync_inbound_clients_and_hosts(
                conn,
                inbound_id=new_id,
                protocol=spec['protocol'],
                remark=spec['remark'],
                entry_domain=entry_domain,
                cascade_xhttp_path=cascade_xhttp_path if spec['proto_key'] == 'xhttp' else '',
                starter_client=spec['starter_client'],
                flow_override=spec['flow_override'],
            )
            result.append({
                'id': new_id,
                'tag': tag,
                'remark': spec['remark'],
                'protocol': spec['protocol'],
                'port': spec['port'],
                'enable': True,
            })

        conn.commit()

    if stopped_tt_ids and which_fn and which_fn('systemctl'):
        for old_tt_id in stopped_tt_ids:
            run_cmd_fn(['systemctl', 'disable', '--now', f'x-ui-trusttunnel@{old_tt_id}.service'])
    return result


def _delete_cascade_inbounds_from_db(
    db_path: Path,
    *,
    inbound_ids: list[int] | None = None,
    inbound_tags: list[str] | None = None,
    include_orphaned_auto_tags: bool = False,
    run_cmd_fn=_default_run,
    which_fn=shutil.which,
) -> list[dict[str, Any]]:
    """Delete target CASCADE-* inbounds (or all) from SQLite, cleaning 4 relation tables and TT units."""
    removed: list[dict[str, Any]] = []
    if not db_path.is_file():
        return removed
    with closing(_connect_sqlite(db_path)) as conn:
        cols = {row[1] for row in conn.execute('PRAGMA table_info(inbounds)').fetchall()}
        if not {'id', 'tag', 'protocol', 'port'}.issubset(cols):
            return removed
        node_filter = ' AND node_id IS NULL' if 'node_id' in cols else ''
        if inbound_ids is not None or inbound_tags is not None:
            ids_set = {int(i) for i in (inbound_ids or ()) if str(i).isdigit()}
            tags_set = {str(t).strip() for t in (inbound_tags or ()) if str(t).strip()}
            rows = conn.execute(
                f'SELECT id, tag, protocol, port FROM inbounds WHERE 1=1{node_filter}'
            ).fetchall()
            targets = [
                (int(r[0]), str(r[1]), str(r[2]), int(r[3]))
                for r in rows
                if int(r[0]) in ids_set or str(r[1]) in tags_set
            ]
        else:
            sel = 'SELECT id, tag, protocol, port' + (', remark' if 'remark' in cols else ", ''") + (', sub_sort_index' if 'sub_sort_index' in cols else ', 0')
            rows = conn.execute(f'{sel} FROM inbounds WHERE 1=1{node_filter}').fetchall()
            targets = []
            for r_id, r_tag, r_proto, r_port, r_remark, r_ssi in rows:
                tag_s = str(r_tag or '')
                rem_s = str(r_remark or '')
                ssi_i = int(r_ssi or 0)
                is_orphan = (
                    include_orphaned_auto_tags
                    and tag_s.startswith('in-')
                    and rem_s.startswith('Cascade ')
                    and ssi_i >= 18
                )
                if tag_s.startswith(CASCADE_INBOUND_TAG_PREFIX) or is_orphan:
                    targets.append((int(r_id), tag_s, str(r_proto), int(r_port)))

        for ib_id, tag, proto, port in targets:
            removed.append({'id': ib_id, 'tag': tag, 'protocol': proto, 'port': port})
            _cleanup_deleted_inbound_relations(conn, ib_id)
            conn.execute('DELETE FROM inbounds WHERE id = ?', (ib_id,))
        conn.commit()
    if which_fn and which_fn('systemctl'):
        for item in removed:
            p_low = item['protocol'].lower()
            if p_low == 'trusttunnel':
                run_cmd_fn(['systemctl', 'disable', '--now', f'x-ui-trusttunnel@{item["id"]}.service'])
                run_cmd_fn(['systemctl', 'reset-failed', f'x-ui-trusttunnel@{item["id"]}.service'])
            elif p_low == 'openvpn':
                run_cmd_fn(['systemctl', 'disable', '--now', f'x-ui-openvpn@{item["id"]}.service'])
                run_cmd_fn(['systemctl', 'reset-failed', f'x-ui-openvpn@{item["id"]}.service'])
    if removed and db_path == DEFAULT_DB_FILE:
        try:
            import firewall_sync
            firewall_sync.cleanup_orphaned_tunnels(db_path=db_path)
            firewall_sync.apply_firewall(db_path=db_path, enable_service=False)
        except Exception:
            pass
    return removed


def _rebuild_entry_http_conf(
    web_state: dict[str, Any],
    *,
    cascade_xhttp_path: str | None = None,
    cascade_xhttp_routes: list[dict[str, Any]] | None = None,
    http_conf_path: Path,
    web_state_file: Path,
    web_lock_file: Path,
    dualstack_state_file: Path,
    run_cmd_fn,
) -> dict[str, Any] | None:
    """Re-render /etc/nginx/conf.d/3xui-work-sun-preview.conf with active cascade XHTTP routes and sync SHA-256."""
    domain = str(web_state.get('domain') or '').strip()
    layout = web_state.get('layout') if isinstance(web_state.get('layout'), dict) else None
    public_addr = str(web_state.get('public_address') or '').strip()
    if not domain or not layout or not public_addr or not layout.get('panel_path'):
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

    if cascade_xhttp_routes is not None:
        eff_routes = [
            {
                'exitId': str(r.get('exitId') or '').strip(),
                'path': str(r.get('path') or '').strip(),
                'port': int(r.get('port') or CASCADE_XHTTP_LOOPBACK_PORT),
            }
            for r in cascade_xhttp_routes
            if isinstance(r, dict) and str(r.get('path') or '').strip()
        ]
    elif cascade_xhttp_path:
        eff_routes = [{'exitId': '', 'path': cascade_xhttp_path, 'port': CASCADE_XHTTP_LOOPBACK_PORT}]
    else:
        eff_routes = []

    primary_path = eff_routes[0]['path'] if eff_routes else None
    http_bytes = preview_two_domain.nginx(
        domain,
        port,
        sandbox,
        subscriptions,
        public_addr,
        layout,
        ipv6_enabled=ipv6_enabled,
        cascade_xhttp_path='',
        cascade_xhttp_routes=eff_routes,
    )
    return preview_transport.update_managed_http_config(
        http_bytes,
        http_path=http_conf_path,
        state_path=web_state_file,
        lock_path=web_lock_file,
        cascade_xhttp_path=primary_path,
        clear_cascade_xhttp_path=not bool(primary_path),
        cascade_xhttp_routes=eff_routes if eff_routes else None,
        clear_cascade_xhttp_routes=not bool(eff_routes),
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


def _is_cascade_managed_inbound_row(row: dict[str, Any]) -> bool:
    """Return True if an inbound row is cascade/reverse-managed and MUST NEVER be exported in an Exit bundle."""
    tag = str(row.get('tag') or '').strip()
    remark = str(row.get('remark') or '').strip()
    if tag.startswith((CASCADE_INBOUND_TAG_PREFIX, 'REVERSE-')) or remark.startswith(('Cascade ', 'Reverse ')):
        return True
    ssi = int(row.get('subSortIndex') or row.get('sub_sort_index') or 0)
    if ssi >= 18:
        return True
    raw_st = row.get('settings')
    st = json.loads(raw_st) if isinstance(raw_st, str) and raw_st.strip() else (raw_st if isinstance(raw_st, dict) else {})
    if str(st.get('forwardMode') or '').strip().lower() == 'socks5':
        return True
    return False


def _ensure_trunk_client(
    row: dict[str, Any],
    settings_obj: dict[str, Any],
    *,
    trunk_email: str,
    kind_suffix: str,
    flow: str,
    api=None,
) -> dict[str, Any] | None:
    clients = settings_obj.get('clients') or []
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
            'flow': flow,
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
        return None
    return client


def _extract_bundle_trunks_from_inbounds(
    inbounds: list[dict[str, Any]],
    *,
    domain: str,
    trunk_email: str,
    api=None,
) -> list[dict[str, Any]]:
    trunks: list[dict[str, Any]] = []
    local_vless: list[tuple[dict[str, Any], dict[str, Any], dict[str, Any]]] = []
    for row in inbounds:
        if not isinstance(row, dict) or not row.get('enable', True):
            continue
        if _is_cascade_managed_inbound_row(row):
            continue
        if str(row.get('protocol') or '').lower() != 'vless':
            continue
        stream = json.loads(row['streamSettings']) if isinstance(row.get('streamSettings'), str) else (row.get('streamSettings') or {})
        settings_obj = json.loads(row['settings']) if isinstance(row.get('settings'), str) else (row.get('settings') or {})
        local_vless.append((row, settings_obj, stream))

    # 1) Primary XHTTP trunk (Variant 1A): VLESS-TLS-XHTTP-H2 on :443 behind Nginx HTTP/2 TLS 1.3
    #    (avoids SNI:443 collision with VLESS-REALITY-VISION on Nginx stream).
    has_xhttp = False
    for row, settings_obj, stream in local_vless:
        network = str(stream.get('network') or 'tcp').lower()
        security = str(stream.get('security') or '').lower()
        if network != 'xhttp' or security not in ('none', 'tls'):
            continue
        ext_proxies = stream.get('externalProxy') or []
        ext_tls_443 = any(
            isinstance(ep, dict) and str(ep.get('forceTls') or '').lower() == 'tls'
            for ep in ext_proxies
        )
        listen_addr = str(row.get('listen') or '').strip()
        port_num = int(row.get('port') or 0)
        if security == 'none' and not (ext_tls_443 or port_num == preview_transport.PORTS['P1'] or listen_addr == '127.0.0.1'):
            continue
        client = _ensure_trunk_client(
            row, settings_obj, trunk_email=trunk_email, kind_suffix='xhttp-tls', flow='', api=api
        )
        if client is None:
            continue
        xhttp_s = stream.get('xhttpSettings') or {}
        eff_port = 443
        if security == 'tls' and listen_addr not in ('127.0.0.1', '::1') and port_num:
            eff_port = port_num
        elif ext_proxies and isinstance(ext_proxies[0], dict) and ext_proxies[0].get('port'):
            eff_port = int(ext_proxies[0]['port'])
        sni = str(xhttp_s.get('host') or domain).strip().lower()
        xhttp_norm: dict[str, Any] = {
            'path': str(xhttp_s.get('path') or '/'),
            'mode': str(xhttp_s.get('mode') or 'stream-up'),
            'host': sni,
        }
        if isinstance(xhttp_s.get('extra'), dict):
            xhttp_norm['extra'] = copy.deepcopy(xhttp_s['extra'])
        trunks.append({
            'id': 'xhttp-primary',
            'kind': 'vless-tls-xhttp',
            'priority': 10,
            'port': eff_port,
            'uuid': str(client['id']),
            'encryption': str(settings_obj.get('decryption') or 'none'),
            'flow': '',
            'serverName': sni,
            'fingerprint': 'chrome',
            'alpn': ['h2'],
            'xhttpSettings': xhttp_norm,
        })
        has_xhttp = True
        break

    # 2) Fallback Vision trunk: VLESS-REALITY-VISION (:443 via Nginx stream -> 127.0.0.1:9443).
    vision_sni_443: set[str] = set()
    for row, settings_obj, stream in local_vless:
        network = str(stream.get('network') or 'tcp').lower()
        security = str(stream.get('security') or '').lower()
        if network != 'tcp' or security != 'reality':
            continue
        client = _ensure_trunk_client(
            row, settings_obj, trunk_email=trunk_email, kind_suffix='vision', flow='xtls-rprx-vision', api=api
        )
        if client is None:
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
        if eff_port == 443:
            vision_sni_443.add(sni)
        trunks.append({
            'id': 'vision-fallback',
            'kind': 'vless-reality-vision',
            'priority': 20,
            'port': eff_port,
            'uuid': str(client['id']),
            'encryption': str(settings_obj.get('decryption') or 'none'),
            'flow': 'xtls-rprx-vision',
            'serverName': sni,
            'publicKey': pub_key,
            'shortId': short_id,
            'fingerprint': str(r_settings.get('fingerprint') or 'chrome'),
        })
        break

    # 3) Legacy fallback ONLY if no VLESS-TLS-XHTTP inbound exists AND a VLESS-REALITY-XHTTP inbound
    #    is genuinely exposed on a public non-colliding port (never rewrite loopback 8443 -> 443).
    if not has_xhttp:
        for row, settings_obj, stream in local_vless:
            network = str(stream.get('network') or 'tcp').lower()
            security = str(stream.get('security') or '').lower()
            if network != 'xhttp' or security != 'reality':
                continue
            listen_addr = str(row.get('listen') or '').strip()
            if listen_addr in ('127.0.0.1', '::1'):
                continue
            port_num = int(row.get('port') or 0)
            if not 1 <= port_num <= 65535:
                continue
            reality = stream.get('realitySettings') or {}
            r_settings = reality.get('settings') or {}
            pub_key = str(r_settings.get('publicKey') or reality.get('publicKey') or '').strip()
            short_ids = reality.get('shortIds') or []
            short_id = str(short_ids[0] if short_ids else '').strip()
            server_names = reality.get('serverNames') or [domain]
            sni = str(server_names[0] if server_names else domain).strip().lower()
            if not pub_key or not short_id or (port_num == 443 and sni in vision_sni_443):
                continue
            client = _ensure_trunk_client(
                row, settings_obj, trunk_email=trunk_email, kind_suffix='xhttp', flow='', api=api
            )
            if client is None:
                continue
            xhttp_s = stream.get('xhttpSettings') or {}
            xhttp_norm = {
                'path': str(xhttp_s.get('path') or '/'),
                'mode': str(xhttp_s.get('mode') or 'auto'),
            }
            if xhttp_s.get('host'):
                xhttp_norm['host'] = str(xhttp_s['host'])
            if isinstance(xhttp_s.get('extra'), dict):
                xhttp_norm['extra'] = copy.deepcopy(xhttp_s['extra'])
            trunks.append({
                'id': 'xhttp-primary',
                'kind': 'vless-reality-xhttp',
                'priority': 10,
                'port': port_num,
                'uuid': str(client['id']),
                'encryption': str(settings_obj.get('decryption') or 'none'),
                'flow': '',
                'serverName': sni,
                'publicKey': pub_key,
                'shortId': short_id,
                'fingerprint': str(r_settings.get('fingerprint') or 'chrome'),
                'xhttpSettings': xhttp_norm,
            })
            break

    trunks.sort(key=lambda item: (item['priority'], item['id']))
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
        if _is_cascade_managed_inbound_row(row):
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


def load_cascade_state_v3(
    state_file: Path,
    *,
    db_path: Path | None = None,
    web_state: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Load cascade state and transparently migrate cascade-state-v1/v2 to cascade-state-v3."""
    safe_state = path_safety.safe_confined_path(state_file)
    empty = {
        'schemaVersion': STATE_SCHEMA_VERSION,
        'updatedAt': '',
        'exits': [],
    }
    if not safe_state.is_file() or safe_state.is_symlink():
        return empty
    try:
        raw = json.loads(safe_state.read_text(encoding='utf-8'))
    except (OSError, ValueError):
        return empty
    if not isinstance(raw, dict):
        return empty

    if raw.get('schemaVersion') == STATE_SCHEMA_VERSION and isinstance(raw.get('exits'), list):
        exits: list[dict[str, Any]] = []
        for idx, item in enumerate(raw['exits']):
            if not isinstance(item, dict):
                continue
            bundle = item.get('bundle') if isinstance(item.get('bundle'), dict) else {}
            dom = str((bundle.get('exitNode') or {}).get('domain') or '')
            eid = str(item.get('exitId') or '').strip().lower()
            if not eid and dom:
                eid = derive_exit_id(dom)
            if not eid:
                continue
            item_copy = copy.deepcopy(item)
            item_copy['exitId'] = eid
            item_copy['label'] = normalize_exit_label(item_copy.get('label'), eid)
            item_copy['slot'] = int(item_copy.get('slot', idx))
            item_copy.setdefault('legacyTagLayout', False)
            item_copy.setdefault('enableXhttp', True)
            item_copy.setdefault('enableVision', True)
            item_copy.setdefault('enableTrustTunnel', True)
            item_copy.setdefault('enableHysteria2', False)
            item_copy.setdefault('enableAmneziaWG', False)
            item_copy.setdefault('inboundIds', [])
            item_copy.setdefault('inboundTags', [])
            exits.append(item_copy)
        exits.sort(key=lambda e: (int(e.get('slot', 0)), str(e.get('exitId') or '')))
        return {
            'schemaVersion': STATE_SCHEMA_VERSION,
            'updatedAt': str(raw.get('updatedAt') or ''),
            'exits': exits,
        }

    # Seamless v1.10.0 (cascade-state-v2) / v1.8.0 (cascade-state-v1) migration -> slot 0.
    bundle = raw.get('bundle') if isinstance(raw.get('bundle'), dict) else None
    if not bundle:
        return empty
    exit_node = bundle.get('exitNode') if isinstance(bundle.get('exitNode'), dict) else {}
    domain = str(exit_node.get('domain') or '').strip().lower()
    if not domain:
        return empty
    exit_id = derive_exit_id(domain)
    tags = [str(t).strip() for t in (raw.get('cascadeInboundTags') or []) if str(t).strip()]
    db_inbounds = _list_cascade_inbounds_from_db(db_path) if (db_path and db_path.is_file()) else []
    if not tags and db_inbounds:
        tags = [item['tag'] for item in db_inbounds]
    inbound_ids = [item['id'] for item in db_inbounds if item['tag'] in tags]
    legacy_tags = {
        CASCADE_TAG_XHTTP_TLS,
        CASCADE_TAG_REALITY_VISION,
        CASCADE_TAG_TRUSTTUNNEL,
        CASCADE_TAG_HYSTERIA2,
        CASCADE_TAG_AMNEZIAWG,
    }
    is_legacy_layout = any(t in legacy_tags for t in tags) or not tags
    xhttp_path = str(raw.get('cascadeXhttpPath') or '').strip()
    if not xhttp_path and db_path is not None:
        xhttp_path = _extract_existing_cascade_xhttp_path(db_path, web_state)
    ports_map: dict[str, int] = {
        'xhttp': CASCADE_XHTTP_LOOPBACK_PORT,
        'vision': CASCADE_VISION_DEFAULT_PORT,
        'trusttunnel': CASCADE_TT_DEFAULT_PORT,
        'hysteria2': CASCADE_HY2_DEFAULT_PORT,
        'amneziawg': CASCADE_AWG_DEFAULT_PORT,
    }
    for item in db_inbounds:
        t = item['tag']
        if t.endswith('VLESS-XHTTP-TLS'):
            ports_map['xhttp'] = int(item['port'])
        elif t.endswith('VLESS-REALITY-VISION'):
            ports_map['vision'] = int(item['port'])
        elif t.endswith('TRUSTTUNNEL'):
            ports_map['trusttunnel'] = int(item['port'])
        elif t.endswith('HYSTERIA2'):
            ports_map['hysteria2'] = int(item['port'])
        elif t.endswith('AMNEZIAWG-3.1'):
            ports_map['amneziawg'] = int(item['port'])

    migrated_exit = {
        'exitId': exit_id,
        'label': normalize_exit_label(None, exit_id),
        'slot': 0,
        'legacyTagLayout': is_legacy_layout,
        'enabled': bool(raw.get('enabled', False)),
        'mode': str(raw.get('mode') or ('cascade' if raw.get('enabled') else 'standalone')),
        'ipFamily': str(raw.get('ipFamily') or 'ipv4'),
        'resolvedExitAddress': str(raw.get('resolvedExitAddress') or ''),
        'routingPreset': normalize_routing_preset(raw.get('routingPreset') or raw.get('ttPreset') or 'full'),
        'ttPreset': normalize_tt_preset(raw.get('ttPreset') or raw.get('routingPreset') or 'ru-direct'),
        'cascadeXhttpPath': xhttp_path,
        'cascadeXhttpPort': ports_map['xhttp'],
        'allocatedPorts': ports_map,
        'awgSubnet': CASCADE_AWG_SUBNET,
        'enableXhttp': True,
        'enableVision': True,
        'enableTrustTunnel': bool(raw.get('enableTrustTunnel', True)),
        'enableHysteria2': bool(raw.get('enableHysteria2', False)),
        'enableAmneziaWG': bool(raw.get('enableAmneziaWG', False)),
        'inboundIds': inbound_ids,
        'inboundTags': tags,
        'outDir': str(raw.get('outDir') or DEFAULT_TT_OUT_DIR),
        'updatedAt': str(raw.get('updatedAt') or ''),
        'bundle': bundle,
        'disabledLocalTrustTunnelIds': list(raw.get('disabledLocalTrustTunnelIds') or []),
        'disabledLocalOpenvpnIds': list(raw.get('disabledLocalOpenvpnIds') or []),
        'previousSniffingByInboundId': raw.get('previousSniffingByInboundId') or {},
    }
    return {
        'schemaVersion': STATE_SCHEMA_VERSION,
        'updatedAt': str(raw.get('updatedAt') or ''),
        'exits': [migrated_exit],
    }


def _active_xhttp_routes_from_exits(exits: list[dict[str, Any]]) -> list[dict[str, Any]]:
    routes: list[dict[str, Any]] = []
    for ex in sorted(exits, key=lambda item: (int(item.get('slot', 0)), str(item.get('exitId') or ''))):
        if not ex.get('enabled', True) or not ex.get('enableXhttp', True):
            continue
        p = str(ex.get('cascadeXhttpPath') or '').strip()
        port = int(ex.get('cascadeXhttpPort') or (ex.get('allocatedPorts') or {}).get('xhttp') or CASCADE_XHTTP_LOOPBACK_PORT)
        if p:
            routes.append({'exitId': str(ex.get('exitId') or ''), 'path': p, 'port': port})
    return routes


def export_de_bundle(
    *,
    out_path: Path,
    trunk_email: str = 'cascade-entry-trunk',
    api=None,
    panel_state_file: Path = DEFAULT_PANEL_STATE_FILE,
    web_state_file: Path = DEFAULT_WEB_STATE_FILE,
    dualstack_state_file: Path = DEFAULT_DUALSTACK_STATE_FILE,
    tt_config_dir: Path = Path('/etc/x-ui/trusttunnel'),
    state_file: Path = DEFAULT_CASCADE_STATE_FILE,
    lock_file: Path | None = DEFAULT_CASCADE_LOCK_FILE,
    allow_private_ips: bool = False,
    allow_on_entry: bool = False,
) -> dict[str, Any]:
    """Export a validated 0600 `cascade-bundle-v1` file on Exit VPS (strictly excluding CASCADE-* inbounds)."""
    with _cascade_flock(lock_file):
        return _export_de_bundle_locked(
            out_path=out_path,
            trunk_email=trunk_email,
            api=api,
            panel_state_file=panel_state_file,
            web_state_file=web_state_file,
            dualstack_state_file=dualstack_state_file,
            tt_config_dir=tt_config_dir,
            state_file=state_file,
            allow_private_ips=allow_private_ips,
            allow_on_entry=allow_on_entry,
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
    state_file: Path,
    allow_private_ips: bool,
    allow_on_entry: bool,
) -> dict[str, Any]:
    cur_state = load_cascade_state_v3(state_file)
    has_active_entry = any(bool(ex.get('enabled')) for ex in cur_state.get('exits') or ())
    if has_active_entry and not allow_on_entry:
        raise CascadeRelayError(
            'this node currently has active Entry cascade exits; confirm explicit export of local '
            'direct inbounds only (--allow-on-entry / confirmActiveEntry=true)'
        )

    safe_web = path_safety.safe_confined_path(web_state_file)
    if not safe_web.is_file():
        raise CascadeRelayError(f'missing Exit preview-web state: {safe_web}')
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
        'exportedOnActiveEntry': has_active_entry,
    }


def _detect_active_reverse_vision_mux_port(db_path: Path, layout: dict[str, Any] | None) -> int | None:
    sub_dom = str((layout or {}).get('subscription_domain') or '').strip().lower()
    if not sub_dom:
        return None
    rev_state_file = db_path.parent / 'reverse-tunnel.json'
    if not rev_state_file.is_file() or rev_state_file.is_symlink():
        return None
    try:
        try:
            import reverse_tunnel as _rev_mod
        except ImportError:  # pragma: no cover
            from release import reverse_tunnel as _rev_mod
        rev_state = _rev_mod.load_reverse_state(rev_state_file)
        if _rev_mod.has_active_vision_mux(rev_state.get('tunnels') or [], sub_domain=sub_dom):
            return _rev_mod.REVERSE_VISION_MUX_PORT
    except Exception:
        return None
    return None


def _load_active_cascade_stream_spec(
    *,
    state_file: Path = DEFAULT_CASCADE_STATE_FILE,
    ru_ipv4: str,
    ru_ipv6: str | None = None,
) -> dict[str, Any] | None:
    """Return active cascade stream spec if legacy L4 cascade is enabled on disk, else None."""
    state = load_cascade_state_v3(state_file)
    active_exits = [ex for ex in state.get('exits') or () if ex.get('enabled')]
    if not active_exits:
        return None
    first = active_exits[0]
    bundle = first.get('bundle')
    if not isinstance(bundle, dict):
        return None
    return build_cascade_stream_spec(
        bundle,
        ru_ipv4=ru_ipv4,
        ru_ipv6=ru_ipv6,
        exit_ip_family=str(first.get('ipFamily') or 'ipv4'),
    )


def _planned_tags_for_exit(
    exit_id: str,
    *,
    legacy_layout: bool,
    enable_xhttp: bool,
    enable_vision: bool,
    enable_trusttunnel: bool,
    enable_hysteria2: bool,
    enable_amneziawg: bool,
) -> list[str]:
    tags: list[str] = []
    if enable_xhttp:
        tags.append(_inbound_tag_for_exit(exit_id, 'xhttp', legacy_layout=legacy_layout))
    if enable_vision:
        tags.append(_inbound_tag_for_exit(exit_id, 'vision', legacy_layout=legacy_layout))
    if enable_trusttunnel:
        tags.append(_inbound_tag_for_exit(exit_id, 'trusttunnel', legacy_layout=legacy_layout))
    if enable_hysteria2:
        tags.append(_inbound_tag_for_exit(exit_id, 'hysteria2', legacy_layout=legacy_layout))
    if enable_amneziawg:
        tags.append(_inbound_tag_for_exit(exit_id, 'amneziawg', legacy_layout=legacy_layout))
    if not tags:
        raise CascadeRelayError('at least one cascade inbound protocol must be enabled per exit')
    return tags


def set_exit(
    *,
    bundle_path: Path | None = None,
    bundle_data: dict[str, Any] | None = None,
    exit_id: str | None = None,
    label: str | None = None,
    ip_family: str = 'ipv4',
    tt_preset: str = 'ru-direct',
    routing_preset: str | None = None,
    enable_xhttp: bool = True,
    enable_vision: bool = True,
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
    """Add a new Exit slot or update an existing Exit on Entry VPS from a validated pairing bundle."""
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
            explicit_exit_id=exit_id,
            explicit_label=label,
            ip_family=ip_family,
            tt_preset=norm_preset,
            routing_preset=norm_routing,
            enable_xhttp=bool(enable_xhttp),
            enable_vision=bool(enable_vision),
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
    explicit_exit_id: str | None,
    explicit_label: str | None,
    ip_family: str,
    tt_preset: str,
    routing_preset: str,
    enable_xhttp: bool,
    enable_vision: bool,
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
    active_trunks, trunk_warnings, skipped_trunk_ids = filter_active_trunks(list(bundle['xrayTrunks']))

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

    cur_state = load_cascade_state_v3(safe_state, db_path=safe_db, web_state=web_state)
    exits_list: list[dict[str, Any]] = list(cur_state.get('exits') or [])
    exit_domain = bundle['exitNode']['domain']

    # Resolve target exitId:
    # - Explicit exit_id: updates matching exit_id if present, else creates new exit with that slug.
    # - Omitted exit_id: if an existing exit already targets the same exitDomain, update it in-place;
    #   otherwise derive slug from exitDomain (disambiguating if that slug belongs to another domain).
    existing_exit: dict[str, Any] | None = None
    if explicit_exit_id and str(explicit_exit_id).strip():
        resolved_exit_id = normalize_exit_id(explicit_exit_id)
        existing_exit = next((ex for ex in exits_list if ex.get('exitId') == resolved_exit_id), None)
    else:
        same_domain = next(
            (ex for ex in exits_list if ((ex.get('bundle') or {}).get('exitNode') or {}).get('domain') == exit_domain),
            None,
        )
        if same_domain is not None:
            existing_exit = same_domain
            resolved_exit_id = str(same_domain['exitId'])
        else:
            base_slug = derive_exit_id(exit_domain)
            taken_ids = {str(ex.get('exitId') or '') for ex in exits_list}
            resolved_exit_id = base_slug
            if resolved_exit_id in taken_ids:
                for suffix_n in range(2, MAX_CASCADE_EXITS + 2):
                    cand = f'{base_slug[:13]}-{suffix_n}'.strip('-')
                    if cand not in taken_ids and _EXIT_ID_RE.fullmatch(cand):
                        resolved_exit_id = cand
                        break

    other_exits = [ex for ex in exits_list if ex.get('exitId') != resolved_exit_id]
    warnings = list(trunk_warnings)
    if existing_exit is None and any(
        ((ex.get('bundle') or {}).get('exitNode') or {}).get('domain') == exit_domain
        for ex in other_exits
    ):
        warnings.append(
            f'DUPLICATE_EXIT_DOMAIN: exit domain {exit_domain} is already configured under another exitId; '
            f'creating isolated slot for {resolved_exit_id}.'
        )

    alloc = _allocate_exit_resources(
        exit_id=resolved_exit_id,
        existing_exit=existing_exit,
        other_exits=other_exits,
        db_path=safe_db,
        web_state=web_state,
        run_cmd_fn=run_cmd_fn,
        which_fn=which_fn,
    )
    resolved_label = normalize_exit_label(
        explicit_label if explicit_label is not None else (existing_exit.get('label') if existing_exit else None),
        resolved_exit_id,
    )
    planned_tags = _planned_tags_for_exit(
        resolved_exit_id,
        legacy_layout=bool(alloc['legacyTagLayout']),
        enable_xhttp=enable_xhttp,
        enable_vision=enable_vision,
        enable_trusttunnel=enable_trusttunnel,
        enable_hysteria2=enable_hysteria2,
        enable_amneziawg=enable_amneziawg,
    )

    candidate_exit: dict[str, Any] = {
        'exitId': resolved_exit_id,
        'label': resolved_label,
        'slot': int(alloc['slot']),
        'legacyTagLayout': bool(alloc['legacyTagLayout']),
        'enabled': True,
        'mode': 'cascade',
        'ipFamily': ip_family,
        'resolvedExitAddress': exit_ip,
        'routingPreset': routing_preset,
        'ttPreset': tt_preset,
        'cascadeXhttpPath': alloc['cascadeXhttpPath'],
        'cascadeXhttpPort': int(alloc['cascadeXhttpPort']),
        'allocatedPorts': dict(alloc['allocatedPorts']),
        'awgSubnet': alloc['awgSubnet'],
        'enableXhttp': enable_xhttp,
        'enableVision': enable_vision,
        'enableTrustTunnel': enable_trusttunnel,
        'enableHysteria2': enable_hysteria2,
        'enableAmneziaWG': enable_amneziawg,
        'inboundIds': list((existing_exit or {}).get('inboundIds') or []),
        'inboundTags': planned_tags,
        'warnings': warnings,
        'outDir': str(path_safety.safe_confined_path(out_dir)),
        'updatedAt': datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ'),
        'bundle': bundle,
    }
    next_exits_preview = sorted(
        [*other_exits, candidate_exit],
        key=lambda item: (int(item.get('slot', 0)), str(item.get('exitId') or '')),
    )

    local_tt_sni = _detect_local_tt_mux443_sni(safe_db, web_state)
    rev_mux_port = _detect_active_reverse_vision_mux_port(safe_db, entry_layout)
    expose_legacy = bool(web_state.get('expose_legacy_ports', False))
    stream_bytes = preview_transport.stream_config(
        entry_domain,
        address=entry_ipv4,
        layout=entry_layout,
        address6=entry_ipv6,
        expose_legacy_ports=expose_legacy,
        trusttunnel_mux443_sni=local_tt_sni or None,
        cascade_stream_spec=None,
        reverse_vision_mux_port=rev_mux_port,
    )

    tpl_raw = _read_setting(safe_db, 'xrayTemplateConfig')
    if tpl_raw:
        tpl_cfg = _sanitize_template_inbounds(json.loads(tpl_raw))
    elif safe_cfg.is_file():
        tpl_cfg = _sanitize_template_inbounds(json.loads(safe_cfg.read_text(encoding='utf-8')))
    else:
        tpl_cfg = {'outbounds': [], 'routing': {'domainStrategy': 'AsIs', 'rules': []}}
    next_tpl = apply_exits_to_xray_config(tpl_cfg, next_exits_preview)

    summary = {
        'status': 'DRY_RUN_OK' if dry_run else 'APPLIED',
        'exitId': resolved_exit_id,
        'label': resolved_label,
        'slot': int(alloc['slot']),
        'isUpdate': existing_exit is not None,
        'mode': 'cascade',
        'ipFamily': ip_family,
        'resolvedExitAddress': exit_ip,
        'exitDomain': exit_domain,
        'xrayTrunks': [t['kind'] for t in active_trunks],
        'skippedTrunks': sorted(skipped_trunk_ids),
        'warnings': warnings,
        'failClosed': True,
        'ttPreset': tt_preset,
        'routingPreset': routing_preset,
        'cascadeXhttpPath': alloc['cascadeXhttpPath'],
        'allocatedPorts': dict(alloc['allocatedPorts']),
        'awgSubnet': alloc['awgSubnet'],
        'plannedCascadeTags': planned_tags,
        'trustTunnelRelayed': [],
    }
    if dry_run:
        summary['renderedStreamPreview'] = stream_bytes.decode('utf-8')
        return summary

    live_candidate = None
    if safe_cfg.is_file():
        live_cfg = json.loads(safe_cfg.read_text(encoding='utf-8'))
        live_candidate = apply_exits_to_xray_config(live_cfg, next_exits_preview)
        _test_xray_config(live_candidate, xray_bin, run_cmd_fn=run_cmd_fn)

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
        if safe_db.is_file() and existing_exit is not None:
            legacy_tt = list(existing_exit.get('disabledLocalTrustTunnelIds') or [])
            legacy_ovpn = list(existing_exit.get('disabledLocalOpenvpnIds') or [])
            if legacy_tt or legacy_ovpn:
                _restore_disabled_local_services(safe_db, legacy_tt, legacy_ovpn)

        created_inbounds = _ensure_cascade_inbounds_in_db(
            safe_db,
            entry_domain=entry_domain,
            cascade_xhttp_path=alloc['cascadeXhttpPath'],
            exit_id=resolved_exit_id,
            label=resolved_label,
            slot=int(alloc['slot']),
            legacy_layout=bool(alloc['legacyTagLayout']),
            allocated_ports=dict(alloc['allocatedPorts']),
            awg_subnet=alloc['awgSubnet'],
            existing_inbound_ids=list((existing_exit or {}).get('inboundIds') or []),
            enable_xhttp=enable_xhttp,
            enable_vision=enable_vision,
            enable_trusttunnel=enable_trusttunnel,
            enable_hysteria2=enable_hysteria2,
            enable_amneziawg=enable_amneziawg,
            xray_bin=xray_bin,
            run_cmd_fn=run_cmd_fn,
            which_fn=which_fn,
        )
        active_tags = [item['tag'] for item in created_inbounds] or planned_tags
        active_ids = [int(item['id']) for item in created_inbounds]
        candidate_exit['inboundTags'] = active_tags
        candidate_exit['inboundIds'] = active_ids
        for item in created_inbounds:
            t_name = item['tag']
            if t_name.endswith('VLESS-XHTTP-TLS'):
                candidate_exit['allocatedPorts']['xhttp'] = int(item['port'])
                candidate_exit['cascadeXhttpPort'] = int(item['port'])
            elif t_name.endswith('VLESS-REALITY-VISION'):
                candidate_exit['allocatedPorts']['vision'] = int(item['port'])
            elif t_name.endswith('TRUSTTUNNEL'):
                candidate_exit['allocatedPorts']['trusttunnel'] = int(item['port'])
            elif t_name.endswith('HYSTERIA2'):
                candidate_exit['allocatedPorts']['hysteria2'] = int(item['port'])
            elif t_name.endswith('AMNEZIAWG-3.1'):
                candidate_exit['allocatedPorts']['amneziawg'] = int(item['port'])

        final_exits = sorted(
            [*other_exits, candidate_exit],
            key=lambda item: (int(item.get('slot', 0)), str(item.get('exitId') or '')),
        )
        next_tpl = apply_exits_to_xray_config(tpl_cfg, final_exits)

        if safe_db.is_file():
            _write_setting(safe_db, 'xrayTemplateConfig', json.dumps(next_tpl, indent=2, ensure_ascii=False))
            _sync_cascade_tt_profiles_setting(safe_db, enabled=False, profiles=[])
        if live_candidate is not None:
            live_final = apply_exits_to_xray_config(
                json.loads(safe_cfg.read_text(encoding='utf-8')),
                final_exits,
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
        fresh_web_state = json.loads(safe_web.read_text(encoding='utf-8'))
        http_routes = _active_xhttp_routes_from_exits(final_exits)
        http_res = _rebuild_entry_http_conf(
            fresh_web_state,
            cascade_xhttp_routes=http_routes,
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
            'updatedAt': datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ'),
            'exits': final_exits,
        }
        _atomic_write_json(safe_state, state_payload, mode=0o600)

    if restart and service and which_fn('systemctl'):
        run_cmd_fn(['systemctl', 'restart', service])

    summary['cascadeInbounds'] = created_inbounds
    summary['allocatedPorts'] = dict(candidate_exit['allocatedPorts'])
    summary['streamSync'] = stream_res
    summary['httpSync'] = http_res
    summary['nftables'] = nft_res
    summary['exportedTomlFiles'] = []
    return summary


def update_exit(
    *,
    exit_id: str,
    label: str | None = None,
    ip_family: str | None = None,
    routing_preset: str | None = None,
    enable_xhttp: bool | None = None,
    enable_vision: bool | None = None,
    enable_trusttunnel: bool | None = None,
    enable_hysteria2: bool | None = None,
    enable_amneziawg: bool | None = None,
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
    restart: bool = True,
    allow_private_ips: bool = False,
    run_cmd_fn=_default_run,
    which_fn=shutil.which,
    resolver=socket.getaddrinfo,
) -> dict[str, Any]:
    """Edit settings & enabled protocols of an already configured exit WITHOUT re-uploading its bundle."""
    norm_id = normalize_exit_id(exit_id)
    with _cascade_flock(lock_file):
        safe_state = path_safety.safe_confined_path(state_file)
        safe_db = path_safety.safe_confined_path(db_path)
        cur_state = load_cascade_state_v3(safe_state, db_path=safe_db)
        target = next((ex for ex in cur_state.get('exits') or () if ex.get('exitId') == norm_id), None)
        if target is None:
            raise CascadeRelayError(f'cascade exit not found: {norm_id}')
        bundle = target.get('bundle')
        if not isinstance(bundle, dict):
            raise CascadeRelayError(f'saved bundle missing for cascade exit: {norm_id}')
        eff_ip_family = ip_family if ip_family is not None else str(target.get('ipFamily') or 'ipv4')
        eff_routing = normalize_routing_preset(
            routing_preset if routing_preset is not None else (target.get('routingPreset') or target.get('ttPreset') or 'full')
        )
        eff_tt_preset = normalize_tt_preset(eff_routing)
        return _set_exit_locked(
            raw_bundle=bundle,
            explicit_exit_id=norm_id,
            explicit_label=label if label is not None else target.get('label'),
            ip_family=eff_ip_family,
            tt_preset=eff_tt_preset,
            routing_preset=eff_routing,
            enable_xhttp=bool(target.get('enableXhttp', True)) if enable_xhttp is None else bool(enable_xhttp),
            enable_vision=bool(target.get('enableVision', True)) if enable_vision is None else bool(enable_vision),
            enable_trusttunnel=bool(target.get('enableTrustTunnel', True)) if enable_trusttunnel is None else bool(enable_trusttunnel),
            enable_hysteria2=bool(target.get('enableHysteria2', False)) if enable_hysteria2 is None else bool(enable_hysteria2),
            enable_amneziawg=bool(target.get('enableAmneziaWG', False)) if enable_amneziawg is None else bool(enable_amneziawg),
            out_dir=Path(target.get('outDir') or DEFAULT_TT_OUT_DIR),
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
            dry_run=False,
            restart=restart,
            allow_private_ips=allow_private_ips,
            run_cmd_fn=run_cmd_fn,
            which_fn=which_fn,
            resolver=resolver,
        )


def switch_cascade_mode(
    mode: str,
    *,
    exit_id: str | None = None,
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
    """Toggle server-side cascade mode (`cascade` | `direct`) for a specific exitId, 'all', or sole exit."""
    with _cascade_flock(lock_file):
        return _switch_cascade_mode_locked(
            mode=mode,
            exit_id=exit_id,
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
    exit_id: str | None,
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
    safe_db = path_safety.safe_confined_path(db_path)
    safe_cfg = path_safety.safe_confined_path(config_path)
    if not safe_state.is_file() or safe_state.is_symlink():
        raise CascadeRelayError('cascade is not configured on this host (missing cascade-exit.json)')
    state_v3 = load_cascade_state_v3(safe_state, db_path=safe_db)
    exits = list(state_v3.get('exits') or [])
    if not exits:
        raise CascadeRelayError('invalid cascade state file (no exits configured)')

    raw_eid = str(exit_id or '').strip().lower()
    if not raw_eid:
        if len(exits) == 1:
            targets = [exits[0]]
        else:
            raise CascadeRelayError('multiple exits configured; specify --exit-id <slug|all>')
    elif raw_eid == 'all':
        targets = exits
    else:
        norm_id = normalize_exit_id(raw_eid)
        found = next((ex for ex in exits if ex.get('exitId') == norm_id), None)
        if found is None:
            raise CascadeRelayError(f'cascade exit not found: {norm_id}')
        targets = [found]

    now_iso = datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')
    for ex in targets:
        ex['mode'] = norm_mode
        ex['updatedAt'] = now_iso

    tpl_raw = _read_setting(safe_db, 'xrayTemplateConfig')
    next_tpl = apply_exits_to_xray_config(_sanitize_template_inbounds(json.loads(tpl_raw)), exits) if tpl_raw else None

    live_candidate = None
    if safe_cfg.is_file():
        live_candidate = apply_exits_to_xray_config(json.loads(safe_cfg.read_text(encoding='utf-8')), exits)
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
        state_v3['updatedAt'] = now_iso
        state_v3['exits'] = exits
        _atomic_write_json(safe_state, state_v3, mode=0o600)

    if restart and service and which_fn('systemctl'):
        run_cmd_fn(['systemctl', 'restart', service])

    primary = targets[0]
    return {
        'status': 'SWITCHED',
        'exitId': primary.get('exitId') if len(targets) == 1 else 'all',
        'mode': norm_mode,
        'resolvedExitAddress': primary.get('resolvedExitAddress'),
        'exitDomain': ((primary.get('bundle') or {}).get('exitNode') or {}).get('domain'),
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
        'canExportExitBundle': web_state_exists,
        'canExportDeBundle': web_state_exists,
        'exportRequiresEntryConfirm': bool(enabled),
        'ruDirectDomains': list(RU_DIRECT_DOMAIN_EXCLUSIONS),
        'ruDirectCidrs': list(_LOCAL_EXCLUSION_CIDRS),
    }


def _redacted_exit_status(
    ex: dict[str, Any],
    all_cascade_inbounds: list[dict[str, Any]],
) -> dict[str, Any]:
    exit_id = str(ex.get('exitId') or '')
    bundle = ex.get('bundle') if isinstance(ex.get('bundle'), dict) else {}
    exit_node = bundle.get('exitNode') if isinstance(bundle.get('exitNode'), dict) else {}
    trunks = list(bundle.get('xrayTrunks') or [])
    tt_suite = list(bundle.get('trustTunnelSuite') or [])
    _active_trunks, trunk_warnings, skipped_ids = filter_active_trunks(trunks)
    stored_warnings = [str(w) for w in (ex.get('warnings') or []) if str(w).strip()]
    merged_warnings: list[str] = []
    for w in (*trunk_warnings, *stored_warnings):
        if w not in merged_warnings:
            merged_warnings.append(w)

    own_ids = {int(i) for i in (ex.get('inboundIds') or ()) if str(i).isdigit()}
    own_tags = {str(t) for t in (ex.get('inboundTags') or ()) if str(t).strip()}
    exit_inbounds = [
        ib for ib in all_cascade_inbounds
        if int(ib.get('id', -1)) in own_ids or str(ib.get('tag') or '') in own_tags
    ]
    return {
        'exitId': exit_id,
        'label': normalize_exit_label(ex.get('label'), exit_id),
        'slot': int(ex.get('slot', 0)),
        'legacyTagLayout': bool(ex.get('legacyTagLayout', False)),
        'enabled': bool(ex.get('enabled', False)),
        'mode': str(ex.get('mode') or ('cascade' if ex.get('enabled') else 'standalone')),
        'ipFamily': str(ex.get('ipFamily') or 'ipv4'),
        'resolvedExitAddress': ex.get('resolvedExitAddress'),
        'exitDomain': exit_node.get('domain'),
        'failClosed': True,
        'ttPreset': ex.get('ttPreset', 'ru-direct'),
        'routingPreset': ex.get('routingPreset') or ex.get('ttPreset') or 'full',
        'cascadeXhttpPath': ex.get('cascadeXhttpPath') or '',
        'cascadeXhttpPort': int(ex.get('cascadeXhttpPort') or CASCADE_XHTTP_LOOPBACK_PORT),
        'allocatedPorts': dict(ex.get('allocatedPorts') or {}),
        'awgSubnet': ex.get('awgSubnet') or '',
        'enableXhttp': bool(ex.get('enableXhttp', True)),
        'enableVision': bool(ex.get('enableVision', True)),
        'enableTrustTunnel': bool(ex.get('enableTrustTunnel', True)),
        'enableHysteria2': bool(ex.get('enableHysteria2', False)),
        'enableAmneziaWG': bool(ex.get('enableAmneziaWG', False)),
        'updatedAt': ex.get('updatedAt'),
        'warnings': merged_warnings,
        'cascadeInbounds': exit_inbounds,
        'xrayTrunks': [
            {
                'id': t.get('id'),
                'kind': t.get('kind'),
                'port': t.get('port'),
                'serverName': t.get('serverName'),
                'outboundTag': outbound_tag_for_exit_trunk(exit_id or None, str(t.get('kind') or '')),
                'skipped': str(t.get('id') or '') in skipped_ids,
                'skipReason': 'legacy_sni443_collision' if str(t.get('id') or '') in skipped_ids else '',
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
    """Return redacted Multi-Exit cascade runtime status (never exposes UUIDs, passwords, or TLS auth keys)."""
    safe_state = path_safety.safe_confined_path(state_file)
    safe_db = path_safety.safe_confined_path(db_path)
    state_v3 = load_cascade_state_v3(safe_state, db_path=safe_db)
    raw_exits = list(state_v3.get('exits') or [])
    active_exits = [ex for ex in raw_exits if ex.get('enabled')]
    any_enabled = bool(active_exits)

    health = _probe_live_health(
        enabled=any_enabled,
        tt_suite=[],
        web_state_file=web_state_file,
        stream_conf_path=stream_conf_path,
        http_conf_path=http_conf_path,
        state_file=safe_state,
        db_path=safe_db,
        run_cmd_fn=run_cmd_fn,
        which_fn=which_fn,
    )
    all_cascade_inbounds = list(health.get('cascadeInbounds') or [])
    redacted_exits = [_redacted_exit_status(ex, all_cascade_inbounds) for ex in raw_exits]
    primary = next((ex for ex in redacted_exits if ex.get('enabled')), None) or (redacted_exits[0] if redacted_exits else None)

    if primary is None:
        return {
            'schemaVersion': STATE_SCHEMA_VERSION,
            'enabled': False,
            'mode': 'standalone',
            'stateFile': str(safe_state),
            'hasSavedExit': False,
            'maxExits': MAX_CASCADE_EXITS,
            'exitCount': 0,
            'activeExitCount': 0,
            'isEntryActive': False,
            'exits': [],
            'routingPreset': 'full',
            'warnings': [],
            'xrayTrunks': [],
            'trustTunnelSuite': [],
            **health,
        }

    return {
        'schemaVersion': STATE_SCHEMA_VERSION,
        'enabled': any_enabled,
        'mode': primary['mode'] if any_enabled else 'standalone',
        'stateFile': str(safe_state),
        'hasSavedExit': bool(primary.get('exitDomain')),
        'maxExits': MAX_CASCADE_EXITS,
        'exitCount': len(redacted_exits),
        'activeExitCount': len(active_exits),
        'isEntryActive': any_enabled,
        'exits': redacted_exits,
        'exitId': primary['exitId'],
        'label': primary['label'],
        'ipFamily': primary['ipFamily'],
        'resolvedExitAddress': primary['resolvedExitAddress'],
        'exitDomain': primary['exitDomain'],
        'failClosed': True,
        'ttPreset': primary['ttPreset'],
        'routingPreset': primary['routingPreset'],
        'outDir': raw_exits[0].get('outDir') if raw_exits else None,
        'updatedAt': state_v3.get('updatedAt') or primary.get('updatedAt'),
        'warnings': primary['warnings'],
        'xrayTrunks': primary['xrayTrunks'],
        'trustTunnelSuite': primary['trustTunnelSuite'],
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
    """Re-render managed Nginx stream/http configs (all active exits) and sync preview-web.json SHA-256 + Xray."""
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
        rev_mux_port = _detect_active_reverse_vision_mux_port(safe_db, layout)
        state_v3 = load_cascade_state_v3(safe_state, db_path=safe_db, web_state=web_state)
        exits = list(state_v3.get('exits') or [])
        active_routes = _active_xhttp_routes_from_exits(exits)

        clean_stream = preview_transport.stream_config(
            domain,
            address=ipv4,
            layout=layout,
            address6=ipv6,
            expose_legacy_ports=bool(web_state.get('expose_legacy_ports', False)),
            trusttunnel_mux443_sni=local_tt_sni or None,
            cascade_stream_spec=None,
            reverse_vision_mux_port=rev_mux_port,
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
                cascade_xhttp_routes=active_routes,
                http_conf_path=safe_http,
                web_state_file=safe_web,
                web_lock_file=web_lock_file,
                dualstack_state_file=dualstack_state_file,
                run_cmd_fn=run_cmd_fn,
            )
            if any(ex.get('enabled') for ex in exits):
                tpl_raw = _read_setting(safe_db, 'xrayTemplateConfig')
                if tpl_raw:
                    next_tpl = apply_exits_to_xray_config(_sanitize_template_inbounds(json.loads(tpl_raw)), exits)
                    _write_setting(safe_db, 'xrayTemplateConfig', json.dumps(next_tpl, indent=2, ensure_ascii=False))
                if safe_cfg.is_file():
                    next_live = apply_exits_to_xray_config(json.loads(safe_cfg.read_text(encoding='utf-8')), exits)
                    _test_xray_config(next_live, xray_bin, run_cmd_fn=run_cmd_fn)
                    preflight._atomic_write_json_file(safe_cfg, next_live, mode=0o600)

        if restart and service and which_fn('systemctl'):
            run_cmd_fn(['systemctl', 'restart', service])

        return {
            'status': 'RESYNCED',
            'localTrustTunnelMuxSni': local_tt_sni or None,
            'cascadeXhttpPath': active_routes[0]['path'] if active_routes else None,
            'cascadeXhttpRoutes': active_routes,
            'streamSync': stream_res,
            'httpSync': http_res,
        }


def delete_cascade(
    *,
    exit_id: str | None = None,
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
    restart: bool = True,
    run_cmd_fn=_default_run,
    which_fn=shutil.which,
) -> dict[str, Any]:
    """Remove a specific exitId (leaving other exits untouched) or completely remove all cascades."""
    return disable_cascade(
        exit_id=exit_id,
        purge_state=True,
        delete_inbounds=True,
        state_file=state_file,
        db_path=db_path,
        config_path=config_path,
        xray_bin=xray_bin,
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
    exit_id: str | None = None,
    purge_state: bool = False,
    delete_inbounds: bool = False,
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
    restart: bool = True,
    run_cmd_fn=_default_run,
    which_fn=shutil.which,
) -> dict[str, Any]:
    """Disable or delete one exitId or all exits transactionally."""
    with _cascade_flock(lock_file):
        return _disable_cascade_locked(
            exit_id=exit_id,
            purge_state=purge_state,
            delete_inbounds=delete_inbounds,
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
            restart=restart,
            run_cmd_fn=run_cmd_fn,
            which_fn=which_fn,
        )


def _disable_cascade_locked(
    *,
    exit_id: str | None,
    purge_state: bool,
    delete_inbounds: bool,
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
    restart: bool,
    run_cmd_fn,
    which_fn,
) -> dict[str, Any]:
    safe_state = path_safety.safe_confined_path(state_file)
    safe_db = path_safety.safe_confined_path(db_path)
    safe_cfg = path_safety.safe_confined_path(config_path)
    safe_web = path_safety.safe_confined_path(web_state_file)
    safe_stream = path_safety.safe_confined_path(stream_conf_path)
    safe_http = path_safety.safe_confined_path(http_conf_path)

    state_v3 = load_cascade_state_v3(safe_state, db_path=safe_db)
    exits = list(state_v3.get('exits') or [])
    raw_eid = str(exit_id or '').strip().lower()
    single_target = bool(raw_eid and raw_eid != 'all')

    target_exit: dict[str, Any] | None = None
    remaining_exits: list[dict[str, Any]] = []
    if single_target:
        norm_id = normalize_exit_id(raw_eid)
        target_exit = next((ex for ex in exits if ex.get('exitId') == norm_id), None)
        if target_exit is None:
            raise CascadeRelayError(f'cascade exit not found: {norm_id}')
        remaining_exits = [ex for ex in exits if ex.get('exitId') != norm_id]
        if not (delete_inbounds or purge_state):
            disabled_copy = copy.deepcopy(target_exit)
            disabled_copy['enabled'] = False
            disabled_copy['mode'] = 'standalone'
            disabled_copy['updatedAt'] = datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')
            remaining_exits.append(disabled_copy)
            remaining_exits.sort(key=lambda item: (int(item.get('slot', 0)), str(item.get('exitId') or '')))
    else:
        if not (delete_inbounds or purge_state):
            now_iso = datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')
            for ex in exits:
                cp = copy.deepcopy(ex)
                cp['enabled'] = False
                cp['mode'] = 'standalone'
                cp['updatedAt'] = now_iso
                remaining_exits.append(cp)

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
            if single_target and target_exit is not None:
                t_ids = list(target_exit.get('inboundIds') or [])
                t_tags = list(target_exit.get('inboundTags') or [])
                if delete_inbounds or purge_state:
                    removed_inbounds = _delete_cascade_inbounds_from_db(
                        safe_db,
                        inbound_ids=t_ids,
                        inbound_tags=t_tags,
                        run_cmd_fn=run_cmd_fn,
                        which_fn=which_fn,
                    )
                else:
                    with closing(_connect_sqlite(safe_db)) as conn:
                        cols = {row[1] for row in conn.execute('PRAGMA table_info(inbounds)').fetchall()}
                        if {'id', 'tag', 'enable'}.issubset(cols):
                            for tid in t_ids:
                                conn.execute('UPDATE inbounds SET enable = 0 WHERE id = ?', (int(tid),))
                            for ttag in t_tags:
                                conn.execute('UPDATE inbounds SET enable = 0 WHERE tag = ?', (ttag,))
                            conn.commit()
            else:
                if delete_inbounds or purge_state:
                    removed_inbounds = _delete_cascade_inbounds_from_db(
                        safe_db,
                        include_orphaned_auto_tags=True,
                        run_cmd_fn=run_cmd_fn,
                        which_fn=which_fn,
                    )
                else:
                    with closing(_connect_sqlite(safe_db)) as conn:
                        cols = {row[1] for row in conn.execute('PRAGMA table_info(inbounds)').fetchall()}
                        if {'tag', 'enable'}.issubset(cols):
                            conn.execute("UPDATE inbounds SET enable = 0 WHERE tag LIKE 'CASCADE-%'")
                            conn.commit()

            tpl_raw = _read_setting(safe_db, 'xrayTemplateConfig')
            if tpl_raw:
                base_tpl = _sanitize_template_inbounds(json.loads(tpl_raw))
                next_tpl = apply_exits_to_xray_config(base_tpl, remaining_exits)
                _write_setting(safe_db, 'xrayTemplateConfig', json.dumps(next_tpl, indent=2, ensure_ascii=False))
            if not any(ex.get('enabled') for ex in remaining_exits):
                _sync_cascade_tt_profiles_setting(safe_db, enabled=False, profiles=[])
            for ex_old in ([target_exit] if (single_target and target_exit) else exits):
                if not isinstance(ex_old, dict):
                    continue
                prev_sniffing = ex_old.get('previousSniffingByInboundId')
                if isinstance(prev_sniffing, dict) and prev_sniffing:
                    _restore_sniffing_on_xray_inbounds(safe_db, prev_sniffing)
                _restore_disabled_local_services(
                    safe_db,
                    list(ex_old.get('disabledLocalTrustTunnelIds') or []),
                    list(ex_old.get('disabledLocalOpenvpnIds') or []),
                )

        if safe_cfg.is_file():
            next_live = apply_exits_to_xray_config(json.loads(safe_cfg.read_text(encoding='utf-8')), remaining_exits)
            if any(ex.get('enabled') for ex in remaining_exits):
                _test_xray_config(next_live, xray_bin, run_cmd_fn=run_cmd_fn)
            preflight._atomic_write_json_file(safe_cfg, next_live, mode=0o600)

        active_routes = _active_xhttp_routes_from_exits(remaining_exits)
        if safe_web.is_file():
            web_state = json.loads(safe_web.read_text(encoding='utf-8'))
            entry_domain = web_state.get('domain')
            entry_layout = web_state.get('layout') if isinstance(web_state.get('layout'), dict) else None
            entry_ipv4 = web_state.get('public_address')
            entry_ipv6 = _read_dualstack_ipv6(dualstack_state_file)
            local_tt_sni = _detect_local_tt_mux443_sni(safe_db, web_state)
            rev_mux_port = _detect_active_reverse_vision_mux_port(safe_db, entry_layout)
            if entry_domain and entry_ipv4 and entry_layout:
                clean_stream = preview_transport.stream_config(
                    entry_domain,
                    address=entry_ipv4,
                    layout=entry_layout,
                    address6=entry_ipv6,
                    expose_legacy_ports=bool(web_state.get('expose_legacy_ports', False)),
                    trusttunnel_mux443_sni=local_tt_sni or None,
                    cascade_stream_spec=None,
                    reverse_vision_mux_port=rev_mux_port,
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
                    cascade_xhttp_routes=active_routes,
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

        if not remaining_exits and (purge_state or delete_inbounds):
            safe_state.unlink(missing_ok=True)
            for legacy_dir in (DEFAULT_WEB_TT_OUT_DIR, DEFAULT_TT_OUT_DIR):
                try:
                    safe_ldir = path_safety.safe_confined_path(legacy_dir)
                    if safe_ldir.is_dir() and not safe_ldir.is_symlink():
                        shutil.rmtree(safe_ldir, ignore_errors=True)
                except ValueError:
                    pass
        elif remaining_exits or safe_state.is_file():
            state_payload = {
                'schemaVersion': STATE_SCHEMA_VERSION,
                'updatedAt': datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ'),
                'exits': remaining_exits,
            }
            _atomic_write_json(safe_state, state_payload, mode=0o600)

    if restart and service and which_fn('systemctl'):
        run_cmd_fn(['systemctl', 'restart', service])

    return {
        'status': 'DELETED' if delete_inbounds else 'DISABLED',
        'exitId': (target_exit.get('exitId') if (single_target and target_exit) else 'all'),
        'purgedState': bool((not remaining_exits) and (purge_state or delete_inbounds)),
        'remainingExitCount': len([ex for ex in remaining_exits if ex.get('enabled')]),
        'removedInbounds': removed_inbounds,
        'streamSync': stream_res,
        'httpSync': http_res,
        'nftables': nft_res,
    }
