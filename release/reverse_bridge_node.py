#!/usr/bin/env python3
"""Lightweight --role reverse-bridge installer and H05 Xray-core verifier (ADR-030)."""
from __future__ import annotations

import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
from typing import Any
import urllib.request
import zipfile

try:
    import host_platform
    import path_safety
    import recovery_journal
    import release_contract as contract
except ImportError:  # pragma: no cover
    from release import host_platform
    from release import path_safety
    from release import recovery_journal
    from release import release_contract as contract


BRIDGE_BUNDLE_SCHEMA = 'reverse-bridge-bundle-v1'
BRIDGE_STATE_SCHEMA = 'reverse-bridge-state-v1'
MAX_BUNDLE_STDIN_BYTES = 256 * 1024

PINNED_XRAY_VERSION = '26.11.9'
PINNED_XRAY_URLS: dict[str, str] = {
    'amd64': 'https://github.com/XTLS/Xray-core/releases/download/v26.11.9/Xray-linux-64.zip',
    'arm64': 'https://github.com/XTLS/Xray-core/releases/download/v26.11.9/Xray-linux-arm64-v8a.zip',
}
PINNED_XRAY_ARCHIVE_SHA256: dict[str, str] = {
    'amd64': 'b651f7e1d9966ee2c1b1ee1bf8b52c72771824d3065dce96bbc8bcc19ed95f82',
    'arm64': '64ed6858982a7f5eb85d88b811089063bd4f17561f4c8f44e0f1dc8e6f6430be',
}
PINNED_XRAY_BINARY_SHA256: dict[str, str] = {
    'amd64': 'e87bce586acdb9136aa5b1f1d9c8db9f1ea1d145b6d86368c7f6f662f9f6a66d',
}

DEFAULT_OPT_DIR = Path('/opt/3xui-work-sun')
DEFAULT_BRIDGE_BIN_DIR = DEFAULT_OPT_DIR / 'reverse-bridge' / 'bin'
DEFAULT_ETC_DIR = Path('/etc/3xui-work-sun')
DEFAULT_BRIDGE_CONFIG_PATH = DEFAULT_ETC_DIR / 'reverse-bridge.json'
DEFAULT_STATE_FILE = Path('/var/lib/3xui-work-sun/reverse-bridge-state.json')
DEFAULT_UNIT_NAME = '3xui-work-sun-reverse-bridge.service'
DEFAULT_UNIT_DST = Path('/etc/systemd/system') / DEFAULT_UNIT_NAME

_SLUG_RE = re.compile(r'^[a-z0-9][a-z0-9-]{1,30}$')
_UUID_RE = re.compile(r'^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$')
_LOOPBACK_V4_NET = str(ipaddress.IPv4Network((int.from_bytes((127, 0, 0, 0), 'big'), 8)))
_LINKLOCAL_V4_NET = str(ipaddress.IPv4Network((int.from_bytes((169, 254, 0, 0), 'big'), 16)))


class ReverseBridgeError(RuntimeError):
    """Raised when reverse-bridge bundle validation, H05 verification, or deployment fails."""


def _default_run(argv: list[str], *, timeout: int = 30) -> subprocess.CompletedProcess:
    return subprocess.run(
        list(argv),
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )


def _atomic_write_bytes(path: Path, data: bytes, mode: int) -> None:
    if path.is_symlink():
        raise ReverseBridgeError(f'refusing symlink target: {path}')
    path.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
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


def render_bridge_systemd_unit(
    *,
    xray_bin: Path = DEFAULT_BRIDGE_BIN_DIR / 'xray',
    config_path: Path = DEFAULT_BRIDGE_CONFIG_PATH,
) -> str:
    asset_dir = xray_bin.parent.as_posix()
    return (
        '[Unit]\n'
        'Description=3xui-work-sun Reverse Tunnel Bridge (Xray-core v26.11.9)\n'
        'After=network-online.target\n'
        'Wants=network-online.target\n'
        '\n'
        '[Service]\n'
        'Type=simple\n'
        f'Environment=XRAY_LOCATION_ASSET={asset_dir}\n'
        f'ExecStart={xray_bin.as_posix()} run -c {config_path.as_posix()}\n'
        'Restart=always\n'
        'RestartSec=3s\n'
        'UMask=0077\n'
        'NoNewPrivileges=true\n'
        'CapabilityBoundingSet=\n'
        'ProtectSystem=strict\n'
        'ProtectHome=true\n'
        'PrivateTmp=true\n'
        'PrivateDevices=true\n'
        'RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6\n'
        '\n'
        '[Install]\n'
        'WantedBy=multi-user.target\n'
    )


def _parse_host_port(value: str) -> tuple[str, int]:
    raw = str(value or '').strip()
    if not raw:
        raise ReverseBridgeError('empty host:port')
    if raw.startswith('['):
        if ']:' not in raw:
            raise ReverseBridgeError(f'invalid IPv6 host:port: {value!r}')
        host_s, port_s = raw[1:].split(']:', 1)
    else:
        if ':' not in raw:
            raise ReverseBridgeError(f'missing port in host:port: {value!r}')
        host_s, port_s = raw.rsplit(':', 1)
    if not port_s.isdigit():
        raise ReverseBridgeError(f'invalid port in {value!r}')
    port = int(port_s)
    if not 1 <= port <= 65535:
        raise ReverseBridgeError(f'port out of range in {value!r}')
    return host_s, port


def validate_bridge_bundle(bundle: dict[str, Any], *, allow_insecure_loopback: bool = False) -> dict[str, Any]:
    """Fail-closed validation of `reverse-bridge-bundle-v1` including Zero-Trust freedom.finalRules."""
    if not isinstance(bundle, dict):
        raise ReverseBridgeError('bridge bundle must be a JSON object')
    if bundle.get('schemaVersion') != BRIDGE_BUNDLE_SCHEMA:
        raise ReverseBridgeError(
            f'unsupported bridge bundle schemaVersion: {bundle.get("schemaVersion")!r} (expected {BRIDGE_BUNDLE_SCHEMA!r})'
        )
    tid = str(bundle.get('tunnelId') or '').strip()
    if not _SLUG_RE.fullmatch(tid) or tid.endswith('-') or '--' in tid:
        raise ReverseBridgeError(f'invalid tunnelId in bridge bundle: {tid!r}')
    kind = str(bundle.get('kind') or '').strip().lower()
    if kind not in ('exit', 'publish'):
        raise ReverseBridgeError(f'invalid bridge bundle kind: {kind!r}')

    xcfg = bundle.get('xrayConfig')
    if not isinstance(xcfg, dict):
        raise ReverseBridgeError('bridge bundle missing xrayConfig object')
    outbounds = xcfg.get('outbounds')
    if not isinstance(outbounds, list) or not outbounds:
        raise ReverseBridgeError('bridge xrayConfig.outbounds must be a non-empty list')

    vless_reverse_count = 0
    freedom_count = 0
    for ob in outbounds:
        if not isinstance(ob, dict):
            raise ReverseBridgeError('outbound entry must be an object')
        proto = str(ob.get('protocol') or '').strip().lower()
        tag = str(ob.get('tag') or '').strip()
        st = ob.get('settings') if isinstance(ob.get('settings'), dict) else {}
        if proto == 'vless':
            rev = st.get('reverse')
            if not isinstance(rev, dict) or not str(rev.get('tag') or '').strip():
                raise ReverseBridgeError(f'VLESS bridge outbound {tag!r} missing settings.reverse.tag')
            uid = str(st.get('id') or '').strip()
            if not _UUID_RE.fullmatch(uid):
                raise ReverseBridgeError(f'VLESS bridge outbound {tag!r} has invalid UUID')
            stream = ob.get('streamSettings') if isinstance(ob.get('streamSettings'), dict) else {}
            sec = str(stream.get('security') or '').strip().lower()
            if sec not in ('tls', 'reality') and not allow_insecure_loopback:
                raise ReverseBridgeError(f'VLESS bridge outbound {tag!r} must use tls or reality transport security')
            vless_reverse_count += 1
        elif proto == 'freedom':
            freedom_count += 1
            frules = st.get('finalRules')
            if not isinstance(frules, list) or not frules:
                raise ReverseBridgeError(f'freedom outbound {tag!r} must define non-empty finalRules')
            if kind == 'publish':
                redir = str(st.get('redirect') or '').strip()
                r_host, r_port = _parse_host_port(redir)
                ip_obj = ipaddress.ip_address(r_host)
                expected_cidr = f'{ip_obj}/32' if ip_obj.version == 4 else f'{ip_obj}/128'
                if len(frules) != 1 or not isinstance(frules[0], dict):
                    raise ReverseBridgeError(f'publish freedom outbound {tag!r} must contain exactly 1 whitelist finalRule')
                rule0 = frules[0]
                if rule0.get('action') != 'allow':
                    raise ReverseBridgeError(f'publish freedom outbound {tag!r} finalRule must be action="allow"')
                if str(rule0.get('network') or '') not in ('tcp', 'udp', 'tcp,udp'):
                    raise ReverseBridgeError(f'publish freedom outbound {tag!r} has invalid finalRule network')
                if str(rule0.get('port') or '') != str(r_port):
                    raise ReverseBridgeError(f'publish freedom outbound {tag!r} finalRule port must match redirect port')
                if rule0.get('ip') != [expected_cidr]:
                    raise ReverseBridgeError(f'publish freedom outbound {tag!r} finalRule ip must lock to {[expected_cidr]}')
            else:
                first_rule = frules[0] if isinstance(frules[0], dict) else {}
                blocked_ips = set(first_rule.get('ip') or ())
                if first_rule.get('action') != 'block' or not {_LOOPBACK_V4_NET, _LINKLOCAL_V4_NET}.issubset(blocked_ips):
                    raise ReverseBridgeError(
                        f'exit freedom outbound {tag!r} must block loopback and link-local metadata before any allow rule'
                    )

    if vless_reverse_count < 1 or freedom_count < 1:
        raise ReverseBridgeError('bridge xrayConfig requires at least one VLESS reverse outbound and one freedom outbound')
    return bundle


def verify_h05_manifest(
    repo_root: Path,
    *,
    manifest_path: Path | None = None,
    sig_path: Path | None = None,
    pubkey_path: Path | None = None,
) -> dict[str, Any]:
    """Verify Ed25519 signature of release-manifest.json and assert pinned Xray-core v26.11.9."""
    mpath = Path(manifest_path) if manifest_path is not None else (repo_root / 'release-manifest.json')
    spath = Path(sig_path) if sig_path is not None else Path(str(mpath) + '.sig')
    ppath = Path(pubkey_path) if pubkey_path is not None else (repo_root / contract.DEFAULT_SIGNING_PUBKEY_REL)
    if mpath.is_symlink() or not mpath.is_file():
        raise ReverseBridgeError(f'missing H05 release manifest: {mpath}')
    if spath.is_symlink() or not spath.is_file():
        raise ReverseBridgeError(f'missing H05 manifest signature: {spath}')
    raw_manifest = mpath.read_bytes()
    contract.verify_ed25519_signature(raw_manifest, spath.read_bytes(), ppath)
    parsed = json.loads(raw_manifest.decode('utf-8'))
    xray_ver = str(((parsed.get('components') or {}).get('xray') or {}).get('version') or '')
    if xray_ver != PINNED_XRAY_VERSION:
        raise ReverseBridgeError(f'unexpected Xray version in signed manifest: {xray_ver!r} (expected {PINNED_XRAY_VERSION!r})')
    return parsed


def _download_archive(url: str, max_bytes: int = 64 * 1024 * 1024) -> bytes:
    req = urllib.request.Request(url, headers={'User-Agent': '3xui-work-sun-reverse-bridge/1.16.0'})
    with urllib.request.urlopen(req, timeout=45) as resp:  # noqa: S310
        data = resp.read(max_bytes + 1)
    if len(data) > max_bytes:
        raise ReverseBridgeError(f'downloaded Xray archive exceeds {max_bytes} bytes')
    return data


def stage_verified_xray_binary(
    dest_bin_dir: Path = DEFAULT_BRIDGE_BIN_DIR,
    *,
    arch: str | None = None,
    xray_archive: Path | None = None,
    existing_xray_bin: Path | None = None,
    download_fn=_download_archive,
) -> dict[str, str]:
    """Verify SHA-256 + ELF64 (H05) for linux/amd64 or linux/arm64 and stage xray + geodata."""
    norm_arch = host_platform.normalize_arch(arch)
    if norm_arch not in PINNED_XRAY_ARCHIVE_SHA256:
        raise ReverseBridgeError(f'unsupported architecture for reverse-bridge: {norm_arch!r}')

    safe_dir = path_safety.safe_confined_path(dest_bin_dir, allowed_roots=(os.fspath(dest_bin_dir.parent), *path_safety.default_allowed_roots()))
    if safe_dir.is_symlink():
        raise ReverseBridgeError(f'refusing symlink destination dir: {safe_dir}')
    safe_dir.mkdir(mode=0o755, parents=True, exist_ok=True)
    xray_dst = safe_dir / 'xray'

    # Reuse already verified host binary when exact SHA-256 & ELF64 match.
    cand_existing = existing_xray_bin or (DEFAULT_OPT_DIR / 'panel' / 'bin' / host_platform.xray_binary_name(norm_arch))
    if xray_archive is None and cand_existing.is_file() and not cand_existing.is_symlink():
        contract.check_elf64_arch(cand_existing, norm_arch)
        bin_sha = contract.sha256_file(cand_existing)
        expected_bin_sha = PINNED_XRAY_BINARY_SHA256.get(norm_arch)
        if expected_bin_sha is None or bin_sha == expected_bin_sha:
            _atomic_write_bytes(xray_dst, cand_existing.read_bytes(), 0o755)
            for geo_name in ('geoip.dat', 'geosite.dat'):
                g_src = cand_existing.parent / geo_name
                if g_src.is_file() and not g_src.is_symlink():
                    _atomic_write_bytes(safe_dir / geo_name, g_src.read_bytes(), 0o644)
            return {
                'arch': norm_arch,
                'source': str(cand_existing),
                'binaryPath': str(xray_dst),
                'binarySha256': bin_sha,
            }

    if xray_archive is not None:
        if xray_archive.is_symlink() or not xray_archive.is_file():
            raise ReverseBridgeError(f'missing or symlink Xray archive: {xray_archive}')
        zip_bytes = xray_archive.read_bytes()
        src_label = str(xray_archive)
    else:
        url = PINNED_XRAY_URLS[norm_arch]
        zip_bytes = download_fn(url)
        src_label = url

    archive_sha = hashlib.sha256(zip_bytes).hexdigest()
    expected_archive_sha = PINNED_XRAY_ARCHIVE_SHA256[norm_arch]
    if archive_sha != expected_archive_sha:
        raise ReverseBridgeError(
            f'Xray v{PINNED_XRAY_VERSION} ({norm_arch}) archive SHA-256 mismatch: '
            f'got {archive_sha}, expected {expected_archive_sha}'
        )

    with tempfile.TemporaryDirectory(prefix='3xui-rev-bridge-zip-') as tmp_s:
        zpath = Path(tmp_s) / 'xray.zip'
        zpath.write_bytes(zip_bytes)
        with zipfile.ZipFile(zpath, 'r') as zf:
            names = set(zf.namelist())
            if 'xray' not in names:
                raise ReverseBridgeError('verified Xray archive does not contain xray executable')
            for member in ('xray', 'geoip.dat', 'geosite.dat'):
                if member not in names:
                    continue
                info = zf.getinfo(member)
                # Reject symlinks stored inside zip (Unix S_IFLNK = 0o120000)
                if ((info.external_attr >> 16) & 0o170000) == 0o120000:
                    raise ReverseBridgeError(f'refusing symlink member inside archive: {member}')
                raw = zf.read(member)
                target = safe_dir / member
                mode = 0o755 if member == 'xray' else 0o644
                _atomic_write_bytes(target, raw, mode)

    contract.check_elf64_arch(xray_dst, norm_arch)
    bin_sha = contract.sha256_file(xray_dst)
    if norm_arch in PINNED_XRAY_BINARY_SHA256 and bin_sha != PINNED_XRAY_BINARY_SHA256[norm_arch]:
        xray_dst.unlink(missing_ok=True)
        raise ReverseBridgeError(
            f'extracted xray ({norm_arch}) binary SHA-256 mismatch: got {bin_sha}, expected {PINNED_XRAY_BINARY_SHA256[norm_arch]}'
        )
    return {
        'arch': norm_arch,
        'source': src_label,
        'archiveSha256': archive_sha,
        'binaryPath': str(xray_dst),
        'binarySha256': bin_sha,
    }


def load_bundle_input(bundle_arg: str | Path, *, stdin_stream=None) -> dict[str, Any]:
    if str(bundle_arg).strip() == '-':
        stream = stdin_stream if stdin_stream is not None else sys.stdin
        raw_text = stream.read(MAX_BUNDLE_STDIN_BYTES + 1)
        if len(raw_text.encode('utf-8')) > MAX_BUNDLE_STDIN_BYTES:
            raise ReverseBridgeError(f'stdin bridge bundle exceeds {MAX_BUNDLE_STDIN_BYTES} bytes')
        return json.loads(raw_text)
    bpath = Path(bundle_arg)
    if bpath.is_symlink() or not bpath.is_file():
        raise ReverseBridgeError(f'bridge bundle file not found or symlink: {bpath}')
    if bpath.stat().st_size > MAX_BUNDLE_STDIN_BYTES:
        raise ReverseBridgeError(f'bridge bundle exceeds {MAX_BUNDLE_STDIN_BYTES} bytes')
    return json.loads(bpath.read_text(encoding='utf-8'))


def install_reverse_bridge(
    *,
    bundle_arg: str | Path,
    repo_root: Path | None = None,
    manifest_path: Path | None = None,
    arch: str | None = None,
    xray_archive: Path | None = None,
    existing_xray_bin: Path | None = None,
    dest_bin_dir: Path = DEFAULT_BRIDGE_BIN_DIR,
    config_path: Path = DEFAULT_BRIDGE_CONFIG_PATH,
    state_file: Path = DEFAULT_STATE_FILE,
    unit_dst: Path = DEFAULT_UNIT_DST,
    dry_run: bool = False,
    allow_insecure_loopback: bool = False,
    stdin_stream=None,
    download_fn=_download_archive,
    run_fn=_default_run,
    which_fn=shutil.which,
) -> dict[str, Any]:
    """Install and start lightweight `--role reverse-bridge` with H05 verification and atomic rollback."""
    raw_bundle = load_bundle_input(bundle_arg, stdin_stream=stdin_stream)
    validated = validate_bridge_bundle(raw_bundle, allow_insecure_loopback=allow_insecure_loopback)
    norm_arch = host_platform.normalize_arch(arch)

    manifest_verified = False
    if repo_root is not None:
        m_cand = manifest_path or (Path(repo_root) / 'release-manifest.json')
        if m_cand.is_file():
            verify_h05_manifest(Path(repo_root), manifest_path=m_cand)
            manifest_verified = True

    if dry_run:
        return {
            'status': 'DRY_RUN_OK',
            'role': 'reverse-bridge',
            'tunnelId': validated['tunnelId'],
            'kind': validated['kind'],
            'arch': norm_arch,
            'manifestVerified': manifest_verified,
            'pinnedXrayVersion': PINNED_XRAY_VERSION,
            'configPath': str(config_path),
            'unit': unit_dst.name,
        }

    staged = stage_verified_xray_binary(
        dest_bin_dir,
        arch=norm_arch,
        xray_archive=xray_archive,
        existing_xray_bin=existing_xray_bin,
        download_fn=download_fn,
    )
    xray_bin = Path(staged['binaryPath'])

    safe_cfg = path_safety.safe_confined_path(config_path, allowed_roots=(os.fspath(config_path.parent), *path_safety.default_allowed_roots()))
    safe_unit = path_safety.safe_confined_path(unit_dst, allowed_roots=(os.fspath(unit_dst.parent), *path_safety.default_allowed_roots()))
    safe_state = path_safety.safe_confined_path(state_file, allowed_roots=(os.fspath(state_file.parent), *path_safety.default_allowed_roots()))

    safe_cfg.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    if os.name == 'posix':
        os.chmod(safe_cfg.parent, 0o700)
    safe_state.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    if os.name == 'posix':
        os.chmod(safe_state.parent, 0o700)

    old_cfg = safe_cfg.read_bytes() if (safe_cfg.is_file() and not safe_cfg.is_symlink()) else None
    old_unit = safe_unit.read_bytes() if (safe_unit.is_file() and not safe_unit.is_symlink()) else None

    cfg_bytes = (json.dumps(validated['xrayConfig'], indent=2, ensure_ascii=False) + '\n').encode('utf-8')
    unit_bytes = render_bridge_systemd_unit(xray_bin=xray_bin, config_path=safe_cfg).encode('utf-8')

    _atomic_write_bytes(safe_cfg, cfg_bytes, 0o600)
    try:
        env = dict(os.environ)
        env['XRAY_LOCATION_ASSET'] = str(xray_bin.parent)
        test_proc = run_fn([str(xray_bin), 'run', '-test', '-c', str(safe_cfg)])
        if test_proc.returncode != 0:
            detail = (test_proc.stderr or test_proc.stdout or '').strip()
            raise ReverseBridgeError(f'xray run -test failed for reverse-bridge config: {detail}')

        _atomic_write_bytes(safe_unit, unit_bytes, 0o644)
        if which_fn and which_fn('systemctl'):
            for cmd in (
                ['systemctl', 'daemon-reload'],
                ['systemctl', 'enable', safe_unit.name],
                ['systemctl', 'restart', safe_unit.name],
            ):
                res = run_fn(cmd)
                if res.returncode != 0:
                    detail = (res.stderr or res.stdout or '').strip()
                    raise ReverseBridgeError(f'{" ".join(cmd)} failed: {detail}')
    except Exception:
        if old_cfg is None:
            safe_cfg.unlink(missing_ok=True)
        else:
            _atomic_write_bytes(safe_cfg, old_cfg, 0o600)
        if old_unit is None:
            safe_unit.unlink(missing_ok=True)
        else:
            _atomic_write_bytes(safe_unit, old_unit, 0o644)
        if which_fn and which_fn('systemctl'):
            run_fn(['systemctl', 'daemon-reload'])
        raise

    state_payload = {
        'schemaVersion': BRIDGE_STATE_SCHEMA,
        'role': 'reverse-bridge',
        'tunnelId': validated['tunnelId'],
        'kind': validated['kind'],
        'portalDomain': str((validated.get('portal') or {}).get('domain') or ''),
        'arch': norm_arch,
        'xrayVersion': PINNED_XRAY_VERSION,
        'xrayBinarySha256': staged['binarySha256'],
        'manifestVerified': manifest_verified,
        'configPath': str(safe_cfg),
        'configSha256': hashlib.sha256(cfg_bytes).hexdigest(),
        'unit': safe_unit.name,
        'installedAtUtc': recovery_journal.utc_now_iso(),
    }
    recovery_journal.atomic_write_json(
        safe_state,
        state_payload,
        mode=0o600,
        embed_integrity=True,
        write_sidecar=True,
    )
    return {
        'status': 'INSTALLED',
        'role': 'reverse-bridge',
        'tunnelId': validated['tunnelId'],
        'kind': validated['kind'],
        'arch': norm_arch,
        'xrayBinary': str(xray_bin),
        'xrayBinarySha256': staged['binarySha256'],
        'manifestVerified': manifest_verified,
        'configPath': str(safe_cfg),
        'stateFile': str(safe_state),
        'unit': safe_unit.name,
    }
