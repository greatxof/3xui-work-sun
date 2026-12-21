#!/usr/bin/env python3
"""Modular Xray core registry, downloader, verifier, switcher, and rollback manager."""
from dataclasses import asdict, dataclass, field
import hashlib
from http.client import HTTPException
import json
import os
from pathlib import Path
import platform
import re
import secrets
import shutil
import subprocess
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile

try:
    import path_safety
    import recovery_journal
    import release_contract as contract
except ImportError:  # pragma: no cover
    from release import path_safety
    from release import recovery_journal
    from release import release_contract as contract


DEFAULT_STATE_FILE = Path('/var/lib/3xui-work-sun/xray-core-state.json')
DEFAULT_BACKUP_ROOT = Path('/root/backups/3xui-work-sun')
MAX_ARCHIVE_BYTES = 128 * 1024 * 1024
MAX_BINARY_BYTES = 160 * 1024 * 1024
DEFAULT_TIMEOUT = 30

_ARCH_MAP = {
    'x86_64': ('amd64', 'Xray-linux-64.zip', 0x3E),
    'amd64': ('amd64', 'Xray-linux-64.zip', 0x3E),
    'aarch64': ('arm64', 'Xray-linux-arm64-v8a.zip', 0xB7),
    'arm64': ('arm64', 'Xray-linux-arm64-v8a.zip', 0xB7),
}

_KNOWN_LAYOUTS = (
    (
        Path('/opt/3xui-work-sun/panel/bin/xray-linux-amd64'),
        Path('/opt/3xui-work-sun/panel/bin/config.json'),
        '3xui-work-sun.service',
    ),
    (
        Path('/opt/3xui-work-sun/panel/bin/xray-linux-arm64'),
        Path('/opt/3xui-work-sun/panel/bin/config.json'),
        '3xui-work-sun.service',
    ),
    (
        Path('/usr/local/x-ui/bin/xray-linux-amd64'),
        Path('/usr/local/x-ui/bin/config.json'),
        'x-ui.service',
    ),
    (
        Path('/usr/local/x-ui/bin/xray-linux-arm64'),
        Path('/usr/local/x-ui/bin/config.json'),
        'x-ui.service',
    ),
)


class CoreManagerError(RuntimeError):
    """Base error raised by the Xray core manager."""


class CoreSwitchRollbackError(CoreManagerError):
    """Raised when live switch failed after swap and automatic rollback succeeded."""

    def __init__(self, message, *, details=None):
        super().__init__(message)
        self.details = details or {}


@dataclass(frozen=True)
class CoreProfile:
    """Definition of a supported Xray-core distribution profile."""

    profile_id: str
    repo: str
    display_name: str
    description: str
    min_version: str = ''
    features: dict[str, bool] = field(default_factory=dict)

    def to_dict(self):
        return asdict(self)


CORE_PROFILES: dict[str, CoreProfile] = {}


def register_core_profile(profile: CoreProfile, *, overwrite: bool = False) -> CoreProfile:
    """Register an Xray core profile in the extensible core registry."""
    if not isinstance(profile, CoreProfile) or not re.fullmatch(r'[a-z0-9][a-z0-9._-]{1,63}', profile.profile_id):
        raise ValueError(f'invalid core profile id: {getattr(profile, "profile_id", profile)!r}')
    if profile.profile_id in CORE_PROFILES and not overwrite:
        raise ValueError(f'core profile already registered: {profile.profile_id}')
    CORE_PROFILES[profile.profile_id] = profile
    return profile


def get_core_profile(profile_id: str) -> CoreProfile:
    """Return a registered CoreProfile or raise CoreManagerError."""
    if profile_id not in CORE_PROFILES:
        available = ', '.join(sorted(CORE_PROFILES))
        raise CoreManagerError(f'unknown Xray core profile {profile_id!r}; available: {available}')
    return CORE_PROFILES[profile_id]


def list_core_profiles() -> list[dict]:
    """Return all registered core profiles as serializable dicts."""
    return [CORE_PROFILES[k].to_dict() for k in sorted(CORE_PROFILES)]


register_core_profile(
    CoreProfile(
        profile_id='upstream',
        repo='XTLS/Xray-core',
        display_name='XTLS/Xray-core (Upstream)',
        description='Official upstream Xray-core stable releases (v26.11.9+)',
        min_version='26.11.9',
        features={
            'h2Flow': False,
            'h2mux': False,
            'smux': False,
            'muxKeepAlive': False,
            'vlessEncryption': True,
            'xhttp': True,
            'realityMlkemOptional': False,
        },
    )
)

register_core_profile(
    CoreProfile(
        profile_id='jolymmiles-h2flow',
        repo='Jolymmiles/Xray-core',
        display_name='Jolymmiles/Xray-core (h2Flow + h2mux/sing-mux)',
        description='Xray-core fork with XHTTP h2Flow governor, muxKeepAlive, h2mux/sing-mux, and non-MLKEM REALITY compatibility',
        min_version='26.11.10',
        features={
            'h2Flow': True,
            'h2mux': True,
            'smux': True,
            'muxKeepAlive': True,
            'vlessEncryption': True,
            'xhttp': True,
            'realityMlkemOptional': True,
        },
    )
)


class _HttpsRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Allow HTTPS redirects only and strip Authorization header across hosts."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if urllib.parse.urlparse(newurl).scheme != 'https':
            raise CoreManagerError('refused non-HTTPS redirect during Xray release download')
        new_req = super().redirect_request(req, fp, code, msg, headers, newurl)
        if new_req is not None:
            old_host = urllib.parse.urlparse(req.full_url).netloc.lower()
            new_host = urllib.parse.urlparse(newurl).netloc.lower()
            if old_host != new_host:
                new_req.remove_header('Authorization')
        return new_req


def _default_opener():
    return urllib.request.build_opener(_HttpsRedirectHandler())


def _default_run_cmd(args, *, timeout=DEFAULT_TIMEOUT, env=None):
    return subprocess.run(
        list(args),
        capture_output=True,
        text=True,
        timeout=timeout,
        env=env,
        check=True,
    )


def detect_arch(machine: str | None = None) -> tuple[str, str, int]:
    """Map host machine architecture to (arch_name, zip_asset_name, elf_e_machine)."""
    raw = (machine or platform.machine() or '').strip().lower()
    if raw not in _ARCH_MAP:
        raise CoreManagerError(f'unsupported architecture for Xray release assets: {raw!r}')
    return _ARCH_MAP[raw]


def resolve_github_token() -> str | None:
    """Resolve optional GitHub token from environment or gh CLI without failing."""
    for key in ('GH_TOKEN', 'GITHUB_TOKEN'):
        val = os.environ.get(key, '').strip()
        if val:
            return val
    if shutil.which('gh'):
        try:
            out = subprocess.check_output(
                ['gh', 'auth', 'token'],
                text=True,
                stderr=subprocess.DEVNULL,
                timeout=5,
            ).strip()
            if out:
                return out
        except (OSError, subprocess.SubprocessError):
            pass
    return None


def _http_get_bytes(url: str, *, token: str | None = None, opener=None, max_bytes: int = MAX_ARCHIVE_BYTES, accept: str | None = None) -> bytes:
    if urllib.parse.urlparse(url).scheme != 'https':
        raise CoreManagerError(f'HTTPS URL required: {url}')
    headers = {'User-Agent': '3xui-work-sun-core-manager'}
    if accept:
        headers['Accept'] = accept
    if token and urllib.parse.urlparse(url).netloc.lower() == 'api.github.com':
        headers['Authorization'] = f'Bearer {token}'
    client = opener or _default_opener()
    req = urllib.request.Request(url, headers=headers)
    buf = bytearray()
    try:
        with client.open(req, timeout=DEFAULT_TIMEOUT) as resp:
            while chunk := resp.read(1024 * 1024):
                if len(buf) + len(chunk) > max_bytes:
                    raise CoreManagerError(f'download exceeded {max_bytes} bytes limit: {url}')
                buf.extend(chunk)
    except (OSError, HTTPException, urllib.error.URLError) as exc:
        raise CoreManagerError(f'failed to fetch {url}: {exc}') from exc
    return bytes(buf)


def fetch_github_release(
    repo: str,
    *,
    tag: str = 'latest',
    token: str | None = None,
    opener=None,
) -> dict:
    """Fetch GitHub release JSON metadata for a repository and tag ('latest' or specific tag)."""
    if not re.fullmatch(r'[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+', repo):
        raise CoreManagerError(f'invalid GitHub repository slug: {repo!r}')
    if tag == 'latest':
        api_url = f'https://api.github.com/repos/{repo}/releases/latest'
    else:
        quoted = urllib.parse.quote(tag, safe='')
        api_url = f'https://api.github.com/repos/{repo}/releases/tags/{quoted}'
    raw = _http_get_bytes(
        api_url,
        token=token,
        opener=opener,
        max_bytes=4 * 1024 * 1024,
        accept='application/vnd.github+json',
    )
    try:
        payload = json.loads(raw.decode('utf-8'))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise CoreManagerError(f'invalid GitHub release JSON from {api_url}: {exc}') from exc
    if not isinstance(payload, dict) or not payload.get('tag_name'):
        raise CoreManagerError(f'unexpected GitHub release payload from {api_url}')
    return payload


def parse_dgst_checksums(dgst_text: str) -> dict[str, str]:
    """Parse Xray .dgst output (SHA256=/SHA2-256=/SHA512=/SHA2-512= or hex lines)."""
    digests: dict[str, str] = {}
    for raw_line in dgst_text.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        m = re.match(r'^(SHA(?:2-)?256|SHA(?:2-)?512|SHA1|MD5)\s*=\s*([0-9a-fA-F]+)$', line)
        if m:
            label = m.group(1).upper().replace('SHA2-', 'SHA')
            digests[label.lower()] = m.group(2).lower()
            continue
        parts = line.split(None, 1)
        head = parts[0] if parts else ''
        if len(head) in (64, 128) and all(ch in '0123456789abcdefABCDEF' for ch in head):
            hx = head.lower()
            digests['sha256' if len(hx) == 64 else 'sha512'] = hx
    return digests


def check_elf64_arch(path: Path, expected_e_machine: int) -> bool:
    """Verify ELF64 little-endian binary matches expected architecture e_machine."""
    target = Path(path)
    if target.is_symlink() or not target.is_file():
        raise CoreManagerError(f'missing or symlink Xray binary: {target}')
    with target.open('rb') as stream:
        head = stream.read(20)
    if len(head) < 20 or head[:6] != b'\x7fELF\x02\x01':
        raise CoreManagerError(f'not an ELF64 little-endian binary: {target}')
    machine = int.from_bytes(head[18:20], 'little')
    if machine != expected_e_machine:
        raise CoreManagerError(
            f'binary architecture mismatch for {target}: expected e_machine=0x{expected_e_machine:x}, got 0x{machine:x}'
        )
    return True


def _extract_xray_from_zip(zip_path: Path, dest_path: Path) -> Path:
    """Safely extract the `xray` binary from an Xray-linux-*.zip archive."""
    safe_zip = path_safety.safe_confined_path(zip_path)
    safe_dest = path_safety.safe_confined_path(dest_path)
    with zipfile.ZipFile(safe_zip, 'r') as zf:
        candidates = []
        for info in zf.infolist():
            name = info.filename
            if '..' in Path(name).parts or name.startswith('/'):
                raise CoreManagerError(f'unsafe zip entry path: {name}')
            if info.is_dir():
                continue
            # Reject symlinks in zip external_attr (POSIX S_IFLNK = 0o120000)
            if (info.external_attr >> 16) & 0o170000 == 0o120000:
                raise CoreManagerError(f'refusing symlink inside zip archive: {name}')
            if Path(name).name == 'xray':
                candidates.append(info)
        if len(candidates) != 1:
            raise CoreManagerError(f'expected exactly 1 xray binary in zip, found {len(candidates)}')
        member = candidates[0]
        if member.file_size <= 0 or member.file_size > MAX_BINARY_BYTES:
            raise CoreManagerError(f'unexpected xray binary size in archive: {member.file_size}')
        safe_dest.parent.mkdir(parents=True, exist_ok=True)
        with zf.open(member, 'r') as src, safe_dest.open('wb') as dst:
            shutil.copyfileobj(src, dst, length=1024 * 1024)
    os.chmod(safe_dest, 0o700)
    return safe_dest


def _verify_archive_checksums(
    *,
    profile: CoreProfile,
    release_tag: str,
    asset_name: str,
    zip_bytes: bytes,
    assets_meta: dict[str, dict],
    token: str | None,
    opener,
    require_checksum: bool,
) -> dict[str, str]:
    actual_sha256 = hashlib.sha256(zip_bytes).hexdigest()
    actual_sha512 = hashlib.sha512(zip_bytes).hexdigest()
    verified_digests: dict[str, str] = {}

    dgst_name = f'{asset_name}.dgst'
    sha256_name = f'{asset_name}.sha256'
    if dgst_name in assets_meta:
        dgst_bytes = _http_get_bytes(assets_meta[dgst_name]['browser_download_url'], token=token, opener=opener, max_bytes=1024 * 1024)
        parsed = parse_dgst_checksums(dgst_bytes.decode('utf-8', errors='replace'))
        if not parsed:
            raise CoreManagerError(f'could not parse any digests from {dgst_name}')
        if 'sha256' in parsed and parsed['sha256'] != actual_sha256:
            raise CoreManagerError(f'SHA256 mismatch for {asset_name}: expected {parsed["sha256"]}, got {actual_sha256}')
        if 'sha512' in parsed and parsed['sha512'] != actual_sha512:
            raise CoreManagerError(f'SHA512 mismatch for {asset_name}: expected {parsed["sha512"]}, got {actual_sha512}')
        if 'sha256' not in parsed and 'sha512' not in parsed:
            raise CoreManagerError(f'no SHA256 or SHA512 entry found in {dgst_name}')
        verified_digests.update(parsed)
    elif sha256_name in assets_meta:
        sha_bytes = _http_get_bytes(assets_meta[sha256_name]['browser_download_url'], token=token, opener=opener, max_bytes=1024 * 1024)
        parsed = parse_dgst_checksums(sha_bytes.decode('utf-8', errors='replace'))
        if 'sha256' not in parsed:
            raise CoreManagerError(f'no SHA256 entry found in {sha256_name}')
        if parsed['sha256'] != actual_sha256:
            raise CoreManagerError(f'SHA256 mismatch for {asset_name}: expected {parsed["sha256"]}, got {actual_sha256}')
        verified_digests['sha256'] = parsed['sha256']

    raw_digest = str(assets_meta[asset_name].get('digest') or '').strip().lower()
    if raw_digest.startswith('sha256:'):
        expected_asset_sha = raw_digest.split(':', 1)[1].strip()
        if not re.fullmatch(r'[0-9a-f]{64}', expected_asset_sha):
            raise CoreManagerError(f'malformed GitHub asset SHA256 digest for {asset_name}')
        if expected_asset_sha != actual_sha256:
            raise CoreManagerError(
                f'SHA256 mismatch for {asset_name} release digest: expected {expected_asset_sha}, got {actual_sha256}'
            )
        verified_digests.setdefault('sha256', expected_asset_sha)

    if require_checksum and 'sha256' not in verified_digests:
        raise CoreManagerError(
            f'release {profile.repo}@{release_tag} missing SHA256/.dgst checksum for {asset_name}; refusing unverified download'
        )
    return verified_digests


def download_and_verify_release(
    profile: CoreProfile,
    dest_dir: Path,
    *,
    tag: str = 'latest',
    machine: str | None = None,
    token: str | None = None,
    opener=None,
    require_checksum: bool = True,
) -> dict:
    """Fetch, verify checksum (.dgst/.sha256/digest), extract, and ELF-check the Xray binary for profile."""
    arch_name, asset_name, elf_machine = detect_arch(machine)
    release = fetch_github_release(profile.repo, tag=tag, token=token, opener=opener)
    release_tag = release['tag_name']
    assets_meta = {
        a['name']: a
        for a in release.get('assets', [])
        if isinstance(a, dict) and 'name' in a and 'browser_download_url' in a
    }
    if asset_name not in assets_meta:
        raise CoreManagerError(f'release {profile.repo}@{release_tag} missing asset {asset_name}')

    safe_dest_dir = path_safety.safe_confined_path(dest_dir)
    safe_dest_dir.mkdir(parents=True, exist_ok=True)
    zip_path = path_safety.safe_confined_path(safe_dest_dir / asset_name)
    zip_bytes = _http_get_bytes(assets_meta[asset_name]['browser_download_url'], token=token, opener=opener, max_bytes=MAX_ARCHIVE_BYTES)
    zip_path.write_bytes(zip_bytes)

    verified_digests = _verify_archive_checksums(
        profile=profile,
        release_tag=release_tag,
        asset_name=asset_name,
        zip_bytes=zip_bytes,
        assets_meta=assets_meta,
        token=token,
        opener=opener,
        require_checksum=require_checksum,
    )

    binary_path = path_safety.safe_confined_path(safe_dest_dir / 'xray')
    _extract_xray_from_zip(zip_path, binary_path)
    check_elf64_arch(binary_path, elf_machine)
    return {
        'profile_id': profile.profile_id,
        'repo': profile.repo,
        'tag': release_tag,
        'arch': arch_name,
        'asset': asset_name,
        'archive_sha256': hashlib.sha256(zip_bytes).hexdigest(),
        'binary_sha256': contract.sha256_file(binary_path),
        'binary_path': binary_path,
        'dgst_verified': bool(verified_digests),
        'digests': verified_digests,
    }


def detect_live_layout(
    *,
    bin_path: Path | None = None,
    config_path: Path | None = None,
    service: str | None = None,
) -> tuple[Path, Path | None, str | None]:
    """Auto-detect the active Xray binary path, config.json path, and systemd unit."""
    if bin_path is not None:
        bpath = path_safety.safe_xray_binary_path(bin_path)
        cpath = path_safety.safe_confined_path(config_path) if config_path is not None else path_safety.safe_confined_path(bpath.parent / 'config.json')
        return bpath, (cpath if cpath.exists() else (path_safety.safe_confined_path(config_path) if config_path is not None else None)), service

    for cand_bin, cand_cfg, cand_svc in _KNOWN_LAYOUTS:
        if cand_bin.exists():
            return (
                cand_bin,
                path_safety.safe_confined_path(config_path) if config_path is not None else (cand_cfg if cand_cfg.exists() else None),
                service if service is not None else cand_svc,
            )

    default_bin, default_cfg, default_svc = _KNOWN_LAYOUTS[0]
    return default_bin, path_safety.safe_confined_path(config_path) if config_path is not None else default_cfg, service or default_svc


def parse_xray_version(output: str) -> str:
    """Extract version string from `xray version` output."""
    first = (output or '').strip().splitlines()[0] if (output or '').strip() else ''
    m = re.search(r'\bXray\s+([^\s]+)', first)
    if m:
        return m.group(1)
    return first


def _minimal_probe_config() -> dict:
    return {
        'log': {'loglevel': 'warning'},
        'inbounds': [
            {
                'listen': '127.0.0.1',
                'port': 18990,
                'protocol': 'dokodemo-door',
                'tag': 'probe-dokodemo',
                'settings': {'address': '127.0.0.1', 'port': 18991, 'network': 'tcp'},
            }
        ],
        'outbounds': [{'protocol': 'freedom', 'tag': 'direct'}],
    }


def _h2flow_probe_config() -> dict:
    return {
        'log': {'loglevel': 'warning'},
        'inbounds': [
            {
                'listen': '127.0.0.1',
                'port': 18992,
                'protocol': 'vless',
                'tag': 'probe-h2flow',
                'settings': {
                    'clients': [{'id': '11111111-2222-4333-8444-555555555555', 'flow': ''}],
                    'decryption': 'none',
                },
                'streamSettings': {
                    'network': 'xhttp',
                    'security': 'none',
                    'xhttpSettings': {
                        'path': '/probe/',
                        'mode': 'stream-up',
                        'muxKeepAliveSecs': '25-45',
                        'muxKeepAliveBytes': '64-256',
                        'h2Flow': {
                            'enabled': True,
                            'maxStreamReceiveWindow': 6291456,
                            'maxConnectionReceiveWindow': 16777216,
                            'maxConnectionSendWindow': 4194304,
                            'queueCuts': True,
                        },
                    },
                },
            }
        ],
        'outbounds': [{'protocol': 'freedom', 'tag': 'direct'}],
    }


def verify_xray_binary(
    binary_path: Path,
    *,
    expected_features: dict[str, bool] | None = None,
    live_config_path: Path | None = None,
    run_cmd_fn=None,
) -> dict:
    """Validate `xray version`, minimal config test, feature probe (h2Flow), and live config test."""
    runner = run_cmd_fn or _default_run_cmd
    bpath = path_safety.safe_xray_binary_path(binary_path)
    if not bpath.is_file():
        raise CoreManagerError(f'Xray binary does not exist: {bpath}')

    try:
        ver_res = runner([str(bpath), 'version'])
    except (OSError, subprocess.SubprocessError) as exc:
        raise CoreManagerError(f'`xray version` failed for {bpath}: {exc}') from exc
    version_text = (ver_res.stdout or '') + (ver_res.stderr or '')
    version_str = parse_xray_version(version_text)
    if not version_str:
        raise CoreManagerError(f'unparseable `xray version` output from {bpath}')

    with tempfile.TemporaryDirectory(prefix='3xui-xray-probe-') as tmpdir:
        tdir = Path(tmpdir)
        min_cfg = tdir / 'minimal.json'
        min_cfg.write_text(json.dumps(_minimal_probe_config()), encoding='utf-8')
        try:
            runner([str(bpath), 'run', '-test', '-c', str(min_cfg)])
        except (OSError, subprocess.SubprocessError) as exc:
            stderr = getattr(exc, 'stderr', '') or getattr(exc, 'stdout', '') or str(exc)
            raise CoreManagerError(f'`xray run -test` failed on minimal config: {stderr}') from exc

        h2flow_supported = False
        h2_cfg = tdir / 'h2flow.json'
        h2_cfg.write_text(json.dumps(_h2flow_probe_config()), encoding='utf-8')
        h2_bad_cfg = tdir / 'h2flow-invalid.json'
        bad_payload = _h2flow_probe_config()
        bad_payload['inbounds'][0]['streamSettings']['xhttpSettings']['h2Flow'] = {
            'enabled': True,
            'maxStreamReceiveWindow': 1000,
        }
        h2_bad_cfg.write_text(json.dumps(bad_payload), encoding='utf-8')
        try:
            runner([str(bpath), 'run', '-test', '-c', str(h2_cfg)])
            valid_ok = True
        except (OSError, subprocess.SubprocessError):
            valid_ok = False
        if valid_ok:
            # Upstream Xray-core silently ignores unknown JSON keys (h2Flow);
            # Jolymmiles/Xray-core parses H2FlowConfig and rejects out-of-range windows.
            try:
                runner([str(bpath), 'run', '-test', '-c', str(h2_bad_cfg)])
                h2flow_supported = False
            except (OSError, subprocess.SubprocessError):
                h2flow_supported = True

        if expected_features and expected_features.get('h2Flow') and not h2flow_supported:
            raise CoreManagerError(
                f'binary {bpath} ({version_str}) does not support xhttpSettings.h2Flow / muxKeepAlive fields'
            )

    live_tested = False
    lpath = path_safety.safe_confined_path(live_config_path) if live_config_path is not None else None
    if lpath is not None and lpath.is_file():
        try:
            if runner is _default_run_cmd and (lpath.parent / 'geoip.dat').exists():
                env = {**os.environ, 'XRAY_LOCATION_ASSET': str(lpath.parent)}
                _default_run_cmd([str(bpath), 'run', '-test', '-c', str(lpath)], env=env)
            else:
                runner([str(bpath), 'run', '-test', '-c', str(lpath)])
            live_tested = True
        except (OSError, subprocess.SubprocessError) as exc:
            stderr = getattr(exc, 'stderr', '') or getattr(exc, 'stdout', '') or str(exc)
            raise CoreManagerError(
                f'new Xray binary rejected active config {live_config_path}: {stderr}'
            ) from exc

    return {
        'version': version_str,
        'version_output': version_text.strip(),
        'h2flow_supported': h2flow_supported,
        'live_config_tested': live_tested,
    }


def _atomic_install_file(source: Path, destination: Path, mode: int = 0o700) -> None:
    raw_dest = os.path.abspath(os.fspath(destination))
    dest_parent = path_safety.safe_confined_path(os.path.dirname(raw_dest))
    dest_entry = dest_parent / os.path.basename(raw_dest)
    if dest_entry.is_symlink():
        raise CoreManagerError(f'refusing to overwrite symlink binary path: {dest_entry}')
    source = path_safety.safe_confined_path(source)
    destination = path_safety.safe_confined_path(raw_dest)
    destination.parent.mkdir(parents=True, exist_ok=True)
    if destination.is_symlink():
        raise CoreManagerError(f'refusing to overwrite symlink binary path: {destination}')

    tmp = destination.parent / f'.{destination.name}.swap-{secrets.token_hex(8)}'
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, 'O_NOFOLLOW', 0)
    fd = os.open(tmp, flags, mode)
    try:
        with source.open('rb') as src, os.fdopen(fd, 'wb') as dst:
            fd = -1
            if os.name == 'posix':
                os.fchmod(dst.fileno(), mode)
            while block := src.read(1024 * 1024):
                dst.write(block)
            dst.flush()
            os.fsync(dst.fileno())
        os.replace(tmp, destination)
        recovery_journal.sync_directory(destination.parent)
    finally:
        if fd >= 0:
            os.close(fd)
        if tmp.exists():
            tmp.unlink()


def _read_state_if_exists(state_file: Path) -> dict | None:
    sfile = path_safety.safe_confined_path(state_file)
    if not sfile.exists() and not sfile.is_symlink():
        return None
    return recovery_journal.read_verified_json(sfile, require_private=False)


def _write_state(state_file: Path, payload: dict) -> None:
    sfile = path_safety.safe_confined_path(state_file)
    sfile.parent.mkdir(parents=True, exist_ok=True)
    recovery_journal.atomic_write_json(
        sfile,
        payload,
        mode=0o600,
        embed_integrity=True,
        write_sidecar=True,
    )


def _restart_and_verify_service(service: str, run_cmd_fn) -> None:
    run_cmd_fn(['systemctl', 'restart', service])
    run_cmd_fn(['systemctl', 'is-active', '--quiet', service])


def _is_transient_panel_api_error(exc: Exception) -> bool:
    if isinstance(exc, (ConnectionError, TimeoutError, OSError)):
        return True
    msg = str(exc).lower()
    return any(
        needle in msg
        for needle in (
            'panel api request failed',
            'connection refused',
            'connection reset',
            'timed out',
            'remote end closed',
            'temporarily unavailable',
        )
    )


def _verify_post_restart_health(
    bpath: Path,
    cpath: Path | None,
    svc: str | None,
    run_cmd_fn,
    post_restart_check_fn=None,
    *,
    verify_h2flow_fn=None,
    retry_timeout_sec: float = 15.0,
    retry_interval_sec: float = 0.5,
    sleep_fn=time.sleep,
) -> dict:
    if post_restart_check_fn is not None:
        result = post_restart_check_fn(bpath, cpath, svc)
        return result if isinstance(result, dict) else {'ok': True}

    info: dict = {'activeInbounds': 0}
    if cpath is not None and cpath.is_file():
        cfg = json.loads(cpath.read_text(encoding='utf-8'))
        inbounds = cfg.get('inbounds') or []
        info['activeInbounds'] = len(inbounds)
        if verify_h2flow_fn is not None or run_cmd_fn is _default_run_cmd:
            try:
                import inbound_h2flow as h2flow_mod
            except ImportError:
                from release import inbound_h2flow as h2flow_mod
            has_h2flow = any(
                isinstance(ib, dict)
                and (
                    ib.get('tag') == h2flow_mod.DEFAULT_TAG
                    or isinstance(((ib.get('streamSettings') or {}).get('xhttpSettings') or {}).get('h2Flow'), dict)
                )
                for ib in inbounds
            )
            if has_h2flow and (verify_h2flow_fn is not None or h2flow_mod.DEFAULT_DB_FILE.is_file()):
                checker = verify_h2flow_fn or h2flow_mod.verify_h2flow_drift
                deadline = time.monotonic() + max(0.0, float(retry_timeout_sec))
                attempt = 0
                last_exc: Exception | None = None
                while True:
                    attempt += 1
                    try:
                        drift = checker(
                            config_path=cpath,
                            xray_bin=bpath,
                            service=svc or '3xui-work-sun.service',
                            restart=False,
                        )
                        last_exc = None
                        break
                    except Exception as exc:
                        last_exc = exc
                        if not _is_transient_panel_api_error(exc) or time.monotonic() >= deadline:
                            raise CoreManagerError(
                                f'post-restart verify-h2flow failed after {attempt} attempt(s): {exc}'
                            ) from exc
                        if retry_interval_sec > 0:
                            sleep_fn(retry_interval_sec)
                if last_exc is not None:
                    raise CoreManagerError(f'post-restart verify-h2flow failed: {last_exc}') from last_exc
                info['h2flowStatus'] = drift.get('status')
                info['h2flowAttempts'] = attempt
                if drift.get('status') not in ('OK', 'REPAIRED'):
                    raise CoreManagerError(f'post-restart verify-h2flow failed: {drift}')
    return info


def get_active_core_status(
    *,
    bin_path: Path | None = None,
    config_path: Path | None = None,
    service: str | None = None,
    state_file: Path = DEFAULT_STATE_FILE,
    run_cmd_fn=None,
) -> dict:
    """Inspect active Xray binary version, SHA256, live h2Flow capability, and persisted metadata."""
    bpath, cpath, svc = detect_live_layout(bin_path=bin_path, config_path=config_path, service=service)
    state = _read_state_if_exists(Path(state_file))
    probe = None
    sha = None
    if bpath.is_file() and not bpath.is_symlink():
        sha = contract.sha256_file(bpath)
        try:
            probe = verify_xray_binary(bpath, run_cmd_fn=run_cmd_fn)
        except CoreManagerError as exc:
            probe = {'error': str(exc), 'h2flow_supported': False}

    inferred_profile = None
    if state and state.get('activeProfile'):
        inferred_profile = state['activeProfile']
    elif probe and not probe.get('error'):
        inferred_profile = 'jolymmiles-h2flow' if probe.get('h2flow_supported') else 'upstream'

    features = dict(CORE_PROFILES[inferred_profile].features) if inferred_profile in CORE_PROFILES else {}
    if probe and 'h2flow_supported' in probe:
        features['h2Flow'] = bool(probe['h2flow_supported'])

    return {
        'binaryPath': str(bpath),
        'configPath': str(cpath) if cpath else None,
        'service': svc,
        'binaryExists': bpath.is_file(),
        'sha256': sha,
        'version': probe.get('version') if probe else None,
        'h2flowSupported': bool(probe.get('h2flow_supported')) if probe else False,
        'activeProfile': inferred_profile,
        'features': features,
        'stateFile': str(state_file),
        'state': state,
    }


def switch_core(
    profile_id: str,
    *,
    tag: str = 'latest',
    bin_path: Path | None = None,
    config_path: Path | None = None,
    service: str | None = None,
    state_file: Path = DEFAULT_STATE_FILE,
    backup_root: Path = DEFAULT_BACKUP_ROOT,
    machine: str | None = None,
    token: str | None = None,
    opener=None,
    restart: bool = True,
    dry_run: bool = False,
    run_cmd_fn=None,
    post_restart_check_fn=None,
) -> dict:
    """Download, verify, backup, atomically install, and activate the requested Xray core profile."""
    profile = get_core_profile(profile_id)
    runner = run_cmd_fn or _default_run_cmd
    bpath, cpath, svc = detect_live_layout(bin_path=bin_path, config_path=config_path, service=service)
    sfile = path_safety.safe_confined_path(state_file)
    broot = path_safety.safe_confined_path(backup_root)

    prev_state = _read_state_if_exists(sfile)
    prev_sha = contract.sha256_file(bpath) if bpath.is_file() else None
    prev_version = None
    if bpath.is_file():
        try:
            prev_version = verify_xray_binary(bpath, run_cmd_fn=runner).get('version')
        except CoreManagerError:
            prev_version = None
    prev_profile = (prev_state or {}).get('activeProfile') or (
        'jolymmiles-h2flow' if (prev_state or {}).get('features', {}).get('h2Flow') else 'upstream'
    )

    with tempfile.TemporaryDirectory(prefix='3xui-core-stage-') as stage_tmp:
        downloaded = download_and_verify_release(
            profile,
            Path(stage_tmp),
            tag=tag,
            machine=machine,
            token=token if token is not None else resolve_github_token(),
            opener=opener,
        )
        new_bin = downloaded['binary_path']
        probe = verify_xray_binary(
            new_bin,
            expected_features=profile.features,
            live_config_path=cpath,
            run_cmd_fn=runner,
        )

        if dry_run:
            return {
                'status': 'DRY_RUN_OK',
                'targetProfile': profile.profile_id,
                'targetTag': downloaded['tag'],
                'targetVersion': probe['version'],
                'targetSha256': downloaded['binary_sha256'],
                'dgstVerified': downloaded['dgst_verified'],
                'h2flowSupported': probe['h2flow_supported'],
                'liveConfigTested': probe['live_config_tested'],
                'binaryPath': str(bpath),
                'service': svc,
            }

        # Create pre-switch backup before mutating live binary
        bkp_dir = path_safety.safe_confined_path(
            broot / f'xray-{time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())}-{secrets.token_hex(4)}'
        )
        bkp_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        bkp_bin = bkp_dir / bpath.name
        if bpath.is_file():
            _atomic_install_file(bpath, bkp_bin, mode=0o700)
            bkp_meta = {
                'profile': prev_profile,
                'version': prev_version,
                'sha256': prev_sha,
                'originalPath': str(bpath),
                'backedUpAtUtc': recovery_journal.utc_now_iso(),
            }
            meta_file = path_safety.safe_confined_path(bkp_dir / 'metadata.json')
            meta_file.write_text(json.dumps(bkp_meta, indent=2) + '\n', encoding='utf-8')
            os.chmod(meta_file, 0o600)

        post_health = {}
        try:
            _atomic_install_file(new_bin, bpath, mode=0o700)
            live_probe = verify_xray_binary(
                bpath,
                expected_features=profile.features,
                live_config_path=cpath,
                run_cmd_fn=runner,
            )
            if restart and svc:
                _restart_and_verify_service(svc, runner)
                post_health = _verify_post_restart_health(
                    bpath,
                    cpath,
                    svc,
                    runner,
                    post_restart_check_fn=post_restart_check_fn,
                )
        except Exception as exc:
            # Fail-closed automatic rollback to previous binary
            if bkp_bin.is_file():
                try:
                    _atomic_install_file(bkp_bin, bpath, mode=0o700)
                    if restart and svc:
                        _restart_and_verify_service(svc, runner)
                except Exception as rb_exc:
                    raise CoreManagerError(
                        f'core switch failed ({exc}) AND automatic rollback failed ({rb_exc}); backup at {bkp_bin}'
                    ) from rb_exc
                raise CoreSwitchRollbackError(
                    f'core switch to {profile.profile_id} failed ({exc}); automatically rolled back to {bkp_bin}',
                    details={'backupPath': str(bkp_bin), 'previousProfile': prev_profile, 'error': str(exc)},
                ) from exc
            raise CoreManagerError(f'core switch failed: {exc}') from exc

    features = dict(profile.features)
    features['h2Flow'] = bool(live_probe['h2flow_supported'])

    history = list((prev_state or {}).get('history', []))
    history.append({
        'action': 'switch',
        'fromProfile': prev_profile,
        'toProfile': profile.profile_id,
        'tag': downloaded['tag'],
        'version': live_probe['version'],
        'sha256': downloaded['binary_sha256'],
        'timeUtc': recovery_journal.utc_now_iso(),
    })

    new_state = {
        'schemaVersion': 1,
        'activeProfile': profile.profile_id,
        'repo': profile.repo,
        'tag': downloaded['tag'],
        'version': live_probe['version'],
        'arch': downloaded['arch'],
        'binaryPath': str(bpath),
        'configPath': str(cpath) if cpath else None,
        'service': svc,
        'sha256': downloaded['binary_sha256'],
        'dgstVerified': downloaded['dgst_verified'],
        'features': features,
        'previous': {
            'profile': prev_profile,
            'version': prev_version,
            'sha256': prev_sha,
            'backupBinary': str(bkp_bin) if bkp_bin.is_file() else None,
            'backupDir': str(bkp_dir),
        },
        'updatedAtUtc': recovery_journal.utc_now_iso(),
        'history': history[-20:],
    }
    _write_state(sfile, new_state)

    return {
        'status': 'SWITCHED',
        'activeProfile': profile.profile_id,
        'tag': downloaded['tag'],
        'version': live_probe['version'],
        'sha256': downloaded['binary_sha256'],
        'dgstVerified': downloaded['dgst_verified'],
        'features': features,
        'postHealth': post_health,
        'backupBinary': str(bkp_bin) if bkp_bin.is_file() else None,
        'stateFile': str(sfile),
    }


def rollback_core(
    *,
    bin_path: Path | None = None,
    config_path: Path | None = None,
    service: str | None = None,
    state_file: Path = DEFAULT_STATE_FILE,
    backup_root: Path = DEFAULT_BACKUP_ROOT,
    restart: bool = True,
    run_cmd_fn=None,
) -> dict:
    """Roll back to the previously backed-up Xray binary recorded in xray-core-state.json."""
    runner = run_cmd_fn or _default_run_cmd
    sfile = path_safety.safe_confined_path(state_file)
    broot = path_safety.safe_confined_path(backup_root)
    state = _read_state_if_exists(sfile)
    if not state:
        raise CoreManagerError(f'no core state file found for rollback: {sfile}')
    prev = state.get('previous') or {}
    bkp_raw = prev.get('backupBinary')
    if not bkp_raw:
        raise CoreManagerError('no previous Xray binary backup recorded in state file')
    bkp_bin = path_safety.safe_xray_binary_path(bkp_raw)
    if not bkp_bin.is_file():
        raise CoreManagerError(f'recorded backup binary missing or unsafe: {bkp_bin}')

    expected_sha = prev.get('sha256')
    actual_sha = contract.sha256_file(bkp_bin)
    if expected_sha and actual_sha != expected_sha:
        raise CoreManagerError(
            f'backup binary SHA256 mismatch for {bkp_bin}: expected {expected_sha}, got {actual_sha}'
        )

    state_bin = path_safety.safe_xray_binary_path(state['binaryPath'])
    state_cfg = path_safety.safe_confined_path(state['configPath']) if state.get('configPath') else None
    bpath, cpath, svc = detect_live_layout(
        bin_path=bin_path or state_bin,
        config_path=config_path or state_cfg,
        service=service or state.get('service'),
    )

    # Verify the previous binary can validate the active config before swapping!
    prev_probe = verify_xray_binary(bkp_bin, live_config_path=cpath, run_cmd_fn=runner)

    # Save current binary before restoring previous, enabling bidirectional rollback
    bkp_dir = path_safety.safe_confined_path(
        broot / f'xray-rollback-{time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())}-{secrets.token_hex(4)}'
    )
    bkp_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    current_bkp = bkp_dir / bpath.name
    current_sha = contract.sha256_file(bpath) if bpath.is_file() else None
    if bpath.is_file():
        _atomic_install_file(bpath, current_bkp, mode=0o700)

    try:
        _atomic_install_file(bkp_bin, bpath, mode=0o700)
        if restart and svc:
            _restart_and_verify_service(svc, runner)
    except Exception as exc:
        if current_bkp.is_file():
            _atomic_install_file(current_bkp, bpath, mode=0o700)
            if restart and svc:
                _restart_and_verify_service(svc, runner)
        raise CoreManagerError(f'rollback failed and restored pre-rollback binary: {exc}') from exc

    restored_profile = prev.get('profile') or (
        'jolymmiles-h2flow' if prev_probe.get('h2flow_supported') else 'upstream'
    )
    features = dict(CORE_PROFILES[restored_profile].features) if restored_profile in CORE_PROFILES else {}
    features['h2Flow'] = bool(prev_probe['h2flow_supported'])

    history = list(state.get('history', []))
    history.append({
        'action': 'rollback',
        'fromProfile': state.get('activeProfile'),
        'toProfile': restored_profile,
        'version': prev_probe['version'],
        'sha256': actual_sha,
        'timeUtc': recovery_journal.utc_now_iso(),
    })

    new_state = {
        'schemaVersion': 1,
        'activeProfile': restored_profile,
        'repo': CORE_PROFILES[restored_profile].repo if restored_profile in CORE_PROFILES else '',
        'tag': prev.get('version') or prev_probe['version'],
        'version': prev_probe['version'],
        'arch': state.get('arch', detect_arch()[0]),
        'binaryPath': str(bpath),
        'configPath': str(cpath) if cpath else None,
        'service': svc,
        'sha256': actual_sha,
        'dgstVerified': True,
        'features': features,
        'previous': {
            'profile': state.get('activeProfile'),
            'version': state.get('version'),
            'sha256': current_sha,
            'backupBinary': str(current_bkp) if current_bkp.is_file() else None,
            'backupDir': str(bkp_dir),
        },
        'updatedAtUtc': recovery_journal.utc_now_iso(),
        'history': history[-20:],
    }
    _write_state(sfile, new_state)

    return {
        'status': 'ROLLED_BACK',
        'activeProfile': restored_profile,
        'version': prev_probe['version'],
        'sha256': actual_sha,
        'features': features,
        'restoredFrom': str(bkp_bin),
        'stateFile': str(sfile),
    }


def parse_xray_tag(tag: str | None) -> tuple[int, int, int, int] | None:
    """Parse an Xray release tag such as ``v26.11.10-1249`` into numeric components."""
    clean = str(tag or '').strip()
    if clean.startswith(('v', 'V')):
        clean = clean[1:]
    if not clean:
        return None
    if '-' in clean:
        base, build_part = clean.split('-', 1)
        if not build_part.isdigit():
            return None
        build = int(build_part)
    else:
        base = clean
        build = 0
    parts = base.split('.')
    if len(parts) != 3 or any(not p.isdigit() for p in parts):
        return None
    return int(parts[0]), int(parts[1]), int(parts[2]), build


def is_newer_xray_tag(latest: str | None, current: str | None) -> bool:
    """Return True when ``latest`` represents a newer release than ``current``."""
    parsed_l = parse_xray_tag(latest)
    parsed_c = parse_xray_tag(current)
    if parsed_l is None or parsed_c is None:
        norm_l = str(latest or '').strip().lstrip('vV')
        norm_c = str(current or '').strip().lstrip('vV')
        return bool(norm_l and norm_c and norm_l != norm_c)
    if parsed_l[:3] != parsed_c[:3]:
        return parsed_l[:3] > parsed_c[:3]
    return parsed_c[3] > 0 and parsed_l[3] > parsed_c[3]


def check_core_update(
    profile_id: str | None = None,
    *,
    bin_path: Path | None = None,
    config_path: Path | None = None,
    service: str | None = None,
    state_file: Path = DEFAULT_STATE_FILE,
    token: str | None = None,
    opener=None,
    run_cmd_fn=None,
) -> dict:
    """Check whether the active (or specified) Xray fork profile has a newer GitHub release."""
    status = get_active_core_status(
        bin_path=bin_path,
        config_path=config_path,
        service=service,
        state_file=state_file,
        run_cmd_fn=run_cmd_fn,
    )
    target_profile = profile_id or status.get('activeProfile') or 'jolymmiles-h2flow'
    profile = get_core_profile(target_profile)
    state = status.get('state') or {}
    current_tag = ''
    if (
        state.get('tag')
        and state.get('sha256')
        and status.get('sha256')
        and str(state.get('sha256')).lower() == str(status.get('sha256')).lower()
        and (not state.get('repo') or state.get('repo') == profile.repo)
    ):
        current_tag = str(state['tag']).strip()
    elif status.get('version'):
        current_tag = str(status['version']).strip()
    elif state.get('tag'):
        current_tag = str(state['tag']).strip()

    release = fetch_github_release(
        profile.repo,
        tag='latest',
        token=token if token is not None else resolve_github_token(),
        opener=opener,
    )
    latest_tag = str(release.get('tag_name') or '').strip()
    return {
        'profileId': profile.profile_id,
        'repo': profile.repo,
        'currentVersion': status.get('version'),
        'currentTag': current_tag,
        'latestTag': latest_tag,
        'updateAvailable': bool(latest_tag and is_newer_xray_tag(latest_tag, current_tag)),
        'sha256': status.get('sha256'),
        'stateFile': str(state_file),
    }


def update_core(
    profile_id: str | None = None,
    *,
    tag: str = 'latest',
    bin_path: Path | None = None,
    config_path: Path | None = None,
    service: str | None = None,
    state_file: Path = DEFAULT_STATE_FILE,
    backup_root: Path = DEFAULT_BACKUP_ROOT,
    machine: str | None = None,
    token: str | None = None,
    opener=None,
    restart: bool = True,
    dry_run: bool = False,
    force: bool = False,
    run_cmd_fn=None,
    post_restart_check_fn=None,
) -> dict:
    """Update the active (or specified) Xray core safely with verification, backup, and rollback."""
    target_profile = profile_id
    if tag == 'latest' and not force:
        check = check_core_update(
            profile_id=profile_id,
            bin_path=bin_path,
            config_path=config_path,
            service=service,
            state_file=state_file,
            token=token,
            opener=opener,
            run_cmd_fn=run_cmd_fn,
        )
        target_profile = check['profileId']
        if not check['updateAvailable']:
            return {'status': 'UP_TO_DATE', 'dryRun': dry_run, **check}
        target_tag = check['latestTag'] or 'latest'
    else:
        if not target_profile:
            status = get_active_core_status(
                bin_path=bin_path,
                config_path=config_path,
                service=service,
                state_file=state_file,
                run_cmd_fn=run_cmd_fn,
            )
            target_profile = status.get('activeProfile') or 'jolymmiles-h2flow'
        target_tag = tag

    return switch_core(
        target_profile,
        tag=target_tag,
        bin_path=bin_path,
        config_path=config_path,
        service=service,
        state_file=state_file,
        backup_root=backup_root,
        machine=machine,
        token=token,
        opener=opener,
        restart=restart,
        dry_run=dry_run,
        run_cmd_fn=run_cmd_fn,
        post_restart_check_fn=post_restart_check_fn,
    )
