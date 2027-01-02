#!/usr/bin/env python3
"""Universal Debian 13 installer orchestrator for 3xui-work-sun (6-inbound + WEB-13)."""
import argparse
from contextlib import closing
import ipaddress
import json
import os
from pathlib import Path
import platform
import re
import shutil
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request

REPO_ROOT = Path(__file__).resolve().parents[1]
RELEASE_DIR = REPO_ROOT / 'release'
if str(RELEASE_DIR) not in sys.path:
    sys.path.insert(0, str(RELEASE_DIR))

import backup_candidate as backup
import finalmask_presets
import host_platform
import path_safety
import recovery_journal
import release_contract as contract
import reverse_bridge_node
import ru_relay
import security_hardening


OPT_ROOT = Path('/opt/3xui-work-sun')
WRAPPER_BIN = Path('/usr/local/bin/3xui-work-sun')
WORK_SUN_DATA = Path('/var/lib/3xui-work-sun')
LEGACY_DATA = WORK_SUN_DATA
WEB_ROOT = Path('/var/www/3xui-work-sun')
SYSTEMD_DIR = Path('/etc/systemd/system')
MIN_DISK_BYTES = 512 * 1024 * 1024
MIN_RAM_BYTES = 128 * 1024 * 1024
DEFAULT_WG_SUBNET = str(ipaddress.IPv4Network((int.from_bytes((10, 89, 8, 0), 'big'), 24)))
DEFAULT_AWG_SUBNET = str(ipaddress.IPv4Network((int.from_bytes((10, 88, 32, 0), 'big'), 24)))
DEFAULT_RELEASE_TAG = 'v1.4.3'
DEFAULT_GITHUB_REPO = 'greatxof/3xui-work-sun'
OPENVPN_ERRORFREE_BIN = Path('/usr/local/sbin/openvpn-errorfree')
OPENVPN_CONFIG_DIR = Path('/etc/x-ui/openvpn')
MAX_PANEL_BINARY_BYTES = 160 * 1024 * 1024

_HOST_ARCH_MAP = {
    'x86_64': 'amd64',
    'amd64': 'amd64',
    'aarch64': 'arm64',
    'arm64': 'arm64',
}


def detect_host_arch(machine=None):
    """Map host CPU architecture to normalized release suffix ('amd64' or 'arm64')."""
    raw = (machine or platform.machine() or '').strip().lower()
    if raw not in _HOST_ARCH_MAP:
        raise RuntimeError(f'unsupported host architecture: {raw!r}')
    return _HOST_ARCH_MAP[raw]

_SAFE_RELEASE_TAG_RE = re.compile(r'^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$')
_SAFE_GITHUB_REPO_RE = re.compile(r'^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}/[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$')
_SAFE_SITE_ID_RE = re.compile(r'^[a-z0-9][a-z0-9_-]{0,63}$')
_ALLOWED_WEB_SUBCOMMANDS = frozenset({'list', 'set', 'repair', 'rollback', 'verify'})


def _safe_installer_path(path, *, extra_roots=()):
    """Resolve and confine an installer path inside allowlisted base directories."""
    roots = (*path_safety.default_allowed_roots(), REPO_ROOT, *(Path(r) for r in extra_roots if r))
    return path_safety.safe_confined_path(path, allowed_roots=roots)


def _validate_release_tag(tag):
    """Validate GitHub release tag against strict safe character allowlist."""
    val = str(tag or '').strip()
    if not _SAFE_RELEASE_TAG_RE.fullmatch(val) or '..' in val:
        raise ValueError(f'unsafe release tag: {tag!r}')
    return val


def _validate_version_selector(version):
    """Validate requested version ('latest' or explicit release tag)."""
    val = str(version or '').strip()
    if not val or val == 'latest':
        return 'latest'
    return _validate_release_tag(val)


def resolve_release_version(
    requested_version,
    *,
    github_repo=DEFAULT_GITHUB_REPO,
    fallback_tag=DEFAULT_RELEASE_TAG,
    opener=None,
):
    """Resolve 'latest' via GitHub Releases API or validate an explicit release tag."""
    sel = _validate_version_selector(requested_version)
    github_repo = _validate_github_repo(github_repo)
    if sel != 'latest':
        return sel

    client = opener or urllib.request.build_opener(_HttpsAssetRedirectHandler())
    req = urllib.request.Request(
        f'https://api.github.com/repos/{github_repo}/releases/latest',
        headers={
            'Accept': 'application/vnd.github+json',
            'User-Agent': '3xui-work-sun-installer',
        },
    )
    try:
        with client.open(req, timeout=20) as resp:
            payload = json.loads(resp.read().decode('utf-8'))
        tag = _validate_release_tag(payload.get('tag_name'))
        return tag
    except Exception:
        if fallback_tag:
            return _validate_release_tag(fallback_tag)
        raise


def fetch_signed_release_manifest(
    github_repo,
    release_tag,
    dest_dir,
    *,
    pubkey_path,
    opener=None,
):
    """Download release-manifest.json and .sig for a specific release tag and verify Ed25519."""
    github_repo = _validate_github_repo(github_repo)
    release_tag = _validate_release_tag(release_tag)
    dest = _safe_installer_path(dest_dir)
    dest.mkdir(mode=0o755, parents=True, exist_ok=True)
    client = opener or urllib.request.build_opener(_HttpsAssetRedirectHandler())
    base_url = f'https://github.com/{github_repo}/releases/download/{release_tag}'

    def _get(name, max_bytes):
        req = urllib.request.Request(
            f'{base_url}/{name}',
            headers={'User-Agent': '3xui-work-sun-installer'},
        )
        with client.open(req, timeout=30) as resp:
            data = resp.read(max_bytes + 1)
        if len(data) > max_bytes:
            raise RuntimeError(f'{name} exceeds maximum allowed size')
        return data

    manifest_raw = _get('release-manifest.json', 4 * 1024 * 1024)
    sig_raw = _get('release-manifest.json.sig', 256)
    contract.verify_ed25519_signature(manifest_raw, sig_raw, pubkey_path)
    manifest = json.loads(manifest_raw.decode('utf-8'))
    contract.validate_manifest_structure(manifest)

    mpath = dest / 'release-manifest.json'
    spath = dest / 'release-manifest.json.sig'
    mpath.write_bytes(manifest_raw)
    spath.write_bytes(sig_raw)
    mpath.chmod(0o644)
    spath.chmod(0o644)
    return mpath, spath, manifest


def _validate_github_repo(repo):
    """Validate GitHub owner/repository identifier against safe character allowlist."""
    val = str(repo or '').strip()
    if not _SAFE_GITHUB_REPO_RE.fullmatch(val) or '..' in val:
        raise ValueError(f'unsafe GitHub repository identifier: {repo!r}')
    return val


def resolve_placeholder_site(repo_root, requested_site=None):
    """Validate and resolve the target web placeholder site ID from registry.json."""
    reg_path = Path(repo_root) / 'web' / 'placeholders' / 'registry.json'
    reg = json.loads(reg_path.read_text(encoding='utf-8'))
    default_site = reg.get('defaultSite', 'xonix')
    valid_ids = [entry['id'] for entry in reg.get('sites', []) if 'id' in entry]
    if not requested_site:
        return default_site
    if requested_site not in valid_ids:
        raise ValueError(
            f'unknown web placeholder {requested_site!r}; available: {", ".join(valid_ids)}'
        )
    return requested_site


def resolve_public_bind_ipv4(
    domain,
    subscription_domain=None,
    *,
    allow_private=False,
    getaddrinfo_fn=socket.getaddrinfo,
    bind_check_fn=None,
):
    """Resolve and verify a single local bindable IPv4 from domain DNS A-records."""
    hosts = [domain]
    if subscription_domain and subscription_domain != domain:
        hosts.append(subscription_domain)

    resolved_by_host = {}
    for host in hosts:
        try:
            records = getaddrinfo_fn(host, 80, socket.AF_INET, socket.SOCK_STREAM)
        except OSError as exc:
            raise RuntimeError(
                f'failed to resolve IPv4 A-record for {host}: {exc}; '
                'fix DNS or pass --public-bind <IPV4>'
            ) from exc
        ips = {item[4][0] for item in records if item and len(item) > 4 and item[4]}
        if not ips:
            raise RuntimeError(
                f'DNS for {host} returned no IPv4 addresses; fix DNS or pass --public-bind <IPV4>'
            )
        if len(ips) > 1:
            raise RuntimeError(
                f'DNS for {host} resolved to multiple IPv4 addresses ({", ".join(sorted(ips))}); '
                'pass --public-bind <IPV4> explicitly'
            )
        resolved_by_host[host] = next(iter(ips))

    unique_ips = set(resolved_by_host.values())
    if len(unique_ips) != 1:
        details = ', '.join(f'{h}={addr}' for h, addr in resolved_by_host.items())
        raise RuntimeError(
            f'DNS mismatch between domain and subscription domain ({details}); '
            'align DNS A-records or pass --public-bind <IPV4>'
        )

    ip_str = next(iter(unique_ips))
    ip_obj = ipaddress.IPv4Address(ip_str)
    if ip_obj.is_loopback or ip_obj.is_unspecified or ip_obj.is_multicast or ip_obj.is_link_local:
        raise RuntimeError(
            f'DNS for {domain} resolved to invalid bind address {ip_str}; pass --public-bind <IPV4>'
        )
    if not allow_private and not ip_obj.is_global:
        raise RuntimeError(
            f'DNS for {domain} resolved to non-global IPv4 {ip_str}; pass --public-bind <IPV4>'
        )

    try:
        if bind_check_fn is not None:
            bind_check_fn(ip_str)
        else:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
                probe.bind((ip_str, 0))
    except OSError as exc:
        raise RuntimeError(
            f'DNS for {domain} resolved to {ip_str}, which is not bound on this host; '
            'verify the target server/domain or pass --public-bind <IPV4>'
        ) from exc

    return ip_str


def build_preview_install_cmd(repo_root, args, passthrough, *, resolve_ip_fn=resolve_public_bind_ipv4):
    """Validate installer arguments and build the normalized preview_install.py command."""
    repo_root = Path(repo_root)
    active_site = resolve_placeholder_site(repo_root, getattr(args, 'web_site', None))
    domain = getattr(args, 'domain', None)
    if not domain:
        raise ValueError('--domain is required')

    passthrough_list = list(passthrough)
    sandbox_mode = ('--test-mode' in passthrough_list) or ('--sandbox-tls-cert' in passthrough_list)
    allow_private = '--acme-test-directory' in passthrough_list

    cmd = [
        sys.executable,
        str(repo_root / 'release' / 'preview_install.py'),
        '--domain',
        domain,
    ]
    sub_domain = getattr(args, 'subscription_domain', None)
    if sub_domain:
        cmd.extend(['--subscription-domain', sub_domain])

    migrate_panel = bool(getattr(args, 'migrate_panel_inbounds', False))
    panel_inbounds = bool(getattr(args, 'panel_inbounds', False))
    if migrate_panel:
        cmd.append('--migrate-panel-inbounds')
    elif panel_inbounds or ('--migrate-panel-inbounds' not in passthrough_list and not sandbox_mode):
        cmd.append('--panel-inbounds')

    awg_subnet = getattr(args, 'awg_subnet', None)
    vless_only = bool(getattr(args, 'vless_only', False))
    if awg_subnet:
        cmd.extend(['--awg-subnet', awg_subnet])
    elif vless_only:
        raise ValueError(
            '--vless-only requires an explicit /30 --awg-subnet '
            '(for example --awg-subnet 10.88.31.0/30)'
        )
    else:
        cmd.extend(['--awg-subnet', DEFAULT_AWG_SUBNET])

    if vless_only:
        cmd.append('--vless-only')

    public_bind = getattr(args, 'public_bind', None)
    acme_email = getattr(args, 'acme_email', None)
    if not public_bind and (acme_email or sub_domain) and not sandbox_mode:
        public_bind = resolve_ip_fn(domain, sub_domain, allow_private=allow_private)
    if public_bind:
        cmd.extend(['--public-bind', public_bind])
    ipv6_mode = getattr(args, 'ipv6', None)
    public_bind_ipv6 = getattr(args, 'public_bind_ipv6', None)
    if ipv6_mode and ipv6_mode != 'auto':
        cmd.extend(['--ipv6', ipv6_mode])
    if public_bind_ipv6:
        if ipv6_mode == 'disable':
            raise ValueError('--public-bind-ipv6 conflicts with --ipv6 disable')
        cmd.extend(['--public-bind-ipv6', public_bind_ipv6])
    if acme_email:
        cmd.extend(['--acme-email', acme_email])
    if getattr(args, 'expose_legacy_ports', False):
        cmd.append('--expose-legacy-ports')
    if getattr(args, 'udp_443_hysteria2', True) is False:
        cmd.append('--no-udp-443-hysteria2')

    cmd.extend(['--web-site', active_site])
    cmd.extend(passthrough_list)
    return active_site, cmd


class _HttpsAssetRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Enforce HTTPS redirects and strip GitHub Authorization on cross-host asset redirects."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if urllib.parse.urlparse(newurl).scheme != 'https':
            raise RuntimeError('refused non-HTTPS redirect during binary download')
        new_req = super().redirect_request(req, fp, code, msg, headers, newurl)
        if new_req is not None:
            old_host = urllib.parse.urlparse(req.full_url).netloc.lower()
            new_host = urllib.parse.urlparse(newurl).netloc.lower()
            if old_host != new_host:
                new_req.remove_header('Authorization')
        return new_req


def _expected_work_sun_panel_sha(manifest_path, *, repo_root=None, arch=None):
    if not manifest_path:
        return None
    mpath = _safe_installer_path(manifest_path, extra_roots=(repo_root,) if repo_root else ())
    if mpath.is_symlink() or not mpath.is_file():
        return None
    data = json.loads(mpath.read_text(encoding='utf-8'))
    target_arch = arch or detect_host_arch()
    xui_comp = (data.get('components') or {}).get('x-ui') or {}
    assets = xui_comp.get('assets') or {}
    asset_name = f'x-ui-linux-{target_arch}'
    if assets.get(asset_name):
        return assets[asset_name]
    if target_arch == 'amd64':
        return data.get('artifactFiles', {}).get('panel/x-ui')
    return None


def _resolve_github_token(repo_root):
    for env_key in ('GH_TOKEN', 'GITHUB_TOKEN'):
        token = os.environ.get(env_key, '').strip()
        if token:
            return token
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
    if shutil.which('git'):
        try:
            env = os.environ.copy()
            env['GIT_TERMINAL_PROMPT'] = '0'
            res = subprocess.run(
                ['git', '-C', str(repo_root), 'credential', 'fill'],
                input='protocol=https\nhost=github.com\n\n',
                capture_output=True,
                text=True,
                env=env,
                timeout=5,
                check=False,
            )
            if res.returncode == 0:
                for line in res.stdout.splitlines():
                    if line.startswith('password='):
                        pwd = line.split('=', 1)[1].strip()
                        if pwd:
                            return pwd
        except (OSError, subprocess.SubprocessError):
            pass
    return None


def _download_github_release_binary(github_repo, release_tag, dest_path, token, *, arch='amd64'):
    asset_name = f'x-ui-linux-{arch}'
    opener = urllib.request.build_opener(_HttpsAssetRedirectHandler())
    meta_req = urllib.request.Request(
        f'https://api.github.com/repos/{github_repo}/releases/tags/{release_tag}',
        headers={
            'Authorization': f'Bearer {token}',
            'Accept': 'application/vnd.github+json',
            'User-Agent': '3xui-work-sun-installer',
        },
    )
    with opener.open(meta_req, timeout=20) as resp:
        release_data = json.loads(resp.read().decode('utf-8'))
    asset_url = next(
        (asset['url'] for asset in release_data.get('assets', []) if asset.get('name') == asset_name),
        None,
    )
    if not asset_url:
        raise RuntimeError(f'{asset_name} asset not found in {github_repo}@{release_tag}')

    dl_req = urllib.request.Request(
        asset_url,
        headers={
            'Authorization': f'Bearer {token}',
            'Accept': 'application/octet-stream',
            'User-Agent': '3xui-work-sun-installer',
        },
    )
    received = 0
    with opener.open(dl_req, timeout=60) as resp, Path(dest_path).open('wb') as handle:
        for chunk in iter(lambda: resp.read(1024 * 1024), b''):
            received += len(chunk)
            if received > MAX_PANEL_BINARY_BYTES:
                raise RuntimeError('downloaded panel binary exceeds size limit')
            handle.write(chunk)


def _verify_staged_panel_binary(path, expected_sha, label, *, arch='amd64'):
    fpath = Path(path)
    if fpath.is_symlink() or not fpath.is_file():
        raise RuntimeError(f'missing or symlink panel binary ({label}): {fpath}')
    contract.check_elf64_arch(fpath, arch)
    actual_sha = contract.sha256_file(fpath)
    if expected_sha and actual_sha != expected_sha:
        raise RuntimeError(
            f'panel binary SHA256 mismatch ({label}): expected {expected_sha}, got {actual_sha}'
        )
    return actual_sha


def _download_public_release_binary(github_repo, release_tag, dest_path, *, arch='amd64'):
    """Download x-ui-linux-<arch> from a public GitHub Release over HTTPS."""
    asset_name = f'x-ui-linux-{arch}'
    url = f'https://github.com/{github_repo}/releases/download/{release_tag}/{asset_name}'
    opener = urllib.request.build_opener(_HttpsAssetRedirectHandler())
    dl_req = urllib.request.Request(
        url,
        headers={
            'Accept': 'application/octet-stream',
            'User-Agent': '3xui-work-sun-installer',
        },
    )
    received = 0
    with opener.open(dl_req, timeout=60) as resp, Path(dest_path).open('wb') as handle:
        for chunk in iter(lambda: resp.read(1024 * 1024), b''):
            received += len(chunk)
            if received > MAX_PANEL_BINARY_BYTES:
                raise RuntimeError('downloaded panel binary exceeds size limit')
            handle.write(chunk)


def _download_gh_release_binary(github_repo, release_tag, dest_path, *, arch='amd64'):
    """Download x-ui-linux-<arch> via GitHub CLI."""
    subprocess.run(
        [
            'gh', 'release', 'download', release_tag,
            '--repo', github_repo,
            '-p', f'x-ui-linux-{arch}',
            '-O', str(dest_path),
        ],
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
        text=True,
        timeout=90,
    )


def _try_acquire_panel_binary(acquire_fn, dest_path, expected_sha, label, *, arch='amd64'):
    """Execute acquire_fn to populate dest_path, verify SHA256/ELF64, and clean up on error."""
    try:
        acquire_fn()
        _verify_staged_panel_binary(dest_path, expected_sha, label, arch=arch)
        dest_path.chmod(0o755)
        return True
    except Exception:
        if dest_path.exists():
            dest_path.unlink()
        return False


def obtain_work_sun_panel_binary(
    repo_root,
    expected_sha,
    dest_path,
    *,
    panel_binary=None,
    release_tag=DEFAULT_RELEASE_TAG,
    github_repo=DEFAULT_GITHUB_REPO,
    arch=None,
):
    """Acquire and SHA256-verify the H01 3.11.0-work-sun x-ui binary if available."""
    repo_root = _safe_installer_path(repo_root)
    dest_path = _safe_installer_path(dest_path, extra_roots=(repo_root,))
    release_tag = _validate_release_tag(release_tag)
    github_repo = _validate_github_repo(github_repo)
    target_arch = arch or detect_host_arch()

    if panel_binary is not None:
        src = _safe_installer_path(panel_binary, extra_roots=(repo_root,))
        _verify_staged_panel_binary(src, expected_sha, 'explicit --panel-binary', arch=target_arch)
        shutil.copyfile(src, dest_path)
        dest_path.chmod(0o755)
        return 'explicit'

    local_dist = repo_root / 'dist' / f'x-ui-linux-{target_arch}'
    if (
        local_dist.is_file()
        and not local_dist.is_symlink()
        and _try_acquire_panel_binary(
            lambda: shutil.copyfile(local_dist, dest_path),
            dest_path,
            expected_sha,
            'local dist',
            arch=target_arch,
        )
    ):
        return 'local-dist'

    if shutil.which('gh') and _try_acquire_panel_binary(
        lambda: _download_gh_release_binary(github_repo, release_tag, dest_path, arch=target_arch),
        dest_path,
        expected_sha,
        'gh release',
        arch=target_arch,
    ):
        return 'gh-release'

    token = _resolve_github_token(repo_root)
    if token and _try_acquire_panel_binary(
        lambda: _download_github_release_binary(github_repo, release_tag, dest_path, token, arch=target_arch),
        dest_path,
        expected_sha,
        'github-api',
        arch=target_arch,
    ):
        return 'github-api'

    if _try_acquire_panel_binary(
        lambda: _download_public_release_binary(github_repo, release_tag, dest_path, arch=target_arch),
        dest_path,
        expected_sha,
        'public-https',
        arch=target_arch,
    ):
        return 'public-https'

    return None


def stage_work_sun_components(
    repo_root,
    scratch_dir,
    *,
    manifest_path=None,
    panel_binary=None,
    release_tag=DEFAULT_RELEASE_TAG,
    github_repo=DEFAULT_GITHUB_REPO,
):
    """Fetch pinned upstream bundle and upgrade staged panel/x-ui to H01 3.11.0-work-sun."""
    repo_root = _safe_installer_path(repo_root)
    scratch_dir = _safe_installer_path(scratch_dir, extra_roots=(repo_root,))
    tools_dir = str(repo_root / 'tools')
    if tools_dir not in sys.path:
        sys.path.insert(0, tools_dir)
    import fetch_preview_components

    target_arch = detect_host_arch()
    staged = fetch_preview_components.prepare(scratch_dir, arch=target_arch)
    expected_sha = _expected_work_sun_panel_sha(
        manifest_path or (repo_root / 'release-manifest.json'),
        repo_root=repo_root,
        arch=target_arch,
    )
    if not expected_sha and panel_binary is None:
        return staged, '3.11.0', 'upstream-baseline'

    tmp_panel = scratch_dir / 'x-ui-work-sun'
    source_label = obtain_work_sun_panel_binary(
        repo_root,
        expected_sha,
        tmp_panel,
        panel_binary=panel_binary,
        release_tag=release_tag,
        github_repo=github_repo,
        arch=target_arch,
    )
    if not source_label:
        return staged, '3.11.0', 'upstream-baseline'

    actual_sha = expected_sha or contract.sha256_file(tmp_panel)
    target_panel = staged / 'panel' / 'x-ui'
    os.replace(tmp_panel, target_panel)
    target_panel.chmod(0o755)

    comp_manifest_path = staged / 'components-manifest.json'
    comp_manifest = json.loads(comp_manifest_path.read_text(encoding='utf-8'))
    comp_manifest['panel'] = '3.12.0-work-sun'
    comp_manifest['files']['panel/x-ui'] = actual_sha
    comp_manifest_path.write_text(json.dumps(comp_manifest, indent=2) + '\n', encoding='utf-8')
    return staged, '3.12.0-work-sun', source_label


def parse_generated_panel_credentials(journal_text):
    """Return the latest (username, password) generated by x-ui in systemd journal output."""
    matches = re.findall(r'Username:\s*(\S+)\s+Password:\s*(\S+)', journal_text or '')
    if not matches:
        return None, None
    return matches[-1]


def _read_db_readonly(db_path):
    info = {'username': None, 'settings': {}, 'inbounds': []}
    if not db_path.is_file():
        return info
    with closing(sqlite3.connect(db_path.as_uri() + '?mode=ro', uri=True)) as db:
        info['settings'] = dict(db.execute('SELECT key, value FROM settings'))
        row = db.execute('SELECT username FROM users ORDER BY id ASC LIMIT 1').fetchone()
        if row:
            info['username'] = row[0]
        try:
            info['inbounds'] = db.execute(
                'SELECT id, tag, remark, protocol, port, enable FROM inbounds ORDER BY id ASC'
            ).fetchall()
        except sqlite3.Error:
            info['inbounds'] = []
    return info


def collect_install_summary(
    *,
    data_dir=LEGACY_DATA,
    active_site='xonix',
    panel_version='3.12.0-work-sun',
    binary_source=None,
    consistency_result=None,
    install_started_epoch=None,
    journal_fn=None,
):
    """Gather panel URL, credentials, subscription routes, web decoy, and 6-inbound summary."""
    data_dir = Path(data_dir)
    panel_state = {}
    panel_state_path = data_dir / 'preview-panel.json'
    if panel_state_path.is_file():
        panel_state = json.loads(panel_state_path.read_text(encoding='utf-8'))

    vpn_state = {}
    vpn_state_path = data_dir / 'preview-vpn-inbounds.json'
    if vpn_state_path.is_file():
        vpn_state = json.loads(vpn_state_path.read_text(encoding='utf-8'))

    db_info = _read_db_readonly(data_dir / 'x-ui.db')
    settings = db_info['settings']

    if journal_fn is not None:
        journal_text = journal_fn()
    elif shutil.which('journalctl'):
        cmd = ['journalctl', '-u', '3xui-work-sun.service', '--no-pager', '-o', 'cat']
        if install_started_epoch is not None:
            cmd.extend(['--since', f'@{max(0, int(install_started_epoch) - 2)}'])
        else:
            cmd.extend(['-n', '200'])
        try:
            journal_text = subprocess.check_output(cmd, text=True, stderr=subprocess.DEVNULL, timeout=10)
        except (OSError, subprocess.SubprocessError):
            journal_text = ''
    else:
        journal_text = ''

    username, password = parse_generated_panel_credentials(journal_text)
    if not username:
        username = db_info['username']

    layout = panel_state.get('layout') or {}
    domain = panel_state.get('domain') or settings.get('webDomain')
    panel_path = layout.get('panel_path') or settings.get('webBasePath') or '/'
    sub_domain = layout.get('subscription_domain')

    panel_url = f'https://{domain}{panel_path}' if domain else None
    web_url = f'https://{domain}/' if domain else None

    pg_state = {}
    pg_path = data_dir / 'panel-gate.json'
    if pg_path.is_file() and not pg_path.is_symlink():
        try:
            pg_state = json.loads(pg_path.read_text(encoding='utf-8'))
        except (OSError, ValueError):
            pg_state = {}
    pg_enabled = bool(pg_state.get('enabled'))
    pg_dom = str(pg_state.get('domain') or domain or '').strip()
    pg_kpath = str(pg_state.get('knockPath') or '/auth/login').strip()
    pg_k = str(pg_state.get('paramName') or '').strip()
    pg_v = str(pg_state.get('paramValue') or '').strip()
    pg_knock_url = f'https://{pg_dom}{pg_kpath}?{pg_k}={pg_v}' if (pg_enabled and pg_dom and pg_k and pg_v) else None

    subscription_urls = {}
    for label, uri_key, path_key, default_path in (
        ('sub', 'subURI', 'subPath', '/sub/'),
        ('json', 'subJsonURI', 'subJsonPath', '/json/'),
        ('clash', 'subClashURI', 'subClashPath', '/clash/'),
        ('mihomo', 'subClashURI', 'subClashPath', '/mihomo/'),
    ):
        configured_uri = settings.get(uri_key)
        if configured_uri and label != 'mihomo':
            subscription_urls[label] = configured_uri
        elif sub_domain:
            path_part = (settings.get(path_key) or default_path) if label != 'mihomo' else '/mihomo/'
            subscription_urls[label] = f'https://{sub_domain}{path_part}'

    db_inbounds = db_info.get('inbounds') or []
    ovpn_endpoints = []
    if db_inbounds:
        inbounds = []
        for ib_id, tag, remark, proto, port, enable in db_inbounds:
            proto_l = str(proto or '').lower()
            owner = 'Xray'
            if proto_l == 'amneziawg':
                owner = 'Embedded amneziawgnet'
            elif proto_l == 'openvpn':
                owner = f'systemd x-ui-openvpn@{ib_id}.service'
                ovpn_endpoints.append(f'panel/api/inbounds/{ib_id}/ovpn/<client_email>')
            elif tag == 'VLESS-TLS-XHTTP-H2':
                owner = 'Nginx + Xray'
            inbounds.append({
                'tag': remark or tag or proto,
                'proto': f'{proto} {port}' + (' (disabled)' if not enable else ''),
                'owner': owner,
            })
    else:
        inbounds = [
            {
                'tag': 'VLESS-REALITY-XHTTP-H2',
                'proto': f"TCP {layout.get('p0_port', 8443)}",
                'owner': 'Xray',
            },
            {
                'tag': 'VLESS-TLS-XHTTP-H2',
                'proto': 'TCP 443 (Nginx TLS -> 127.0.0.1:19441)',
                'owner': 'Nginx + Xray',
            },
            {
                'tag': 'VLESS-REALITY-VISION',
                'proto': f"TCP {layout.get('p3_port', 9443)}",
                'owner': 'Xray',
            },
        ]
        if vpn_state:
            inbounds.extend([
                {
                    'tag': 'WIREGUARD',
                    'proto': f"UDP {vpn_state.get('wg_port', 51820)} ({vpn_state.get('wg_subnet', DEFAULT_WG_SUBNET)})",
                    'owner': 'Xray',
                },
                {
                    'tag': 'AMNEZIAWG-3.1',
                    'proto': f"UDP {vpn_state.get('awg_port', 29177)} ({vpn_state.get('awg_subnet', DEFAULT_AWG_SUBNET)})",
                    'owner': 'Embedded amneziawgnet',
                },
                {
                    'tag': 'HYSTERIA2',
                    'proto': f"UDP {vpn_state.get('hy2_port', 24443)} (QUIC/TLS h3)",
                    'owner': 'Xray',
                },
            ])

    return {
        'panel_url': panel_url,
        'panel_path': panel_path,
        'panel_gate_enabled': pg_enabled,
        'panel_gate_knock_url': pg_knock_url,
        'web_port': settings.get('webPort'),
        'username': username,
        'password': password,
        'api_token': panel_state.get('api_token'),
        'web_url': web_url,
        'active_placeholder': active_site,
        'subscription_urls': subscription_urls,
        'ovpn_endpoints': ovpn_endpoints,
        'panel_version': panel_version,
        'binary_source': binary_source,
        'consistency_status': (consistency_result or {}).get('status'),
        'signature_verified': bool((consistency_result or {}).get('signature_verified')),
        'inbounds': inbounds,
    }


def format_install_summary(summary):
    """Render a clear human-readable Russian summary block with panel credentials."""
    sep = '=' * 72
    lines = [
        '',
        sep,
        '  3XUI-WORK-SUN — УСТАНОВКА ЗАВЕРШЕНА',
        sep,
        f"  URL панели        : {summary.get('panel_url') or 'см. /var/lib/3xui-work-sun/preview-panel.json'}",
        (
            f"  Секретный вход    : {summary['panel_gate_knock_url']}"
            if summary.get('panel_gate_enabled') and summary.get('panel_gate_knock_url')
            else '  Stealth Panel Gate: выключен (включить: sudo 3xui-work-sun security panel-gate enable)'
        ),
        f"  Loopback порт     : 127.0.0.1:{summary.get('web_port') or '2053'}",
        f"  Логин             : {summary.get('username') or 'см. journalctl -u 3xui-work-sun.service'}",
        f"  Пароль            : {summary.get('password') or 'используется существующий / смените в панели'}",
        f"  API Token         : {summary.get('api_token') or 'не задан'}",
        '',
        f"  Веб-заглушка      : {summary.get('active_placeholder')} ({summary.get('web_url') or '-'})",
    ]
    sub_urls = summary.get('subscription_urls') or {}
    if sub_urls:
        lines.append('  Подписки          :')
        for key, url in sub_urls.items():
            lines.append(f'    - {key:<6}: {url}')
    ovpn_eps = summary.get('ovpn_endpoints') or []
    for ep in ovpn_eps:
        lines.append(f'  OpenVPN .ovpn     : {ep}')
    lines.append('')
    lines.append(f"  Версия x-ui       : {summary.get('panel_version') or '3.12.0-work-sun'}")
    if summary.get('consistency_status'):
        sig_note = 'Ed25519 OK' if summary.get('signature_verified') else 'без подписи'
        lines.append(f"  Консистентность   : {summary['consistency_status']} ({sig_note})")
    inbounds = summary.get('inbounds') or []
    if inbounds:
        lines.append('')
        lines.append(f'  Управляемые Inbounds ({len(inbounds)}):')
        for item in inbounds:
            lines.append(f"    - {item['tag']:<24} {item['proto']} [{item['owner']}]")
    lines.extend([
        '',
        '  Смена заглушки    : sudo 3xui-work-sun web set <site-id> --reload-nginx',
        '  CLI управление    : sudo 3xui-work-sun {core check-update|core update|rollback --list|inbound verify-h2flow}',
        '  ВАЖНО: сохраните логин/пароль и смените стартовый пароль после входа в панель.',
        sep,
        '',
    ])
    return '\n'.join(lines)


def _validate_web_cli_args(argv):
    if not argv or argv[0] not in _ALLOWED_WEB_SUBCOMMANDS:
        raise ValueError(f'unsupported web subcommand: {argv!r}')
    safe_args = [argv[0]]
    for item in argv[1:]:
        token = str(item)
        if token == '--reload-nginx' or _SAFE_SITE_ID_RE.fullmatch(token):
            safe_args.append(token)
        else:
            raise ValueError(f'unsafe web CLI argument: {token!r}')
    return safe_args


def _run_web_cli(repo_root, argv, *, check=True):
    safe_root = _safe_installer_path(repo_root)
    safe_args = _validate_web_cli_args(list(argv))
    env = os.environ.copy()
    env['PYTHONPATH'] = str(safe_root)
    return subprocess.run(
        [sys.executable, '-m', 'web.manager.cli', 'web', *safe_args],
        env=env,
        check=check,
        text=True,
    )


def preflight_system(
    *,
    prefix=OPT_ROOT,
    data_dir=WORK_SUN_DATA,
    backup_root=Path('/var/backups/3xui-work-sun'),
    min_disk_bytes=MIN_DISK_BYTES,
    min_ram_bytes=MIN_RAM_BYTES,
    check_ports=(),
):
    if os.name != 'posix' or os.geteuid() != 0:
        raise RuntimeError('root on Debian 13 or Ubuntu 24.04/26.04 LTS is required')
    host_platform.validate_supported_host()
    if Path('/proc/1/comm').read_text(encoding='utf-8').strip() != 'systemd' or not shutil.which('systemctl'):
        raise RuntimeError('running systemd is required')

    disk_target = prefix.parent if not prefix.exists() else prefix
    if shutil.disk_usage(disk_target).free < min_disk_bytes:
        raise RuntimeError('insufficient disk space (< 512 MiB free)')
    meminfo = Path('/proc/meminfo')
    if meminfo.is_file():
        for line in meminfo.read_text(encoding='utf-8').splitlines():
            if line.startswith('MemAvailable:'):
                avail = int(line.split()[1]) * 1024
                if avail < min_ram_bytes:
                    raise RuntimeError(f'insufficient available RAM ({avail} bytes < {min_ram_bytes})')
                break

    if (data_dir / 'x-ui.db').exists():
        # Verify existing installation journals & take pre-install backup if safe.
        rec = recovery_journal.inspect_system_recovery(data_dir, backup_root=backup_root)
        if rec['recovery_required'] or rec['interrupted_update'] or rec['interrupted_reconcile']:
            raise recovery_journal.RecoveryRequiredError(
                'existing installation is in non-READY state: ' + rec['overall_status']
            )
        recovery_journal.validate_sqlite_integrity(data_dir / 'x-ui.db')

    if check_ports and shutil.which('ss'):
        for port in check_ports:
            out = subprocess.check_output(['ss', '-H', '-ltnup', f'sport = :{port}'], text=True).strip()
            if out and 'nginx' not in out and 'x-ui' not in out:
                raise RuntimeError(f'port {port} occupied by unowned process')


def deploy_work_sun_tree(
    repo_root,
    *,
    opt_root=OPT_ROOT,
    wrapper_bin=WRAPPER_BIN,
    install_all_placeholders=True,
    selected_site=None,
    web_root=WEB_ROOT,
    state_dir=WORK_SUN_DATA,
):
    repo_root = Path(repo_root)
    opt_root = Path(opt_root)
    opt_root.mkdir(mode=0o755, parents=True, exist_ok=True)
    state_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    if os.name == 'posix':
        os.chmod(opt_root, 0o755)
        os.chmod(state_dir, 0o700)

    for rel in ('release', 'configs', 'bin', 'scripts'):
        src = repo_root / rel
        dst = opt_root / rel
        if src.is_dir():
            if dst.exists():
                shutil.rmtree(dst)
            shutil.copytree(src, dst, symlinks=False)

    for manifest_file in ('release-manifest.json', 'release-manifest.json.sig'):
        src_mf = repo_root / manifest_file
        if src_mf.is_file() and not src_mf.is_symlink():
            dst_mf = opt_root / manifest_file
            shutil.copyfile(src_mf, dst_mf)
            dst_mf.chmod(0o644)

    # Copy web manager and placeholders.
    web_dst = opt_root / 'web'
    web_dst.mkdir(mode=0o755, parents=True, exist_ok=True)
    if os.name == 'posix':
        os.chmod(web_dst, 0o755)
    for item in ('__init__.py', 'README.md', 'manager'):
        src = repo_root / 'web' / item
        dst = web_dst / item
        if src.is_dir():
            if dst.exists():
                shutil.rmtree(dst)
            shutil.copytree(src, dst, symlinks=False)
        elif src_is_file := src.is_file():
            shutil.copyfile(src, dst)
            dst.chmod(0o644)

    ph_src = repo_root / 'web' / 'placeholders'
    ph_dst = web_dst / 'placeholders'
    ph_dst.mkdir(mode=0o755, parents=True, exist_ok=True)
    if os.name == 'posix':
        os.chmod(ph_dst, 0o755)
    reg = json.loads((ph_src / 'registry.json').read_text(encoding='utf-8'))
    shutil.copyfile(ph_src / 'registry.json', ph_dst / 'registry.json')
    (ph_dst / 'registry.json').chmod(0o644)

    default_site = reg.get('defaultSite', 'xonix')
    site_to_activate = selected_site or default_site
    for entry in reg.get('sites', []):
        sid = entry['id']
        if install_all_placeholders or sid == site_to_activate or sid == default_site:
            src_dir = ph_src / entry['directory']
            dst_dir = ph_dst / entry['directory']
            if dst_dir.exists():
                shutil.rmtree(dst_dir)
            shutil.copytree(src_dir, dst_dir, symlinks=False)

    cli_py = opt_root / 'web' / 'manager' / 'cli.py'
    if not cli_py.is_file():
        raise RuntimeError(f'missing web manager CLI at {cli_py}')

    wrapper_bin = Path(wrapper_bin)
    wrapper_bin.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
    if os.name == 'posix':
        os.chmod(wrapper_bin.parent, 0o755)
        for sub_root, sub_dirs, sub_files in os.walk(opt_root):
            os.chmod(sub_root, 0o755)
            for fname in sub_files:
                fpath = Path(sub_root) / fname
                mode = os.stat(fpath).st_mode & 0o777
                if mode & 0o111 or fname == '3xui-work-sun' or fname.endswith('.sh'):
                    os.chmod(fpath, 0o755)
                else:
                    os.chmod(fpath, 0o644)
    wrapper_script = (
        '#!/bin/sh\n'
        'set -eu\n'
        f'PYTHONPATH="{opt_root}${{PYTHONPATH:+:$PYTHONPATH}}"\n'
        'export PYTHONPATH\n'
        f'exec "{sys.executable}" -m web.manager.cli "$@"\n'
    ).encode('utf-8')
    tmp_wrapper = wrapper_bin.parent / f'.3xui-work-sun.tmp-{os.getpid()}'
    tmp_wrapper.write_bytes(wrapper_script)
    tmp_wrapper.chmod(0o755)
    os.replace(tmp_wrapper, wrapper_bin)

    # Activate placeholder into /var/www/3xui-work-sun/active using web manager.
    env = os.environ.copy()
    env['PYTHONPATH'] = str(opt_root)
    subprocess.run(
        [
            sys.executable, '-m', 'web.manager.cli', 'web', 'set', site_to_activate,
            '--web-root', str(web_root),
            '--state-file', str(state_dir / 'web-state.json'),
            '--registry', str(ph_dst / 'registry.json'),
            '--placeholders-dir', str(ph_dst),
        ],
        env=env,
        check=True,
    )
    return site_to_activate


def _sync_manifest_to_opt(manifest_path, *, opt_root=OPT_ROOT, repo_root=None):
    """Copy verified manifest_path (and sibling .sig if present) into opt_root without following symlinks."""
    if not manifest_path:
        return False
    raw_mf = Path(manifest_path)
    if raw_mf.is_symlink():
        raise RuntimeError(f'missing or symlink release manifest: {raw_mf}')
    src_mf = _safe_installer_path(raw_mf, extra_roots=(repo_root,) if repo_root else ())
    if src_mf.is_symlink() or not src_mf.is_file():
        raise RuntimeError(f'missing or symlink release manifest: {src_mf}')
    opt_dir = Path(opt_root)
    opt_dir.mkdir(mode=0o755, parents=True, exist_ok=True)
    dst_mf = opt_dir / 'release-manifest.json'
    if dst_mf.is_symlink():
        raise RuntimeError(f'refusing to overwrite symlink manifest target: {dst_mf}')
    copied = False
    if not dst_mf.exists() or src_mf.resolve() != dst_mf.resolve():
        shutil.copyfile(src_mf, dst_mf)
        dst_mf.chmod(0o644)
        copied = True
    src_sig = src_mf.with_name(src_mf.name + '.sig')
    if src_sig.is_symlink():
        raise RuntimeError(f'symlink release manifest signature refused: {src_sig}')
    if src_sig.is_file():
        dst_sig = opt_dir / 'release-manifest.json.sig'
        if dst_sig.is_symlink():
            raise RuntimeError(f'refusing to overwrite symlink signature target: {dst_sig}')
        if not dst_sig.exists() or src_sig.resolve() != dst_sig.resolve():
            shutil.copyfile(src_sig, dst_sig)
            dst_sig.chmod(0o644)
    return copied


def install_systemd_templates(repo_root, *, systemd_dir=SYSTEMD_DIR):
    src_dir = Path(repo_root) / 'configs' / 'systemd'
    systemd_dir = Path(systemd_dir)
    if not src_dir.is_dir():
        return []
    installed = []
    for unit in sorted(src_dir.glob('*.service')):
        if unit.name == '3xui-work-sun-reverse-bridge.service':
            continue
        dst = systemd_dir / unit.name
        shutil.copyfile(unit, dst)
        dst.chmod(0o644)
        installed.append(dst)
    if shutil.which('systemctl') and systemd_dir == SYSTEMD_DIR:
        subprocess.run(['systemctl', 'daemon-reload'], check=True)
    return installed


def install_openvpn_errorfree_binary(
    repo_root,
    *,
    manifest_path=None,
    release_tag=DEFAULT_RELEASE_TAG,
    github_repo=DEFAULT_GITHUB_REPO,
    dest_path=OPENVPN_ERRORFREE_BIN,
    config_dir=OPENVPN_CONFIG_DIR,
):
    """Download, verify SHA-256 + ELF64, and install /usr/local/sbin/openvpn-errorfree from release."""
    repo_root = _safe_installer_path(repo_root)
    release_tag = _validate_release_tag(release_tag)
    github_repo = _validate_github_repo(github_repo)
    mpath = _safe_installer_path(
        manifest_path or (repo_root / 'release-manifest.json'),
        extra_roots=(repo_root,),
    )
    if mpath.is_symlink() or not mpath.is_file():
        return None
    manifest = json.loads(mpath.read_text(encoding='utf-8'))
    comp = (manifest.get('components') or {}).get('openvpn-errorfree')
    if not isinstance(comp, dict):
        return None
    arch = detect_host_arch()
    asset_name = f'openvpn-errorfree-linux-{arch}'
    expected_sha = (comp.get('assets') or {}).get(asset_name) or (comp.get('sha256') if arch == 'amd64' else None)
    if not expected_sha:
        return None
    tag = (manifest.get('git') or {}).get('releaseTag') or release_tag
    tag = _validate_release_tag(tag)

    config_dir = Path(config_dir)
    config_dir.mkdir(mode=0o755, parents=True, exist_ok=True)

    dest = Path(dest_path)
    if dest.is_symlink():
        raise RuntimeError(f'refusing to overwrite symlink binary target: {dest}')
    if dest.is_file() and contract.sha256_file(dest) == expected_sha:
        dest.chmod(0o755)
        return 'already-installed'

    dest.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
    tmp_bin = dest.parent / f'.{dest.name}.tmp-{os.getpid()}'
    url = f'https://github.com/{github_repo}/releases/download/{tag}/{asset_name}'
    opener = urllib.request.build_opener(_HttpsAssetRedirectHandler())
    dl_req = urllib.request.Request(
        url,
        headers={
            'Accept': 'application/octet-stream',
            'User-Agent': '3xui-work-sun-installer',
        },
    )
    received = 0
    try:
        with opener.open(dl_req, timeout=60) as resp, tmp_bin.open('wb') as handle:
            for chunk in iter(lambda: resp.read(1024 * 1024), b''):
                received += len(chunk)
                if received > MAX_PANEL_BINARY_BYTES:
                    raise RuntimeError('downloaded openvpn-errorfree binary exceeds size limit')
                handle.write(chunk)
        contract.check_elf64_arch(tmp_bin, arch)
        actual_sha = contract.sha256_file(tmp_bin)
        if actual_sha != expected_sha:
            raise RuntimeError(
                f'openvpn-errorfree SHA256 mismatch: expected {expected_sha}, got {actual_sha}'
            )
        tmp_bin.chmod(0o755)
        os.replace(tmp_bin, dest)
        return 'release-https'
    finally:
        if tmp_bin.exists():
            tmp_bin.unlink()


def write_installed_release_record(
    *,
    manifest_path=None,
    state_dir=WORK_SUN_DATA,
    active_site='xonix',
    panel_version=None,
):
    state_dir = _safe_installer_path(state_dir)
    state_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    manifest = {}
    manifest_sha = None
    if manifest_path:
        mpath = _safe_installer_path(manifest_path)
        if not mpath.is_symlink() and mpath.is_file():
            raw = mpath.read_bytes()
            manifest = json.loads(raw.decode('utf-8'))
            manifest_sha = contract.sha256_bytes(raw)
    components = dict(manifest.get('components', {
        'x-ui': {'version': contract.PINNED_VERSIONS['x-ui']},
        'xray': {'version': contract.PINNED_VERSIONS['xray']},
        'amneziawg-go': {'version': contract.PINNED_VERSIONS['amneziawg-go']},
        'awg': {'version': contract.PINNED_VERSIONS['awg']},
        'nginx': {'version': contract.PINNED_VERSIONS['nginx']},
    }))
    if panel_version and 'x-ui' in components:
        components['x-ui'] = {**components['x-ui'], 'version': panel_version}
    record = {
        'schemaVersion': 1,
        'project': contract.PROJECT_NAME,
        'version': panel_version or manifest.get('version', '3.12.0-work-sun'),
        'releaseStatus': manifest.get('releaseStatus', 'CANDIDATE'),
        'manifestSha256': manifest_sha,
        'components': components,
        'activePlaceholder': active_site,
        'installedAtUtc': recovery_journal.utc_now_iso(),
    }
    out = state_dir / 'installed-release.json'
    recovery_journal.atomic_write_json(out, record, mode=0o600, embed_integrity=True, write_sidecar=True)
    return out


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('--repo-root', type=Path, default=REPO_ROOT)
    parser.add_argument('--web-site', '--web-placeholder', dest='web_site',
                        help='activate specific placeholder site ID')
    parser.add_argument('--domain', help='primary domain for decoy, P1 TLS, and panel path')
    parser.add_argument('--subscription-domain', '--sub-domain', dest='subscription_domain',
                        help='dedicated subscription domain for strict two-domain mode')
    parser.add_argument('--acme-email', help='contact email for Let\'s Encrypt SAN certificate')
    parser.add_argument('--public-bind', metavar='IPV4',
                        help='explicit public IPv4 listener (auto-detected from DNS when omitted)')
    parser.add_argument('--public-bind-ipv6', metavar='IPV6',
                        help='explicit public IPv6 listener (dual-stack, optional)')
    parser.add_argument('--ipv6', choices=('auto', 'enable', 'disable'), default='auto',
                        help='IPv6 mode (default: auto)')
    parser.add_argument('--awg-subnet', help=f'AmneziaWG subnet (default: {DEFAULT_AWG_SUBNET})')
    parser.add_argument('--panel-inbounds', action='store_true',
                        help='enable strict native panel ownership of 6 inbounds (default)')
    parser.add_argument('--migrate-panel-inbounds', action='store_true',
                        help='opt-in handoff of an existing standalone installation')
    parser.add_argument('--vless-only', action='store_true',
                        help='keep legacy 3-VLESS + standalone AWG layout (requires /30 --awg-subnet)')
    parser.add_argument('--dry-run', action='store_true',
                        help='validate environment and arguments without modifying the system')
    parser.add_argument('--install-all-placeholders', action='store_true', default=True)
    parser.add_argument('--list-placeholders', action='store_true')
    parser.add_argument('--set-placeholder', help='switch active placeholder on installed host')
    parser.add_argument('--repair-placeholders', action='store_true')
    parser.add_argument('--rollback-placeholder', action='store_true')
    parser.add_argument('--manifest', type=Path)
    parser.add_argument('--panel-binary', type=Path,
                        help='explicit local x-ui-linux-amd64 H01 binary path')
    parser.add_argument('--version', default=os.environ.get('XUI_VERSION', ''),
                        help='Target release tag or "latest" (defaults to XUI_VERSION env or --release-tag)')
    parser.add_argument('--release-tag', default=DEFAULT_RELEASE_TAG,
                        help='GitHub Release tag for automatic H01 x-ui binary download')
    parser.add_argument('--github-repo', default=DEFAULT_GITHUB_REPO,
                        help='GitHub owner/repo for release binary download')
    parser.add_argument('--no-print-credentials', action='store_true',
                        help='suppress readable credentials summary at the end of installation')
    parser.add_argument('--skip-panel-install', action='store_true',
                        help='deploy web/CLI/systemd templates without invoking preview_install.py')
    parser.add_argument('--no-openvpn', action='store_true',
                        help='skip OpenVPN (Error-Free) starter inbound provisioning')
    parser.add_argument('--openvpn-port', type=int, default=41194,
                        help='preferred UDP port for OpenVPN (Error-Free) inbound')
    parser.add_argument('--no-starter-inbounds', action='store_true',
                        help='skip optional starter h2Flow and OpenVPN inbounds')
    parser.add_argument('--expose-legacy-ports', dest='expose_legacy_ports', action='store_true', default=False,
                        help='expose legacy non-443 REALITY TCP ports (8443/9443) publicly')
    parser.add_argument('--hide-legacy-ports', dest='expose_legacy_ports', action='store_false',
                        help='keep non-443 REALITY TCP ports loopback-only behind unified :443 contour (default)')
    parser.add_argument('--udp-443-hysteria2', dest='udp_443_hysteria2', action='store_true', default=True,
                        help='redirect external UDP 443 -> Hysteria2 UDP port (default)')
    parser.add_argument('--no-udp-443-hysteria2', dest='udp_443_hysteria2', action='store_false',
                        help='disable external UDP 443 redirect for Hysteria2')
    parser.add_argument('--role', choices=('server', 'ru-relay', 'reverse-bridge'), default='server',
                        help='node role: server (full panel + VPN), ru-relay (:443 transit), or reverse-bridge (NAT bridge)')
    parser.add_argument('--bundle', '--reverse-bundle', dest='reverse_bundle',
                        help='bridge pairing bundle (bridge-bundle.json or "-" for stdin) for --role reverse-bridge')
    parser.add_argument('--xray-archive', type=Path, default=None,
                        help='optional local verified Xray-core v26.11.9 .zip archive for --role reverse-bridge')
    parser.add_argument('--upstream',
                        help='upstream server host[:port] for --role ru-relay (e.g. vpn.example.com:443)')
    parser.add_argument('--relay-trusttunnel', action='store_true', default=False,
                        help='also relay TrustTunnel L4 ports (28443/tcp, 28445/tcp+udp, 28446/tcp) in --role ru-relay')
    parser.add_argument('--finalmask-preset', choices=('none', 'tlshello-6-98', 'tlshello-0-len'), default='none',
                        help='optional client-side subJsonFinalMask preset')
    parser.add_argument('--udphop-range',
                        help='optional Hysteria2 UDP port-hopping range (<start>-<end>) for subJsonFinalMask')
    args, passthrough = parser.parse_known_args()

    requested_version = _validate_version_selector(args.version) if str(args.version or '').strip() else ''

    repo_root = args.repo_root.resolve()
    if args.list_placeholders:
        raise SystemExit(_run_web_cli(repo_root, ['list'], check=False).returncode)
    if args.set_placeholder:
        raise SystemExit(_run_web_cli(repo_root, ['set', args.set_placeholder, '--reload-nginx'], check=False).returncode)
    if args.repair_placeholders:
        raise SystemExit(_run_web_cli(repo_root, ['repair', '--reload-nginx'], check=False).returncode)
    if args.rollback_placeholder:
        raise SystemExit(_run_web_cli(repo_root, ['rollback', '--reload-nginx'], check=False).returncode)

    preflight_system()
    if args.role == 'ru-relay':
        if not args.domain or not args.upstream:
            raise ValueError('--role ru-relay requires --domain <fqdn> and --upstream <host[:port]>')
        res = ru_relay.install_ru_relay(
            domain=args.domain,
            upstream=args.upstream,
            sub_domain=args.subscription_domain,
            listen_v4=args.public_bind,
            listen_v6=args.public_bind_ipv6,
            relay_udp_443=bool(args.udp_443_hysteria2),
            relay_trusttunnel=bool(args.relay_trusttunnel),
            dry_run=bool(args.dry_run),
        )
        print(json.dumps(res, indent=2))
        return

    if args.role == 'reverse-bridge':
        if not args.reverse_bundle:
            raise ValueError('--role reverse-bridge requires --bundle <bridge-bundle.json>')
        res = reverse_bridge_node.install_reverse_bridge(
            bundle_arg=args.reverse_bundle,
            repo_root=repo_root,
            manifest_path=args.manifest,
            xray_archive=args.xray_archive,
            dry_run=bool(args.dry_run),
        )
        print(json.dumps(res, indent=2))
        return

    active_site = resolve_placeholder_site(repo_root, args.web_site)
    cmd = None
    if not args.skip_panel_install:
        active_site, cmd = build_preview_install_cmd(repo_root, args, passthrough)

    if args.dry_run:
        print(json.dumps({
            'status': 'DRY_RUN_OK',
            'project': contract.PROJECT_NAME,
            'active_placeholder': active_site,
            'requested_version': requested_version or _validate_release_tag(args.release_tag),
            'openvpn_enabled': not (args.no_openvpn or args.no_starter_inbounds),
            'openvpn_port': args.openvpn_port,
            'command': cmd,
        }, indent=2))
        return

    resolved_release_tag = _validate_release_tag(args.release_tag)
    manifest_dir_guard = None
    manifest_path = args.manifest or (repo_root / 'release-manifest.json')
    if requested_version:
        resolved_release_tag = resolve_release_version(
            requested_version,
            github_repo=args.github_repo,
            fallback_tag=resolved_release_tag,
        )
        if args.manifest is None and not args.skip_panel_install:
            manifest_dir_guard = tempfile.TemporaryDirectory(prefix='3xui-work-sun-manifest-')
            fetched_manifest, _, _ = fetch_signed_release_manifest(
                args.github_repo,
                resolved_release_tag,
                Path(manifest_dir_guard.name),
                pubkey_path=repo_root / contract.DEFAULT_SIGNING_PUBKEY_REL,
            )
            manifest_path = fetched_manifest

    try:
        active_site = deploy_work_sun_tree(
            repo_root,
            install_all_placeholders=args.install_all_placeholders,
            selected_site=active_site,
        )
        if manifest_path is not None and (Path(manifest_path).is_file() or Path(manifest_path).is_symlink()):
            _sync_manifest_to_opt(manifest_path, opt_root=OPT_ROOT, repo_root=repo_root)
        install_systemd_templates(repo_root)

        install_started_epoch = int(time.time())
        panel_version = '3.12.0-work-sun'
        binary_source = None
        if cmd is not None:
            has_custom_components = any(
                item == '--components' or item.startswith('--components=') for item in passthrough
            )
            if has_custom_components:
                subprocess.run(cmd, check=True)
                binary_source = 'custom-components'
            else:
                with tempfile.TemporaryDirectory(prefix='3xui-work-sun-components-') as scratch:
                    staged_dir, panel_version, binary_source = stage_work_sun_components(
                        repo_root,
                        Path(scratch),
                        manifest_path=manifest_path,
                        panel_binary=args.panel_binary,
                        release_tag=resolved_release_tag,
                        github_repo=args.github_repo,
                    )
                    subprocess.run([*cmd, '--components', str(staged_dir)], check=True)

        if not args.skip_panel_install:
            install_openvpn_errorfree_binary(
                repo_root,
                manifest_path=manifest_path,
                release_tag=resolved_release_tag,
                github_repo=args.github_repo,
            )

        if (
            not args.skip_panel_install
            and not args.migrate_panel_inbounds
            and '--test-mode' not in passthrough
            and (LEGACY_DATA / 'x-ui.db').is_file()
        ):
            security_hardening.harden_endpoints(
                db_path=LEGACY_DATA / 'x-ui.db',
                state_dir=LEGACY_DATA,
            )
            if args.finalmask_preset != 'none' or args.udphop_range:
                finalmask_presets.apply_finalmask(
                    args.finalmask_preset,
                    udphop_range=args.udphop_range,
                    db_path=LEGACY_DATA / 'x-ui.db',
                )

        write_installed_release_record(
            manifest_path=manifest_path,
            active_site=active_site,
            panel_version=panel_version,
        )
        _run_web_cli(repo_root, ['verify'])
        if (LEGACY_DATA / 'x-ui.db').is_file():
            recovery_journal.validate_sqlite_integrity(LEGACY_DATA / 'x-ui.db')

        consistency_result = None
        installed_manifest = OPT_ROOT / 'release-manifest.json'
        installed_sig = OPT_ROOT / 'release-manifest.json.sig'
        installed_pubkey = OPT_ROOT / contract.DEFAULT_SIGNING_PUBKEY_REL
        if (
            not args.skip_panel_install
            and panel_version in ('3.12.0-work-sun', '3.11.0-work-sun')
            and installed_manifest.is_file()
            and installed_sig.is_file()
            and installed_pubkey.is_file()
        ):
            scripts_dir = str(repo_root / 'scripts')
            if scripts_dir not in sys.path:
                sys.path.insert(0, scripts_dir)
            import verify_release_consistency as vrc
            consistency_result = vrc.verify_installed(
                manifest_path=installed_manifest,
                sig_path=installed_sig,
                pubkey_path=installed_pubkey,
                installed_json=WORK_SUN_DATA / 'installed-release.json',
                prefix=OPT_ROOT,
                data_dir=WORK_SUN_DATA,
                web_active=WEB_ROOT / 'active',
                systemd_unit='3xui-work-sun.service',
                require_signature=True,
            )

        print(json.dumps({
            'status': 'INSTALLED',
            'project': contract.PROJECT_NAME,
            'release_tag': resolved_release_tag,
            'active_placeholder': active_site,
            'panel_version': panel_version,
            'binary_source': binary_source,
            'consistency': (consistency_result or {}).get('status'),
            'signature_verified': bool((consistency_result or {}).get('signature_verified')),
            'wrapper': str(WRAPPER_BIN),
            'installed_release': str(WORK_SUN_DATA / 'installed-release.json'),
        }, indent=2))

        if not args.skip_panel_install and not args.no_print_credentials:
            summary = collect_install_summary(
                data_dir=LEGACY_DATA,
                active_site=active_site,
                panel_version=panel_version,
                binary_source=binary_source,
                consistency_result=consistency_result,
                install_started_epoch=install_started_epoch,
            )
            print(format_install_summary(summary))
    finally:
        if manifest_dir_guard is not None:
            manifest_dir_guard.cleanup()


if __name__ == '__main__':
    try:
        main()
    except Exception as exc:
        print(f'INSTALL_FAILED: {exc}', file=sys.stderr)
        raise SystemExit(1)
