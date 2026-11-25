#!/usr/bin/env python3
"""Universal Debian 13 installer orchestrator for 3xui-work-sun (6-inbound + WEB-13)."""
import argparse
import ipaddress
import json
import os
from pathlib import Path
import platform
import shutil
import socket
import subprocess
import sys
import time

REPO_ROOT = Path(__file__).resolve().parents[1]
RELEASE_DIR = REPO_ROOT / 'release'
if str(RELEASE_DIR) not in sys.path:
    sys.path.insert(0, str(RELEASE_DIR))

import backup_candidate as backup
import recovery_journal
import release_contract as contract


OPT_ROOT = Path('/opt/3xui-work-sun')
WRAPPER_BIN = Path('/usr/local/bin/3xui-work-sun')
WORK_SUN_DATA = Path('/var/lib/3xui-work-sun')
LEGACY_DATA = Path('/var/lib/3xui-pro-fork')
WEB_ROOT = Path('/var/www/3xui-work-sun')
SYSTEMD_DIR = Path('/etc/systemd/system')
MIN_DISK_BYTES = 512 * 1024 * 1024
MIN_RAM_BYTES = 128 * 1024 * 1024
DEFAULT_AWG_SUBNET = '10.88.32.0/24'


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
    if acme_email:
        cmd.extend(['--acme-email', acme_email])

    cmd.extend(['--web-site', active_site])
    cmd.extend(passthrough_list)
    return active_site, cmd


def _run_web_cli(repo_root, argv, *, check=True):
    env = os.environ.copy()
    env['PYTHONPATH'] = str(repo_root)
    return subprocess.run(
        [sys.executable, '-m', 'web.manager.cli', 'web', *argv],
        env=env,
        check=check,
        text=True,
    )


def preflight_system(
    *,
    prefix=OPT_ROOT,
    data_dir=LEGACY_DATA,
    backup_root=Path('/var/backups/3xui-pro-fork'),
    min_disk_bytes=MIN_DISK_BYTES,
    min_ram_bytes=MIN_RAM_BYTES,
    check_ports=(),
):
    if os.name != 'posix' or os.geteuid() != 0:
        raise RuntimeError('root on Debian 13 amd64 is required')
    if platform.machine() != 'x86_64':
        raise RuntimeError(f'unsupported architecture: {platform.machine()} (x86_64 required)')
    os_release = Path('/etc/os-release')
    if not os_release.is_file():
        raise RuntimeError('missing /etc/os-release')
    info = dict(
        line.split('=', 1) for line in os_release.read_text(encoding='utf-8').splitlines() if '=' in line
    )
    if info.get('ID', '').strip('"') != 'debian' or info.get('VERSION_ID', '').strip('"') != '13':
        raise RuntimeError('Debian 13 is required')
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


def install_systemd_templates(repo_root, *, systemd_dir=SYSTEMD_DIR):
    src_dir = Path(repo_root) / 'configs' / 'systemd'
    systemd_dir = Path(systemd_dir)
    if not src_dir.is_dir():
        return []
    installed = []
    for unit in sorted(src_dir.glob('*.service')):
        dst = systemd_dir / unit.name
        shutil.copyfile(unit, dst)
        dst.chmod(0o644)
        installed.append(dst)
    if shutil.which('systemctl') and systemd_dir == SYSTEMD_DIR:
        subprocess.run(['systemctl', 'daemon-reload'], check=True)
    return installed


def write_installed_release_record(
    *,
    manifest_path=None,
    state_dir=WORK_SUN_DATA,
    active_site='xonix',
):
    state_dir = Path(state_dir)
    state_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    manifest = {}
    manifest_sha = None
    if manifest_path and Path(manifest_path).is_file():
        raw = Path(manifest_path).read_bytes()
        manifest = json.loads(raw.decode('utf-8'))
        manifest_sha = contract.sha256_bytes(raw)
    record = {
        'schemaVersion': 1,
        'project': contract.PROJECT_NAME,
        'version': manifest.get('version', '3.11.0-work-sun'),
        'releaseStatus': manifest.get('releaseStatus', 'CANDIDATE'),
        'manifestSha256': manifest_sha,
        'components': manifest.get('components', {
            'x-ui': {'version': contract.PINNED_VERSIONS['x-ui']},
            'xray': {'version': contract.PINNED_VERSIONS['xray']},
            'amneziawg-go': {'version': contract.PINNED_VERSIONS['amneziawg-go']},
            'awg': {'version': contract.PINNED_VERSIONS['awg']},
            'nginx': {'version': contract.PINNED_VERSIONS['nginx']},
        }),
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
    parser.add_argument('--skip-panel-install', action='store_true',
                        help='deploy web/CLI/systemd templates without invoking preview_install.py')
    args, passthrough = parser.parse_known_args()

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
    active_site = resolve_placeholder_site(repo_root, args.web_site)
    cmd = None
    if not args.skip_panel_install:
        active_site, cmd = build_preview_install_cmd(repo_root, args, passthrough)

    if args.dry_run:
        print(json.dumps({
            'status': 'DRY_RUN_OK',
            'project': contract.PROJECT_NAME,
            'active_placeholder': active_site,
            'command': cmd,
        }, indent=2))
        return

    active_site = deploy_work_sun_tree(
        repo_root,
        install_all_placeholders=args.install_all_placeholders,
        selected_site=active_site,
    )
    install_systemd_templates(repo_root)

    if cmd is not None:
        subprocess.run(cmd, check=True)
        for subdir in ('panel', 'awg'):
            src_sub = Path('/opt/3xui-pro-fork') / subdir
            dst_sub = OPT_ROOT / subdir
            if src_sub.is_dir() and not src_sub.is_symlink():
                if dst_sub.exists():
                    shutil.rmtree(dst_sub)
                shutil.copytree(src_sub, dst_sub, symlinks=False)

    manifest_path = args.manifest or (repo_root / 'release-manifest.json')
    write_installed_release_record(manifest_path=manifest_path, active_site=active_site)
    _run_web_cli(repo_root, ['verify'])
    if (LEGACY_DATA / 'x-ui.db').is_file():
        recovery_journal.validate_sqlite_integrity(LEGACY_DATA / 'x-ui.db')
    print(json.dumps({
        'status': 'INSTALLED',
        'project': contract.PROJECT_NAME,
        'active_placeholder': active_site,
        'wrapper': str(WRAPPER_BIN),
        'installed_release': str(WORK_SUN_DATA / 'installed-release.json'),
    }, indent=2))


if __name__ == '__main__':
    try:
        main()
    except Exception as exc:
        print(f'INSTALL_FAILED: {exc}', file=sys.stderr)
        raise SystemExit(1)
