#!/usr/bin/env python3
"""Read-only ownership checks for a future constrained candidate upgrade.

No service stop, replacement, migration or rollback is performed here.
"""
import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import sys

ROOT = Path(__file__).resolve().parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
import host_platform


PREFIX = Path('/opt/3xui-work-sun')
DATA = Path('/var/lib/3xui-work-sun')
UNITS = {
    '3xui-work-sun.service': 'c66eefd452959a1bc1746846dc83f341e30881162f7f9d2ad69aad7ce4037984',
    '3xui-work-sun-awg.service': '326e46917054d8351738d6c15937d012952959a691f9d7559fcfc2482ee65c8a',
}
BASELINE_SCRIPTS = {
    'awg/awg_service.py': 'fd2b9a8694ba067bafb83202e755fe685f699197fffe1e280266b6dd7a07938a',
    'awg/config_candidate.py': 'db1c55707a0fcf1b3557a8a91ffab4dc9d4f900c1f6d4d63371320a733a06a7b',
}
PINNED_FILES = {
    'panel/x-ui': 'fb7b3776334fce69299f90168c8c31377b69f89c7787088e6dbf561d07b3d345',
    'panel/bin/xray-linux-amd64': 'e87bce586acdb9136aa5b1f1d9c8db9f1ea1d145b6d86368c7f6f662f9f6a66d',
    'panel/bin/geoip.dat': 'a6271d3c96361d96156e6d3f7cf1550ef21b00d2f951deb772f464db91e89ac5',
    'panel/bin/geosite.dat': 'e16ee9af893247f9c8b15c5259e5c0a6ae491b85ee351c22f1954e696ebb8997',
    'awg/awg': 'a604430b4b85e1cfb2e5a9fbd3ca0219e5cd1a0a0173243c0a4201332b522d28',
    'awg/amneziawg-go': 'fdfee29667271d584be54459a100c53e91772ca55585d3f214d173d98ef13b59',
}
V1_0_0_PANEL_SHA256 = '528593fe3d117df91dd82fbd1ff5eb85676cad488e9f38f0b57b12f158b7ec6d'
WORK_SUN_PANEL_SHA256 = '661a47a75bae7a661b53e574565718cb4f325dca721f74b87e45da9f64f7a4dc'
V1_5_0_RC1_PANEL_SHA256 = '23b8fad9ee65c307c469264f5a78fe4199a6e10d509c0ff738655355e5ec313b'
ALLOWED_PANEL_SHA256S = frozenset({
    PINNED_FILES['panel/x-ui'],
    V1_0_0_PANEL_SHA256,
    WORK_SUN_PANEL_SHA256,
    V1_5_0_RC1_PANEL_SHA256,
})


def _manifest_panel_sha256s():
    """Return panel/x-ui SHA-256 entries from local release-manifest.json if present."""
    found = set()
    for base in (Path(__file__).resolve().parents[1], Path('/opt/3xui-work-sun')):
        mpath = base / 'release-manifest.json'
        if not mpath.is_file() or mpath.is_symlink():
            continue
        try:
            data = json.loads(mpath.read_text(encoding='utf-8'))
        except (OSError, ValueError):
            continue
        sha_val = (data.get('artifactFiles') or {}).get('panel/x-ui')
        if isinstance(sha_val, str) and len(sha_val) == 64:
            found.add(sha_val)
        xui_assets = ((data.get('components') or {}).get('x-ui') or {}).get('assets') or {}
        for val in xui_assets.values():
            if isinstance(val, str) and len(val) == 64:
                found.add(val)
    return found


DYNAMIC_GEODATA_FILES = frozenset({'panel/bin/geoip.dat', 'panel/bin/geosite.dat'})
PINNED_ARM64_XRAY_ARCHIVE_SHA256 = '64ed6858982a7f5eb85d88b811089063bd4f17561f4c8f44e0f1dc8e6f6430be'


def _is_sha256_hex(val):
    return isinstance(val, str) and len(val) == 64 and all(c in '0123456789abcdef' for c in val)


def matches_pinned_files(files_map, extra_panel_sha256s=(), *, arch='amd64', sources=None):
    if not isinstance(files_map, dict):
        return False
    norm_arch = host_platform.normalize_arch(arch)
    allowed = ALLOWED_PANEL_SHA256S | _manifest_panel_sha256s() | set(extra_panel_sha256s)
    if norm_arch == 'arm64':
        expected_keys = {
            'panel/x-ui',
            'panel/bin/xray-linux-arm64',
            'panel/bin/geoip.dat',
            'panel/bin/geosite.dat',
        }
        if set(files_map.keys()) != expected_keys:
            return False
        if files_map.get('panel/x-ui') not in allowed:
            return False
        if not _is_sha256_hex(files_map.get('panel/bin/xray-linux-arm64')):
            return False
        if any(not _is_sha256_hex(files_map.get(k)) for k in DYNAMIC_GEODATA_FILES):
            return False
        if isinstance(sources, dict):
            xray_src = sources.get('xray')
            if not isinstance(xray_src, dict) or xray_src.get('sha256') != PINNED_ARM64_XRAY_ARCHIVE_SHA256:
                return False
        return True
    if set(files_map.keys()) != set(PINNED_FILES.keys()):
        return False
    if files_map.get('panel/x-ui') not in allowed:
        return False
    for k, v in PINNED_FILES.items():
        if k == 'panel/x-ui':
            continue
        if k in DYNAMIC_GEODATA_FILES:
            if not _is_sha256_hex(files_map.get(k)):
                return False
        elif files_map.get(k) != v:
            return False
    return True


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def regular_root_file(path, private=False):
    st = path.lstat()
    if not stat.S_ISREG(st.st_mode) or st.st_uid != 0 or st.st_mode & 0o022 or (private and st.st_mode & 0o077):
        raise RuntimeError('untrusted file: ' + str(path))


def root_dir(path, private=False):
    st = path.lstat()
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != 0 or st.st_mode & 0o022 or (private and st.st_mode & 0o077):
        raise RuntimeError('untrusted directory: ' + str(path))


def service_properties(unit):
    output = subprocess.check_output(['systemctl', 'show', unit, '--property=FragmentPath',
        '--property=DropInPaths', '--property=MainPID', '--property=NeedDaemonReload',
        '--property=ActiveState'], text=True, timeout=15)
    return dict(line.split('=', 1) for line in output.splitlines() if '=' in line)


def inspect_installed(candidate_manifest, *, require_standalone_awg=True):
    """Refuse anything outside the exact BUILD-ALL-04 tuple and units.

    This read-only inspection is a prerequisite, not a durable ownership proof.
    """
    if candidate_manifest.get('panel') not in ('3.11.0', '3.11.0-work-sun', '3.12.0', '3.12.0-work-sun') or (
            candidate_manifest.get('xray'), candidate_manifest.get('awg_runtime'),
            candidate_manifest.get('awg_tools')) != ('26.11.9', '3.1.20260828', '3.1.20260812'):
        raise RuntimeError('unsupported component tuple')
    files_map = candidate_manifest.get('files') or {}
    inferred_arch = candidate_manifest.get('arch') or (
        'arm64' if 'panel/bin/xray-linux-arm64' in files_map else 'amd64'
    )
    target_arch = host_platform.normalize_arch(inferred_arch)
    if target_arch == 'arm64' and require_standalone_awg:
        raise RuntimeError('standalone AWG is not supported on arm64')
    if not matches_pinned_files(files_map, arch=target_arch, sources=candidate_manifest.get('sources')):
        raise RuntimeError('component manifest does not match the pinned baseline')
    root_dir(PREFIX)
    private_dirs = (DATA, DATA / 'awg') if require_standalone_awg else (DATA,)
    for path in private_dirs:
        root_dir(path, private=True)
    for path in (PREFIX / 'panel', PREFIX / 'panel/bin', PREFIX / 'awg'):
        root_dir(path)
    regular_root_file(DATA / 'x-ui.db', private=True)
    if require_standalone_awg:
        for name in ('server.setconf', 'client.conf', 'metadata.json'):
            regular_root_file(DATA / 'awg' / name, private=True)
    installed = {}
    arm64_machine = host_platform.elf64_machine_bytes('arm64') if target_arch == 'arm64' else None
    for name, expected in candidate_manifest['files'].items():
        path = PREFIX / name
        regular_root_file(path)
        if sha(path) != expected:
            raise RuntimeError('installed component differs from pinned tuple: ' + name)
        if arm64_machine is not None and name in ('panel/x-ui', 'panel/bin/xray-linux-arm64'):
            head = path.read_bytes()[:20]
            if head[:6] != b'\x7fELF\x02\x01' or head[18:20] != arm64_machine:
                raise RuntimeError('installed arm64 executable ELF header mismatch: ' + name)
        installed[name] = expected
    for name, expected in BASELINE_SCRIPTS.items():
        path = PREFIX / name
        regular_root_file(path, private=True)
        if sha(path) != expected:
            raise RuntimeError('installed AWG helper is not the known baseline: ' + name)
        installed[name] = expected
    processes = {}
    for unit, expected in UNITS.items():
        path = Path('/etc/systemd/system') / unit
        if not require_standalone_awg and unit == '3xui-work-sun-awg.service':
            if path.exists() or path.is_symlink():
                regular_root_file(path)
                if sha(path) != expected:
                    raise RuntimeError('unknown unit content: ' + unit)
            p = service_properties(unit)
            if p.get('ActiveState') not in ('inactive', 'failed', '') or int(p.get('MainPID', '0') or '0') != 0:
                raise RuntimeError('standalone AWG unit must remain inactive in native embedded mode')
            continue
        regular_root_file(path)
        if sha(path) != expected:
            raise RuntimeError('unknown unit content: ' + unit)
        p = service_properties(unit)
        if (p.get('FragmentPath') != str(path) or p.get('DropInPaths') or
                p.get('NeedDaemonReload') != 'no' or p.get('ActiveState') != 'active'):
            raise RuntimeError('service state, unit path or override not verified: ' + unit)
        pid = int(p.get('MainPID', '0'))
        if pid <= 0 or Path('/proc').joinpath(str(pid)).stat().st_uid != 0:
            raise RuntimeError('service process identity unavailable: ' + unit)
        executable = Path('/proc') / str(pid) / 'exe'
        cmdline = (Path('/proc') / str(pid) / 'cmdline').read_bytes().split(b'\0')
        if unit == '3xui-work-sun.service':
            if not os.path.samefile(executable, PREFIX / 'panel/x-ui'):
                raise RuntimeError('panel process executable mismatch')
        elif (not os.path.samefile(executable, '/usr/bin/python3') or
              len(cmdline) < 2 or cmdline[1] != str(PREFIX / 'awg/awg_service.py').encode()):
            raise RuntimeError('AWG controller process mismatch')
        processes[unit] = pid
    return {'tuple': '3.11.0/26.11.9/AWG3.1', 'installed': installed, 'processes': processes,
            'ownership': 'CANDIDATE_ONLY_NOT_DURABLE'}


if __name__ == '__main__':
    raise SystemExit('Read-only helper only. Upgrade and rollback are not implemented.')
