#!/usr/bin/env python3
"""Stage verified, pinned Linux components; this is not an installer or release."""
import argparse
import hashlib
import json
from pathlib import Path
import sys
import tarfile
import zipfile

REPO_ROOT = Path(__file__).resolve().parents[1]
RELEASE_FILES = REPO_ROOT / 'release'
if str(RELEASE_FILES) not in sys.path:
    sys.path.insert(0, str(RELEASE_FILES))

import path_safety  # noqa: E402


PANEL_URL = 'https://github.com/greatxof/3xui-work-sun/releases/download/v1.1.0/x-ui-linux-amd64'
PANEL_BINARY = '661a47a75bae7a661b53e574565718cb4f325dca721f74b87e45da9f64f7a4dc'
XRAY_URL = 'https://github.com/XTLS/Xray-core/releases/download/v26.11.9/Xray-linux-64.zip'
XRAY_ARCHIVE = 'b651f7e1d9966ee2c1b1ee1bf8b52c72771824d3065dce96bbc8bcc19ed95f82'
XRAY_URLS = {
    'amd64': XRAY_URL,
    'arm64': 'https://github.com/XTLS/Xray-core/releases/download/v26.11.9/Xray-linux-arm64-v8a.zip',
}
XRAY_ARCHIVES = {
    'amd64': XRAY_ARCHIVE,
    'arm64': '64ed6858982a7f5eb85d88b811089063bd4f17561f4c8f44e0f1dc8e6f6430be',
}
AWG_BINARIES = {
    'awg': 'a604430b4b85e1cfb2e5a9fbd3ca0219e5cd1a0a0173243c0a4201332b522d28',
    'amneziawg-go': 'fdfee29667271d584be54459a100c53e91772ca55585d3f214d173d98ef13b59',
}
GEODATA_NAMES = ('geoip.dat', 'geosite.dat')
_EXECUTABLE_COMPONENTS = frozenset({
    'panel/x-ui',
    'panel/bin/xray-linux-amd64',
    'panel/bin/xray-linux-arm64',
    'awg/awg',
    'awg/amneziawg-go',
})
_CANDIDATE_RELEASE_FILES = (
    'host_platform.py',
    'install_candidate.py',
    'awg_config_candidate.py',
    'awg_service.py',
    'backup_candidate.py',
    'upgrade_candidate.py',
    'prepare_candidate.py',
    'README-CANDIDATE.md',
)
_CANDIDATE_SYSTEMD_FILES = (
    '3xui-work-sun.service',
    '3xui-work-sun-awg.service',
)


_ELF_MACHINES = {
    'amd64': b'\x3e\x00',
    'arm64': b'\xb7\x00',
}


def sha(data):
    return hashlib.sha256(data).hexdigest()


def verify(data, expected, name):
    if sha(data) != expected:
        raise ValueError(f'{name}: SHA256 mismatch')


def elf(data, name, arch='amd64'):
    expected_machine = _ELF_MACHINES.get(arch)
    if expected_machine is None:
        raise ValueError(f'{name}: unsupported ELF64 arch {arch!r}')
    if data[:6] != b'\x7fELF\x02\x01' or data[18:20] != expected_machine:
        raise ValueError(f'{name}: Linux {arch} ELF required')


def _extract_tar_member(archive: tarfile.TarFile, member_name: str) -> bytes:
    """Extract a regular file member from a tar archive or raise KeyError."""
    extracted = archive.extractfile(member_name)
    if extracted is None:
        raise KeyError(member_name)
    return extracted.read()


def _read_panel_and_geodata(panel_path: Path, xray_zip: zipfile.ZipFile, *, expected_panel_sha: str = PANEL_BINARY):
    """Load verified panel ELF64 binary (raw binary or .tar.gz) and geodata assets from Xray zip."""
    raw = panel_path.read_bytes()
    if tarfile.is_tarfile(panel_path):
        with tarfile.open(panel_path, 'r:gz') as archive:
            panel = _extract_tar_member(archive, 'x-ui/x-ui')
            if expected_panel_sha:
                verify(panel, expected_panel_sha, 'panel binary')
            geodata = {}
            for gname in GEODATA_NAMES:
                try:
                    geodata[gname] = _extract_tar_member(archive, f'x-ui/bin/{gname}')
                except KeyError:
                    geodata[gname] = xray_zip.read(gname)
            return panel, geodata['geoip.dat'], geodata['geosite.dat']

    if expected_panel_sha:
        verify(raw, expected_panel_sha, 'panel binary')
    return raw, xray_zip.read('geoip.dat'), xray_zip.read('geosite.dat')


def _write_candidate_archive(cand_archive: Path, out_dir: Path, components: dict) -> None:
    """Package staged components and candidate scripts into a tarball."""
    if cand_archive.exists():
        raise ValueError('candidate archive must not already exist')
    cand_archive.parent.mkdir(parents=True, exist_ok=True)
    with tarfile.open(cand_archive, 'x:gz') as archive:
        for name in sorted([*components, 'components-manifest.json']):
            fpath = path_safety.safe_confined_path(out_dir / name)
            info = archive.gettarinfo(str(fpath), arcname=name)
            info.mode = 0o755 if name in _EXECUTABLE_COMPONENTS else 0o644
            info.uid = info.gid = 0
            info.uname = info.gname = ''
            with fpath.open('rb') as stream:
                archive.addfile(info, stream)
        for name in _CANDIDATE_RELEASE_FILES:
            fpath = path_safety.safe_confined_path(RELEASE_FILES / name)
            info = archive.gettarinfo(str(fpath), arcname=name)
            info.mode = 0o755 if name.endswith('.py') else 0o644
            info.uid = info.gid = 0
            info.uname = info.gname = ''
            with fpath.open('rb') as stream:
                archive.addfile(info, stream)
        systemd_dir = REPO_ROOT / 'configs' / 'systemd'
        for name in _CANDIDATE_SYSTEMD_FILES:
            fpath = path_safety.safe_confined_path(systemd_dir / name)
            info = archive.gettarinfo(str(fpath), arcname=name)
            info.mode = 0o644
            info.uid = info.gid = 0
            info.uname = info.gname = ''
            with fpath.open('rb') as stream:
                archive.addfile(info, stream)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--panel', type=Path, required=True)
    p.add_argument('--xray', type=Path, required=True)
    p.add_argument('--awg-bin', type=Path, required=False, default=None)
    p.add_argument('--output', type=Path, required=True)
    p.add_argument('--arch', choices=('amd64', 'arm64'), default='amd64')
    p.add_argument('--panel-sha256', default=PANEL_BINARY)
    p.add_argument('--candidate-archive', type=Path,
                   help='write an incomplete fresh-install candidate, not a release')
    a = p.parse_args()

    panel_path = path_safety.safe_confined_path(a.panel)
    xray_path = path_safety.safe_confined_path(a.xray)
    awg_dir = path_safety.safe_confined_path(a.awg_bin) if a.awg_bin is not None else None
    out_dir = path_safety.safe_confined_path(a.output)

    if out_dir.exists():
        raise ValueError('output must not already exist')
    expected_xray_archive = XRAY_ARCHIVES[a.arch]
    verify(xray_path.read_bytes(), expected_xray_archive, 'Xray archive')
    with zipfile.ZipFile(xray_path) as zf:
        xray = zf.read('xray')
        panel, geoip, geosite = _read_panel_and_geodata(panel_path, zf, expected_panel_sha=a.panel_sha256)

    xray_rel = f'panel/bin/xray-linux-{a.arch}'
    components = {
        'panel/x-ui': panel,
        xray_rel: xray,
        'panel/bin/geoip.dat': geoip,
        'panel/bin/geosite.dat': geosite,
    }
    if awg_dir is not None:
        for name, expected in AWG_BINARIES.items():
            data = path_safety.safe_confined_path(awg_dir / name).read_bytes()
            verify(data, expected, name)
            components['awg/' + name] = data
    elif a.arch == 'amd64':
        raise ValueError('--awg-bin is required on amd64')
    for name in list(components):
        if name not in _EXECUTABLE_COMPONENTS:
            continue
        target_arch = a.arch if name in ('panel/x-ui', xray_rel) else 'amd64'
        elf(components[name], name, arch=target_arch)

    out_dir.mkdir(parents=True)
    for name, data in components.items():
        target = path_safety.safe_confined_path(out_dir / name)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
        target.chmod(0o755 if name in _EXECUTABLE_COMPONENTS else 0o644)

    manifest = {
        'status': 'STAGED_NOT_A_RELEASE',
        'arch': a.arch,
        'panel': '3.12.0-work-sun',
        'xray': '26.11.9',
        'awg_runtime': '3.1.20260828',
        'awg_tools': '3.1.20260812',
        'sources': {
            'panel': {'url': PANEL_URL, 'sha256': PANEL_BINARY},
            'xray': {'url': XRAY_URLS[a.arch], 'sha256': expected_xray_archive},
            'awg_runtime': {'commit': 'b5928efb6ca19f0153958460c3d141f04abc5c2e', 'source_sha256': '10bf7458e090bf52f87df27adcd3904a60e4d17fab844d9415e46379147f1ab4'},
            'awg_tools': {'commit': 'ee0f0a9aa34ff0a0da4b3433b9512781cfe02843', 'source_sha256': '22438f231d39ea27e4bdc69707ec3103357f3cecc9ad3eecba18a61e5b39c9b9'},
        },
        'awg_provenance': 'prebuilt reproducible baseline; verify build separately',
        'files': {name: sha(data) for name, data in components.items()},
    }
    manifest_out = path_safety.safe_confined_path(out_dir / 'components-manifest.json')
    manifest_out.write_text(json.dumps(manifest, indent=2) + '\n', encoding='utf-8')

    if a.candidate_archive:
        _write_candidate_archive(path_safety.safe_confined_path(a.candidate_archive), out_dir, components)
    print(json.dumps({'status': manifest['status'], 'output': str(out_dir), 'files': len(components)}))


if __name__ == '__main__':
    main()
