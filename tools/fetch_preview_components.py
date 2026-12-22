"""Fetch pinned self-hosted / verified components and stage candidate in a scratch directory."""
import hashlib
from http.client import HTTPException
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
import urllib.parse
import urllib.request

ROOT = Path(__file__).resolve().parents[1]
RELEASE_DIR = ROOT / 'release'
if str(RELEASE_DIR) not in sys.path:
    sys.path.insert(0, str(RELEASE_DIR))

import build_all_components as builder  # noqa: E402
import path_safety  # noqa: E402


PANEL_URL = builder.PANEL_URL
XRAY_URL = builder.XRAY_URL
AWG_ARCHIVE = ROOT / 'release/distribution/awg-linux-amd64.tar.gz'
AWG_SHA256 = '1273dc4a82b2eff7624db91b77a18f0f603365606e938d052a3a0dc17323d50b'
MAX_ARCHIVE = 96 * 1024 * 1024
_CANDIDATE_FILES = frozenset({
    'host_platform.py',
    'install_candidate.py',
    'awg_config_candidate.py',
    'awg_service.py',
    'backup_candidate.py',
    'upgrade_candidate.py',
    'prepare_candidate.py',
    'README-CANDIDATE.md',
})
_CANDIDATE_SYSTEMD_FILES = (
    '3xui-work-sun.service',
    '3xui-work-sun-awg.service',
)


class HTTPSRedirects(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if urllib.parse.urlparse(newurl).scheme != 'https':
            raise RuntimeError('component download refused a non-HTTPS redirect')
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def download(url, expected, path):
    if urllib.parse.urlparse(url).scheme != 'https':
        raise RuntimeError('component download requires HTTPS')
    dest = path_safety.safe_confined_path(path)
    opener = urllib.request.build_opener(HTTPSRedirects())
    checksum = hashlib.sha256()
    received = 0
    try:
        request = urllib.request.Request(url, headers={'User-Agent': '3xui-work-sun-fetch'})
        with opener.open(request, timeout=30) as response, dest.open('xb') as output:
            for block in iter(lambda: response.read(1024 * 1024), b''):
                received += len(block)
                if received > MAX_ARCHIVE:
                    raise RuntimeError('component archive exceeds size limit')
                checksum.update(block)
                output.write(block)
    except (OSError, HTTPException) as error:
        raise RuntimeError(f'download failed: {url}: {error}') from error
    if checksum.hexdigest() != expected:
        raise RuntimeError(f'component SHA256 mismatch: {url}')


def unpack_awg(archive_path, output):
    src = path_safety.safe_confined_path(archive_path)
    out = path_safety.safe_confined_path(output)
    builder.verify(src.read_bytes(), AWG_SHA256, 'AWG distribution archive')
    out.mkdir(mode=0o700)
    with tarfile.open(src, 'r:gz') as archive:
        members = archive.getmembers()
        if len(members) != len(builder.AWG_BINARIES) or {m.name for m in members} != set(builder.AWG_BINARIES):
            raise RuntimeError('unexpected AWG archive members')
        for member in members:
            if not member.isfile():
                raise RuntimeError('AWG archive member is not a regular file')
            data = archive.extractfile(member).read()
            builder.verify(data, builder.AWG_BINARIES[member.name], member.name)
            path_safety.safe_confined_path(out / member.name).write_bytes(data)


def prepare(scratch, *, arch=None):
    import host_platform
    target_arch = host_platform.normalize_arch(arch)
    base = path_safety.safe_confined_path(scratch)
    panel = path_safety.safe_confined_path(base / f'x-ui-linux-{target_arch}')
    xray = path_safety.safe_confined_path(base / 'xray.zip')
    awg = path_safety.safe_confined_path(base / 'awg')
    output = path_safety.safe_confined_path(base / 'staged')
    if target_arch == 'amd64':
        unpack_awg(AWG_ARCHIVE, awg)

    local_dist_panel = ROOT / 'dist' / f'x-ui-linux-{target_arch}'
    if (
        target_arch == 'amd64'
        and local_dist_panel.is_file()
        and not local_dist_panel.is_symlink()
        and builder.sha(local_dist_panel.read_bytes()) == builder.PANEL_BINARY
    ):
        shutil.copyfile(local_dist_panel, panel)
        panel_sha_arg = builder.PANEL_BINARY
    elif target_arch == 'amd64':
        download(PANEL_URL, builder.PANEL_BINARY, panel)
        panel_sha_arg = builder.PANEL_BINARY
    else:
        # On arm64, fetch verified x-ui-linux-arm64 from local dist or signed release manifest.
        import json as _json
        mf_path = ROOT / 'release-manifest.json'
        mf_data = _json.loads(mf_path.read_text(encoding='utf-8')) if mf_path.is_file() else {}
        expected_arm64_sha = (
            ((mf_data.get('components') or {}).get('x-ui') or {}).get('assets') or {}
        ).get('x-ui-linux-arm64', '')
        rel_tag = (mf_data.get('git') or {}).get('releaseTag') or 'v1.13.0'
        if (
            local_dist_panel.is_file()
            and not local_dist_panel.is_symlink()
            and (not expected_arm64_sha or builder.sha(local_dist_panel.read_bytes()) == expected_arm64_sha)
        ):
            shutil.copyfile(local_dist_panel, panel)
        else:
            if not expected_arm64_sha:
                raise RuntimeError('missing x-ui-linux-arm64 SHA-256 in release-manifest.json')
            arm64_url = f'https://github.com/greatxof/3xui-work-sun/releases/download/{rel_tag}/x-ui-linux-arm64'
            download(arm64_url, expected_arm64_sha, panel)
        panel_sha_arg = expected_arm64_sha

    download(builder.XRAY_URLS[target_arch], builder.XRAY_ARCHIVES[target_arch], xray)
    build_cmd = [
        sys.executable,
        str(path_safety.safe_confined_path(ROOT / 'tools/build_all_components.py')),
        '--panel', str(panel),
        '--xray', str(xray),
        '--arch', target_arch,
        '--panel-sha256', panel_sha_arg,
        '--output', str(output),
    ]
    if target_arch == 'amd64':
        build_cmd.extend(['--awg-bin', str(awg)])
    subprocess.run(build_cmd, check=True)
    for item in (ROOT / 'release').iterdir():
        if item.is_file() and item.name in _CANDIDATE_FILES:
            shutil.copyfile(item, path_safety.safe_confined_path(output / item.name))
    systemd_dir = ROOT / 'configs' / 'systemd'
    for name in _CANDIDATE_SYSTEMD_FILES:
        src_unit = systemd_dir / name
        if src_unit.is_file():
            shutil.copyfile(src_unit, path_safety.safe_confined_path(output / name))
    return output
