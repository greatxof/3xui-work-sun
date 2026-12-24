#!/usr/bin/env python3
"""Generate canonical H05 release-manifest.json and optional detached Ed25519 .sig."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import subprocess
import sys
import tarfile
import time

REPO_ROOT = Path(__file__).resolve().parents[1]
RELEASE_DIR = REPO_ROOT / 'release'
if str(RELEASE_DIR) not in sys.path:
    sys.path.insert(0, str(RELEASE_DIR))

import path_safety
import preview_nginx_packages as nginx_pkgs
import recovery_journal
import release_contract as contract
import upgrade_candidate as ownership


def _git_output(repo_root, *args):
    try:
        res = subprocess.run(
            ['git', '-C', str(repo_root), *args],
            capture_output=True,
            text=True,
            timeout=10,
            check=True,
        )
        return res.stdout.strip()
    except (OSError, subprocess.SubprocessError):
        return ''


def _probe_compiler(repo_root, go_override=None, node_override=None, python_override=None):
    go_ver = go_override
    if not go_ver:
        go_mod = repo_root / 'panel-src' / 'go.mod'
        if go_mod.is_file():
            m = re.search(r'^go\s+([0-9.]+)', go_mod.read_text(encoding='utf-8'), re.M)
            if m:
                go_ver = 'go' + m.group(1)
    if not go_ver:
        try:
            go_ver = subprocess.check_output(['go', 'version'], text=True, timeout=5).strip()
        except (OSError, subprocess.SubprocessError):
            go_ver = 'go1.27.3'

    node_ver = node_override
    if not node_ver:
        try:
            node_ver = subprocess.check_output(['node', '--version'], text=True, timeout=5).strip()
        except (OSError, subprocess.SubprocessError):
            node_ver = 'none'

    py_ver = python_override or f'Python {platform.python_version()}'
    return {'go': go_ver, 'node': node_ver, 'python': py_ver}


def _awg_archive_hashes(repo_root):
    archive = repo_root / 'release' / 'distribution' / 'awg-linux-amd64.tar.gz'
    if not archive.is_file() or archive.is_symlink():
        raise contract.ManifestValidationError(f'missing pinned AWG distribution archive: {archive}')
    archive_sha = contract.sha256_file(archive)
    if archive_sha != contract.PINNED_AWG_ARCHIVE_SHA256:
        raise contract.ManifestValidationError('AWG distribution archive SHA256 mismatch')
    members = {}
    with tarfile.open(archive, 'r:gz') as tf:
        for member in tf.getmembers():
            if not member.isfile():
                continue
            name = Path(member.name).name
            if name in ('awg', 'amneziawg-go'):
                raw = tf.extractfile(member).read()
                members[f'awg/{name}'] = contract.sha256_bytes(raw)
    if set(members) != {'awg/awg', 'awg/amneziawg-go'}:
        raise contract.ManifestValidationError('unexpected members in awg-linux-amd64.tar.gz')
    for key, val in members.items():
        if val != ownership.PINNED_FILES[key]:
            raise contract.ManifestValidationError(f'extracted {key} SHA256 does not match pinned baseline')
    return archive_sha, members


def collect_web_placeholders(repo_root):
    placeholders_dir = repo_root / 'web' / 'placeholders'
    reg_path = placeholders_dir / 'registry.json'
    if not reg_path.is_file() or reg_path.is_symlink():
        raise contract.ManifestValidationError(f'missing placeholder registry: {reg_path}')
    reg_raw = reg_path.read_bytes()
    registry = json.loads(reg_raw.decode('utf-8'))
    sites_manifest = {}
    for entry in registry.get('sites', []):
        site_id = entry['id']
        site_dir = placeholders_dir / entry['directory']
        if not site_dir.is_dir() or site_dir.is_symlink():
            raise contract.ManifestValidationError(f'missing placeholder directory for {site_id}')
        files_map = {}
        for fpath in sorted(site_dir.rglob('*')):
            if fpath.is_symlink():
                raise contract.ManifestValidationError(f'symlink refused inside placeholder {site_id}')
            if fpath.is_file():
                rel = fpath.relative_to(site_dir).as_posix()
                files_map[rel] = contract.sha256_file(fpath)
        entry_rel = entry.get('entrypoint', 'index.html')
        entry_path = site_dir / entry_rel
        if not entry_path.is_file():
            raise contract.ManifestValidationError(f'missing entrypoint for {site_id}')
        entry_sha = contract.sha256_file(entry_path)
        if entry.get('sha256') and entry['sha256'] != entry_sha:
            raise contract.ManifestValidationError(f'registry sha256 mismatch for {site_id}')
        tree_encoded = json.dumps(files_map, sort_keys=True, separators=(',', ':')).encode('utf-8')
        sites_manifest[site_id] = {
            'version': entry.get('version', '1.0.0'),
            'directory': entry['directory'],
            'entrypoint': entry_rel,
            'entrySha256': entry_sha,
            'entryBytes': entry_path.stat().st_size,
            'treeSha256': contract.sha256_bytes(tree_encoded),
            'files': files_map,
        }
    return {
        'registrySha256': contract.sha256_bytes(reg_raw),
        'defaultSite': registry.get('defaultSite', 'xonix'),
        'sites': sites_manifest,
    }


def collect_release_files(repo_root):
    candidates = []
    for rel in (
        'install.sh',
        'upgrade.sh',
        'uninstall.sh',
        'quick-install.sh',
        'bin/3xui-work-sun',
        contract.DEFAULT_SIGNING_PUBKEY_REL,
    ):
        path = repo_root / rel
        if path.is_file() and not path.is_symlink():
            candidates.append((rel, path))
    for subdir, pattern in (
        ('release', '*.py'),
        ('release', '*.service'),
        ('release', '*.json'),
        ('configs/systemd', '*.service'),
        ('scripts', '*.py'),
        ('web/manager', '*.py'),
        ('tools/trusttunnel-import', '*.html'),
        ('tools/trusttunnel-import', '*.py'),
        ('tools/trusttunnel-import', '*.ps1'),
    ):
        base = repo_root / subdir
        if base.is_dir():
            for path in sorted(base.glob(pattern)):
                if path.is_file() and not path.is_symlink():
                    rel = path.relative_to(repo_root).as_posix()
                    candidates.append((rel, path))
    return {rel: contract.sha256_file(path) for rel, path in sorted(set(candidates))}


_ELF64_COMPONENTS = frozenset({'panel/x-ui', 'panel/bin/xray-linux-amd64', 'awg/awg', 'awg/amneziawg-go'})
_PINNED_UPSTREAM_COMPONENTS = frozenset({'panel/bin/xray-linux-amd64', 'awg/awg', 'awg/amneziawg-go'})


def _apply_artifact_dir(artifact_dir, artifact_files):
    """Validate and update artifactFiles digests from an extracted bundle directory."""
    adir = Path(artifact_dir)
    for rel in sorted(artifact_files):
        fpath = adir / rel
        if fpath.is_symlink() or not fpath.is_file():
            raise contract.ManifestValidationError(f'missing artifact file in {adir}: {rel}')
        if rel in _ELF64_COMPONENTS:
            contract.check_elf64_amd64(fpath)
        digest = contract.sha256_file(fpath)
        if rel in _PINNED_UPSTREAM_COMPONENTS and digest != ownership.PINNED_FILES[rel]:
            raise contract.ManifestValidationError(f'pinned artifact SHA256 mismatch for {rel}')
        artifact_files[rel] = digest


def build_manifest(
    repo_root,
    *,
    version='3.12.0-work-sun',
    release_status='CANDIDATE',
    branch=None,
    release_tag=None,
    source_commit=None,
    build_commit=None,
    artifact_dir=None,
    panel_binary=None,
    panel_arm64_binary=None,
    openvpn_binary=None,
    openvpn_arm64_binary=None,
    openvpn_version='2.6-errorfree',
    trusttunnel_binary=None,
    trusttunnel_arm64_binary=None,
    trusttunnel_version=contract.PINNED_TRUSTTUNNEL_VERSION,
    generated_at_utc=None,
    go_version=None,
    node_version=None,
    python_version=None,
):
    repo_root = Path(repo_root)
    if not contract.is_valid_panel_version(version):
        raise contract.ManifestValidationError(f'invalid version {version!r}; must match 3.12.0-work-sun* or 3.11.0-work-sun*')
    if release_status not in ('CANDIDATE', 'RELEASED'):
        raise contract.ManifestValidationError(f'invalid releaseStatus {release_status!r}')

    awg_archive_sha, awg_members = _awg_archive_hashes(repo_root)
    artifact_files = dict(ownership.PINNED_FILES)
    artifact_files.update(awg_members)

    if artifact_dir is not None:
        _apply_artifact_dir(artifact_dir, artifact_files)

    xui_assets = {}
    if panel_binary is not None:
        panel_path = path_safety.safe_confined_path(
            panel_binary,
            allowed_roots=(*path_safety.default_allowed_roots(), repo_root),
        )
        contract.check_elf64_amd64(panel_path)
        panel_amd64_sha = contract.sha256_file(panel_path)
        artifact_files['panel/x-ui'] = panel_amd64_sha
        xui_assets['x-ui-linux-amd64'] = panel_amd64_sha

    if panel_arm64_binary is not None:
        panel_arm64_path = path_safety.safe_confined_path(
            panel_arm64_binary,
            allowed_roots=(*path_safety.default_allowed_roots(), repo_root),
        )
        contract.check_elf64_arch(panel_arm64_path, 'arm64')
        xui_assets['x-ui-linux-arm64'] = contract.sha256_file(panel_arm64_path)

    openvpn_component = None
    if openvpn_binary is not None:
        ovpn_amd64_path = path_safety.safe_confined_path(
            openvpn_binary,
            allowed_roots=(*path_safety.default_allowed_roots(), repo_root),
        )
        contract.check_elf64_arch(ovpn_amd64_path, 'amd64')
        amd64_sha = contract.sha256_file(ovpn_amd64_path)
        ovpn_assets = {'openvpn-errorfree-linux-amd64': amd64_sha}
        if openvpn_arm64_binary is not None:
            ovpn_arm64_path = path_safety.safe_confined_path(
                openvpn_arm64_binary,
                allowed_roots=(*path_safety.default_allowed_roots(), repo_root),
            )
            contract.check_elf64_arch(ovpn_arm64_path, 'arm64')
            ovpn_assets['openvpn-errorfree-linux-arm64'] = contract.sha256_file(ovpn_arm64_path)
        openvpn_component = {
            'version': str(openvpn_version),
            'algorithm': 'error-free',
            'patchSource': 'GubernievS/AntiZapret-VPN',
            'binaryPath': '/usr/local/sbin/openvpn-errorfree',
            'sha256': amd64_sha,
            'assets': ovpn_assets,
        }

    trusttunnel_component = None
    if trusttunnel_binary is not None:
        tt_amd64_path = path_safety.safe_confined_path(
            trusttunnel_binary,
            allowed_roots=(*path_safety.default_allowed_roots(), repo_root),
        )
        contract.check_elf64_arch(tt_amd64_path, 'amd64')
        tt_amd64_sha = contract.sha256_file(tt_amd64_path)
        tt_assets = {'trusttunnel-endpoint-linux-amd64': tt_amd64_sha}
        if trusttunnel_arm64_binary is not None:
            tt_arm64_path = path_safety.safe_confined_path(
                trusttunnel_arm64_binary,
                allowed_roots=(*path_safety.default_allowed_roots(), repo_root),
            )
            contract.check_elf64_arch(tt_arm64_path, 'arm64')
            tt_assets['trusttunnel-endpoint-linux-arm64'] = contract.sha256_file(tt_arm64_path)
        trusttunnel_component = {
            'version': str(trusttunnel_version),
            'upstream': 'TrustTunnel/TrustTunnel',
            'gpgFingerprint': contract.PINNED_TRUSTTUNNEL_GPG_FPR,
            'binaryPath': '/usr/local/sbin/trusttunnel-endpoint',
            'sha256': tt_amd64_sha,
            'assets': tt_assets,
        }

    git_branch = branch or _git_output(repo_root, 'rev-parse', '--abbrev-ref', 'HEAD') or 'main'
    if git_branch == 'HEAD':
        git_branch = 'main'
    head_sha = _git_output(repo_root, 'rev-parse', 'HEAD') or ('0' * 40)
    src_commit = source_commit or head_sha
    bld_commit = build_commit or head_sha
    git_block = {
        'repository': contract.GIT_REPOSITORY,
        'sourceCommit': src_commit,
        'buildCommit': bld_commit,
        'branch': git_branch,
    }
    if release_tag:
        git_block['releaseTag'] = str(release_tag).strip()

    manifest = {
        'schemaVersion': 1,
        'project': contract.PROJECT_NAME,
        'version': version,
        'releaseStatus': release_status,
        'generatedAtUtc': generated_at_utc or recovery_journal.utc_now_iso(),
        'git': git_block,
        'compiler': _probe_compiler(repo_root, go_version, node_version, python_version),
        'components': {
            'x-ui': {
                'version': version,
                'sha256': artifact_files['panel/x-ui'],
                'binaryPath': 'panel/x-ui',
                **({'assets': xui_assets} if xui_assets else {}),
            },
            'xray': {
                'version': contract.PINNED_VERSIONS['xray'],
                'sha256': artifact_files['panel/bin/xray-linux-amd64'],
                'binaryPath': 'panel/bin/xray-linux-amd64',
            },
            'amneziawg-go': {
                'version': contract.PINNED_VERSIONS['amneziawg-go'],
                'sha256': artifact_files['awg/amneziawg-go'],
                'binaryPath': 'awg/amneziawg-go',
                'archiveSha256': awg_archive_sha,
            },
            'awg': {
                'version': contract.PINNED_VERSIONS['awg'],
                'sha256': artifact_files['awg/awg'],
                'binaryPath': 'awg/awg',
                'archiveSha256': awg_archive_sha,
            },
            'nginx': {
                'version': contract.PINNED_VERSIONS['nginx'],
                'source': nginx_pkgs.SOURCE,
                'packages': list(nginx_pkgs.REQUIRED_PACKAGES),
            },
        },
        'artifactFiles': artifact_files,
        'releaseFiles': collect_release_files(repo_root),
        'webPlaceholders': collect_web_placeholders(repo_root),
        'databaseSchema': {
            'schemaVersion': contract.SCHEMA_CONTRACT_VERSION,
            'engine': 'sqlite',
            'tableCount': len(contract.EXPECTED_SQLITE_TABLES),
            'appTables': list(contract.EXPECTED_APP_TABLES),
            'systemTables': ['sqlite_sequence'],
            'tables': list(contract.EXPECTED_SQLITE_TABLES),
            'schemaFingerprint': contract.compute_schema_fingerprint(),
        },
        'signature': {
            'algorithm': 'Ed25519',
            'publicKeyPath': contract.DEFAULT_SIGNING_PUBKEY_REL,
            'signatureFile': 'release-manifest.json.sig',
        },
    }
    if openvpn_component is not None:
        manifest['components']['openvpn-errorfree'] = openvpn_component
    if trusttunnel_component is not None:
        manifest['components']['trusttunnel-endpoint'] = trusttunnel_component
    contract.validate_manifest_structure(manifest)
    return manifest


def write_and_sign_manifest(manifest, output_path, *, sign_key=None, sig_output=None, repo_root=None):
    out = Path(output_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    sig_path = Path(sig_output) if sig_output else out.with_name(out.name + '.sig')
    manifest = dict(manifest)
    manifest['signature'] = {
        'algorithm': 'Ed25519',
        'publicKeyPath': contract.DEFAULT_SIGNING_PUBKEY_REL,
        'signatureFile': sig_path.name,
    }
    contract.validate_manifest_structure(manifest)
    encoded = (json.dumps(manifest, indent=2, sort_keys=True) + '\n').encode('utf-8')
    recovery_journal.atomic_write_json(out, manifest, mode=0o644, embed_integrity=False, write_sidecar=False)
    raw = out.read_bytes()
    if raw != encoded:
        raise RuntimeError('manifest serialization mismatch')
    if sign_key is not None:
        sig_bytes = contract.sign_ed25519(raw, sign_key, repo_root=repo_root)
        sig_path.write_bytes(sig_bytes)
        if os.name == 'posix':
            sig_path.chmod(0o644)
    return out, (sig_path if sign_key is not None else None)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--repo-root', type=Path, default=REPO_ROOT)
    parser.add_argument('--output', type=Path, default=REPO_ROOT / 'release-manifest.json')
    parser.add_argument('--sig-output', type=Path)
    parser.add_argument('--version', default='3.12.0-work-sun')
    parser.add_argument('--status', choices=('CANDIDATE', 'RELEASED'), default='CANDIDATE')
    parser.add_argument('--branch')
    parser.add_argument('--release-tag')
    parser.add_argument('--source-commit')
    parser.add_argument('--build-commit')
    parser.add_argument('--artifact-dir', type=Path)
    parser.add_argument('--panel-binary', type=Path)
    parser.add_argument('--panel-arm64-binary', type=Path, help='optional path to x-ui-linux-arm64 ELF64 binary')
    parser.add_argument('--openvpn-binary', type=Path, help='path to openvpn-errorfree-linux-amd64 ELF64 binary')
    parser.add_argument('--openvpn-arm64-binary', type=Path, help='optional path to openvpn-errorfree-linux-arm64 ELF64 binary')
    parser.add_argument('--openvpn-version', default='2.6-errorfree', help='OpenVPN (Error-Free) version string')
    parser.add_argument('--trusttunnel-binary', type=Path, help='path to trusttunnel-endpoint-linux-amd64 ELF64 binary')
    parser.add_argument('--trusttunnel-arm64-binary', type=Path, help='optional path to trusttunnel-endpoint-linux-arm64 ELF64 binary')
    parser.add_argument('--trusttunnel-version', default=contract.PINNED_TRUSTTUNNEL_VERSION, help='TrustTunnel endpoint version string')
    parser.add_argument('--sign-key', type=Path, help='external Ed25519 private key PEM outside repository')
    parser.add_argument('--timestamp', help='override generatedAtUtc for reproducible builds')
    args = parser.parse_args()

    manifest = build_manifest(
        args.repo_root.resolve(),
        version=args.version,
        release_status=args.status,
        branch=args.branch,
        release_tag=args.release_tag,
        source_commit=args.source_commit,
        build_commit=args.build_commit,
        artifact_dir=args.artifact_dir.resolve() if args.artifact_dir else None,
        panel_binary=args.panel_binary.resolve() if args.panel_binary else None,
        panel_arm64_binary=args.panel_arm64_binary.resolve() if args.panel_arm64_binary else None,
        openvpn_binary=args.openvpn_binary.resolve() if args.openvpn_binary else None,
        openvpn_arm64_binary=args.openvpn_arm64_binary.resolve() if args.openvpn_arm64_binary else None,
        openvpn_version=args.openvpn_version,
        trusttunnel_binary=args.trusttunnel_binary.resolve() if args.trusttunnel_binary else None,
        trusttunnel_arm64_binary=args.trusttunnel_arm64_binary.resolve() if args.trusttunnel_arm64_binary else None,
        trusttunnel_version=args.trusttunnel_version,
        generated_at_utc=args.timestamp,
    )
    out_path, sig_path = write_and_sign_manifest(
        manifest,
        args.output,
        sign_key=args.sign_key,
        sig_output=args.sig_output,
        repo_root=args.repo_root.resolve(),
    )
    summary = {
        'status': 'GENERATED',
        'manifest': str(out_path),
        'sha256': contract.sha256_file(out_path),
        'signed': sig_path is not None,
        'signature': str(sig_path) if sig_path else None,
    }
    print(json.dumps(summary, indent=2, sort_keys=True))


if __name__ == '__main__':
    try:
        main()
    except Exception as exc:
        print(f'MANIFEST_GENERATION_FAILED: {exc}', file=sys.stderr)
        raise SystemExit(1)
