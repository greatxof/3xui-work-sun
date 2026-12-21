#!/usr/bin/env python3
"""H05 Release Consistency verifier (--local, --artifact-dir, --installed)."""
import argparse
from contextlib import closing
import json
from pathlib import Path
import platform
import re
import sqlite3
import subprocess
import sys
import tarfile

REPO_ROOT = Path(__file__).resolve().parents[1]
RELEASE_DIR = REPO_ROOT / 'release'
if str(RELEASE_DIR) not in sys.path:
    sys.path.insert(0, str(RELEASE_DIR))

import recovery_journal
import release_contract as contract
import upgrade_candidate as ownership


class ConsistencyError(RuntimeError):
    """Raised when local, artifact, or installed parity checks fail."""


_TEXT_EXTS = frozenset({
    '.py', '.sh', '.service', '.json', '.md', '.yml', '.yaml',
    '.pem', '.html', '.css', '.js', '.ts', '.tsx', '.cjs', '.conf',
})
_SCAN_ROOTS = ('release', 'scripts', 'configs', 'web', 'install.sh', 'upgrade.sh', 'uninstall.sh')


def _iter_repo_text_files(repo_root):
    for item in _SCAN_ROOTS:
        target = repo_root / item
        if not target.exists():
            continue
        if target.is_file():
            yield target
            continue
        for path in sorted(target.rglob('*')):
            if path.is_file() and not path.is_symlink() and path.suffix in _TEXT_EXTS:
                yield path


def _load_manifest_and_verify_sig(
    manifest_path,
    *,
    sig_path=None,
    pubkey_path=None,
    require_signature=False,
):
    mpath = Path(manifest_path)
    if mpath.is_symlink() or not mpath.is_file():
        raise ConsistencyError(f'missing or unsafe release manifest: {mpath}')
    raw = mpath.read_bytes()
    manifest = json.loads(raw.decode('utf-8'))
    contract.validate_manifest_structure(manifest)

    spath = Path(sig_path) if sig_path else mpath.with_name(mpath.name + '.sig')
    if spath.exists() or spath.is_symlink():
        if spath.is_symlink() or not spath.is_file():
            raise ConsistencyError(f'unsafe signature file: {spath}')
        pk = Path(pubkey_path) if pubkey_path else (REPO_ROOT / contract.DEFAULT_SIGNING_PUBKEY_REL)
        contract.verify_ed25519_signature(raw, spath.read_bytes(), pk)
        sig_verified = True
    elif require_signature:
        raise ConsistencyError(f'required Ed25519 signature missing: {spath}')
    else:
        sig_verified = False
    return manifest, raw, sig_verified


def _verify_web_registry_and_manifest(repo_root, manifest=None):
    placeholders_dir = repo_root / 'web' / 'placeholders'
    reg_path = placeholders_dir / 'registry.json'
    if reg_path.is_symlink() or not reg_path.is_file():
        raise ConsistencyError(f'missing placeholder registry: {reg_path}')
    reg_raw = reg_path.read_bytes()
    registry = json.loads(reg_raw.decode('utf-8'))
    if not isinstance(registry.get('sites'), list) or not registry['sites']:
        raise ConsistencyError('web/placeholders/registry.json contains no sites')

    site_hashes = {}
    for entry in registry['sites']:
        sid = entry['id']
        sdir = placeholders_dir / entry['directory']
        epath = sdir / entry.get('entrypoint', 'index.html')
        if epath.is_symlink() or not epath.is_file():
            raise ConsistencyError(f'missing placeholder entrypoint for {sid}')
        sha = contract.sha256_file(epath)
        size = epath.stat().st_size
        if entry.get('sha256') != sha or entry.get('entryBytes') != size:
            raise ConsistencyError(f'registry checksum/size mismatch for placeholder {sid}')
        site_hashes[sid] = (sha, size)

    if manifest is not None:
        wp = manifest.get('webPlaceholders')
        if not isinstance(wp, dict) or wp.get('registrySha256') != contract.sha256_bytes(reg_raw):
            raise ConsistencyError('manifest webPlaceholders.registrySha256 mismatch')
        msites = wp.get('sites', {})
        if set(msites) != set(site_hashes):
            raise ConsistencyError('manifest webPlaceholders.sites keys mismatch registry.json')
        for sid, (sha, size) in site_hashes.items():
            if msites[sid].get('entrySha256') != sha or msites[sid].get('entryBytes') != size:
                raise ConsistencyError(f'manifest placeholder digest mismatch for {sid}')
    return site_hashes


def verify_local(repo_root, *, manifest_path=None, sig_path=None, pubkey_path=None, require_signature=False):
    repo_root = Path(repo_root)
    violations = []
    checked_files = 0
    for path in _iter_repo_text_files(repo_root):
        checked_files += 1
        rel = path.relative_to(repo_root).as_posix()
        raw = path.read_bytes()
        if b'\r\n' in raw:
            violations.append(f'CRLF line ending detected in {rel}')
        try:
            text = raw.decode('utf-8')
        except UnicodeDecodeError as exc:
            violations.append(f'non-UTF-8 text file {rel}: {exc}')
            continue
        violations.extend(contract.scan_text_for_forbidden_identifiers(text, rel))

    if violations:
        raise ConsistencyError('local repository hygiene failed: ' + '; '.join(violations))

    # Verify pinned AWG distribution archive and members.
    awg_archive = repo_root / 'release' / 'distribution' / 'awg-linux-amd64.tar.gz'
    if awg_archive.is_file() and contract.sha256_file(awg_archive) != contract.PINNED_AWG_ARCHIVE_SHA256:
        raise ConsistencyError('release/distribution/awg-linux-amd64.tar.gz SHA256 mismatch')
    with tarfile.open(awg_archive, 'r:gz') as tf:
        members = {Path(m.name).name: tf.extractfile(m).read() for m in tf.getmembers() if m.isfile()}
    for name in ('awg', 'amneziawg-go'):
        if name not in members or contract.sha256_bytes(members[name]) != ownership.PINNED_FILES['awg/' + name]:
            raise ConsistencyError(f'pinned AWG archive member mismatch: {name}')

    # Cross-check panel-src DB model count if panel-src is present.
    db_go = repo_root / 'panel-src' / 'internal' / 'database' / 'db.go'
    if db_go.is_file():
        db_text = db_go.read_text(encoding='utf-8')
        m = re.search(r'func allModels\(\) \[\]any \{(.*?)\n\}', db_text, re.S)
        if m:
            models = re.findall(r'&\s*(?:model|xray)\.\w+\{\}', m.group(1))
            if len(models) != len(contract.EXPECTED_APP_TABLES):
                raise ConsistencyError(
                    f'panel-src allModels() count ({len(models)}) != expected ({len(contract.EXPECTED_APP_TABLES)})'
                )

    manifest_checked = False
    sig_verified = False
    mpath = Path(manifest_path) if manifest_path else (repo_root / 'release-manifest.json')
    manifest = None
    if mpath.exists() or manifest_path is not None or require_signature:
        manifest, _, sig_verified = _load_manifest_and_verify_sig(
            mpath,
            sig_path=sig_path,
            pubkey_path=pubkey_path or (repo_root / contract.DEFAULT_SIGNING_PUBKEY_REL),
            require_signature=require_signature,
        )
        for rel, expected_sha in manifest.get('releaseFiles', {}).items():
            fpath = repo_root / rel
            if fpath.is_symlink() or not fpath.is_file():
                raise ConsistencyError(f'manifest releaseFile missing: {rel}')
            if contract.sha256_file(fpath) != expected_sha:
                raise ConsistencyError(f'manifest releaseFile SHA256 mismatch: {rel}')
        manifest_checked = True

    site_hashes = _verify_web_registry_and_manifest(repo_root, manifest=manifest)
    return {
        'mode': 'local',
        'status': 'CONSISTENT',
        'checked_files': checked_files,
        'placeholders': sorted(site_hashes),
        'manifest_checked': manifest_checked,
        'signature_verified': sig_verified,
    }


def verify_artifact_dir(
    artifact_dir,
    *,
    manifest_path,
    sig_path=None,
    pubkey_path=None,
    require_signature=True,
):
    adir = Path(artifact_dir)
    if adir.is_symlink() or not adir.is_dir():
        raise ConsistencyError(f'artifact directory missing or symlink: {adir}')
    manifest, _, sig_verified = _load_manifest_and_verify_sig(
        manifest_path,
        sig_path=sig_path,
        pubkey_path=pubkey_path or (REPO_ROOT / contract.DEFAULT_SIGNING_PUBKEY_REL),
        require_signature=require_signature,
    )
    verified = {}
    for rel, expected_sha in manifest.get('artifactFiles', {}).items():
        fpath = adir / rel
        if fpath.is_symlink() or not fpath.is_file():
            raise ConsistencyError(f'missing or symlink artifact file: {fpath}')
        actual = contract.sha256_file(fpath)
        if actual != expected_sha:
            raise ConsistencyError(f'artifact SHA256 mismatch for {rel}')
        if rel in ('panel/x-ui', 'panel/bin/xray-linux-amd64', 'awg/awg', 'awg/amneziawg-go'):
            contract.check_elf64_amd64(fpath)
        verified[rel] = actual
    return {
        'mode': 'artifact-dir',
        'status': 'CONSISTENT',
        'artifact_dir': str(adir),
        'verified_files': verified,
        'signature_verified': sig_verified,
    }


def _detect_systemd_unit(preferred='3xui-work-sun.service'):
    candidates = [preferred] if preferred else []
    for unit in ('3xui-work-sun.service', '3xui-pro-fork.service'):
        if unit not in candidates:
            candidates.append(unit)
    for unit in candidates:
        try:
            props = ownership.service_properties(unit)
        except Exception:
            continue
        if props.get('ActiveState') == 'active' or props.get('LoadState') == 'loaded':
            return unit
    return preferred or '3xui-work-sun.service'


def verify_installed(
    *,
    manifest_path,
    sig_path=None,
    pubkey_path=None,
    installed_json=Path('/var/lib/3xui-work-sun/installed-release.json'),
    prefix=Path('/opt/3xui-work-sun'),
    data_dir=Path('/var/lib/3xui-work-sun'),
    web_active=Path('/var/www/3xui-work-sun/active'),
    systemd_unit=None,
    require_signature=False,
    skip_systemd=False,
):
    manifest, manifest_raw, sig_verified = _load_manifest_and_verify_sig(
        manifest_path,
        sig_path=sig_path,
        pubkey_path=pubkey_path or (REPO_ROOT / contract.DEFAULT_SIGNING_PUBKEY_REL),
        require_signature=require_signature,
    )
    installed = recovery_journal.read_verified_json(installed_json, require_private=False)
    if installed.get('version') != manifest.get('version'):
        raise ConsistencyError(
            f"installed version {installed.get('version')!r} != manifest {manifest.get('version')!r}"
        )
    if installed.get('manifestSha256') and installed['manifestSha256'] != contract.sha256_bytes(manifest_raw):
        raise ConsistencyError('installed-release.json manifestSha256 mismatch')

    prefix = Path(prefix)
    machine = platform.machine().strip().lower()
    host_arch = 'arm64' if machine in ('aarch64', 'arm64') else 'amd64'
    xui_assets = ((manifest.get('components') or {}).get('x-ui') or {}).get('assets') or {}

    # Inspect optional xray-core-state.json so switched jolymmiles-h2flow cores verify cleanly.
    switched_xray_sha = ''
    xray_state_path = Path(data_dir) / 'xray-core-state.json'
    if xray_state_path.is_file() and not xray_state_path.is_symlink():
        try:
            xstate = recovery_journal.read_verified_json(xray_state_path, require_private=False)
            if isinstance(xstate, dict):
                top_profile = str(xstate.get('activeProfile') or '').strip()
                top_sha = str(xstate.get('sha256') or '').strip().lower()
                if top_profile in ('jolymmiles-h2flow', 'upstream') and len(top_sha) == 64:
                    switched_xray_sha = top_sha
                else:
                    cur_x = xstate.get('current')
                    if isinstance(cur_x, dict) and cur_x.get('profile_id') in ('jolymmiles-h2flow', 'upstream'):
                        cand_sha = str(cur_x.get('binary_sha256') or cur_x.get('sha256') or '').strip().lower()
                        if len(cand_sha) == 64:
                            switched_xray_sha = cand_sha
        except Exception:
            switched_xray_sha = ''

    for rel, expected_sha in manifest.get('artifactFiles', {}).items():
        if host_arch == 'arm64' and rel in ('awg/awg', 'awg/amneziawg-go'):
            # arm64 uses embedded Pure-Go amneziawg-go inside x-ui-linux-arm64.
            continue
        effective_rel = rel
        if rel == 'panel/bin/xray-linux-amd64' and host_arch == 'arm64':
            effective_rel = 'panel/bin/xray-linux-arm64'
        if rel == 'panel/x-ui' and xui_assets.get(f'x-ui-linux-{host_arch}'):
            expected_sha = xui_assets[f'x-ui-linux-{host_arch}']
        fpath = prefix / effective_rel
        if fpath.is_symlink() or not fpath.is_file():
            raise ConsistencyError(f'installed component missing: {fpath}')
        if rel in ownership.DYNAMIC_GEODATA_FILES:
            if fpath.stat().st_size == 0:
                raise ConsistencyError(f'installed geodata file is empty: {fpath}')
            continue
        actual_sha = contract.sha256_file(fpath)
        if rel == 'panel/bin/xray-linux-amd64':
            contract.check_elf64_arch(fpath, host_arch)
            allowed_xray = {expected_sha} if host_arch == 'amd64' else set()
            if switched_xray_sha:
                allowed_xray.add(switched_xray_sha)
            if allowed_xray and actual_sha not in allowed_xray:
                raise ConsistencyError(f'installed component SHA256 mismatch: {fpath}')
            continue
        if actual_sha != expected_sha:
            raise ConsistencyError(f'installed component SHA256 mismatch: {fpath}')

    db_path = Path(data_dir) / 'x-ui.db'
    recovery_journal.validate_sqlite_integrity(db_path)
    with closing(sqlite3.connect(db_path.resolve().as_uri() + '?mode=ro', uri=True)) as conn:
        tables = {
            row[0] for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
        }
    missing_tables = set(contract.EXPECTED_APP_TABLES) - tables
    if missing_tables:
        raise ConsistencyError('installed SQLite schema missing tables: ' + ', '.join(sorted(missing_tables)))

    active = Path(web_active)
    if not active.is_symlink():
        raise ConsistencyError(f'active placeholder is not a symlink: {active}')
    resolved = active.resolve(strict=True)
    releases_parent = active.parent / 'releases'
    try:
        resolved.relative_to(releases_parent.resolve())
    except ValueError as exc:
        raise ConsistencyError(f'active placeholder symlink escapes releases/: {resolved}') from exc
    index_file = resolved / 'index.html'
    if not index_file.is_file():
        raise ConsistencyError(f'active placeholder missing index.html: {index_file}')
    index_sha = contract.sha256_file(index_file)
    known_site_shas = {
        meta.get('entrySha256'): sid
        for sid, meta in manifest.get('webPlaceholders', {}).get('sites', {}).items()
    }
    if index_sha not in known_site_shas:
        raise ConsistencyError('active placeholder index.html hash does not match any manifest placeholder')

    systemd_state = 'SKIPPED'
    resolved_unit = systemd_unit or _detect_systemd_unit()
    if not skip_systemd:
        props = ownership.service_properties(resolved_unit)
        if props.get('ActiveState') != 'active':
            raise ConsistencyError(f"systemd unit {resolved_unit} not active ({props.get('ActiveState')!r})")
        systemd_state = props['ActiveState']

    return {
        'mode': 'installed',
        'status': 'CONSISTENT',
        'version': installed.get('version'),
        'active_placeholder': known_site_shas[index_sha],
        'sqlite_tables': len(tables),
        'systemd_unit': resolved_unit,
        'systemd_state': systemd_state,
        'signature_verified': sig_verified,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument('--local', action='store_true')
    mode.add_argument('--artifact-dir', type=Path)
    mode.add_argument('--installed', action='store_true')
    parser.add_argument('--repo-root', type=Path, default=REPO_ROOT)
    parser.add_argument('--manifest', type=Path)
    parser.add_argument('--sig', type=Path)
    parser.add_argument('--pubkey', type=Path)
    parser.add_argument('--require-signature', action='store_true')
    parser.add_argument('--installed-json', type=Path, default=Path('/var/lib/3xui-work-sun/installed-release.json'))
    parser.add_argument('--prefix', type=Path, default=Path('/opt/3xui-work-sun'))
    parser.add_argument('--data-dir', type=Path, default=Path('/var/lib/3xui-work-sun'))
    parser.add_argument('--web-active', type=Path, default=Path('/var/www/3xui-work-sun/active'))
    parser.add_argument('--systemd-unit', default=None)
    parser.add_argument('--skip-systemd', action='store_true')
    args = parser.parse_args()

    if args.local:
        res = verify_local(
            args.repo_root.resolve(),
            manifest_path=args.manifest,
            sig_path=args.sig,
            pubkey_path=args.pubkey,
            require_signature=args.require_signature,
        )
    elif args.artifact_dir is not None:
        mpath = args.manifest or (args.artifact_dir / 'release-manifest.json')
        res = verify_artifact_dir(
            args.artifact_dir.resolve(),
            manifest_path=mpath,
            sig_path=args.sig,
            pubkey_path=args.pubkey,
            require_signature=args.require_signature,
        )
    else:
        mpath = args.manifest or (args.repo_root / 'release-manifest.json')
        res = verify_installed(
            manifest_path=mpath,
            sig_path=args.sig,
            pubkey_path=args.pubkey,
            installed_json=args.installed_json,
            prefix=args.prefix,
            data_dir=args.data_dir,
            web_active=args.web_active,
            systemd_unit=args.systemd_unit,
            require_signature=args.require_signature,
            skip_systemd=args.skip_systemd,
        )
    print(json.dumps(res, indent=2, sort_keys=True))


if __name__ == '__main__':
    try:
        main()
    except Exception as exc:
        print(f'CONSISTENCY_FAILED: {exc}', file=sys.stderr)
        raise SystemExit(1)
