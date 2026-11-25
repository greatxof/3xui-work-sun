"""Immutable release directory builder/stager for web placeholders."""
from datetime import datetime, timezone
import os
from pathlib import Path
import secrets
import shutil
import subprocess

from .validator import (
    DeployError,
    SiteValidationError,
    check_disk_space,
    safe_subpath,
    sha256_bytes,
    validate_no_symlinks_under,
    validate_release_target,
    validate_site_bundle,
)

DEFAULT_MIN_FREE_BYTES = 5 * 1024 * 1024


def _fsync_dir(path: Path) -> None:
    if os.name != 'posix':
        return
    flags = os.O_RDONLY | getattr(os, 'O_DIRECTORY', 0)
    fd = os.open(path, flags)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _mkdir_traversable(path: Path, mode: int = 0o755) -> None:
    """Create directory and newly added ancestors with explicit POSIX mode (safe under umask 077)."""
    path = Path(path)
    missing = []
    cur = path
    while not cur.exists():
        missing.append(cur)
        if cur.parent == cur:
            break
        cur = cur.parent
    for anc in reversed(missing):
        anc.mkdir(exist_ok=True)
        if os.name == 'posix':
            os.chmod(anc, mode)
    if os.name == 'posix':
        if path.parent.name == 'www' and os.geteuid() == 0 and (path.parent.stat().st_mode & 0o755) != 0o755:
            os.chmod(path.parent, mode)
        os.chmod(path, mode)


def _copy_tree_safe(src_dir: Path, dst_dir: Path, *, skip_names: frozenset[str] = frozenset()) -> None:
    _mkdir_traversable(dst_dir, 0o755)
    for root, dirs, files in os.walk(src_dir, followlinks=False):
        rel = Path(root).relative_to(src_dir)
        target_parent = dst_dir if rel == Path('.') else dst_dir / rel
        target_parent.mkdir(mode=0o755, exist_ok=True)
        if os.name == 'posix':
            os.chmod(target_parent, 0o755)
        for d in dirs:
            if (Path(root) / d).is_symlink():
                raise SiteValidationError(f'symlink directory disallowed: {Path(root) / d}')
            sub = target_parent / d
            sub.mkdir(mode=0o755, exist_ok=True)
            if os.name == 'posix':
                os.chmod(sub, 0o755)
        for f in files:
            if rel == Path('.') and f in skip_names:
                continue
            src_file = Path(root) / f
            if src_file.is_symlink() or not src_file.is_file():
                raise SiteValidationError(f'non-regular file disallowed: {src_file}')
            dst_file = target_parent / f
            data = src_file.read_bytes()
            with open(dst_file, 'wb') as handle:
                handle.write(data)
                handle.flush()
                os.fsync(handle.fileno())
            if os.name == 'posix':
                os.chmod(dst_file, 0o644)


def _prepare_built_source(site_meta: dict, site_dir: Path) -> Path:
    """Resolve source directory for static or Vite/React prebuilt/buildable sites."""
    if not site_meta.get('buildRequired'):
        return site_dir

    dist_dir = site_dir / 'dist'
    if (dist_dir / 'index.html').is_file() and not dist_dir.is_symlink():
        validate_no_symlinks_under(dist_dir)
        return dist_dir

    pkg = site_dir / 'package.json'
    npm = shutil.which('npm')
    if not pkg.is_file() or not npm:
        raise DeployError(
            f'{site_meta["id"]}: buildRequired=true but built dist/index.html or npm toolchain is unavailable'
        )
    result = subprocess.run(
        [npm, 'run', 'build'],
        cwd=str(site_dir),
        capture_output=True,
        text=True,
        timeout=180,
    )
    if result.returncode != 0 or not (dist_dir / 'index.html').is_file():
        raise DeployError(f'{site_meta["id"]}: static frontend build failed')
    validate_no_symlinks_under(dist_dir)
    return dist_dir


def stage_site(
    site_meta: dict,
    placeholders_dir: Path,
    web_root: Path,
    *,
    min_free_bytes: int | None = None,
) -> dict:
    """Validate and stage site_meta into an immutable release directory under <web_root>/releases/."""
    if not site_meta.get('enabled'):
        raise SiteValidationError(f'site {site_meta.get("id")!r} is disabled')

    site_id = site_meta['id']
    site_dir = safe_subpath(Path(placeholders_dir), site_meta['directory'], allow_dir=True)
    bundle = validate_site_bundle(site_meta, site_dir, check_sha=True)

    required = min_free_bytes if min_free_bytes is not None else max(
        DEFAULT_MIN_FREE_BYTES, bundle['entry_bytes'] * 4
    )
    web_root = Path(web_root)
    check_disk_space(web_root, required)

    releases_root = web_root / 'releases'
    if web_root.is_symlink() or releases_root.is_symlink():
        raise DeployError('web_root or releases directory must not be a symlink')
    _mkdir_traversable(web_root, 0o755)
    _mkdir_traversable(releases_root, 0o755)

    source_root = _prepare_built_source(site_meta, site_dir)
    stamp = datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')
    nonce = secrets.token_hex(4)
    staging_dir = releases_root / f'.staging-{site_id}-{stamp}-{nonce}'
    release_dir = releases_root / f'{site_id}-{stamp}-{nonce}'

    try:
        _copy_tree_safe(source_root, staging_dir, skip_names=frozenset({'site.json', 'README.md'}))
        entry_rel = site_meta['entrypoint']
        staged_entry = staging_dir / entry_rel
        if entry_rel != 'index.html':
            target_index = staging_dir / 'index.html'
            target_index.write_bytes(staged_entry.read_bytes())
            if os.name == 'posix':
                os.chmod(target_index, 0o644)
        staged_bytes = (staging_dir / 'index.html').read_bytes()
        staged_sha = sha256_bytes(staged_bytes)
        if staged_sha != bundle['sha256']:
            raise DeployError(f'{site_id}: staged checksum mismatch')
        os.replace(staging_dir, release_dir)
        _fsync_dir(releases_root)
        validate_release_target(release_dir, releases_root)
    except Exception:
        shutil.rmtree(staging_dir, ignore_errors=True)
        raise

    return {
        'site_id': site_id,
        'release_dir': release_dir,
        'sha256': staged_sha,
        'entry_bytes': len(staged_bytes),
        'title': bundle['title'],
    }
