"""Rollback, default reset, and active symlink repair operations."""
import os
from pathlib import Path
import shutil

from .builder import stage_site
from .deployer import (
    atomic_swap_symlink,
    atomic_write_bytes,
    load_state,
    run_nginx_reload,
    save_state,
    state_lock,
    verify_active,
    _utc_now,
)
from .registry import (
    DEFAULT_STATE_FILE,
    DEFAULT_WEB_ROOT,
    load_registry,
)
from .validator import (
    DeployError,
    sha256_bytes,
    validate_release_target,
)


def rollback_site(
    *,
    web_root: Path | None = None,
    state_file: Path | None = None,
    registry_path: Path | None = None,
    placeholders_dir: Path | None = None,
    reload_nginx: bool = False,
    verify_url: str | None = None,
    runner=None,
    opener=None,
    legacy_decoy_dir: Path | None = None,
) -> dict:
    """Atomically roll back to previousSite / previousRelease and verify."""
    w_root = Path(web_root) if web_root else DEFAULT_WEB_ROOT
    s_file = Path(state_file) if state_file else DEFAULT_STATE_FILE
    reg = load_registry(registry_path, placeholders_dir)
    releases_root = w_root / 'releases'

    with state_lock(s_file):
        cur_state = load_state(s_file)
        prev_site = cur_state.get('previousSite')
        prev_release_str = cur_state.get('previousRelease')
        if not prev_site or not prev_release_str:
            raise DeployError('no previous placeholder release recorded for rollback')

        prev_release = validate_release_target(Path(prev_release_str), releases_root)
        prev_bytes = (prev_release / 'index.html').read_bytes()
        prev_sha = sha256_bytes(prev_bytes)

        active_link = w_root / 'active'
        cur_target = Path(os.readlink(active_link)) if active_link.is_symlink() else None
        old_legacy_bytes = None
        if legacy_decoy_dir and (Path(legacy_decoy_dir) / 'index.html').is_file():
            old_legacy_bytes = (Path(legacy_decoy_dir) / 'index.html').read_bytes()

        try:
            atomic_swap_symlink(active_link, prev_release)
            if legacy_decoy_dir:
                atomic_write_bytes(Path(legacy_decoy_dir) / 'index.html', prev_bytes, mode=0o644)

            next_state = dict(cur_state)
            next_state.update({
                'phase': 'READY',
                'activeSite': prev_site,
                'previousSite': cur_state.get('activeSite'),
                'activeRelease': str(prev_release),
                'previousRelease': cur_state.get('activeRelease'),
                'activeSha256': prev_sha,
            })
            history = list(cur_state.get('history', []))
            history.append({
                'action': 'rollback',
                'site': prev_site,
                'fromSite': cur_state.get('activeSite'),
                'release': str(prev_release),
                'at': _utc_now(),
            })
            next_state['history'] = history
            save_state(s_file, next_state)

            if reload_nginx:
                run_nginx_reload(runner=runner)

            verified = verify_active(
                web_root=w_root,
                state_file=s_file,
                registry_path=reg['registry_path'],
                placeholders_dir=reg['placeholders_dir'],
                verify_url=verify_url,
                opener=opener,
            )
            return {
                'status': 'OK',
                'action': 'rollback',
                'activeSite': prev_site,
                'activeRelease': str(prev_release),
                'verified': verified,
            }
        except Exception as exc:
            try:
                if cur_target is not None:
                    atomic_swap_symlink(active_link, cur_target)
                if legacy_decoy_dir and old_legacy_bytes is not None:
                    atomic_write_bytes(Path(legacy_decoy_dir) / 'index.html', old_legacy_bytes, mode=0o644)
                save_state(s_file, cur_state)
                if reload_nginx:
                    run_nginx_reload(runner=runner)
            except Exception as revert_exc:
                raise DeployError(f'rollback failed ({exc}); revert failed: {revert_exc}') from exc
            raise DeployError(f'rollback failed and restored previous state: {exc}') from exc


def reset_site(
    *,
    web_root: Path | None = None,
    state_file: Path | None = None,
    registry_path: Path | None = None,
    placeholders_dir: Path | None = None,
    reload_nginx: bool = False,
    verify_url: str | None = None,
    runner=None,
    opener=None,
    legacy_decoy_dir: Path | None = None,
) -> dict:
    """Reset active placeholder site back to registry defaultSite (xonix)."""
    from .deployer import deploy_site

    reg = load_registry(registry_path, placeholders_dir)
    result = deploy_site(
        reg['defaultSite'],
        web_root=web_root,
        state_file=state_file,
        registry_path=reg['registry_path'],
        placeholders_dir=reg['placeholders_dir'],
        reload_nginx=reload_nginx,
        verify_url=verify_url,
        runner=runner,
        opener=opener,
        legacy_decoy_dir=legacy_decoy_dir,
    )
    result['action'] = 'reset'
    return result


def repair_site(
    *,
    web_root: Path | None = None,
    state_file: Path | None = None,
    registry_path: Path | None = None,
    placeholders_dir: Path | None = None,
    reload_nginx: bool = False,
    verify_url: str | None = None,
    runner=None,
    opener=None,
) -> dict:
    """Clean stale temp artifacts, fix permissions, and repair broken/dangling active symlink."""
    w_root = Path(web_root) if web_root else DEFAULT_WEB_ROOT
    s_file = Path(state_file) if state_file else DEFAULT_STATE_FILE
    reg = load_registry(registry_path, placeholders_dir)
    releases_root = w_root / 'releases'

    with state_lock(s_file):
        w_root.mkdir(mode=0o755, parents=True, exist_ok=True)
        releases_root.mkdir(mode=0o755, exist_ok=True)

        # Clean up any interrupted swap/staging leftovers.
        cleaned = []
        for leftover in w_root.glob('.active.tmp.*'):
            leftover.unlink(missing_ok=True)
            cleaned.append(str(leftover))
        for leftover in releases_root.glob('.staging-*'):
            shutil.rmtree(leftover, ignore_errors=True)
            cleaned.append(str(leftover))

        cur_state = load_state(s_file)
        active_link = w_root / 'active'
        target_site = cur_state.get('activeSite') or reg['defaultSite']
        if target_site not in reg['by_id']:
            target_site = reg['defaultSite']

        repaired_release = None
        if active_link.is_symlink():
            try:
                repaired_release = validate_release_target(active_link.resolve(), releases_root)
            except DeployError:
                repaired_release = None

        if repaired_release is None and cur_state.get('activeRelease'):
            try:
                repaired_release = validate_release_target(Path(cur_state['activeRelease']), releases_root)
            except DeployError:
                repaired_release = None

        if repaired_release is None:
            candidates = sorted(
                (p for p in releases_root.glob(f'{target_site}-*') if p.is_dir() and not p.is_symlink()),
                key=lambda p: p.name,
                reverse=True,
            )
            for cand in candidates:
                try:
                    repaired_release = validate_release_target(cand, releases_root)
                    break
                except DeployError:
                    continue

        if repaired_release is None:
            staged = stage_site(reg['by_id'][target_site], reg['placeholders_dir'], w_root)
            repaired_release = staged['release_dir']

        # Enforce clean directory and file permissions on repaired release.
        if os.name == 'posix':
            os.chmod(w_root, 0o755)
            os.chmod(releases_root, 0o755)
            for root, dirs, files in os.walk(repaired_release, followlinks=False):
                os.chmod(root, 0o755)
                for d in dirs:
                    os.chmod(Path(root) / d, 0o755)
                for f in files:
                    os.chmod(Path(root) / f, 0o644)

        if active_link.exists() and not active_link.is_symlink():
            raise DeployError(f'cannot repair: {active_link} is not a symlink')
        atomic_swap_symlink(active_link, repaired_release)

        entry_bytes = (repaired_release / 'index.html').read_bytes()
        new_state = dict(cur_state)
        new_state.update({
            'phase': 'READY',
            'activeSite': target_site,
            'activeRelease': str(repaired_release),
            'activeSha256': sha256_bytes(entry_bytes),
        })
        history = list(cur_state.get('history', []))
        history.append({
            'action': 'repair',
            'site': target_site,
            'release': str(repaired_release),
            'cleaned': len(cleaned),
            'at': _utc_now(),
        })
        new_state['history'] = history
        save_state(s_file, new_state)

        if reload_nginx:
            run_nginx_reload(runner=runner)

        verified = verify_active(
            web_root=w_root,
            state_file=s_file,
            registry_path=reg['registry_path'],
            placeholders_dir=reg['placeholders_dir'],
            verify_url=verify_url,
            opener=opener,
        )
        return {
            'status': 'OK',
            'action': 'repair',
            'activeSite': target_site,
            'activeRelease': str(repaired_release),
            'cleanedLeftovers': cleaned,
            'verified': verified,
        }
