#!/usr/bin/env python3
"""Standardized backup snapshot creator, legacy/standard discovery, and safe one-click rollback."""
from contextlib import closing
import json
import os
from pathlib import Path
import platform
import re
import secrets
import shutil
import sqlite3
import subprocess
import sys
import time

try:
    import path_safety
    import recovery_journal
    import release_contract as contract
    import xray_core_manager as core_mgr
    import xray_preflight as preflight
except ImportError:  # pragma: no cover
    from release import path_safety
    from release import recovery_journal
    from release import release_contract as contract
    from release import xray_core_manager as core_mgr
    from release import xray_preflight as preflight


DEFAULT_BACKUP_ROOT = Path('/root/backups/3xui-work-sun')
DEFAULT_LEGACY_BACKUP_PARENT = Path('/root/backups')
DEFAULT_LEGACY_ROOT_DIR = Path('/root')
DEFAULT_OPT_PANEL = Path('/opt/3xui-work-sun')
DEFAULT_OPT_WORK_SUN = Path('/opt/3xui-work-sun')
DEFAULT_DATA_DIR = Path('/var/lib/3xui-work-sun')
DEFAULT_STATE_DIR = Path('/var/lib/3xui-work-sun')
DEFAULT_PANEL_SERVICE = '3xui-work-sun.service'

_SAFE_BACKUP_ID_RE = re.compile(r'^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$')
_SAFE_VERSION_RE = re.compile(r'^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$')
_HOST_ARCH_MAP = {
    'x86_64': 'amd64',
    'amd64': 'amd64',
    'aarch64': 'arm64',
    'arm64': 'arm64',
}


class RollbackError(RuntimeError):
    """Raised when backup validation or panel rollback fails."""


def _detect_arch(machine: str | None = None) -> str:
    raw = (machine or platform.machine() or '').strip().lower()
    if raw not in _HOST_ARCH_MAP:
        raise RollbackError(f'unsupported host architecture: {raw!r}')
    return _HOST_ARCH_MAP[raw]


def validate_backup_id(backup_id: str) -> str:
    val = str(backup_id or '').strip()
    if not _SAFE_BACKUP_ID_RE.fullmatch(val) or '..' in val:
        raise RollbackError(f'unsafe backup identifier: {backup_id!r}')
    return val


def _sanitize_version_label(version: str | None) -> str:
    raw = str(version or 'unknown').strip() or 'unknown'
    cleaned = re.sub(r'[^A-Za-z0-9._-]+', '-', raw).strip('.-')
    if not cleaned or '..' in cleaned or not _SAFE_VERSION_RE.fullmatch(cleaned[:64]):
        return 'unknown'
    return cleaned[:64]


def _default_run_cmd(args, *, timeout: int = 30):
    return subprocess.run(
        list(args),
        capture_output=True,
        text=True,
        timeout=timeout,
        check=True,
    )


def _allowed_roots(*extra_paths: Path | None) -> tuple[str, ...]:
    roots = list(path_safety.default_allowed_roots())
    for item in extra_paths:
        if item is not None:
            roots.append(os.fspath(item))
    return tuple(roots)


def _snapshot_sqlite(src_db: Path, dst_db: Path) -> None:
    if src_db.is_symlink() or not src_db.is_file():
        raise RollbackError(f'missing or symlink SQLite database: {src_db}')
    dst_db.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    with closing(sqlite3.connect(src_db.resolve().as_uri() + '?mode=ro', uri=True)) as src:
        with closing(sqlite3.connect(dst_db)) as dst:
            src.backup(dst)
            row = dst.execute('PRAGMA integrity_check').fetchone()
            if row != ('ok',):
                raise RollbackError(f'SQLite snapshot integrity_check failed: {row}')
    os.chmod(dst_db, 0o600)
    if os.name == 'posix':
        with dst_db.open('rb') as handle:
            os.fsync(handle.fileno())


def _verify_sqlite_readonly(db_path: Path) -> None:
    if db_path.is_symlink() or not db_path.is_file():
        raise RollbackError(f'missing or symlink SQLite database in backup: {db_path}')
    try:
        with closing(sqlite3.connect(db_path.resolve().as_uri() + '?mode=ro&immutable=1', uri=True)) as conn:
            row = conn.execute('PRAGMA integrity_check').fetchone()
            if row != ('ok',):
                raise RollbackError(f'backup SQLite integrity_check failed ({db_path}): {row}')
    except sqlite3.DatabaseError as exc:
        raise RollbackError(f'corrupt SQLite database in backup ({db_path}): {exc}') from exc


def _atomic_copy_file(source: Path, destination: Path, mode: int) -> None:
    if source.is_symlink() or not source.is_file():
        raise RollbackError(f'missing or symlink source file: {source}')
    if destination.is_symlink():
        raise RollbackError(f'refusing to overwrite symlink destination: {destination}')
    destination.parent.mkdir(mode=0o750, parents=True, exist_ok=True)

    tmp = destination.parent / f'.{destination.name}.rb-{secrets.token_hex(8)}'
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


def _detect_live_panel_targets(opt_panel: Path, opt_work_sun: Path) -> list[Path]:
    targets = []
    for base in (opt_panel, opt_work_sun):
        cand = base / 'panel' / 'x-ui'
        if cand.exists() or cand.is_symlink() or (base / 'panel').is_dir():
            targets.append(cand)
    if not targets:
        targets.append(opt_panel / 'panel' / 'x-ui')
    return targets


def _detect_panel_version(
    panel_bin: Path | None,
    installed_json: Path,
    manifest_path: Path,
    *,
    run_cmd_fn=_default_run_cmd,
) -> str:
    if installed_json.is_file() and not installed_json.is_symlink():
        try:
            data = json.loads(installed_json.read_text(encoding='utf-8'))
            ver = str(data.get('version') or '').strip()
            if ver and ver not in ('3.11.0-work-sun', '3.12.0-work-sun'):
                return ver
        except Exception:
            pass
    if manifest_path.is_file() and not manifest_path.is_symlink():
        try:
            data = json.loads(manifest_path.read_text(encoding='utf-8'))
            tag = str((data.get('git') or {}).get('releaseTag') or '').strip()
            if tag:
                return tag
        except Exception:
            pass
    if panel_bin is not None and panel_bin.is_file() and not panel_bin.is_symlink() and os.access(panel_bin, os.X_OK):
        try:
            res = run_cmd_fn([str(panel_bin), '-v'], timeout=5)
            out = (res.stdout or '').strip().splitlines()
            if out and out[0].strip():
                return out[0].strip()
        except Exception:
            pass
    return 'unknown'


def _find_first_existing(candidates: tuple[Path, ...]) -> Path | None:
    for cand in candidates:
        if cand.is_file() and not cand.is_symlink():
            return cand
    return None


def create_backup_snapshot(
    *,
    version: str | None = None,
    kind: str = 'upgrade',
    backup_root: Path = DEFAULT_BACKUP_ROOT,
    opt_panel: Path = DEFAULT_OPT_PANEL,
    opt_work_sun: Path = DEFAULT_OPT_WORK_SUN,
    data_dir: Path = DEFAULT_DATA_DIR,
    state_dir: Path = DEFAULT_STATE_DIR,
    run_cmd_fn=_default_run_cmd,
    arch: str | None = None,
) -> dict:
    """Create a standardized verified backup under <backup_root>/<UTC_STAMP>-<VERSION>/."""
    broot = path_safety.safe_confined_path(backup_root, allowed_roots=_allowed_roots(backup_root))
    opanel = path_safety.safe_confined_path(opt_panel, allowed_roots=_allowed_roots(opt_panel))
    ows = path_safety.safe_confined_path(opt_work_sun, allowed_roots=_allowed_roots(opt_work_sun))
    ddir = path_safety.safe_confined_path(data_dir, allowed_roots=_allowed_roots(data_dir))
    sdir = path_safety.safe_confined_path(state_dir, allowed_roots=_allowed_roots(state_dir))

    panel_src = _find_first_existing((opanel / 'panel' / 'x-ui', ows / 'panel' / 'x-ui'))
    installed_src = _find_first_existing((sdir / 'installed-release.json',))
    manifest_src = _find_first_existing((ows / 'release-manifest.json', opanel / 'release-manifest.json'))
    sig_src = _find_first_existing((ows / 'release-manifest.json.sig', opanel / 'release-manifest.json.sig'))
    cfg_src = _find_first_existing((opanel / 'panel' / 'bin' / 'config.json', ows / 'panel' / 'bin' / 'config.json'))
    db_src = ddir / 'x-ui.db'

    resolved_ver = _sanitize_version_label(
        version or _detect_panel_version(
            panel_src,
            installed_src or (sdir / 'installed-release.json'),
            manifest_src or (ows / 'release-manifest.json'),
            run_cmd_fn=run_cmd_fn,
        )
    )
    utc_stamp = time.strftime('%Y%m%dT%H%M%SZ', time.gmtime())
    if kind == 'pre-rollback':
        dir_name = f'pre-rollback-{utc_stamp}'
    else:
        dir_name = f'{utc_stamp}-{resolved_ver}'

    broot.mkdir(mode=0o700, parents=True, exist_ok=True)
    snap_dir = broot / dir_name
    if snap_dir.exists():
        snap_dir = broot / f'{dir_name}-{secrets.token_hex(3)}'
    snap_dir.mkdir(mode=0o700, parents=False, exist_ok=False)

    files_sha: dict[str, str] = {}
    if db_src.is_file():
        dst_db = snap_dir / 'x-ui.db'
        _snapshot_sqlite(db_src, dst_db)
        files_sha['x-ui.db'] = contract.sha256_file(dst_db)

    if panel_src is not None:
        dst_panel = snap_dir / 'panel' / 'x-ui'
        dst_panel.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        _atomic_copy_file(panel_src, dst_panel, 0o700)
        files_sha['panel/x-ui'] = contract.sha256_file(dst_panel)

    cascade_src = _find_first_existing((Path('/etc/3xui-work-sun/cascade-exit.json'),))
    panel_gate_src = _find_first_existing((ddir / 'panel-gate.json',))
    reverse_src = _find_first_existing((ddir / 'reverse-tunnel.json',))
    for rel, src_path in (
        ('installed-release.json', installed_src),
        ('config.json', cfg_src),
        ('release-manifest.json', manifest_src),
        ('release-manifest.json.sig', sig_src),
        ('cascade-exit.json', cascade_src),
        ('panel-gate.json', panel_gate_src),
        ('reverse-tunnel.json', reverse_src),
    ):
        if src_path is not None:
            dst = snap_dir / rel
            _atomic_copy_file(src_path, dst, 0o600)
            files_sha[rel] = contract.sha256_file(dst)

    target_arch = arch or _detect_arch()
    meta = {
        'schemaVersion': 1,
        'id': snap_dir.name,
        'kind': kind,
        'version': resolved_ver,
        'arch': target_arch,
        'createdAtUtc': recovery_journal.utc_now_iso(),
        'files': files_sha,
    }
    meta_path = snap_dir / 'backup-meta.json'
    recovery_journal.atomic_write_json(meta_path, meta, mode=0o600, embed_integrity=False, write_sidecar=False)
    recovery_journal.sync_directory(snap_dir)
    return {
        'status': 'BACKUP_CREATED',
        'id': snap_dir.name,
        'path': str(snap_dir),
        'version': resolved_ver,
        'kind': kind,
        'files': sorted(files_sha),
    }


def _inspect_backup_dir(entry: Path, *, fmt: str) -> dict | None:
    if entry.is_symlink() or not entry.is_dir():
        return None
    name = entry.name
    if name.startswith('xray-') or name.startswith('.'):
        return None

    meta_path = entry / 'backup-meta.json'
    meta = {}
    if meta_path.is_file() and not meta_path.is_symlink():
        try:
            meta = json.loads(meta_path.read_text(encoding='utf-8'))
        except Exception:
            meta = {}

    db_file = _find_first_existing((entry / 'x-ui.db', entry / 'database' / 'x-ui.db'))
    panel_file = _find_first_existing((entry / 'panel' / 'x-ui', entry / 'components' / 'panel' / 'x-ui', entry / 'x-ui'))
    kind = str(meta.get('kind') or ('pre-rollback' if name.startswith('pre-rollback-') else 'upgrade'))
    version = str(meta.get('version') or '')
    if not version:
        m_ver = re.search(r'(v\d+\.\d+\.\d+(?:[._-][A-Za-z0-9]+)?)', name)
        version = m_ver.group(1) if m_ver else 'legacy'
    created_utc = str(meta.get('createdAtUtc') or '')
    if not created_utc:
        try:
            created_utc = time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime(entry.stat().st_mtime))
        except OSError:
            created_utc = ''

    return {
        'id': name,
        'path': str(entry),
        'format': fmt,
        'kind': kind,
        'version': version,
        'createdAtUtc': created_utc,
        'hasDb': db_file is not None,
        'hasPanelBinary': panel_file is not None,
        'dbPath': str(db_file) if db_file else None,
        'panelBinaryPath': str(panel_file) if panel_file else None,
        'mtime': entry.stat().st_mtime if entry.exists() else 0.0,
    }


def discover_backups(
    *,
    backup_root: Path = DEFAULT_BACKUP_ROOT,
    legacy_backup_parent: Path = DEFAULT_LEGACY_BACKUP_PARENT,
    legacy_root_dir: Path = DEFAULT_LEGACY_ROOT_DIR,
) -> list[dict]:
    """Discover standardized and legacy 3xui-work-sun backups sorted newest-first."""
    entries: list[dict] = []
    seen_paths: set[str] = set()

    def _collect(candidate: Path, fmt: str) -> None:
        real = os.path.realpath(candidate)
        if real in seen_paths:
            return
        info = _inspect_backup_dir(candidate, fmt=fmt)
        if info is not None:
            seen_paths.add(real)
            entries.append(info)

    broot = path_safety.safe_confined_path(backup_root, allowed_roots=_allowed_roots(backup_root))
    if broot.is_dir() and not broot.is_symlink():
        for item in sorted(broot.iterdir()):
            _collect(item, 'standard')

    lparent = path_safety.safe_confined_path(legacy_backup_parent, allowed_roots=_allowed_roots(legacy_backup_parent))
    if lparent.is_dir() and not lparent.is_symlink():
        for item in sorted(lparent.iterdir()):
            if item.name.startswith('3xui-work-sun-'):
                _collect(item, 'legacy')

    if legacy_root_dir.is_dir() and not legacy_root_dir.is_symlink():
        for item in sorted(legacy_root_dir.iterdir()):
            if item.name.startswith('backup-xui-'):
                _collect(item, 'legacy')

    entries.sort(key=lambda item: (item['mtime'], item['id']), reverse=True)
    for item in entries:
        item.pop('mtime', None)
    return entries


def resolve_backup_target(
    backup_id: str | None = None,
    *,
    backup_root: Path = DEFAULT_BACKUP_ROOT,
    legacy_backup_parent: Path = DEFAULT_LEGACY_BACKUP_PARENT,
    legacy_root_dir: Path = DEFAULT_LEGACY_ROOT_DIR,
) -> dict:
    """Resolve explicit backup ID or pick the newest valid upgrade backup."""
    if backup_id:
        safe_id = validate_backup_id(backup_id)
        for item in discover_backups(
            backup_root=backup_root,
            legacy_backup_parent=legacy_backup_parent,
            legacy_root_dir=legacy_root_dir,
        ):
            if item['id'] == safe_id:
                return item
        raise RollbackError(f'backup not found: {safe_id}')

    candidates = discover_backups(
        backup_root=backup_root,
        legacy_backup_parent=legacy_backup_parent,
        legacy_root_dir=legacy_root_dir,
    )
    for item in candidates:
        if item['kind'] != 'pre-rollback' and item['hasDb'] and item['hasPanelBinary']:
            return item
    raise RollbackError('no valid backup containing both x-ui.db and panel/x-ui found')


def validate_backup_entry(
    backup_info: dict,
    *,
    expected_arch: str | None = None,
    backup_root: Path = DEFAULT_BACKUP_ROOT,
    legacy_backup_parent: Path = DEFAULT_LEGACY_BACKUP_PARENT,
    legacy_root_dir: Path = DEFAULT_LEGACY_ROOT_DIR,
) -> dict:
    """Validate backup confinement, metadata digests, ELF64 panel binary, and SQLite integrity."""
    allowed = _allowed_roots(backup_root, legacy_backup_parent, legacy_root_dir)
    bdir = path_safety.safe_confined_path(backup_info['path'], allowed_roots=allowed)
    if bdir.is_symlink() or not bdir.is_dir():
        raise RollbackError(f'unsafe or missing backup directory: {bdir}')

    db_raw = backup_info.get('dbPath')
    panel_raw = backup_info.get('panelBinaryPath')
    if not db_raw:
        raise RollbackError(f'backup {bdir.name} is missing x-ui.db')
    if not panel_raw:
        raise RollbackError(f'backup {bdir.name} is missing panel/x-ui binary')

    db_path = path_safety.safe_confined_path(db_raw, allowed_roots=allowed)
    panel_path = path_safety.safe_confined_path(panel_raw, allowed_roots=allowed)
    if panel_path.is_symlink() or not panel_path.is_file():
        raise RollbackError(f'missing or symlink panel binary in backup: {panel_path}')

    target_arch = expected_arch or _detect_arch()
    contract.check_elf64_arch(panel_path, target_arch)

    meta_path = bdir / 'backup-meta.json'
    if meta_path.is_file() and not meta_path.is_symlink():
        meta = json.loads(meta_path.read_text(encoding='utf-8'))
        recorded = meta.get('files') or {}
        for rel, expected_sha in recorded.items():
            fpath = path_safety.safe_confined_path(bdir / rel, allowed_roots=allowed)
            if fpath.is_symlink() or not fpath.is_file():
                raise RollbackError(f'backup file missing ({rel}) in {bdir.name}')
            if contract.sha256_file(fpath) != expected_sha:
                raise RollbackError(f'backup SHA-256 mismatch for {rel} in {bdir.name}')

    _verify_sqlite_readonly(db_path)
    return {
        'id': bdir.name,
        'path': str(bdir),
        'version': backup_info.get('version', 'unknown'),
        'arch': target_arch,
        'dbPath': str(db_path),
        'panelBinaryPath': str(panel_path),
        'panelSha256': contract.sha256_file(panel_path),
        'dbIntegrity': 'ok',
    }


def _detect_panel_service(explicit_service: str | None = None) -> str:
    if explicit_service:
        return explicit_service
    if Path('/etc/systemd/system/3xui-work-sun.service').exists():
        return '3xui-work-sun.service'
    if Path('/etc/systemd/system/3xui-pro-fork.service').exists():
        return '3xui-pro-fork.service'
    return DEFAULT_PANEL_SERVICE


def _remove_sqlite_sidecars(db_path: Path) -> None:
    for suffix in ('-wal', '-shm', '-journal'):
        sidecar = Path(f'{db_path}{suffix}')
        if sidecar.is_symlink() or sidecar.is_file():
            sidecar.unlink()


def _verify_restored_runtime(
    *,
    service: str | None,
    config_path: Path | None,
    xray_bin: Path | None,
    db_path: Path,
    run_cmd_fn,
) -> dict:
    _verify_sqlite_readonly(db_path)
    service_active = False
    if service:
        run_cmd_fn(['systemctl', 'is-active', '--quiet', service])
        service_active = True

    preflight_ok = None
    xray_tested = False
    if config_path is not None and config_path.is_file():
        cfg = json.loads(config_path.read_text(encoding='utf-8'))
        report = preflight.validate_xray_config(cfg)
        preflight_ok = report.ok
        if not report.ok:
            raise RollbackError('post-rollback preflight failed: ' + '; '.join(report.errors))
        if xray_bin is not None and xray_bin.is_file():
            run_cmd_fn([str(xray_bin), 'run', '-test', '-c', str(config_path)])
            xray_tested = True

    return {
        'dbIntegrity': 'ok',
        'serviceActive': service_active,
        'preflightOk': preflight_ok,
        'xrayConfigTested': xray_tested,
    }


def execute_rollback(
    backup_id: str | None = None,
    *,
    dry_run: bool = False,
    yes: bool = False,
    backup_root: Path = DEFAULT_BACKUP_ROOT,
    legacy_backup_parent: Path = DEFAULT_LEGACY_BACKUP_PARENT,
    legacy_root_dir: Path = DEFAULT_LEGACY_ROOT_DIR,
    opt_panel: Path = DEFAULT_OPT_PANEL,
    opt_work_sun: Path = DEFAULT_OPT_WORK_SUN,
    data_dir: Path = DEFAULT_DATA_DIR,
    state_dir: Path = DEFAULT_STATE_DIR,
    service: str | None = None,
    config_path: Path | None = None,
    xray_bin: Path | None = None,
    expected_arch: str | None = None,
    run_cmd_fn=None,
) -> dict:
    """Validate target backup, snapshot current state, and atomically restore panel binary and DB."""
    runner = run_cmd_fn or _default_run_cmd
    target = resolve_backup_target(
        backup_id,
        backup_root=backup_root,
        legacy_backup_parent=legacy_backup_parent,
        legacy_root_dir=legacy_root_dir,
    )
    validated = validate_backup_entry(
        target,
        expected_arch=expected_arch,
        backup_root=backup_root,
        legacy_backup_parent=legacy_backup_parent,
        legacy_root_dir=legacy_root_dir,
    )

    opanel = path_safety.safe_confined_path(opt_panel, allowed_roots=_allowed_roots(opt_panel))
    ows = path_safety.safe_confined_path(opt_work_sun, allowed_roots=_allowed_roots(opt_work_sun))
    ddir = path_safety.safe_confined_path(data_dir, allowed_roots=_allowed_roots(data_dir))
    sdir = path_safety.safe_confined_path(state_dir, allowed_roots=_allowed_roots(state_dir))
    resolved_svc = _detect_panel_service(service)
    panel_targets = _detect_live_panel_targets(opanel, ows)

    if config_path is not None:
        cfg_path = path_safety.safe_confined_path(config_path, allowed_roots=_allowed_roots(config_path))
    else:
        cfg_path = _find_first_existing((opanel / 'panel' / 'bin' / 'config.json', ows / 'panel' / 'bin' / 'config.json'))

    if xray_bin is not None:
        xbin = path_safety.safe_xray_binary_path(xray_bin, allowed_roots=_allowed_roots(xray_bin))
    else:
        arch_xray = f'xray-linux-{expected_arch}' if expected_arch in ('amd64', 'arm64') else 'xray-linux-amd64'
        xbin = _find_first_existing((
            opanel / 'panel' / 'bin' / arch_xray,
            ows / 'panel' / 'bin' / arch_xray,
            opanel / 'panel' / 'bin' / 'xray-linux-amd64',
            ows / 'panel' / 'bin' / 'xray-linux-amd64',
            opanel / 'panel' / 'bin' / 'xray-linux-arm64',
            ows / 'panel' / 'bin' / 'xray-linux-arm64',
        ))

    if dry_run:
        return {
            'status': 'DRY_RUN_OK',
            'backup': validated,
            'service': resolved_svc,
            'targets': [str(p) for p in panel_targets],
            'database': str(ddir / 'x-ui.db'),
            'configPath': str(cfg_path) if cfg_path else None,
            'xrayBin': str(xbin) if xbin else None,
            'checks': {
                'dbIntegrity': 'ok',
                'panelBinaryElf': True,
                'arch': validated['arch'],
            },
            'actions': [
                'create pre-rollback snapshot',
                f'stop {resolved_svc}',
                'restore panel/x-ui and x-ui.db atomically (clean -wal/-shm)',
                f'start {resolved_svc} and verify xray run -test + preflight',
            ],
        }

    if not yes and sys.stdin.isatty():
        answer = input(f"Restore backup {validated['id']} (version={validated['version']})? [y/N]: ").strip().lower()
        if answer not in ('y', 'yes'):
            raise RollbackError('rollback aborted by operator')

    pre_snapshot = create_backup_snapshot(
        kind='pre-rollback',
        backup_root=backup_root,
        opt_panel=opanel,
        opt_work_sun=ows,
        data_dir=ddir,
        state_dir=sdir,
        run_cmd_fn=runner,
        arch=validated['arch'],
    )

    bdir = Path(validated['path'])
    src_panel = Path(validated['panelBinaryPath'])
    src_db = Path(validated['dbPath'])
    live_db = ddir / 'x-ui.db'

    try:
        if resolved_svc:
            runner(['systemctl', 'stop', resolved_svc])

        for p_target in panel_targets:
            _atomic_copy_file(src_panel, p_target, 0o700)

        _remove_sqlite_sidecars(live_db)
        _atomic_copy_file(src_db, live_db, 0o600)
        _remove_sqlite_sidecars(live_db)

        restored_inst = _find_first_existing((bdir / 'installed-release.json',))
        if restored_inst is not None:
            try:
                parsed_inst = json.loads(restored_inst.read_text(encoding='utf-8'))
            except (OSError, ValueError):
                parsed_inst = None
            if isinstance(parsed_inst, dict):
                parsed_inst.pop('_integrity', None)
                sdir.mkdir(mode=0o700, parents=True, exist_ok=True)
                recovery_journal.atomic_write_json(
                    sdir / 'installed-release.json',
                    parsed_inst,
                    mode=0o600,
                    embed_integrity=True,
                    write_sidecar=True,
                )
            else:
                _atomic_copy_file(restored_inst, sdir / 'installed-release.json', 0o600)
        else:
            record = {
                'schemaVersion': 1,
                'project': contract.PROJECT_NAME,
                'version': validated['version'],
                'restoredFromBackup': validated['id'],
                'installedAtUtc': recovery_journal.utc_now_iso(),
            }
            sdir.mkdir(mode=0o700, parents=True, exist_ok=True)
            recovery_journal.atomic_write_json(
                sdir / 'installed-release.json',
                record,
                mode=0o600,
                embed_integrity=True,
                write_sidecar=True,
            )

        for mf_name in ('release-manifest.json', 'release-manifest.json.sig'):
            mf_src = _find_first_existing((bdir / mf_name,))
            if mf_src is not None and ows.is_dir():
                _atomic_copy_file(mf_src, ows / mf_name, 0o600)

        restored_gate = _find_first_existing((bdir / 'panel-gate.json',))
        try:
            import panel_gate as gate_mod
        except ImportError:  # pragma: no cover
            from release import panel_gate as gate_mod
        if restored_gate is not None:
            _atomic_copy_file(restored_gate, ddir / 'panel-gate.json', 0o600)
            try:
                loaded_gate = gate_mod.read_state(ddir / 'panel-gate.json')
                if loaded_gate is not None:
                    gate_mod.write_snippets(loaded_gate)
                    if resolved_svc:
                        runner(['nginx', '-t'])
                        runner(['systemctl', 'reload', 'nginx'])
            except Exception:
                pass
        elif (gate_mod.DEFAULT_ETC_DIR / gate_mod.DEFAULT_HTTP_SNIPPET_NAME).is_file():
            # Rolling back to a pre-v1.15.0 backup: switch snippets to disabled pass-through so nginx -t stays valid.
            try:
                cur_gate = gate_mod.read_state(ddir / 'panel-gate.json')
                if cur_gate is not None and cur_gate.get('enabled'):
                    cur_gate['enabled'] = False
                    gate_mod.save_state(cur_gate, ddir / 'panel-gate.json')
                    gate_mod.write_snippets(cur_gate)
                    if resolved_svc:
                        runner(['nginx', '-t'])
                        runner(['systemctl', 'reload', 'nginx'])
            except Exception:
                pass

        restored_reverse = _find_first_existing((bdir / 'reverse-tunnel.json',))
        try:
            import reverse_tunnel as rev_mod
        except ImportError:  # pragma: no cover
            from release import reverse_tunnel as rev_mod
        rev_etc = gate_mod.DEFAULT_ETC_DIR if ddir == DEFAULT_DATA_DIR else (ddir / 'panel-gate-etc')
        if restored_reverse is not None:
            try:
                raw_rev = json.loads(restored_reverse.read_text(encoding='utf-8'))
                if isinstance(raw_rev, dict):
                    raw_rev.pop('_integrity', None)
                    saved_rev = rev_mod.save_reverse_state(raw_rev, ddir / 'reverse-tunnel.json')
                    try:
                        dom, _sub, _, _, _ = rev_mod._discover_host_domains(
                            ddir / 'preview-web.json', live_db, ddir / 'panel-gate.json'
                        )
                        snip_txt = rev_mod.render_reverse_server_snippet(saved_rev.get('tunnels') or [], domain=dom)
                        rev_mod._atomic_write_bytes(rev_mod.snippet_path(rev_etc), snip_txt.encode('utf-8'), 0o600)
                    except Exception:
                        rev_mod.ensure_empty_reverse_snippet(etc_dir=rev_etc)
            except Exception:
                pass
        else:
            # Rolling back to a pre-v1.16.0 backup: clear reverse-tunnel.json and leave a valid 0600 empty snippet.
            (ddir / 'reverse-tunnel.json').unlink(missing_ok=True)
            (ddir / 'reverse-tunnel.json.integrity.json').unlink(missing_ok=True)
            if rev_etc.is_dir() or (rev_etc / rev_mod.DEFAULT_REVERSE_SERVER_SNIPPET_NAME).is_file():
                try:
                    rev_mod.ensure_empty_reverse_snippet(etc_dir=rev_etc, overwrite=True)
                except Exception:
                    pass

        if resolved_svc:
            runner(['systemctl', 'start', resolved_svc])

        post = _verify_restored_runtime(
            service=resolved_svc,
            config_path=cfg_path,
            xray_bin=xbin,
            db_path=live_db,
            run_cmd_fn=runner,
        )
    except Exception as exc:
        raise RollbackError(
            f"rollback from {validated['id']} failed: {exc}; pre-rollback snapshot preserved at {pre_snapshot['path']}"
        ) from exc

    return {
        'status': 'ROLLED_BACK',
        'restoredBackup': validated['id'],
        'restoredVersion': validated['version'],
        'panelSha256': validated['panelSha256'],
        'preRollbackSnapshot': pre_snapshot['path'],
        'service': resolved_svc,
        'verification': post,
    }
