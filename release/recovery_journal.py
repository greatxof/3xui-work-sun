#!/usr/bin/env python3
"""Crash-safe atomic JSON journals, integrity validation, and recovery inspection."""
import copy
from contextlib import closing
import hashlib
import json
import os
from pathlib import Path
import secrets
import sqlite3
import stat
import time

try:
    import backup_candidate as _backup_candidate
except ImportError:  # pragma: no cover
    from release import backup_candidate as _backup_candidate


DEFAULT_JOURNALS = (
    'preview-panel.json',
    'preview-panel-inbounds.json',
    'preview-vpn-inbounds.json',
    'preview-web.json',
    'update-journal.json',
    'reconcile-journal.json',
)

JOURNAL_PHASES = {
    'preview-panel.json': frozenset({'CONFIGURING', 'READY', 'RECOVERY_REQUIRED'}),
    'preview-panel-inbounds.json': frozenset({
        'PREPARING', 'STAGING', 'STAGED', 'STOPPING_STANDALONE',
        'ACTIVATING_NATIVE', 'READY', 'ROLLING_BACK', 'ROLLED_BACK', 'RECOVERY_REQUIRED',
    }),
    'preview-vpn-inbounds.json': frozenset({
        'PREPARING',
        'STAGING_WIREGUARD', 'STAGED_WIREGUARD',
        'STAGING_AMNEZIAWG-3.1', 'STAGED_AMNEZIAWG-3.1',
        'STAGING_HYSTERIA2', 'STAGED_HYSTERIA2',
        'STOPPING_STANDALONE_AWG', 'STOPPING_LAB_STANDALONE_AWG',
        'ACTIVATING', 'CONFIGURED_NOT_ACCEPTED', 'READY', 'RECOVERY_REQUIRED',
    }),
    'preview-web.json': frozenset({'READY', 'RECOVERY_REQUIRED'}),
    'update-journal.json': frozenset({
        'CHECK', 'VERIFY', 'PREPARING', 'BACKUP_VERIFIED', 'DRY_RUN',
        'STAGING', 'STAGED', 'TESTING', 'DEPLOYING', 'VERIFYING',
        'READY', 'ROLLING_BACK', 'ROLLED_BACK', 'RECOVERY_REQUIRED',
    }),
    'reconcile-journal.json': frozenset({
        'PREPARING', 'STAGING', 'VERIFYING', 'READY', 'ABORTED_CLEAN', 'RECOVERY_REQUIRED',
    }),
}

TERMINAL_PHASES = {
    'preview-panel.json': frozenset({'READY'}),
    'preview-panel-inbounds.json': frozenset({'READY', 'ROLLED_BACK'}),
    'preview-vpn-inbounds.json': frozenset({'READY'}),
    'preview-web.json': frozenset({'READY'}),
    'update-journal.json': frozenset({'READY', 'ROLLED_BACK'}),
    'reconcile-journal.json': frozenset({'READY', 'ABORTED_CLEAN'}),
}

PRE_LIVE_PHASES = frozenset({
    'CHECK', 'VERIFY', 'PREPARING', 'BACKUP_VERIFIED', 'DRY_RUN',
    'STAGING', 'STAGED', 'TESTING',
})

LIVE_MUTATION_PHASES = frozenset({
    'DEPLOYING', 'STOPPING_STANDALONE', 'STOPPING_STANDALONE_AWG',
    'STOPPING_LAB_STANDALONE_AWG', 'ACTIVATING', 'ACTIVATING_NATIVE',
    'ROLLING_BACK', 'CONFIGURED_NOT_ACCEPTED', 'RECOVERY_REQUIRED',
})


class RecoveryRequiredError(RuntimeError):
    """Fail-closed exception raised when durability or state integrity is compromised."""

    def __init__(self, message):
        text = str(message)
        if not text.startswith('RECOVERY_REQUIRED:'):
            text = 'RECOVERY_REQUIRED: ' + text
        super().__init__(text)


def utc_now_iso():
    return time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())


def integrity_sidecar_path(path):
    target = Path(path)
    return target.with_name(target.name + '.integrity.json')


def sync_directory(path):
    if os.name != 'posix':
        return
    flags = os.O_RDONLY | getattr(os, 'O_DIRECTORY', 0)
    fd = os.open(path, flags)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _expected_uid():
    if os.name != 'posix':
        return None
    uid = os.geteuid()
    return 0 if uid == 0 else uid


def _validate_parent_dir(parent, *, require_private=False):
    parent = Path(parent)
    try:
        st = parent.lstat()
    except OSError as exc:
        raise RecoveryRequiredError(f'missing or inaccessible parent directory {parent}: {exc}') from exc
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        raise RecoveryRequiredError(f'symlink or non-directory parent refused: {parent}')
    if os.name == 'posix':
        expected_uid = _expected_uid()
        if expected_uid == 0 and st.st_uid != 0:
            raise RecoveryRequiredError(f'untrusted directory owner for {parent}')
        if expected_uid not in (None, 0) and st.st_uid not in (0, expected_uid):
            raise RecoveryRequiredError(f'untrusted directory owner for {parent}')
        if st.st_mode & 0o022:
            raise RecoveryRequiredError(f'group/world writable directory refused: {parent}')
        if require_private and (st.st_mode & 0o077):
            raise RecoveryRequiredError(f'private directory permissions required: {parent}')
    return st


def _validate_regular_file(path, *, require_private=True):
    path = Path(path)
    try:
        st = path.lstat()
    except FileNotFoundError as exc:
        raise RecoveryRequiredError(f'missing state file: {path}') from exc
    except OSError as exc:
        raise RecoveryRequiredError(f'unreadable state file {path}: {exc}') from exc
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        raise RecoveryRequiredError(f'symlink or non-regular file refused: {path}')
    if os.name == 'posix':
        expected_uid = _expected_uid()
        if expected_uid == 0 and st.st_uid != 0:
            raise RecoveryRequiredError(f'untrusted file owner for {path}')
        if expected_uid not in (None, 0) and st.st_uid not in (0, expected_uid):
            raise RecoveryRequiredError(f'untrusted file owner for {path}')
        if st.st_mode & 0o022:
            raise RecoveryRequiredError(f'group/world writable file refused: {path}')
        if require_private and (st.st_mode & 0o077):
            raise RecoveryRequiredError(f'private permissions (0600) required for {path}')
    return st


def _canonical_digest(mapping):
    clean = {k: v for k, v in mapping.items() if k != '_integrity'}
    encoded = json.dumps(clean, sort_keys=True, separators=(',', ':')).encode('utf-8')
    return hashlib.sha256(encoded).hexdigest()


def atomic_write_json(path, payload, mode=0o600, *, embed_integrity=False, write_sidecar=True):
    """Atomically write JSON with O_CREAT|O_EXCL|O_NOFOLLOW, fsync, replace, and dir fsync."""
    path = Path(path)
    if not isinstance(payload, (dict, list)):
        raise ValueError('JSON payload must be a dict or list')
    if embed_integrity and not isinstance(payload, dict):
        raise ValueError('embed_integrity requires a dict payload')

    _validate_parent_dir(path.parent, require_private=False)
    if path.is_symlink():
        raise RecoveryRequiredError(f'symlink target refused: {path}')
    if path.exists():
        _validate_regular_file(path, require_private=False)

    if embed_integrity:
        data_obj = copy.deepcopy(payload)
        data_obj.pop('_integrity', None)
        data_obj['_integrity'] = {
            'sha256': _canonical_digest(data_obj),
            'written_at_utc': utc_now_iso(),
        }
    else:
        data_obj = payload

    encoded = (json.dumps(data_obj, indent=2, sort_keys=True) + '\n').encode('utf-8')
    tmp = path.parent / f'.{path.name}.tmp-{secrets.token_hex(8)}'
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, 'O_NOFOLLOW', 0)
    fd = os.open(tmp, flags, mode)
    try:
        with os.fdopen(fd, 'wb') as stream:
            fd = -1
            if os.name == 'posix':
                os.fchmod(stream.fileno(), mode)
            stream.write(encoded)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(tmp, path)
        sync_directory(path.parent)
    finally:
        if fd >= 0:
            os.close(fd)
        if tmp.exists():
            tmp.unlink()

    if write_sidecar:
        sidecar = integrity_sidecar_path(path)
        sidecar_mode = (mode & 0o600) or 0o600
        sidecar_payload = {
            'schema': 1,
            'target': path.name,
            'sha256': hashlib.sha256(encoded).hexdigest(),
            'size': len(encoded),
            'written_at_utc': utc_now_iso(),
        }
        atomic_write_json(
            sidecar,
            sidecar_payload,
            mode=sidecar_mode,
            embed_integrity=False,
            write_sidecar=False,
        )
    return path


def verify_json_bytes_and_sidecar(
    path,
    raw_bytes=None,
    *,
    require_private=True,
    require_integrity=False,
    allowed_phases=None,
    expect_dict=True,
):
    """Parse JSON bytes and verify sidecar/embedded integrity; fail closed on mismatch."""
    path = Path(path)
    if raw_bytes is None:
        try:
            raw_bytes = path.read_bytes()
        except OSError as exc:
            raise RecoveryRequiredError(f'failed reading {path}: {exc}') from exc
    if not raw_bytes or not raw_bytes.strip():
        raise RecoveryRequiredError(f'empty or truncated JSON state: {path}')

    sidecar = integrity_sidecar_path(path)
    sidecar_present = False
    if sidecar.is_symlink():
        raise RecoveryRequiredError(f'symlink integrity sidecar refused: {sidecar}')
    if sidecar.exists():
        sidecar_present = True
        _validate_regular_file(sidecar, require_private=require_private)
        try:
            sidecar_data = json.loads(sidecar.read_bytes().decode('utf-8'))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise RecoveryRequiredError(f'corrupt integrity sidecar {sidecar}: {exc}') from exc
        if not isinstance(sidecar_data, dict) or sidecar_data.get('schema') != 1:
            raise RecoveryRequiredError(f'invalid integrity sidecar schema: {sidecar}')
        if sidecar_data.get('target') != path.name:
            raise RecoveryRequiredError(f'integrity sidecar target mismatch: {sidecar}')
        actual_sha = hashlib.sha256(raw_bytes).hexdigest()
        if sidecar_data.get('sha256') != actual_sha or sidecar_data.get('size') != len(raw_bytes):
            raise RecoveryRequiredError(f'integrity sidecar digest mismatch for {path}')

    try:
        data = json.loads(raw_bytes.decode('utf-8'))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise RecoveryRequiredError(f'corrupt or truncated JSON in {path}: {exc}') from exc

    if expect_dict and not isinstance(data, dict):
        raise RecoveryRequiredError(f'JSON root must be an object in {path}')

    has_embedded = isinstance(data, dict) and '_integrity' in data
    if has_embedded:
        meta = data['_integrity']
        if not isinstance(meta, dict) or not isinstance(meta.get('sha256'), str):
            raise RecoveryRequiredError(f'malformed embedded _integrity metadata in {path}')
        if meta['sha256'] != _canonical_digest(data):
            raise RecoveryRequiredError(f'embedded _integrity digest mismatch in {path}')

    if require_integrity and not (sidecar_present or has_embedded):
        raise RecoveryRequiredError(f'missing integrity metadata for {path}')

    if allowed_phases is not None and isinstance(data, dict):
        phase = data.get('phase')
        if phase not in allowed_phases:
            raise RecoveryRequiredError(f'unknown or unsupported phase {phase!r} in {path}')

    return data


def read_verified_json(
    path,
    require_private=True,
    *,
    require_integrity=False,
    allowed_phases=None,
    expect_dict=True,
):
    """Validate ownership/mode, parse JSON, verify integrity, and fail closed."""
    path = Path(path)
    _validate_parent_dir(path.parent, require_private=False)
    _validate_regular_file(path, require_private=require_private)
    return verify_json_bytes_and_sidecar(
        path,
        require_private=require_private,
        require_integrity=require_integrity,
        allowed_phases=allowed_phases,
        expect_dict=expect_dict,
    )


def validate_sqlite_integrity(db_path):
    """Run read-only SQLite PRAGMA integrity_check; raise RecoveryRequiredError on failure."""
    db_path = Path(db_path)
    _validate_parent_dir(db_path.parent, require_private=False)
    _validate_regular_file(db_path, require_private=False)
    try:
        with db_path.open('rb') as stream:
            header = stream.read(16)
    except OSError as exc:
        raise RecoveryRequiredError(f'SQLite integrity failure reading {db_path}: {exc}') from exc
    if header != b'SQLite format 3\x00':
        raise RecoveryRequiredError(f'SQLite integrity failure: invalid header in {db_path}')

    uri = db_path.resolve().as_uri() + '?mode=ro'
    try:
        with closing(sqlite3.connect(uri, uri=True, timeout=2.0)) as conn:
            rows = conn.execute('PRAGMA integrity_check').fetchall()
    except sqlite3.Error as exc:
        raise RecoveryRequiredError(f'SQLite integrity failure on {db_path}: {exc}') from exc
    if rows != [('ok',)]:
        raise RecoveryRequiredError(f'SQLite integrity failure on {db_path}: {rows!r}')
    return True


def _verify_backup_entry(backup_path):
    bpath = Path(backup_path)
    if not bpath.exists() or bpath.is_symlink():
        return {'path': str(bpath), 'status': 'MISSING', 'error': 'backup directory missing or symlink'}
    try:
        if (bpath / 'manifest.json').exists():
            _backup_candidate.verify_backup(bpath)
        elif (bpath / 'x-ui.db').exists():
            validate_sqlite_integrity(bpath / 'x-ui.db')
        elif (bpath / 'database/x-ui.db').exists():
            validate_sqlite_integrity(bpath / 'database/x-ui.db')
        else:
            return {'path': str(bpath), 'status': 'INVALID', 'error': 'no manifest.json or x-ui.db in backup'}
    except Exception as exc:
        return {'path': str(bpath), 'status': 'INVALID', 'error': str(exc)}
    return {'path': str(bpath), 'status': 'VERIFIED'}


def inspect_system_recovery(
    data_dir,
    expected_journals=None,
    *,
    backup_root=None,
    require_private=True,
):
    """Inspect runtime journals, backups, and SQLite state without mutating READY state."""
    data_dir = Path(data_dir)
    names = tuple(expected_journals) if expected_journals is not None else DEFAULT_JOURNALS
    journals = {}
    errors = []
    referenced_backups = set()
    interrupted_update = False
    interrupted_reconcile = False
    recovery_required = False
    ready_journals = []

    for name in names:
        jpath = data_dir / name
        if not jpath.exists() and not jpath.is_symlink():
            journals[name] = {'status': 'ABSENT', 'path': str(jpath)}
            continue
        allowed = JOURNAL_PHASES.get(name)
        terminal = TERMINAL_PHASES.get(name, frozenset({'READY'}))
        try:
            payload = read_verified_json(
                jpath,
                require_private=require_private,
                allowed_phases=allowed,
            )
        except RecoveryRequiredError as exc:
            journals[name] = {'status': 'CORRUPT_OR_UNSAFE', 'path': str(jpath), 'error': str(exc)}
            errors.append(f'{name}: {exc}')
            recovery_required = True
            continue

        phase = payload.get('phase')
        if isinstance(payload.get('backup'), str) and payload['backup']:
            referenced_backups.add(payload['backup'])

        if phase == 'READY':
            journals[name] = {'status': 'READY', 'phase': phase, 'path': str(jpath)}
            ready_journals.append(name)
        elif phase in terminal:
            journals[name] = {'status': 'TERMINAL', 'phase': phase, 'path': str(jpath)}
        elif phase == 'RECOVERY_REQUIRED':
            journals[name] = {'status': 'RECOVERY_REQUIRED', 'phase': phase, 'path': str(jpath)}
            recovery_required = True
            errors.append(f'{name}: phase is RECOVERY_REQUIRED')
        elif name == 'update-journal.json':
            interrupted_update = True
            live_mutated = bool(payload.get('live_mutated')) or phase in LIVE_MUTATION_PHASES or (
                phase == 'VERIFYING' and payload.get('live_mutated') is not False
            )
            journals[name] = {
                'status': 'INTERRUPTED_UPDATE',
                'phase': phase,
                'live_mutated': live_mutated,
                'path': str(jpath),
            }
            if live_mutated:
                recovery_required = True
                errors.append(f'update-journal.json interrupted during live phase {phase}')
        elif name == 'reconcile-journal.json':
            interrupted_reconcile = True
            live_mutated = bool(payload.get('live_mutated')) or phase in LIVE_MUTATION_PHASES or (
                phase == 'VERIFYING' and payload.get('live_mutated') is not False
            )
            journals[name] = {
                'status': 'INTERRUPTED_RECONCILE',
                'phase': phase,
                'live_mutated': live_mutated,
                'path': str(jpath),
            }
            if live_mutated:
                recovery_required = True
                errors.append(f'reconcile-journal.json interrupted during live phase {phase}')
        else:
            recovery_required = True
            journals[name] = {'status': 'INTERRUPTED_TRANSITION', 'phase': phase, 'path': str(jpath)}
            errors.append(f'{name}: non-terminal phase {phase}')

    backups = []
    seen_backup_paths = set()
    for bstr in sorted(referenced_backups):
        seen_backup_paths.add(bstr)
        res = _verify_backup_entry(bstr)
        backups.append(res)
        if res['status'] != 'VERIFIED' and (recovery_required or interrupted_update or interrupted_reconcile):
            recovery_required = True
            errors.append(f"referenced backup {bstr} is {res['status']}: {res.get('error')}")

    if backup_root is not None:
        broot = Path(backup_root)
        if broot.is_dir() and not broot.is_symlink():
            for child in sorted(broot.iterdir()):
                if child.is_dir() and not child.is_symlink() and str(child) not in seen_backup_paths:
                    if (child / 'manifest.json').exists():
                        backups.append(_verify_backup_entry(child))

    db_path = data_dir / 'x-ui.db'
    sqlite_status = 'ABSENT'
    if db_path.exists() or db_path.is_symlink():
        try:
            validate_sqlite_integrity(db_path)
            sqlite_status = 'OK'
        except RecoveryRequiredError as exc:
            sqlite_status = 'CORRUPT'
            recovery_required = True
            errors.append(str(exc))

    if recovery_required:
        overall = 'RECOVERY_REQUIRED'
    elif interrupted_update:
        overall = 'INTERRUPTED_UPDATE'
    elif interrupted_reconcile:
        overall = 'INTERRUPTED_RECONCILE'
    elif ready_journals:
        overall = 'READY'
    elif any(entry['status'] != 'ABSENT' for entry in journals.values()):
        overall = 'TERMINAL_NON_READY'
    else:
        overall = 'CLEAN_UNINITIALIZED'

    return {
        'overall_status': overall,
        'recovery_required': recovery_required,
        'interrupted_update': interrupted_update,
        'interrupted_reconcile': interrupted_reconcile,
        'ready_journals': ready_journals,
        'journals': journals,
        'backups': backups,
        'sqlite_status': sqlite_status,
        'errors': errors,
    }


def recover_unfinished_journal(
    journal_path,
    *,
    staging_cleanup_fn=None,
    require_private=True,
):
    """Idempotently clean up pre-live STAGING/VERIFYING journals; fail closed on live mutations.

    NEVER performs destructive auto-rollback after READY.
    """
    jpath = Path(journal_path)
    allowed = JOURNAL_PHASES.get(jpath.name)
    data = read_verified_json(jpath, require_private=require_private, allowed_phases=allowed)
    phase = data.get('phase')

    if phase == 'READY':
        return {'status': 'PRESERVED_READY', 'phase': 'READY', 'action': 'NONE'}
    if phase in TERMINAL_PHASES.get(jpath.name, frozenset({'READY', 'ROLLED_BACK', 'ABORTED_CLEAN'})):
        return {'status': 'ALREADY_TERMINAL', 'phase': phase, 'action': 'NONE'}

    live_mutated = data.get('live_mutated')
    is_safe_pre_live = (
        (phase in PRE_LIVE_PHASES and not bool(live_mutated)) or
        (phase == 'VERIFYING' and live_mutated is False)
    )

    if is_safe_pre_live:
        if staging_cleanup_fn is not None:
            staging_cleanup_fn(data)
        target_phase = 'ABORTED_CLEAN' if jpath.name == 'reconcile-journal.json' else 'ROLLED_BACK'
        updated = copy.deepcopy(data)
        updated['phase'] = target_phase
        updated['live_mutated'] = False
        updated['recovered_from_phase'] = phase
        updated['recovered_at_utc'] = utc_now_iso()
        updated.setdefault('history', []).append({'phase': target_phase, 'time': int(time.time())})
        embed = '_integrity' in data
        sidecar = integrity_sidecar_path(jpath).exists()
        atomic_write_json(jpath, updated, mode=0o600, embed_integrity=embed, write_sidecar=sidecar)
        return {
            'status': 'RECOVERED_PRE_LIVE',
            'from_phase': phase,
            'to_phase': target_phase,
            'action': 'STAGING_CLEANED',
        }

    # Unconfirmed or active live mutation: fail closed to RECOVERY_REQUIRED.
    if phase != 'RECOVERY_REQUIRED':
        updated = copy.deepcopy(data)
        updated['failed_phase'] = phase
        updated['phase'] = 'RECOVERY_REQUIRED'
        updated['recovery_marked_at_utc'] = utc_now_iso()
        updated.setdefault('history', []).append({'phase': 'RECOVERY_REQUIRED', 'time': int(time.time())})
        embed = '_integrity' in data
        sidecar = integrity_sidecar_path(jpath).exists()
        atomic_write_json(jpath, updated, mode=0o600, embed_integrity=embed, write_sidecar=sidecar)

    raise RecoveryRequiredError(
        f'unconfirmed live mutation in {jpath.name} at phase {phase}; '
        f'backup retained at {data.get("backup")!r}'
    )
