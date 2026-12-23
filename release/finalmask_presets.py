"""FinalMask presets and atomic SQLite settings manager for 3xui-work-sun."""
from __future__ import annotations

from contextlib import closing
import copy
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import sqlite3
import subprocess
import tempfile

try:
    import path_safety
except ImportError:  # pragma: no cover
    from release import path_safety


DEFAULT_DB_FILE = Path('/var/lib/3xui-work-sun/x-ui.db')
DEFAULT_BACKUP_ROOT = Path('/root/backups/3xui-work-sun')
DEFAULT_PANEL_SERVICE = '3xui-work-sun.service'
PROTECTED_PORTS = frozenset({22, 53, 80, 443, 29177, 41194, 51820})
_ALLOWED_SERVICES = frozenset({
    '3xui-work-sun.service',
    '3xui-work-sun',
    '3xui-pro-fork.service',
    '3xui-pro-fork',
    'x-ui.service',
    'x-ui',
})
_UDPHOP_RE = re.compile(r'^(\d{4,5})-(\d{4,5})$')

PRESETS: dict[str, dict | None] = {
    'none': None,
    'tlshello-6-98': {
        'tcp': [
            {
                'type': 'fragment',
                'settings': {
                    'packets': 'tlshello',
                    'length': '6-98',
                    'interval': '10-20',
                },
            }
        ],
    },
    'tlshello-0-len': {
        'tcp': [
            {
                'type': 'fragment',
                'settings': {
                    'packets': 'tlshello',
                    'length': '1-3',
                    'interval': '5-15',
                },
            }
        ],
    },
}


class FinalMaskError(RuntimeError):
    """Raised on invalid finalmask preset, udphop range, or DB apply failure."""


def list_presets() -> list[dict]:
    return [
        {
            'id': name,
            'mask': copy.deepcopy(mask),
        }
        for name, mask in PRESETS.items()
    ]


def validate_udphop_range(raw: str | None) -> str | None:
    if raw is None or not str(raw).strip():
        return None
    text = str(raw).strip()
    m = _UDPHOP_RE.fullmatch(text)
    if not m:
        raise FinalMaskError(f'invalid --udphop-range {raw!r}; expected "<start>-<end>" in 1024..65535')
    start, end = int(m.group(1)), int(m.group(2))
    if not (1024 <= start < end <= 65535):
        raise FinalMaskError(f'invalid --udphop-range bounds: {start}-{end}')
    for protected in PROTECTED_PORTS:
        if start <= protected <= end:
            raise FinalMaskError(f'--udphop-range {start}-{end} overlaps protected port {protected}')
    return f'{start}-{end}'


def build_finalmask(preset: str = 'none', *, udphop_range: str | None = None) -> dict | None:
    """Build a client-side finalmask JSON object for subJsonFinalMask."""
    name = str(preset or 'none').strip().lower()
    if name not in PRESETS:
        raise FinalMaskError(f'unknown finalmask preset {preset!r}; expected one of: {", ".join(PRESETS)}')
    hop = validate_udphop_range(udphop_range)
    base = copy.deepcopy(PRESETS[name]) if PRESETS[name] is not None else {}
    if hop:
        base['udp'] = [
            {
                'type': 'udphop',
                'settings': {
                    'mode': 'intervalRemote',
                    'remotePorts': hop,
                    'interval': '30-60',
                },
            }
        ]
    return base if base else None


def normalize_finalmask_obj(obj: dict) -> tuple[dict, bool]:
    """Upgrade legacy udphop settings.port/ports to Xray 26.10.10+ mode/remotePorts."""
    if not isinstance(obj, dict):
        return obj, False
    udp_masks = obj.get('udp')
    if not isinstance(udp_masks, list):
        return obj, False
    updated = copy.deepcopy(obj)
    changed = False
    for mask in updated['udp']:
        if not isinstance(mask, dict) or str(mask.get('type') or '').lower() != 'udphop':
            continue
        settings = mask.get('settings')
        if not isinstance(settings, dict):
            continue
        has_port = 'port' in settings
        has_ports = 'ports' in settings
        if not has_port and not has_ports:
            continue
        raw_ports = settings.pop('port', None)
        if not str(raw_ports or '').strip():
            raw_ports = settings.pop('ports', None)
        else:
            settings.pop('ports', None)
        if not str(settings.get('remotePorts') or '').strip() and str(raw_ports or '').strip():
            settings['remotePorts'] = str(raw_ports).strip()
        if not str(settings.get('mode') or '').strip() and str(settings.get('remotePorts') or '').strip():
            settings['mode'] = 'intervalRemote'
        if not str(settings.get('interval') or '').strip():
            settings['interval'] = '30-60'
        changed = True
    return (updated if changed else obj), changed


def migrate_legacy_udphop_finalmask(
    *,
    db_path: Path = DEFAULT_DB_FILE,
    backup_root: Path = DEFAULT_BACKUP_ROOT,
) -> dict:
    """Atomically upgrade legacy subJsonFinalMask udphop.settings.port -> mode/remotePorts.

    Performs a strict read-only no-op (no backup, no write) when the database or
    subJsonFinalMask is absent or already uses the Xray 26.10.10+ schema.
    """
    dpath = path_safety.safe_confined_path(db_path)
    if not dpath.is_file():
        return {'status': 'NOOP', 'migrated': False, 'reason': 'db_missing'}
    with closing(sqlite3.connect(f'file:{dpath}?mode=ro', uri=True)) as conn:
        row = conn.execute("SELECT value FROM settings WHERE key = 'subJsonFinalMask'").fetchone()
    raw = str(row[0] or '').strip() if row else ''
    if not raw:
        return {'status': 'NOOP', 'migrated': False, 'reason': 'empty'}
    try:
        parsed = json.loads(raw)
    except ValueError:
        return {'status': 'NOOP', 'migrated': False, 'reason': 'invalid_json'}
    upgraded, changed = normalize_finalmask_obj(parsed)
    if not changed:
        return {'status': 'NOOP', 'migrated': False, 'reason': 'already_current'}

    broot = path_safety.safe_confined_path(backup_root)
    stamp = datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')
    backup_file = broot / f'x-ui.db.finalmask-udphop-migrate-{stamp}.bak'
    _sqlite_backup(dpath, backup_file)

    serialized = json.dumps(upgraded, separators=(',', ':'))
    with closing(sqlite3.connect(str(dpath), timeout=15)) as conn:
        conn.execute('BEGIN IMMEDIATE')
        conn.execute("UPDATE settings SET value = ? WHERE key = 'subJsonFinalMask'", (serialized,))
        conn.commit()
    with closing(sqlite3.connect(f'file:{dpath}?mode=ro', uri=True)) as chk:
        if chk.execute('PRAGMA integrity_check').fetchone() != ('ok',):
            raise FinalMaskError('SQLite integrity_check failed after legacy udphop migration')
    return {
        'status': 'MIGRATED',
        'migrated': True,
        'backup': str(backup_file),
        'subJsonFinalMask': upgraded,
    }


def get_status(*, db_path: Path = DEFAULT_DB_FILE) -> dict:
    dpath = path_safety.safe_confined_path(db_path)
    if not dpath.is_file():
        raise FinalMaskError(f'panel database not found: {dpath}')
    with closing(sqlite3.connect(f'file:{dpath}?mode=ro', uri=True)) as conn:
        row = conn.execute("SELECT value FROM settings WHERE key = 'subJsonFinalMask'").fetchone()
    raw = str(row[0] or '').strip() if row else ''
    parsed = None
    if raw:
        try:
            parsed = json.loads(raw)
        except ValueError:
            parsed = {'raw': raw}
    matched_preset = 'none' if not raw else 'custom'
    if isinstance(parsed, dict):
        for name, template in PRESETS.items():
            if template is not None and parsed.get('tcp') == template.get('tcp'):
                matched_preset = name
                break
    return {
        'enabled': bool(raw),
        'preset': matched_preset,
        'subJsonFinalMask': parsed,
        'dbPath': str(dpath),
    }


def _sqlite_backup(src: Path, dst: Path) -> None:
    dst.parent.mkdir(parents=True, exist_ok=True)
    with closing(sqlite3.connect(f'file:{src}?mode=ro', uri=True)) as src_db:
        with closing(sqlite3.connect(str(dst))) as dst_db:
            src_db.backup(dst_db)
    dst.chmod(0o600)
    with closing(sqlite3.connect(f'file:{dst}?mode=ro', uri=True)) as chk:
        if chk.execute('PRAGMA integrity_check').fetchone() != ('ok',):
            raise FinalMaskError('SQLite backup integrity_check failed')


def _default_run_cmd(argv: list[str]) -> subprocess.CompletedProcess:
    return subprocess.run(argv, capture_output=True, text=True, timeout=30, check=False)


def apply_finalmask(
    preset: str = 'none',
    *,
    udphop_range: str | None = None,
    db_path: Path = DEFAULT_DB_FILE,
    backup_root: Path = DEFAULT_BACKUP_ROOT,
    service: str = DEFAULT_PANEL_SERVICE,
    restart: bool = True,
    dry_run: bool = False,
    run_cmd=None,
) -> dict:
    """Atomically apply (or clear) subJsonFinalMask in the panel SQLite database."""
    dpath = path_safety.safe_confined_path(db_path)
    if not dpath.is_file():
        raise FinalMaskError(f'panel database not found: {dpath}')
    svc = str(service or DEFAULT_PANEL_SERVICE).strip()
    if svc not in _ALLOWED_SERVICES:
        raise FinalMaskError(f'unsupported service unit: {svc!r}')
    if not svc.endswith('.service'):
        svc = f'{svc}.service'

    mask = build_finalmask(preset, udphop_range=udphop_range)
    serialized = json.dumps(mask, separators=(',', ':')) if mask is not None else ''

    with closing(sqlite3.connect(f'file:{dpath}?mode=ro', uri=True)) as conn:
        row = conn.execute("SELECT value FROM settings WHERE key = 'subJsonFinalMask'").fetchone()
    current = str(row[0] or '').strip() if row else ''

    result = {
        'status': 'dry_run' if dry_run else ('unchanged' if current == serialized else 'changed'),
        'preset': str(preset or 'none').strip().lower(),
        'udphopRange': validate_udphop_range(udphop_range),
        'subJsonFinalMask': mask,
        'dbPath': str(dpath),
    }
    if dry_run or current == serialized:
        return result

    broot = path_safety.safe_confined_path(backup_root)
    ts = datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')
    bdir = broot / f'finalmask-{ts}'
    bdir.mkdir(mode=0o700, parents=True, exist_ok=True)
    db_backup = bdir / 'x-ui.db'
    _sqlite_backup(dpath, db_backup)

    try:
        with closing(sqlite3.connect(str(dpath))) as conn:
            cur = conn.execute("UPDATE settings SET value = ? WHERE key = 'subJsonFinalMask'", (serialized,))
            if cur.rowcount == 0:
                conn.execute("INSERT INTO settings (key, value) VALUES ('subJsonFinalMask', ?)", (serialized,))
            conn.commit()
            if conn.execute('PRAGMA integrity_check').fetchone() != ('ok',):
                raise FinalMaskError('SQLite post-update integrity_check failed')
        if restart:
            runner = run_cmd or _default_run_cmd
            res = runner(['systemctl', 'restart', svc])
            if res.returncode != 0:
                detail = (res.stderr or res.stdout or '').strip()
                raise FinalMaskError(f'failed to restart {svc}: {detail}')
    except Exception as exc:
        fd, tmp_name = tempfile.mkstemp(prefix='.restore-fm-', dir=str(dpath.parent))
        os.close(fd)
        tmp_path = Path(tmp_name)
        try:
            _sqlite_backup(db_backup, tmp_path)
            tmp_path.replace(dpath)
        finally:
            tmp_path.unlink(missing_ok=True)
        raise FinalMaskError(f'finalmask update rolled back: {exc}') from exc

    result['backupDir'] = str(bdir)
    return result
