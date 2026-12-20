#!/usr/bin/env python3
"""Endpoint security hardening for 3xui-work-sun (webPort, subPath, subJsonPath)."""
from __future__ import annotations

from contextlib import closing
from datetime import datetime, timezone
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import socket
import sqlite3
import subprocess
import tempfile
import time
import urllib.parse

try:
    import path_safety
    import xhttp_hardening
except ImportError:  # pragma: no cover
    from release import path_safety
    from release import xhttp_hardening


DEFAULT_DB_FILE = Path('/var/lib/3xui-work-sun/x-ui.db')
DEFAULT_STATE_DIR = Path('/var/lib/3xui-work-sun')
DEFAULT_BACKUP_ROOT = Path('/root/backups/3xui-work-sun')
DEFAULT_PANEL_SERVICE = '3xui-work-sun.service'
DEFAULT_NGINX_SEARCH_DIRS = (
    Path('/etc/nginx/conf.d'),
    Path('/etc/nginx/sites-enabled'),
)

_LOOPBACK_IPV4 = str(ipaddress.IPv4Address(0x7F000001))
DEFAULT_WEB_PORT = 2053
DEFAULT_SUB_PATH = '/sub/'
DEFAULT_SUB_JSON_PATH = '/json/'
WEB_PORT_MIN = 20000
WEB_PORT_MAX = 59999
RESERVED_PORTS = frozenset({
    22, 53, 80, 443,
    2053, 2096,
    8443, 9443, 10443,
    18080, 18443, 19440, 19441, 19443, 19444,
    24443, 29177, 41194, 51820,
})
_ALLOWED_SERVICES = frozenset({
    '3xui-work-sun.service',
    '3xui-work-sun',
    '3xui-pro-fork.service',
    '3xui-pro-fork',
    'x-ui.service',
    'x-ui',
})


class SecurityHardeningError(RuntimeError):
    """Raised when endpoint hardening validation or atomic application fails."""


def _default_tcp_port_free(port: int) -> bool:
    if shutil.which('ss'):
        res = subprocess.run(
            ['ss', '-H', '-ltn', f'sport = :{port}'],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        if res.returncode == 0 and res.stdout.strip():
            return False
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.bind((_LOOPBACK_IPV4, port))
        return True
    except OSError:
        return False


def generate_random_web_port(used_ports=(), probe_fn=None) -> int:
    """Return a cryptographically random available loopback TCP port in 20000..59999."""
    blocked = set(RESERVED_PORTS)
    for item in used_ports:
        if isinstance(item, int):
            blocked.add(item)
    checker = probe_fn or _default_tcp_port_free
    span = WEB_PORT_MAX - WEB_PORT_MIN + 1
    for _ in range(256):
        candidate = WEB_PORT_MIN + secrets.randbelow(span)
        if candidate not in blocked and checker(candidate):
            return candidate
    raise SecurityHardeningError('unable to allocate a free random webPort in 20000..59999')


def generate_random_sub_path() -> str:
    """Return a random subscription base path formatted as /sub-<12hex>/."""
    return f'/sub-{secrets.token_hex(6)}/'


def generate_random_sub_json_path() -> str:
    """Return a random JSON subscription path formatted as /json-<12hex>/."""
    return f'/json-{secrets.token_hex(6)}/'


def _normalize_rel_path(raw: str, default: str) -> str:
    val = str(raw or '').strip() or default
    if not val.startswith('/'):
        val = '/' + val
    if not val.endswith('/'):
        val = val + '/'
    return val


def _extract_url_pathname(raw_url: str) -> str:
    val = str(raw_url or '').strip()
    if not val:
        return ''
    parsed = urllib.parse.urlsplit(val)
    if not parsed.path:
        return ''
    return _normalize_rel_path(parsed.path, '/')


def rewrite_url_path(raw_url: str, old_path: str, new_path: str) -> str:
    """Replace an exact path or path prefix inside a URL without altering scheme/host."""
    val = str(raw_url or '').strip()
    if not val:
        return val
    norm_old = _normalize_rel_path(old_path, '/')
    norm_new = _normalize_rel_path(new_path, '/')
    if norm_old == norm_new:
        return val
    parsed = urllib.parse.urlsplit(val)
    cur_path = parsed.path or '/'
    if cur_path == norm_old.rstrip('/'):
        next_path = norm_new
    elif cur_path.startswith(norm_old):
        next_path = norm_new + cur_path[len(norm_old):]
    else:
        return val
    return urllib.parse.urlunsplit((parsed.scheme, parsed.netloc, next_path, parsed.query, parsed.fragment))


def _atomic_write_text(path: Path, text: str, *, mode: int = 0o644) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f'.{path.name}.tmp-', dir=str(path.parent))
    tmp_path = Path(tmp_name)
    try:
        os.write(fd, text.encode('utf-8'))
        os.close(fd)
        fd = -1
        tmp_path.chmod(mode)
        tmp_path.replace(path)
    finally:
        if fd >= 0:
            os.close(fd)
        tmp_path.unlink(missing_ok=True)


def _sqlite_backup(src: Path, dst: Path) -> None:
    dst.parent.mkdir(parents=True, exist_ok=True)
    with closing(sqlite3.connect(f'file:{src}?mode=ro', uri=True)) as src_db:
        with closing(sqlite3.connect(str(dst))) as dst_db:
            src_db.backup(dst_db)
    dst.chmod(0o600)
    with closing(sqlite3.connect(f'file:{dst}?mode=ro', uri=True)) as chk:
        row = chk.execute('PRAGMA integrity_check').fetchone()
        if row != ('ok',):
            raise SecurityHardeningError(f'SQLite backup integrity_check failed: {row}')


def _sqlite_restore(backup_db: Path, target_db: Path) -> None:
    fd, tmp_name = tempfile.mkstemp(prefix='.restore-xui-', dir=str(target_db.parent))
    os.close(fd)
    tmp_path = Path(tmp_name)
    try:
        _sqlite_backup(backup_db, tmp_path)
        tmp_path.chmod(0o600)
        tmp_path.replace(target_db)
    finally:
        tmp_path.unlink(missing_ok=True)


def find_panel_nginx_config(
    search_dirs=DEFAULT_NGINX_SEARCH_DIRS,
    *,
    panel_port: int | None = None,
    sub_path: str | None = None,
) -> Path | None:
    """Locate the active Nginx config proxying the 3x-ui panel/subscriptions."""
    candidates: list[Path] = []
    for base in search_dirs:
        bpath = Path(base)
        if not bpath.is_dir():
            continue
        for entry in sorted(bpath.iterdir()):
            if entry.is_file():
                candidates.append(entry)

    candidates.sort(key=lambda p: (0 if p.name in ('3xui-work-sun-preview.conf', '3xui-pro-fork-preview.conf') else 1, p.name))
    port_needle = f'proxy_pass http://{_LOOPBACK_IPV4}:{int(panel_port or DEFAULT_WEB_PORT)};'
    sub_needle = f'location ^~ {_normalize_rel_path(sub_path or DEFAULT_SUB_PATH, DEFAULT_SUB_PATH)}'

    for cand in candidates:
        try:
            text = cand.read_text(encoding='utf-8', errors='replace')
        except OSError:
            continue
        if port_needle in text or sub_needle in text or 'Managed by 3xui-work-sun' in text or 'Managed by 3xui-pro-fork' in text:
            return cand
    return None


def patch_nginx_config_text(
    text: str,
    *,
    old_web_port: int,
    new_web_port: int,
    old_sub_path: str,
    new_sub_path: str,
    old_sub_json_path: str,
    new_sub_json_path: str,
    old_xhttp_path: str | None = None,
    new_xhttp_path: str | None = None,
) -> str:
    """Idempotently update panel proxy_pass port and sub/json/xhttp location blocks in Nginx config."""
    out = text
    if int(old_web_port) != int(new_web_port):
        pattern = re.compile(rf'(proxy_pass\s+http://{re.escape(_LOOPBACK_IPV4)}:){int(old_web_port)}(\s*;)')
        out = pattern.sub(rf'\g<1>{int(new_web_port)}\g<2>', out)

    pairs = [
        (old_sub_path, new_sub_path),
        (old_sub_json_path, new_sub_json_path),
    ]
    if old_xhttp_path and new_xhttp_path:
        pairs.append((old_xhttp_path, new_xhttp_path))
    for cur, nxt in pairs:
        norm_cur = _normalize_rel_path(cur, '/')
        norm_nxt = _normalize_rel_path(nxt, '/')
        if norm_cur == norm_nxt:
            continue
        loc_re = re.compile(rf'(location\s+(?:\^~|=)?\s*){re.escape(norm_cur)}(\s*\{{)')
        out = loc_re.sub(rf'\g<1>{norm_nxt}\g<2>', out)
    return out


def _read_db_settings_and_ports(db_path: Path) -> tuple[dict[str, str], set[int]]:
    with closing(sqlite3.connect(str(db_path))) as conn:
        settings = dict(conn.execute('SELECT key, value FROM settings').fetchall())
        used_ports: set[int] = set()
        try:
            for (p,) in conn.execute('SELECT port FROM inbounds').fetchall():
                if isinstance(p, int):
                    used_ports.add(p)
        except sqlite3.Error:
            pass
    for key in ('subPort',):
        raw = str(settings.get(key) or '').strip()
        if raw.isdigit():
            used_ports.add(int(raw))
    return settings, used_ports


def _build_hardening_plan(settings: dict[str, str], used_ports: set[int], probe_fn=None) -> dict:
    raw_port = str(settings.get('webPort') or DEFAULT_WEB_PORT).strip()
    cur_port = int(raw_port) if raw_port.isdigit() else DEFAULT_WEB_PORT
    cur_sub = _normalize_rel_path(settings.get('subPath') or DEFAULT_SUB_PATH, DEFAULT_SUB_PATH)
    cur_json = _normalize_rel_path(settings.get('subJsonPath') or DEFAULT_SUB_JSON_PATH, DEFAULT_SUB_JSON_PATH)
    cur_sub_uri_path = _extract_url_pathname(settings.get('subURI', ''))
    cur_json_uri_path = _extract_url_pathname(settings.get('subJsonURI', ''))

    new_port = generate_random_web_port(used_ports=used_ports, probe_fn=probe_fn) if cur_port == DEFAULT_WEB_PORT else cur_port
    new_sub = generate_random_sub_path() if (cur_sub == DEFAULT_SUB_PATH or cur_sub_uri_path == DEFAULT_SUB_PATH) else cur_sub
    if new_sub == DEFAULT_SUB_PATH:
        new_sub = generate_random_sub_path()
    new_json = (
        generate_random_sub_json_path()
        if (cur_json == DEFAULT_SUB_JSON_PATH or cur_json_uri_path == DEFAULT_SUB_JSON_PATH)
        else cur_json
    )
    if new_json == DEFAULT_SUB_JSON_PATH:
        new_json = generate_random_sub_json_path()

    changed = (
        new_port != cur_port
        or new_sub != cur_sub
        or new_json != cur_json
        or cur_sub_uri_path == DEFAULT_SUB_PATH
        or cur_json_uri_path == DEFAULT_SUB_JSON_PATH
    )
    return {
        'changed': changed,
        'old_web_port': cur_port,
        'new_web_port': new_port,
        'old_sub_path': cur_sub,
        'new_sub_path': new_sub,
        'old_sub_json_path': cur_json,
        'new_sub_json_path': new_json,
    }


def _rewrite_db_settings(db_path: Path, settings: dict[str, str], plan: dict) -> list[str]:
    updates: dict[str, str] = {}
    if plan['new_web_port'] != plan['old_web_port'] or 'webPort' not in settings:
        updates['webPort'] = str(plan['new_web_port'])
    if plan['new_sub_path'] != plan['old_sub_path']:
        updates['subPath'] = plan['new_sub_path']
    if settings.get('subURI'):
        next_sub_uri = rewrite_url_path(settings['subURI'], DEFAULT_SUB_PATH, plan['new_sub_path'])
        next_sub_uri = rewrite_url_path(next_sub_uri, plan['old_sub_path'], plan['new_sub_path'])
        if next_sub_uri != settings['subURI']:
            updates['subURI'] = next_sub_uri

    if plan['new_sub_json_path'] != plan['old_sub_json_path']:
        updates['subJsonPath'] = plan['new_sub_json_path']
    if settings.get('subJsonURI'):
        next_json_uri = rewrite_url_path(settings['subJsonURI'], DEFAULT_SUB_JSON_PATH, plan['new_sub_json_path'])
        next_json_uri = rewrite_url_path(next_json_uri, plan['old_sub_json_path'], plan['new_sub_json_path'])
        if next_json_uri != settings['subJsonURI']:
            updates['subJsonURI'] = next_json_uri

    rewritten_roscom: list[str] = []
    old_mirror = f"{plan['old_sub_path']}roscomvpn/"
    new_mirror = f"{plan['new_sub_path']}roscomvpn/"
    if old_mirror != new_mirror:
        for key, val in settings.items():
            if key in ('xrayTemplateConfig', 'subURI', 'subJsonURI', 'subPath', 'subJsonPath'):
                continue
            if old_mirror in str(val):
                updates[key] = str(val).replace(old_mirror, new_mirror)
                rewritten_roscom.append(key)

    if not updates:
        return rewritten_roscom

    with closing(sqlite3.connect(str(db_path))) as conn:
        for key, val in updates.items():
            cur = conn.execute('UPDATE settings SET value = ? WHERE key = ?', (val, key))
            if cur.rowcount == 0:
                conn.execute('INSERT INTO settings (key, value) VALUES (?, ?)', (key, val))
        conn.commit()
        row = conn.execute('PRAGMA integrity_check').fetchone()
        if row != ('ok',):
            raise SecurityHardeningError(f'SQLite post-update integrity_check failed: {row}')
    return rewritten_roscom


def _plan_xhttp_hardening(db_path: Path, state_dir: Path) -> dict:
    """Inspect XHTTP inbounds and preview state for legacy /xhttp/ paths or missing anti-16KB defaults."""
    saved_xhttp_path = None
    panel_state_path = state_dir / 'preview-panel.json'
    if panel_state_path.is_file() and not panel_state_path.is_symlink():
        try:
            pdata = json.loads(panel_state_path.read_text(encoding='utf-8'))
            saved_xhttp_path = (pdata.get('layout') or {}).get('xhttp_path')
        except (OSError, ValueError):
            saved_xhttp_path = None

    rows: list[tuple[int, str, str]] = []
    try:
        with closing(sqlite3.connect(str(db_path))) as conn:
            rows = conn.execute('SELECT id, tag, stream_settings FROM inbounds ORDER BY id').fetchall()
    except sqlite3.Error:
        rows = []

    legacy_found = saved_xhttp_path == xhttp_hardening.DEFAULT_LEGACY_XHTTP_PATH
    for _, _, raw_ss in rows:
        if not raw_ss:
            continue
        try:
            ss = json.loads(raw_ss) if isinstance(raw_ss, str) else raw_ss
        except ValueError:
            continue
        if isinstance(ss, dict) and str(ss.get('network') or '').lower() == 'xhttp':
            xhttp = ss.get('xhttpSettings') or {}
            if isinstance(xhttp, dict) and xhttp.get('path') == xhttp_hardening.DEFAULT_LEGACY_XHTTP_PATH:
                legacy_found = True

    old_xhttp_path = xhttp_hardening.DEFAULT_LEGACY_XHTTP_PATH if legacy_found else saved_xhttp_path
    if legacy_found:
        if saved_xhttp_path and not xhttp_hardening.is_legacy_path(saved_xhttp_path):
            new_xhttp_path = saved_xhttp_path
        else:
            new_xhttp_path = xhttp_hardening.generate_xhttp_path()
    else:
        new_xhttp_path = saved_xhttp_path

    inbound_updates: list[tuple[int, str]] = []
    for ib_id, _, raw_ss in rows:
        if not raw_ss:
            continue
        try:
            ss = json.loads(raw_ss) if isinstance(raw_ss, str) else raw_ss
        except ValueError:
            continue
        if not isinstance(ss, dict) or str(ss.get('network') or '').lower() != 'xhttp':
            continue
        xhttp = ss.get('xhttpSettings')
        if not isinstance(xhttp, dict):
            continue
        updated_xhttp = dict(xhttp)
        if legacy_found and updated_xhttp.get('path') == xhttp_hardening.DEFAULT_LEGACY_XHTTP_PATH and new_xhttp_path:
            updated_xhttp['path'] = new_xhttp_path
        mode = updated_xhttp.get('mode') or 'auto'
        if mode in xhttp_hardening.NGINX_COMPATIBLE_MODES:
            updated_xhttp = xhttp_hardening.apply_anti_16kb(updated_xhttp, mode=mode)
        else:
            updated_xhttp.setdefault('xPaddingBytes', xhttp_hardening.ANTI_16KB_SERVER['xPaddingBytes'])
            xmux = dict(xhttp_hardening.ANTI_16KB_XMUX)
            if isinstance(updated_xhttp.get('xmux'), dict):
                xmux.update(updated_xhttp['xmux'])
            updated_xhttp['xmux'] = xmux
        if updated_xhttp != xhttp:
            ss['xhttpSettings'] = updated_xhttp
            inbound_updates.append((int(ib_id), json.dumps(ss)))

    changed = bool(inbound_updates) or (legacy_found and old_xhttp_path != new_xhttp_path)
    return {
        'changed': changed,
        'old_xhttp_path': old_xhttp_path,
        'new_xhttp_path': new_xhttp_path,
        'inbound_updates': inbound_updates,
    }


def _rewrite_xhttp_inbounds(db_path: Path, inbound_updates: list[tuple[int, str]]) -> int:
    if not inbound_updates:
        return 0
    with closing(sqlite3.connect(str(db_path))) as conn:
        for ib_id, ss_json in inbound_updates:
            conn.execute('UPDATE inbounds SET stream_settings = ? WHERE id = ?', (ss_json, ib_id))
        conn.commit()
        row = conn.execute('PRAGMA integrity_check').fetchone()
        if row != ('ok',):
            raise SecurityHardeningError(f'SQLite post-xhttp-update integrity_check failed: {row}')
    return len(inbound_updates)


def _sync_preview_state_files(
    state_dir: Path,
    plan: dict,
    nginx_bytes: bytes | None,
    backup_dir: Path,
) -> list[tuple[Path, Path]]:
    backups: list[tuple[Path, Path]] = []
    panel_state_path = state_dir / 'preview-panel.json'
    if panel_state_path.is_file() and not panel_state_path.is_symlink():
        bkp = backup_dir / 'preview-panel.json'
        shutil.copy2(panel_state_path, bkp)
        backups.append((bkp, panel_state_path))
        pdata = json.loads(panel_state_path.read_text(encoding='utf-8'))
        layout = pdata.setdefault('layout', {})
        layout['web_port'] = plan['new_web_port']
        layout['sub_path'] = plan['new_sub_path']
        layout['sub_json_path'] = plan['new_sub_json_path']
        if plan.get('new_xhttp_path'):
            layout['xhttp_path'] = plan['new_xhttp_path']
        _atomic_write_text(panel_state_path, json.dumps(pdata) + '\n', mode=0o600)

    web_state_path = state_dir / 'preview-web.json'
    if web_state_path.is_file() and not web_state_path.is_symlink():
        bkp = backup_dir / 'preview-web.json'
        shutil.copy2(web_state_path, bkp)
        backups.append((bkp, web_state_path))
        wdata = json.loads(web_state_path.read_text(encoding='utf-8'))
        if nginx_bytes is not None:
            wdata['nginx'] = hashlib.sha256(nginx_bytes).hexdigest()
        subs = wdata.get('subscriptions')
        if isinstance(subs, dict) and isinstance(subs.get('paths'), list):
            new_paths = []
            for p in subs['paths']:
                if p == plan['old_sub_path']:
                    new_paths.append(plan['new_sub_path'])
                elif p == plan['old_sub_json_path']:
                    new_paths.append(plan['new_sub_json_path'])
                else:
                    new_paths.append(p)
            subs['paths'] = new_paths
        layout = wdata.get('layout')
        if isinstance(layout, dict):
            layout['web_port'] = plan['new_web_port']
            layout['sub_path'] = plan['new_sub_path']
            layout['sub_json_path'] = plan['new_sub_json_path']
            if plan.get('new_xhttp_path'):
                layout['xhttp_path'] = plan['new_xhttp_path']
        _atomic_write_text(web_state_path, json.dumps(wdata) + '\n', mode=0o600)
    return backups


def _default_run_cmd(argv: list[str]) -> subprocess.CompletedProcess:
    return subprocess.run(argv, capture_output=True, text=True, timeout=30, check=False)


def _default_wait_loopback_port(port: int, timeout_sec: float = 15.0) -> None:
    deadline = time.monotonic() + timeout_sec
    while time.monotonic() < deadline:
        try:
            with socket.create_connection((_LOOPBACK_IPV4, int(port)), timeout=0.5):
                return
        except OSError:
            time.sleep(0.3)
    raise SecurityHardeningError(f'panel did not start listening on loopback port {port} within {timeout_sec}s')


def _normalize_service_unit(service: str) -> str:
    val = str(service or DEFAULT_PANEL_SERVICE).strip()
    if val not in _ALLOWED_SERVICES:
        raise SecurityHardeningError(f'unsupported service unit: {val!r}')
    return val if val.endswith('.service') else f'{val}.service'


def _restore_snapshot(
    *,
    db_path: Path,
    db_backup: Path,
    nginx_path: Path | None,
    nginx_backup: Path | None,
    state_backups: list[tuple[Path, Path]],
    svc_unit: str,
    run_cmd,
) -> None:
    if nginx_path is not None and nginx_backup is not None and nginx_backup.is_file():
        _atomic_write_text(nginx_path, nginx_backup.read_text(encoding='utf-8'), mode=0o644)
        run_cmd(['systemctl', 'reload', 'nginx'])
    _sqlite_restore(db_backup, db_path)
    for bkp, dst in state_backups:
        if bkp.is_file():
            _atomic_write_text(dst, bkp.read_text(encoding='utf-8'), mode=0o600)
    run_cmd(['systemctl', 'restart', svc_unit])


def harden_endpoints(
    *,
    db_path: Path = DEFAULT_DB_FILE,
    nginx_conf: Path | None = None,
    service: str = DEFAULT_PANEL_SERVICE,
    backup_root: Path = DEFAULT_BACKUP_ROOT,
    state_dir: Path | None = None,
    dry_run: bool = False,
    probe_fn=None,
    run_cmd=None,
    wait_port_fn=None,
) -> dict:
    """Replace default webPort/subPath/subJsonPath with random values and sync Nginx atomically."""
    dpath = path_safety.safe_confined_path(db_path)
    if not dpath.is_file():
        raise SecurityHardeningError(f'panel database not found: {dpath}')
    sdir = path_safety.safe_confined_path(state_dir) if state_dir is not None else dpath.parent
    broot = path_safety.safe_confined_path(backup_root)
    svc_unit = _normalize_service_unit(service)
    runner = run_cmd or _default_run_cmd
    port_waiter = wait_port_fn or _default_wait_loopback_port

    settings, used_ports = _read_db_settings_and_ports(dpath)
    plan = _build_hardening_plan(settings, used_ports, probe_fn=probe_fn)
    xhttp_plan = _plan_xhttp_hardening(dpath, sdir)
    plan['old_xhttp_path'] = xhttp_plan['old_xhttp_path']
    plan['new_xhttp_path'] = xhttp_plan['new_xhttp_path']

    resolved_nginx = (
        path_safety.safe_confined_path(nginx_conf)
        if nginx_conf is not None
        else find_panel_nginx_config(
            panel_port=plan['old_web_port'],
            sub_path=plan['old_sub_path'],
        )
    )

    if not plan['changed'] and not xhttp_plan['changed']:
        res = {
            'status': 'already_hardened',
            'changed': False,
            'webPort': plan['new_web_port'],
            'subPath': plan['new_sub_path'],
            'subJsonPath': plan['new_sub_json_path'],
            'nginxConfig': str(resolved_nginx) if resolved_nginx else None,
        }
        if xhttp_plan['new_xhttp_path']:
            res['xhttpPath'] = xhttp_plan['new_xhttp_path']
        return res

    changes = {
        'webPort': {'from': plan['old_web_port'], 'to': plan['new_web_port']},
        'subPath': {'from': plan['old_sub_path'], 'to': plan['new_sub_path']},
        'subJsonPath': {'from': plan['old_sub_json_path'], 'to': plan['new_sub_json_path']},
    }
    if xhttp_plan['changed']:
        if xhttp_plan['old_xhttp_path'] != xhttp_plan['new_xhttp_path']:
            changes['xhttpPath'] = {'from': xhttp_plan['old_xhttp_path'], 'to': xhttp_plan['new_xhttp_path']}
        changes['xhttpHardenedInbounds'] = [ib_id for ib_id, _ in xhttp_plan['inbound_updates']]

    preview_payload = {
        'status': 'dry_run' if dry_run else 'changed',
        'changed': True,
        'nginxConfig': str(resolved_nginx) if resolved_nginx else None,
        'changes': changes,
    }
    if dry_run:
        return preview_payload

    ts = datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')
    bdir = broot / f'harden-{ts}'
    bdir.mkdir(mode=0o700, parents=True, exist_ok=True)
    db_backup = bdir / 'x-ui.db'
    _sqlite_backup(dpath, db_backup)

    nginx_backup: Path | None = None
    next_nginx_bytes: bytes | None = None
    state_backups: list[tuple[Path, Path]] = []

    if resolved_nginx is not None and resolved_nginx.is_file():
        orig_nginx = resolved_nginx.read_text(encoding='utf-8')
        nginx_backup = bdir / resolved_nginx.name
        _atomic_write_text(nginx_backup, orig_nginx, mode=0o600)
        patched_nginx = patch_nginx_config_text(
            orig_nginx,
            old_web_port=plan['old_web_port'],
            new_web_port=plan['new_web_port'],
            old_sub_path=plan['old_sub_path'],
            new_sub_path=plan['new_sub_path'],
            old_sub_json_path=plan['old_sub_json_path'],
            new_sub_json_path=plan['new_sub_json_path'],
            old_xhttp_path=plan['old_xhttp_path'],
            new_xhttp_path=plan['new_xhttp_path'],
        )
        next_nginx_bytes = patched_nginx.encode('utf-8')
        _atomic_write_text(resolved_nginx, patched_nginx, mode=0o644)
        test_res = runner(['nginx', '-t'])
        if test_res.returncode != 0:
            _atomic_write_text(resolved_nginx, orig_nginx, mode=0o644)
            detail = (test_res.stderr or test_res.stdout or '').strip()
            raise SecurityHardeningError(f'nginx -t failed; rolled back Nginx config: {detail}')

    try:
        rewritten_roscom = _rewrite_db_settings(dpath, settings, plan)
        _rewrite_xhttp_inbounds(dpath, xhttp_plan['inbound_updates'])
        state_backups = _sync_preview_state_files(sdir, plan, next_nginx_bytes, bdir)

        svc_res = runner(['systemctl', 'restart', svc_unit])
        if svc_res.returncode != 0:
            detail = (svc_res.stderr or svc_res.stdout or '').strip()
            raise SecurityHardeningError(f'failed to restart {svc_unit}: {detail}')

        port_waiter(plan['new_web_port'])

        if resolved_nginx is not None:
            rel_res = runner(['systemctl', 'reload', 'nginx'])
            if rel_res.returncode != 0:
                detail = (rel_res.stderr or rel_res.stdout or '').strip()
                raise SecurityHardeningError(f'failed to reload nginx: {detail}')
    except Exception as exc:
        _restore_snapshot(
            db_path=dpath,
            db_backup=db_backup,
            nginx_path=resolved_nginx,
            nginx_backup=nginx_backup,
            state_backups=state_backups,
            svc_unit=svc_unit,
            run_cmd=runner,
        )
        raise SecurityHardeningError(f'endpoint hardening rolled back after failure: {exc}') from exc

    preview_payload['backupDir'] = str(bdir)
    preview_payload['roscomvpnRewritten'] = rewritten_roscom
    return preview_payload
