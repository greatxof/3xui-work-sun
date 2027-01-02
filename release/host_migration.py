#!/usr/bin/env python3
"""Transactional legacy 3xui-pro-fork -> 3xui-work-sun host and client migrator (ADR-025)."""
from __future__ import annotations

import argparse
from contextlib import closing
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import time

try:
    import recovery_journal
except ImportError:  # pragma: no cover
    from release import recovery_journal


LEGACY_CLIENT_RENAMES: dict[str, str] = {
    'preview-P1': 'starter-vless-xhttp-tls',
    'preview-P0': 'starter-vless-reality-xhttp',
    'preview-P3': 'starter-vless-reality-vision',
    'h2flow-client': 'starter-vless-xhttp-h2flow',
    'starter-amneziawg31': 'starter-amneziawg',
    'preview08-wireguard': 'starter-wireguard',
    'preview08-amneziawg': 'starter-amneziawg',
    'preview08-hysteria2': 'starter-hysteria2',
    'starter-reality-vision-v6': 'starter-vless-reality-vision-v6',
    'starter-xhttp-reality-v6': 'starter-vless-reality-xhttp-v6',
}

_LEGACY_CASCADE_STARTER_RE = re.compile(
    r'^cascade-(?:(?P<slug>[a-z0-9-]+)-)?'
    r'(?P<proto>vless-xhttp-tls|vless-xhttp-h2flow|vless-reality-vision|vless-reality-xhttp|'
    r'hysteria2|amneziawg31|amneziawg|wireguard|openvpn|tt-[a-z0-9-]+)-starter$'
)


def _compute_dynamic_cascade_renames(existing_emails: set[str], default_slug: str = 'exit') -> dict[str, str]:
    """Build idempotent rename map for legacy `cascade-<slug>-<proto>-starter` system emails."""
    renames: dict[str, str] = {}
    for email in sorted(existing_emails):
        m = _LEGACY_CASCADE_STARTER_RE.fullmatch(email)
        if not m:
            continue
        slug = m.group('slug') or default_slug
        proto = m.group('proto')
        if proto == 'amneziawg31':
            proto = 'amneziawg'
        target = f'starter-cascade-{slug}-{proto}'
        if target != email:
            renames[email] = target
    return renames


class HostMigrationError(RuntimeError):
    """Raised when legacy host or client migration fails."""


def _default_run_cmd(argv: list[str], *, check: bool = True, timeout: int = 30):
    return subprocess.run(
        list(argv),
        capture_output=True,
        text=True,
        timeout=timeout,
        check=check,
    )


def _join_root(root_prefix: Path, rel_path: str) -> Path:
    clean = rel_path.lstrip('/')
    return Path(root_prefix) / clean


def _atomic_write_bytes(path: Path, data: bytes, mode: int) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f'.{path.name}.tmp-', dir=str(path.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, 'wb') as handle:
            if os.name == 'posix':
                os.fchmod(handle.fileno(), mode)
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_path, path)
    finally:
        tmp_path.unlink(missing_ok=True)


def _sqlite_backup_verified(src_db: Path, dst_db: Path) -> None:
    dst_db.parent.mkdir(parents=True, exist_ok=True)
    tmp_dst = dst_db.parent / f'.{dst_db.name}.mig-{os.getpid()}'
    try:
        with closing(sqlite3.connect(src_db.resolve().as_uri() + '?mode=ro', uri=True)) as src:
            with closing(sqlite3.connect(str(tmp_dst))) as dst:
                src.backup(dst)
                chk = dst.execute('PRAGMA integrity_check').fetchall()
                if chk != [('ok',)]:
                    raise HostMigrationError(f'SQLite integrity_check failed during migration: {chk}')
        if os.name == 'posix':
            os.chmod(tmp_dst, 0o600)
        os.replace(tmp_dst, dst_db)
    finally:
        tmp_dst.unlink(missing_ok=True)


def _remove_sqlite_sidecars(db_path: Path) -> None:
    for suffix in ('-wal', '-shm', '-journal'):
        sidecar = Path(f'{db_path}{suffix}')
        if sidecar.exists() or sidecar.is_symlink():
            sidecar.unlink(missing_ok=True)


def _collect_existing_emails(conn: sqlite3.Connection, tables: set[str]) -> set[str]:
    found: set[str] = set()
    if 'clients' in tables:
        for (email,) in conn.execute('SELECT email FROM clients').fetchall():
            if email:
                found.add(str(email).casefold())
    if 'inbounds' in tables:
        for (raw_settings,) in conn.execute('SELECT settings FROM inbounds').fetchall():
            if not raw_settings:
                continue
            try:
                parsed = json.loads(raw_settings)
            except (TypeError, ValueError):
                continue
            if not isinstance(parsed, dict):
                continue
            for client in parsed.get('clients') or ():
                if isinstance(client, dict) and client.get('email'):
                    found.add(str(client['email']).casefold())
    return found


def normalize_legacy_client_names(
    db_path: Path,
    *,
    renames: dict[str, str] | None = None,
    dry_run: bool = False,
) -> dict:
    """Safely rename legacy system starter client emails while preserving UUIDs, keys, subIds, and traffic."""
    db_file = Path(db_path)
    if not db_file.is_file() or db_file.is_symlink():
        return {'status': 'NO_DB', 'renamed': [], 'skipped': [], 'unchanged': True}

    mapping = dict(renames or LEGACY_CLIENT_RENAMES)
    renamed: list[dict[str, str]] = []
    skipped: list[dict[str, str]] = []

    with closing(sqlite3.connect(str(db_file), timeout=15.0)) as conn:
        conn.isolation_level = None
        tables = {
            row[0] for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
        }
        existing_lower = _collect_existing_emails(conn, tables)

        # Also detect legacy dynamic cascade starter emails (e.g. cascade-de-hysteria2-starter).
        if renames is None:
            raw_emails: set[str] = set()
            if 'clients' in tables:
                raw_emails.update(str(r[0]) for r in conn.execute('SELECT email FROM clients WHERE email IS NOT NULL').fetchall())
            if 'inbounds' in tables:
                for (raw_s,) in conn.execute('SELECT settings FROM inbounds WHERE settings IS NOT NULL').fetchall():
                    try:
                        parsed_s = json.loads(raw_s)
                    except (TypeError, ValueError):
                        continue
                    if isinstance(parsed_s, dict) and isinstance(parsed_s.get('clients'), list):
                        for cli in parsed_s['clients']:
                            if isinstance(cli, dict) and cli.get('email'):
                                raw_emails.add(str(cli['email']))
            for old_c, new_c in _compute_dynamic_cascade_renames(raw_emails).items():
                mapping.setdefault(old_c, new_c)

        active_plan: dict[str, str] = {}
        for old_email, new_email in mapping.items():
            old_cf = old_email.casefold()
            new_cf = new_email.casefold()
            if old_cf not in existing_lower:
                continue
            if new_cf in existing_lower and new_cf != old_cf:
                skipped.append({'from': old_email, 'to': new_email, 'reason': 'target_exists'})
                continue
            active_plan[old_email] = new_email
            existing_lower.discard(old_cf)
            existing_lower.add(new_cf)

        if not active_plan:
            return {'status': 'UNCHANGED', 'renamed': [], 'skipped': skipped, 'unchanged': True}

        if dry_run:
            return {
                'status': 'DRY_RUN',
                'renamed': [{'from': k, 'to': v} for k, v in active_plan.items()],
                'skipped': skipped,
                'unchanged': False,
            }

        conn.execute('BEGIN IMMEDIATE')
        try:
            if 'clients' in tables:
                for old_email, new_email in active_plan.items():
                    conn.execute(
                        'UPDATE clients SET email = ? WHERE email = ?',
                        (new_email, old_email),
                    )
            if 'client_traffics' in tables:
                for old_email, new_email in active_plan.items():
                    conn.execute(
                        'UPDATE client_traffics SET email = ? WHERE email = ?',
                        (new_email, old_email),
                    )
            if 'inbound_client_ips' in tables:
                cols = {r[1] for r in conn.execute('PRAGMA table_info(inbound_client_ips)').fetchall()}
                col_name = 'client_email' if 'client_email' in cols else ('email' if 'email' in cols else '')
                if col_name:
                    for old_email, new_email in active_plan.items():
                        conn.execute(
                            f'UPDATE inbound_client_ips SET {col_name} = ? WHERE {col_name} = ?',
                            (new_email, old_email),
                        )
            if 'inbounds' in tables:
                rows = conn.execute('SELECT id, settings FROM inbounds').fetchall()
                for ib_id, raw_settings in rows:
                    if not raw_settings:
                        continue
                    try:
                        parsed = json.loads(raw_settings)
                    except (TypeError, ValueError):
                        continue
                    if not isinstance(parsed, dict) or not isinstance(parsed.get('clients'), list):
                        continue
                    changed = False
                    for client in parsed['clients']:
                        if not isinstance(client, dict):
                            continue
                        cur_email = str(client.get('email') or '')
                        if cur_email in active_plan:
                            target_email = active_plan[cur_email]
                            client['email'] = target_email
                            if str(client.get('id') or '') == cur_email:
                                client['id'] = target_email
                            changed = True
                    if changed:
                        conn.execute(
                            'UPDATE inbounds SET settings = ? WHERE id = ?',
                            (json.dumps(parsed, indent=2), ib_id),
                        )

            chk = conn.execute('PRAGMA integrity_check').fetchall()
            if chk != [('ok',)]:
                raise HostMigrationError(f'SQLite integrity_check failed after client rename: {chk}')
            conn.execute('COMMIT')
        except Exception:
            conn.execute('ROLLBACK')
            raise

    renamed = [{'from': k, 'to': v} for k, v in active_plan.items()]
    return {'status': 'RENAMED', 'renamed': renamed, 'skipped': skipped, 'unchanged': False}


def detect_legacy_artifacts(root_prefix: Path = Path('/')) -> dict[str, bool]:
    """Check whether any legacy 3xui-pro-fork directories, units, or configs exist."""
    rp = Path(root_prefix)
    return {
        'opt_legacy': _join_root(rp, 'opt/3xui-pro-fork').exists(),
        'data_legacy': _join_root(rp, 'var/lib/3xui-pro-fork').exists(),
        'log_legacy': _join_root(rp, 'var/log/3xui-pro-fork').exists(),
        'www_legacy': _join_root(rp, 'var/www/3xui-pro-fork').exists(),
        'unit_legacy': _join_root(rp, 'etc/systemd/system/3xui-pro-fork.service').exists(),
        'awg_unit_legacy': _join_root(rp, 'etc/systemd/system/3xui-pro-fork-awg.service').exists(),
        'nginx_legacy': _join_root(rp, 'etc/nginx/conf.d/3xui-pro-fork-preview.conf').exists(),
    }


def _rewrite_text_file(path: Path, replacements: tuple[tuple[str, str], ...], *, mode: int) -> bool:
    if not path.is_file() or path.is_symlink():
        return False
    original = path.read_text(encoding='utf-8')
    updated = original
    for old, new in replacements:
        updated = updated.replace(old, new)
    if updated == original:
        return False
    _atomic_write_bytes(path, updated.encode('utf-8'), mode)
    return True


def _sync_web_state_nginx_sha(web_state_path: Path, nginx_conf_path: Path) -> bool:
    if not web_state_path.is_file() or not nginx_conf_path.is_file():
        return False
    try:
        state = json.loads(web_state_path.read_text(encoding='utf-8'))
    except (OSError, ValueError):
        return False
    if not isinstance(state, dict):
        return False
    actual_sha = hashlib.sha256(nginx_conf_path.read_bytes()).hexdigest()
    had_legacy_key = 'nginx_sha256' in state
    if state.get('nginx') == actual_sha and not had_legacy_key:
        return False
    state['nginx'] = actual_sha
    state.pop('nginx_sha256', None)
    state.pop('_integrity', None)
    recovery_journal.atomic_write_json(
        web_state_path,
        state,
        mode=0o600,
        embed_integrity=True,
        write_sidecar=True,
    )
    return True


def _rewrite_xray_core_state_paths(state_path: Path) -> bool:
    """Rewrite legacy 3xui-pro-fork paths/service in xray-core-state.json and refresh integrity."""
    if not state_path.is_file() or state_path.is_symlink():
        return False
    raw_text = state_path.read_text(encoding='utf-8', errors='replace')
    if '3xui-pro-fork' not in raw_text:
        return False
    updated_text = (
        raw_text
        .replace('/opt/3xui-pro-fork', '/opt/3xui-work-sun')
        .replace('/var/lib/3xui-pro-fork', '/var/lib/3xui-work-sun')
        .replace('/var/www/3xui-pro-fork/decoy', '/var/www/3xui-work-sun/decoy')
        .replace('3xui-pro-fork.service', '3xui-work-sun.service')
    )
    try:
        payload = json.loads(updated_text)
    except json.JSONDecodeError:
        _atomic_write_bytes(state_path, updated_text.encode('utf-8'), 0o600)
        return True
    if not isinstance(payload, dict):
        return False
    payload.pop('_integrity', None)
    recovery_journal.atomic_write_json(
        state_path,
        payload,
        mode=0o600,
        embed_integrity=True,
        write_sidecar=True,
    )
    return True


def _sync_live_xray_binaries(legacy_panel_dir: Path, target_panel_dir: Path) -> list[str]:
    """Ensure live Xray binary (e.g. switched jolymmiles-h2flow) is migrated even if target panel/ exists."""
    synced: list[str] = []
    legacy_bin_dir = legacy_panel_dir / 'bin'
    target_bin_dir = target_panel_dir / 'bin'
    if not legacy_bin_dir.is_dir() or legacy_bin_dir.is_symlink():
        return synced
    for bin_name in ('xray-linux-amd64', 'xray-linux-arm64'):
        src_bin = legacy_bin_dir / bin_name
        if not src_bin.is_file() or src_bin.is_symlink():
            continue
        dst_bin = target_bin_dir / bin_name
        src_bytes = src_bin.read_bytes()
        src_sha = hashlib.sha256(src_bytes).hexdigest()
        dst_sha = (
            hashlib.sha256(dst_bin.read_bytes()).hexdigest()
            if dst_bin.is_file() and not dst_bin.is_symlink()
            else ''
        )
        if src_sha != dst_sha:
            _atomic_write_bytes(dst_bin, src_bytes, 0o755)
            synced.append(f'panel/bin/{bin_name}')
    return synced


def _migrate_state_directory(legacy_data: Path, target_data: Path) -> list[str]:
    """Copy legacy state files and SQLite DB into unified /var/lib/3xui-work-sun."""
    migrated_items: list[str] = []
    target_data.mkdir(parents=True, exist_ok=True)
    if os.name == 'posix':
        os.chmod(target_data, 0o700)

    legacy_db = legacy_data / 'x-ui.db'
    target_db = target_data / 'x-ui.db'
    if legacy_db.is_file() and not legacy_db.is_symlink():
        _remove_sqlite_sidecars(target_db)
        _sqlite_backup_verified(legacy_db, target_db)
        migrated_items.append('x-ui.db')

    for entry in sorted(legacy_data.iterdir()):
        name = entry.name
        if name in ('x-ui.db', 'x-ui.db-wal', 'x-ui.db-shm', 'x-ui.db-journal'):
            continue
        if entry.is_symlink():
            continue
        dst = target_data / name
        if entry.is_dir():
            if not dst.exists():
                shutil.copytree(entry, dst, symlinks=False)
                migrated_items.append(f'{name}/')
            continue
        if dst.exists() and name in (
            'installed-release.json',
            'installed-release.json.integrity.json',
            'web-state.json',
            'xray-core-state.json',
            'dualstack-state.json',
        ):
            continue
        raw = entry.read_bytes()
        if name.endswith('.json'):
            text = raw.decode('utf-8', errors='replace')
            text = text.replace('/opt/3xui-pro-fork', '/opt/3xui-work-sun')
            text = text.replace('/var/lib/3xui-pro-fork', '/var/lib/3xui-work-sun')
            text = text.replace('/var/www/3xui-pro-fork/decoy', '/var/www/3xui-work-sun/decoy')
            text = text.replace('3xui-pro-fork.service', '3xui-work-sun.service')
            raw = text.encode('utf-8')
        _atomic_write_bytes(dst, raw, 0o600)
        migrated_items.append(name)

    if _rewrite_xray_core_state_paths(target_data / 'xray-core-state.json'):
        if 'xray-core-state.json' not in migrated_items:
            migrated_items.append('xray-core-state.json')

    return migrated_items


def _snapshot_for_rollback(root_prefix: Path, backup_dir: Path) -> None:
    rp = Path(root_prefix)
    backup_dir.mkdir(parents=True, exist_ok=True)
    if os.name == 'posix':
        os.chmod(backup_dir, 0o700)

    legacy_db = _join_root(rp, 'var/lib/3xui-pro-fork/x-ui.db')
    if legacy_db.is_file():
        _sqlite_backup_verified(legacy_db, backup_dir / 'x-ui.db')

    for rel, dest_name in (
        ('etc/nginx/conf.d/3xui-pro-fork-preview.conf', '3xui-pro-fork-preview.conf'),
        ('var/lib/3xui-preview-acme/config/renewal/3xui-preview.conf', 'acme-renewal.conf'),
        ('etc/systemd/system/3xui-preview-renew.service', '3xui-preview-renew.service'),
        ('etc/systemd/system/3xui-pro-fork.service', '3xui-pro-fork.service'),
    ):
        src = _join_root(rp, rel)
        if src.is_file() and not src.is_symlink():
            _atomic_write_bytes(backup_dir / dest_name, src.read_bytes(), 0o600)


def _rollback_migration(
    root_prefix: Path,
    backup_dir: Path,
    *,
    run_cmd,
    skip_service_ops: bool,
) -> None:
    rp = Path(root_prefix)
    if not skip_service_ops:
        run_cmd(['systemctl', 'stop', '3xui-work-sun.service'], check=False)

    new_nginx = _join_root(rp, 'etc/nginx/conf.d/3xui-work-sun-preview.conf')
    old_nginx = _join_root(rp, 'etc/nginx/conf.d/3xui-pro-fork-preview.conf')
    saved_nginx = backup_dir / '3xui-pro-fork-preview.conf'
    if saved_nginx.is_file():
        _atomic_write_bytes(old_nginx, saved_nginx.read_bytes(), 0o644)
        new_nginx.unlink(missing_ok=True)

    saved_acme = backup_dir / 'acme-renewal.conf'
    if saved_acme.is_file():
        _atomic_write_bytes(
            _join_root(rp, 'var/lib/3xui-preview-acme/config/renewal/3xui-preview.conf'),
            saved_acme.read_bytes(),
            0o644,
        )

    saved_renew = backup_dir / '3xui-preview-renew.service'
    if saved_renew.is_file():
        _atomic_write_bytes(
            _join_root(rp, 'etc/systemd/system/3xui-preview-renew.service'),
            saved_renew.read_bytes(),
            0o644,
        )

    saved_db = backup_dir / 'x-ui.db'
    legacy_db = _join_root(rp, 'var/lib/3xui-pro-fork/x-ui.db')
    if saved_db.is_file() and legacy_db.parent.is_dir():
        _remove_sqlite_sidecars(legacy_db)
        _sqlite_backup_verified(saved_db, legacy_db)

    if not skip_service_ops:
        run_cmd(['systemctl', 'daemon-reload'], check=False)
        if _join_root(rp, 'etc/systemd/system/3xui-pro-fork.service').is_file():
            run_cmd(['systemctl', 'start', '3xui-pro-fork.service'], check=False)
        run_cmd(['systemctl', 'reload', 'nginx'], check=False)


def _ensure_nginx_mcp_guard(
    nginx_conf: Path,
    panel_state_path: Path,
    web_state_path: Path,
    *,
    run_cmd=_default_run_cmd,
    skip_service_ops: bool = False,
) -> bool:
    """Idempotently inject WAN 404 blocks for /panel/api/mcp into existing Nginx conf on --upgrade."""
    if nginx_conf.is_symlink() or not nginx_conf.is_file():
        return False
    if panel_state_path.is_symlink() or not panel_state_path.is_file():
        return False
    try:
        panel_state = json.loads(panel_state_path.read_text(encoding='utf-8'))
    except Exception:
        return False
    raw_panel = str((panel_state.get('layout') or {}).get('panel_path') or '').strip()
    if not raw_panel:
        return False
    panel = '/' + raw_panel.strip('/') + '/'
    exact_line = f'location = {panel}panel/api/mcp {{ return 404; }}'
    prefix_line = f'location ^~ {panel}panel/api/mcp/ {{ return 404; }}'

    original = nginx_conf.read_text(encoding='utf-8')
    if exact_line in original and prefix_line in original:
        return False
    needle = f'location ^~ {panel} {{'
    if needle not in original:
        return False

    guard_block = f'{exact_line}\n    {prefix_line}\n    {needle}'
    updated = original.replace(needle, guard_block)
    if updated == original:
        return False

    _atomic_write_bytes(nginx_conf, updated.encode('utf-8'), 0o644)
    if not skip_service_ops:
        chk = run_cmd(['nginx', '-t'], check=False)
        if getattr(chk, 'returncode', 1) != 0:
            _atomic_write_bytes(nginx_conf, original.encode('utf-8'), 0o644)
            return False
        run_cmd(['systemctl', 'reload', 'nginx'], check=False)
    _sync_web_state_nginx_sha(web_state_path, nginx_conf)
    return True


def migrate_legacy_host(
    *,
    root_prefix: Path = Path('/'),
    backup_root: Path | None = None,
    dry_run: bool = False,
    run_cmd=None,
    skip_service_ops: bool = False,
) -> dict:
    """Transactionally migrate a <= v1.11.1 host from 3xui-pro-fork to unified 3xui-work-sun."""
    rp = Path(root_prefix)
    cmd_runner = run_cmd or _default_run_cmd
    detected = detect_legacy_artifacts(rp)
    has_legacy = any(detected.values())

    target_opt = _join_root(rp, 'opt/3xui-work-sun')
    target_data = _join_root(rp, 'var/lib/3xui-work-sun')
    target_log = _join_root(rp, 'var/log/3xui-work-sun')
    target_www_decoy = _join_root(rp, 'var/www/3xui-work-sun/decoy')
    target_nginx = _join_root(rp, 'etc/nginx/conf.d/3xui-work-sun-preview.conf')
    target_unit = _join_root(rp, 'etc/systemd/system/3xui-work-sun.service')

    if not has_legacy:
        if not dry_run:
            _rewrite_xray_core_state_paths(target_data / 'xray-core-state.json')
        client_res = normalize_legacy_client_names(target_data / 'x-ui.db', dry_run=dry_run)
        nginx_sha_healed = False
        nginx_mcp_guarded = False
        panel_gate_res = None
        reverse_wiring_res = None
        firewall_healed = None
        orphans_cleaned = None
        finalmask_migrated = None
        if not dry_run:
            nginx_mcp_guarded = _ensure_nginx_mcp_guard(
                target_nginx,
                target_data / 'preview-panel.json',
                target_data / 'preview-web.json',
                run_cmd=cmd_runner,
                skip_service_ops=skip_service_ops,
            )
            try:
                import panel_gate as panel_gate_mod
            except ImportError:  # pragma: no cover
                from release import panel_gate as panel_gate_mod
            try:
                panel_gate_res = panel_gate_mod.ensure_upgrade_passthrough(
                    data_dir=target_data,
                    etc_dir=_join_root(rp, 'etc/3xui-work-sun'),
                    nginx_conf=target_nginx,
                    run_cmd=cmd_runner,
                    skip_service_ops=skip_service_ops,
                )
            except Exception as pg_exc:
                panel_gate_res = {'status': 'warn', 'changed': False, 'error': str(pg_exc)}
            try:
                import reverse_tunnel as reverse_tunnel_mod
            except ImportError:  # pragma: no cover
                from release import reverse_tunnel as reverse_tunnel_mod
            try:
                reverse_wiring_res = reverse_tunnel_mod.ensure_upgrade_reverse_wiring(
                    data_dir=target_data,
                    etc_dir=_join_root(rp, 'etc/3xui-work-sun'),
                    nginx_conf=target_nginx,
                    run_cmd=cmd_runner,
                    skip_service_ops=skip_service_ops,
                )
            except Exception as rv_exc:
                reverse_wiring_res = {'status': 'warn', 'changed': False, 'error': str(rv_exc)}
            nginx_sha_healed = _sync_web_state_nginx_sha(target_data / 'preview-web.json', target_nginx)
            try:
                import finalmask_presets
            except ImportError:  # pragma: no cover
                from release import finalmask_presets
            try:
                b_root = Path(backup_root) if backup_root else _join_root(rp, 'root/backups/3xui-work-sun')
                finalmask_migrated = finalmask_presets.migrate_legacy_udphop_finalmask(
                    db_path=target_data / 'x-ui.db',
                    backup_root=b_root,
                )
            except Exception as fm_exc:
                finalmask_migrated = {'status': 'warn', 'migrated': False, 'error': str(fm_exc)}
            if not skip_service_ops and rp == Path('/'):
                try:
                    import firewall_sync
                except ImportError:  # pragma: no cover
                    from release import firewall_sync
                try:
                    orphans_cleaned = firewall_sync.cleanup_orphaned_tunnels(db_path=target_data / 'x-ui.db')
                    firewall_healed = firewall_sync.apply_firewall(
                        db_path=target_data / 'x-ui.db',
                        web_state_path=target_data / 'preview-web.json',
                    )
                except Exception as fw_exc:
                    firewall_healed = {'status': 'warn', 'error': str(fw_exc)}
        return {
            'status': 'ALREADY_UNIFIED',
            'migrated': False,
            'detected': detected,
            'clients': client_res,
            'nginxShaHealed': nginx_sha_healed,
            'nginxMcpGuarded': nginx_mcp_guarded,
            'panelGate': panel_gate_res,
            'reverseTunnelWiring': reverse_wiring_res,
            'finalmaskMigrated': finalmask_migrated,
            'orphansCleaned': orphans_cleaned,
            'firewallHealed': firewall_healed,
        }

    if dry_run:
        db_for_preview = (
            _join_root(rp, 'var/lib/3xui-pro-fork/x-ui.db')
            if _join_root(rp, 'var/lib/3xui-pro-fork/x-ui.db').is_file()
            else (target_data / 'x-ui.db')
        )
        client_res = normalize_legacy_client_names(db_for_preview, dry_run=True)
        return {
            'status': 'DRY_RUN',
            'migrated': False,
            'detected': detected,
            'clients': client_res,
        }

    stamp = time.strftime('%Y%m%dT%H%M%SZ', time.gmtime())
    b_root = Path(backup_root) if backup_root else _join_root(rp, 'root/backups/3xui-work-sun')
    backup_dir = b_root / f'{stamp}-pre-migration'
    _snapshot_for_rollback(rp, backup_dir)

    legacy_opt = _join_root(rp, 'opt/3xui-pro-fork')
    legacy_data = _join_root(rp, 'var/lib/3xui-pro-fork')
    legacy_log = _join_root(rp, 'var/log/3xui-pro-fork')
    legacy_www = _join_root(rp, 'var/www/3xui-pro-fork')
    legacy_nginx = _join_root(rp, 'etc/nginx/conf.d/3xui-pro-fork-preview.conf')
    legacy_unit = _join_root(rp, 'etc/systemd/system/3xui-pro-fork.service')
    legacy_awg_unit = _join_root(rp, 'etc/systemd/system/3xui-pro-fork-awg.service')
    acme_renewal = _join_root(rp, 'var/lib/3xui-preview-acme/config/renewal/3xui-preview.conf')
    renew_service = _join_root(rp, 'etc/systemd/system/3xui-preview-renew.service')

    migrated_data_items: list[str] = []
    migrated_opt_dirs: list[str] = []
    nginx_migrated = False
    acme_updated = False
    client_res: dict = {'status': 'UNCHANGED', 'renamed': [], 'skipped': [], 'unchanged': True}

    try:
        if not skip_service_ops:
            for old_svc in ('3xui-pro-fork.service', '3xui-pro-fork-awg.service'):
                cmd_runner(['systemctl', 'stop', old_svc], check=False)

        target_opt.mkdir(parents=True, exist_ok=True)
        target_log.mkdir(parents=True, exist_ok=True)
        if os.name == 'posix':
            os.chmod(target_opt, 0o755)
            os.chmod(target_log, 0o700)

        if legacy_opt.is_dir() and not legacy_opt.is_symlink():
            for subdir in ('panel', 'awg'):
                src_sub = legacy_opt / subdir
                dst_sub = target_opt / subdir
                if src_sub.is_dir() and not src_sub.is_symlink() and not dst_sub.exists():
                    shutil.copytree(src_sub, dst_sub, symlinks=False)
                    migrated_opt_dirs.append(subdir)
                elif subdir == 'panel' and src_sub.is_dir() and not src_sub.is_symlink() and dst_sub.exists():
                    migrated_opt_dirs.extend(_sync_live_xray_binaries(src_sub, dst_sub))

        if legacy_data.is_dir() and not legacy_data.is_symlink():
            migrated_data_items = _migrate_state_directory(legacy_data, target_data)

        legacy_decoy = legacy_www / 'decoy'
        if legacy_decoy.is_dir() and not legacy_decoy.is_symlink():
            target_www_decoy.parent.mkdir(parents=True, exist_ok=True)
            if not target_www_decoy.exists():
                shutil.copytree(legacy_decoy, target_www_decoy, symlinks=False)
            if os.name == 'posix':
                os.chmod(target_www_decoy.parent, 0o755)
                os.chmod(target_www_decoy, 0o755)

        if legacy_nginx.is_file() and not legacy_nginx.is_symlink():
            nginx_text = legacy_nginx.read_text(encoding='utf-8')
            nginx_text = nginx_text.replace('/var/www/3xui-pro-fork/decoy', '/var/www/3xui-work-sun/decoy')
            nginx_text = nginx_text.replace('# Managed by 3xui-pro-fork preview', '# Managed by 3xui-work-sun')
            _atomic_write_bytes(target_nginx, nginx_text.encode('utf-8'), 0o644)
            legacy_nginx.unlink(missing_ok=True)
            _sync_web_state_nginx_sha(target_data / 'preview-web.json', target_nginx)
            nginx_migrated = True

        acme_updated = _rewrite_text_file(
            acme_renewal,
            (('/var/www/3xui-pro-fork/decoy', '/var/www/3xui-work-sun/decoy'),),
            mode=0o644,
        )
        _rewrite_text_file(
            renew_service,
            (('/var/lib/3xui-pro-fork/preview-web.lock', '/var/lib/3xui-work-sun/preview-web.lock'),),
            mode=0o644,
        )

        # Install/refresh canonical 3xui-work-sun.service if staged under /opt/3xui-work-sun/configs/systemd.
        staged_unit = target_opt / 'configs/systemd/3xui-work-sun.service'
        if staged_unit.is_file() and not staged_unit.is_symlink():
            _atomic_write_bytes(target_unit, staged_unit.read_bytes(), 0o644)

        client_res = normalize_legacy_client_names(target_data / 'x-ui.db', dry_run=False)

        if not skip_service_ops:
            cmd_runner(['systemctl', 'daemon-reload'], check=True)
            if nginx_migrated:
                cmd_runner(['nginx', '-t'], check=True)
                cmd_runner(['systemctl', 'reload', 'nginx'], check=True)
            if target_unit.is_file():
                cmd_runner(['systemctl', 'enable', '--now', '3xui-work-sun.service'], check=True)
                cmd_runner(['systemctl', 'is-active', '--quiet', '3xui-work-sun.service'], check=True)

            for old_svc in ('3xui-pro-fork.service', '3xui-pro-fork-awg.service'):
                cmd_runner(['systemctl', 'disable', '--now', old_svc], check=False)

        # Health verified: purge all legacy 3xui-pro-fork artifacts cleanly.
        for unit_path in (legacy_unit, legacy_awg_unit):
            unit_path.unlink(missing_ok=True)
            wants_link = _join_root(rp, f'etc/systemd/system/multi-user.target.wants/{unit_path.name}')
            wants_link.unlink(missing_ok=True)
        for old_dir in (legacy_opt, legacy_data, legacy_log, legacy_www):
            if old_dir.exists() and not old_dir.is_symlink():
                shutil.rmtree(old_dir)
        if not skip_service_ops:
            cmd_runner(['systemctl', 'daemon-reload'], check=False)
            cmd_runner(['systemctl', 'reset-failed'], check=False)
    except Exception as exc:
        _rollback_migration(rp, backup_dir, run_cmd=cmd_runner, skip_service_ops=skip_service_ops)
        raise HostMigrationError(
            f'Legacy 3xui-pro-fork migration failed and was rolled back (backup: {backup_dir}): {exc}'
        ) from exc

    return {
        'status': 'MIGRATED',
        'migrated': True,
        'backup': str(backup_dir),
        'optDirs': migrated_opt_dirs,
        'dataItems': migrated_data_items,
        'nginxMigrated': nginx_migrated,
        'acmeRenewalUpdated': acme_updated,
        'clients': client_res,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root-prefix', type=Path, default=Path('/'))
    parser.add_argument('--backup-root', type=Path, default=None)
    parser.add_argument('--dry-run', action='store_true')
    parser.add_argument('--normalize-clients-only', action='store_true')
    parser.add_argument('--db-path', type=Path, default=Path('/var/lib/3xui-work-sun/x-ui.db'))
    parser.add_argument('--skip-service-ops', action='store_true')
    parser.add_argument('--json', action='store_true')
    args = parser.parse_args(argv)

    if args.normalize_clients_only:
        res = normalize_legacy_client_names(args.db_path, dry_run=args.dry_run)
    else:
        res = migrate_legacy_host(
            root_prefix=args.root_prefix,
            backup_root=args.backup_root,
            dry_run=args.dry_run,
            skip_service_ops=args.skip_service_ops,
        )

    if args.json:
        print(json.dumps(res, indent=2, ensure_ascii=False))
    else:
        print(f"HOST_MIGRATION: {res.get('status')}")
    return 0


if __name__ == '__main__':
    try:
        raise SystemExit(main())
    except Exception as err:
        print(f'HOST_MIGRATION_ERROR: {err}', file=sys.stderr)
        raise SystemExit(1)
