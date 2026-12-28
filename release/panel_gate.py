#!/usr/bin/env python3
"""Stealth Panel Gate (Knock-Cookie Access) manager for stock Nginx (ADR-029)."""
from __future__ import annotations

from contextlib import closing
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import sqlite3
import string
import subprocess
import tempfile

try:
    import path_safety
    import recovery_journal
except ImportError:  # pragma: no cover
    from release import path_safety
    from release import recovery_journal


DEFAULT_DATA_DIR = Path('/var/lib/3xui-work-sun')
DEFAULT_STATE_FILE = DEFAULT_DATA_DIR / 'panel-gate.json'
DEFAULT_ETC_DIR = Path('/etc/3xui-work-sun')
DEFAULT_HTTP_SNIPPET_NAME = 'panel-gate-http.conf'
DEFAULT_SERVER_SNIPPET_NAME = 'panel-gate-server.conf'
DEFAULT_NGINX_CONF = Path('/etc/nginx/conf.d/3xui-work-sun-preview.conf')
DEFAULT_ACCESS_CARD = Path('/root/3xui-work-sun-access.txt')

DEFAULT_KNOCK_PATH = '/auth/login'
DEFAULT_TTL_DAYS = 30
MIN_TTL_DAYS = 1
MAX_TTL_DAYS = 365
SECRET_LENGTH = 16

_BASE62 = string.ascii_letters + string.digits
_TOKEN_RE = re.compile(r'^[A-Za-z0-9]{16,64}$')
_DNS_RE = re.compile(r'^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$')
_PANEL_PATH_RE = re.compile(r'^/(?:[A-Za-z0-9_-]{1,80}/)?$')
_KNOCK_PATH_RE = re.compile(r'^/[A-Za-z0-9_/-]{1,64}$')


class PanelGateError(RuntimeError):
    """Raised when Stealth Panel Gate validation, persistence, or Nginx reload fails."""


def _default_run_cmd(argv: list[str], *, timeout: int = 30) -> subprocess.CompletedProcess:
    return subprocess.run(
        list(argv),
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )


def _atomic_write_bytes(path: Path, data: bytes, mode: int) -> None:
    if path.is_symlink():
        raise PanelGateError(f'refusing symlink target: {path}')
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
        recovery_journal.sync_directory(path.parent)
    finally:
        tmp_path.unlink(missing_ok=True)


def _ensure_private_dir(directory: Path) -> Path:
    safe_dir = path_safety.safe_confined_path(directory)
    if safe_dir.is_symlink():
        raise PanelGateError(f'refusing symlink directory: {safe_dir}')
    safe_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    if os.name == 'posix':
        os.chmod(safe_dir, 0o700)
    return safe_dir


def generate_secret_token(length: int = SECRET_LENGTH) -> str:
    """Return a cryptographically random Base62 token."""
    if length < 16 or length > 64:
        raise PanelGateError(f'unsupported secret token length: {length}')
    return ''.join(secrets.choice(_BASE62) for _ in range(length))


def generate_secret_quad(*, avoid: set[str] | None = None) -> tuple[str, str, str, str]:
    """Generate 4 pairwise distinct Base62 tokens (param_name, param_value, cookie_name, cookie_value)."""
    blocked = set(avoid or ())
    chosen: list[str] = []
    while len(chosen) < 4:
        cand = generate_secret_token(SECRET_LENGTH)
        if cand not in blocked and cand not in chosen:
            chosen.append(cand)
    return chosen[0], chosen[1], chosen[2], chosen[3]


def normalize_domain(domain: str) -> str:
    val = str(domain or '').strip().lower().rstrip('.')
    if not val or len(val) > 253 or not _DNS_RE.fullmatch(val):
        raise PanelGateError(f'invalid panel gate domain: {domain!r}')
    return val


def normalize_panel_path(panel_path: str) -> str:
    raw = str(panel_path or '').strip()
    if not raw or raw == '/':
        return '/'
    clean = '/' + raw.strip('/') + '/'
    if not _PANEL_PATH_RE.fullmatch(clean):
        raise PanelGateError(f'invalid panel path for panel gate: {panel_path!r}')
    return clean


def cookie_path_for_panel(panel_path: str) -> str:
    """Return RFC 6265 §5.1.4 cookie Path without trailing slash (or '/' for root)."""
    norm = normalize_panel_path(panel_path)
    return '/' if norm == '/' else norm.rstrip('/')


def validate_ttl_days(ttl_days: int) -> int:
    if isinstance(ttl_days, bool) or not isinstance(ttl_days, int):
        raise PanelGateError(f'cookie TTL must be an integer number of days: {ttl_days!r}')
    if not MIN_TTL_DAYS <= ttl_days <= MAX_TTL_DAYS:
        raise PanelGateError(f'cookie TTL must be between {MIN_TTL_DAYS} and {MAX_TTL_DAYS} days')
    return int(ttl_days)


def mask_token(token: str) -> str:
    val = str(token or '')
    if len(val) < 6:
        return '****'
    return f'{val[:2]}***{val[-2:]}'


def build_knock_url(
    domain: str,
    param_name: str,
    param_value: str,
    *,
    knock_path: str = DEFAULT_KNOCK_PATH,
) -> str:
    dom = normalize_domain(domain)
    return f'https://{dom}{knock_path}?{param_name}={param_value}'


def build_clean_panel_url(domain: str, panel_path: str) -> str:
    dom = normalize_domain(domain)
    return f'https://{dom}{normalize_panel_path(panel_path)}'


def snippet_paths(etc_dir: Path = DEFAULT_ETC_DIR) -> tuple[Path, Path]:
    base = Path(etc_dir)
    return base / DEFAULT_HTTP_SNIPPET_NAME, base / DEFAULT_SERVER_SNIPPET_NAME


def validate_state(state: dict) -> dict:
    if not isinstance(state, dict):
        raise PanelGateError('panel gate state must be a JSON object')
    domain = normalize_domain(state.get('domain', ''))
    panel_path = normalize_panel_path(state.get('panelPath', '/'))
    knock_path = str(state.get('knockPath') or DEFAULT_KNOCK_PATH).strip()
    if not _KNOCK_PATH_RE.fullmatch(knock_path) or knock_path == '/':
        raise PanelGateError(f'invalid knock path: {knock_path!r}')
    ttl_days = validate_ttl_days(int(state.get('cookieTtlDays', DEFAULT_TTL_DAYS)))
    enabled = bool(state.get('enabled', False))

    tokens = []
    for key in ('paramName', 'paramValue', 'cookieName', 'cookieValue'):
        val = str(state.get(key) or '').strip()
        if not _TOKEN_RE.fullmatch(val):
            raise PanelGateError(f'invalid panel gate secret field {key}')
        tokens.append(val)
    if len(set(tokens)) != 4:
        raise PanelGateError('panel gate secrets must all be pairwise distinct')

    now = recovery_journal.utc_now_iso()
    return {
        'schemaVersion': 1,
        'enabled': enabled,
        'domain': domain,
        'panelPath': panel_path,
        'knockPath': knock_path,
        'paramName': tokens[0],
        'paramValue': tokens[1],
        'cookieName': tokens[2],
        'cookieValue': tokens[3],
        'cookieTtlDays': ttl_days,
        'createdAtUtc': str(state.get('createdAtUtc') or now),
        'rotatedAtUtc': str(state.get('rotatedAtUtc') or now),
    }


def render_http_snippet(state: dict) -> str:
    """Render 0600 http-context Nginx snippet with case-sensitive Base62 maps."""
    cfg = validate_state(state)
    if not cfg['enabled']:
        return (
            '# Managed by 3xui-work-sun panel-gate (0600, disabled pass-through); do not edit manually.\n'
            'map $args $panel_gate_knock {\n'
            '    default 0;\n'
            '}\n'
            'map $http_cookie $panel_gate_cookie {\n'
            '    default 1;\n'
            '}\n'
        )
    k = cfg['paramName']
    v = cfg['paramValue']
    cname = cfg['cookieName']
    cval = cfg['cookieValue']
    return (
        '# Managed by 3xui-work-sun panel-gate (0600); do not edit manually.\n'
        'map $args $panel_gate_knock {\n'
        '    default 0;\n'
        f'    "~(?:^|&){k}={v}(?:&|$)" 1;\n'
        '}\n'
        'map $http_cookie $panel_gate_cookie {\n'
        '    default 0;\n'
        f'    "~(?:^|;\\s*){cname}={cval}(?:;|$)" 1;\n'
        '}\n'
    )


def render_server_snippet(state: dict) -> str:
    """Render 0600 server-context Nginx snippet with /auth/login knock and @panel_gate_knock."""
    cfg = validate_state(state)
    knock_path = cfg['knockPath']
    if not cfg['enabled']:
        return (
            '# Managed by 3xui-work-sun panel-gate (0600, disabled pass-through); do not edit manually.\n'
            f'location = {knock_path} {{\n'
            '    return 404;\n'
            '}\n'
            'location @panel_gate_knock {\n'
            '    return 404;\n'
            '}\n'
        )
    cpath = cookie_path_for_panel(cfg['panelPath'])
    max_age = cfg['cookieTtlDays'] * 86400
    target_url = build_clean_panel_url(cfg['domain'], cfg['panelPath'])
    cname = cfg['cookieName']
    cval = cfg['cookieValue']
    return (
        '# Managed by 3xui-work-sun panel-gate (0600); do not edit manually.\n'
        f'location = {knock_path} {{\n'
        '    error_page 418 = @panel_gate_knock;\n'
        '    if ($panel_gate_knock) { return 418; }\n'
        '    return 404;\n'
        '}\n'
        'location @panel_gate_knock {\n'
        f'    add_header Set-Cookie "{cname}={cval}; Path={cpath}; Max-Age={max_age}; HttpOnly; Secure; SameSite=Lax" always;\n'
        '    add_header Cache-Control "no-store, no-cache, must-revalidate" always;\n'
        '    add_header Referrer-Policy "no-referrer" always;\n'
        f'    return 302 {target_url};\n'
        '}\n'
    )


def write_snippets(state: dict, *, etc_dir: Path = DEFAULT_ETC_DIR) -> tuple[Path, Path]:
    """Atomically write 0600 Nginx snippets into 0700 etc_dir."""
    safe_etc = _ensure_private_dir(etc_dir)
    http_path, server_path = snippet_paths(safe_etc)
    _atomic_write_bytes(http_path, render_http_snippet(state).encode('utf-8'), 0o600)
    _atomic_write_bytes(server_path, render_server_snippet(state).encode('utf-8'), 0o600)
    return http_path, server_path


def read_state(state_file: Path = DEFAULT_STATE_FILE) -> dict | None:
    safe_path = path_safety.safe_confined_path(state_file)
    if safe_path.is_symlink():
        raise PanelGateError(f'refusing symlink panel gate state: {safe_path}')
    if not safe_path.is_file():
        return None
    try:
        raw = json.loads(safe_path.read_text(encoding='utf-8'))
    except (OSError, ValueError) as exc:
        raise PanelGateError(f'failed reading panel gate state {safe_path}: {exc}') from exc
    return validate_state(raw)


def save_state(state: dict, state_file: Path = DEFAULT_STATE_FILE) -> dict:
    clean = validate_state(state)
    safe_path = path_safety.safe_confined_path(state_file)
    _ensure_private_dir(safe_path.parent)
    recovery_journal.atomic_write_json(
        safe_path,
        clean,
        mode=0o600,
        embed_integrity=True,
        write_sidecar=True,
    )
    return clean


def _discover_panel_identity(data_dir: Path) -> tuple[str, str]:
    """Read (domain, panel_path) from preview-panel.json or x-ui.db settings."""
    panel_state_path = data_dir / 'preview-panel.json'
    if panel_state_path.is_file() and not panel_state_path.is_symlink():
        try:
            pdata = json.loads(panel_state_path.read_text(encoding='utf-8'))
            if isinstance(pdata, dict):
                dom = str(pdata.get('domain') or '').strip()
                pp = str((pdata.get('layout') or {}).get('panel_path') or '').strip()
                if dom and pp:
                    return normalize_domain(dom), normalize_panel_path(pp)
        except (OSError, ValueError, PanelGateError):
            pass

    db_path = data_dir / 'x-ui.db'
    if db_path.is_file() and not db_path.is_symlink():
        try:
            with closing(sqlite3.connect(db_path.resolve().as_uri() + '?mode=ro', uri=True)) as conn:
                rows = dict(conn.execute("SELECT key, value FROM settings WHERE key IN ('webDomain', 'webBasePath')").fetchall())
            dom = str(rows.get('webDomain') or '').strip()
            pp = str(rows.get('webBasePath') or '/').strip()
            if dom:
                return normalize_domain(dom), normalize_panel_path(pp)
        except (sqlite3.Error, PanelGateError):
            pass

    raise PanelGateError(
        f'unable to determine panel domain/path from {panel_state_path} or {db_path}'
    )


def inject_nginx_gate_directives(
    nginx_text: str,
    *,
    domain: str,
    panel_path: str,
    etc_dir: Path = DEFAULT_ETC_DIR,
) -> str:
    """Idempotently wire panel-gate includes and cookie checks into an existing Nginx config."""
    dom = normalize_domain(domain)
    norm_panel = normalize_panel_path(panel_path)
    http_snip, server_snip = snippet_paths(etc_dir)
    http_inc = f'include {http_snip.as_posix()};'
    server_inc = f'include {server_snip.as_posix()};'
    cookie_guard = 'if ($panel_gate_cookie = 0) { return 404; }'

    out = nginx_text
    if http_inc not in out:
        map_re = re.compile(r'(map\s+\$http_upgrade\s+\$preview_connection_upgrade\s*\{[^}]*\})')
        if map_re.search(out):
            out = map_re.sub(rf'\1\n{http_inc}', out, count=1)
        elif 'server {' in out:
            out = out.replace('server {', f'{http_inc}\nserver {{', 1)

    if norm_panel == '/':
        # Single-domain panel.<domain> block
        if server_inc not in out and 'location = /panel/api/mcp { return 404; }' in out:
            out = out.replace(
                'location = /panel/api/mcp { return 404; }',
                f'{server_inc}\n    location = /panel/api/mcp {{ return 404; }}',
            )
        if cookie_guard not in out:
            out = re.sub(
                r'(location\s+/\s*\{\s*\n)(\s*proxy_pass\s+http://127\.0\.0\.1:)',
                rf'\1        {cookie_guard}\n\2',
                out,
            )
        return out

    panel_trim = norm_panel.rstrip('/')
    old_redir_re = re.compile(
        rf'location\s*=\s*{re.escape(panel_trim)}\s*\{{\s*return\s+308\s+(?:https://{re.escape(dom)})?{re.escape(norm_panel)}\s*;\s*\}}'
    )
    new_redir = (
        f'{server_inc}\n'
        f'    location = {panel_trim} {{ {cookie_guard} return 308 https://{dom}{norm_panel}; }}'
    )
    if server_inc not in out:
        if old_redir_re.search(out):
            out = old_redir_re.sub(new_redir, out)
        else:
            needle = f'location ^~ {norm_panel} {{'
            if needle in out:
                out = out.replace(needle, f'{server_inc}\n    {needle}')

    # Ensure location ^~ <panel>/ has the cookie guard before proxy_pass
    loc_re = re.compile(
        rf'(location\s+\^~\s+{re.escape(norm_panel)}\s*\{{)(?![^\}}]*\$panel_gate_cookie)'
    )
    out = loc_re.sub(rf'\1\n        {cookie_guard}', out)
    return out


def _sync_web_state_nginx_sha(web_state_path: Path, nginx_conf: Path) -> bool:
    if not web_state_path.is_file() or web_state_path.is_symlink() or not nginx_conf.is_file():
        return False
    try:
        state = json.loads(web_state_path.read_text(encoding='utf-8'))
    except (OSError, ValueError):
        return False
    if not isinstance(state, dict):
        return False
    actual_sha = hashlib.sha256(nginx_conf.read_bytes()).hexdigest()
    if state.get('nginx') == actual_sha and 'nginx_sha256' not in state:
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


def _refresh_access_card_if_present(
    data_dir: Path,
    access_card: Path | None,
) -> str | None:
    if access_card is None:
        return None
    card_path = path_safety.safe_confined_path(access_card)
    if card_path.is_symlink() or not card_path.is_file():
        return None
    try:
        import install_ui
    except ImportError:  # pragma: no cover
        from release import install_ui
    summary = install_ui.collect_full_summary(data_dir=data_dir)
    saved = install_ui.save_access_card(summary, card_path, mode='info')
    return str(saved)


def ensure_install_gate(
    domain: str,
    panel_path: str,
    *,
    enabled: bool = True,
    ttl_days: int = DEFAULT_TTL_DAYS,
    data_dir: Path = DEFAULT_DATA_DIR,
    etc_dir: Path = DEFAULT_ETC_DIR,
) -> dict:
    """Initialize or sync panel-gate.json and 0600 Nginx snippets for clean install."""
    safe_data = _ensure_private_dir(data_dir)
    state_file = safe_data / 'panel-gate.json'
    dom = normalize_domain(domain)
    norm_panel = normalize_panel_path(panel_path)
    existing = read_state(state_file)
    if existing is not None:
        updated = dict(existing)
        updated['domain'] = dom
        updated['panelPath'] = norm_panel
        saved = save_state(updated, state_file)
        write_snippets(saved, etc_dir=etc_dir)
        return saved

    k, v, cname, cval = generate_secret_quad()
    now = recovery_journal.utc_now_iso()
    fresh = {
        'schemaVersion': 1,
        'enabled': bool(enabled),
        'domain': dom,
        'panelPath': norm_panel,
        'knockPath': DEFAULT_KNOCK_PATH,
        'paramName': k,
        'paramValue': v,
        'cookieName': cname,
        'cookieValue': cval,
        'cookieTtlDays': validate_ttl_days(ttl_days),
        'createdAtUtc': now,
        'rotatedAtUtc': now,
    }
    saved = save_state(fresh, state_file)
    write_snippets(saved, etc_dir=etc_dir)
    return saved


def _apply_snippets_and_nginx_tx(
    state: dict,
    *,
    etc_dir: Path,
    nginx_conf: Path | None,
    web_state_path: Path,
    reload_nginx: bool,
    run_cmd,
) -> bool:
    """Atomically write 0600 snippets, wire nginx_conf if needed, run nginx -t, and reload with rollback."""
    safe_etc = _ensure_private_dir(etc_dir)
    http_path, server_path = snippet_paths(safe_etc)
    old_http = http_path.read_bytes() if http_path.is_file() else None
    old_server = server_path.read_bytes() if server_path.is_file() else None

    safe_nginx = path_safety.safe_confined_path(nginx_conf) if nginx_conf is not None else None
    old_nginx: bytes | None = None
    nginx_changed = False

    try:
        write_snippets(state, etc_dir=safe_etc)
        if safe_nginx is not None and safe_nginx.is_file() and not safe_nginx.is_symlink():
            old_nginx = safe_nginx.read_bytes()
            orig_text = old_nginx.decode('utf-8')
            wired_text = inject_nginx_gate_directives(
                orig_text,
                domain=state['domain'],
                panel_path=state['panelPath'],
                etc_dir=safe_etc,
            )
            if wired_text != orig_text:
                _atomic_write_bytes(safe_nginx, wired_text.encode('utf-8'), 0o644)
                nginx_changed = True

        if reload_nginx:
            chk = run_cmd(['nginx', '-t'])
            if getattr(chk, 'returncode', 1) != 0:
                detail = (getattr(chk, 'stderr', '') or getattr(chk, 'stdout', '') or '').strip()
                raise PanelGateError(f'nginx -t failed; rolled back panel-gate changes: {detail}')
            rel = run_cmd(['systemctl', 'reload', 'nginx'])
            if getattr(rel, 'returncode', 1) != 0:
                detail = (getattr(rel, 'stderr', '') or getattr(rel, 'stdout', '') or '').strip()
                raise PanelGateError(f'systemctl reload nginx failed: {detail}')
    except Exception:
        if old_http is not None:
            _atomic_write_bytes(http_path, old_http, 0o600)
        else:
            http_path.unlink(missing_ok=True)
        if old_server is not None:
            _atomic_write_bytes(server_path, old_server, 0o600)
        else:
            server_path.unlink(missing_ok=True)
        if nginx_changed and safe_nginx is not None and old_nginx is not None:
            _atomic_write_bytes(safe_nginx, old_nginx, 0o644)
        raise

    if nginx_changed and safe_nginx is not None:
        _sync_web_state_nginx_sha(web_state_path, safe_nginx)
    return nginx_changed


def ensure_upgrade_passthrough(
    *,
    data_dir: Path = DEFAULT_DATA_DIR,
    etc_dir: Path = DEFAULT_ETC_DIR,
    nginx_conf: Path = DEFAULT_NGINX_CONF,
    run_cmd=None,
    skip_service_ops: bool = False,
) -> dict:
    """Idempotently prepare disabled pass-through snippets and Nginx wiring on --upgrade from <= v1.14.0."""
    safe_data = path_safety.safe_confined_path(data_dir)
    safe_nginx = path_safety.safe_confined_path(nginx_conf)
    if safe_nginx.is_symlink() or not safe_nginx.is_file():
        return {'status': 'SKIPPED_NO_NGINX', 'changed': False, 'enabled': False}

    state_file = safe_data / 'panel-gate.json'
    existing = read_state(state_file)
    if existing is not None:
        state = existing
        created = False
    else:
        try:
            dom, ppath = _discover_panel_identity(safe_data)
        except PanelGateError:
            return {'status': 'SKIPPED_NO_PANEL_IDENTITY', 'changed': False, 'enabled': False}
        state = ensure_install_gate(
            dom,
            ppath,
            enabled=False,
            ttl_days=DEFAULT_TTL_DAYS,
            data_dir=safe_data,
            etc_dir=etc_dir,
        )
        created = True

    runner = run_cmd or _default_run_cmd
    nginx_changed = _apply_snippets_and_nginx_tx(
        state,
        etc_dir=etc_dir,
        nginx_conf=safe_nginx,
        web_state_path=safe_data / 'preview-web.json',
        reload_nginx=not skip_service_ops,
        run_cmd=runner,
    )
    return {
        'status': 'INITIALIZED_PASSTHROUGH' if created else ('WIRED' if nginx_changed else 'UNCHANGED'),
        'changed': bool(created or nginx_changed),
        'enabled': bool(state['enabled']),
        'nginxWired': bool(nginx_changed),
    }


def _check_nginx_wired(nginx_conf: Path | None, etc_dir: Path) -> bool:
    if nginx_conf is None or not nginx_conf.is_file() or nginx_conf.is_symlink():
        return False
    text = nginx_conf.read_text(encoding='utf-8', errors='replace')
    http_snip, server_snip = snippet_paths(etc_dir)
    return (
        f'include {http_snip.as_posix()};' in text
        and f'include {server_snip.as_posix()};' in text
        and '$panel_gate_cookie' in text
    )


def get_status(
    *,
    data_dir: Path = DEFAULT_DATA_DIR,
    etc_dir: Path = DEFAULT_ETC_DIR,
    nginx_conf: Path = DEFAULT_NGINX_CONF,
) -> dict:
    """Return redacted Stealth Panel Gate status (safe for logs and screen sharing)."""
    safe_data = path_safety.safe_confined_path(data_dir)
    safe_etc = path_safety.safe_confined_path(etc_dir)
    safe_nginx = path_safety.safe_confined_path(nginx_conf)
    state = read_state(safe_data / 'panel-gate.json')
    if state is None:
        return {
            'status': 'NOT_INITIALIZED',
            'enabled': False,
            'nginxWired': _check_nginx_wired(safe_nginx, safe_etc),
            'hint': 'sudo 3xui-work-sun security panel-gate enable',
        }
    return {
        'status': 'ENABLED' if state['enabled'] else 'DISABLED',
        'enabled': state['enabled'],
        'domain': state['domain'],
        'knockPath': state['knockPath'],
        'cookiePath': cookie_path_for_panel(state['panelPath']),
        'cookieTtlDays': state['cookieTtlDays'],
        'paramNameMasked': mask_token(state['paramName']),
        'cookieNameMasked': mask_token(state['cookieName']),
        'createdAtUtc': state['createdAtUtc'],
        'rotatedAtUtc': state['rotatedAtUtc'],
        'nginxWired': _check_nginx_wired(safe_nginx, safe_etc),
        'stateFile': str(safe_data / 'panel-gate.json'),
    }


def show_gate(
    *,
    data_dir: Path = DEFAULT_DATA_DIR,
    etc_dir: Path = DEFAULT_ETC_DIR,
) -> dict:
    """Return full Stealth Panel Gate access details including the secret knock URL."""
    safe_data = path_safety.safe_confined_path(data_dir)
    state = read_state(safe_data / 'panel-gate.json')
    if state is None:
        raise PanelGateError(
            'panel gate is not initialized; run `sudo 3xui-work-sun security panel-gate enable`'
        )
    knock_url = build_knock_url(
        state['domain'],
        state['paramName'],
        state['paramValue'],
        knock_path=state['knockPath'],
    )
    clean_url = build_clean_panel_url(state['domain'], state['panelPath'])
    return {
        'status': 'ENABLED' if state['enabled'] else 'DISABLED',
        'enabled': state['enabled'],
        'domain': state['domain'],
        'knockPath': state['knockPath'],
        'knockUrl': knock_url if state['enabled'] else None,
        'cleanPanelUrl': clean_url,
        'cookiePath': cookie_path_for_panel(state['panelPath']),
        'cookieTtlDays': state['cookieTtlDays'],
        'rotatedAtUtc': state['rotatedAtUtc'],
    }


def enable_gate(
    *,
    ttl_days: int | None = None,
    data_dir: Path = DEFAULT_DATA_DIR,
    etc_dir: Path = DEFAULT_ETC_DIR,
    nginx_conf: Path = DEFAULT_NGINX_CONF,
    access_card: Path | None = DEFAULT_ACCESS_CARD,
    reload_nginx: bool = True,
    run_cmd=None,
) -> dict:
    """Enable Stealth Panel Gate, ensure Nginx wiring, reload Nginx, and refresh access card."""
    safe_data = _ensure_private_dir(data_dir)
    state_file = safe_data / 'panel-gate.json'
    existing = read_state(state_file)
    if existing is None:
        dom, ppath = _discover_panel_identity(safe_data)
        k, v, cname, cval = generate_secret_quad()
        now = recovery_journal.utc_now_iso()
        next_state = {
            'schemaVersion': 1,
            'enabled': True,
            'domain': dom,
            'panelPath': ppath,
            'knockPath': DEFAULT_KNOCK_PATH,
            'paramName': k,
            'paramValue': v,
            'cookieName': cname,
            'cookieValue': cval,
            'cookieTtlDays': validate_ttl_days(DEFAULT_TTL_DAYS if ttl_days is None else ttl_days),
            'createdAtUtc': now,
            'rotatedAtUtc': now,
        }
    else:
        next_state = dict(existing)
        next_state['enabled'] = True
        if ttl_days is not None:
            next_state['cookieTtlDays'] = validate_ttl_days(ttl_days)

    runner = run_cmd or _default_run_cmd
    nginx_wired = _apply_snippets_and_nginx_tx(
        next_state,
        etc_dir=etc_dir,
        nginx_conf=nginx_conf,
        web_state_path=safe_data / 'preview-web.json',
        reload_nginx=reload_nginx,
        run_cmd=runner,
    )
    saved = save_state(next_state, state_file)
    card_updated = _refresh_access_card_if_present(safe_data, access_card)
    return {
        'status': 'ENABLED',
        'enabled': True,
        'knockUrl': build_knock_url(saved['domain'], saved['paramName'], saved['paramValue'], knock_path=saved['knockPath']),
        'cleanPanelUrl': build_clean_panel_url(saved['domain'], saved['panelPath']),
        'cookieTtlDays': saved['cookieTtlDays'],
        'nginxWired': nginx_wired,
        'accessCardUpdated': card_updated,
    }


def disable_gate(
    *,
    data_dir: Path = DEFAULT_DATA_DIR,
    etc_dir: Path = DEFAULT_ETC_DIR,
    nginx_conf: Path = DEFAULT_NGINX_CONF,
    access_card: Path | None = DEFAULT_ACCESS_CARD,
    reload_nginx: bool = True,
    run_cmd=None,
) -> dict:
    """Disable Stealth Panel Gate using valid pass-through Nginx snippets without breaking nginx -t."""
    safe_data = _ensure_private_dir(data_dir)
    state_file = safe_data / 'panel-gate.json'
    existing = read_state(state_file)
    if existing is None:
        dom, ppath = _discover_panel_identity(safe_data)
        k, v, cname, cval = generate_secret_quad()
        now = recovery_journal.utc_now_iso()
        next_state = {
            'schemaVersion': 1,
            'enabled': False,
            'domain': dom,
            'panelPath': ppath,
            'knockPath': DEFAULT_KNOCK_PATH,
            'paramName': k,
            'paramValue': v,
            'cookieName': cname,
            'cookieValue': cval,
            'cookieTtlDays': DEFAULT_TTL_DAYS,
            'createdAtUtc': now,
            'rotatedAtUtc': now,
        }
    else:
        next_state = dict(existing)
        next_state['enabled'] = False

    runner = run_cmd or _default_run_cmd
    _apply_snippets_and_nginx_tx(
        next_state,
        etc_dir=etc_dir,
        nginx_conf=nginx_conf,
        web_state_path=safe_data / 'preview-web.json',
        reload_nginx=reload_nginx,
        run_cmd=runner,
    )
    saved = save_state(next_state, state_file)
    card_updated = _refresh_access_card_if_present(safe_data, access_card)
    return {
        'status': 'DISABLED',
        'enabled': False,
        'cleanPanelUrl': build_clean_panel_url(saved['domain'], saved['panelPath']),
        'accessCardUpdated': card_updated,
    }


def rotate_gate(
    *,
    ttl_days: int | None = None,
    data_dir: Path = DEFAULT_DATA_DIR,
    etc_dir: Path = DEFAULT_ETC_DIR,
    nginx_conf: Path = DEFAULT_NGINX_CONF,
    access_card: Path | None = DEFAULT_ACCESS_CARD,
    reload_nginx: bool = True,
    run_cmd=None,
) -> dict:
    """Rotate all 4 secrets atomically, invalidating all prior browser cookies via nginx reload."""
    safe_data = _ensure_private_dir(data_dir)
    state_file = safe_data / 'panel-gate.json'
    existing = read_state(state_file)
    avoid: set[str] = set()
    now = recovery_journal.utc_now_iso()
    if existing is not None:
        avoid = {
            existing['paramName'],
            existing['paramValue'],
            existing['cookieName'],
            existing['cookieValue'],
        }
        dom = existing['domain']
        ppath = existing['panelPath']
        created_at = existing['createdAtUtc']
        eff_ttl = validate_ttl_days(existing['cookieTtlDays'] if ttl_days is None else ttl_days)
    else:
        dom, ppath = _discover_panel_identity(safe_data)
        created_at = now
        eff_ttl = validate_ttl_days(DEFAULT_TTL_DAYS if ttl_days is None else ttl_days)

    k, v, cname, cval = generate_secret_quad(avoid=avoid)
    next_state = {
        'schemaVersion': 1,
        'enabled': True,
        'domain': dom,
        'panelPath': ppath,
        'knockPath': DEFAULT_KNOCK_PATH,
        'paramName': k,
        'paramValue': v,
        'cookieName': cname,
        'cookieValue': cval,
        'cookieTtlDays': eff_ttl,
        'createdAtUtc': created_at,
        'rotatedAtUtc': now,
    }
    runner = run_cmd or _default_run_cmd
    nginx_wired = _apply_snippets_and_nginx_tx(
        next_state,
        etc_dir=etc_dir,
        nginx_conf=nginx_conf,
        web_state_path=safe_data / 'preview-web.json',
        reload_nginx=reload_nginx,
        run_cmd=runner,
    )
    saved = save_state(next_state, state_file)
    card_updated = _refresh_access_card_if_present(safe_data, access_card)
    return {
        'status': 'ROTATED',
        'enabled': True,
        'knockUrl': build_knock_url(saved['domain'], saved['paramName'], saved['paramValue'], knock_path=saved['knockPath']),
        'cleanPanelUrl': build_clean_panel_url(saved['domain'], saved['panelPath']),
        'cookieTtlDays': saved['cookieTtlDays'],
        'rotatedAtUtc': saved['rotatedAtUtc'],
        'nginxWired': nginx_wired,
        'accessCardUpdated': card_updated,
    }
