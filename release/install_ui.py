#!/usr/bin/env python3
"""Colorful TUI summary card renderer, access-card saver, and '3xui-work-sun info' backend (ADR-025)."""
from __future__ import annotations

import argparse
from contextlib import closing
import json
import os
from pathlib import Path
import re
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import unicodedata


DEFAULT_OPT_DIR = Path('/opt/3xui-work-sun')
DEFAULT_DATA_DIR = Path('/var/lib/3xui-work-sun')
DEFAULT_CASCADE_STATE = Path('/etc/3xui-work-sun/cascade-exit.json')
DEFAULT_ACCESS_CARD = Path('/root/3xui-work-sun-access.txt')
DEFAULT_PANEL_SERVICE = '3xui-work-sun.service'

_ANSI_RE = re.compile(r'\x1b\[[0-9;]*[A-Za-z]')

# ANSI palette (stripped automatically for file export or non-TTY / NO_COLOR).
_RESET = '\x1b[0m'
_BOLD = '\x1b[1m'
_DIM = '\x1b[2m'
_CYAN = '\x1b[36m'
_GREEN = '\x1b[32m'
_YELLOW = '\x1b[33m'
_RED = '\x1b[31m'
_MAGENTA = '\x1b[35m'
_WHITE = '\x1b[97m'


def strip_ansi(text: str) -> str:
    """Remove all ANSI CSI escape sequences from text."""
    return _ANSI_RE.sub('', text or '')


def display_width(text: str) -> int:
    """Compute monospace terminal display width accounting for ANSI codes and wide/combining Unicode chars."""
    clean = strip_ansi(text)
    width = 0
    for ch in clean:
        if ch in ('\ufe0e', '\ufe0f', '\u200d'):
            continue
        cat = unicodedata.category(ch)
        if cat in ('Mn', 'Me', 'Cf'):
            continue
        eaw = unicodedata.east_asian_width(ch)
        width += 2 if eaw in ('W', 'F') else 1
    return width


def pad_display(text: str, target_width: int) -> str:
    """Right-pad text with ASCII spaces to reach target display width."""
    cur = display_width(text)
    if cur >= target_width:
        return text
    return text + (' ' * (target_width - cur))


def truncate_display(text: str, max_width: int) -> str:
    """Truncate plain text to max_width terminal columns with an ellipsis if needed."""
    clean = strip_ansi(text)
    if display_width(clean) <= max_width:
        return clean
    if max_width <= 1:
        return clean[:max_width]
    out: list[str] = []
    cur = 0
    for ch in clean:
        ch_w = display_width(ch)
        if cur + ch_w > max_width - 1:
            break
        out.append(ch)
        cur += ch_w
    return ''.join(out) + '…'


def _c(text: str, code: str, *, use_color: bool) -> str:
    return f'{code}{text}{_RESET}' if use_color else text


def _read_json_safe(path: Path) -> dict:
    if not path.is_file() or path.is_symlink():
        return {}
    try:
        data = json.loads(path.read_text(encoding='utf-8'))
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def _parse_generated_credentials(journal_text: str) -> tuple[str | None, str | None]:
    matches = re.findall(r'Username:\s*(\S+)\s+Password:\s*(\S+)', journal_text or '')
    if not matches:
        return None, None
    return matches[-1]


def _extract_primary_client(settings_raw: str) -> tuple[str, str]:
    if not settings_raw:
        return '-', ''
    try:
        parsed = json.loads(settings_raw)
    except (TypeError, ValueError):
        return '-', ''
    if not isinstance(parsed, dict):
        return '-', ''
    clients = parsed.get('clients')
    if not isinstance(clients, list) or not clients:
        return '-', ''
    first = clients[0] if isinstance(clients[0], dict) else {}
    email = str(first.get('email') or first.get('username') or first.get('id') or '-').strip() or '-'
    sub_id = str(first.get('subId') or '').strip()
    return email, sub_id


def _describe_contour(tag: str, protocol: str, listen: str, port: int) -> str:
    t_up = str(tag or '').upper()
    p_low = str(protocol or '').lower()
    listen_s = str(listen or '').strip()
    is_v6 = ':' in listen_s and listen_s not in ('', '0.0.0.0', '127.0.0.1')
    if t_up == 'VLESS-TLS-XHTTP-H2':
        return f'TCP 443 -> :{port}'
    if t_up == 'TT-MUX443-H2':
        return f'TCP 443 -> :{port}'
    if t_up.startswith('CASCADE-') and t_up.endswith('-VLESS-XHTTP-TLS'):
        return f'TCP 443 -> :{port}'
    if t_up == 'HYSTERIA2':
        return f'UDP 443 -> :{port}'
    if p_low in ('wireguard', 'amneziawg'):
        return f'UDP :{port}'
    if p_low == 'openvpn':
        proto_dir = 'TCP6' if 'TCP' in t_up else ('UDP6' if is_v6 or 'IPV6' in t_up else 'UDP')
        return f'{proto_dir} :{port}'
    if p_low == 'trusttunnel':
        proto_dir = 'TCP+UDP6' if is_v6 or 'IPV6' in t_up else 'TCP+UDP'
        return f'{proto_dir} :{port}'
    if listen_s == '127.0.0.1':
        return f'TCP 443 / :{port}'
    if is_v6 or 'IPV6' in t_up:
        return f'TCP6 :{port}'
    return f'TCP :{port}'


def collect_full_summary(
    *,
    data_dir: Path = DEFAULT_DATA_DIR,
    opt_dir: Path = DEFAULT_OPT_DIR,
    cascade_state_file: Path = DEFAULT_CASCADE_STATE,
    panel_service: str = DEFAULT_PANEL_SERVICE,
    since_epoch: int | None = None,
    journal_fn=None,
    starter_files: tuple[tuple[str, Path], ...] | None = None,
) -> dict:
    """Collect complete installed project state (credentials, domains, subs, all inbounds & clients)."""
    ddir = Path(data_dir)
    odir = Path(opt_dir)
    panel_state = _read_json_safe(ddir / 'preview-panel.json')
    panel_gate_state = _read_json_safe(ddir / 'panel-gate.json')
    installed_rec = _read_json_safe(ddir / 'installed-release.json')
    core_state = _read_json_safe(ddir / 'xray-core-state.json')
    dualstack_state = _read_json_safe(ddir / 'dualstack-state.json')
    reverse_state = _read_json_safe(ddir / 'reverse-tunnel.json')
    manifest = _read_json_safe(odir / 'release-manifest.json')
    cascade_state = _read_json_safe(Path(cascade_state_file))

    settings: dict[str, str] = {}
    db_username: str | None = None
    inbounds_list: list[dict] = []
    db_path = ddir / 'x-ui.db'

    if db_path.is_file() and not db_path.is_symlink():
        with closing(sqlite3.connect(db_path.resolve().as_uri() + '?mode=ro', uri=True)) as conn:
            try:
                settings = {str(k): str(v) for k, v in conn.execute('SELECT key, value FROM settings').fetchall()}
            except sqlite3.Error:
                settings = {}
            try:
                u_row = conn.execute('SELECT username FROM users ORDER BY id ASC LIMIT 1').fetchone()
                if u_row and u_row[0]:
                    db_username = str(u_row[0])
            except sqlite3.Error:
                db_username = None
            try:
                cols = {r[1] for r in conn.execute('PRAGMA table_info(inbounds)').fetchall()}
                order_col = 'sub_sort_index ASC, id ASC' if 'sub_sort_index' in cols else 'id ASC'
                sel_cols = 'id, tag, remark, protocol, listen, port, enable, settings'
                rows = conn.execute(f'SELECT {sel_cols} FROM inbounds ORDER BY {order_col}').fetchall()
                for ib_id, tag, remark, proto, listen, port, enable, raw_settings in rows:
                    client_email, client_sub_id = _extract_primary_client(raw_settings or '')
                    inbounds_list.append({
                        'id': int(ib_id),
                        'tag': str(tag or ''),
                        'remark': str(remark or tag or proto or ''),
                        'protocol': str(proto or ''),
                        'listen': str(listen or ''),
                        'port': int(port or 0),
                        'contour': _describe_contour(tag, proto, listen, int(port or 0)),
                        'client': client_email,
                        'sub_id': client_sub_id,
                        'enable': bool(enable),
                    })
            except sqlite3.Error:
                inbounds_list = []

    if journal_fn is not None:
        journal_text = journal_fn()
    elif shutil.which('journalctl'):
        cmd = ['journalctl', '-u', panel_service, '--no-pager', '-o', 'cat']
        if since_epoch is not None:
            cmd.extend(['--since', f'@{max(0, int(since_epoch) - 2)}'])
        else:
            cmd.extend(['-n', '200'])
        try:
            journal_text = subprocess.check_output(cmd, text=True, stderr=subprocess.DEVNULL, timeout=10)
        except (OSError, subprocess.SubprocessError):
            journal_text = ''
    else:
        journal_text = ''

    username, password = _parse_generated_credentials(journal_text)
    if not username:
        username = db_username

    layout = panel_state.get('layout') if isinstance(panel_state.get('layout'), dict) else {}
    domain = str(panel_state.get('domain') or settings.get('webDomain') or '').strip()
    panel_path = str(layout.get('panel_path') or settings.get('webBasePath') or '/').strip()
    sub_domain = str(layout.get('subscription_domain') or settings.get('subDomain') or '').strip()
    web_port = str(settings.get('webPort') or layout.get('web_port') or '2053').strip()

    panel_url = f'https://{domain}{panel_path}' if domain else ''
    web_url = f'https://{domain}/' if domain else ''

    pg_initialized = bool(panel_gate_state)
    pg_enabled = bool(panel_gate_state.get('enabled')) if pg_initialized else False
    pg_ttl_days = int(panel_gate_state.get('cookieTtlDays') or 30)
    pg_knock_path = str(panel_gate_state.get('knockPath') or '/auth/login').strip()
    pg_param_name = str(panel_gate_state.get('paramName') or '').strip()
    pg_param_val = str(panel_gate_state.get('paramValue') or '').strip()
    pg_domain = str(panel_gate_state.get('domain') or domain).strip()
    pg_knock_url = (
        f'https://{pg_domain}{pg_knock_path}?{pg_param_name}={pg_param_val}'
        if (pg_enabled and pg_domain and pg_param_name and pg_param_val)
        else ''
    )

    sub_urls: dict[str, str] = {}
    for key, uri_key, path_key, default_path in (
        ('Sub', 'subURI', 'subPath', '/sub/'),
        ('JSON', 'subJsonURI', 'subJsonPath', '/json/'),
        ('Clash', 'subClashURI', 'subClashPath', '/clash/'),
        ('Mihomo', 'subClashURI', 'subClashPath', '/mihomo/'),
    ):
        configured = settings.get(uri_key, '').strip()
        if configured and key != 'Mihomo':
            sub_urls[key] = configured
        elif sub_domain:
            rel_p = (settings.get(path_key) or default_path) if key != 'Mihomo' else '/mihomo/'
            sub_urls[key] = f'https://{sub_domain}{rel_p}'

    release_tag = (
        str((manifest.get('git') or {}).get('releaseTag') or '').strip()
        or str(installed_rec.get('releaseTag') or '').strip()
        or 'v1.14.0'
    )
    panel_version = str(installed_rec.get('version') or manifest.get('version') or '3.12.0-work-sun')
    active_placeholder = str(installed_rec.get('activePlaceholder') or 'xonix')
    xray_profile = str(core_state.get('activeProfile') or core_state.get('profile') or 'jolymmiles-h2flow')
    ipv6_enabled = bool(dualstack_state.get('ipv6_enabled') or dualstack_state.get('enabled'))
    ipv6_addr = str(dualstack_state.get('public_ipv6') or '').strip()

    exits = cascade_state.get('exits')
    if isinstance(exits, list):
        active_ex_cnt = sum(1 for e in exits if isinstance(e, dict) and e.get('enabled', True))
        cascade_summary = f'Активен ({active_ex_cnt} вых.)' if active_ex_cnt else 'Standalone (прямой)'
    elif isinstance(exits, dict) and exits:
        cascade_summary = f'Активен ({len(exits)} вых.)'
    else:
        cascade_summary = 'Standalone (прямой)'

    rev_tunnels = reverse_state.get('tunnels') if isinstance(reverse_state.get('tunnels'), list) else []
    active_rev = sum(1 for t in rev_tunnels if isinstance(t, dict) and t.get('enabled', True))
    reverse_summary = f'Активен ({active_rev} тун.)' if active_rev else 'Нет активных туннелей'

    default_files = (
        ('OpenVPN (.ovpn)', Path('/root/starter-openvpn.ovpn')),
        ('TrustTunnel (.toml)', Path('/root/starter-trusttunnel.toml')),
        ('h2Flow Bundle (.json)', Path('/root/h2flow-client-bundle.json')),
    )
    saved_files: list[dict[str, str]] = []
    for label, fpath in (starter_files if starter_files is not None else default_files):
        if Path(fpath).is_file():
            saved_files.append({'label': label, 'path': str(fpath)})

    return {
        'release_tag': release_tag,
        'panel_version': panel_version,
        'panel_url': panel_url,
        'panel_path': panel_path,
        'panel_gate': {
            'initialized': pg_initialized,
            'enabled': pg_enabled,
            'knock_url': pg_knock_url,
            'knock_path': pg_knock_path,
            'ttl_days': pg_ttl_days,
        },
        'web_port': web_port,
        'username': username or '',
        'password': password or '',
        'api_token': str(panel_state.get('api_token') or ''),
        'domain': domain,
        'sub_domain': sub_domain,
        'web_url': web_url,
        'active_placeholder': active_placeholder,
        'xray_profile': xray_profile,
        'ipv6_enabled': ipv6_enabled,
        'ipv6_address': ipv6_addr,
        'cascade_summary': cascade_summary,
        'reverse_summary': reverse_summary,
        'panel_service': panel_service,
        'opt_dir': str(odir),
        'data_dir': str(ddir),
        'subscription_urls': sub_urls,
        'saved_files': saved_files,
        'inbounds': inbounds_list,
    }


def _box_line(content: str, inner_width: int, *, use_color: bool) -> str:
    border = _c('│', _CYAN, use_color=use_color)
    padded = pad_display(content, inner_width)
    return f'{border} {padded} {border}'


def _box_rule(left: str, fill: str, right: str, inner_width: int, *, use_color: bool) -> str:
    return _c(f'{left}{fill * (inner_width + 2)}{right}', _CYAN, use_color=use_color)


def _kv_row(label: str, value: str, *, key_w: int, inner_width: int, use_color: bool, val_color: str = _WHITE) -> str:
    k_str = _c(pad_display(label, key_w), _DIM, use_color=use_color)
    sep = _c(':', _CYAN, use_color=use_color)
    max_val = max(12, inner_width - key_w - 3)
    v_clean = truncate_display(value, max_val)
    v_str = _c(v_clean, val_color, use_color=use_color)
    return _box_line(f'{k_str} {sep} {v_str}', inner_width, use_color=use_color)


def render_summary_card(
    summary: dict,
    *,
    use_color: bool = True,
    mode: str = 'install',
    access_card_path: Path | None = DEFAULT_ACCESS_CARD,
) -> str:
    """Render a complete, aligned Unicode summary table ready to copy and save."""
    inner_w = 88
    key_w = 22

    if mode == 'upgrade':
        title_txt = f"3XUI-WORK-SUN {summary.get('release_tag', 'v1.12.0')} — ОБНОВЛЕНИЕ ЗАВЕРШЕНО"
    elif mode == 'info':
        title_txt = f"3XUI-WORK-SUN {summary.get('release_tag', 'v1.12.0')} — СВОДКА СЕРВЕРА"
    else:
        title_txt = f"3XUI-WORK-SUN {summary.get('release_tag', 'v1.12.0')} — УСТАНОВКА УСПЕШНО ЗАВЕРШЕНА"

    lines: list[str] = ['']
    lines.append(_box_rule('╭', '─', '╮', inner_w, use_color=use_color))
    pad_left = max(0, (inner_w - display_width(title_txt)) // 2)
    header_line = (' ' * pad_left) + _c(title_txt, _BOLD + _GREEN, use_color=use_color)
    lines.append(_box_line(header_line, inner_w, use_color=use_color))
    lines.append(_box_rule('├', '─', '┤', inner_w, use_color=use_color))

    # Section 1: Panel access
    lines.append(_box_line(_c('1. ВХОД В ПАНЕЛЬ УПРАВЛЕНИЯ (3x-ui)', _BOLD + _CYAN, use_color=use_color), inner_w, use_color=use_color))
    pg_info = summary.get('panel_gate') if isinstance(summary.get('panel_gate'), dict) else {}
    pg_enabled = bool(pg_info.get('enabled'))
    pg_knock_url = str(pg_info.get('knock_url') or '').strip()
    pg_ttl_days = int(pg_info.get('ttl_days') or 30)
    if pg_enabled:
        lines.append(_kv_row(
            'Stealth Panel Gate',
            f'ВКЛЮЧЁН (404 без cookie, TTL {pg_ttl_days} дн.)',
            key_w=key_w, inner_width=inner_w, use_color=use_color, val_color=_BOLD + _GREEN,
        ))
    else:
        lines.append(_kv_row(
            'Stealth Panel Gate',
            'ВЫКЛЮЧЕН (доступ по прямому URL панели)',
            key_w=key_w, inner_width=inner_w, use_color=use_color, val_color=_YELLOW,
        ))
        lines.append(_kv_row(
            'Включить защиту',
            'sudo 3xui-work-sun security panel-gate enable',
            key_w=key_w, inner_width=inner_w, use_color=use_color, val_color=_BOLD + _CYAN,
        ))
    lines.append(_kv_row(
        'URL панели',
        summary.get('panel_url') or 'см. /var/lib/3xui-work-sun/preview-panel.json',
        key_w=key_w, inner_width=inner_w, use_color=use_color, val_color=_BOLD + _GREEN,
    ))
    lines.append(_kv_row(
        'Логин',
        summary.get('username') or 'см. journalctl -u 3xui-work-sun.service',
        key_w=key_w, inner_width=inner_w, use_color=use_color, val_color=_BOLD + _YELLOW,
    ))
    pwd_val = summary.get('password') or '<используется текущий пароль администратора>'
    lines.append(_kv_row(
        'Пароль',
        pwd_val,
        key_w=key_w, inner_width=inner_w, use_color=use_color,
        val_color=(_BOLD + _YELLOW) if summary.get('password') else _DIM,
    ))
    if summary.get('api_token'):
        lines.append(_kv_row(
            'API Token',
            summary['api_token'],
            key_w=key_w, inner_width=inner_w, use_color=use_color, val_color=_WHITE,
        ))
    lines.append(_kv_row(
        'Loopback / Служба',
        f"127.0.0.1:{summary.get('web_port', '2053')}  |  {summary.get('panel_service', DEFAULT_PANEL_SERVICE)}",
        key_w=key_w, inner_width=inner_w, use_color=use_color,
    ))
    lines.append(_kv_row(
        'Каталоги стека',
        f"{summary.get('opt_dir', '/opt/3xui-work-sun')}  |  {summary.get('data_dir', '/var/lib/3xui-work-sun')}",
        key_w=key_w, inner_width=inner_w, use_color=use_color,
    ))

    # Section 2: Domains & System
    lines.append(_box_rule('├', '─', '┤', inner_w, use_color=use_color))
    lines.append(_box_line(_c('2. ДОМЕНЫ, МАСКИРОВКА И СИСТЕМА', _BOLD + _CYAN, use_color=use_color), inner_w, use_color=use_color))
    lines.append(_kv_row(
        'Сайт-прикрытие',
        f"{summary.get('web_url') or '-'}  (заглушка: {summary.get('active_placeholder', 'xonix')})",
        key_w=key_w, inner_width=inner_w, use_color=use_color,
    ))
    lines.append(_kv_row(
        'Домен подписок',
        summary.get('sub_domain') or '-',
        key_w=key_w, inner_width=inner_w, use_color=use_color,
    ))
    net_mode = f"Dual-Stack IPv4 + IPv6 ({summary['ipv6_address']})" if summary.get('ipv6_enabled') else 'IPv4-only'
    lines.append(_kv_row(
        'Версия / Ядро Xray',
        f"{summary.get('panel_version', '3.12.0-work-sun')}  |  {summary.get('xray_profile', 'jolymmiles-h2flow')}",
        key_w=key_w, inner_width=inner_w, use_color=use_color,
    ))
    lines.append(_kv_row(
        'Сеть / Каскад',
        f"{net_mode}  |  {summary.get('cascade_summary', 'Standalone')}",
        key_w=key_w, inner_width=inner_w, use_color=use_color,
    ))
    if summary.get('reverse_summary') and summary.get('reverse_summary') != 'Нет активных туннелей':
        lines.append(_kv_row(
            'Reverse Tunnel',
            str(summary['reverse_summary']),
            key_w=key_w, inner_width=inner_w, use_color=use_color, val_color=_BOLD + _GREEN,
        ))

    # Section 3: Subscriptions & Saved files
    sub_urls = summary.get('subscription_urls') or {}
    saved_files = summary.get('saved_files') or []
    if sub_urls or saved_files:
        lines.append(_box_rule('├', '─', '┤', inner_w, use_color=use_color))
        lines.append(_box_line(_c('3. БАЗОВЫЕ МАРШРУТЫ ПОДПИСОК И СТАРТОВЫЕ ПРОФИЛИ', _BOLD + _CYAN, use_color=use_color), inner_w, use_color=use_color))
        for label, url in sub_urls.items():
            lines.append(_kv_row(f'Подписка ({label})', url, key_w=key_w, inner_width=inner_w, use_color=use_color))
        for item in saved_files:
            lines.append(_kv_row(item['label'], item['path'], key_w=key_w, inner_width=inner_w, use_color=use_color))

    # Section 4: Full inbounds & clients table
    inbounds = summary.get('inbounds') or []
    lines.append(_box_rule('├', '─', '┤', inner_w, use_color=use_color))
    lines.append(_box_line(
        _c(f'4. УСТАНОВЛЕННЫЕ ПРОТОКОЛЫ И КЛИЕНТЫ ({len(inbounds)})', _BOLD + _CYAN, use_color=use_color),
        inner_w, use_color=use_color,
    ))
    if inbounds:
        c_num, c_tag, c_port, c_cli, c_st = 3, 27, 17, 30, 5
        hdr = (
            f"{pad_display('#', c_num)} "
            f"{pad_display('Инбаунд / Тег', c_tag)} "
            f"{pad_display('Контур / Порт', c_port)} "
            f"{pad_display('Стартовый клиент', c_cli)} "
            f"{pad_display('Стат.', c_st)}"
        )
        lines.append(_box_line(_c(hdr, _BOLD + _WHITE, use_color=use_color), inner_w, use_color=use_color))
        lines.append(_box_line(_c('─' * inner_w, _DIM, use_color=use_color), inner_w, use_color=use_color))
        for idx, ib in enumerate(inbounds, 1):
            st_raw = 'ВКЛ' if ib.get('enable', True) else 'ВЫКЛ'
            st_col = _GREEN if ib.get('enable', True) else _RED
            row_txt = (
                f"{pad_display(str(idx), c_num)} "
                f"{pad_display(truncate_display(ib.get('tag') or ib.get('remark') or '-', c_tag), c_tag)} "
                f"{pad_display(truncate_display(ib.get('contour') or '-', c_port), c_port)} "
                f"{pad_display(truncate_display(ib.get('client') or '-', c_cli), c_cli)} "
                f"{_c(pad_display(st_raw, c_st), st_col, use_color=use_color)}"
            )
            lines.append(_box_line(row_txt, inner_w, use_color=use_color))
    else:
        lines.append(_box_line(_c('Инбаунды не обнаружены (проверьте состояние БД панели).', _YELLOW, use_color=use_color), inner_w, use_color=use_color))

    # Section 5: Quick commands & save note
    lines.append(_box_rule('├', '─', '┤', inner_w, use_color=use_color))
    lines.append(_box_line(_c('5. СОХРАНЕНИЕ И УПРАВЛЕНИЕ', _BOLD + _CYAN, use_color=use_color), inner_w, use_color=use_color))
    if access_card_path is not None:
        lines.append(_kv_row(
            'Карточка доступа',
            f'{access_card_path} (chmod 0600, только root)',
            key_w=key_w, inner_width=inner_w, use_color=use_color, val_color=_GREEN,
        ))
    lines.append(_kv_row('Показать эту сводку', 'sudo 3xui-work-sun info', key_w=key_w, inner_width=inner_w, use_color=use_color))
    lines.append(_kv_row('Stealth Panel Gate', 'sudo 3xui-work-sun security panel-gate {status|show|rotate}', key_w=key_w, inner_width=inner_w, use_color=use_color))
    lines.append(_kv_row('Сменить заглушку', 'sudo 3xui-work-sun web set <site-id> --reload-nginx', key_w=key_w, inner_width=inner_w, use_color=use_color))
    lines.append(_kv_row('Каскад / Откат', 'sudo 3xui-work-sun cascade status  |  sudo 3xui-work-sun rollback --list', key_w=key_w, inner_width=inner_w, use_color=use_color))
    lines.append(_box_line(
        _c('ВАЖНО: сохраните URL, логин и пароль панели, затем смените стартовый пароль после входа.', _BOLD + _YELLOW, use_color=use_color),
        inner_w, use_color=use_color,
    ))
    lines.append(_box_rule('╰', '─', '╯', inner_w, use_color=use_color))
    # Full-width untruncated copy-safe URLs (never clipped with '…' even on long domains).
    if pg_enabled and pg_knock_url:
        lines.append(_c('Секретная ссылка входа (Stealth Panel Gate, без обрезки):', _BOLD + _GREEN, use_color=use_color))
        lines.append(f'  {pg_knock_url}')
    elif not pg_enabled:
        lines.append(_c('Подсказка Stealth Panel Gate: для скрытия панели (404 без cookie) выполните:', _YELLOW, use_color=use_color))
        lines.append('  sudo 3xui-work-sun security panel-gate enable')
    raw_panel_url = str(summary.get('panel_url') or '').strip()
    if raw_panel_url and display_width(raw_panel_url) > max(12, inner_w - key_w - 3):
        lines.append(_c('Полный URL панели (без обрезки):', _DIM, use_color=use_color))
        lines.append(f'  {raw_panel_url}')
    lines.append('')
    return '\n'.join(lines)


def save_access_card(
    summary: dict,
    dest_path: Path = DEFAULT_ACCESS_CARD,
    *,
    mode: str = 'install',
) -> Path:
    """Atomically write plain-text (ANSI-free) access card with mode 0600."""
    target = Path(dest_path)
    target.parent.mkdir(parents=True, exist_ok=True)
    plain = strip_ansi(
        render_summary_card(summary, use_color=False, mode=mode, access_card_path=target)
    ).lstrip('\n')
    fd, tmp_name = tempfile.mkstemp(prefix=f'.{target.name}.tmp-', dir=str(target.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, 'wb') as handle:
            if os.name == 'posix':
                os.fchmod(handle.fileno(), 0o600)
            handle.write(plain.encode('utf-8'))
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_path, target)
        if os.name == 'posix':
            os.chmod(target, 0o600)
    finally:
        tmp_path.unlink(missing_ok=True)
    return target


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--data-dir', type=Path, default=DEFAULT_DATA_DIR)
    parser.add_argument('--opt-dir', type=Path, default=DEFAULT_OPT_DIR)
    parser.add_argument('--cascade-state', type=Path, default=DEFAULT_CASCADE_STATE)
    parser.add_argument('--service', default=DEFAULT_PANEL_SERVICE)
    parser.add_argument('--mode', choices=('install', 'upgrade', 'info'), default='info')
    parser.add_argument('--since-epoch', type=int, default=None)
    parser.add_argument('--save-card', type=Path, default=None)
    parser.add_argument('--no-color', action='store_true')
    parser.add_argument('--json', action='store_true')
    args = parser.parse_args(argv)

    summary = collect_full_summary(
        data_dir=args.data_dir,
        opt_dir=args.opt_dir,
        cascade_state_file=args.cascade_state,
        panel_service=args.service,
        since_epoch=args.since_epoch,
    )
    saved_path: Path | None = None
    if args.save_card is not None:
        saved_path = save_access_card(summary, args.save_card, mode=args.mode)
        summary['access_card'] = str(saved_path)

    if args.json:
        print(json.dumps(summary, indent=2, ensure_ascii=False))
        return 0

    use_color = (not args.no_color) and (not os.environ.get('NO_COLOR')) and sys.stdout.isatty()
    card = render_summary_card(
        summary,
        use_color=use_color,
        mode=args.mode,
        access_card_path=saved_path or (DEFAULT_ACCESS_CARD if DEFAULT_ACCESS_CARD.is_file() else None),
    )
    print(card)
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
