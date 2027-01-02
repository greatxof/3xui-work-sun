#!/usr/bin/env python3
"""Unified persistent firewall coordinator (nftables + ufw + sysctl.d) and orphan tunnel reaper."""
from __future__ import annotations

import argparse
from contextlib import closing
import json
from pathlib import Path
import re
import shutil
import sqlite3
import subprocess
import sys

try:
    import net_dualstack as dualstack
except ImportError:  # pragma: no cover
    from release import net_dualstack as dualstack


DEFAULT_DB_PATH = Path('/var/lib/3xui-work-sun/x-ui.db')
DEFAULT_WEB_STATE = Path('/var/lib/3xui-work-sun/preview-web.json')
DEFAULT_CASCADE_STATE = Path('/etc/3xui-work-sun/cascade-exit.json')
DEFAULT_REVERSE_STATE = Path('/var/lib/3xui-work-sun/reverse-tunnel.json')
DEFAULT_OVPN_DIR = Path('/etc/x-ui/openvpn')
DEFAULT_TT_DIR = Path('/etc/x-ui/trusttunnel')
LEGACY_HY2_UNIT = Path('/etc/systemd/system/3xui-work-sun-hy2-udp443.service')
LEGACY_HY2_NFT = Path('/etc/3xui-work-sun/hy2-udp443.nft')
FIREWALL_UNIT_NAME = '3xui-work-sun-firewall.service'
FIREWALL_UNIT_SRC = Path('/opt/3xui-work-sun/configs/systemd/3xui-work-sun-firewall.service')
FIREWALL_UNIT_DST = Path('/etc/systemd/system/3xui-work-sun-firewall.service')

_TAG_COMMENT_RE = re.compile(r'"((?:tt|ovpn)-(\d+))"')
_NFT_CHAIN_RE = re.compile(r'^chain\s+([A-Za-z0-9_.-]+)\s*\{')
_NFT_HANDLE_RE = re.compile(r'#\s*handle\s+(\d+)\s*$')
_IPT_COMMENT_RE = re.compile(r'--comment\s+"?((?:tt|ovpn)-(\d+))"?')
_OVPN_FILE_ID_RE = re.compile(r'-(\d+)\.(?:conf|key|crt|pem|txt|json|pid|status)$')
_TT_DIR_ID_RE = re.compile(r'^instance-(\d+)$')
_SYSTEMD_INST_RE = re.compile(r'^(x-ui-(?:trusttunnel|openvpn))@(\d+)\.service$')


def _default_run(argv: list[str], *, input_text: str | None = None, timeout: int = 20) -> subprocess.CompletedProcess:
    return subprocess.run(
        argv,
        input=input_text,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )


def collect_active_ports_from_host(
    *,
    db_path: Path = DEFAULT_DB_PATH,
    web_state_path: Path = DEFAULT_WEB_STATE,
    cascade_state_path: Path = DEFAULT_CASCADE_STATE,
    reverse_state_path: Path = DEFAULT_REVERSE_STATE,
) -> dict:
    """Inspect host SQLite DB and state files (read-only) to build firewall port profile."""
    hy2_port = 24443
    wg_port = 51820
    awg_port = 29177
    openvpn_port: int | None = 41194
    extra_tcp: set[int] = set()
    extra_udp: set[int] = set()
    ipv6_tcp: set[int] = set()
    ipv6_udp: set[int] = set()
    ipv6_enabled = False
    udp_443_hy2 = True
    expose_legacy_ports = False

    if web_state_path.is_file():
        try:
            wstate = json.loads(web_state_path.read_text(encoding='utf-8'))
            if wstate.get('ipv6_address') or wstate.get('address6') or wstate.get('ipv6_enabled'):
                ipv6_enabled = True
            if wstate.get('udp_443_hysteria2') is False:
                udp_443_hy2 = False
            if wstate.get('expose_legacy_ports') is True:
                expose_legacy_ports = True
        except (OSError, ValueError):
            pass

    if db_path.is_file():
        try:
            with closing(sqlite3.connect(f'file:{db_path}?mode=ro', uri=True)) as conn:
                rows = conn.execute(
                    'SELECT id, tag, protocol, listen, port, enable FROM inbounds'
                ).fetchall()
            for _, tag, proto, listen, port, enable in rows:
                if not enable or not isinstance(port, int) or not (1 <= port <= 65535):
                    continue
                tag_s = str(tag or '')
                proto_s = str(proto or '').lower()
                listen_s = str(listen or '').strip()
                is_loopback = listen_s in ('127.0.0.1', '::1', 'localhost')
                is_v6 = ':' in listen_s and listen_s != '::1'
                if is_v6:
                    ipv6_enabled = True
                if is_loopback:
                    continue
                if tag_s == 'HYSTERIA2-UDP-24443':
                    hy2_port = port
                elif tag_s == 'WIREGUARD-UDP-51820':
                    wg_port = port
                elif tag_s == 'AMNEZIAWG-31-UDP-29177':
                    awg_port = port
                elif tag_s.startswith('OPENVPN-') and not is_v6 and proto_s == 'openvpn':
                    openvpn_port = port
                    extra_udp.add(port)
                elif proto_s in ('hysteria2', 'wireguard', 'amneziawg', 'openvpn'):
                    if is_v6:
                        ipv6_udp.add(port)
                    else:
                        extra_udp.add(port)
                elif proto_s == 'trusttunnel':
                    if is_v6:
                        ipv6_tcp.add(port)
                        ipv6_udp.add(port)
                    else:
                        extra_tcp.add(port)
                        extra_udp.add(port)
                elif is_v6:
                    ipv6_tcp.add(port)
                elif tag_s.startswith('CASCADE-') and port not in (80, 443, 8443, 9443, 10443):
                    extra_tcp.add(port)
                elif tag_s.startswith('REVERSE-PUB-') and tag_s.endswith('-L4') and 30000 <= port <= 32767:
                    extra_tcp.add(port)
        except sqlite3.Error:
            pass

    if reverse_state_path.is_file() and not reverse_state_path.is_symlink():
        try:
            rstate = json.loads(reverse_state_path.read_text(encoding='utf-8'))
            for tun in rstate.get('tunnels') or ():
                if not isinstance(tun, dict) or not tun.get('enabled', True):
                    continue
                if tun.get('kind') == 'publish' and tun.get('publishMode') == 'l4':
                    lport = tun.get('listenPort')
                    net_mode = str(tun.get('network') or 'tcp').lower()
                    if isinstance(lport, int) and 30000 <= lport <= 32767:
                        if 'tcp' in net_mode:
                            extra_tcp.add(lport)
                        if 'udp' in net_mode:
                            extra_udp.add(lport)
                        if ipv6_enabled:
                            if 'tcp' in net_mode:
                                ipv6_tcp.add(lport)
                            if 'udp' in net_mode:
                                ipv6_udp.add(lport)
        except (OSError, ValueError):
            pass

    if cascade_state_path.is_file():
        try:
            cstate = json.loads(cascade_state_path.read_text(encoding='utf-8'))
            exits = cstate.get('exits') or {}
            if isinstance(exits, dict):
                for entry in exits.values():
                    if not isinstance(entry, dict):
                        continue
                    slot = entry.get('slot')
                    if isinstance(slot, int) and 0 <= slot <= 7:
                        extra_udp.add(24444 + slot)
                        extra_udp.add(29178 + slot)
        except (OSError, ValueError):
            pass

    return {
        'ipv6_enabled': ipv6_enabled,
        'udp_443_hysteria2': udp_443_hy2,
        'hy2_port': hy2_port,
        'wg_port': wg_port,
        'awg_port': awg_port,
        'openvpn_port': openvpn_port,
        'expose_legacy_ports': expose_legacy_ports,
        'ipv6_tcp_ports': tuple(sorted(ipv6_tcp)),
        'ipv6_udp_ports': tuple(sorted(ipv6_udp)),
        'extra_tcp_ports': tuple(sorted(extra_tcp)),
        'extra_udp_ports': tuple(sorted(extra_udp)),
    }


def _cleanup_legacy_hy2_duplicates(*, run_fn=_default_run, which_fn=shutil.which) -> dict:
    """Remove legacy separate xui_work_sun_hy2 table/unit and duplicate iptables PREROUTING redirects."""
    removed: list[str] = []
    nft_bin = which_fn('nft')
    if nft_bin:
        res = run_fn([nft_bin, 'delete', 'table', 'inet', 'xui_work_sun_hy2'])
        if res.returncode == 0:
            removed.append('nft:inet/xui_work_sun_hy2')
    if which_fn('systemctl') and LEGACY_HY2_UNIT.exists():
        run_fn(['systemctl', 'disable', '--now', LEGACY_HY2_UNIT.name])
        removed.append(f'systemd:{LEGACY_HY2_UNIT.name}')
    if LEGACY_HY2_UNIT.exists():
        LEGACY_HY2_UNIT.unlink(missing_ok=True)
    if LEGACY_HY2_NFT.exists():
        LEGACY_HY2_NFT.unlink(missing_ok=True)
        removed.append(str(LEGACY_HY2_NFT))

    # Remove legacy iptables/ip6tables PREROUTING redirects without ! -i lo (or when nftables is active).
    for tool_name in ('iptables', 'ip6tables'):
        tool = which_fn(tool_name)
        if not tool:
            continue
        out = run_fn([tool, '-t', 'nat', '-S', 'PREROUTING'])
        if out.returncode != 0:
            continue
        for line in (out.stdout or '').splitlines():
            if '--dport 443' in line and 'REDIRECT' in line and line.startswith('-A PREROUTING '):
                # If nft is present, purge all legacy iptables UDP 443 redirects; otherwise purge only ones without ! -i lo.
                if nft_bin or ('! -i lo' not in line):
                    parts = line.split()[2:]
                    run_fn([tool, '-t', 'nat', '-D', 'PREROUTING', *parts])
                    removed.append(f'{tool_name}:nat/PREROUTING')
    return {'removed': removed}


def _active_tunnel_ids(db_path: Path) -> tuple[set[int], set[int]] | None:
    """Return `(active_tt_ids, active_ovpn_ids)` from SQLite, or None if DB is unreadable."""
    if not db_path.is_file():
        return None
    try:
        with closing(sqlite3.connect(f'file:{db_path}?mode=ro', uri=True)) as conn:
            rows = conn.execute('SELECT id, protocol FROM inbounds').fetchall()
    except sqlite3.Error:
        return None
    tt_ids: set[int] = set()
    ovpn_ids: set[int] = set()
    for row_id, proto in rows:
        if not isinstance(row_id, int):
            continue
        p = str(proto or '').lower()
        if p == 'trusttunnel':
            tt_ids.add(row_id)
        elif p == 'openvpn':
            ovpn_ids.add(row_id)
    return tt_ids, ovpn_ids


def _delete_nft_orphan_rules(
    *,
    active_tt: set[int],
    active_ovpn: set[int],
    dry_run: bool,
    run_fn,
    which_fn,
) -> list[str]:
    removed: list[str] = []
    nft_bin = which_fn('nft')
    if not nft_bin:
        return removed
    for family, table in (
        ('inet', 'xui_trusttunnel'),
        ('inet', 'xui_openvpn'),
        ('ip', 'xui_openvpn_nat'),
        ('ip6', 'xui_openvpn_nat'),
    ):
        res = run_fn([nft_bin, '-a', 'list', 'table', family, table])
        if res.returncode != 0:
            continue
        current_chain = None
        for line in (res.stdout or '').splitlines():
            stripped = line.strip()
            chain_m = _NFT_CHAIN_RE.match(stripped)
            if chain_m:
                current_chain = chain_m.group(1)
                continue
            if stripped == '}':
                current_chain = None
                continue
            if not current_chain:
                continue
            cm = _TAG_COMMENT_RE.search(stripped)
            hm = _NFT_HANDLE_RE.search(stripped)
            if not cm or not hm:
                continue
            tag = cm.group(1)
            inbound_id = int(cm.group(2))
            is_orphan = (
                (tag.startswith('tt-') and inbound_id not in active_tt)
                or (tag.startswith('ovpn-') and inbound_id not in active_ovpn)
            )
            if not is_orphan:
                continue
            handle = hm.group(1)
            entry = f'nft:{family}/{table}/{current_chain}:{tag}#handle={handle}'
            if not dry_run:
                run_fn([nft_bin, 'delete', 'rule', family, table, current_chain, 'handle', handle])
            removed.append(entry)
    return removed


def _delete_iptables_orphan_rules(
    *,
    active_tt: set[int],
    active_ovpn: set[int],
    dry_run: bool,
    run_fn,
    which_fn,
) -> list[str]:
    removed: list[str] = []
    for tool_name in ('iptables', 'ip6tables'):
        tool = which_fn(tool_name)
        if not tool:
            continue
        for table in ('filter', 'nat'):
            res = run_fn([tool, '-t', table, '-S'])
            if res.returncode != 0:
                continue
            for line in (res.stdout or '').splitlines():
                if not line.startswith('-A '):
                    continue
                cm = _IPT_COMMENT_RE.search(line)
                if not cm:
                    continue
                tag = cm.group(1)
                inbound_id = int(cm.group(2))
                is_orphan = (
                    (tag.startswith('tt-') and inbound_id not in active_tt)
                    or (tag.startswith('ovpn-') and inbound_id not in active_ovpn)
                )
                if not is_orphan:
                    continue
                tokens = line.split()
                chain = tokens[1]
                spec = [t.strip('"') for t in tokens[2:]]
                entry = f'{tool_name}:{table}/{chain}:{tag}'
                if not dry_run:
                    run_fn([tool, '-t', table, '-D', chain, *spec])
                removed.append(entry)
    return removed


def _delete_ufw_orphan_rules(
    *,
    active_tt: set[int],
    active_ovpn: set[int],
    dry_run: bool,
    run_fn,
    which_fn,
) -> list[str]:
    removed: list[str] = []
    ufw_bin = which_fn('ufw')
    if not ufw_bin:
        return removed
    res = run_fn([ufw_bin, 'status', 'numbered'])
    if res.returncode != 0 or 'Status: active' not in (res.stdout or ''):
        return removed
    to_delete: list[tuple[int, str]] = []
    for line in (res.stdout or '').splitlines():
        m_num = re.match(r'^\[\s*(\d+)\]\s+(.+)$', line.strip())
        if not m_num:
            continue
        rule_num = int(m_num.group(1))
        body = m_num.group(2)
        m_tag = re.search(r'#\s*((?:tt|ovpn)-(\d+))\b', body)
        if not m_tag:
            continue
        tag = m_tag.group(1)
        inbound_id = int(m_tag.group(2))
        is_orphan = (
            (tag.startswith('tt-') and inbound_id not in active_tt)
            or (tag.startswith('ovpn-') and inbound_id not in active_ovpn)
        )
        if is_orphan:
            to_delete.append((rule_num, tag))
    for rule_num, tag in sorted(to_delete, key=lambda x: x[0], reverse=True):
        if not dry_run:
            run_fn([ufw_bin, '--force', 'delete', str(rule_num)])
        removed.append(f'ufw:#{rule_num}:{tag}')
    return removed


def cleanup_orphaned_tunnels(
    *,
    db_path: Path = DEFAULT_DB_PATH,
    tt_dir: Path = DEFAULT_TT_DIR,
    ovpn_dir: Path = DEFAULT_OVPN_DIR,
    dry_run: bool = False,
    run_fn=_default_run,
    which_fn=shutil.which,
) -> dict:
    """Purge orphaned tt-<id>/ovpn-<id> firewall rules, dead systemd units, and /etc/x-ui config dirs."""
    active = _active_tunnel_ids(db_path)
    if active is None:
        return {'status': 'skipped', 'reason': 'db_unavailable', 'removed': []}
    active_tt, active_ovpn = active
    removed: list[str] = []

    # 1. Dead/orphaned systemd units
    if which_fn('systemctl'):
        res = run_fn([
            'systemctl', 'list-units', '--all', '--no-legend', '--no-pager',
            'x-ui-trusttunnel@*.service', 'x-ui-openvpn@*.service',
        ])
        if res.returncode == 0:
            for line in (res.stdout or '').splitlines():
                parts = line.split()
                if not parts:
                    continue
                unit = parts[0].lstrip('●* ')
                m = _SYSTEMD_INST_RE.match(unit)
                if not m:
                    continue
                prefix, id_str = m.group(1), int(m.group(2))
                is_orphan = (
                    (prefix == 'x-ui-trusttunnel' and id_str not in active_tt)
                    or (prefix == 'x-ui-openvpn' and id_str not in active_ovpn)
                )
                if not is_orphan:
                    continue
                if not dry_run:
                    run_fn(['systemctl', 'disable', '--now', unit])
                    run_fn(['systemctl', 'reset-failed', unit])
                removed.append(f'systemd:{unit}')

    # 2. Orphaned firewall rules across nft, iptables/ip6tables, ufw
    removed.extend(_delete_nft_orphan_rules(
        active_tt=active_tt, active_ovpn=active_ovpn, dry_run=dry_run, run_fn=run_fn, which_fn=which_fn,
    ))
    removed.extend(_delete_iptables_orphan_rules(
        active_tt=active_tt, active_ovpn=active_ovpn, dry_run=dry_run, run_fn=run_fn, which_fn=which_fn,
    ))
    removed.extend(_delete_ufw_orphan_rules(
        active_tt=active_tt, active_ovpn=active_ovpn, dry_run=dry_run, run_fn=run_fn, which_fn=which_fn,
    ))

    # 3. Orphaned on-disk /etc/x-ui/trusttunnel/instance-<id> directories
    if tt_dir.is_dir() and not tt_dir.is_symlink():
        for child in sorted(tt_dir.iterdir()):
            m = _TT_DIR_ID_RE.match(child.name)
            if not m:
                continue
            inbound_id = int(m.group(1))
            if inbound_id in active_tt:
                continue
            if not dry_run and not child.is_symlink():
                shutil.rmtree(child, ignore_errors=True)
            removed.append(f'dir:{child}')

    # 4. Orphaned on-disk /etc/x-ui/openvpn/*-<id>.* files
    if ovpn_dir.is_dir() and not ovpn_dir.is_symlink():
        for child in sorted(ovpn_dir.iterdir()):
            if child.is_symlink() or not child.is_file():
                continue
            m = _OVPN_FILE_ID_RE.search(child.name)
            if not m:
                continue
            inbound_id = int(m.group(1))
            if inbound_id in active_ovpn:
                continue
            if not dry_run:
                child.unlink(missing_ok=True)
            removed.append(f'file:{child}')

    return {
        'status': 'dry_run' if dry_run else 'cleaned',
        'activeTrustTunnelIds': sorted(active_tt),
        'activeOpenVPNIds': sorted(active_ovpn),
        'removedCount': len(removed),
        'removed': removed,
    }


def ensure_firewall_service_enabled(
    *,
    src_unit: Path = FIREWALL_UNIT_SRC,
    dst_unit: Path = FIREWALL_UNIT_DST,
    run_fn=_default_run,
    which_fn=shutil.which,
) -> bool:
    """Install and enable 3xui-work-sun-firewall.service for reboot persistence."""
    if src_unit.is_file() and not src_unit.is_symlink():
        dst_unit.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
        shutil.copyfile(src_unit, dst_unit)
        dst_unit.chmod(0o644)
    if which_fn('systemctl') and dst_unit.is_file():
        run_fn(['systemctl', 'daemon-reload'])
        run_fn(['systemctl', 'enable', FIREWALL_UNIT_NAME])
        return True
    return False


def apply_firewall(
    *,
    db_path: Path = DEFAULT_DB_PATH,
    web_state_path: Path = DEFAULT_WEB_STATE,
    cascade_state_path: Path = DEFAULT_CASCADE_STATE,
    reverse_state_path: Path = DEFAULT_REVERSE_STATE,
    enable_service: bool = True,
    dry_run: bool = False,
    run_fn=_default_run,
    which_fn=shutil.which,
) -> dict:
    """Apply unified persistent firewall rules, sysctl.d forwarding, and remove legacy duplicates."""
    profile = collect_active_ports_from_host(
        db_path=db_path,
        web_state_path=web_state_path,
        cascade_state_path=cascade_state_path,
        reverse_state_path=reverse_state_path,
    )
    legacy = {'removed': []} if dry_run else _cleanup_legacy_hy2_duplicates(run_fn=run_fn, which_fn=which_fn)
    fw_res = dualstack.ensure_firewall_and_forwarding(
        ipv6_enabled=profile['ipv6_enabled'],
        udp_443_hysteria2=profile['udp_443_hysteria2'],
        hy2_port=profile['hy2_port'],
        wg_port=profile['wg_port'],
        awg_port=profile['awg_port'],
        openvpn_port=profile['openvpn_port'],
        expose_legacy_ports=profile['expose_legacy_ports'],
        ipv6_tcp_ports=profile['ipv6_tcp_ports'],
        ipv6_udp_ports=profile['ipv6_udp_ports'],
        extra_tcp_ports=profile['extra_tcp_ports'],
        extra_udp_ports=profile['extra_udp_ports'],
        dry_run=dry_run,
        run_cmd=run_fn,
        which_fn=which_fn,
    )
    service_enabled = False
    if enable_service and not dry_run:
        service_enabled = ensure_firewall_service_enabled(run_fn=run_fn, which_fn=which_fn)
    return {
        'status': 'dry_run' if dry_run else 'applied',
        'firewall': fw_res,
        'legacyCleaned': legacy['removed'],
        'serviceEnabled': service_enabled,
    }


sync_host_firewall = apply_firewall


def teardown_firewall(*, run_fn=_default_run, which_fn=shutil.which) -> dict:
    """Remove unified xui_work_sun firewall tables (called on service stop / uninstall)."""
    removed: list[str] = []
    nft_bin = which_fn('nft')
    if nft_bin:
        for table in ('xui_work_sun', 'xui_work_sun_hy2'):
            res = run_fn([nft_bin, 'delete', 'table', 'inet', table])
            if res.returncode == 0:
                removed.append(f'nft:inet/{table}')
    return {'status': 'torn_down', 'removed': removed}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=('apply', 'teardown', 'cleanup-orphans'))
    parser.add_argument('--db', type=Path, default=DEFAULT_DB_PATH)
    parser.add_argument('--web-state', type=Path, default=DEFAULT_WEB_STATE)
    parser.add_argument('--cascade-state', type=Path, default=DEFAULT_CASCADE_STATE)
    parser.add_argument('--reverse-state', type=Path, default=DEFAULT_REVERSE_STATE)
    parser.add_argument('--no-enable-service', action='store_true')
    parser.add_argument('--dry-run', action='store_true')
    parser.add_argument('--json', action='store_true')
    args = parser.parse_args(argv)

    if args.action == 'apply':
        result = apply_firewall(
            db_path=args.db,
            web_state_path=args.web_state,
            cascade_state_path=args.cascade_state,
            reverse_state_path=args.reverse_state,
            enable_service=not args.no_enable_service,
            dry_run=args.dry_run,
        )
    elif args.action == 'teardown':
        result = teardown_firewall()
    else:
        result = cleanup_orphaned_tunnels(
            db_path=args.db,
            dry_run=args.dry_run,
        )

    if args.json:
        print(json.dumps(result, indent=2))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
