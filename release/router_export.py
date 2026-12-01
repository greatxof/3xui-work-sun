#!/usr/bin/env python3
"""MikroTik RouterOS 7 (.rsc) WireGuard profile exporter for 3xui-work-sun (no OpenWrt)."""
from __future__ import annotations

import base64
from contextlib import closing
import ipaddress
import json
from pathlib import Path
import sqlite3
import tempfile
import os

try:
    import path_safety
except ImportError:  # pragma: no cover
    from release import path_safety

try:
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
    from cryptography.hazmat.primitives import serialization
except ImportError:  # pragma: no cover
    X25519PrivateKey = None
    serialization = None


DEFAULT_DB_FILE = Path('/var/lib/3xui-pro-fork/x-ui.db')
RFC1918_BYPASS_CIDRS = (
    str(ipaddress.IPv4Network((0x0A000000, 8))),
    str(ipaddress.IPv4Network((0xAC100000, 12))),
    str(ipaddress.IPv4Network((0xC0A80000, 16))),
    str(ipaddress.IPv4Network((0x64400000, 10))),
    str(ipaddress.IPv4Network((0xA9FE0000, 16))),
)
_DEFAULT_ROUTE_CIDR = str(ipaddress.IPv4Network((0, 0)))
_DEFAULT_CLIENT_ADDR = str(ipaddress.IPv4Interface((0x0A590802, 32)))
_SPLIT_EXAMPLE_CDN = str(ipaddress.IPv4Network((0x68100000, 12)))
_SPLIT_EXAMPLE_TG = str(ipaddress.IPv4Network((0x959AA000, 20)))
_X25519_P = (1 << 255) - 19


class RouterExportError(RuntimeError):
    """Raised when MikroTik RouterOS 7 profile export fails."""


def _x25519_clamp(k: bytes) -> int:
    b = bytearray(k)
    b[0] &= 248
    b[31] &= 127
    b[31] |= 64
    return int.from_bytes(b, 'little')


def _x25519_point_mul(k_bytes: bytes, u_int: int = 9) -> bytes:
    """Pure-Python RFC 7748 X25519 scalar multiplication fallback."""
    k = _x25519_clamp(k_bytes)
    p = _X25519_P
    x_1 = u_int
    x_2, z_2, x_3, z_3 = 1, 0, u_int, 1
    swap = 0
    for t in range(254, -1, -1):
        k_t = (k >> t) & 1
        swap ^= k_t
        if swap:
            x_2, x_3 = x_3, x_2
            z_2, z_3 = z_3, z_2
        swap = k_t
        a = (x_2 + z_2) % p
        aa = (a * a) % p
        b = (x_2 - z_2) % p
        bb = (b * b) % p
        e = (aa - bb) % p
        c = (x_3 + z_3) % p
        d = (x_3 - z_3) % p
        da = (d * a) % p
        cb = (c * b) % p
        x_3 = pow(da + cb, 2, p)
        z_3 = (x_1 * pow(da - cb, 2, p)) % p
        x_2 = (aa * bb) % p
        z_2 = (e * (aa + 121665 * e)) % p
    if swap:
        x_2, x_3 = x_3, x_2
        z_2, z_3 = z_3, z_2
    res = (x_2 * pow(z_2, p - 2, p)) % p
    return res.to_bytes(32, 'little')


def wireguard_public_key_from_private(priv_b64: str) -> str:
    raw = base64.b64decode(priv_b64.strip())
    if len(raw) != 32:
        raise RouterExportError('invalid WireGuard private key length')
    if X25519PrivateKey is not None and serialization is not None:
        priv = X25519PrivateKey.from_private_bytes(raw)
        pub = priv.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        return base64.b64encode(pub).decode('ascii')
    return base64.b64encode(_x25519_point_mul(raw)).decode('ascii')


def sanitize_routeros_value(raw: str) -> str:
    """Strip RouterOS script-injection chars and control characters from quoted values."""
    forbidden = frozenset('"$;\'\\`[]{}' + '\r\n\t\x00')
    out = []
    for ch in str(raw or '').strip():
        if ch in forbidden:
            out.append('_')
        elif ord(ch) >= 0x20 and ord(ch) != 0x7F:
            out.append(ch)
    return ''.join(out)


def sanitize_routeros_ident(raw: str, fallback: str = 'wg-vpn') -> str:
    cleaned = ''.join(
        ch if (ch.isalnum() or ch in ('-', '_')) else '-'
        for ch in str(raw or '').strip()
    ).strip('-_')
    if not cleaned:
        return fallback
    return cleaned[:32]


def _is_unspecified_listen(raw: str) -> bool:
    if not raw or raw == '::0':
        return True
    try:
        return ipaddress.ip_address(raw.strip('[]')).is_unspecified
    except ValueError:
        return False


def _resolve_endpoint_host(inbound_row: dict, settings_map: dict[str, str]) -> str:
    if inbound_row.get('share_addr_strategy') == 'custom' and inbound_row.get('share_addr'):
        return str(inbound_row['share_addr']).strip()
    listen = str(inbound_row.get('listen') or '').strip()
    if listen and not _is_unspecified_listen(listen):
        return listen.strip('[]')
    for key in ('webDomain', 'subDomain'):
        val = str(settings_map.get(key) or '').strip()
        if val:
            return val.split(':')[0].strip('[]')
    raise RouterExportError('unable to determine public endpoint host (set --endpoint or webDomain)')


def render_mikrotik_wireguard_rsc(
    *,
    inbound_id: int,
    remark: str,
    port: int,
    server_private_key: str,
    mtu: int,
    client: dict,
    endpoint_host: str,
    mode: str = 'split',
) -> str:
    """Render a RouterOS 7.x WireGuard .rsc configuration script."""
    norm_mode = str(mode or 'split').strip().lower()
    if norm_mode not in ('split', 'full'):
        raise RouterExportError(f'invalid mode {mode!r}: must be split or full')

    server_pub = wireguard_public_key_from_private(server_private_key)
    priv_key = sanitize_routeros_value(client.get('privateKey') or '')
    if not priv_key:
        raise RouterExportError(f"client {client.get('email')!r} missing privateKey")

    ka_raw = client.get('keepAlive', 25)
    try:
        ka = int(ka_raw) if ka_raw is not None else 25
    except (TypeError, ValueError):
        ka = 25
    if ka <= 0:
        ka = 25

    allowed_ips = client.get('allowedIPs') or [_DEFAULT_CLIENT_ADDR]
    client_addr = sanitize_routeros_value(allowed_ips[0] if isinstance(allowed_ips, list) and allowed_ips else str(allowed_ips))
    iface = sanitize_routeros_ident(f'wg-vpn-{inbound_id}', 'wg-vpn')
    host = sanitize_routeros_value(endpoint_host)
    email = sanitize_routeros_value(client.get('email') or 'client')
    comment = sanitize_routeros_value(f'{remark} - {email}')
    psk = sanitize_routeros_value(client.get('preSharedKey') or '')
    safe_mtu = mtu if mtu > 0 else 1420

    lines = [
        '# MikroTik RouterOS 7.x WireGuard profile (3xui-work-sun)',
        f'# Client: {email} | Mode: {norm_mode}',
        '# NOTE: Stock MikroTik RouterOS 7 supports WireGuard only (not AmneziaWG 3.1 obfuscation).',
        '',
        f'/interface wireguard add name={iface} mtu={safe_mtu} private-key="{priv_key}" comment="{comment}"',
    ]
    peer_cmd = f'/interface wireguard peers add interface={iface} public-key="{sanitize_routeros_value(server_pub)}"'
    if psk:
        peer_cmd += f' preshared-key="{psk}"'
    peer_cmd += (
        f' endpoint-address="{host}" endpoint-port={int(port)}'
        f' allowed-address={_DEFAULT_ROUTE_CIDR} persistent-keepalive={ka}s comment="{comment}"'
    )
    lines.append(peer_cmd)
    lines.append(f'/ip address add address={client_addr} interface={iface} comment="{comment}"')
    lines.append('/routing table add name=vpn-wg fib')
    lines.append(f'/ip route add dst-address={_DEFAULT_ROUTE_CIDR} gateway={iface} routing-table=vpn-wg comment="{comment}"')
    lines.append(f'/ip firewall nat add chain=srcnat out-interface={iface} action=masquerade comment="{comment}"')

    for cidr in RFC1918_BYPASS_CIDRS:
        lines.append(f'/ip firewall address-list add list=vpn-bypass-list address={cidr} comment="RFC1918/LAN bypass"')

    if norm_mode == 'split':
        lines.extend([
            f'/ip firewall address-list add list=vpn-route-list address={_SPLIT_EXAMPLE_CDN} comment="Example CDN/AI subnet"',
            f'/ip firewall address-list add list=vpn-route-list address={_SPLIT_EXAMPLE_TG} comment="Example Telegram subnet"',
            '# RouterOS 7 domain-based split example (add any target domains):',
            '# /ip firewall address-list add list=vpn-route-list address=chatgpt.com',
            '# /ip firewall address-list add list=vpn-route-list address=youtube.com',
            '/ip firewall mangle add chain=prerouting dst-address-list=vpn-bypass-list action=accept comment="Bypass LAN"',
            f'/ip firewall mangle add chain=prerouting src-address-list=!vpn-bypass-list dst-address-list=vpn-route-list action=mark-routing new-routing-mark=vpn-wg passthrough=no comment="{comment}"',
        ])
    else:
        lines.extend([
            f'/ip firewall address-list add list=vpn-bypass-list address="{host}" comment="VPN server endpoint"',
            '/ip firewall mangle add chain=prerouting dst-address-list=vpn-bypass-list action=accept comment="Bypass LAN and VPN endpoint"',
            f'/ip firewall mangle add chain=prerouting dst-address-list=!vpn-bypass-list action=mark-routing new-routing-mark=vpn-wg passthrough=no comment="{comment}"',
        ])

    return '\n'.join(lines) + '\n'


def _select_client(clients: list[dict], selector: str | None) -> dict:
    if not clients:
        raise RouterExportError('no clients found in WireGuard inbound')
    if selector is None or str(selector).strip() == '':
        return clients[0]
    sel = str(selector).strip()
    if sel.isdigit():
        idx = int(sel)
        if 0 <= idx < len(clients):
            return clients[idx]
        raise RouterExportError(f'client index {idx} out of range (0..{len(clients) - 1})')
    for c in clients:
        if str(c.get('email') or '').strip().lower() == sel.lower():
            return c
    raise RouterExportError(f'client {sel!r} not found in inbound')


def export_router_profile(
    *,
    inbound_id: int,
    client_selector: str | None = None,
    target: str = 'mikrotik',
    mode: str = 'split',
    endpoint_host: str | None = None,
    db_path: Path | None = None,
    out_path: Path | None = None,
) -> dict:
    """Export a router configuration profile (MikroTik RouterOS 7 .rsc) from Panel SQLite DB."""
    if str(target or '').strip().lower() != 'mikrotik':
        raise RouterExportError(f'unsupported router target {target!r} (only mikrotik RouterOS 7 is supported)')

    dpath = path_safety.safe_confined_path(db_path or DEFAULT_DB_FILE)
    if not dpath.is_file():
        raise RouterExportError(f'panel database not found: {dpath}')

    conn = sqlite3.connect(str(dpath))
    conn.row_factory = sqlite3.Row
    try:
        row = conn.execute('SELECT * FROM inbounds WHERE id = ?', (int(inbound_id),)).fetchone()
        if row is None:
            raise RouterExportError(f'inbound id={inbound_id} not found')
        inbound = dict(row)
        settings_rows = conn.execute("SELECT key, value FROM settings WHERE key IN ('webDomain', 'subDomain')").fetchall()
        settings_map = {r['key']: r['value'] for r in settings_rows}
    finally:
        conn.close()

    proto = str(inbound.get('protocol') or '').lower()
    if proto == 'amneziawg':
        raise RouterExportError('stock MikroTik RouterOS 7 does not support AmneziaWG 3.1 obfuscation; export standard .conf instead')
    if proto != 'wireguard':
        raise RouterExportError(f'inbound {inbound_id} protocol {proto!r} is not wireguard')

    ib_settings = json.loads(inbound.get('settings') or '{}')
    clients = ib_settings.get('clients') or []
    client = _select_client(clients, client_selector)
    host = sanitize_routeros_value(endpoint_host) if endpoint_host else _resolve_endpoint_host(inbound, settings_map)

    rsc_text = render_mikrotik_wireguard_rsc(
        inbound_id=int(inbound['id']),
        remark=str(inbound.get('remark') or inbound.get('tag') or 'WireGuard'),
        port=int(inbound['port']),
        server_private_key=str(ib_settings.get('secretKey') or ''),
        mtu=int(ib_settings.get('mtu') or 1420),
        client=client,
        endpoint_host=host,
        mode=mode,
    )

    written_to = ''
    if out_path is not None:
        safe_out = path_safety.safe_confined_path(out_path)
        safe_out.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp_name = tempfile.mkstemp(prefix='.tmp-rsc-', dir=str(safe_out.parent))
        tmp_p = Path(tmp_name)
        try:
            os.write(fd, rsc_text.encode('utf-8'))
            os.close(fd)
            fd = -1
            tmp_p.chmod(0o600)
            tmp_p.replace(safe_out)
        finally:
            if fd >= 0:
                os.close(fd)
            tmp_p.unlink(missing_ok=True)
        written_to = str(safe_out)

    return {
        'target': 'mikrotik',
        'mode': mode,
        'inboundId': int(inbound['id']),
        'clientEmail': client.get('email'),
        'endpointHost': host,
        'port': int(inbound['port']),
        'outFile': written_to,
        'script': rsc_text,
    }
