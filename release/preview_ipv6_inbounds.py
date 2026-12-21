#!/usr/bin/env python3
"""Idempotent provisioning of dedicated IPv6 starter inbounds (VLESS REALITY & OpenVPN UDP/TCP)."""
from __future__ import annotations

import copy
import ipaddress
import json
from pathlib import Path
import secrets
import subprocess
import urllib.parse
import uuid

try:
    import net_dualstack as dualstack
    import path_safety
    import preview_panel_api as panel_api_mod
    import sub_sort_order
    import vps_geo_remark
    import xhttp_hardening
except ImportError:  # pragma: no cover
    from release import net_dualstack as dualstack
    from release import path_safety
    from release import preview_panel_api as panel_api_mod
    from release import sub_sort_order
    from release import vps_geo_remark
    from release import xhttp_hardening


DEFAULT_VISION_V6_TAG = 'VLESS-REALITY-VISION-IPV6'
DEFAULT_XHTTP_V6_TAG = 'VLESS-REALITY-XHTTP-H2-IPV6'
DEFAULT_OVPN_UDP_V6_TAG = 'OPENVPN-UDP-IPV6'
DEFAULT_OVPN_TCP_V6_TAG = 'OPENVPN-TCP-IPV6'
DEFAULT_TRUSTTUNNEL_V6_TAG = 'TRUSTTUNNEL-IPV6'
IPV6_INBOUND_TAGS = (
    DEFAULT_VISION_V6_TAG,
    DEFAULT_XHTTP_V6_TAG,
    DEFAULT_OVPN_UDP_V6_TAG,
    DEFAULT_OVPN_TCP_V6_TAG,
    DEFAULT_TRUSTTUNNEL_V6_TAG,
)
IPV6_UDP_TAGS = frozenset({DEFAULT_OVPN_UDP_V6_TAG, DEFAULT_TRUSTTUNNEL_V6_TAG})
IPV6_TCP_AND_UDP_TAGS = frozenset({DEFAULT_TRUSTTUNNEL_V6_TAG})

DEFAULT_VISION_V6_PORT = 20443
DEFAULT_XHTTP_V6_PORT = 20444
DEFAULT_OVPN_UDP_V6_PORT = 21194
DEFAULT_OVPN_TCP_V6_PORT = 21195
DEFAULT_TRUSTTUNNEL_V6_PORT = 28444
DEFAULT_IPV6_TCP_PORTS = (
    DEFAULT_VISION_V6_PORT,
    DEFAULT_XHTTP_V6_PORT,
    DEFAULT_OVPN_TCP_V6_PORT,
    DEFAULT_TRUSTTUNNEL_V6_PORT,
)
DEFAULT_IPV6_UDP_PORTS = (DEFAULT_OVPN_UDP_V6_PORT, DEFAULT_TRUSTTUNNEL_V6_PORT)

DEFAULT_VISION_V6_EMAIL = 'starter-vless-reality-vision-v6'
DEFAULT_XHTTP_V6_EMAIL = 'starter-vless-reality-xhttp-v6'
DEFAULT_OVPN_UDP_V6_EMAIL = 'starter-openvpn-udp-v6'
DEFAULT_OVPN_TCP_V6_EMAIL = 'starter-openvpn-tcp-v6'
DEFAULT_TRUSTTUNNEL_V6_EMAIL = 'starter-trusttunnel-v6'

DEFAULT_OVPN_UDP_V6_SUBNET = str(ipaddress.IPv4Network((0x0A080B00, 24)))
DEFAULT_OVPN_TCP_V6_SUBNET = str(ipaddress.IPv4Network((0x0A080C00, 24)))
DEFAULT_OVPN_UDP_V6_SUBNET6 = str(ipaddress.IPv6Network((0xFD00001000080011 << 64, 64)))
DEFAULT_OVPN_TCP_V6_SUBNET6 = str(ipaddress.IPv6Network((0xFD00001000080012 << 64, 64)))
DEFAULT_OVPN_DNS4 = (
    str(ipaddress.IPv4Address(0x01010101)),
    str(ipaddress.IPv4Address(0x08080808)),
)
DEFAULT_OVPN_DNS6 = (
    str(ipaddress.IPv6Address((0x2606470047000000 << 64) | 0x1111)),
    str(ipaddress.IPv6Address((0x2001486048600000 << 64) | 0x8888)),
)
DEFAULT_OVPN_CIPHERS = 'AES-128-GCM:AES-256-GCM:CHACHA20-POLY1305'

DEFAULT_XHTTP_V6_PATH = '/xhttp-v6/'
DEFAULT_COVER_TARGET = '127.0.0.1:19444'
DEFAULT_PANEL_STATE_FILE = Path('/var/lib/3xui-work-sun/preview-panel.json')
DEFAULT_XRAY_BIN = Path('/opt/3xui-work-sun/panel/bin/xray-linux-amd64')


class Ipv6InboundError(RuntimeError):
    """Raised when dedicated IPv6 starter inbound provisioning cannot proceed."""


def _json_obj(value) -> dict:
    if isinstance(value, dict):
        return value
    if isinstance(value, str) and value.strip():
        try:
            parsed = json.loads(value)
            if isinstance(parsed, dict):
                return parsed
        except ValueError:
            pass
    return {}


def _validate_ipv6_listen(address6: str, *, allow_documentation: bool = False) -> str:
    raw = str(address6 or '').strip().strip('[]')
    if not raw:
        raise Ipv6InboundError('global IPv6 address is required to provision IPv6 inbounds')
    try:
        norm = dualstack.normalize_ipv6(raw)
    except ValueError as exc:
        raise Ipv6InboundError(f'invalid IPv6 address: {address6!r}') from exc
    if not allow_documentation and not dualstack.is_global_ipv6(norm):
        raise Ipv6InboundError(f'IPv6 address is not globally routable: {norm}')
    return norm


def _default_run_cmd(args: list[str], *, timeout: int = 30) -> subprocess.CompletedProcess:
    return subprocess.run(
        list(args),
        capture_output=True,
        text=True,
        timeout=timeout,
        check=True,
    )


def _parse_x25519(output: str) -> tuple[str, str]:
    values: dict[str, str] = {}
    for line in (output or '').splitlines():
        if ': ' in line:
            k, v = line.split(': ', 1)
            values[k.strip()] = v.strip()
    priv = values.get('PrivateKey', '')
    pub = next(
        (values[k] for k in ('Password (PublicKey)', 'Password', 'PublicKey') if values.get(k)),
        '',
    )
    if not priv or not pub:
        raise Ipv6InboundError('failed to parse PrivateKey/PublicKey from `xray x25519` output')
    return priv, pub


def _extract_reality_template(existing_inbounds: list[dict], domain: str) -> dict:
    """Reuse local Self-Steal target/SNI/xver (and fallback keys) from existing REALITY inbounds."""
    preferred_order = ('VLESS-REALITY-VISION', 'VLESS-REALITY-XHTTP-H2', 'XHTTP-REALITY-ENC-H2FLOW')
    by_tag = {str(r.get('tag') or ''): r for r in existing_inbounds if isinstance(r, dict)}

    target = DEFAULT_COVER_TARGET
    server_names = [domain] if domain else ['www.microsoft.com']
    xver = 1 if domain else 0
    priv_key = ''
    pub_key = ''
    xhttp_path = DEFAULT_XHTTP_V6_PATH

    for tag in preferred_order:
        row = by_tag.get(tag)
        if not row:
            continue
        stream = _json_obj(row.get('streamSettings'))
        rs = stream.get('realitySettings') if isinstance(stream.get('realitySettings'), dict) else {}
        if rs:
            if rs.get('target'):
                target = str(rs['target'])
            elif rs.get('dest'):
                target = str(rs['dest'])
            snames = [str(s).strip() for s in (rs.get('serverNames') or []) if str(s).strip()]
            if snames:
                server_names = snames
            if type(rs.get('xver')) is int and rs['xver'] in (0, 1, 2):
                xver = rs['xver']
            if not priv_key and rs.get('privateKey'):
                priv_key = str(rs['privateKey'])
            rs_settings = rs.get('settings') if isinstance(rs.get('settings'), dict) else {}
            if not pub_key and rs_settings.get('publicKey'):
                pub_key = str(rs_settings['publicKey'])
            break

    p0 = by_tag.get('VLESS-REALITY-XHTTP-H2')
    if p0:
        p0_stream = _json_obj(p0.get('streamSettings'))
        xs = p0_stream.get('xhttpSettings') if isinstance(p0_stream.get('xhttpSettings'), dict) else {}
        if xs.get('path'):
            base_path = str(xs['path']).strip('/')
            if base_path:
                xhttp_path = f'/{base_path}-v6/'

    return {
        'target': target,
        'serverNames': server_names,
        'xver': xver,
        'privateKey': priv_key,
        'publicKey': pub_key,
        'xhttpPath': xhttp_path,
    }


def _generate_reality_keys(
    xray_bin: Path | None,
    *,
    fallback_priv: str = '',
    fallback_pub: str = '',
    run_cmd_fn=None,
) -> tuple[str, str]:
    runner = run_cmd_fn or _default_run_cmd
    if run_cmd_fn is not None or (xray_bin is not None and Path(xray_bin).is_file()):
        try:
            res = runner([str(xray_bin or DEFAULT_XRAY_BIN), 'x25519'])
            return _parse_x25519((res.stdout or '') + '\n' + (res.stderr or ''))
        except (OSError, subprocess.SubprocessError, Ipv6InboundError):
            if fallback_priv and fallback_pub:
                return fallback_priv, fallback_pub
            raise
    if fallback_priv and fallback_pub:
        return fallback_priv, fallback_pub
    raise Ipv6InboundError('xray binary unavailable and no existing REALITY keypair found')


def _pick_free_port(preferred: int, used_ports: set[int]) -> int:
    if type(preferred) is not int or not 1024 <= preferred <= 65535:
        raise Ipv6InboundError(f'invalid preferred IPv6 port: {preferred!r}')
    if preferred not in used_ports:
        used_ports.add(preferred)
        return preferred
    for cand in range(preferred + 1, min(preferred + 200, 65535)):
        if cand not in used_ports:
            used_ports.add(cand)
            return cand
    raise Ipv6InboundError(f'no free TCP port available near {preferred}')


def _unique_email(base_email: str, existing_emails_lower: set[str]) -> str:
    cand = base_email
    suffix = 2
    while cand.casefold() in existing_emails_lower:
        cand = f'{base_email}-{suffix}'
        suffix += 1
    existing_emails_lower.add(cand.casefold())
    return cand


def _unique_sub_id(existing_sub_ids: set[str], preferred: str | None = None) -> str:
    if preferred and preferred not in existing_sub_ids:
        existing_sub_ids.add(preferred)
        return preferred
    while True:
        cand = secrets.token_urlsafe(24)
        if cand not in existing_sub_ids:
            existing_sub_ids.add(cand)
            return cand


def _parse_client_entries(existing_clients: list[dict]) -> list[tuple[str, str, set[int]]]:
    parsed: list[tuple[str, str, set[int]]] = []
    for entry in existing_clients or []:
        if not isinstance(entry, dict):
            continue
        rec = entry.get('client') if isinstance(entry.get('client'), dict) else entry
        email = str(rec.get('email') or '').strip()
        sid = str(rec.get('subId') or rec.get('sub_id') or '').strip()
        raw_ids = entry.get('inboundIds') or rec.get('inboundIds') or []
        ib_ids = {int(i) for i in raw_ids if str(i).isdigit()}
        parsed.append((email, sid, ib_ids))
    return parsed


def _inbound_has_clients(row: dict, inbound_id: int, client_entries: list[tuple[str, str, set[int]]]) -> bool:
    settings = _json_obj(row.get('settings'))
    clients = settings.get('clients')
    if isinstance(clients, list) and len(clients) > 0:
        return True
    return any(inbound_id in ib_ids for _, _, ib_ids in client_entries)


def _collect_used_openvpn_subnets(existing_inbounds: list[dict]) -> tuple[set[str], set[str]]:
    used_v4: set[str] = set()
    used_v6: set[str] = set()
    for row in existing_inbounds:
        if not isinstance(row, dict) or str(row.get('protocol') or '').lower() != 'openvpn':
            continue
        settings = _json_obj(row.get('settings'))
        raw_v4 = str(settings.get('subnet') or '').strip()
        if raw_v4:
            try:
                used_v4.add(str(ipaddress.ip_network(raw_v4, strict=False)))
            except ValueError:
                pass
        raw_v6 = str(settings.get('subnetIpv6') or '').strip()
        if raw_v6:
            try:
                used_v6.add(str(ipaddress.ip_network(raw_v6, strict=False)))
            except ValueError:
                pass
    return used_v4, used_v6


def _pick_free_subnet_v4(preferred: str, used_v4: set[str]) -> str:
    norm = str(ipaddress.ip_network(preferred, strict=False))
    if norm not in used_v4:
        used_v4.add(norm)
        return norm
    for octet in range(13, 251):
        cand = f'10.8.{octet}.0/24'
        if cand not in used_v4:
            used_v4.add(cand)
            return cand
    raise Ipv6InboundError(f'no free IPv4 OpenVPN subnet available near {preferred}')


def _pick_free_subnet_v6(preferred: str, used_v6: set[str]) -> str:
    norm = str(ipaddress.ip_network(preferred, strict=False))
    if norm not in used_v6:
        used_v6.add(norm)
        return norm
    for idx in range(0x13, 0x100):
        cand = str(ipaddress.ip_network(f'fd00:10:8:{idx:x}::/64', strict=False))
        if cand not in used_v6:
            used_v6.add(cand)
            return cand
    raise Ipv6InboundError(f'no free IPv6 ULA OpenVPN subnet available near {preferred}')


def _build_openvpn_v6_spec(
    *,
    tag: str,
    proto: str,
    port: int,
    norm_v6: str,
    subnet_v4: str,
    subnet_v6: str,
    email: str,
    sub_id: str,
    resolved_flag: str,
) -> dict:
    inbound = {
        'tag': tag,
        'remark': vps_geo_remark.format_inbound_remark(tag, flag=resolved_flag),
        'enable': True,
        'listen': norm_v6,
        'port': port,
        'protocol': 'openvpn',
        'settings': {
            'proto': proto,
            'subnet': subnet_v4,
            'subnetIpv6': subnet_v6,
            'dns': list(DEFAULT_OVPN_DNS4),
            'dns6': list(DEFAULT_OVPN_DNS6),
            'tlsMode': 'tls-crypt',
            'dataCiphers': DEFAULT_OVPN_CIPHERS,
            'clients': [],
        },
        'streamSettings': '',
        'sniffing': '{}',
        'shareAddrStrategy': 'custom',
        'shareAddr': norm_v6,
        'subSortIndex': sub_sort_order.DEFAULT_TAG_ORDER[tag],
        'expiryTime': 0,
        'up': 0,
        'down': 0,
        'total': 0,
    }
    client = {
        'id': email,
        'email': email,
        'enable': True,
        'expiryTime': 0,
        'totalGB': 0,
        'limitIp': 0,
        'subId': sub_id,
    }
    return {'tag': tag, 'inbound': inbound, 'client': client}


def build_ipv6_inbound_specs(
    *,
    address6: str,
    domain: str = '',
    existing_inbounds: list[dict] | None = None,
    existing_emails: set[str] | list[str] | None = None,
    existing_sub_ids: set[str] | list[str] | None = None,
    vision_port: int = DEFAULT_VISION_V6_PORT,
    xhttp_port: int = DEFAULT_XHTTP_V6_PORT,
    ovpn_udp_port: int = DEFAULT_OVPN_UDP_V6_PORT,
    ovpn_tcp_port: int = DEFAULT_OVPN_TCP_V6_PORT,
    trusttunnel_port: int = DEFAULT_TRUSTTUNNEL_V6_PORT,
    xray_bin: Path | None = DEFAULT_XRAY_BIN,
    run_cmd_fn=None,
    vps_flag: str | None = None,
    sub_id: str | None = None,
    allow_documentation: bool = False,
) -> list[dict]:
    """Build dedicated IPv6 VLESS-REALITY (Vision/XHTTP) and OpenVPN (UDP/TCP) specs."""
    norm_v6 = _validate_ipv6_listen(address6, allow_documentation=allow_documentation)
    rows = list(existing_inbounds or [])
    used_ports = {int(r['port']) for r in rows if isinstance(r, dict) and r.get('port')}
    used_subnets_v4, used_subnets_v6 = _collect_used_openvpn_subnets(rows)
    emails_lower = {str(e).casefold() for e in (existing_emails or []) if str(e).strip()}
    used_sub_ids = {str(s).strip() for s in (existing_sub_ids or []) if str(s).strip()}
    for row in rows:
        if not isinstance(row, dict):
            continue
        for c in (_json_obj(row.get('settings')).get('clients') or []):
            if isinstance(c, dict):
                c_email = str(c.get('email') or '').strip()
                c_sid = str(c.get('subId') or '').strip()
                if c_email:
                    emails_lower.add(c_email.casefold())
                if c_sid:
                    used_sub_ids.add(c_sid)

    tpl = _extract_reality_template(rows, domain)
    priv_key, pub_key = _generate_reality_keys(
        xray_bin,
        fallback_priv=tpl['privateKey'],
        fallback_pub=tpl['publicKey'],
        run_cmd_fn=run_cmd_fn,
    )
    resolved_flag = vps_flag if vps_flag is not None else vps_geo_remark.detect_vps_flag()
    vision_sub_id = _unique_sub_id(used_sub_ids, sub_id)
    xhttp_sub_id = _unique_sub_id(used_sub_ids)
    ovpn_udp_sub_id = _unique_sub_id(used_sub_ids)
    ovpn_tcp_sub_id = _unique_sub_id(used_sub_ids)
    tt_sub_id = _unique_sub_id(used_sub_ids)

    def _reality_settings() -> dict:
        return {
            'show': False,
            'xver': tpl['xver'],
            'target': tpl['target'],
            'serverNames': list(tpl['serverNames']),
            'privateKey': priv_key,
            'minClientVer': '',
            'maxClientVer': '',
            'maxTimediff': 0,
            'shortIds': [secrets.token_hex(8)],
            'settings': {
                'publicKey': pub_key,
                'fingerprint': 'chrome',
                'spiderX': '/',
            },
        }

    p_vision = _pick_free_port(vision_port, used_ports)
    p_xhttp = _pick_free_port(xhttp_port, used_ports)
    p_ovpn_udp = _pick_free_port(ovpn_udp_port, used_ports)
    p_ovpn_tcp = _pick_free_port(ovpn_tcp_port, used_ports)
    p_tt = _pick_free_port(trusttunnel_port, used_ports)

    vision_email = _unique_email(DEFAULT_VISION_V6_EMAIL, emails_lower)
    xhttp_email = _unique_email(DEFAULT_XHTTP_V6_EMAIL, emails_lower)
    ovpn_udp_email = _unique_email(DEFAULT_OVPN_UDP_V6_EMAIL, emails_lower)
    ovpn_tcp_email = _unique_email(DEFAULT_OVPN_TCP_V6_EMAIL, emails_lower)
    tt_email = _unique_email(DEFAULT_TRUSTTUNNEL_V6_EMAIL, emails_lower)

    ovpn_udp_subnet = _pick_free_subnet_v4(DEFAULT_OVPN_UDP_V6_SUBNET, used_subnets_v4)
    ovpn_tcp_subnet = _pick_free_subnet_v4(DEFAULT_OVPN_TCP_V6_SUBNET, used_subnets_v4)
    ovpn_udp_subnet6 = _pick_free_subnet_v6(DEFAULT_OVPN_UDP_V6_SUBNET6, used_subnets_v6)
    ovpn_tcp_subnet6 = _pick_free_subnet_v6(DEFAULT_OVPN_TCP_V6_SUBNET6, used_subnets_v6)

    vision_inbound = {
        'tag': DEFAULT_VISION_V6_TAG,
        'remark': vps_geo_remark.format_inbound_remark(DEFAULT_VISION_V6_TAG, flag=resolved_flag),
        'enable': True,
        'listen': norm_v6,
        'port': p_vision,
        'protocol': 'vless',
        'settings': {'clients': [], 'decryption': 'none'},
        'streamSettings': {
            'network': 'tcp',
            'security': 'reality',
            'realitySettings': _reality_settings(),
            'tcpSettings': {'acceptProxyProtocol': False, 'header': {'type': 'none'}},
        },
        'sniffing': {'enabled': False, 'destOverride': []},
        'shareAddrStrategy': 'custom',
        'shareAddr': norm_v6,
        'disableFlow': False,
        'subSortIndex': sub_sort_order.DEFAULT_TAG_ORDER[DEFAULT_VISION_V6_TAG],
        'expiryTime': 0,
        'up': 0,
        'down': 0,
        'total': 0,
    }
    vision_client = {
        'id': str(uuid.uuid4()),
        'email': vision_email,
        'flow': 'xtls-rprx-vision',
        'enable': True,
        'expiryTime': 0,
        'totalGB': 0,
        'subId': vision_sub_id,
    }

    xhttp_settings = xhttp_hardening.apply_anti_16kb({
        'host': domain or tpl['serverNames'][0],
        'path': tpl['xhttpPath'],
        'mode': 'stream-up',
    })
    xhttp_inbound = {
        'tag': DEFAULT_XHTTP_V6_TAG,
        'remark': vps_geo_remark.format_inbound_remark(DEFAULT_XHTTP_V6_TAG, flag=resolved_flag),
        'enable': True,
        'listen': norm_v6,
        'port': p_xhttp,
        'protocol': 'vless',
        'settings': {'clients': [], 'decryption': 'none'},
        'streamSettings': {
            'network': 'xhttp',
            'security': 'reality',
            'realitySettings': _reality_settings(),
            'xhttpSettings': xhttp_settings,
        },
        'sniffing': {'enabled': False, 'destOverride': []},
        'shareAddrStrategy': 'custom',
        'shareAddr': norm_v6,
        'disableFlow': True,
        'subSortIndex': sub_sort_order.DEFAULT_TAG_ORDER[DEFAULT_XHTTP_V6_TAG],
        'expiryTime': 0,
        'up': 0,
        'down': 0,
        'total': 0,
    }
    xhttp_client = {
        'id': str(uuid.uuid4()),
        'email': xhttp_email,
        'flow': '',
        'enable': True,
        'expiryTime': 0,
        'totalGB': 0,
        'subId': xhttp_sub_id,
    }

    ovpn_udp_spec = _build_openvpn_v6_spec(
        tag=DEFAULT_OVPN_UDP_V6_TAG,
        proto='udp6',
        port=p_ovpn_udp,
        norm_v6=norm_v6,
        subnet_v4=ovpn_udp_subnet,
        subnet_v6=ovpn_udp_subnet6,
        email=ovpn_udp_email,
        sub_id=ovpn_udp_sub_id,
        resolved_flag=resolved_flag,
    )
    ovpn_tcp_spec = _build_openvpn_v6_spec(
        tag=DEFAULT_OVPN_TCP_V6_TAG,
        proto='tcp6-server',
        port=p_ovpn_tcp,
        norm_v6=norm_v6,
        subnet_v4=ovpn_tcp_subnet,
        subnet_v6=ovpn_tcp_subnet6,
        email=ovpn_tcp_email,
        sub_id=ovpn_tcp_sub_id,
        resolved_flag=resolved_flag,
    )

    tt_hostname = str(domain or '').strip() or norm_v6
    tt_inbound = {
        'tag': DEFAULT_TRUSTTUNNEL_V6_TAG,
        'remark': vps_geo_remark.format_inbound_remark(DEFAULT_TRUSTTUNNEL_V6_TAG, flag=resolved_flag),
        'enable': True,
        'listen': norm_v6,
        'port': p_tt,
        'protocol': 'trusttunnel',
        'settings': {
            'hostname': tt_hostname,
            'upstreamProtocol': 'http2',
            'listenProtocolsMode': 'both',
            'tlsProfile': 'chrome',
            'antiDpi': True,
            'tlsAuthType': 'client_random_auth_key',
            'clientRandomAuthKey': secrets.token_hex(16),
            'dns': list(DEFAULT_OVPN_DNS4),
            'hasIpv6': True,
            'tlsMode': 'auto',
            'clients': [],
        },
        'streamSettings': '',
        'sniffing': '{}',
        'shareAddrStrategy': 'listen',
        'shareAddr': '',
        'subSortIndex': sub_sort_order.DEFAULT_TAG_ORDER[DEFAULT_TRUSTTUNNEL_V6_TAG],
        'expiryTime': 0,
        'up': 0,
        'down': 0,
        'total': 0,
    }
    tt_client = {
        'id': tt_email,
        'email': tt_email,
        'username': tt_email,
        'password': secrets.token_urlsafe(24),
        'enable': True,
        'expiryTime': 0,
        'totalGB': 0,
        'subId': tt_sub_id,
    }

    return [
        {'tag': DEFAULT_VISION_V6_TAG, 'inbound': vision_inbound, 'client': vision_client},
        {'tag': DEFAULT_XHTTP_V6_TAG, 'inbound': xhttp_inbound, 'client': xhttp_client},
        ovpn_udp_spec,
        ovpn_tcp_spec,
        {'tag': DEFAULT_TRUSTTUNNEL_V6_TAG, 'inbound': tt_inbound, 'client': tt_client},
    ]


def _is_tcp_and_udp_ipv6_inbound(tag: str, row: dict | None = None) -> bool:
    if tag in IPV6_TCP_AND_UDP_TAGS:
        return True
    return isinstance(row, dict) and str(row.get('protocol') or '').lower() == 'trusttunnel'


def _is_udp_ipv6_inbound(tag: str, row: dict | None = None) -> bool:
    if tag in IPV6_UDP_TAGS:
        return True
    if isinstance(row, dict) and str(row.get('protocol') or '').lower() == 'openvpn':
        proto = str(_json_obj(row.get('settings')).get('proto') or '').strip().lower()
        return proto.startswith('udp')
    return False


def provision_ipv6_inbounds(
    api,
    *,
    address6: str,
    domain: str = '',
    vision_port: int = DEFAULT_VISION_V6_PORT,
    xhttp_port: int = DEFAULT_XHTTP_V6_PORT,
    ovpn_udp_port: int = DEFAULT_OVPN_UDP_V6_PORT,
    ovpn_tcp_port: int = DEFAULT_OVPN_TCP_V6_PORT,
    trusttunnel_port: int = DEFAULT_TRUSTTUNNEL_V6_PORT,
    xray_bin: Path | None = DEFAULT_XRAY_BIN,
    run_cmd_fn=None,
    vps_flag: str | None = None,
    sub_id: str | None = None,
    apply_firewall: bool = False,
    firewall_kwargs: dict | None = None,
    allow_documentation: bool = False,
) -> dict:
    """Idempotently create dedicated IPv6 starter inbounds and attach starter clients via Panel API."""
    norm_v6 = _validate_ipv6_listen(address6, allow_documentation=allow_documentation)
    existing_inbounds = list(api.call('inbounds/list') or [])
    existing_clients = list(api.call('clients/list') or [])

    by_tag = {str(r.get('tag') or ''): r for r in existing_inbounds if isinstance(r, dict)}
    client_entries = _parse_client_entries(existing_clients)
    existing_emails = {email for email, _, _ in client_entries if email}
    existing_sub_ids = {sid for _, sid, _ in client_entries if sid}
    by_sub_id = {sid: (email, ib_ids) for email, sid, ib_ids in client_entries if sid and email}
    by_email_lower = {email.casefold(): (email, sid, ib_ids) for email, sid, ib_ids in client_entries if email}

    target_existing_client = by_sub_id.get(sub_id.strip()) if isinstance(sub_id, str) and sub_id.strip() else None

    missing_tags = [tag for tag in IPV6_INBOUND_TAGS if tag not in by_tag]
    created_items: list[dict] = []
    preserved_items: list[dict] = []
    attached_items: list[dict] = []
    active_tcp_ports: list[int] = []
    active_udp_ports: list[int] = []
    tag_to_id: dict[str, int] = {}
    tag_has_clients: dict[str, bool] = {}

    for tag in IPV6_INBOUND_TAGS:
        if tag in by_tag:
            row = by_tag[tag]
            ib_id = int(row['id'])
            port = int(row.get('port') or 0)
            if port:
                if _is_tcp_and_udp_ipv6_inbound(tag, row):
                    active_tcp_ports.append(port)
                    active_udp_ports.append(port)
                elif _is_udp_ipv6_inbound(tag, row):
                    active_udp_ports.append(port)
                else:
                    active_tcp_ports.append(port)
            tag_to_id[tag] = ib_id
            tag_has_clients[tag] = _inbound_has_clients(row, ib_id, client_entries)
            preserved_items.append({
                'id': ib_id,
                'tag': tag,
                'port': port,
                'listen': row.get('listen'),
                'remark': row.get('remark'),
            })

    need_specs = bool(missing_tags) or (
        target_existing_client is None
        and any(not tag_has_clients.get(tag, False) for tag in tag_to_id)
    )
    specs_by_tag: dict[str, dict] = {}
    if need_specs:
        specs = build_ipv6_inbound_specs(
            address6=norm_v6,
            domain=domain,
            existing_inbounds=existing_inbounds,
            existing_emails=existing_emails,
            existing_sub_ids=existing_sub_ids,
            vision_port=vision_port,
            xhttp_port=xhttp_port,
            ovpn_udp_port=ovpn_udp_port,
            ovpn_tcp_port=ovpn_tcp_port,
            trusttunnel_port=trusttunnel_port,
            xray_bin=xray_bin,
            run_cmd_fn=run_cmd_fn,
            vps_flag=vps_flag,
            sub_id=None if target_existing_client else sub_id,
            allow_documentation=allow_documentation,
        )
        specs_by_tag = {spec['tag']: spec for spec in specs}

    created_by_tag: dict[str, dict] = {}
    for tag in missing_tags:
        spec = specs_by_tag[tag]
        payload = copy.deepcopy(spec['inbound'])
        created = api.call('inbounds/add', payload)
        inbound_id = int(created['id'])
        rank = sub_sort_order.DEFAULT_TAG_ORDER.get(tag)
        if rank is not None:
            api.call(sub_sort_order.SUB_SORT_ROUTE.format(id=inbound_id), {'subSortIndex': rank})
        if _is_tcp_and_udp_ipv6_inbound(tag, payload):
            active_tcp_ports.append(int(payload['port']))
            active_udp_ports.append(int(payload['port']))
        elif _is_udp_ipv6_inbound(tag, payload):
            active_udp_ports.append(int(payload['port']))
        else:
            active_tcp_ports.append(int(payload['port']))
        tag_to_id[tag] = inbound_id
        tag_has_clients[tag] = False
        item = {
            'id': inbound_id,
            'tag': tag,
            'port': int(payload['port']),
            'listen': payload['listen'],
            'remark': payload['remark'],
            'email': '',
            'subSortIndex': rank,
        }
        if payload.get('protocol') == 'openvpn':
            ovpn_cfg = _json_obj(payload.get('settings'))
            item['proto'] = ovpn_cfg.get('proto')
            item['subnet'] = ovpn_cfg.get('subnet')
            item['subnetIpv6'] = ovpn_cfg.get('subnetIpv6')
            item['tun'] = f'tun-ovpn-{inbound_id}'
        created_items.append(item)
        created_by_tag[tag] = item

    if target_existing_client is not None:
        target_email, attached_ids = target_existing_client
        missing_attach_ids = [
            tag_to_id[tag] for tag in IPV6_INBOUND_TAGS
            if tag in tag_to_id and tag_to_id[tag] not in attached_ids
        ]
        if missing_attach_ids:
            api.call(
                f'clients/{urllib.parse.quote(target_email, safe="")}/attach',
                {'inboundIds': missing_attach_ids},
            )
            for tag in IPV6_INBOUND_TAGS:
                ib_id = tag_to_id.get(tag)
                if ib_id in missing_attach_ids:
                    if tag in created_by_tag:
                        created_by_tag[tag]['email'] = target_email
                    attached_items.append({'inboundId': ib_id, 'tag': tag, 'email': target_email})
    else:
        default_emails = {
            DEFAULT_VISION_V6_TAG: DEFAULT_VISION_V6_EMAIL,
            DEFAULT_XHTTP_V6_TAG: DEFAULT_XHTTP_V6_EMAIL,
            DEFAULT_OVPN_UDP_V6_TAG: DEFAULT_OVPN_UDP_V6_EMAIL,
            DEFAULT_OVPN_TCP_V6_TAG: DEFAULT_OVPN_TCP_V6_EMAIL,
            DEFAULT_TRUSTTUNNEL_V6_TAG: DEFAULT_TRUSTTUNNEL_V6_EMAIL,
        }
        for tag in IPV6_INBOUND_TAGS:
            ib_id = tag_to_id.get(tag)
            if ib_id is None or tag_has_clients.get(tag, False):
                continue
            default_email = default_emails[tag]
            existing_match = by_email_lower.get(default_email.casefold())
            if existing_match is not None and tag not in created_by_tag:
                ex_email, _, ex_ib_ids = existing_match
                if ib_id not in ex_ib_ids:
                    api.call(
                        f'clients/{urllib.parse.quote(ex_email, safe="")}/attach',
                        {'inboundIds': [ib_id]},
                    )
                    ex_ib_ids.add(ib_id)
                    attached_items.append({'inboundId': ib_id, 'tag': tag, 'email': ex_email})
            else:
                client_payload = copy.deepcopy(specs_by_tag[tag]['client'])
                api.call('clients/add', {'client': client_payload, 'inboundIds': [ib_id]})
                c_email = client_payload['email']
                by_email_lower[c_email.casefold()] = (c_email, client_payload['subId'], {ib_id})
                if tag in created_by_tag:
                    created_by_tag[tag]['email'] = c_email
                else:
                    attached_items.append({'inboundId': ib_id, 'tag': tag, 'email': c_email})

    sorted_tcp_ports = sorted(set(active_tcp_ports))
    sorted_udp_ports = sorted(set(active_udp_ports))
    all_ports = sorted(set(sorted_tcp_ports + sorted_udp_ports))

    firewall_result = None
    if apply_firewall and all_ports:
        fw_args = dict(firewall_kwargs or {})
        fw_args.setdefault('ipv6_enabled', True)
        fw_args['ipv6_tcp_ports'] = sorted_tcp_ports
        fw_args['ipv6_udp_ports'] = sorted_udp_ports
        firewall_result = dualstack.ensure_firewall_and_forwarding(**fw_args)

    return {
        'status': 'created' if created_items else ('repaired' if attached_items else 'unchanged'),
        'address6': norm_v6,
        'created': created_items,
        'preserved': preserved_items,
        'attached': attached_items,
        'ports': all_ports,
        'tcpPorts': sorted_tcp_ports,
        'udpPorts': sorted_udp_ports,
        'firewall': firewall_result,
    }


def provision_ipv6_inbounds_from_state(
    *,
    panel_state_file: Path = DEFAULT_PANEL_STATE_FILE,
    address6: str | None = None,
    domain: str = '',
    sub_domain: str = '',
    vision_port: int = DEFAULT_VISION_V6_PORT,
    xhttp_port: int = DEFAULT_XHTTP_V6_PORT,
    ovpn_udp_port: int = DEFAULT_OVPN_UDP_V6_PORT,
    ovpn_tcp_port: int = DEFAULT_OVPN_TCP_V6_PORT,
    trusttunnel_port: int = DEFAULT_TRUSTTUNNEL_V6_PORT,
    xray_bin: Path | None = DEFAULT_XRAY_BIN,
    apply_firewall: bool = True,
    write_state: bool = True,
    dualstack_state_file: Path = dualstack.DEFAULT_STATE_FILE,
    expose_legacy_ports: bool = False,
    udp_443_hysteria2: bool = True,
    hy2_port: int = 24443,
) -> dict:
    """Resolve global IPv6 (when omitted), connect to Panel API, and provision IPv6 inbounds."""
    state_path = path_safety.safe_confined_path(panel_state_file)
    if state_path.is_symlink() or not state_path.is_file():
        raise Ipv6InboundError(f'missing panel state file: {state_path}')
    panel_state = json.loads(state_path.read_text(encoding='utf-8'))
    eff_domain = domain or str(panel_state.get('domain') or panel_state.get('decoyDomain') or '').strip()

    resolved_v6 = address6
    decision = None
    if not resolved_v6:
        if eff_domain:
            decision = dualstack.resolve_ipv6_mode(
                'enable',
                eff_domain,
                sub_domain or None,
                None,
            )
            resolved_v6 = decision.public_ipv6
        else:
            hosts = dualstack.detect_host_ipv6()
            if not hosts:
                raise Ipv6InboundError('--ipv6 enable: no global IPv6 address on host')
            resolved_v6 = hosts[0]
            decision = dualstack.DualStackDecision(
                requested_mode='enable',
                enabled=True,
                public_ipv6=resolved_v6,
                reason='dual-stack active',
                status_line=f'IPv6 Mode: enabled ({resolved_v6})',
            )
    else:
        norm = _validate_ipv6_listen(resolved_v6)
        resolved_v6 = norm
        decision = dualstack.DualStackDecision(
            requested_mode='enable',
            enabled=True,
            public_ipv6=norm,
            reason='dual-stack active',
            status_line=f'IPv6 Mode: enabled ({norm})',
        )

    api = panel_api_mod.PanelAPI(panel_state)
    result = provision_ipv6_inbounds(
        api,
        address6=resolved_v6,
        domain=eff_domain,
        vision_port=vision_port,
        xhttp_port=xhttp_port,
        ovpn_udp_port=ovpn_udp_port,
        ovpn_tcp_port=ovpn_tcp_port,
        trusttunnel_port=trusttunnel_port,
        xray_bin=xray_bin,
        apply_firewall=apply_firewall,
        firewall_kwargs={
            'ipv6_enabled': True,
            'udp_443_hysteria2': udp_443_hysteria2,
            'hy2_port': hy2_port,
            'expose_legacy_ports': expose_legacy_ports,
        },
    )

    if write_state and decision is not None:
        dualstack.write_dualstack_state(
            decision,
            state_file=dualstack_state_file,
            domain=eff_domain or None,
            sub_domain=sub_domain or None,
            udp_443_hysteria2=udp_443_hysteria2,
            hy2_port=hy2_port,
            expose_legacy_ports=expose_legacy_ports,
            ipv6_tcp_ports=result['tcpPorts'],
            ipv6_udp_ports=result['udpPorts'],
        )
    return result
