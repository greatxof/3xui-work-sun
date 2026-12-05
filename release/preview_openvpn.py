#!/usr/bin/env python3
"""Host-managed OpenVPN (Error-Free) inbound provisioner and .ovpn exporter."""
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import socket
import subprocess
import time
import urllib.error
import urllib.parse
import urllib.request

try:
    import path_safety
    import preview_panel_api
    import recovery_journal
    import vps_geo_remark
except ImportError:  # pragma: no cover
    from release import path_safety
    from release import preview_panel_api
    from release import recovery_journal
    from release import vps_geo_remark

OPENVPN_PROTOCOL = 'openvpn'
OPENVPN_DEFAULT_PORT = 41194
OPENVPN_DEFAULT_SUBNET = str(ipaddress.IPv4Network((int.from_bytes((10, 8, 0, 0), 'big'), 24)))
OPENVPN_DEFAULT_DNS = [
    str(ipaddress.IPv4Address(bytes((1, 1, 1, 1)))),
    str(ipaddress.IPv4Address(bytes((8, 8, 8, 8)))),
]
OPENVPN_DEFAULT_TLS_MODE = 'tls-crypt'
OPENVPN_DEFAULT_CIPHERS = 'AES-128-GCM:AES-256-GCM:CHACHA20-POLY1305'
OPENVPN_DEFAULT_CLIENT_EMAIL = 'starter-openvpn'
DEFAULT_PANEL_STATE_FILE = Path('/var/lib/3xui-pro-fork/preview-panel.json')
OPENVPN_RESERVED_PORTS = frozenset({
    22, 53, 80, 443, 2053, 2096, 8443, 9443, 10443,
    18080, 18443, 19440, 19441, 19443, 19444,
    20443, 20444, 21194, 21195, 24443, 29177, 51820,
})
_CLIENT_EMAIL_RE = re.compile(r'^[A-Za-z0-9._@+-]{1,128}$')
_SUB_ID_RE = re.compile(r'^[A-Za-z0-9_-]{4,128}$')
_DOMAIN_OR_HOST_RE = re.compile(r'^[A-Za-z0-9][A-Za-z0-9.:_-]{0,252}$')
_DEFAULT_WEB_PORT = 2053


class OpenVPNProvisionError(RuntimeError):
    """Raised when OpenVPN (Error-Free) provisioning or export fails."""


def validate_port(port: int) -> int:
    if isinstance(port, bool) or not isinstance(port, int) or not 1024 <= port <= 65535:
        raise OpenVPNProvisionError(f'OpenVPN UDP port must be an integer in 1024..65535, got {port!r}')
    if port in OPENVPN_RESERVED_PORTS:
        raise OpenVPNProvisionError(f'OpenVPN UDP port {port} collides with a reserved stack port')
    return port


def validate_subnet(subnet: str) -> str:
    try:
        net = ipaddress.ip_network(str(subnet or '').strip(), strict=True)
    except ValueError as exc:
        raise OpenVPNProvisionError(f'invalid OpenVPN IPv4 CIDR subnet: {subnet!r}') from exc
    if net.version != 4 or not 16 <= net.prefixlen <= 30:
        raise OpenVPNProvisionError(f'OpenVPN subnet must be IPv4 /16../30, got {net}')
    return str(net)


def validate_client_email(email: str) -> str:
    val = str(email or '').strip()
    if not val or '..' in val or not _CLIENT_EMAIL_RE.fullmatch(val):
        raise OpenVPNProvisionError(f'invalid OpenVPN starter client email: {email!r}')
    return val


def validate_share_host(host: str) -> str:
    val = str(host or '').strip()
    if not val or '..' in val or not _DOMAIN_OR_HOST_RE.fullmatch(val):
        raise OpenVPNProvisionError(f'invalid OpenVPN share host: {host!r}')
    return val


def _default_udp_port_probe(port: int) -> bool:
    if shutil.which('ss'):
        res = subprocess.run(
            ['ss', '-H', '-lun', f'sport = :{port}'],
            capture_output=True,
            text=True,
            timeout=5,
        )
        if res.returncode == 0 and res.stdout.strip():
            return False
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.bind(('', port))
        return True
    except OSError:
        return False


def is_udp_port_free(port: int, *, probe_fn=None) -> bool:
    checker = probe_fn or _default_udp_port_probe
    return bool(checker(port))


def select_free_udp_port(
    preferred_port: int = OPENVPN_DEFAULT_PORT,
    *,
    explicit_port: bool = False,
    used_ports=(),
    probe_fn=None,
) -> int:
    start = validate_port(int(preferred_port))
    blocked = set(OPENVPN_RESERVED_PORTS) | {int(p) for p in used_ports if isinstance(p, int)}

    if explicit_port:
        if start in blocked or not is_udp_port_free(start, probe_fn=probe_fn):
            raise OpenVPNProvisionError(f'requested OpenVPN UDP port {start} is already in use or reserved')
        return start

    if start not in blocked and is_udp_port_free(start, probe_fn=probe_fn):
        return start

    for cand in range(start + 1, min(65536, start + 200)):
        if cand not in blocked and is_udp_port_free(cand, probe_fn=probe_fn):
            return cand
    raise OpenVPNProvisionError(f'no free OpenVPN UDP port found starting near {start}')


def build_openvpn_inbound_payload(
    *,
    port: int,
    share_host: str,
    subnet: str = OPENVPN_DEFAULT_SUBNET,
    dns: list[str] | tuple[str, ...] = OPENVPN_DEFAULT_DNS,
    tls_mode: str = OPENVPN_DEFAULT_TLS_MODE,
    data_ciphers: str = OPENVPN_DEFAULT_CIPHERS,
    remark: str | None = None,
    client_email: str = OPENVPN_DEFAULT_CLIENT_EMAIL,
    country_code: str | None = None,
    flag: str | None = None,
    sub_id: str | None = None,
) -> dict:
    validated_port = validate_port(int(port))
    validated_host = validate_share_host(share_host)
    validated_subnet = validate_subnet(subnet)
    validated_email = validate_client_email(client_email)
    mode = str(tls_mode or OPENVPN_DEFAULT_TLS_MODE).strip().lower()
    if mode not in ('tls-crypt', 'tls-auth'):
        raise OpenVPNProvisionError(f'unsupported OpenVPN tlsMode: {tls_mode!r}')

    if sub_id is None:
        resolved_sub = secrets.token_hex(8)
    else:
        resolved_sub = str(sub_id).strip()
        if not _SUB_ID_RE.fullmatch(resolved_sub):
            raise OpenVPNProvisionError('invalid OpenVPN client subId')

    resolved_remark = remark or vps_geo_remark.format_inbound_remark(
        'OPENVPN',
        country_code=country_code,
        flag=flag,
    )
    cleaned_dns = [str(ipaddress.ip_address(str(item).strip())) for item in dns if str(item).strip()]
    if not cleaned_dns:
        cleaned_dns = list(OPENVPN_DEFAULT_DNS)

    settings_obj = {
        'subnet': validated_subnet,
        'dns': cleaned_dns,
        'tlsMode': mode,
        'dataCiphers': str(data_ciphers or OPENVPN_DEFAULT_CIPHERS).strip(),
        'clients': [
            {
                'id': validated_email,
                'email': validated_email,
                'enable': True,
                'subId': resolved_sub,
                'totalGB': 0,
                'expiryTime': 0,
                'limitIp': 0,
            }
        ],
    }

    return {
        'tag': f'ovpn-{validated_port}-udp',
        'remark': resolved_remark,
        'enable': True,
        'listen': '',
        'port': validated_port,
        'protocol': OPENVPN_PROTOCOL,
        'settings': json.dumps(settings_obj, ensure_ascii=False),
        'streamSettings': '',
        'sniffing': '{}',
        'shareAddrStrategy': 'custom',
        'shareAddr': validated_host,
    }


def _load_panel_api(panel_state_file: Path):
    safe_state = path_safety.safe_confined_path(panel_state_file)
    if safe_state.is_symlink() or not safe_state.is_file():
        raise OpenVPNProvisionError(f'missing panel state file: {safe_state}')
    state = json.loads(safe_state.read_text(encoding='utf-8'))
    return preview_panel_api.PanelAPI(state), state


def _wait_for_openvpn_unit(unit_name: str, *, run_cmd_fn=None, timeout: float = 5.0) -> str:
    runner = run_cmd_fn or (
        lambda args: subprocess.run(list(args), capture_output=True, text=True, timeout=5)
    )
    deadline = time.monotonic() + timeout
    last_state = 'unknown'
    while True:
        res = runner(['systemctl', 'is-active', unit_name])
        last_state = (res.stdout or '').strip() or 'unknown'
        if res.returncode == 0 and last_state == 'active':
            return 'active'
        if time.monotonic() >= deadline:
            return last_state
        time.sleep(0.5)


def _atomic_write_text(path: Path, text: str, *, mode: int = 0o600) -> None:
    if path.is_symlink():
        raise OpenVPNProvisionError(f'refusing to overwrite symlink: {path}')
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    tmp = path.parent / f'.{path.name}.ovpn-{secrets.token_hex(6)}'
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, 'O_NOFOLLOW', 0)
    fd = os.open(tmp, flags, mode)
    try:
        with os.fdopen(fd, 'wb') as handle:
            fd = -1
            if os.name == 'posix':
                os.fchmod(handle.fileno(), mode)
            handle.write(text.encode('utf-8'))
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, path)
        recovery_journal.sync_directory(path.parent)
    finally:
        if fd >= 0:
            os.close(fd)
        if tmp.exists():
            tmp.unlink()


def export_client_ovpn(
    api,
    inbound_id: int,
    email: str,
    *,
    out_path: Path | None = None,
) -> dict:
    safe_email = validate_client_email(email)
    encoded_email = urllib.parse.quote(safe_email, safe='')
    port = int(getattr(api, 'port', _DEFAULT_WEB_PORT) or _DEFAULT_WEB_PORT)
    url = f'http://127.0.0.1:{port}{api.path}panel/api/inbounds/{int(inbound_id)}/ovpn/{encoded_email}'
    request = urllib.request.Request(
        url,
        headers={
            'Host': api.domain,
            'Authorization': 'Bearer ' + api.token,
        },
    )
    try:
        with api.opener.open(request, timeout=getattr(api, 'timeout', 20)) as response:
            if response.status != 200:
                raise OpenVPNProvisionError(f'panel returned HTTP {response.status} for .ovpn export')
            disposition = str(response.headers.get('Content-Disposition') or '')
            profile = response.read().decode('utf-8')
    except (OSError, ValueError, urllib.error.URLError) as exc:
        raise OpenVPNProvisionError(f'failed to export .ovpn profile: {exc}') from exc

    if 'client' not in profile or '<ca>' not in profile:
        raise OpenVPNProvisionError('exported .ovpn payload is missing OpenVPN client directives')

    written_path = None
    if out_path is not None:
        safe_out = path_safety.safe_confined_path(out_path)
        _atomic_write_text(safe_out, profile, mode=0o600)
        written_path = str(safe_out)

    return {
        'email': safe_email,
        'contentDisposition': disposition,
        'asciiFilename': disposition.isascii() if disposition else True,
        'outPath': written_path,
        'bytes': len(profile.encode('utf-8')),
    }


_IPV6_OPENVPN_TAGS = frozenset({'OPENVPN-UDP-IPV6', 'OPENVPN-TCP-IPV6'})


def _is_ipv6_openvpn_row(row: dict) -> bool:
    if str(row.get('tag') or '') in _IPV6_OPENVPN_TAGS:
        return True
    raw = row.get('settings')
    if isinstance(raw, str) and raw.strip():
        try:
            settings = json.loads(raw)
        except ValueError:
            settings = {}
    elif isinstance(raw, dict):
        settings = raw
    else:
        settings = {}
    proto = str(settings.get('proto') or '').strip().lower()
    return proto in ('udp6', 'tcp6-server', 'tcp6')


def _find_existing_openvpn(rows: list[dict]) -> dict | None:
    for row in rows:
        if isinstance(row, dict) and str(row.get('protocol') or '').lower() == OPENVPN_PROTOCOL:
            if _is_ipv6_openvpn_row(row):
                continue
            return row
    return None


def _extract_first_client_email(row: dict) -> str | None:
    raw = row.get('settings')
    settings = json.loads(raw) if isinstance(raw, str) and raw.strip() else (raw or {})
    clients = settings.get('clients') or []
    if clients and isinstance(clients[0], dict):
        return clients[0].get('email')
    return None


def provision_openvpn_inbound(
    *,
    api=None,
    panel_state_file: Path = DEFAULT_PANEL_STATE_FILE,
    port: int = OPENVPN_DEFAULT_PORT,
    explicit_port: bool = False,
    share_host: str | None = None,
    subnet: str = OPENVPN_DEFAULT_SUBNET,
    client_email: str = OPENVPN_DEFAULT_CLIENT_EMAIL,
    out_ovpn_path: Path | None = None,
    country_code: str | None = None,
    flag: str | None = None,
    probe_fn=None,
    verify_systemd: bool = True,
    run_cmd_fn=None,
) -> dict:
    """Idempotently provision the starter OpenVPN (Error-Free) inbound and export .ovpn."""
    state = {}
    if api is None:
        api, state = _load_panel_api(panel_state_file)
    rows = api.call('inbounds/list') or []

    existing = _find_existing_openvpn(rows)
    if existing is not None:
        ib_id = int(existing['id'])
        existing_email = _extract_first_client_email(existing) or client_email
        return {
            'status': 'ALREADY_EXISTS',
            'created': False,
            'inboundId': ib_id,
            'port': int(existing.get('port') or port),
            'remark': existing.get('remark'),
            'service': f'x-ui-openvpn@{ib_id}.service',
            'clientEmail': existing_email,
            'ovpnEndpoint': f'panel/api/inbounds/{ib_id}/ovpn/{existing_email}',
            'ovpnFile': None,
        }

    resolved_host = share_host or state.get('domain') or state.get('public_address') or getattr(api, 'domain', '')
    used_ports = {int(r['port']) for r in rows if isinstance(r, dict) and isinstance(r.get('port'), int)}
    chosen_port = select_free_udp_port(
        port,
        explicit_port=explicit_port,
        used_ports=used_ports,
        probe_fn=probe_fn,
    )
    payload = build_openvpn_inbound_payload(
        port=chosen_port,
        share_host=resolved_host,
        subnet=subnet,
        client_email=client_email,
        country_code=country_code,
        flag=flag,
    )
    created = api.call('inbounds/add', payload) or {}
    inbound_id = int(created.get('id') or 0)
    if inbound_id <= 0:
        refreshed = _find_existing_openvpn(api.call('inbounds/list') or [])
        if refreshed is None or not refreshed.get('id'):
            raise OpenVPNProvisionError('OpenVPN inbound added via API but missing from inbounds/list')
        inbound_id = int(refreshed['id'])

    unit_name = f'x-ui-openvpn@{inbound_id}.service'
    unit_state = 'skipped'
    if verify_systemd:
        unit_state = _wait_for_openvpn_unit(unit_name, run_cmd_fn=run_cmd_fn)
        if unit_state != 'active':
            raise OpenVPNProvisionError(f'{unit_name} did not reach active state (state={unit_state})')

    ovpn_export = None
    if out_ovpn_path is not None:
        ovpn_export = export_client_ovpn(api, inbound_id, client_email, out_path=out_ovpn_path)

    return {
        'status': 'CREATED',
        'created': True,
        'inboundId': inbound_id,
        'port': chosen_port,
        'subnet': validate_subnet(subnet),
        'remark': payload['remark'],
        'service': unit_name,
        'serviceState': unit_state,
        'clientEmail': client_email,
        'ovpnEndpoint': f'panel/api/inbounds/{inbound_id}/ovpn/{client_email}',
        'ovpnFile': ovpn_export['outPath'] if ovpn_export else None,
        'ovpnExport': ovpn_export,
    }
