#!/usr/bin/env python3
"""Host-managed TrustTunnel inbound provisioner and .toml / tt:// exporter."""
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

TRUSTTUNNEL_PROTOCOL = 'trusttunnel'
TRUSTTUNNEL_DEFAULT_PORT = 28443
TRUSTTUNNEL_IPV6_DEFAULT_PORT = 28444
TRUSTTUNNEL_DEFAULT_UPSTREAM = 'http2'
TRUSTTUNNEL_DEFAULT_TLS_PROFILE = 'chrome'
TRUSTTUNNEL_DEFAULT_CLIENT_EMAIL = 'starter-trusttunnel'
TRUSTTUNNEL_DEFAULT_DNS = [
    str(ipaddress.IPv4Address(bytes((1, 1, 1, 1)))),
    str(ipaddress.IPv4Address(bytes((8, 8, 8, 8)))),
]
_LOOPBACK_IPV4 = str(ipaddress.IPv4Address(bytes((127, 0, 0, 1))))
DEFAULT_PANEL_STATE_FILE = Path('/var/lib/3xui-pro-fork/preview-panel.json')

TRUSTTUNNEL_RESERVED_PORTS = frozenset({
    22, 53, 80, 443, 2053, 2096, 8443, 9443, 10443,
    18080, 18443, 19440, 19441, 19443, 19444,
    20443, 20444, 21194, 21195, 24443, 29177, 41194, 51820,
})
TRUSTTUNNEL_VALID_TLS_PROFILES = frozenset({
    'chrome',
    'chrome_canary',
    'safari',
    'firefox',
    'okhttp',
    'openssl',
    'boringssl',
})
TRUSTTUNNEL_VALID_UPSTREAMS = frozenset({'http2', 'http3'})
_CLIENT_EMAIL_RE = re.compile(r'^[A-Za-z0-9._@+-]{1,128}$')
_SUB_ID_RE = re.compile(r'^[A-Za-z0-9_-]{4,128}$')
_DOMAIN_OR_HOST_RE = re.compile(r'^[A-Za-z0-9][A-Za-z0-9.:_-]{0,252}$')
_DEFAULT_WEB_PORT = 2053
_IPV6_TRUSTTUNNEL_TAGS = frozenset({'TRUSTTUNNEL-IPV6'})


class TrustTunnelProvisionError(RuntimeError):
    """Raised when TrustTunnel provisioning or export fails."""


def validate_port(port: int) -> int:
    if isinstance(port, bool) or not isinstance(port, int) or not 1024 <= port <= 65535:
        raise TrustTunnelProvisionError(f'TrustTunnel port must be an integer in 1024..65535, got {port!r}')
    if port in TRUSTTUNNEL_RESERVED_PORTS:
        raise TrustTunnelProvisionError(f'TrustTunnel port {port} collides with a reserved stack port')
    return port


def validate_client_email(email: str) -> str:
    val = str(email or '').strip()
    if not val or '..' in val or not _CLIENT_EMAIL_RE.fullmatch(val):
        raise TrustTunnelProvisionError(f'invalid TrustTunnel starter client email: {email!r}')
    return val


def validate_share_host(host: str) -> str:
    val = str(host or '').strip().strip('[]')
    if not val or '..' in val:
        raise TrustTunnelProvisionError(f'invalid TrustTunnel share host: {host!r}')
    try:
        ipaddress.ip_address(val)
        return val
    except ValueError:
        pass
    if not _DOMAIN_OR_HOST_RE.fullmatch(val):
        raise TrustTunnelProvisionError(f'invalid TrustTunnel share host: {host!r}')
    return val


def _ss_listening_ports() -> set[int]:
    ports: set[int] = set()
    if not shutil.which('ss'):
        return ports
    for flag in ('-ltnp', '-lunp'):
        res = subprocess.run(
            ['ss', '-H', flag],
            capture_output=True,
            text=True,
            timeout=5,
        )
        if res.returncode != 0:
            continue
        for line in res.stdout.splitlines():
            parts = line.split()
            if len(parts) < 4:
                continue
            local = parts[3]
            if ':' in local:
                port_str = local.rsplit(':', 1)[-1]
                if port_str.isdigit():
                    ports.add(int(port_str))
    return ports


def _default_tcp_udp_port_probe(port: int) -> bool:
    if port in _ss_listening_ports():
        return False
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as tcp_sock:
            tcp_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            tcp_sock.bind(('', port))
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp_sock:
            udp_sock.bind(('', port))
        return True
    except OSError:
        return False


def is_port_free(port: int, *, probe_fn=None) -> bool:
    checker = probe_fn or _default_tcp_udp_port_probe
    return bool(checker(port))


def select_free_port(
    preferred_port: int = TRUSTTUNNEL_DEFAULT_PORT,
    *,
    explicit_port: bool = False,
    used_ports=(),
    probe_fn=None,
) -> int:
    start = validate_port(int(preferred_port))
    blocked = set(TRUSTTUNNEL_RESERVED_PORTS) | {int(p) for p in used_ports if isinstance(p, int)}

    if explicit_port:
        if start in blocked or not is_port_free(start, probe_fn=probe_fn):
            raise TrustTunnelProvisionError(f'requested TrustTunnel port {start} is already in use or reserved')
        return start

    if start not in blocked and is_port_free(start, probe_fn=probe_fn):
        return start

    for cand in range(start + 1, min(65536, start + 200)):
        if cand not in blocked and is_port_free(cand, probe_fn=probe_fn):
            return cand
    raise TrustTunnelProvisionError(f'no free TrustTunnel TCP+UDP port found starting near {start}')


def build_trusttunnel_inbound_payload(
    *,
    port: int,
    share_host: str,
    hostname: str | None = None,
    upstream_protocol: str = TRUSTTUNNEL_DEFAULT_UPSTREAM,
    tls_profile: str = TRUSTTUNNEL_DEFAULT_TLS_PROFILE,
    anti_dpi: bool = False,
    dns: list[str] | tuple[str, ...] = TRUSTTUNNEL_DEFAULT_DNS,
    remark: str | None = None,
    client_email: str = TRUSTTUNNEL_DEFAULT_CLIENT_EMAIL,
    country_code: str | None = None,
    flag: str | None = None,
    sub_id: str | None = None,
    listen: str = '',
    tag: str | None = None,
    has_ipv6: bool = True,
) -> dict:
    validated_port = validate_port(int(port))
    validated_host = validate_share_host(share_host)
    validated_email = validate_client_email(client_email)

    upstream = str(upstream_protocol or TRUSTTUNNEL_DEFAULT_UPSTREAM).strip().lower()
    if upstream not in TRUSTTUNNEL_VALID_UPSTREAMS:
        raise TrustTunnelProvisionError(f'unsupported TrustTunnel upstreamProtocol: {upstream_protocol!r}')

    profile = str(tls_profile or TRUSTTUNNEL_DEFAULT_TLS_PROFILE).strip().lower()
    if profile not in TRUSTTUNNEL_VALID_TLS_PROFILES:
        raise TrustTunnelProvisionError(f'unsupported TrustTunnel tlsProfile: {tls_profile!r}')

    if sub_id is None:
        resolved_sub = secrets.token_hex(8)
    else:
        resolved_sub = str(sub_id).strip()
        if not _SUB_ID_RE.fullmatch(resolved_sub):
            raise TrustTunnelProvisionError('invalid TrustTunnel client subId')

    resolved_hostname = validate_share_host(hostname) if hostname else validated_host
    resolved_remark = remark or vps_geo_remark.format_inbound_remark(
        'TRUSTTUNNEL',
        country_code=country_code,
        flag=flag,
    )
    cleaned_dns = [str(item).strip() for item in dns if str(item).strip()]
    if not cleaned_dns:
        cleaned_dns = list(TRUSTTUNNEL_DEFAULT_DNS)

    password = secrets.token_urlsafe(24)
    settings_obj = {
        'hostname': resolved_hostname,
        'upstreamProtocol': upstream,
        'tlsProfile': profile,
        'antiDpi': bool(anti_dpi),
        'dns': cleaned_dns,
        'hasIpv6': bool(has_ipv6),
        'tlsMode': 'auto',
        'clients': [
            {
                'id': validated_email,
                'email': validated_email,
                'username': validated_email,
                'password': password,
                'enable': True,
                'subId': resolved_sub,
                'totalGB': 0,
                'expiryTime': 0,
                'limitIp': 0,
            }
        ],
    }

    return {
        'tag': tag or f'tt-{validated_port}-tcpudp',
        'remark': resolved_remark,
        'enable': True,
        'listen': listen,
        'port': validated_port,
        'protocol': TRUSTTUNNEL_PROTOCOL,
        'settings': json.dumps(settings_obj, ensure_ascii=False),
        'streamSettings': '',
        'sniffing': '{}',
        'shareAddrStrategy': 'listen' if listen else 'custom',
        'shareAddr': '' if listen else validated_host,
    }


def _load_panel_api(panel_state_file: Path):
    safe_state = path_safety.safe_confined_path(panel_state_file)
    if safe_state.is_symlink() or not safe_state.is_file():
        raise TrustTunnelProvisionError(f'missing panel state file: {safe_state}')
    state = json.loads(safe_state.read_text(encoding='utf-8'))
    return preview_panel_api.PanelAPI(state), state


def _wait_for_trusttunnel_unit(unit_name: str, *, run_cmd_fn=None, timeout: float = 5.0) -> str:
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
        raise TrustTunnelProvisionError(f'refusing to overwrite symlink: {path}')
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    tmp = path.parent / f'.{path.name}.tt-{secrets.token_hex(6)}'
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


def export_client_trusttunnel(
    api,
    inbound_id: int,
    email: str,
    *,
    out_path: Path | None = None,
) -> dict:
    safe_email = validate_client_email(email)
    encoded_email = urllib.parse.quote(safe_email, safe='')
    port = int(getattr(api, 'port', _DEFAULT_WEB_PORT) or _DEFAULT_WEB_PORT)
    url = f'http://{_LOOPBACK_IPV4}:{port}{api.path}panel/api/inbounds/{int(inbound_id)}/trusttunnel/{encoded_email}'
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
                raise TrustTunnelProvisionError(f'panel returned HTTP {response.status} for TrustTunnel export')
            raw = response.read().decode('utf-8')
    except (OSError, ValueError, urllib.error.URLError) as exc:
        raise TrustTunnelProvisionError(f'failed to export TrustTunnel client: {exc}') from exc

    parsed = json.loads(raw)
    obj = parsed.get('obj') if isinstance(parsed, dict) and 'obj' in parsed else parsed
    if not isinstance(obj, dict) or not obj.get('toml') or not obj.get('deepLink'):
        raise TrustTunnelProvisionError('exported TrustTunnel payload is missing toml or deepLink')

    written_path = None
    if out_path is not None:
        safe_out = path_safety.safe_confined_path(out_path)
        _atomic_write_text(safe_out, str(obj['toml']), mode=0o600)
        written_path = str(safe_out)

    return {
        'email': safe_email,
        'deepLink': str(obj['deepLink']),
        'outPath': written_path,
        'bytes': len(str(obj['toml']).encode('utf-8')),
    }


def _is_ipv6_trusttunnel_row(row: dict) -> bool:
    if str(row.get('tag') or '') in _IPV6_TRUSTTUNNEL_TAGS:
        return True
    listen = str(row.get('listen') or '').strip().strip('[]')
    if listen:
        try:
            return ipaddress.ip_address(listen).version == 6
        except ValueError:
            pass
    return False


def _find_existing_trusttunnel(rows: list[dict]) -> dict | None:
    for row in rows:
        if isinstance(row, dict) and str(row.get('protocol') or '').lower() == TRUSTTUNNEL_PROTOCOL:
            if _is_ipv6_trusttunnel_row(row):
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


def provision_trusttunnel_inbound(
    *,
    api=None,
    panel_state_file: Path = DEFAULT_PANEL_STATE_FILE,
    port: int = TRUSTTUNNEL_DEFAULT_PORT,
    explicit_port: bool = False,
    share_host: str | None = None,
    upstream_protocol: str = TRUSTTUNNEL_DEFAULT_UPSTREAM,
    tls_profile: str = TRUSTTUNNEL_DEFAULT_TLS_PROFILE,
    anti_dpi: bool = False,
    client_email: str = TRUSTTUNNEL_DEFAULT_CLIENT_EMAIL,
    out_toml_path: Path | None = None,
    country_code: str | None = None,
    flag: str | None = None,
    probe_fn=None,
    verify_systemd: bool = True,
    run_cmd_fn=None,
) -> dict:
    """Idempotently provision the starter TrustTunnel inbound and export .toml + tt://?."""
    state = {}
    if api is None:
        api, state = _load_panel_api(panel_state_file)
    rows = api.call('inbounds/list') or []

    existing = _find_existing_trusttunnel(rows)
    if existing is not None:
        ib_id = int(existing['id'])
        existing_email = _extract_first_client_email(existing) or client_email
        return {
            'status': 'ALREADY_EXISTS',
            'created': False,
            'inboundId': ib_id,
            'port': int(existing.get('port') or port),
            'remark': existing.get('remark'),
            'service': f'x-ui-trusttunnel@{ib_id}.service',
            'clientEmail': existing_email,
            'trusttunnelEndpoint': f'panel/api/inbounds/{ib_id}/trusttunnel/{existing_email}',
            'tomlFile': None,
        }

    resolved_host = share_host or state.get('domain') or state.get('public_address') or getattr(api, 'domain', '')
    used_ports = {int(r['port']) for r in rows if isinstance(r, dict) and isinstance(r.get('port'), int)}
    chosen_port = select_free_port(
        port,
        explicit_port=explicit_port,
        used_ports=used_ports,
        probe_fn=probe_fn,
    )
    payload = build_trusttunnel_inbound_payload(
        port=chosen_port,
        share_host=resolved_host,
        upstream_protocol=upstream_protocol,
        tls_profile=tls_profile,
        anti_dpi=anti_dpi,
        client_email=client_email,
        country_code=country_code,
        flag=flag,
    )
    created = api.call('inbounds/add', payload) or {}
    inbound_id = int(created.get('id') or 0)
    if inbound_id <= 0:
        refreshed = _find_existing_trusttunnel(api.call('inbounds/list') or [])
        if refreshed is None or not refreshed.get('id'):
            raise TrustTunnelProvisionError('TrustTunnel inbound added via API but missing from inbounds/list')
        inbound_id = int(refreshed['id'])

    unit_name = f'x-ui-trusttunnel@{inbound_id}.service'
    unit_state = 'skipped'
    if verify_systemd:
        unit_state = _wait_for_trusttunnel_unit(unit_name, run_cmd_fn=run_cmd_fn)
        if unit_state != 'active':
            raise TrustTunnelProvisionError(f'{unit_name} did not reach active state (state={unit_state})')

    tt_export = None
    if out_toml_path is not None:
        tt_export = export_client_trusttunnel(api, inbound_id, client_email, out_path=out_toml_path)

    return {
        'status': 'CREATED',
        'created': True,
        'inboundId': inbound_id,
        'port': chosen_port,
        'remark': payload['remark'],
        'service': unit_name,
        'serviceState': unit_state,
        'clientEmail': client_email,
        'trusttunnelEndpoint': f'panel/api/inbounds/{inbound_id}/trusttunnel/{client_email}',
        'tomlFile': tt_export['outPath'] if tt_export else None,
        'deepLink': tt_export['deepLink'] if tt_export else None,
    }
