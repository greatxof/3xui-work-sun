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
    import preview_transport
    import recovery_journal
    import sub_sort_order
    import vps_geo_remark
except ImportError:  # pragma: no cover
    from release import path_safety
    from release import preview_panel_api
    from release import preview_transport
    from release import recovery_journal
    from release import sub_sort_order
    from release import vps_geo_remark

TRUSTTUNNEL_PROTOCOL = 'trusttunnel'
TRUSTTUNNEL_DEFAULT_PORT = 28443
TRUSTTUNNEL_IPV6_DEFAULT_PORT = 28444
TRUSTTUNNEL_QUIC_DEFAULT_PORT = 28445
TRUSTTUNNEL_DECOY_DEFAULT_PORT = 28446
TRUSTTUNNEL_MUX443_PORT = 19445
TRUSTTUNNEL_DEFAULT_UPSTREAM = 'http2'
TRUSTTUNNEL_DEFAULT_TLS_PROFILE = 'chrome'
TRUSTTUNNEL_DEFAULT_CLIENT_EMAIL = 'starter-trusttunnel'
TRUSTTUNNEL_DEFAULT_DNS = [
    str(ipaddress.IPv4Address(bytes((1, 1, 1, 1)))),
    str(ipaddress.IPv4Address(bytes((8, 8, 8, 8)))),
]
_LOOPBACK_IPV4 = str(ipaddress.IPv4Address(bytes((127, 0, 0, 1))))
DEFAULT_PANEL_STATE_FILE = Path('/var/lib/3xui-work-sun/preview-panel.json')
DEFAULT_WEB_STATE_FILE = Path('/var/lib/3xui-work-sun/preview-web.json')
DEFAULT_WEB_LOCK_FILE = Path('/var/lib/3xui-work-sun/preview-web.lock')
DEFAULT_NGINX_STREAM_CONF = Path('/etc/nginx/modules-enabled/99-3xui-preview-stream.conf')

TRUSTTUNNEL_SUITE_TAG_H2_STEALTH = 'TT-H2-STEALTH'
TRUSTTUNNEL_SUITE_TAG_QUIC_MOBILE = 'TT-QUIC-MOBILE'
TRUSTTUNNEL_SUITE_TAG_DECOY_SNI = 'TT-DECOY-SNI'
TRUSTTUNNEL_SUITE_TAG_MUX443_H2 = 'TT-MUX443-H2'
TRUSTTUNNEL_SUITE_TAGS = (
    TRUSTTUNNEL_SUITE_TAG_H2_STEALTH,
    TRUSTTUNNEL_SUITE_TAG_QUIC_MOBILE,
    TRUSTTUNNEL_SUITE_TAG_DECOY_SNI,
    TRUSTTUNNEL_SUITE_TAG_MUX443_H2,
)

TRUSTTUNNEL_RESERVED_PORTS = frozenset({
    22, 53, 80, 443, 2053, 2096, 8443, 9443, 10443,
    18080, 18443, 19440, 19441, 19443, 19444, 19445,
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
TRUSTTUNNEL_VALID_LISTEN_MODES = frozenset({'both', 'http2_only', 'quic_only'})
TRUSTTUNNEL_VALID_TLS_MODES = frozenset({'auto', 'acme', 'self-signed', 'custom', 'custom-pem'})
TRUSTTUNNEL_VALID_TLS_AUTH_TYPES = frozenset({'none', 'client_random', 'client_random_auth_key'})
_CLIENT_EMAIL_RE = re.compile(r'^[A-Za-z0-9._@+-]{1,128}$')
_SUB_ID_RE = re.compile(r'^[A-Za-z0-9_-]{4,128}$')
_DOMAIN_OR_HOST_RE = re.compile(r'^[A-Za-z0-9][A-Za-z0-9.:_-]{0,252}$')
_DNS_FQDN_RE = re.compile(r'^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$')
_DEFAULT_WEB_PORT = 2053
_IPV6_TRUSTTUNNEL_TAGS = frozenset({'TRUSTTUNNEL-IPV6'})


def generate_client_random_auth_key() -> str:
    """Return a 32-char lowercase hex key (16 bytes) for HKDF-SHA256 + AES-128 TLS auth."""
    return secrets.token_hex(16)


def generate_client_random_prefix_mask() -> str:
    """Return a non-contiguous 8-byte hex prefix/mask pair for TLS client_random auth."""
    return f'{secrets.token_hex(8)}/0f0f0f0f0f0f0f0f'


def _is_dns_fqdn(value: str) -> bool:
    return bool(_DNS_FQDN_RE.fullmatch(str(value or '').strip().lower()))


def default_decoy_sni(main_host: str) -> str:
    host = str(main_host or '').strip().lower().strip('[]')
    if _is_dns_fqdn(host):
        return f'cdn.{host}'
    return 'cdn.example.com'


def default_mux443_sni(main_host: str, *, excluded: set[str] | None = None) -> str:
    blocked = {str(x).strip().lower() for x in (excluded or set()) if str(x).strip()}
    host = str(main_host or '').strip().lower().strip('[]')
    if _is_dns_fqdn(host):
        for prefix in ('tt', 'edge-tt', 'mux-tt'):
            cand = f'{prefix}.{host}'
            if cand not in blocked:
                return cand
    return 'tt.example.com'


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
    custom_sni: str = '',
    upstream_protocol: str = TRUSTTUNNEL_DEFAULT_UPSTREAM,
    listen_protocols_mode: str = 'both',
    tls_profile: str = TRUSTTUNNEL_DEFAULT_TLS_PROFILE,
    tls_mode: str = 'auto',
    anti_dpi: bool = False,
    tls_auth_type: str = 'none',
    client_random_prefix: str = '',
    client_random_auth_key: str = '',
    quic_udp_payload_size: int = 1350,
    quic_enable_early_data: bool = True,
    quic_allow_active_migration: bool = False,
    external_port: int = 0,
    dns: list[str] | tuple[str, ...] = TRUSTTUNNEL_DEFAULT_DNS,
    remark: str | None = None,
    client_email: str = TRUSTTUNNEL_DEFAULT_CLIENT_EMAIL,
    country_code: str | None = None,
    flag: str | None = None,
    sub_id: str | None = None,
    listen: str = '',
    tag: str | None = None,
    has_ipv6: bool = True,
    sub_sort_index: int | None = None,
    allow_reserved_loopback_port: bool = False,
) -> dict:
    int_port = int(port)
    if allow_reserved_loopback_port and str(listen).strip() == _LOOPBACK_IPV4 and 1024 <= int_port <= 65535:
        validated_port = int_port
    else:
        validated_port = validate_port(int_port)
    validated_host = validate_share_host(share_host)
    validated_email = validate_client_email(client_email)

    upstream = str(upstream_protocol or TRUSTTUNNEL_DEFAULT_UPSTREAM).strip().lower()
    if upstream not in TRUSTTUNNEL_VALID_UPSTREAMS:
        raise TrustTunnelProvisionError(f'unsupported TrustTunnel upstreamProtocol: {upstream_protocol!r}')

    l_mode = str(listen_protocols_mode or 'both').strip().lower()
    if l_mode not in TRUSTTUNNEL_VALID_LISTEN_MODES:
        raise TrustTunnelProvisionError(f'unsupported TrustTunnel listenProtocolsMode: {listen_protocols_mode!r}')

    profile = str(tls_profile or TRUSTTUNNEL_DEFAULT_TLS_PROFILE).strip().lower()
    if profile not in TRUSTTUNNEL_VALID_TLS_PROFILES:
        raise TrustTunnelProvisionError(f'unsupported TrustTunnel tlsProfile: {tls_profile!r}')

    t_mode = str(tls_mode or 'auto').strip().lower()
    if t_mode not in TRUSTTUNNEL_VALID_TLS_MODES:
        raise TrustTunnelProvisionError(f'unsupported TrustTunnel tlsMode: {tls_mode!r}')

    a_type = str(tls_auth_type or 'none').strip().lower()
    if a_type not in TRUSTTUNNEL_VALID_TLS_AUTH_TYPES:
        raise TrustTunnelProvisionError(f'unsupported TrustTunnel tlsAuthType: {tls_auth_type!r}')

    if not 1200 <= int(quic_udp_payload_size) <= 1452:
        raise TrustTunnelProvisionError(f'invalid quicUdpPayloadSize: {quic_udp_payload_size!r}')
    if not 0 <= int(external_port) <= 65535:
        raise TrustTunnelProvisionError(f'invalid externalPort: {external_port!r}')

    if sub_id is None:
        resolved_sub = secrets.token_hex(8)
    else:
        resolved_sub = str(sub_id).strip()
        if not _SUB_ID_RE.fullmatch(resolved_sub):
            raise TrustTunnelProvisionError('invalid TrustTunnel client subId')

    resolved_hostname = validate_share_host(hostname) if hostname else validated_host
    resolved_custom_sni = validate_share_host(custom_sni) if str(custom_sni or '').strip() else ''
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
        'listenProtocolsMode': l_mode,
        'tlsProfile': profile,
        'antiDpi': bool(anti_dpi),
        'tlsAuthType': a_type,
        'quicUdpPayloadSize': int(quic_udp_payload_size),
        'quicEnableEarlyData': bool(quic_enable_early_data),
        'quicAllowActiveMigration': bool(quic_allow_active_migration),
        'dns': cleaned_dns,
        'hasIpv6': bool(has_ipv6),
        'tlsMode': t_mode,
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
    if resolved_custom_sni:
        settings_obj['customSni'] = resolved_custom_sni
    if a_type == 'client_random_auth_key' and str(client_random_auth_key or '').strip():
        settings_obj['clientRandomAuthKey'] = str(client_random_auth_key).strip().lower()
    elif a_type == 'client_random' and str(client_random_prefix or '').strip():
        settings_obj['clientRandomPrefix'] = str(client_random_prefix).strip()
    if int(external_port) > 0:
        settings_obj['externalPort'] = int(external_port)

    use_custom_share = (not listen) or (str(listen).strip() == _LOOPBACK_IPV4) or int(external_port) > 0
    payload = {
        'tag': tag or f'tt-{validated_port}-tcpudp',
        'remark': resolved_remark,
        'enable': True,
        'listen': listen,
        'port': validated_port,
        'protocol': TRUSTTUNNEL_PROTOCOL,
        'settings': json.dumps(settings_obj, ensure_ascii=False),
        'streamSettings': '',
        'sniffing': '{}',
        'shareAddrStrategy': 'custom' if use_custom_share else 'listen',
        'shareAddr': validated_host if use_custom_share else '',
    }
    if sub_sort_index is not None:
        payload['subSortIndex'] = int(sub_sort_index)
    return payload


def _load_panel_api(panel_state_file: Path):
    safe_state = path_safety.safe_confined_path(panel_state_file)
    if safe_state.is_symlink() or not safe_state.is_file():
        raise TrustTunnelProvisionError(f'missing panel state file: {safe_state}')
    state = json.loads(safe_state.read_text(encoding='utf-8'))
    return preview_panel_api.PanelAPI(state), state


def _wait_for_trusttunnel_unit(unit_name: str, *, run_cmd_fn=None, timeout: float = 12.0) -> str:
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
    try:
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, 'O_NOFOLLOW', 0), mode)
        with os.fdopen(fd, 'wb') as handle:
            if os.name == 'posix':
                os.fchmod(handle.fileno(), mode)
            handle.write(text.encode('utf-8'))
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, path)
        recovery_journal.sync_directory(path.parent)
    finally:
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
    endpoint_path = f'{api.path}panel/api/inbounds/{int(inbound_id)}/trusttunnel/{encoded_email}'
    url = urllib.parse.urlunsplit(('http', f'{_LOOPBACK_IPV4}:{port}', endpoint_path, '', ''))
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


def _extract_first_client_sub_id(row: dict) -> str | None:
    raw = row.get('settings')
    settings = json.loads(raw) if isinstance(raw, str) and raw.strip() else (raw or {})
    clients = settings.get('clients') or []
    if clients and isinstance(clients[0], dict):
        sid = str(clients[0].get('subId') or '').strip()
        return sid or None
    return None


def ensure_nginx_trusttunnel_mux443(
    mux_sni: str,
    *,
    stream_conf_path: Path = DEFAULT_NGINX_STREAM_CONF,
    web_state_path: Path = DEFAULT_WEB_STATE_FILE,
    web_lock_path: Path = DEFAULT_WEB_LOCK_FILE,
    mux_port: int = TRUSTTUNNEL_MUX443_PORT,
    run_cmd_fn=None,
) -> dict:
    """Idempotently add `<mux_sni> 127.0.0.1:<mux_port>;` to Nginx stream ssl_preread map and sync preview-web.json."""
    clean_sni = str(mux_sni or '').strip().lower()
    if not _is_dns_fqdn(clean_sni):
        raise TrustTunnelProvisionError(f'invalid TrustTunnel mux443 SNI: {mux_sni!r}')
    safe_path = path_safety.safe_confined_path(stream_conf_path)
    if safe_path.is_symlink() or not safe_path.is_file():
        return {'status': 'SKIPPED_NO_STREAM_CONF', 'path': str(safe_path), 'sni': clean_sni}

    original = safe_path.read_text(encoding='utf-8')
    route_line = f'        {clean_sni} {_LOOPBACK_IPV4}:{int(mux_port)};'
    already_present = bool(
        re.search(rf'^\s*{re.escape(clean_sni)}\s+{re.escape(_LOOPBACK_IPV4)}:{int(mux_port)};\s*$', original, re.M)
    )
    if already_present:
        updated_bytes = original.encode('utf-8')
    else:
        # Guard against colliding with an existing SNI entry in the map block.
        if re.search(rf'^\s*{re.escape(clean_sni)}\s+\S+;\s*$', original, re.M):
            raise TrustTunnelProvisionError(
                f'TrustTunnel mux443 SNI {clean_sni!r} already mapped in {safe_path}; refusing overwrite'
            )

        anchor = re.search(r'^(\s*default\s+\S+;\s*)$', original, re.M)
        if not anchor:
            raise TrustTunnelProvisionError(f'cannot locate `default` backend in {safe_path}')
        updated_bytes = (original[:anchor.start()] + route_line + '\n' + original[anchor.start():]).encode('utf-8')

    runner = run_cmd_fn or (
        lambda args: subprocess.run(list(args), capture_output=True, text=True, timeout=15)
    )
    try:
        res = preview_transport.update_managed_stream_config(
            updated_bytes,
            stream_path=safe_path,
            state_path=web_state_path,
            lock_path=web_lock_path,
            trusttunnel_mux443_sni=clean_sni,
            run_cmd_fn=runner,
        )
    except RuntimeError as exc:
        raise TrustTunnelProvisionError(str(exc)) from exc
    return {
        'status': res['status'],
        'path': str(safe_path),
        'sni': clean_sni,
        'port': int(mux_port),
        'stateUpdated': bool(res.get('stateUpdated')),
    }


def provision_trusttunnel_suite(
    *,
    api=None,
    panel_state_file: Path = DEFAULT_PANEL_STATE_FILE,
    h2_port: int = TRUSTTUNNEL_DEFAULT_PORT,
    quic_port: int = TRUSTTUNNEL_QUIC_DEFAULT_PORT,
    decoy_port: int = TRUSTTUNNEL_DECOY_DEFAULT_PORT,
    mux443_port: int = TRUSTTUNNEL_MUX443_PORT,
    share_host: str | None = None,
    decoy_sni: str | None = None,
    mux443_sni: str | None = None,
    sub_id: str | None = None,
    out_toml_path: Path | None = None,
    country_code: str | None = None,
    flag: str | None = None,
    probe_fn=None,
    verify_systemd: bool = True,
    configure_nginx_mux: bool = True,
    nginx_stream_conf: Path = DEFAULT_NGINX_STREAM_CONF,
    run_cmd_fn=None,
) -> dict:
    """Idempotently provision the 4-profile TSPU bypass TrustTunnel suite."""
    state = {}
    if api is None:
        api, state = _load_panel_api(panel_state_file)
    rows = list(api.call('inbounds/list') or [])

    by_tag = {str(r.get('tag') or ''): r for r in rows if isinstance(r, dict)}
    used_ports = {int(r['port']) for r in rows if isinstance(r, dict) and isinstance(r.get('port'), int)}

    resolved_host = validate_share_host(
        share_host or state.get('domain') or state.get('public_address') or getattr(api, 'domain', '')
    )
    layout = state.get('layout') if isinstance(state.get('layout'), dict) else {}
    excluded_snis = {
        resolved_host.lower(),
        str(state.get('domain') or '').strip().lower(),
        str(layout.get('subscription_domain') or '').strip().lower(),
    }
    resolved_decoy_sni = str(decoy_sni or '').strip().lower() or default_decoy_sni(resolved_host)
    resolved_mux443_sni = str(mux443_sni or '').strip().lower() or default_mux443_sni(
        resolved_host,
        excluded=excluded_snis | {resolved_decoy_sni},
    )
    if resolved_mux443_sni in excluded_snis:
        raise TrustTunnelProvisionError(
            f'TrustTunnel mux443 SNI {resolved_mux443_sni!r} collides with main or subscription domain'
        )

    # Reuse shared subId across suite profiles so one subscription link delivers all 4 profiles.
    shared_sub_id = str(sub_id or '').strip() if sub_id else ''
    if not shared_sub_id:
        for tag in TRUSTTUNNEL_SUITE_TAGS:
            if tag in by_tag:
                existing_sid = _extract_first_client_sub_id(by_tag[tag])
                if existing_sid:
                    shared_sub_id = existing_sid
                    break
    if not shared_sub_id:
        shared_sub_id = secrets.token_hex(8)

    profile_defs = [
        {
            'tag': TRUSTTUNNEL_SUITE_TAG_H2_STEALTH,
            'email': 'starter-tt-h2-stealth',
            'preferred_port': int(h2_port),
            'listen': '',
            'external_port': 0,
            'allow_reserved_loopback': False,
            'listen_protocols_mode': 'http2_only',
            'upstream_protocol': 'http2',
            'tls_profile': 'chrome',
            'tls_mode': 'auto',
            'custom_sni': '',
            'anti_dpi': True,
            'tls_auth_type': 'client_random_auth_key',
            'client_random_prefix': '',
            'client_random_auth_key': generate_client_random_auth_key(),
            'quic_udp_payload_size': 1350,
            'quic_enable_early_data': True,
            'quic_allow_active_migration': False,
            'sub_sort_index': sub_sort_order.DEFAULT_TAG_ORDER[TRUSTTUNNEL_SUITE_TAG_H2_STEALTH],
        },
        {
            'tag': TRUSTTUNNEL_SUITE_TAG_QUIC_MOBILE,
            'email': 'starter-tt-quic-mobile',
            'preferred_port': int(quic_port),
            'listen': '',
            'external_port': 0,
            'allow_reserved_loopback': False,
            'listen_protocols_mode': 'both',
            'upstream_protocol': 'http3',
            'tls_profile': 'okhttp',
            'tls_mode': 'auto',
            'custom_sni': '',
            'anti_dpi': True,
            'tls_auth_type': 'client_random_auth_key',
            'client_random_prefix': '',
            'client_random_auth_key': generate_client_random_auth_key(),
            'quic_udp_payload_size': 1250,
            'quic_enable_early_data': True,
            'quic_allow_active_migration': True,
            'sub_sort_index': sub_sort_order.DEFAULT_TAG_ORDER[TRUSTTUNNEL_SUITE_TAG_QUIC_MOBILE],
        },
        {
            'tag': TRUSTTUNNEL_SUITE_TAG_DECOY_SNI,
            'email': 'starter-tt-decoy-sni',
            'preferred_port': int(decoy_port),
            'listen': '',
            'external_port': 0,
            'allow_reserved_loopback': False,
            'listen_protocols_mode': 'http2_only',
            'upstream_protocol': 'http2',
            'tls_profile': 'firefox',
            'tls_mode': 'self-signed',
            'custom_sni': resolved_decoy_sni,
            'anti_dpi': True,
            'tls_auth_type': 'client_random',
            'client_random_prefix': generate_client_random_prefix_mask(),
            'client_random_auth_key': '',
            'quic_udp_payload_size': 1350,
            'quic_enable_early_data': True,
            'quic_allow_active_migration': False,
            'sub_sort_index': sub_sort_order.DEFAULT_TAG_ORDER[TRUSTTUNNEL_SUITE_TAG_DECOY_SNI],
        },
        {
            'tag': TRUSTTUNNEL_SUITE_TAG_MUX443_H2,
            'email': 'starter-tt-mux443-h2',
            'preferred_port': int(mux443_port),
            'listen': _LOOPBACK_IPV4,
            'external_port': 443,
            'allow_reserved_loopback': True,
            'listen_protocols_mode': 'http2_only',
            'upstream_protocol': 'http2',
            'tls_profile': 'safari',
            'tls_mode': 'self-signed',
            'custom_sni': resolved_mux443_sni,
            'anti_dpi': True,
            'tls_auth_type': 'client_random_auth_key',
            'client_random_prefix': '',
            'client_random_auth_key': generate_client_random_auth_key(),
            'quic_udp_payload_size': 1350,
            'quic_enable_early_data': True,
            'quic_allow_active_migration': False,
            'sub_sort_index': sub_sort_order.DEFAULT_TAG_ORDER[TRUSTTUNNEL_SUITE_TAG_MUX443_H2],
        },
    ]

    results: list[dict] = []
    created_count = 0
    primary_export_target: tuple[int, str] | None = None

    for pdef in profile_defs:
        tag = pdef['tag']
        if tag in by_tag:
            row = by_tag[tag]
            ib_id = int(row['id'])
            existing_email = _extract_first_client_email(row) or pdef['email']
            if primary_export_target is None:
                primary_export_target = (ib_id, existing_email)
            results.append({
                'tag': tag,
                'status': 'ALREADY_EXISTS',
                'created': False,
                'inboundId': ib_id,
                'port': int(row.get('port') or pdef['preferred_port']),
                'externalPort': pdef['external_port'],
                'remark': row.get('remark'),
                'service': f'x-ui-trusttunnel@{ib_id}.service',
                'clientEmail': existing_email,
            })
            continue

        if pdef['allow_reserved_loopback']:
            chosen_port = pdef['preferred_port']
        else:
            chosen_port = select_free_port(
                pdef['preferred_port'],
                explicit_port=False,
                used_ports=used_ports,
                probe_fn=probe_fn,
            )
            used_ports.add(chosen_port)

        remark = vps_geo_remark.format_inbound_remark(tag, country_code=country_code, flag=flag)
        payload = build_trusttunnel_inbound_payload(
            port=chosen_port,
            share_host=resolved_host,
            hostname=resolved_host,
            custom_sni=pdef['custom_sni'],
            upstream_protocol=pdef['upstream_protocol'],
            listen_protocols_mode=pdef['listen_protocols_mode'],
            tls_profile=pdef['tls_profile'],
            tls_mode=pdef['tls_mode'],
            anti_dpi=pdef['anti_dpi'],
            tls_auth_type=pdef['tls_auth_type'],
            client_random_prefix=pdef['client_random_prefix'],
            client_random_auth_key=pdef['client_random_auth_key'],
            quic_udp_payload_size=pdef['quic_udp_payload_size'],
            quic_enable_early_data=pdef['quic_enable_early_data'],
            quic_allow_active_migration=pdef['quic_allow_active_migration'],
            external_port=pdef['external_port'],
            remark=remark,
            client_email=pdef['email'],
            sub_id=shared_sub_id,
            listen=pdef['listen'],
            tag=tag,
            sub_sort_index=pdef['sub_sort_index'],
            allow_reserved_loopback_port=pdef['allow_reserved_loopback'],
        )
        created = api.call('inbounds/add', payload) or {}
        inbound_id = int(created.get('id') or 0)
        if inbound_id <= 0:
            refreshed_rows = api.call('inbounds/list') or []
            matched = next((r for r in refreshed_rows if isinstance(r, dict) and r.get('tag') == tag), None)
            if matched is None or not matched.get('id'):
                raise TrustTunnelProvisionError(f'TrustTunnel inbound {tag} added via API but missing from inbounds/list')
            inbound_id = int(matched['id'])

        api.call(sub_sort_order.SUB_SORT_ROUTE.format(id=inbound_id), {'subSortIndex': pdef['sub_sort_index']})

        unit_name = f'x-ui-trusttunnel@{inbound_id}.service'
        unit_state = 'skipped'
        if verify_systemd:
            unit_state = _wait_for_trusttunnel_unit(unit_name, run_cmd_fn=run_cmd_fn)
            if unit_state != 'active':
                raise TrustTunnelProvisionError(f'{unit_name} did not reach active state (state={unit_state})')

        created_count += 1
        if primary_export_target is None:
            primary_export_target = (inbound_id, pdef['email'])
        results.append({
            'tag': tag,
            'status': 'CREATED',
            'created': True,
            'inboundId': inbound_id,
            'port': chosen_port,
            'externalPort': pdef['external_port'],
            'customSni': pdef['custom_sni'] or None,
            'remark': remark,
            'service': unit_name,
            'serviceState': unit_state,
            'clientEmail': pdef['email'],
            'subSortIndex': pdef['sub_sort_index'],
        })

    nginx_mux_result = None
    if configure_nginx_mux:
        nginx_mux_result = ensure_nginx_trusttunnel_mux443(
            resolved_mux443_sni,
            stream_conf_path=nginx_stream_conf,
            mux_port=int(mux443_port),
            run_cmd_fn=run_cmd_fn,
        )

    tt_export = None
    if out_toml_path is not None and primary_export_target is not None:
        tt_export = export_client_trusttunnel(
            api,
            primary_export_target[0],
            primary_export_target[1],
            out_path=out_toml_path,
        )

    return {
        'status': 'CREATED' if created_count == len(profile_defs) else ('PARTIAL_CREATED' if created_count > 0 else 'ALREADY_EXISTS'),
        'createdCount': created_count,
        'subId': shared_sub_id,
        'decoySni': resolved_decoy_sni,
        'mux443Sni': resolved_mux443_sni,
        'nginxMux443': nginx_mux_result,
        'profiles': results,
        'tomlFile': tt_export['outPath'] if tt_export else None,
        'deepLink': tt_export['deepLink'] if tt_export else None,
    }
