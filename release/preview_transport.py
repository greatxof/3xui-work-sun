"""Owned loopback Xray and TCP 443 routing for the Debian preview sandbox."""
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import socket
import subprocess
import tempfile
import uuid

try:
    import fcntl
except ImportError:  # pragma: no cover
    fcntl = None

try:
    import host_platform
    import path_safety
    from preview_profiles import VERSION, render_pair
    from xhttp_hardening import apply_anti_16kb
except ImportError:  # pragma: no cover
    from release import host_platform
    from release import path_safety
    from release.preview_profiles import VERSION, render_pair
    from release.xhttp_hardening import apply_anti_16kb


def xray_binary_path(arch=None):
    """Return the architecture-specific Xray binary path under /opt/3xui-work-sun/panel/bin."""
    if arch is None:
        try:
            norm_arch = host_platform.normalize_arch()
        except RuntimeError:
            norm_arch = 'amd64'
    else:
        norm_arch = host_platform.normalize_arch(arch)
    return Path('/opt/3xui-work-sun/panel/bin') / host_platform.xray_binary_name(norm_arch)


def render_service_unit(xray_path=None):
    """Render the standalone preview Xray systemd unit for the target Xray binary path."""
    binary = Path(xray_path if xray_path is not None else XRAY).as_posix()
    return (
        '[Unit]\n'
        'Description=3xui preview sandbox Xray transports\n'
        'After=network.target nginx.service\n'
        '\n'
        '[Service]\n'
        'Type=simple\n'
        f'ExecStart={binary} run -config /var/lib/3xui-work-sun/preview-xray.json\n'
        'Restart=on-failure\n'
        'UMask=0077\n'
        'NoNewPrivileges=true\n'
        'CapabilityBoundingSet=\n'
        'ProtectSystem=strict\n'
        'ProtectHome=true\n'
        'PrivateTmp=true\n'
        'PrivateDevices=true\n'
        'RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6\n'
        '\n'
        '[Install]\n'
        'WantedBy=multi-user.target\n'
    ).encode('utf-8')


XRAY = xray_binary_path()
UNIT = Path('/etc/systemd/system/3xui-preview-xray.service')
STREAM = Path('/etc/nginx/modules-enabled/99-3xui-preview-stream.conf')
HTTP_CONF = Path('/etc/nginx/conf.d/3xui-work-sun-preview.conf')
MODULE = Path('/etc/nginx/modules-enabled/50-mod-stream.conf')
STATE_DIR = Path('/var/lib/3xui-work-sun')
CONFIG = STATE_DIR / 'preview-xray.json'
CLIENTS = STATE_DIR / 'preview-xray-clients.json'
FILES = {'stream': (STREAM, 0o644), 'unit': (UNIT, 0o644),
         'xray': (CONFIG, 0o600), 'clients': (CLIENTS, 0o600)}
HTTPS_PORT = 18443
PORTS = {'P0': 19440, 'P1': 19441, 'P3': 19443}
COVER_PORT = 19444
TRUSTTUNNEL_MUX443_PORT = 19445
CASCADE_XHTTP_PORT = 19446
ORIGIN_PORT = 18099
XHTTP_PATH = '/xhttp/'
_SNI_HOST_RE = re.compile(r'^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$')
_NGINX_ENDPOINT_RE = re.compile(r'^(?:\[[0-9a-fA-F:]+\]|[0-9.]+|[A-Za-z0-9.-]+):[0-9]{1,5}$')
_NGINX_TIMEOUT_RE = re.compile(r'^[0-9]{1,5}[smh]$')

SERVICE = render_service_unit(XRAY)


def names(domain, subscription_domain=None):
    if subscription_domain:
        return (domain, subscription_domain)
    return (domain, 'panel.' + domain, 'p0.' + domain, 'p3.' + domain)


def _validate_nginx_endpoint(value: str, label: str) -> str:
    val = str(value or '').strip()
    if not val or not _NGINX_ENDPOINT_RE.fullmatch(val):
        raise RuntimeError(f'invalid Nginx stream {label}: {value!r}')
    port_str = val.rsplit(':', 1)[-1]
    port = int(port_str)
    if not 1 <= port <= 65535:
        raise RuntimeError(f'invalid Nginx stream {label} port: {port}')
    return val


def _render_cascade_stream_extras(
    cascade_stream_spec,
    *,
    forbidden_snis: set[str],
) -> tuple[str, str]:
    """Validate and render optional cascade TrustTunnel SNI map line and L4 TCP/UDP server blocks."""
    if not cascade_stream_spec:
        return '', ''
    if not isinstance(cascade_stream_spec, dict):
        raise RuntimeError('cascade_stream_spec must be a dict')

    map_line = ''
    mux_sni = str(cascade_stream_spec.get('mux443_sni') or '').strip().lower()
    mux_target = str(cascade_stream_spec.get('mux443_target') or '').strip()
    if mux_sni or mux_target:
        if not mux_sni or not mux_target:
            raise RuntimeError('cascade mux443 requires both mux443_sni and mux443_target')
        if not _SNI_HOST_RE.fullmatch(mux_sni):
            raise RuntimeError(f'invalid cascade TrustTunnel mux443 SNI: {mux_sni!r}')
        if mux_sni in forbidden_snis:
            raise RuntimeError(f'cascade TrustTunnel mux443 SNI {mux_sni!r} collides with local domain/SNI')
        safe_target = _validate_nginx_endpoint(mux_target, 'mux443_target')
        map_line = f'\n        {mux_sni} {safe_target};'

    extra_servers: list[str] = []
    seen_listeners: set[tuple[str, str]] = set()
    for entry in cascade_stream_spec.get('tcp_forwards') or ():
        listen_ep = _validate_nginx_endpoint(entry.get('listen'), 'tcp listen')
        target_ep = _validate_nginx_endpoint(entry.get('target'), 'tcp target')
        key = ('tcp', listen_ep)
        if key in seen_listeners:
            continue
        seen_listeners.add(key)
        extra_servers.append(
            f'\n    server {{ listen {listen_ep}; proxy_pass {target_ep}; '
            'proxy_connect_timeout 10s; proxy_timeout 300s; }'
        )
    for entry in cascade_stream_spec.get('udp_forwards') or ():
        listen_ep = _validate_nginx_endpoint(entry.get('listen'), 'udp listen')
        target_ep = _validate_nginx_endpoint(entry.get('target'), 'udp target')
        timeout = str(entry.get('timeout') or '180s').strip()
        if not _NGINX_TIMEOUT_RE.fullmatch(timeout):
            raise RuntimeError(f'invalid Nginx stream UDP timeout: {timeout!r}')
        key = ('udp', listen_ep)
        if key in seen_listeners:
            continue
        seen_listeners.add(key)
        extra_servers.append(
            f'\n    server {{ listen {listen_ep} udp; proxy_pass {target_ep}; '
            f'proxy_timeout {timeout}; }}'
        )
    return map_line, ''.join(extra_servers)


def stream_config(
    domain,
    address=None,
    layout=None,
    address6=None,
    expose_legacy_ports=True,
    trusttunnel_mux443_sni=None,
    cascade_stream_spec=None,
    reverse_vision_mux_port=None,
):
    if layout:
        # Dual-stack: a dedicated [<public ipv6>]:443 listener bound to the
        # exact address (never [::]) so it cannot clash with the IPv4 socket.
        listen6 = ''
        if address6:
            listen6 = f"\n    server {{ listen [{address6}]:443; ssl_preread on; proxy_pass $preview_backend; }}"
        # In unified :443 mode (expose_legacy_ports=False), primary domain SNI enters
        # Xray REALITY Vision on loopback, which forwards non-REALITY TLS (HTML5 decoy,
        # P1 XHTTP, private panel) to Nginx 127.0.0.1:19444 with PROXY protocol v1.
        domain_backend = f"127.0.0.1:{HTTPS_PORT}" if expose_legacy_ports else f"127.0.0.1:{layout['p3_port']}"
        mux_sni = str(
            trusttunnel_mux443_sni
            or (layout.get('trusttunnel_mux443_sni') if isinstance(layout, dict) else '')
            or ''
        ).strip().lower()
        tt_mux_line = ''
        forbidden_snis = {str(domain).strip().lower(), str(layout['subscription_domain']).strip().lower()}
        if mux_sni:
            if not _SNI_HOST_RE.fullmatch(mux_sni):
                raise RuntimeError(f'invalid TrustTunnel mux443 SNI: {mux_sni!r}')
            if mux_sni in forbidden_snis:
                raise RuntimeError(f'TrustTunnel mux443 SNI {mux_sni!r} collides with main or subscription domain')
            tt_mux_line = f"\n        {mux_sni} 127.0.0.1:{TRUSTTUNNEL_MUX443_PORT};"
            forbidden_snis.add(mux_sni)
        cascade_map_line, cascade_servers = _render_cascade_stream_extras(
            cascade_stream_spec,
            forbidden_snis=forbidden_snis,
        )
        reverse_upstream_block = ''
        sub_backend = f'127.0.0.1:{HTTPS_PORT}'
        if reverse_vision_mux_port is not None:
            mux_port = _validated_tcp_port(int(reverse_vision_mux_port))
            reverse_upstream_block = (
                '    upstream reverse_sub_vision_backend {\n'
                f'        server 127.0.0.1:{mux_port} max_fails=1 fail_timeout=2s;\n'
                f'        server 127.0.0.1:{HTTPS_PORT} backup;\n'
                '    }\n'
            )
            sub_backend = 'reverse_sub_vision_backend'
        return f"""# Managed by 3xui-work-sun; strict two-domain ingress.
stream {{
{reverse_upstream_block}    map $ssl_preread_server_name $preview_backend {{
        {domain} {domain_backend};
        {layout['subscription_domain']} {sub_backend};{tt_mux_line}{cascade_map_line}
        default 127.0.0.1:{HTTPS_PORT};
    }}
    server {{ listen {address}:443; ssl_preread on; proxy_pass $preview_backend; }}{listen6}{cascade_servers}
}}
""".encode()
    site, panel, p0, p3 = names(domain)
    return f'''# Managed by 3xui-work-sun.
stream {{
    map $ssl_preread_server_name $preview_backend {{
        {p0} 127.0.0.1:{PORTS['P0']};
        {p3} 127.0.0.1:{PORTS['P3']};
        {site} 127.0.0.1:{HTTPS_PORT};
        {panel} 127.0.0.1:{HTTPS_PORT};
        default 127.0.0.1:{HTTPS_PORT};
    }}
    server {{
        listen {address or "127.0.0.1"}:443;
        ssl_preread on;
        proxy_pass $preview_backend;
    }}
}}
'''.encode()


def web_extras(domain, cert, key):
    site, panel, p0, p3 = names(domain)
    try:
        import preview_nginx_packages as _nginx_pkgs
    except ImportError:  # pragma: no cover
        from release import preview_nginx_packages as _nginx_pkgs
    use_http2_dir = _nginx_pkgs.supports_http2_directive()
    def verify_sni(name):
        h2_prefix = 'http2 on; ' if use_http2_dir else ''
        return f'{h2_prefix}if ($ssl_server_name != {name}) {{ return 421; }}'
    site_routes = f'''{verify_sni(site)}
    location ^~ {XHTTP_PATH} {{
        access_log off;
        grpc_pass grpc://127.0.0.1:{PORTS['P1']};
        grpc_set_header Host {site};
        client_max_body_size 0;
        grpc_read_timeout 120s;
        grpc_send_timeout 120s;
    }}'''
    cover_listen = (
        f'listen 127.0.0.1:{COVER_PORT} ssl;\n    http2 on;'
        if use_http2_dir
        else f'listen 127.0.0.1:{COVER_PORT} ssl http2;'
    )
    defaults = f'''
server {{
    listen 127.0.0.1:{HTTPS_PORT} ssl default_server;
    ssl_reject_handshake on;
}}
server {{
    {cover_listen}
    server_name {p0} {p3};
    ssl_certificate {cert};
    ssl_certificate_key {key};
    ssl_protocols TLSv1.3;
    location / {{ return 404; }}
}}
'''
    return site_routes, verify_sni(panel), defaults


def _validated_tcp_port(raw_port) -> int:
    if isinstance(raw_port, bool) or not isinstance(raw_port, int) or not 1 <= raw_port <= 65535:
        raise RuntimeError(f'invalid transport TCP port: {raw_port!r}')
    return int(raw_port)


def _listening_tcp_ports(ss_output: str) -> set[int]:
    busy: set[int] = set()
    for line in (ss_output or '').splitlines():
        fields = line.split()
        if len(fields) < 4:
            continue
        local_addr = fields[3]
        if ':' not in local_addr:
            continue
        port_str = local_addr.rsplit(':', 1)[-1]
        if port_str.isdigit():
            busy.add(int(port_str))
    return busy


def check_available(address=None, layout=None, expose_legacy_ports=True):
    for path, _ in FILES.values():
        if path.exists() or path.is_symlink():
            raise RuntimeError(f'unowned transport file refused: {path}')
    raw_ports = (
        (443, HTTPS_PORT, COVER_PORT, PORTS['P1'], layout['p0_port'], layout['p3_port'])
        if layout else (443, HTTPS_PORT, COVER_PORT, *PORTS.values())
    )
    ports = tuple(_validated_tcp_port(p) for p in raw_ports)
    # Static argv list avoids dynamic filter arguments in subprocess calls (Sonar S8705).
    listeners = subprocess.check_output(['ss', '-H', '-ltnp'], text=True)
    busy_ports = _listening_tcp_ports(listeners)
    public_legacy = (
        (_validated_tcp_port(layout['p0_port']), _validated_tcp_port(layout['p3_port']))
        if layout else ()
    )
    for port in ports:
        if port in busy_ports:
            raise RuntimeError(f'transport TCP {port} already has a listener')
        bind_public = bool(address and (port == 443 or (layout and expose_legacy_ports and port in public_legacy)))
        with socket.socket() as probe:
            probe.bind((address if bind_public else '127.0.0.1', port))


def check_nginx():
    if not MODULE.is_file():
        raise RuntimeError('Debian nginx stream module is required')
    text = subprocess.check_output(['nginx', '-T'], stderr=subprocess.STDOUT, text=True)
    text = re.sub(r'#.*', '', text)
    if re.search(r'\bstream\s*\{', text):
        raise RuntimeError('existing nginx stream context requires manual integration')


def new_files(domain, certificate, address=None, test_origin=None, layout=None, address6=None,
              expose_legacy_ports=True, cascade_stream_spec=None):
    if layout:
        p0 = p3 = domain
    else:
        _, _, p0, p3 = names(domain)
    cert, key = certificate
    for host in names(domain, layout['subscription_domain'] if layout else None):
        subprocess.run(['openssl', 'x509', '-in', cert, '-noout', '-checkhost', host],
                       stdout=subprocess.DEVNULL, check=True)
    keys = subprocess.check_output([str(XRAY), 'x25519'], text=True)
    values = dict(line.split(': ', 1) for line in keys.splitlines() if ': ' in line)
    private = values.get('PrivateKey')
    public = next((values[k] for k in ('Password (PublicKey)', 'Password', 'PublicKey') if k in values), None)
    if not private or not public:
        raise RuntimeError('pinned Xray did not generate a REALITY key pair')
    config = {'log': {'loglevel': 'info'},
              'inbounds': [], 'outbounds': [{'protocol': 'freedom', 'tag': 'direct',
              'settings': {'finalRules': [{'action': 'allow', 'network': 'tcp',
                                          'port': ORIGIN_PORT, 'ip': ['127.0.0.1/32']}]}}]}
    if address:
        # Public mode retains the pinned Xray private destination guard.
        config['outbounds'][0].pop('settings')
        if test_origin:
            # Only an explicitly private ACME fixture gets a narrow test origin.
            config['outbounds'][0]['settings'] = {'finalRules': [{'action': 'allow',
                'network': 'tcp', 'port': ORIGIN_PORT, 'ip': [test_origin + '/32']}]}
    clients = {}
    xhttp_path = (layout or {}).get('xhttp_path') or XHTTP_PATH
    for index, (profile, host) in enumerate((('P0', p0), ('P1', domain), ('P3', p3))):
        params = {'xray_version': VERSION, 'uuid': str(uuid.uuid4()), 'host': host,
                  'path': xhttp_path, 'port': 443, 'proxy_port': 19500 + index,
                  'target': f'127.0.0.1:{COVER_PORT}', 'private_key': private,
                  'public_key': public, 'short_id': secrets.token_hex(8), 'cert': cert, 'key': key}
        server, client = render_pair(profile, params)
        inbound = server['inbounds'][0]
        profile_port = (layout['p0_port'] if profile == 'P0' else layout['p3_port'] if profile == 'P3' else 443) if layout else 443
        inbound['port'] = profile_port if layout and profile != 'P1' else PORTS[profile]
        if layout and profile != 'P1':
            inbound['listen'] = address if expose_legacy_ports else '127.0.0.1'
            # Live Self-Steal Nginx backend on 127.0.0.1:19444 expects PROXY protocol v1.
            inbound['streamSettings']['realitySettings']['xver'] = 1
        _starter_emails = {
            'P0': 'starter-vless-reality-xhttp',
            'P1': 'starter-vless-xhttp-tls',
            'P3': 'starter-vless-reality-vision',
        }
        inbound['settings']['clients'][0]['email'] = _starter_emails.get(profile, f'starter-vless-{profile.lower()}')
        if 'xhttpSettings' in inbound['streamSettings']:
            # Anti-16KB defaults (padding, stream-up keep-alive, randomized xmux).
            inbound['streamSettings']['xhttpSettings'] = apply_anti_16kb(
                inbound['streamSettings']['xhttpSettings'])
        if profile == 'P1':
            # Nginx terminates TLS; grpc_pass uses HTTP/2 cleartext to Xray.
            inbound['streamSettings'].pop('tlsSettings')
            inbound['streamSettings']['security'] = 'none'
        config['inbounds'].append(inbound)
        if address:
            outbound = client['outbounds'][0]
            outbound['settings']['vnext'][0]['address'] = domain
            if layout:
                outbound['settings']['vnext'][0]['port'] = (
                    443 if (not expose_legacy_ports and profile == 'P3') else profile_port
                )
            if profile == 'P1':
                # The public profile uses the client's system trust.
                outbound['streamSettings']['tlsSettings'].pop('certificates')
        client_stream = client['outbounds'][0].get('streamSettings', {})
        if 'xhttpSettings' in client_stream:
            client_stream['xhttpSettings'] = apply_anti_16kb(client_stream['xhttpSettings'])
        clients[profile] = client
    def encode(value):
        return (json.dumps(value, indent=2) + '\n').encode()
    return {'stream': stream_config(domain, address, layout, address6=address6,
                                    expose_legacy_ports=expose_legacy_ports,
                                    cascade_stream_spec=cascade_stream_spec),
            'unit': render_service_unit(XRAY), 'xray': encode(config), 'clients': encode(clients)}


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


def update_managed_stream_config(
    stream_bytes: bytes,
    *,
    stream_path: Path = STREAM,
    state_path: Path = STATE_DIR / 'preview-web.json',
    lock_path: Path = STATE_DIR / 'preview-web.lock',
    trusttunnel_mux443_sni: str | None = None,
    run_cmd_fn=None,
    reload_nginx: bool = True,
) -> dict:
    """Atomically update 99-3xui-preview-stream.conf, verify nginx -t, and sync preview-web.json SHA-256."""
    safe_stream = path_safety.safe_confined_path(stream_path)
    safe_state = path_safety.safe_confined_path(state_path)
    safe_lock = path_safety.safe_confined_path(lock_path)
    if safe_stream.is_symlink():
        raise RuntimeError(f'refusing symlink Nginx stream config: {safe_stream}')
    if safe_state.is_symlink():
        raise RuntimeError(f'refusing symlink preview-web state: {safe_state}')

    runner = run_cmd_fn or (
        lambda argv: subprocess.run(list(argv), capture_output=True, text=True, timeout=20, check=False)
    )
    new_digest = hashlib.sha256(stream_bytes).hexdigest()

    def _apply() -> dict:
        previous = safe_stream.read_bytes() if safe_stream.is_file() else None
        if previous == stream_bytes:
            state_updated = _sync_stream_digest_in_state(
                safe_state,
                new_digest,
                trusttunnel_mux443_sni=trusttunnel_mux443_sni,
            )
            return {
                'status': 'UNCHANGED',
                'path': str(safe_stream),
                'sha256': new_digest,
                'stateUpdated': state_updated,
            }
        _atomic_write_bytes(safe_stream, stream_bytes, 0o644)
        try:
            test_res = runner(['nginx', '-t'])
            if test_res.returncode != 0:
                detail = (test_res.stderr or test_res.stdout or '').strip()
                raise RuntimeError(f'nginx -t failed for managed stream config: {detail}')
            if reload_nginx:
                rel_res = runner(['systemctl', 'reload', 'nginx'])
                if rel_res.returncode != 0:
                    detail = (rel_res.stderr or rel_res.stdout or '').strip()
                    raise RuntimeError(f'systemctl reload nginx failed: {detail}')
        except Exception:
            if previous is not None:
                _atomic_write_bytes(safe_stream, previous, 0o644)
            else:
                safe_stream.unlink(missing_ok=True)
            raise
        state_updated = _sync_stream_digest_in_state(
            safe_state,
            new_digest,
            trusttunnel_mux443_sni=trusttunnel_mux443_sni,
        )
        return {
            'status': 'UPDATED',
            'path': str(safe_stream),
            'sha256': new_digest,
            'stateUpdated': state_updated,
        }

    if fcntl is not None and safe_lock.parent.is_dir():
        fd = os.open(safe_lock, os.O_CREAT | os.O_RDWR | getattr(os, 'O_NOFOLLOW', 0), 0o600)
        with os.fdopen(fd, 'r+') as handle:
            fcntl.flock(handle, fcntl.LOCK_EX)
            return _apply()
    return _apply()


def _sync_stream_digest_in_state(
    state_path: Path,
    stream_sha256: str,
    *,
    trusttunnel_mux443_sni: str | None = None,
) -> bool:
    if not state_path.is_file():
        return False
    state = json.loads(state_path.read_text(encoding='utf-8'))
    if not isinstance(state, dict):
        return False
    changed = False
    transport_meta = state.get('transport')
    if isinstance(transport_meta, dict) and transport_meta.get('stream') != stream_sha256:
        transport_meta['stream'] = stream_sha256
        changed = True
    if trusttunnel_mux443_sni is not None:
        clean_sni = str(trusttunnel_mux443_sni).strip().lower()
        layout = state.get('layout')
        if isinstance(layout, dict):
            if clean_sni and layout.get('trusttunnel_mux443_sni') != clean_sni:
                layout['trusttunnel_mux443_sni'] = clean_sni
                changed = True
            elif not clean_sni and 'trusttunnel_mux443_sni' in layout:
                layout.pop('trusttunnel_mux443_sni', None)
                changed = True
    if not changed:
        return False
    _atomic_write_bytes(state_path, (json.dumps(state) + '\n').encode('utf-8'), 0o600)
    return True


def update_managed_http_config(
    http_bytes: bytes,
    *,
    http_path: Path = HTTP_CONF,
    state_path: Path = STATE_DIR / 'preview-web.json',
    lock_path: Path = STATE_DIR / 'preview-web.lock',
    cascade_xhttp_path: str | None = None,
    clear_cascade_xhttp_path: bool = False,
    cascade_xhttp_routes: list[dict] | None = None,
    clear_cascade_xhttp_routes: bool = False,
    run_cmd_fn=None,
    reload_nginx: bool = True,
) -> dict:
    """Atomically update 3xui-work-sun-preview.conf, verify nginx -t, and sync preview-web.json SHA-256."""
    safe_http = path_safety.safe_confined_path(http_path)
    safe_state = path_safety.safe_confined_path(state_path)
    safe_lock = path_safety.safe_confined_path(lock_path)
    if safe_http.is_symlink():
        raise RuntimeError(f'refusing symlink Nginx HTTP config: {safe_http}')
    if safe_state.is_symlink():
        raise RuntimeError(f'refusing symlink preview-web state: {safe_state}')

    runner = run_cmd_fn or (
        lambda argv: subprocess.run(list(argv), capture_output=True, text=True, timeout=20, check=False)
    )
    new_digest = hashlib.sha256(http_bytes).hexdigest()

    def _sync_http_state() -> bool:
        if not safe_state.is_file():
            return False
        state = json.loads(safe_state.read_text(encoding='utf-8'))
        if not isinstance(state, dict):
            return False
        changed = False
        if state.get('nginx') != new_digest:
            state['nginx'] = new_digest
            changed = True
        layout = state.get('layout')
        if isinstance(layout, dict):
            if clear_cascade_xhttp_routes:
                if 'cascade_xhttp_routes' in layout:
                    layout.pop('cascade_xhttp_routes', None)
                    changed = True
            elif cascade_xhttp_routes is not None:
                norm_routes = [
                    {
                        'exitId': str(r.get('exitId') or '').strip(),
                        'path': str(r.get('path') or '').strip(),
                        'port': int(r.get('port') or CASCADE_XHTTP_PORT),
                    }
                    for r in cascade_xhttp_routes
                    if isinstance(r, dict) and str(r.get('path') or '').strip()
                ]
                if norm_routes:
                    if layout.get('cascade_xhttp_routes') != norm_routes:
                        layout['cascade_xhttp_routes'] = norm_routes
                        changed = True
                elif 'cascade_xhttp_routes' in layout:
                    layout.pop('cascade_xhttp_routes', None)
                    changed = True
            if clear_cascade_xhttp_path:
                if 'cascade_xhttp_path' in layout:
                    layout.pop('cascade_xhttp_path', None)
                    changed = True
            elif cascade_xhttp_path is not None:
                clean_path = str(cascade_xhttp_path).strip()
                if clean_path and layout.get('cascade_xhttp_path') != clean_path:
                    layout['cascade_xhttp_path'] = clean_path
                    changed = True
        if not changed:
            return False
        _atomic_write_bytes(safe_state, (json.dumps(state) + '\n').encode('utf-8'), 0o600)
        return True

    def _apply() -> dict:
        previous = safe_http.read_bytes() if safe_http.is_file() else None
        if previous == http_bytes:
            state_updated = _sync_http_state()
            return {
                'status': 'UNCHANGED',
                'path': str(safe_http),
                'sha256': new_digest,
                'stateUpdated': state_updated,
            }
        _atomic_write_bytes(safe_http, http_bytes, 0o644)
        try:
            test_res = runner(['nginx', '-t'])
            if test_res.returncode != 0:
                detail = (test_res.stderr or test_res.stdout or '').strip()
                raise RuntimeError(f'nginx -t failed for managed HTTP config: {detail}')
            if reload_nginx:
                rel_res = runner(['systemctl', 'reload', 'nginx'])
                if rel_res.returncode != 0:
                    detail = (rel_res.stderr or rel_res.stdout or '').strip()
                    raise RuntimeError(f'systemctl reload nginx failed: {detail}')
        except Exception:
            if previous is not None:
                _atomic_write_bytes(safe_http, previous, 0o644)
            else:
                safe_http.unlink(missing_ok=True)
            raise
        state_updated = _sync_http_state()
        return {
            'status': 'UPDATED',
            'path': str(safe_http),
            'sha256': new_digest,
            'stateUpdated': state_updated,
        }

    if fcntl is not None and safe_lock.parent.is_dir():
        fd = os.open(safe_lock, os.O_CREAT | os.O_RDWR | getattr(os, 'O_NOFOLLOW', 0), 0o600)
        with os.fdopen(fd, 'r+') as handle:
            fcntl.flock(handle, fcntl.LOCK_EX)
            return _apply()
    return _apply()
