"""Strict two-name deployment, with explicit REALITY ports and owned panel setup."""
import http.cookiejar
import json
import os
from pathlib import Path
import re
import secrets
import socket
import sqlite3
import subprocess
import time
import urllib.error
import urllib.parse
import urllib.request

PANEL = Path('/opt/3xui-work-sun/panel/x-ui')
DATA = Path('/var/lib/3xui-work-sun')
PANEL_STATE = DATA / 'preview-panel.json'
WORK_SUN_WEB_ROOT = Path('/var/www/3xui-work-sun/active')
LEGACY_WEB_ROOT = Path('/var/www/3xui-work-sun/decoy')
DEFAULT_XHTTP_PATH = '/xhttp/'
CASCADE_XHTTP_PORT = 19446
_XHTTP_PATH_RE = re.compile(r'^/[A-Za-z0-9/_-]+/$')


def generate_random_xhttp_path():
    return f'/assets/stream-{secrets.token_hex(6)}/'


def generate_random_cascade_xhttp_path(slug=None):
    clean = re.sub(r'[^a-z0-9-]', '', str(slug or '').strip().lower()).strip('-')
    if clean:
        return f'/assets/cascade-{clean}-{secrets.token_hex(4)}/'
    return f'/assets/cascade-{secrets.token_hex(6)}/'


def resolve_web_root(use_work_sun_web=None):
    if use_work_sun_web is True:
        return WORK_SUN_WEB_ROOT.as_posix()
    if use_work_sun_web is False:
        return LEGACY_WEB_ROOT.as_posix()
    if (WORK_SUN_WEB_ROOT / 'index.html').is_file():
        return WORK_SUN_WEB_ROOT.as_posix()
    return LEGACY_WEB_ROOT.as_posix()


def site_root_locations(use_work_sun_web=None, alt_svc_h3=True):
    web_root = resolve_web_root(use_work_sun_web)
    alt_svc = ' add_header Alt-Svc \'h3=":443"; ma=86400\' always;' if alt_svc_h3 else ''
    root_headers = (
        'add_header Cache-Control "no-cache, must-revalidate" always; '
        'add_header X-Content-Type-Options "nosniff" always; '
        f'add_header Referrer-Policy "no-referrer" always;{alt_svc}'
    )
    asset_headers = (
        'add_header X-Content-Type-Options "nosniff" always; '
        'add_header Referrer-Policy "no-referrer" always;'
    )
    return (
        f'location = / {{ root {web_root}; try_files /index.html =404; {root_headers} }} '
        f'location ^~ /assets/ {{ root {web_root}; try_files $uri =404; {asset_headers} }} '
        'location = /favicon.ico { return 204; access_log off; log_not_found off; }'
    )


def dns_name(name):
    return (isinstance(name, str) and len(name) <= 253 and
            re.fullmatch(r'(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}', name))


def layout(args, regular):
    if not args.subscription_domain:
        if args.panel_path or args.p0_port != 8443 or args.p3_port != 9443 or args.subscription_port != 2096:
            raise RuntimeError('two-domain options require --subscription-domain')
        return None
    if not args.public_bind or args.public_subscriptions:
        raise RuntimeError('--subscription-domain requires public mode; subscriptions are automatic')
    if not dns_name(args.domain) or not dns_name(args.subscription_domain) or args.domain == args.subscription_domain:
        raise RuntimeError('two distinct lower-case DNS domains required')
    ports = (args.p0_port, args.p3_port, args.subscription_port)
    reserved = {22, 53, 80, 443, 2053, 18080, 18443, 19440, 19441, 19443, 19444, 19445, 29177}
    if len(set(ports)) != 3 or any(not 1024 <= x <= 65535 or x in reserved for x in ports):
        raise RuntimeError('conflicting or invalid two-domain port')
    saved = None
    if PANEL_STATE.exists() or PANEL_STATE.is_symlink():
        regular(PANEL_STATE)
        if PANEL_STATE.stat().st_mode & 0o077:
            raise RuntimeError('panel setup state is not private')
        saved = json.loads(PANEL_STATE.read_text())
    path = args.panel_path or (saved['layout']['panel_path'] if saved else '/console-' + secrets.token_hex(16) + '/')
    if not re.fullmatch(r'/[A-Za-z0-9_-]{16,80}/', path) or path.startswith(('/xhttp', '/assets', '/sub', '/json', '/clash')):
        raise RuntimeError('panel path must be one private segment of 16-80 safe characters')
    result = {'subscription_domain': args.subscription_domain, 'p0_port': args.p0_port,
              'p3_port': args.p3_port, 'subscription_port': args.subscription_port, 'panel_path': path}
    if saved:
        # Hardening later adds web_port/sub paths/xhttp_path to the saved layout; only
        # the operator-visible identity must match. The saved layout is returned as-is
        # so the randomized XHTTP endpoint persists across --upgrade (a legacy layout
        # without xhttp_path keeps the historical /xhttp/ route).
        saved_layout = saved.get('layout') or {}
        if any(saved_layout.get(k) != v for k, v in result.items()):
            raise RuntimeError('two-domain panel identity changed; automatic migration refused')
        return saved_layout
    result['xhttp_path'] = generate_random_xhttp_path()
    return result


def settings():
    with sqlite3.connect((DATA / 'x-ui.db').as_uri() + '?mode=ro', uri=True) as db:
        return dict(db.execute('SELECT key,value FROM settings'))


def desired_settings(domain, spec):
    sub = spec['subscription_domain']
    web_port = int(spec.get('web_port') or 2053)
    sub_path = spec.get('sub_path') or '/sub/'
    sub_json_path = spec.get('sub_json_path') or '/json/'
    return {'webBasePath': spec['panel_path'], 'webListen': '127.0.0.1', 'webPort': web_port,
            'webDomain': domain, 'subEnable': True, 'subListen': '127.0.0.1',
            'subPort': spec['subscription_port'], 'subDomain': sub,
            'subCertFile': '', 'subKeyFile': '', 'subPath': sub_path, 'subJsonEnable': True,
            'subJsonPath': sub_json_path, 'subClashEnable': True, 'subClashPath': '/clash/',
            'subURI': f'https://{sub}{sub_path}', 'subJsonURI': f'https://{sub}{sub_json_path}',
            'subClashURI': f'https://{sub}/clash/'}


def same_settings(values, desired):
    def canonical(value):
        return str(value).lower() if isinstance(value, bool) else str(value)
    return all(canonical(values.get(k, '')) == canonical(v) for k, v in desired.items())


def check_subscription_port(spec):
    port = spec['subscription_port']
    if subprocess.check_output(['ss', '-H', '-ltnp', f'sport = :{port}'], text=True).strip():
        raise RuntimeError('subscription port already has a listener')
    with socket.socket() as probe:
        probe.bind(('127.0.0.1', port))


def panel_setup(domain, spec, fresh, atomic, regular, inspect):
    """Use pinned CLI/API contracts; never write the panel SQLite database directly."""
    expected = desired_settings(domain, spec)
    saved = None
    if PANEL_STATE.exists():
        regular(PANEL_STATE)
        saved = json.loads(PANEL_STATE.read_text())
        if saved.get('layout') != spec or saved.get('domain') != domain:
            raise RuntimeError('panel setup owner differs')
        if saved.get('phase') == 'READY':
            if not same_settings(settings(), expected):
                raise RuntimeError('managed panel settings changed externally; refusing overwrite')
            return
    if not saved:
        if not fresh:
            raise RuntimeError('existing panel has no strict-mode ownership; automatic adoption refused')
        env = {k: v for k, v in os.environ.items() if not k.startswith('XUI_')}
        env.update(XUI_DB_FOLDER=str(DATA), XUI_DB_TYPE='sqlite',
                   XUI_BIN_FOLDER=str(PANEL.parent / 'bin'), XUI_LOG_FOLDER='/var/log/3xui-work-sun')
        result = subprocess.run([str(PANEL), 'setting', '-getApiToken',
                                 '-tokenName', 'preview-two-domain-setup', '-tokenScope', 'admin'],
                                cwd=PANEL.parent, env=env, capture_output=True, text=True, timeout=30)
        match = re.search(r'^apiToken: (\S+)$', result.stdout, re.M)
        if result.returncode or not match:
            raise RuntimeError('pinned panel CLI setup token unavailable (output withheld)')
        saved = {'phase': 'CONFIGURING', 'domain': domain, 'layout': spec, 'api_token': match[1]}
        atomic(PANEL_STATE, (json.dumps(saved) + '\n').encode(), 0o600)
    current = settings()
    current_port = int(current.get('webPort') or 2053)
    base = current.get('webBasePath', '/') or '/'
    if not re.fullmatch(r'/(?:[A-Za-z0-9_-]+/)*', base):
        raise RuntimeError('unsupported existing panel base path')
    # Never follow redirects carrying the admin token off the verified loopback backend.
    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, *args, **kwargs):
            raise RuntimeError('panel API redirect refused')
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
    def call(path, payload):
        req = urllib.request.Request(f'http://127.0.0.1:{current_port}' + base + 'panel/api/' + path,
              data=json.dumps(payload).encode(), headers={'Content-Type': 'application/json',
              'Authorization': 'Bearer ' + saved['api_token'], 'Host': current.get('webDomain') or domain})
        try:
            with opener.open(req, timeout=15) as response:
                result = json.load(response)
        except (OSError, ValueError) as exc:
            raise RuntimeError('panel API setup failed (response withheld): ' + type(exc).__name__) from None
        if not result.get('success'):
            raise RuntimeError('panel API rejected setup (response withheld)')
        return result.get('obj')
    if not same_settings(current, expected):
        all_settings = call('setting/all', {})
        all_settings.update(expected)
        call('setting/update', all_settings)
    subprocess.run(['systemctl', 'restart', '3xui-work-sun.service'], check=True, timeout=30)
    for _ in range(60):
        try:
            inspect()
            with socket.create_connection(('127.0.0.1', spec['subscription_port']), timeout=.3):
                pass
            if same_settings(settings(), expected):
                break
        except (OSError, RuntimeError, subprocess.SubprocessError):
            pass
        time.sleep(.5)
    else:
        raise RuntimeError('configured panel did not become ready; private setup state retained')
    saved['phase'] = 'READY'
    atomic(PANEL_STATE, (json.dumps(saved) + '\n').encode(), 0o600)


def _normalize_cascade_xhttp_routes(eff_xhttp_path, cascade_xhttp_path, cascade_xhttp_routes, spec):
    raw_routes = cascade_xhttp_routes
    if raw_routes is None:
        if cascade_xhttp_path is not None:
            raw_routes = [{'path': cascade_xhttp_path, 'port': CASCADE_XHTTP_PORT}] if cascade_xhttp_path else []
        elif isinstance(spec.get('cascade_xhttp_routes'), list):
            raw_routes = spec.get('cascade_xhttp_routes')
        elif spec.get('cascade_xhttp_path'):
            raw_routes = [{'path': spec.get('cascade_xhttp_path'), 'port': CASCADE_XHTTP_PORT}]
        else:
            raw_routes = []
    normalized = []
    seen_paths = {eff_xhttp_path}
    seen_ports = set()
    for item in raw_routes:
        if not isinstance(item, dict):
            raise RuntimeError(f'invalid cascade XHTTP route entry: {item!r}')
        route_path = str(item.get('path') or '').strip()
        route_port = int(item.get('port') or CASCADE_XHTTP_PORT)
        if not route_path or not _XHTTP_PATH_RE.fullmatch(route_path):
            raise RuntimeError(f'invalid cascade XHTTP path: {route_path!r}')
        if route_path in seen_paths:
            raise RuntimeError(f'cascade XHTTP path collides with existing route: {route_path!r}')
        if not 1024 <= route_port <= 65535:
            raise RuntimeError(f'invalid cascade XHTTP port: {route_port}')
        if route_port in seen_ports:
            raise RuntimeError(f'cascade XHTTP port collides with existing route: {route_port}')
        seen_paths.add(route_path)
        seen_ports.add(route_port)
        normalized.append((route_path, route_port))
    return normalized


def nginx(domain, port, sandbox, subscriptions, address, spec, use_work_sun_web=None,
          ipv6_enabled=False, xhttp_path=None, alt_svc_h3=True, cascade_xhttp_path=None,
          cascade_xhttp_routes=None, gate_etc_dir=None):
    sub = spec['subscription_domain']
    eff_xhttp_path = xhttp_path or spec.get('xhttp_path') or DEFAULT_XHTTP_PATH
    if not _XHTTP_PATH_RE.fullmatch(eff_xhttp_path):
        raise RuntimeError(f'invalid XHTTP path: {eff_xhttp_path!r}')
    eff_cascade_routes = _normalize_cascade_xhttp_routes(
        eff_xhttp_path, cascade_xhttp_path, cascade_xhttp_routes, spec
    )
    challenge = "location ^~ /.well-known/acme-challenge/ { root /var/www/3xui-work-sun/decoy; try_files $uri =404; }"
    private_logs = 'access_log off; error_log /dev/null crit;'
    site_root = site_root_locations(use_work_sun_web, alt_svc_h3=alt_svc_h3)
    deny = 'location ~ (^|/)\\. { return 404; } location / { return 404; }'
    listen_v6 = f' listen [::]:{port};' if ipv6_enabled else ''
    config = '# Managed by 3xui-work-sun; strict two-domain mode.\n'
    for name in (domain, sub):
        # Keep the bootstrap HTTP page until a verified certificate is available.
        # Once TLS is configured, retain HTTP-01 and redirect every other URI to
        # this fixed validated hostname, never an arbitrary request authority.
        if sandbox:
            routes = f'location / {{ return 308 https://{name}$request_uri; }}'
        else:
            root = site_root if name == domain else ''
            routes = root + ' ' + deny
        config += f'server {{ listen {port};{listen_v6} server_name {name}; {private_logs} if ($host != {name}) {{ return 404; }} {challenge} {routes} }}\n'
    if not sandbox:
        return config.encode()
    cert, key = sandbox
    try:
        import preview_nginx_packages as _nginx_pkgs
    except ImportError:  # pragma: no cover
        from release import preview_nginx_packages as _nginx_pkgs
    use_http2_dir = _nginx_pkgs.supports_http2_directive()
    def tls(name, *, proxy_protocol=False):
        pp = ' proxy_protocol' if proxy_protocol else ''
        port_num = 19444 if proxy_protocol else 18443
        extra_realip = ' set_real_ip_from 127.0.0.1; real_ip_header proxy_protocol;' if proxy_protocol else ''
        if use_http2_dir:
            listen_part = f"listen 127.0.0.1:{port_num} ssl{pp}; http2 on;"
        else:
            listen_part = f"listen 127.0.0.1:{port_num} ssl http2{pp};"
        return f"{listen_part} port_in_redirect off; server_name {name}; ssl_certificate {cert}; ssl_certificate_key {key};{extra_realip} {private_logs} if ($ssl_server_name != {name}) {{ return 421; }} if ($host != {name}) {{ return 421; }}"
    panel = '/' + str(spec['panel_path']).strip('/') + '/'
    web_port = int(spec.get('web_port') or 2053)
    xhttp_location = (
        f"location ^~ {eff_xhttp_path} {{ access_log off; grpc_pass grpc://127.0.0.1:19441;\n"
        f"        grpc_set_header Host {domain}; client_max_body_size 0;\n"
        "        grpc_read_timeout 600s; grpc_send_timeout 600s; grpc_socket_keepalive on; }"
    )
    for route_path, route_port in eff_cascade_routes:
        xhttp_location += (
            f"\n    location ^~ {route_path} {{ access_log off; grpc_pass grpc://127.0.0.1:{route_port};\n"
            f"        grpc_set_header Host {domain}; client_max_body_size 0;\n"
            "        grpc_read_timeout 600s; grpc_send_timeout 600s; grpc_socket_keepalive on; }"
        )
    gate_dir = Path(gate_etc_dir) if gate_etc_dir is not None else Path('/etc/3xui-work-sun')
    gate_http_inc = (gate_dir / 'panel-gate-http.conf').as_posix()
    gate_server_inc = (gate_dir / 'panel-gate-server.conf').as_posix()
    reverse_server_inc = (gate_dir / 'reverse-server.conf').as_posix()
    panel_locations = f"""include {gate_server_inc};
    location = {panel.rstrip('/')} {{ if ($panel_gate_cookie = 0) {{ return 404; }} return 308 https://{domain}{panel}; }}
    location = {panel}panel/api/mcp {{ return 404; }}
    location ^~ {panel}panel/api/mcp/ {{ return 404; }}
    location ^~ {panel} {{
        if ($panel_gate_cookie = 0) {{ return 404; }}
        proxy_pass http://127.0.0.1:{web_port};
        proxy_http_version 1.1;
        proxy_set_header Host {domain};
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $remote_addr;
        proxy_set_header X-Forwarded-Proto https;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection $preview_connection_upgrade;
        proxy_cookie_flags ~ secure httponly samesite=lax;
    }}"""
    sub_locations = ''
    if subscriptions:
        for path in subscriptions['paths']:
            sub_locations += f"""
    location ^~ {path} {{
        proxy_pass http://127.0.0.1:{subscriptions['port']};
        proxy_cache off;
        proxy_set_header Host {sub};
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $remote_addr;
        proxy_set_header X-Forwarded-Proto https;
    }}
"""
    config += f"""
map $http_upgrade $preview_connection_upgrade {{ default upgrade; '' close; }}
include {gate_http_inc};
server {{ listen 127.0.0.1:18443 ssl default_server; ssl_reject_handshake on; {private_logs} }}
server {{
    {tls(domain)}
    {xhttp_location}
    {site_root}
    {panel_locations}
    include {reverse_server_inc};
    {deny}
}}
server {{ {tls(sub)}
    add_header Referrer-Policy no-referrer always;
    add_header Cache-Control no-store always;
{sub_locations}{deny} }}
"""
    # Live Self-Steal TLS 1.3/H2 cover endpoint: PROXY protocol v1 + HTML5 decoy + P1 XHTTP + private panel.
    config += f"""
server {{
    {tls(domain, proxy_protocol=True)} ssl_protocols TLSv1.3;
    {xhttp_location}
    {site_root}
    {panel_locations}
    include {reverse_server_inc};
    {deny}
}}
server {{ {tls(sub, proxy_protocol=True)}
    add_header Referrer-Policy no-referrer always;
    add_header Cache-Control no-store always;
{sub_locations}{deny} }}
"""
    return config.encode()
