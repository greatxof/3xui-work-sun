"""Owned loopback Xray and TCP 443 routing for the Debian preview sandbox."""
import json
from pathlib import Path
import re
import secrets
import socket
import subprocess
import uuid

from preview_profiles import VERSION, render_pair
from xhttp_hardening import apply_anti_16kb

XRAY = Path('/opt/3xui-pro-fork/panel/bin/xray-linux-amd64')
UNIT = Path('/etc/systemd/system/3xui-preview-xray.service')
STREAM = Path('/etc/nginx/modules-enabled/99-3xui-preview-stream.conf')
MODULE = Path('/etc/nginx/modules-enabled/50-mod-stream.conf')
STATE_DIR = Path('/var/lib/3xui-pro-fork')
CONFIG = STATE_DIR / 'preview-xray.json'
CLIENTS = STATE_DIR / 'preview-xray-clients.json'
FILES = {'stream': (STREAM, 0o644), 'unit': (UNIT, 0o644),
         'xray': (CONFIG, 0o600), 'clients': (CLIENTS, 0o600)}
HTTPS_PORT = 18443
PORTS = {'P0': 19440, 'P1': 19441, 'P3': 19443}
COVER_PORT = 19444
TRUSTTUNNEL_MUX443_PORT = 19445
ORIGIN_PORT = 18099
XHTTP_PATH = '/xhttp/'
_SNI_HOST_RE = re.compile(r'^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$')

SERVICE = b'''[Unit]
Description=3xui preview sandbox Xray transports
After=network.target nginx.service

[Service]
Type=simple
ExecStart=/opt/3xui-pro-fork/panel/bin/xray-linux-amd64 run -config /var/lib/3xui-pro-fork/preview-xray.json
Restart=on-failure
UMask=0077
NoNewPrivileges=true
CapabilityBoundingSet=
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
PrivateDevices=true
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6

[Install]
WantedBy=multi-user.target
'''


def names(domain, subscription_domain=None):
    if subscription_domain:
        return (domain, subscription_domain)
    return (domain, 'panel.' + domain, 'p0.' + domain, 'p3.' + domain)


def stream_config(
    domain,
    address=None,
    layout=None,
    address6=None,
    expose_legacy_ports=True,
    trusttunnel_mux443_sni=None,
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
        if mux_sni:
            if not _SNI_HOST_RE.fullmatch(mux_sni):
                raise RuntimeError(f'invalid TrustTunnel mux443 SNI: {mux_sni!r}')
            if mux_sni in {str(domain).strip().lower(), str(layout['subscription_domain']).strip().lower()}:
                raise RuntimeError(f'TrustTunnel mux443 SNI {mux_sni!r} collides with main or subscription domain')
            tt_mux_line = f"\n        {mux_sni} 127.0.0.1:{TRUSTTUNNEL_MUX443_PORT};"
        return f"""# Managed by 3xui-pro-fork preview; strict two-domain ingress.
stream {{
    map $ssl_preread_server_name $preview_backend {{
        {domain} {domain_backend};
        {layout['subscription_domain']} 127.0.0.1:{HTTPS_PORT};{tt_mux_line}
        default 127.0.0.1:{HTTPS_PORT};
    }}
    server {{ listen {address}:443; ssl_preread on; proxy_pass $preview_backend; }}{listen6}
}}
""".encode()
    site, panel, p0, p3 = names(domain)
    return f'''# Managed by 3xui-pro-fork preview.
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
    def verify_sni(name):
        return f'http2 on; if ($ssl_server_name != {name}) {{ return 421; }}'
    site_routes = f'''{verify_sni(site)}
    location ^~ {XHTTP_PATH} {{
        access_log off;
        grpc_pass grpc://127.0.0.1:{PORTS['P1']};
        grpc_set_header Host {site};
        client_max_body_size 0;
        grpc_read_timeout 120s;
        grpc_send_timeout 120s;
    }}'''
    defaults = f'''
server {{
    listen 127.0.0.1:{HTTPS_PORT} ssl default_server;
    ssl_reject_handshake on;
}}
server {{
    listen 127.0.0.1:{COVER_PORT} ssl;
    http2 on;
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
              expose_legacy_ports=True):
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
        inbound['settings']['clients'][0]['email'] = f'preview-{profile}'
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
                                    expose_legacy_ports=expose_legacy_ports),
            'unit': SERVICE, 'xray': encode(config), 'clients': encode(clients)}
