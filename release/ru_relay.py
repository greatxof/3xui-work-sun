"""Lightweight --role ru-relay (transparent TCP/UDP :443 SNI transit relay, no panel DB)."""
from __future__ import annotations

import ipaddress
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile

STREAM_CONF = Path('/etc/nginx/modules-enabled/99-3xui-ru-relay-stream.conf')
STREAM_MODULE = Path('/etc/nginx/modules-enabled/50-mod-stream.conf')
STATE_FILE = Path('/var/lib/3xui-work-sun/ru-relay-state.json')

_HOST_RE = re.compile(r'^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}$')


class RuRelayError(RuntimeError):
    """Raised when ru-relay validation or Nginx deployment fails."""


def validate_host_port(value: str, *, default_port: int = 443) -> tuple[str, int]:
    """Validate an upstream host[:port] (hostname, IPv4, or [IPv6]:port)."""
    raw = str(value or '').strip()
    if not raw or any(ch in raw for ch in ' ;\r\n\t{}'):
        raise RuRelayError(f'invalid upstream endpoint: {value!r}')
    if raw.startswith('['):
        if ']' not in raw:
            raise RuRelayError(f'invalid IPv6 upstream endpoint: {value!r}')
        host_part, rest = raw[1:].split(']', 1)
        try:
            ipaddress.IPv6Address(host_part)
        except ValueError as exc:
            raise RuRelayError(f'invalid IPv6 upstream address: {host_part!r}') from exc
        port = default_port
        if rest:
            if not rest.startswith(':') or not rest[1:].isdigit():
                raise RuRelayError(f'invalid upstream port in {value!r}')
            port = int(rest[1:])
        host_formatted = f'[{host_part}]'
    else:
        if ':' in raw:
            host_part, port_str = raw.rsplit(':', 1)
            if not port_str.isdigit():
                raise RuRelayError(f'invalid upstream port in {value!r}')
            port = int(port_str)
        else:
            host_part = raw
            port = default_port
        try:
            ipaddress.IPv4Address(host_part)
        except ValueError:
            if not _HOST_RE.fullmatch(host_part):
                raise RuRelayError(f'invalid upstream hostname or IP: {host_part!r}')
        host_formatted = host_part

    if not 1 <= port <= 65535:
        raise RuRelayError(f'upstream port out of range: {port}')
    return host_formatted, port


def validate_domain(domain: str) -> str:
    val = str(domain or '').strip().lower()
    if not val or len(val) > 253 or not _HOST_RE.fullmatch(val):
        raise RuRelayError(f'invalid domain for ru-relay: {domain!r}')
    return val


TRUSTTUNNEL_RELAY_TCP_PORTS = (28443, 28445, 28446)
TRUSTTUNNEL_RELAY_UDP_PORTS = (28445,)


def render_stream_config(
    *,
    domain: str,
    upstream: str,
    sub_domain: str | None = None,
    listen_v4: str | None = None,
    listen_v6: str | None = None,
    relay_udp_443: bool = True,
    relay_trusttunnel: bool = False,
) -> str:
    """Render a minimal Nginx stream config that transparently relays TCP/UDP :443 to upstream."""
    dom = validate_domain(domain)
    sub = validate_domain(sub_domain) if sub_domain else None
    up_host, up_port = validate_host_port(upstream, default_port=443)
    target = f'{up_host}:{up_port}'

    tcp_listen = f'{listen_v4}:443' if listen_v4 else '443'
    udp_listen = f'{listen_v4}:443 udp' if listen_v4 else '443 udp'

    map_entries = [f'        {dom} {target};']
    if sub and sub != dom:
        map_entries.append(f'        {sub} {target};')
    map_entries.append(f'        default {target};')
    map_body = '\n'.join(map_entries)

    servers = [
        f'    server {{ listen {tcp_listen}; ssl_preread on; proxy_pass $ru_relay_backend; proxy_connect_timeout 10s; proxy_timeout 300s; }}'
    ]
    if listen_v6:
        ipaddress.IPv6Address(listen_v6)
        servers.append(
            f'    server {{ listen [{listen_v6}]:443; ssl_preread on; proxy_pass $ru_relay_backend; proxy_connect_timeout 10s; proxy_timeout 300s; }}'
        )
    if relay_udp_443:
        servers.append(
            f'    server {{ listen {udp_listen}; proxy_pass {target}; proxy_timeout 60s; }}'
        )
        if listen_v6:
            servers.append(
                f'    server {{ listen [{listen_v6}]:443 udp; proxy_pass {target}; proxy_timeout 60s; }}'
            )
    if relay_trusttunnel:
        for port in TRUSTTUNNEL_RELAY_TCP_PORTS:
            lp = f'{listen_v4}:{port}' if listen_v4 else str(port)
            servers.append(
                f'    server {{ listen {lp}; proxy_pass {up_host}:{port}; proxy_connect_timeout 10s; proxy_timeout 300s; }}'
            )
        for port in TRUSTTUNNEL_RELAY_UDP_PORTS:
            lp = f'{listen_v4}:{port} udp' if listen_v4 else f'{port} udp'
            servers.append(
                f'    server {{ listen {lp}; proxy_pass {up_host}:{port}; proxy_timeout 180s; }}'
            )

    servers_block = '\n'.join(servers)
    return (
        '# Managed by 3xui-work-sun (--role ru-relay); transparent :443 TCP/UDP relay.\n'
        'stream {\n'
        '    map $ssl_preread_server_name $ru_relay_backend {\n'
        f'{map_body}\n'
        '    }\n'
        f'{servers_block}\n'
        '}\n'
    )


def _atomic_write(path: Path, data: bytes, mode: int) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f'.{path.name}.tmp-', dir=str(path.parent))
    tmp_path = Path(tmp_name)
    try:
        os.write(fd, data)
        os.close(fd)
        fd = -1
        tmp_path.chmod(mode)
        tmp_path.replace(path)
    finally:
        if fd >= 0:
            os.close(fd)
        tmp_path.unlink(missing_ok=True)


def _default_run(argv: list[str]) -> subprocess.CompletedProcess:
    return subprocess.run(argv, capture_output=True, text=True, timeout=30, check=False)


def install_ru_relay(
    *,
    domain: str,
    upstream: str,
    sub_domain: str | None = None,
    listen_v4: str | None = None,
    listen_v6: str | None = None,
    relay_udp_443: bool = True,
    relay_trusttunnel: bool = False,
    stream_conf: Path = STREAM_CONF,
    state_file: Path = STATE_FILE,
    dry_run: bool = False,
    run_fn=_default_run,
    which_fn=shutil.which,
) -> dict:
    """Install or update the lightweight ru-relay Nginx stream configuration with atomic rollback."""
    config_text = render_stream_config(
        domain=domain,
        upstream=upstream,
        sub_domain=sub_domain,
        listen_v4=listen_v4,
        listen_v6=listen_v6,
        relay_udp_443=relay_udp_443,
        relay_trusttunnel=relay_trusttunnel,
    )
    up_host, up_port = validate_host_port(upstream, default_port=443)
    plan = {
        'status': 'DRY_RUN_OK' if dry_run else 'INSTALLED',
        'role': 'ru-relay',
        'domain': validate_domain(domain),
        'subscriptionDomain': validate_domain(sub_domain) if sub_domain else None,
        'upstream': f'{up_host}:{up_port}',
        'listenV4': listen_v4 or '0.0.0.0',
        'listenV6': listen_v6,
        'relayUdp443': bool(relay_udp_443),
        'relayTrustTunnel': bool(relay_trusttunnel),
        'streamConfig': str(stream_conf),
        'stateFile': str(state_file),
    }
    if dry_run:
        plan['renderedConfig'] = config_text
        return plan

    if not which_fn('nginx'):
        raise RuRelayError('nginx with libnginx-mod-stream is required for --role ru-relay')

    previous = stream_conf.read_bytes() if stream_conf.is_file() else None
    _atomic_write(stream_conf, config_text.encode('utf-8'), 0o644)
    try:
        test_res = run_fn(['nginx', '-t'])
        if test_res.returncode != 0:
            detail = (test_res.stderr or test_res.stdout or '').strip()
            raise RuRelayError(f'nginx -t failed for ru-relay: {detail}')
        if which_fn('systemctl'):
            rel_res = run_fn(['systemctl', 'reload-or-restart', 'nginx'])
            if rel_res.returncode != 0:
                detail = (rel_res.stderr or rel_res.stdout or '').strip()
                raise RuRelayError(f'failed to reload nginx for ru-relay: {detail}')
    except Exception:
        if previous is not None:
            _atomic_write(stream_conf, previous, 0o644)
        else:
            stream_conf.unlink(missing_ok=True)
        raise

    _atomic_write(state_file, (json.dumps(plan, indent=2) + '\n').encode('utf-8'), 0o600)
    return plan
