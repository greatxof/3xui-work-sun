#!/usr/bin/env python3
"""Xray v26.11.9+ preflight validator, REALITY target prober, and safer config apply."""
import copy
from dataclasses import asdict, dataclass, field
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import socket
import ssl
import subprocess
import tempfile
import time
import urllib.parse

try:
    import path_safety
    import recovery_journal
except ImportError:  # pragma: no cover
    from release import path_safety
    from release import recovery_journal


H2FLOW_MIN_WINDOW = 65535
H2FLOW_MAX_WINDOW = 1 << 30
MAX_GEODATA_ASSETS = 100
ALLOWED_FREEDOM_LOG_LEVELS = frozenset({'', 'none', 'debug', 'info', 'warning', 'error'})
ALLOWED_CRON_MACROS = frozenset({
    '@yearly', '@annually', '@monthly', '@weekly', '@daily', '@midnight', '@hourly',
})

_RFC1918_NETS = (
    ipaddress.IPv4Network((0x0A000000, 8)),
    ipaddress.IPv4Network((0xAC100000, 12)),
    ipaddress.IPv4Network((0xC0A80000, 16)),
)
_LOCAL_SAFE_NETS = _RFC1918_NETS + (
    ipaddress.IPv4Network((0x7F000000, 8)),
    ipaddress.IPv4Network((0xA9FE0000, 16)),
    ipaddress.IPv6Network((1, 128)),
    ipaddress.IPv6Network((0xFE80 << 112, 10)),
    ipaddress.IPv6Network((0xFC00 << 112, 7)),
)
_CGNAT_NET = ipaddress.IPv4Network((0x64400000, 10))
_BENCHMARK_NET = ipaddress.IPv4Network((0xC6120000, 15))
_LOOPBACK_V4 = str(ipaddress.IPv4Address(0x7F000001))
_LOOPBACK_V6 = str(ipaddress.IPv6Address(1))
_UNSPECIFIED_V4 = str(ipaddress.IPv4Address(0))
_ALLOWED_LABEL_CHARS = frozenset('abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-')
_PROXY_V2_SIG = b'\r\n\r\n\x00\r\nQUIT\n'


class PreflightError(RuntimeError):
    """Raised when Xray config preflight validation or REALITY probe fails."""


class SaferApplyRollbackError(PreflightError):
    """Raised when safer config apply failed after swap and automatically rolled back."""

    def __init__(self, message, *, backup_path=None):
        super().__init__(message)
        self.backup_path = backup_path


@dataclass
class PreflightReport:
    ok: bool
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    normalized_config: dict = field(default_factory=dict)

    def to_dict(self):
        return asdict(self)


def _default_run_cmd(args, *, timeout=30, env=None):
    return subprocess.run(
        list(args),
        capture_output=True,
        text=True,
        timeout=timeout,
        env=env,
        check=True,
    )


def _is_safe_unencrypted_address(address: str) -> tuple[bool, str]:
    """Match Xray v26.10.29+ requiresTransportSecurity: RFC1918/loopback/link-local/local-domain only."""
    host = (address or '').strip().rstrip('.').lower()
    if not host:
        return False, 'empty server address'
    if host in ('localhost',) or host.endswith(('.local', '.internal', '.localhost', '.home.arpa')):
        return True, ''
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return False, f'non-local domain {address!r} requires TLS, REALITY, or VLESS encryption'

    if ip in _CGNAT_NET:
        return False, f'CGNAT address {ip} (100.64.0.0/10) is rejected without encryption in Xray v26.10.29+'
    if ip in _BENCHMARK_NET:
        return False, f'benchmark address {ip} (198.18.0.0/15) is rejected without encryption in Xray v26.10.29+'
    if any(ip in net for net in _LOCAL_SAFE_NETS):
        return True, ''
    return False, f'non-RFC1918/public IP {ip} requires TLS, REALITY, or VLESS encryption'


def _parse_every_duration_seconds(expr: str) -> float | None:
    if not expr.startswith('@every '):
        return None
    body = expr[len('@every '):].strip()
    if not body:
        return -1.0
    total = 0.0
    pos = 0
    unit_mult = {
        'ns': 1e-9,
        'us': 1e-6,
        'µs': 1e-6,
        'ms': 1e-3,
        's': 1.0,
        'm': 60.0,
        'h': 3600.0,
    }
    for m in re.finditer(r'(\d+(?:\.\d+)?)(ns|us|µs|ms|s|m|h)', body):
        if m.start() != pos:
            return -1.0
        pos = m.end()
        total += float(m.group(1)) * unit_mult[m.group(2)]
    if pos != len(body) or pos == 0:
        return -1.0
    return total


def _validate_cron_field(token: str, low: int, high: int) -> bool:
    for part in token.split(','):
        if not part:
            return False
        step_parts = part.split('/')
        if len(step_parts) > 2:
            return False
        base = step_parts[0]
        if len(step_parts) == 2:
            if not step_parts[1].isdigit() or int(step_parts[1]) <= 0:
                return False
        if base == '*':
            continue
        if '-' in base:
            bounds = base.split('-')
            if len(bounds) != 2 or not bounds[0].isdigit() or not bounds[1].isdigit():
                return False
            a, b = int(bounds[0]), int(bounds[1])
            if not (low <= a <= b <= high):
                return False
        else:
            if not base.isdigit() or not (low <= int(base) <= high):
                return False
    return True


def validate_cron_expression(expr: str) -> str | None:
    """Return error string if invalid Xray geodata cron expression, else None."""
    if not isinstance(expr, str) or not expr.strip():
        return 'geodata.cron must be a non-empty string'
    text = expr.strip()
    if text in ALLOWED_CRON_MACROS:
        return None
    every_secs = _parse_every_duration_seconds(text)
    if every_secs is not None:
        if every_secs < 60.0:
            return f'geodata.cron @every interval {text!r} must be at least 1m (60s)'
        return None
    fields = text.split()
    if len(fields) != 5:
        return f'geodata.cron {text!r} must be a 5-field cron expression, macro, or @every >= 1m'
    ranges = ((0, 59), (0, 23), (1, 31), (1, 12), (0, 7))
    for tok, (lo, hi) in zip(fields, ranges):
        if not _validate_cron_field(tok, lo, hi):
            return f'geodata.cron field {tok!r} out of range ({lo}-{hi})'
    return None


def _validate_geodata(geodata: dict, errors: list[str]) -> None:
    if not isinstance(geodata, dict):
        errors.append('geodata section must be a JSON object')
        return
    if 'cron' in geodata and geodata['cron'] is not None:
        cron_err = validate_cron_expression(geodata['cron'])
        if cron_err:
            errors.append(cron_err)
    assets = geodata.get('assets')
    if assets is None:
        return
    if not isinstance(assets, list):
        errors.append('geodata.assets must be a list')
        return
    if len(assets) > MAX_GEODATA_ASSETS:
        errors.append(f'geodata.assets has {len(assets)} entries; maximum is {MAX_GEODATA_ASSETS}')
    for idx, asset in enumerate(assets):
        if not isinstance(asset, dict):
            errors.append(f'geodata.assets[{idx}] must be an object')
            continue
        fname = asset.get('file', '')
        if not isinstance(fname, str) or not fname.strip():
            errors.append(f'geodata.assets[{idx}].file must be non-empty')
        elif '/' in fname or '\\' in fname or '..' in fname or not fname.lower().endswith('.dat'):
            errors.append(f'geodata.assets[{idx}].file {fname!r} must be a plain .dat filename')
        url = asset.get('url', '')
        parsed = urllib.parse.urlparse(url) if isinstance(url, str) else None
        if not parsed or parsed.scheme != 'https' or not parsed.netloc:
            errors.append(f'geodata.assets[{idx}].url must be a valid https:// URL')


def _validate_freedom_outbound(outbound: dict, errors: list[str], warnings: list[str], *, auto_fix: bool) -> None:
    settings = outbound.get('settings')
    if not isinstance(settings, dict):
        return
    rules = settings.get('finalRules')
    if rules is None:
        return
    if not isinstance(rules, list):
        errors.append(f'freedom outbound {outbound.get("tag", "")!r}: finalRules must be a list')
        return
    tag = outbound.get('tag', 'direct')
    for idx, rule in enumerate(rules):
        if not isinstance(rule, dict):
            errors.append(f'freedom outbound {tag!r} finalRules[{idx}] must be an object')
            continue
        action = str(rule.get('action', '')).lower()
        if 'blockDelay' in rule:
            if auto_fix:
                if 'delay' not in rule:
                    rule['delay'] = rule['blockDelay']
                del rule['blockDelay']
                warnings.append(f'freedom outbound {tag!r} finalRules[{idx}]: migrated deprecated blockDelay -> delay')
            else:
                warnings.append(f'freedom outbound {tag!r} finalRules[{idx}]: blockDelay is deprecated; use delay')

        if action != 'block':
            has_delay = 'delay' in rule or 'blockDelay' in rule
            has_log = bool(rule.get('logLevel'))
            if has_delay or has_log:
                if auto_fix:
                    rule.pop('delay', None)
                    rule.pop('blockDelay', None)
                    rule.pop('logLevel', None)
                    warnings.append(
                        f'freedom outbound {tag!r} finalRules[{idx}]: stripped delay/logLevel from non-block rule'
                    )
                else:
                    errors.append(
                        f'freedom outbound {tag!r} finalRules[{idx}]: delay/logLevel only allowed on action="block"'
                    )
        else:
            lvl = str(rule.get('logLevel', '')).lower()
            if lvl not in ALLOWED_FREEDOM_LOG_LEVELS:
                errors.append(
                    f'freedom outbound {tag!r} finalRules[{idx}]: unknown logLevel {rule.get("logLevel")!r}'
                )


def _validate_h2flow_block(h2flow: object, loc: str, errors: list[str]) -> None:
    if not isinstance(h2flow, dict):
        errors.append(f'{loc}: h2Flow must be a JSON object')
        return
    for key in ('maxStreamReceiveWindow', 'maxConnectionReceiveWindow'):
        if key in h2flow and h2flow[key] is not None:
            val = h2flow[key]
            if type(val) is not int or (val != 0 and not (H2FLOW_MIN_WINDOW <= val <= H2FLOW_MAX_WINDOW)):
                errors.append(
                    f'{loc}: h2Flow.{key} must be 0 or between {H2FLOW_MIN_WINDOW} and {H2FLOW_MAX_WINDOW}'
                )
    if 'maxConnectionSendWindow' in h2flow and h2flow['maxConnectionSendWindow'] is not None:
        val = h2flow['maxConnectionSendWindow']
        if type(val) is not int or (val not in (-1, 0) and not (H2FLOW_MIN_WINDOW <= val <= H2FLOW_MAX_WINDOW)):
            errors.append(
                f'{loc}: h2Flow.maxConnectionSendWindow must be -1, 0, or between {H2FLOW_MIN_WINDOW} and {H2FLOW_MAX_WINDOW}'
            )


def _validate_stream_and_mux(
    entry: dict,
    *,
    is_inbound: bool,
    core_features: dict[str, bool] | None,
    errors: list[str],
    warnings: list[str],
) -> None:
    tag = entry.get('tag', '<untagged>')
    kind = 'inbound' if is_inbound else 'outbound'
    proto = str(entry.get('protocol', '')).lower()
    stream = entry.get('streamSettings') or {}
    if not isinstance(stream, dict):
        return
    network = str(stream.get('network') or stream.get('method') or 'tcp').lower()
    if network == 'splithttp':
        network = 'xhttp'

    if is_inbound and proto == 'vless' and network == 'xhttp':
        clients = (entry.get('settings') or {}).get('clients') or []
        for idx, client in enumerate(clients):
            if isinstance(client, dict) and client.get('flow'):
                errors.append(
                    f'inbound {tag!r} clients[{idx}].flow={client["flow"]!r} is incompatible with XHTTP; must be ""'
                )

    security = str(stream.get('security', '')).lower()
    if is_inbound and security == 'reality':
        _validate_reality_settings(entry, errors)

    xhttp = stream.get('xhttpSettings') or stream.get('splithttpSettings')
    if isinstance(xhttp, dict):
        h2flow = xhttp.get('h2Flow')
        extra = xhttp.get('extra')
        extra_h2flow = extra.get('h2Flow') if isinstance(extra, dict) else None
        for blk in (h2flow, extra_h2flow):
            if blk is not None:
                _validate_h2flow_block(blk, f'{kind} {tag!r}', errors)
                if core_features is not None and not core_features.get('h2Flow', False):
                    errors.append(
                        f'{kind} {tag!r} uses xhttpSettings.h2Flow, which active Xray core does not support'
                    )
        for ka_key in ('muxKeepAliveSecs', 'muxKeepAliveBytes'):
            if xhttp.get(ka_key) not in (None, ''):
                if str(xhttp.get('mode', '')).lower() == 'stream-one':
                    warnings.append(f'{kind} {tag!r}: {ka_key} is ignored in stream-one mode')
                if core_features is not None and not core_features.get('muxKeepAlive', core_features.get('h2Flow', False)):
                    errors.append(
                        f'{kind} {tag!r} uses {ka_key}, which active Xray core does not support'
                    )

    smux = entry.get('smux')
    if isinstance(smux, dict):
        if core_features is not None and not core_features.get('h2mux', False):
            errors.append(f'{kind} {tag!r} uses smux/h2mux, which active Xray core does not support')
        if not is_inbound:
            sproto = str(smux.get('protocol', '')).lower()
            if sproto not in ('', 'smux', 'h2mux'):
                errors.append(f'outbound {tag!r}: unsupported smux.protocol {smux.get("protocol")!r}')
            lhc = str(smux.get('logicalHalfClose', '')).lower()
            if sproto == 'h2mux' and lhc not in ('', 'off'):
                errors.append(f'outbound {tag!r}: smux.logicalHalfClose is not supported with h2mux')


def validate_xray_config(
    config: dict,
    *,
    core_features: dict[str, bool] | None = None,
    auto_fix_freedom: bool = False,
) -> PreflightReport:
    """Run Xray v26.11.9+ and Jolymmiles h2Flow/h2mux preflight checks on a config dict."""
    if not isinstance(config, dict):
        return PreflightReport(ok=False, errors=['Xray config must be a JSON object'], normalized_config={})

    normalized = copy.deepcopy(config)
    errors: list[str] = []
    warnings: list[str] = []

    if 'geodata' in normalized and normalized['geodata'] is not None:
        _validate_geodata(normalized['geodata'], errors)

    for inbound in normalized.get('inbounds') or []:
        if isinstance(inbound, dict):
            _validate_stream_and_mux(
                inbound,
                is_inbound=True,
                core_features=core_features,
                errors=errors,
                warnings=warnings,
            )
            ib_tag = str(inbound.get('tag') or '<untagged>')
            ib_proto = str(inbound.get('protocol') or '').lower()
            ib_settings = inbound.get('settings') or {}
            if ib_proto == 'dokodemo-door' and ib_tag.startswith('REVERSE-PUB-'):
                ib_port = inbound.get('port')
                if type(ib_port) is not int or not (1 <= ib_port <= 65535):
                    errors.append(f'inbound {ib_tag!r} (dokodemo-door): invalid listen port {ib_port!r}')
                elif ib_tag.endswith('-L4') and not (30000 <= ib_port <= 32767):
                    errors.append(f'inbound {ib_tag!r} (dokodemo-door): L4 publish port {ib_port} must be in 30000..32767')
                doko_net = str(ib_settings.get('network') or '').lower() if isinstance(ib_settings, dict) else ''
                if doko_net not in ('tcp', 'udp', 'tcp,udp'):
                    errors.append(f'inbound {ib_tag!r} (dokodemo-door): invalid network {doko_net!r}')
            elif ib_proto == 'vless' and isinstance(ib_settings, dict):
                for idx, client in enumerate(ib_settings.get('clients') or ()):
                    if isinstance(client, dict) and 'reverse' in client and client['reverse'] is not None:
                        rev_obj = client['reverse']
                        if not isinstance(rev_obj, dict) or not str(rev_obj.get('tag') or '').strip():
                            errors.append(f'inbound {ib_tag!r} clients[{idx}].reverse.tag must be a non-empty string')

    for outbound in normalized.get('outbounds') or []:
        if not isinstance(outbound, dict):
            continue
        tag = outbound.get('tag', '<untagged>')
        proto = str(outbound.get('protocol', '')).lower()
        if proto == 'freedom':
            _validate_freedom_outbound(outbound, errors, warnings, auto_fix=auto_fix_freedom)
        elif proto == 'vless':
            ob_st = outbound.get('settings')
            if isinstance(ob_st, dict) and 'reverse' in ob_st and ob_st['reverse'] is not None:
                rev_obj = ob_st['reverse']
                if not isinstance(rev_obj, dict) or not str(rev_obj.get('tag') or '').strip():
                    errors.append(f'outbound {tag!r} (vless): settings.reverse.tag must be a non-empty string')

        _validate_stream_and_mux(
            outbound,
            is_inbound=False,
            core_features=core_features,
            errors=errors,
            warnings=warnings,
        )

        # Unencrypted VLESS / Trojan outbound guard (Xray v26.10.29+)
        if proto in ('vless', 'trojan'):
            stream = outbound.get('streamSettings') or {}
            sec = str(stream.get('security', '')).lower()
            has_transport_sec = sec not in ('', 'none')
            settings = outbound.get('settings') or {}
            if proto == 'vless' and not has_transport_sec:
                for server in settings.get('vnext') or []:
                    addr = server.get('address', '') if isinstance(server, dict) else ''
                    users = server.get('users') or [] if isinstance(server, dict) else []
                    all_encrypted = bool(users) and all(
                        isinstance(u, dict) and u.get('encryption') not in (None, '', 'none')
                        for u in users
                    )
                    if not all_encrypted:
                        safe, reason = _is_safe_unencrypted_address(addr)
                        if not safe:
                            errors.append(f'outbound {tag!r} (vless): {reason}')
            elif proto == 'trojan' and not has_transport_sec:
                for server in settings.get('servers') or []:
                    addr = server.get('address', '') if isinstance(server, dict) else ''
                    safe, reason = _is_safe_unencrypted_address(addr)
                    if not safe:
                        errors.append(f'outbound {tag!r} (trojan): {reason}')

    return PreflightReport(
        ok=not errors,
        errors=errors,
        warnings=warnings,
        normalized_config=normalized,
    )


def is_valid_hostname(host: str) -> bool:
    """Validate RFC 1035 hostname without regex backtracking; rejects raw IPs and wildcards."""
    text = (host or '').strip().rstrip('.')
    if not text or len(text) > 253 or text.startswith('*'):
        return False
    try:
        ipaddress.ip_address(text)
        return False
    except ValueError:
        pass
    labels = text.split('.')
    for label in labels:
        if not 1 <= len(label) <= 63:
            return False
        if label.startswith('-') or label.endswith('-'):
            return False
        if not all(ch in _ALLOWED_LABEL_CHARS for ch in label):
            return False
    return not labels[-1].isdigit()


def _extract_unix_socket_path(dest: str) -> str | None:
    text = (dest or '').strip()
    if text.startswith('unix:'):
        return text[5:]
    if text.startswith('/'):
        return text
    return None


def is_local_reality_dest(dest: str) -> bool:
    """Return True when REALITY dest/target points to loopback TCP or a local Unix socket."""
    unix_path = _extract_unix_socket_path(dest)
    if unix_path is not None:
        return True
    try:
        host, _ = _split_host_port(dest, 443)
    except PreflightError:
        return False
    hlow = host.strip().lower()
    if hlow == 'localhost':
        return True
    try:
        return ipaddress.ip_address(hlow).is_loopback
    except ValueError:
        return False


def validate_reality_dest(dest: str) -> tuple[str, int | None, bool]:
    """Validate a REALITY dest/target as either a confined Unix socket or valid host:port."""
    text = (dest or '').strip()
    if not text:
        raise PreflightError('empty REALITY dest/target')
    unix_path = _extract_unix_socket_path(text)
    if unix_path is not None:
        confined = path_safety.safe_socket_or_file_path(unix_path)
        return str(confined), None, True
    host, port = _split_host_port(text, 443)
    if not 1 <= port <= 65535:
        raise PreflightError(f'REALITY port out of range: {port}')
    try:
        ipaddress.ip_address(host)
    except ValueError:
        if not is_valid_hostname(host):
            raise PreflightError(f'invalid REALITY dest host: {host!r}')
    return host, port, False


def validate_reality_xver(xver: object) -> int:
    """Validate REALITY PROXY protocol header version (0, 1, or 2)."""
    if type(xver) is not int or xver not in (0, 1, 2):
        raise PreflightError(f'invalid REALITY xver={xver!r}; expected integer 0, 1, or 2')
    return xver


def _registrable_parent(hostname: str) -> str:
    parts = hostname.strip().rstrip('.').lower().split('.')
    if len(parts) >= 2:
        return '.'.join(parts[-2:])
    return hostname.strip().lower()


def _is_local_only_domain(hostname: str) -> bool:
    h = hostname.strip().rstrip('.').lower()
    return h == 'localhost' or h.endswith(('.local', '.internal', '.localhost', '.home.arpa'))


def _validate_reality_settings(entry: dict, errors: list[str]) -> None:
    tag = entry.get('tag', '<untagged>')
    rs = (entry.get('streamSettings') or {}).get('realitySettings')
    if not isinstance(rs, dict):
        errors.append(f'inbound {tag!r}: realitySettings must be a JSON object')
        return

    raw_xver = rs.get('xver', 0)
    if type(raw_xver) is not int or raw_xver not in (0, 1, 2):
        errors.append(f'inbound {tag!r}: realitySettings.xver={raw_xver!r} must be 0, 1, or 2')

    raw_dest = rs.get('target') or rs.get('dest') or ''
    if not isinstance(raw_dest, str) or not raw_dest.strip():
        errors.append(f'inbound {tag!r}: realitySettings.target/dest is required')
        return
    try:
        dest_host, _, is_unix = validate_reality_dest(raw_dest)
    except (PreflightError, ValueError) as exc:
        errors.append(f'inbound {tag!r}: invalid realitySettings target/dest ({exc})')
        return

    server_names = rs.get('serverNames')
    if not isinstance(server_names, list) or not server_names:
        errors.append(f'inbound {tag!r}: realitySettings.serverNames must be a non-empty list')
        return

    is_local = is_unix or is_local_reality_dest(raw_dest)
    for idx, sn in enumerate(server_names):
        if not isinstance(sn, str) or not is_valid_hostname(sn):
            errors.append(f'inbound {tag!r}: realitySettings.serverNames[{idx}]={sn!r} is not a valid hostname')
            continue
        if not is_local:
            if _is_local_only_domain(sn):
                errors.append(
                    f'inbound {tag!r}: external REALITY dest {raw_dest!r} cannot pair with local serverName {sn!r}'
                )
                continue
            try:
                ipaddress.ip_address(dest_host)
                dest_is_ip = True
            except ValueError:
                dest_is_ip = False
            if not dest_is_ip and _registrable_parent(sn) != _registrable_parent(dest_host):
                errors.append(
                    f'inbound {tag!r}: external REALITY dest {raw_dest!r} does not match serverName {sn!r}; '
                    'use local Self-Steal dest for your own domain or keep dest/serverNames aligned'
                )


def _build_proxy_v1_header(is_ipv6: bool, dst_port: int) -> bytes:
    if is_ipv6:
        line = f'PROXY TCP6 {_LOOPBACK_V6} {_LOOPBACK_V6} 54321 {dst_port}\r\n'
    else:
        line = f'PROXY TCP4 {_LOOPBACK_V4} {_LOOPBACK_V4} 54321 {dst_port}\r\n'
    return line.encode('ascii')


def _build_proxy_v2_header(is_ipv6: bool, dst_port: int) -> bytes:
    if is_ipv6:
        src = ipaddress.IPv6Address(_LOOPBACK_V6).packed
        addr_bytes = src + src + (54321).to_bytes(2, 'big') + dst_port.to_bytes(2, 'big')
        fam_proto = 0x21  # AF_INET6 + STREAM
    else:
        src = ipaddress.IPv4Address(_LOOPBACK_V4).packed
        addr_bytes = src + src + (54321).to_bytes(2, 'big') + dst_port.to_bytes(2, 'big')
        fam_proto = 0x11  # AF_INET + STREAM
    return _PROXY_V2_SIG + bytes([0x21, fam_proto]) + len(addr_bytes).to_bytes(2, 'big') + addr_bytes


def _split_host_port(target: str, default_port: int = 443) -> tuple[str, int]:
    text = (target or '').strip()
    if not text:
        raise PreflightError('empty REALITY target')
    if text.startswith('['):
        close = text.find(']')
        if close <= 1:
            raise PreflightError(f'invalid IPv6 target: {target!r}')
        host = text[1:close]
        rest = text[close + 1:]
        if not rest:
            return host, default_port
        if not rest.startswith(':') or not rest[1:].isdigit():
            raise PreflightError(f'invalid IPv6 target port: {target!r}')
        return host, int(rest[1:])
    if text.count(':') == 1:
        host, port_s = text.split(':', 1)
        if not port_s.isdigit():
            raise PreflightError(f'invalid target port: {target!r}')
        return host, int(port_s)
    return text, default_port


def _open_raw_probe_socket(target: str, timeout: float) -> tuple[socket.socket, str, int, bool, bool]:
    host_or_sock, port, is_unix = validate_reality_dest(target)
    if is_unix:
        af_unix = getattr(socket, 'AF_UNIX', None)
        if af_unix is None:
            raise PreflightError('Unix domain socket probing is not supported on this OS')
        raw_sock = socket.socket(af_unix, socket.SOCK_STREAM)
        raw_sock.settimeout(timeout)
        raw_sock.connect(host_or_sock)
        return raw_sock, host_or_sock, 443, True, False
    raw_sock = socket.create_connection((host_or_sock, port), timeout=timeout)
    is_ipv6 = ':' in host_or_sock
    return raw_sock, host_or_sock, port, False, is_ipv6


def probe_reality_target(
    target: str,
    *,
    server_name: str | None = None,
    xver: int = 0,
    timeout: float = 5.0,
    require_h2: bool = False,
) -> dict:
    """Verify a REALITY cover target (TCP or Unix socket, optional PROXY v1/v2) accepts TLS 1.3."""
    t0 = time.monotonic()
    sni = (server_name or '').strip()
    is_local = is_local_reality_dest(target)
    try:
        ver = validate_reality_xver(xver)
        host_or_sock, port, is_unix = validate_reality_dest(target)
        if not sni:
            if is_unix:
                raise PreflightError('server_name is required when probing a Unix socket REALITY dest')
            sni = host_or_sock
        ctx = ssl.create_default_context()
        ctx.check_hostname = True
        ctx.verify_mode = ssl.CERT_REQUIRED
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        ctx.set_alpn_protocols(['h2', 'http/1.1'])
        raw_sock, _, eff_port, _, is_ipv6 = _open_raw_probe_socket(target, timeout)
        with raw_sock:
            if ver == 1:
                raw_sock.sendall(_build_proxy_v1_header(is_ipv6, eff_port))
            elif ver == 2:
                raw_sock.sendall(_build_proxy_v2_header(is_ipv6, eff_port))
            with ctx.wrap_socket(raw_sock, server_hostname=sni) as tls_sock:
                latency = round((time.monotonic() - t0) * 1000.0, 2)
                alpn = tls_sock.selected_alpn_protocol()
                if require_h2 and alpn != 'h2':
                    return {
                        'target': host_or_sock if is_unix else f'{host_or_sock}:{eff_port}',
                        'host': sni if is_unix else host_or_sock,
                        'port': eff_port,
                        'serverName': sni,
                        'xver': ver,
                        'isLocal': is_local,
                        'ok': False,
                        'tlsVersion': tls_sock.version(),
                        'alpn': alpn,
                        'latencyMs': latency,
                        'error': f'ALPN h2 not negotiated (got {alpn!r})',
                    }
                return {
                    'target': host_or_sock if is_unix else f'{host_or_sock}:{eff_port}',
                    'host': sni if is_unix else host_or_sock,
                    'port': eff_port,
                    'serverName': sni,
                    'xver': ver,
                    'isLocal': is_local,
                    'ok': True,
                    'tlsVersion': tls_sock.version(),
                    'alpn': alpn,
                    'latencyMs': latency,
                    'error': None,
                }
    except (OSError, ssl.SSLError, ValueError, PreflightError) as exc:
        latency = round((time.monotonic() - t0) * 1000.0, 2)
        return {
            'target': target,
            'host': sni or target,
            'port': 443,
            'serverName': sni or target,
            'xver': xver if type(xver) is int else 0,
            'isLocal': is_local,
            'ok': False,
            'tlsVersion': None,
            'alpn': None,
            'latencyMs': latency,
            'error': str(exc),
        }


def select_reality_target(
    primary_target: str,
    fallback_targets: tuple[str, ...] | list[str] = (),
    *,
    server_name: str | None = None,
    timeout: float = 5.0,
    probe_fn=None,
) -> tuple[dict, list[dict]]:
    """Probe primary REALITY target and fall back to first healthy spare target if unreachable."""
    prober = probe_fn or probe_reality_target
    candidates = [primary_target, *[t for t in fallback_targets if t and t != primary_target]]
    results: list[dict] = []
    for cand in candidates:
        res = prober(cand, server_name=server_name, timeout=timeout)
        results.append(res)
        if res.get('ok'):
            return res, results
    summary = '; '.join(f"{r.get('target')}: {r.get('error')}" for r in results)
    raise PreflightError(f'all REALITY targets failed TLS 1.3 probe: {summary}')


def _listener_keys(config: dict | None) -> set[tuple[str, int, str]]:
    keys: set[tuple[str, int, str]] = set()
    if not isinstance(config, dict):
        return keys
    for ib in config.get('inbounds') or []:
        if not isinstance(ib, dict):
            continue
        port = ib.get('port')
        if type(port) is not int or port <= 0:
            continue
        listen = str(ib.get('listen') or '0.0.0.0')
        proto = str(ib.get('protocol') or '').lower()
        sock_type = 'udp' if proto in ('wireguard', 'hysteria', 'hysteria2') else 'tcp'
        keys.add((listen, port, sock_type))
    return keys


def _default_bind_check(listen: str, port: int, sock_type: str) -> None:
    addr = _UNSPECIFIED_V4 if listen in ('', _UNSPECIFIED_V4) else listen
    family = socket.AF_INET6 if ':' in addr else socket.AF_INET
    stype = socket.SOCK_DGRAM if sock_type == 'udp' else socket.SOCK_STREAM
    with socket.socket(family, stype) as sock:
        if sock_type == 'tcp':
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind((addr, port))


def check_ports_available(
    config: dict,
    *,
    existing_config: dict | None = None,
    check_bind_fn=None,
) -> list[tuple[str, int, str]]:
    """Verify any newly introduced listeners can bind without conflicting with running processes."""
    binder = check_bind_fn or _default_bind_check
    existing = _listener_keys(existing_config)
    desired = _listener_keys(config)
    checked = []
    for listen, port, sock_type in sorted(desired - existing):
        try:
            binder(listen, port, sock_type)
        except OSError as exc:
            raise PreflightError(
                f'port bind preflight failed for {sock_type} {listen}:{port}: {exc}'
            ) from exc
        checked.append((listen, port, sock_type))
    return checked


def _atomic_write_json_file(path: Path, data: dict, mode: int = 0o600) -> None:
    raw = os.fspath(path)
    parent_safe = path_safety.safe_confined_path(os.path.dirname(os.path.abspath(raw)))
    confined = parent_safe / os.path.basename(os.path.abspath(raw))
    if confined.is_symlink():
        raise PreflightError(f'refusing to overwrite symlink config: {confined}')
    path = path_safety.safe_confined_path(raw)
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.is_symlink():
        raise PreflightError(f'refusing to overwrite symlink config: {path}')
    tmp = path.parent / f'.{path.name}.swap-{secrets.token_hex(8)}'
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, 'O_NOFOLLOW', 0)
    fd = os.open(tmp, flags, mode)
    try:
        with os.fdopen(fd, 'w', encoding='utf-8', newline='\n') as dst:
            fd = -1
            if os.name == 'posix':
                os.fchmod(dst.fileno(), mode)
            dst.write(json.dumps(data, indent=2, ensure_ascii=False) + '\n')
            dst.flush()
            os.fsync(dst.fileno())
        os.replace(tmp, path)
        recovery_journal.sync_directory(path.parent)
    finally:
        if fd >= 0:
            os.close(fd)
        if tmp.exists():
            tmp.unlink()


def safer_apply_xray_config(
    candidate_config: dict,
    *,
    config_path: Path,
    xray_bin: Path,
    service: str | None = None,
    backup_dir: Path | None = None,
    core_features: dict[str, bool] | None = None,
    auto_fix_freedom: bool = True,
    restart: bool = True,
    run_cmd_fn=None,
    check_bind_fn=None,
) -> dict:
    """Validate, port-check, `xray run -test`, backup, atomically apply, and auto-rollback on error."""
    runner = run_cmd_fn or _default_run_cmd
    cpath = path_safety.safe_confined_path(config_path)
    xbin = path_safety.safe_xray_binary_path(xray_bin)

    report = validate_xray_config(
        candidate_config,
        core_features=core_features,
        auto_fix_freedom=auto_fix_freedom,
    )
    if not report.ok:
        raise PreflightError('Xray config preflight failed: ' + '; '.join(report.errors))

    existing_cfg = None
    if cpath.is_file() and not cpath.is_symlink():
        existing_cfg = json.loads(cpath.read_text(encoding='utf-8'))

    checked_ports = check_ports_available(
        report.normalized_config,
        existing_config=existing_cfg,
        check_bind_fn=check_bind_fn,
    )

    with tempfile.TemporaryDirectory(prefix='3xui-cfg-test-') as tdir:
        tmp_cfg = Path(tdir) / 'candidate.json'
        tmp_cfg.write_text(json.dumps(report.normalized_config, indent=2) + '\n', encoding='utf-8')
        try:
            if runner is _default_run_cmd and (cpath.parent / 'geoip.dat').exists():
                env = {**os.environ, 'XRAY_LOCATION_ASSET': str(cpath.parent)}
                _default_run_cmd([str(xbin), 'run', '-test', '-c', str(tmp_cfg)], env=env)
            else:
                runner([str(xbin), 'run', '-test', '-c', str(tmp_cfg)])
        except (OSError, subprocess.SubprocessError) as exc:
            stderr = getattr(exc, 'stderr', '') or getattr(exc, 'stdout', '') or str(exc)
            raise PreflightError(f'`xray run -test` rejected candidate config: {stderr}') from exc

    backup_file = None
    if existing_cfg is not None:
        bdir = path_safety.safe_confined_path(backup_dir) if backup_dir else cpath.parent
        bdir.mkdir(mode=0o700, parents=True, exist_ok=True)
        backup_file = bdir / f'{cpath.name}.bak-{time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())}-{secrets.token_hex(3)}'
        _atomic_write_json_file(backup_file, existing_cfg, mode=0o600)

    try:
        _atomic_write_json_file(cpath, report.normalized_config, mode=0o600)
        if restart and service:
            runner(['systemctl', 'restart', service])
            runner(['systemctl', 'is-active', '--quiet', service])
    except Exception as exc:
        if backup_file is not None and existing_cfg is not None:
            try:
                _atomic_write_json_file(cpath, existing_cfg, mode=0o600)
                if restart and service:
                    runner(['systemctl', 'restart', service])
                    runner(['systemctl', 'is-active', '--quiet', service])
            except Exception as rb_exc:
                raise PreflightError(
                    f'config apply failed ({exc}) AND rollback failed ({rb_exc}); backup at {backup_file}'
                ) from rb_exc
            raise SaferApplyRollbackError(
                f'config apply failed ({exc}); automatically rolled back from {backup_file}',
                backup_path=str(backup_file),
            ) from exc
        raise PreflightError(f'config apply failed: {exc}') from exc

    return {
        'status': 'APPLIED',
        'configPath': str(cpath),
        'backupPath': str(backup_file) if backup_file else None,
        'checkedNewPorts': checked_ports,
        'warnings': report.warnings,
    }
