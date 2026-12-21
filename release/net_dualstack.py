#!/usr/bin/env python3
"""Dual-Stack IPv6 resolution, state persistence, and scoped nftables/ufw firewall management."""
from __future__ import annotations

from dataclasses import dataclass
import ipaddress
import json
import os
from pathlib import Path
import re
import shutil
import socket
import subprocess
import time
from typing import Callable, Iterable, Sequence

try:
    import path_safety
    import recovery_journal
except ImportError:  # pragma: no cover
    from release import path_safety
    from release import recovery_journal


MODES = ('auto', 'enable', 'disable')
DEFAULT_STATE_FILE = Path('/var/lib/3xui-work-sun/dualstack-state.json')
DEFAULT_SYSCTL_FILE = Path('/etc/sysctl.d/99-3xui-work-sun-ipv6.conf')
DEFAULT_NFT_PERSIST_FILE = Path('/etc/nftables.d/3xui-work-sun.nft')
NFT_TABLE_NAME = 'xui_work_sun'
LEGACY_REALITY_PORTS = (8443, 9443, 10443)
DEFAULT_IPV6_TCP_PORTS = (20443, 20444, 21195)
DEFAULT_IPV6_UDP_PORTS = (21194,)
_IFACE_NAME_RE = re.compile(r'^[A-Za-z0-9_.:-]{1,32}$')


class DualStackError(RuntimeError):
    """Raised when --ipv6 enable prerequisites fail or dual-stack setup cannot proceed."""


Ipv6ModeError = DualStackError


@dataclass(frozen=True)
class DualStackDecision:
    requested_mode: str
    enabled: bool
    public_ipv6: str | None = None
    reason: str = ''
    status_line: str = ''

    def to_dict(self) -> dict:
        return {
            'requested_mode': self.requested_mode,
            'enabled': self.enabled,
            'public_ipv6': self.public_ipv6,
            'reason': self.reason,
            'status_line': self.status_line,
        }


def is_global_ipv6(value: str) -> bool:
    try:
        ip = ipaddress.ip_address(str(value or '').strip().split('%', 1)[0])
    except ValueError:
        return False
    return ip.version == 6 and ip.is_global and not ip.is_multicast


def normalize_ipv6(value: str) -> str:
    return str(ipaddress.IPv6Address(str(value or '').strip().split('%', 1)[0]))


def is_ipv6_stack_enabled(disable_ipv6_path: Path = Path('/proc/sys/net/ipv6/conf/all/disable_ipv6')) -> bool:
    try:
        if disable_ipv6_path.exists():
            return disable_ipv6_path.read_text(encoding='ascii').strip() == '0'
    except OSError:
        return False
    return True


def detect_host_ipv6(if_inet6_path: Path = Path('/proc/net/if_inet6')) -> list[str]:
    """Return global unicast IPv6 addresses assigned to non-loopback interfaces."""
    found: list[str] = []
    seen: set[str] = set()
    try:
        with open(if_inet6_path, encoding='ascii') as handle:
            for line in handle:
                parts = line.split()
                if len(parts) < 6 or parts[5] == 'lo':
                    continue
                raw = parts[0]
                if len(raw) != 32:
                    continue
                addr = ':'.join(raw[i:i + 4] for i in range(0, 32, 4))
                if is_global_ipv6(addr):
                    norm = normalize_ipv6(addr)
                    if norm not in seen:
                        seen.add(norm)
                        found.append(norm)
    except OSError:
        pass
    return found


def resolve_aaaa(domain: str) -> list[str]:
    try:
        infos = socket.getaddrinfo(domain, None, socket.AF_INET6, socket.SOCK_STREAM)
    except (socket.gaierror, OSError):
        return []
    return sorted({normalize_ipv6(info[4][0]) for info in infos if info and len(info) > 4 and info[4]})


def can_bind_ipv6(address: str) -> bool:
    try:
        with socket.socket(socket.AF_INET6, socket.SOCK_STREAM) as sock:
            sock.bind((normalize_ipv6(address), 0))
        return True
    except OSError:
        return False


def resolve_ipv6_mode(
    mode: str = 'auto',
    domain: str | Sequence[str] = '',
    sub_domain: str | None = None,
    public_bind_ipv6: str | None = None,
    *,
    host_addresses: Iterable[str] | None = None,
    aaaa_lookup: Callable[[str], list[str]] = resolve_aaaa,
    bind_check: Callable[[str], bool] = can_bind_ipv6,
    global_check: Callable[[str], bool] | None = None,
    ipv6_stack_enabled_fn: Callable[[], bool] | None = None,
) -> DualStackDecision:
    """Resolve IPv6 Dual-Stack vs IPv4-only fallback fail-safely before system mutation."""
    req_mode = str(mode or 'auto').strip().lower()
    if req_mode not in MODES:
        raise DualStackError(f'--ipv6 must be one of {", ".join(MODES)}')

    if req_mode == 'disable':
        reason = 'forced by --ipv6 disable'
        return DualStackDecision(
            requested_mode='disable',
            enabled=False,
            public_ipv6=None,
            reason=reason,
            status_line=f'IPv6 Mode: disabled ({reason})',
        )

    if isinstance(domain, (list, tuple)):
        raw_domains = list(domain)
        if sub_domain:
            raw_domains.append(sub_domain)
    else:
        raw_domains = [domain, sub_domain]
    domains = [str(d).strip() for d in raw_domains if isinstance(d, str) and d.strip()]

    is_global = global_check or is_global_ipv6
    stack_fn = ipv6_stack_enabled_fn or is_ipv6_stack_enabled

    problem = ''
    chosen: str | None = None

    if not stack_fn():
        problem = 'kernel IPv6 stack is disabled'
    elif public_bind_ipv6:
        if not is_global(public_bind_ipv6):
            problem = '--public-bind-ipv6 is not a global IPv6 address'
        else:
            cand = normalize_ipv6(public_bind_ipv6)
            if not bind_check(cand):
                problem = '--public-bind-ipv6 failed bind() check'
            elif not domains:
                problem = 'no domains to verify AAAA records'
            else:
                for name in domains:
                    records = {normalize_ipv6(r) for r in aaaa_lookup(name)}
                    if not records:
                        problem = f'no AAAA record for {name}'
                        break
                    if cand not in records:
                        problem = f'AAAA of {name} ({", ".join(sorted(records))}) does not match --public-bind-ipv6 ({cand})'
                        break
                if not problem:
                    chosen = cand
    else:
        raw_hosts = host_addresses if host_addresses is not None else detect_host_ipv6()
        hosts = [normalize_ipv6(a) for a in raw_hosts if is_global(a)]
        if not hosts:
            problem = 'no global IPv6 address on host'
        elif not domains:
            problem = 'no domains to verify AAAA records'
        else:
            candidates = set(hosts)
            for name in domains:
                records = {normalize_ipv6(r) for r in aaaa_lookup(name)}
                if not records:
                    problem = f'no AAAA record for {name}'
                    break
                candidates &= records
                if not candidates:
                    problem = f'AAAA of {name} does not match host IPv6'
                    break
            if not problem:
                cand = sorted(candidates)[0]
                if not bind_check(cand):
                    problem = f'host IPv6 {cand} failed bind() check'
                else:
                    chosen = cand

    if problem:
        if req_mode == 'enable':
            raise DualStackError(f'--ipv6 enable: {problem}')
        reason = f'auto-fallback: {problem}'
        return DualStackDecision(
            requested_mode=req_mode,
            enabled=False,
            public_ipv6=None,
            reason=reason,
            status_line=f'IPv6 Mode: disabled ({reason})',
        )

    return DualStackDecision(
        requested_mode=req_mode,
        enabled=True,
        public_ipv6=chosen,
        reason='dual-stack active',
        status_line=f'IPv6 Mode: enabled ({chosen})',
    )


def write_dualstack_state(
    decision: DualStackDecision | dict,
    *,
    state_file: Path = DEFAULT_STATE_FILE,
    public_ipv4: str | None = None,
    domain: str | None = None,
    sub_domain: str | None = None,
    udp_443_hysteria2: bool = True,
    hy2_port: int = 24443,
    expose_legacy_ports: bool = False,
    ipv6_tcp_ports: tuple[int, ...] | list[int] = (),
    ipv6_udp_ports: tuple[int, ...] | list[int] = (),
) -> Path:
    """Persist Dual-Stack state atomically for M2 Go subscription generator and M4 CLI."""
    dec = decision.to_dict() if isinstance(decision, DualStackDecision) else dict(decision)
    sfile = path_safety.safe_confined_path(state_file)
    sfile.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    clean_v6_tcp = sorted({_validate_port(int(p), 'ipv6_tcp') for p in ipv6_tcp_ports})
    clean_v6_udp = sorted({_validate_port(int(p), 'ipv6_udp') for p in ipv6_udp_ports})
    payload = {
        'ipv6_enabled': bool(dec.get('enabled', dec.get('ipv6_enabled', False))),
        'public_ipv6': dec.get('public_ipv6') or None,
        'requested_mode': str(dec.get('requested_mode') or 'auto'),
        'reason': str(dec.get('reason') or ''),
        'status_line': str(dec.get('status_line') or ''),
        'public_ipv4': public_ipv4 or None,
        'domain': domain or None,
        'sub_domain': sub_domain or None,
        'udp_443_hysteria2': bool(udp_443_hysteria2),
        'hy2_port': int(hy2_port),
        'expose_legacy_ports': bool(expose_legacy_ports),
        'ipv6_tcp_ports': clean_v6_tcp,
        'ipv6_udp_ports': clean_v6_udp,
        'updated_at_utc': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()),
    }
    recovery_journal.atomic_write_json(
        sfile,
        payload,
        mode=0o600,
        embed_integrity=False,
        write_sidecar=False,
    )
    return sfile


def read_dualstack_state(state_file: Path = DEFAULT_STATE_FILE) -> dict | None:
    sfile = path_safety.safe_confined_path(state_file)
    if sfile.is_symlink():
        raise DualStackError(f'symlink dualstack state refused: {sfile}')
    if not sfile.is_file():
        return None
    try:
        data = json.loads(sfile.read_text(encoding='utf-8'))
    except (OSError, ValueError) as exc:
        raise DualStackError(f'corrupt dualstack state {sfile}: {exc}') from exc
    if not isinstance(data, dict):
        raise DualStackError(f'dualstack state must be a JSON object: {sfile}')
    return data


def _default_run_cmd(argv: list[str], *, input_text: str | None = None, timeout: int = 30) -> subprocess.CompletedProcess:
    return subprocess.run(
        list(argv),
        input=input_text,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )


def detect_default_v6_egress_iface(run_cmd=None) -> str | None:
    runner = run_cmd or _default_run_cmd
    try:
        res = runner(['ip', '-6', '-j', 'route', 'show', 'default'])
    except (OSError, subprocess.SubprocessError):
        return None
    if res.returncode != 0 or not (res.stdout or '').strip():
        return None
    try:
        routes = json.loads(res.stdout)
    except ValueError:
        return None
    for route in routes:
        if isinstance(route, dict):
            dev = str(route.get('dev') or '').strip()
            if dev and dev != 'lo' and _IFACE_NAME_RE.fullmatch(dev):
                return dev
    return None


def _validate_port(port: int, label: str) -> int:
    if type(port) is not int or not 1 <= port <= 65535:
        raise DualStackError(f'invalid {label} port: {port!r}')
    return port


def build_nftables_ruleset(
    *,
    ipv6_enabled: bool,
    udp_443_hysteria2: bool = True,
    hy2_port: int = 24443,
    wg_port: int = 51820,
    awg_port: int = 29177,
    openvpn_port: int | None = 41194,
    expose_legacy_ports: bool = False,
    legacy_ports: tuple[int, ...] | list[int] = LEGACY_REALITY_PORTS,
    ipv6_tcp_ports: tuple[int, ...] | list[int] = (),
    ipv6_udp_ports: tuple[int, ...] | list[int] = (),
    extra_tcp_ports: tuple[int, ...] | list[int] = (),
    extra_udp_ports: tuple[int, ...] | list[int] = (),
    egress_v6_iface: str | None = None,
) -> str:
    """Build an atomic, isolated `table inet xui_work_sun` nftables ruleset."""
    _validate_port(hy2_port, 'hy2')
    _validate_port(wg_port, 'wg')
    _validate_port(awg_port, 'awg')
    if openvpn_port is not None:
        _validate_port(openvpn_port, 'openvpn')

    clean_legacy = sorted({_validate_port(int(p), 'legacy') for p in legacy_ports})
    clean_v6_tcp = sorted({_validate_port(int(p), 'ipv6_tcp') for p in ipv6_tcp_ports})
    clean_v6_udp = sorted({_validate_port(int(p), 'ipv6_udp') for p in ipv6_udp_ports})
    clean_extra_tcp = sorted({_validate_port(int(p), 'extra_tcp') for p in extra_tcp_ports})
    clean_extra_udp = sorted({_validate_port(int(p), 'extra_udp') for p in extra_udp_ports})
    tcp_ports = {80, 443}
    tcp_ports.update(clean_extra_tcp)
    tcp_set = ', '.join(str(p) for p in sorted(tcp_ports))
    udp_ports = [awg_port, wg_port, hy2_port]
    if openvpn_port is not None:
        udp_ports.append(openvpn_port)
    if udp_443_hysteria2:
        udp_ports.append(443)
    udp_ports.extend(clean_extra_udp)
    udp_set = ', '.join(str(p) for p in sorted(set(udp_ports)))

    lines = [
        f'add table inet {NFT_TABLE_NAME}',
        f'flush table inet {NFT_TABLE_NAME}',
        f'table inet {NFT_TABLE_NAME} {{',
        '    chain input {',
        '        type filter hook input priority filter; policy accept;',
        '        tcp dport 22 accept',
        f'        tcp dport {{ {tcp_set} }} accept',
        f'        udp dport {{ {udp_set} }} accept',
    ]
    if ipv6_enabled and clean_v6_tcp:
        v6_tcp_set = ', '.join(str(p) for p in clean_v6_tcp)
        lines.append(f'        meta nfproto ipv6 tcp dport {{ {v6_tcp_set} }} accept')
    if ipv6_enabled and clean_v6_udp:
        v6_udp_set = ', '.join(str(p) for p in clean_v6_udp)
        lines.append(f'        meta nfproto ipv6 udp dport {{ {v6_udp_set} }} accept')
    if clean_legacy:
        legacy_set = ', '.join(str(p) for p in clean_legacy)
        if expose_legacy_ports:
            lines.append(f'        tcp dport {{ {legacy_set} }} accept')
        else:
            lines.append(f'        iifname != "lo" tcp dport {{ {legacy_set} }} drop')
    lines.append('    }')

    lines.extend([
        '    chain prerouting {',
        '        type nat hook prerouting priority dstnat; policy accept;',
    ])
    if udp_443_hysteria2:
        lines.append(f'        iifname != "lo" udp dport 443 redirect to :{hy2_port}')
    lines.append('    }')

    if ipv6_enabled:
        lines.extend([
            '    chain forward {',
            '        type filter hook forward priority filter; policy accept;',
            '        ct state established,related accept',
            '        meta nfproto ipv6 accept',
            '    }',
        ])
        if egress_v6_iface:
            if not _IFACE_NAME_RE.fullmatch(egress_v6_iface):
                raise DualStackError(f'unsafe egress interface name: {egress_v6_iface!r}')
            lines.extend([
                '    chain postrouting {',
                '        type nat hook postrouting priority srcnat; policy accept;',
                f'        iifname != "{egress_v6_iface}" oifname "{egress_v6_iface}" meta nfproto ipv6 masquerade',
                '    }',
            ])

    lines.append('}')
    return '\n'.join(lines) + '\n'


def _apply_ufw_rules(
    *,
    ipv6_enabled: bool = False,
    udp_443_hysteria2: bool,
    hy2_port: int,
    wg_port: int,
    awg_port: int,
    openvpn_port: int | None,
    expose_legacy_ports: bool,
    legacy_ports: tuple[int, ...],
    ipv6_tcp_ports: tuple[int, ...] = (),
    ipv6_udp_ports: tuple[int, ...] = (),
    extra_tcp_ports: tuple[int, ...] = (),
    extra_udp_ports: tuple[int, ...] = (),
    runner,
) -> bool:
    status_res = runner(['ufw', 'status'])
    if status_res.returncode != 0 or 'Status: active' not in (status_res.stdout or ''):
        return False
    allow_rules = [
        '22/tcp',
        '80/tcp',
        '443/tcp',
        f'{awg_port}/udp',
        f'{wg_port}/udp',
        f'{hy2_port}/udp',
    ]
    if openvpn_port is not None:
        allow_rules.append(f'{openvpn_port}/udp')
    if udp_443_hysteria2:
        allow_rules.append('443/udp')
    else:
        runner(['ufw', 'delete', 'allow', '443/udp'])
    for port in sorted(set(extra_tcp_ports)):
        allow_rules.append(f'{port}/tcp')
    for port in sorted(set(extra_udp_ports)):
        allow_rules.append(f'{port}/udp')
    if ipv6_enabled:
        for port in sorted(set(ipv6_tcp_ports)):
            allow_rules.append(f'{port}/tcp')
        for port in sorted(set(ipv6_udp_ports)):
            allow_rules.append(f'{port}/udp')

    seen: set[str] = set()
    for rule in allow_rules:
        if rule in seen:
            continue
        seen.add(rule)
        res = runner(['ufw', 'allow', rule, 'comment', '3xui-work-sun'])
        if res.returncode != 0:
            res = runner(['ufw', 'allow', rule])
        if res.returncode != 0:
            raise DualStackError(f'ufw allow {rule} failed: {(res.stderr or res.stdout or "").strip()}')

    for port in sorted(set(legacy_ports)):
        if expose_legacy_ports:
            res = runner(['ufw', 'allow', f'{port}/tcp'])
            if res.returncode != 0:
                raise DualStackError(f'ufw allow {port}/tcp failed')
        else:
            runner(['ufw', 'delete', 'allow', f'{port}/tcp'])
    return True


def _apply_iptables_fallback(
    *,
    ipv6_enabled: bool,
    udp_443_hysteria2: bool,
    hy2_port: int,
    wg_port: int,
    awg_port: int,
    openvpn_port: int | None,
    expose_legacy_ports: bool,
    legacy_ports: tuple[int, ...],
    ipv6_tcp_ports: tuple[int, ...] = (),
    ipv6_udp_ports: tuple[int, ...] = (),
    egress_v6_iface: str | None,
    runner,
    which_fn,
) -> list[str]:
    applied: list[str] = []
    bins = ['iptables']
    if ipv6_enabled and which_fn('ip6tables'):
        bins.append('ip6tables')

    def ensure_rule(binary: str, table: str | None, chain: str, spec: list[str]) -> None:
        base = [binary] + (['-t', table] if table else [])
        chk = runner([*base, '-C', chain, *spec])
        if chk.returncode != 0:
            ins = runner([*base, '-I', chain, '1', *spec])
            if ins.returncode != 0:
                raise DualStackError(f'{binary} rule failed: {" ".join(spec)}')

    def remove_rule(binary: str, table: str | None, chain: str, spec: list[str]) -> None:
        base = [binary] + (['-t', table] if table else [])
        while runner([*base, '-C', chain, *spec]).returncode == 0:
            runner([*base, '-D', chain, *spec])

    for binary in bins:
        if not which_fn(binary):
            continue
        applied.append(binary)
        ensure_rule(binary, None, 'INPUT', ['-p', 'tcp', '--dport', '22', '-j', 'ACCEPT'])
        for port in (80, 443):
            ensure_rule(binary, None, 'INPUT', ['-p', 'tcp', '--dport', str(port), '-j', 'ACCEPT'])
        udp_ports = [awg_port, wg_port, hy2_port] + ([openvpn_port] if openvpn_port else [])
        if udp_443_hysteria2:
            udp_ports.append(443)
        for port in udp_ports:
            ensure_rule(binary, None, 'INPUT', ['-p', 'udp', '--dport', str(port), '-j', 'ACCEPT'])
        for port in legacy_ports:
            spec = ['!', '-i', 'lo', '-p', 'tcp', '--dport', str(port), '-j', 'DROP']
            if expose_legacy_ports:
                remove_rule(binary, None, 'INPUT', spec)
                ensure_rule(binary, None, 'INPUT', ['-p', 'tcp', '--dport', str(port), '-j', 'ACCEPT'])
            else:
                remove_rule(binary, None, 'INPUT', ['-p', 'tcp', '--dport', str(port), '-j', 'ACCEPT'])
                ensure_rule(binary, None, 'INPUT', spec)
        nat_spec = ['!', '-i', 'lo', '-p', 'udp', '--dport', '443', '-j', 'REDIRECT', '--to-ports', str(hy2_port)]
        if udp_443_hysteria2:
            ensure_rule(binary, 'nat', 'PREROUTING', nat_spec)
        else:
            remove_rule(binary, 'nat', 'PREROUTING', nat_spec)
        if binary == 'ip6tables' and ipv6_enabled:
            for port in sorted(set(ipv6_tcp_ports)):
                ensure_rule(binary, None, 'INPUT', ['-p', 'tcp', '--dport', str(port), '-j', 'ACCEPT'])
            for port in sorted(set(ipv6_udp_ports)):
                ensure_rule(binary, None, 'INPUT', ['-p', 'udp', '--dport', str(port), '-j', 'ACCEPT'])
            if egress_v6_iface:
                ensure_rule(
                    binary,
                    'nat',
                    'POSTROUTING',
                    ['!', '-i', egress_v6_iface, '-o', egress_v6_iface, '-j', 'MASQUERADE'],
                )
    return applied


def ensure_firewall_and_forwarding(
    *,
    ipv6_enabled: bool,
    udp_443_hysteria2: bool = True,
    hy2_port: int = 24443,
    wg_port: int = 51820,
    awg_port: int = 29177,
    openvpn_port: int | None = 41194,
    expose_legacy_ports: bool = False,
    legacy_ports: tuple[int, ...] | list[int] = LEGACY_REALITY_PORTS,
    ipv6_tcp_ports: tuple[int, ...] | list[int] = (),
    ipv6_udp_ports: tuple[int, ...] | list[int] = (),
    extra_tcp_ports: tuple[int, ...] | list[int] = (),
    extra_udp_ports: tuple[int, ...] | list[int] = (),
    egress_v6_iface: str | None = None,
    sysctl_file: Path = DEFAULT_SYSCTL_FILE,
    nft_persist_file: Path | None = DEFAULT_NFT_PERSIST_FILE,
    dry_run: bool = False,
    run_cmd=None,
    which_fn=shutil.which,
) -> dict:
    """Idempotently configure scoped nftables/ufw rules, UDP 443->hy2 redirect, and IPv4/IPv6 forwarding."""
    runner = run_cmd or _default_run_cmd
    clean_legacy = tuple(sorted({_validate_port(int(p), 'legacy') for p in legacy_ports}))
    clean_v6_tcp = tuple(sorted({_validate_port(int(p), 'ipv6_tcp') for p in ipv6_tcp_ports}))
    clean_v6_udp = tuple(sorted({_validate_port(int(p), 'ipv6_udp') for p in ipv6_udp_ports}))
    clean_extra_tcp = tuple(sorted({_validate_port(int(p), 'extra_tcp') for p in extra_tcp_ports}))
    clean_extra_udp = tuple(sorted({_validate_port(int(p), 'extra_udp') for p in extra_udp_ports}))

    resolved_egress = egress_v6_iface
    if ipv6_enabled and not resolved_egress and which_fn('ip'):
        resolved_egress = detect_default_v6_egress_iface(run_cmd=runner)

    ruleset = build_nftables_ruleset(
        ipv6_enabled=ipv6_enabled,
        udp_443_hysteria2=udp_443_hysteria2,
        hy2_port=hy2_port,
        wg_port=wg_port,
        awg_port=awg_port,
        openvpn_port=openvpn_port,
        expose_legacy_ports=expose_legacy_ports,
        legacy_ports=clean_legacy,
        ipv6_tcp_ports=clean_v6_tcp,
        ipv6_udp_ports=clean_v6_udp,
        extra_tcp_ports=clean_extra_tcp,
        extra_udp_ports=clean_extra_udp,
        egress_v6_iface=resolved_egress,
    )

    if dry_run:
        return {
            'status': 'dry_run',
            'ipv6_enabled': bool(ipv6_enabled),
            'udp_443_hysteria2': bool(udp_443_hysteria2),
            'expose_legacy_ports': bool(expose_legacy_ports),
            'ipv6_tcp_ports': list(clean_v6_tcp),
            'ipv6_udp_ports': list(clean_v6_udp),
            'extra_tcp_ports': list(clean_extra_tcp),
            'extra_udp_ports': list(clean_extra_udp),
            'egress_v6_iface': resolved_egress,
            'ruleset': ruleset,
        }

    sysctl_applied = False
    sfile = path_safety.safe_confined_path(sysctl_file)
    sfile.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
    sysctl_lines = [
        '# Managed by 3xui-work-sun firewall and forwarding setup',
        'net.ipv4.ip_forward = 1',
    ]
    sysctl_kvs = ['net.ipv4.ip_forward=1']
    if ipv6_enabled:
        sysctl_lines.append('net.ipv6.conf.all.forwarding = 1')
        sysctl_kvs.append('net.ipv6.conf.all.forwarding=1')
    sfile.write_text('\n'.join(sysctl_lines) + '\n', encoding='utf-8', newline='\n')
    sfile.chmod(0o644)
    if which_fn('sysctl'):
        for kv in sysctl_kvs:
            res = runner(['sysctl', '-w', kv])
            if res.returncode != 0:
                raise DualStackError(f'sysctl -w {kv} failed: {(res.stderr or res.stdout or "").strip()}')
        sysctl_applied = True

    ufw_applied = False
    if which_fn('ufw'):
        ufw_applied = _apply_ufw_rules(
            ipv6_enabled=ipv6_enabled,
            udp_443_hysteria2=udp_443_hysteria2,
            hy2_port=hy2_port,
            wg_port=wg_port,
            awg_port=awg_port,
            openvpn_port=openvpn_port,
            expose_legacy_ports=expose_legacy_ports,
            legacy_ports=clean_legacy,
            ipv6_tcp_ports=clean_v6_tcp,
            ipv6_udp_ports=clean_v6_udp,
            extra_tcp_ports=clean_extra_tcp,
            extra_udp_ports=clean_extra_udp,
            runner=runner,
        )

    backend = 'none'
    if which_fn('nft'):
        # Remove legacy separate hy2 redirect table to prevent duplicate DNAT rules.
        runner(['nft', 'delete', 'table', 'inet', 'xui_work_sun_hy2'])
        res = runner(['nft', '-f', '-'], input_text=ruleset)
        if res.returncode != 0:
            raise DualStackError(f'nft -f - failed: {(res.stderr or res.stdout or "").strip()}')
        backend = 'nftables'
        if nft_persist_file is not None and nft_persist_file.parent.is_dir():
            pfile = path_safety.safe_confined_path(nft_persist_file)
            pfile.write_text(ruleset, encoding='utf-8', newline='\n')
            pfile.chmod(0o644)
    elif which_fn('iptables'):
        used_bins = _apply_iptables_fallback(
            ipv6_enabled=ipv6_enabled,
            udp_443_hysteria2=udp_443_hysteria2,
            hy2_port=hy2_port,
            wg_port=wg_port,
            awg_port=awg_port,
            openvpn_port=openvpn_port,
            expose_legacy_ports=expose_legacy_ports,
            legacy_ports=clean_legacy,
            ipv6_tcp_ports=clean_v6_tcp,
            ipv6_udp_ports=clean_v6_udp,
            egress_v6_iface=resolved_egress,
            runner=runner,
            which_fn=which_fn,
        )
        backend = '+'.join(used_bins) if used_bins else 'none'

    return {
        'status': 'applied',
        'backend': backend,
        'ufw_applied': ufw_applied,
        'sysctl_applied': sysctl_applied,
        'ipv6_enabled': bool(ipv6_enabled),
        'udp_443_hysteria2': bool(udp_443_hysteria2),
        'expose_legacy_ports': bool(expose_legacy_ports),
        'ipv6_tcp_ports': list(clean_v6_tcp),
        'ipv6_udp_ports': list(clean_v6_udp),
        'egress_v6_iface': resolved_egress,
        'ruleset': ruleset,
    }


def main(argv: Sequence[str] | None = None) -> int:
    import argparse
    import sys

    parser = argparse.ArgumentParser(description='Resolve --ipv6 mode (read-only)')
    parser.add_argument('--ipv6', default='auto', choices=MODES)
    parser.add_argument('--domain', required=True)
    parser.add_argument('--sub-domain', dest='sub_domain', default='')
    parser.add_argument('--public-bind-ipv6', default='')
    args = parser.parse_args(argv)
    try:
        decision = resolve_ipv6_mode(
            args.ipv6,
            args.domain,
            args.sub_domain or None,
            args.public_bind_ipv6 or None,
        )
    except DualStackError as exc:
        print(f'IPV6_MODE_ERROR: {exc}', file=sys.stderr)
        return 2
    print(f'IPV6_ENABLED={1 if decision.enabled else 0}')
    print(f'IPV6_ADDRESS={decision.public_ipv6 or ""}')
    print(f'IPV6_SUMMARY={decision.status_line}')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
