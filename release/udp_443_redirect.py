"""Atomic IPv4+IPv6 UDP 443 -> Hysteria2 port redirect via nftables (with iptables fallback)."""
from __future__ import annotations

import os
from pathlib import Path
import shutil
import subprocess
import tempfile

NFT_TABLE_FAMILY = 'inet'
NFT_TABLE_NAME = 'xui_work_sun_hy2'
NFT_CONF_PATH = Path('/etc/3xui-work-sun/hy2-udp443.nft')
SYSTEMD_UNIT_PATH = Path('/etc/systemd/system/3xui-work-sun-hy2-udp443.service')
PROTECTED_PORTS = frozenset({22, 53, 80, 443, 29177, 41194, 51820})


class Udp443RedirectError(RuntimeError):
    """Raised when UDP 443 redirect validation or firewall application fails."""


def validate_target_port(port: int) -> int:
    if type(port) is not int or not 1024 <= port <= 65535:
        raise Udp443RedirectError(f'invalid Hysteria2 target UDP port: {port!r}')
    if port in PROTECTED_PORTS:
        raise Udp443RedirectError(f'refusing to redirect UDP 443 to protected port {port}')
    return port


def render_nft_ruleset(target_port: int) -> str:
    """Render an atomic, idempotent inet (IPv4+IPv6) nftables ruleset for UDP 443 -> target_port."""
    port = validate_target_port(target_port)
    return (
        f'table {NFT_TABLE_FAMILY} {NFT_TABLE_NAME} {{}}\n'
        f'flush table {NFT_TABLE_FAMILY} {NFT_TABLE_NAME}\n'
        f'table {NFT_TABLE_FAMILY} {NFT_TABLE_NAME} {{\n'
        '    chain prerouting {\n'
        '        type nat hook prerouting priority dstnat; policy accept;\n'
        f'        iifname != "lo" udp dport 443 redirect to :{port}\n'
        '    }\n'
        '}\n'
    )


def render_systemd_unit(nft_conf: Path = NFT_CONF_PATH) -> str:
    return (
        '[Unit]\n'
        'Description=3xui-work-sun Hysteria2 UDP 443 redirect (IPv4+IPv6)\n'
        'After=network-pre.target\n'
        'Before=network.target\n'
        '\n'
        '[Service]\n'
        'Type=oneshot\n'
        'RemainAfterExit=yes\n'
        f'ExecStart=/usr/sbin/nft -f {nft_conf.as_posix()}\n'
        f'ExecStop=-/usr/sbin/nft delete table {NFT_TABLE_FAMILY} {NFT_TABLE_NAME}\n'
        '\n'
        '[Install]\n'
        'WantedBy=multi-user.target\n'
    )


def _atomic_write(path: Path, text: str, mode: int = 0o644) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f'.{path.name}.tmp-', dir=str(path.parent))
    tmp_path = Path(tmp_name)
    try:
        os.write(fd, text.encode('utf-8'))
        os.close(fd)
        fd = -1
        tmp_path.chmod(mode)
        tmp_path.replace(path)
    finally:
        if fd >= 0:
            os.close(fd)
        tmp_path.unlink(missing_ok=True)


def _default_run(argv: list[str], *, input_text: str | None = None) -> subprocess.CompletedProcess:
    return subprocess.run(
        argv,
        input=input_text,
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )


def apply_udp_443_redirect(
    target_port: int = 24443,
    *,
    ipv6: bool = True,
    persist: bool = True,
    nft_conf: Path = NFT_CONF_PATH,
    unit_path: Path = SYSTEMD_UNIT_PATH,
    which_fn=shutil.which,
    run_fn=_default_run,
) -> dict:
    """Atomically redirect external UDP 443 -> target_port on IPv4 and IPv6 without touching other ports."""
    port = validate_target_port(target_port)

    nft_bin = which_fn('nft')
    if nft_bin:
        ruleset = render_nft_ruleset(port)
        res = run_fn([nft_bin, '-f', '-'], input_text=ruleset)
        if res.returncode != 0:
            detail = (res.stderr or res.stdout or '').strip()
            raise Udp443RedirectError(f'nftables UDP 443 redirect failed: {detail}')
        persisted = False
        if persist:
            _atomic_write(nft_conf, ruleset, mode=0o644)
            _atomic_write(unit_path, render_systemd_unit(nft_conf), mode=0o644)
            if which_fn('systemctl'):
                run_fn(['systemctl', 'daemon-reload'])
                run_fn(['systemctl', 'enable', '--now', unit_path.name])
            persisted = True
        return {
            'status': 'applied',
            'backend': 'nftables',
            'table': f'{NFT_TABLE_FAMILY} {NFT_TABLE_NAME}',
            'targetPort': port,
            'ipv6': True,
            'persisted': persisted,
        }

    # Fallback: iptables + ip6tables
    ipt = which_fn('iptables')
    if not ipt:
        raise Udp443RedirectError('neither nft nor iptables is available for UDP 443 redirect')
    applied_families = []
    for family, tool in (('ipv4', ipt), ('ipv6', which_fn('ip6tables') if ipv6 else None)):
        if not tool:
            continue
        chk = run_fn([tool, '-t', 'nat', '-C', 'PREROUTING', '!', '-i', 'lo', '-p', 'udp', '--dport', '443', '-j', 'REDIRECT', '--to-ports', str(port)])
        if chk.returncode != 0:
            add = run_fn([tool, '-t', 'nat', '-A', 'PREROUTING', '!', '-i', 'lo', '-p', 'udp', '--dport', '443', '-j', 'REDIRECT', '--to-ports', str(port)])
            if add.returncode != 0:
                detail = (add.stderr or add.stdout or '').strip()
                raise Udp443RedirectError(f'{tool} UDP 443 redirect failed: {detail}')
        applied_families.append(family)
    return {
        'status': 'applied',
        'backend': 'iptables',
        'families': applied_families,
        'targetPort': port,
        'ipv6': 'ipv6' in applied_families,
        'persisted': False,
    }


def remove_udp_443_redirect(
    target_port: int = 24443,
    *,
    nft_conf: Path = NFT_CONF_PATH,
    unit_path: Path = SYSTEMD_UNIT_PATH,
    which_fn=shutil.which,
    run_fn=_default_run,
) -> dict:
    """Idempotently remove managed UDP 443 -> Hysteria2 redirect rules and persistence files."""
    port = validate_target_port(target_port)
    nft_bin = which_fn('nft')
    if nft_bin:
        run_fn([nft_bin, 'delete', 'table', NFT_TABLE_FAMILY, NFT_TABLE_NAME])
    for tool_name in ('iptables', 'ip6tables'):
        tool = which_fn(tool_name)
        if tool:
            run_fn([tool, '-t', 'nat', '-D', 'PREROUTING', '-p', 'udp', '--dport', '443', '-j', 'REDIRECT', '--to-ports', str(port)])
    if which_fn('systemctl') and unit_path.exists():
        run_fn(['systemctl', 'disable', unit_path.name])
    unit_path.unlink(missing_ok=True)
    nft_conf.unlink(missing_ok=True)
    return {'status': 'removed', 'targetPort': port}
