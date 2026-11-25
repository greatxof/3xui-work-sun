#!/usr/bin/env python3
"""H03 PMTUD, MSS, encapsulation overhead, and PQ TLSv1.3 matrix probe harness.

Strictly isolates WireGuard and AmneziaWG 3.1:
- WireGuard (--wg-only): pure RFC 7748 X25519 tunnel without AWG obfuscation fields.
- AmneziaWG 3.1 (--awg-only): requires AWG 3.1 S4 overhead (default 12 B) + HeaderProtectionKey awareness.
Never modifies global server MTU (1420 invariant); client-side measurement and probing only.
"""
import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import time

SERVER_MTU_INVARIANT = 1420
DEFAULT_MTU_MATRIX = (1420, 1400, 1380, 1368, 1320, 1280)
PQTLS_CLIENT_HELLO_BYTES = 1568
PQTLS_GROUP = 'X25519MLKEM768'
LARGE_TRANSFER_BYTES = 262144  # 256 KiB

PROTOCOL_WIREGUARD = 'wireguard'
PROTOCOL_AWG31 = 'amneziawg31'

AWG_CONTAMINATION_KEYS = frozenset({
    'jc', 'jmin', 'jmax', 's1', 's2', 's3', 's4',
    'h1', 'h2', 'h3', 'h4', 'i1', 'i2', 'i3', 'i4', 'i5',
    'headerprotectionkey', 'contentpaddingaddition', 'randomtrailers', 'disablecookies',
})


def validate_protocol_settings(protocol: str, settings: dict | None = None, s4: int | None = None) -> dict:
    """Enforce strict isolation between WireGuard and AmneziaWG 3.1."""
    if protocol not in (PROTOCOL_WIREGUARD, PROTOCOL_AWG31):
        raise ValueError(f'unsupported protocol: {protocol!r}')
    cfg = dict(settings or {})
    if protocol == PROTOCOL_WIREGUARD:
        if s4 is not None and s4 != 0:
            raise ValueError('WireGuard rejects AWG S4 obfuscation padding')
        for key in cfg:
            if str(key).casefold() in AWG_CONTAMINATION_KEYS:
                raise ValueError(f'AWG contamination parameter rejected in WireGuard: {key}')
        return {'protocol': PROTOCOL_WIREGUARD, 's4': 0}

    eff_s4 = 12 if s4 is None else int(s4)
    if not 12 <= eff_s4 <= 32:
        raise ValueError(f'AWG 3.1 S4 must be in range 12..32, got {eff_s4}')
    if cfg:
        hpk = cfg.get('headerProtectionKey') or cfg.get('HeaderProtectionKey')
        if not isinstance(hpk, str) or len(hpk) != 44:
            raise ValueError('AWG 3.1 requires a valid 32-byte base64 HeaderProtectionKey')
    return {'protocol': PROTOCOL_AWG31, 's4': eff_s4}


def encapsulation_overhead(protocol: str, *, s4: int | None = None, outer_ipv6: bool = False) -> dict:
    """Calculate outer header + transport + AEAD + AWG S4 encapsulation overhead."""
    spec = validate_protocol_settings(protocol, s4=s4)
    ip_hdr = 40 if outer_ipv6 else 20
    udp_hdr = 8
    wg_hdr = 16
    poly_tag = 16
    s4_bytes = spec['s4']
    fixed_bytes = ip_hdr + udp_hdr + wg_hdr + poly_tag + s4_bytes
    return {
        'protocol': protocol,
        'outerIpVersion': 6 if outer_ipv6 else 4,
        'ipHeaderBytes': ip_hdr,
        'udpHeaderBytes': udp_hdr,
        'wgTransportBytes': wg_hdr,
        'aeadTagBytes': poly_tag,
        'awgS4Bytes': s4_bytes,
        'fixedOverheadBytes': fixed_bytes,
        'maxInnerPaddingBytes': 15,
        'worstCaseOverheadBytes': fixed_bytes + 15,
    }


def outer_packet_size(
    inner_ip_bytes: int,
    *,
    protocol: str,
    s4: int | None = None,
    outer_ipv6: bool = False,
) -> int:
    """Compute exact outer IP packet size including 16-byte WG/AWG data padding."""
    if not isinstance(inner_ip_bytes, int) or inner_ip_bytes < 20:
        raise ValueError('inner_ip_bytes must be an int >= 20')
    overhead = encapsulation_overhead(protocol, s4=s4, outer_ipv6=outer_ipv6)['fixedOverheadBytes']
    padded_inner = ((inner_ip_bytes + 15) // 16) * 16
    return overhead + padded_inner


def outer_ipv4_fragment_sizes(
    udp_payload_bytes: int,
    tun_mtu: int,
    *,
    protocol: str,
    s4: int | None = None,
) -> list[int]:
    """Compute outer IPv4 packet sizes for an inner UDP datagram across a TUN MTU."""
    if not 0 <= udp_payload_bytes <= 65507 or not 576 <= tun_mtu <= 65535:
        raise ValueError('invalid payload or TUN MTU')
    overhead = encapsulation_overhead(protocol, s4=s4, outer_ipv6=False)['fixedOverheadBytes']
    remaining = udp_payload_bytes + 8
    chunk = ((tun_mtu - 20) // 8) * 8
    sizes = []
    while remaining > 0:
        body = min(remaining, chunk)
        inner = 20 + body
        remaining -= body
        padded = min(((inner + 15) // 16) * 16, tun_mtu)
        sizes.append(overhead + padded)
    return sizes


def tcp_mss_for_mtu(tun_mtu: int, *, inner_ipv6: bool = False) -> int:
    """Compute TCP Maximum Segment Size for a given inner TUN MTU."""
    if not isinstance(tun_mtu, int) or tun_mtu < 576:
        raise ValueError('tun_mtu must be an int >= 576')
    header = 60 if inner_ipv6 else 40
    return tun_mtu - header


def recommend_client_mtu(
    path_mtu: int,
    *,
    protocol: str,
    s4: int | None = None,
    outer_ipv6: bool = False,
    inner_ipv6: bool = False,
) -> dict:
    """Derive exact client TUN MTU, 16-byte padded safe MTU, TCP MSS, and PQ-TLS guidance."""
    if not isinstance(path_mtu, int) or path_mtu < 576:
        raise ValueError('path_mtu must be >= 576')
    info = encapsulation_overhead(protocol, s4=s4, outer_ipv6=outer_ipv6)
    fixed = info['fixedOverheadBytes']
    raw_tun_mtu = path_mtu - fixed
    if raw_tun_mtu < 576:
        raise ValueError('path_mtu too small for minimum inner IPv4 MTU (576)')
    padded_safe_mtu = (raw_tun_mtu // 16) * 16
    pqtls_safe_mtu = min(raw_tun_mtu, 1280)
    return {
        'protocol': protocol,
        'pathMtu': path_mtu,
        'fixedOverheadBytes': fixed,
        'rawClientTunMtu': raw_tun_mtu,
        'paddedSafeClientTunMtu': padded_safe_mtu,
        'pqtlsRecommendedClientMtu': pqtls_safe_mtu,
        'tcpMssAtRawMtu': tcp_mss_for_mtu(raw_tun_mtu, inner_ipv6=inner_ipv6),
        'tcpMssAt1280': tcp_mss_for_mtu(1280, inner_ipv6=inner_ipv6),
        'serverMtuInvariant': SERVER_MTU_INVARIANT,
    }


def pmtud_binary_search(
    target_host: str,
    *,
    min_mtu: int = 576,
    max_mtu: int = 1500,
    timeout_sec: float = 1.5,
    probe_fn=None,
) -> dict:
    """Find largest unfragmented IPv4 Path MTU using DF-bit ICMP probes."""
    if min_mtu < 68 or max_mtu < min_mtu:
        raise ValueError('invalid PMTUD bounds')

    def _ping_probe(payload_bytes: int) -> bool:
        if os.name == 'nt':
            cmd = ['ping', '-n', '1', '-f', '-l', str(payload_bytes), '-w', str(int(timeout_sec * 1000)), target_host]
        else:
            cmd = ['ping', '-M', 'do', '-c', '1', '-W', str(max(1, int(round(timeout_sec)))), '-s', str(payload_bytes), target_host]
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout_sec + 2)
        return res.returncode == 0

    probe = probe_fn or _ping_probe
    lo = min_mtu - 28
    hi = max_mtu - 28
    best = None
    steps = []
    while lo <= hi:
        mid = (lo + hi) // 2
        ok = bool(probe(mid))
        steps.append({'icmpPayloadBytes': mid, 'ipPacketBytes': mid + 28, 'ok': ok})
        if ok:
            best = mid
            lo = mid + 1
        else:
            hi = mid - 1
    return {
        'target': target_host,
        'pathMtu': (best + 28) if best is not None else None,
        'maxIcmpPayloadBytes': best,
        'probes': steps,
    }


def _default_probe_exec(cmd: list[str], timeout: float = 8.0) -> tuple[int, str, str, float]:
    start = time.monotonic()
    try:
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return res.returncode, res.stdout, res.stderr, round((time.monotonic() - start) * 1000, 2)
    except (OSError, subprocess.SubprocessError) as exc:
        return 1, '', str(exc), round((time.monotonic() - start) * 1000, 2)


def run_mtu_matrix(
    *,
    protocol: str,
    s4: int | None = None,
    mtus: tuple[int, ...] = DEFAULT_MTU_MATRIX,
    target_host: str | None = None,
    http_url: str | None = None,
    https_url: str | None = None,
    pqtls_url: str | None = None,
    dns_server: str = '1.1.1.1',
    large_url: str | None = None,
    dry_run: bool = False,
    exec_fn=None,
    pmtu_probe_fn=None,
) -> dict:
    """Execute or simulate the 6-tier client MTU matrix across Handshake/HTTP/HTTPS/PQTLS/DNS/256K."""
    encap = encapsulation_overhead(protocol, s4=s4)
    run_cmd = exec_fn or _default_probe_exec

    if dry_run:
        pmtu_res = {
            'target': target_host or 'dry-run',
            'pathMtu': 1440,
            'maxIcmpPayloadBytes': 1412,
            'probes': [],
            'dryRun': True,
        }
    elif target_host:
        pmtu_res = pmtud_binary_search(target_host, probe_fn=pmtu_probe_fn)
    else:
        pmtu_res = {'target': None, 'pathMtu': None, 'maxIcmpPayloadBytes': None, 'probes': []}

    rows = []
    for mtu in mtus:
        if not isinstance(mtu, int) or mtu < 576:
            raise ValueError(f'invalid matrix MTU: {mtu}')
        mss = tcp_mss_for_mtu(mtu)
        outer_pqtls = outer_packet_size(PQTLS_CLIENT_HELLO_BYTES, protocol=protocol, s4=encap['awgS4Bytes'])

        if dry_run:
            checks = {
                'handshake': {'ok': True, 'dryRun': True},
                'http': {'ok': True, 'dryRun': True},
                'https_classical': {'ok': True, 'dryRun': True},
                'https_pqtls': {'ok': mtu <= 1368, 'group': PQTLS_GROUP, 'dryRun': True},
                'udp_dns': {'ok': True, 'dryRun': True},
                'large_transfer_256k': {'ok': True, 'bytes': LARGE_TRANSFER_BYTES, 'dryRun': True},
            }
        else:
            checks = {}
            # 1. Handshake / tunnel reachability
            if target_host:
                rc, _, err, ms = run_cmd(['ping', '-c', '1', '-W', '2', target_host], 4.0)
                checks['handshake'] = {'ok': rc == 0, 'latencyMs': ms, 'error': err.strip() if rc else ''}
            else:
                checks['handshake'] = {'ok': None, 'skipped': 'no --target specified'}

            # 2. HTTP probe
            curl_bin = shutil.which('curl')
            if http_url and curl_bin:
                rc, _, err, ms = run_cmd([curl_bin, '-fsS', '--max-time', '6', http_url, '-o', os.devnull], 8.0)
                checks['http'] = {'ok': rc == 0, 'latencyMs': ms, 'error': err.strip() if rc else ''}
            else:
                checks['http'] = {'ok': None, 'skipped': 'no --http-url or curl missing'}

            # 3. Classical TLS HTTPS probe
            if https_url and curl_bin:
                rc, _, err, ms = run_cmd([curl_bin, '-fsS', '--tlsv1.3', '--curves', 'X25519', '--max-time', '8', https_url, '-o', os.devnull], 10.0)
                checks['https_classical'] = {'ok': rc == 0, 'latencyMs': ms, 'error': err.strip() if rc else ''}
            else:
                checks['https_classical'] = {'ok': None, 'skipped': 'no --https-url or curl missing'}

            # 4. PQ TLSv1.3 (X25519MLKEM768) probe
            if pqtls_url and curl_bin:
                rc, _, err, ms = run_cmd([curl_bin, '-fsS', '--tlsv1.3', '--curves', PQTLS_GROUP, '--max-time', '8', pqtls_url, '-o', os.devnull], 10.0)
                checks['https_pqtls'] = {'ok': rc == 0, 'group': PQTLS_GROUP, 'latencyMs': ms, 'error': err.strip() if rc else ''}
            else:
                checks['https_pqtls'] = {'ok': None, 'group': PQTLS_GROUP, 'skipped': 'no --pqtls-url or curl missing'}

            # 5. UDP DNS probe
            dig_bin = shutil.which('dig')
            if dig_bin and dns_server:
                rc, _, err, ms = run_cmd([dig_bin, f'@{dns_server}', 'cloudflare.com', '+time=2', '+tries=1'], 4.0)
                checks['udp_dns'] = {'ok': rc == 0, 'latencyMs': ms, 'error': err.strip() if rc else ''}
            else:
                checks['udp_dns'] = {'ok': None, 'skipped': 'dig missing'}

            # 6. Large transfer (256 KiB)
            if large_url and curl_bin:
                rc, out, err, ms = run_cmd([curl_bin, '-fsS', '--max-time', '15', '-w', '%{size_download}', '-o', os.devnull, large_url], 17.0)
                dl_bytes = int(out.strip()) if rc == 0 and out.strip().isdigit() else 0
                checks['large_transfer_256k'] = {
                    'ok': rc == 0 and dl_bytes >= LARGE_TRANSFER_BYTES,
                    'bytes': dl_bytes,
                    'latencyMs': ms,
                    'error': err.strip() if rc else '',
                }
            else:
                checks['large_transfer_256k'] = {'ok': None, 'skipped': 'no --large-url or curl missing'}

        rows.append({
            'clientMtu': mtu,
            'tcpMssIpv4': mss,
            'pqtlsSingleFrameOuterBytes': outer_pqtls,
            'checks': checks,
        })

    measured_pmtu = pmtu_res.get('pathMtu') or 1440
    rec = recommend_client_mtu(measured_pmtu, protocol=protocol, s4=encap['awgS4Bytes'])
    return {
        'schemaVersion': 1,
        'timestamp': datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ'),
        'protocol': protocol,
        'serverMtuInvariant': SERVER_MTU_INVARIANT,
        'encapsulation': encap,
        'pmtud': pmtu_res,
        'matrix': rows,
        'recommendation': rec,
    }


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description=__doc__)
    group = p.add_mutually_exclusive_group(required=True)
    group.add_argument('--wg-only', action='store_true', help='Measure plain WireGuard only')
    group.add_argument('--awg-only', action='store_true', help='Measure AmneziaWG 3.1 only')
    p.add_argument('--s4', type=int, help='AWG 3.1 S4 padding bytes (12..32; forbidden for WireGuard)')
    p.add_argument('--target', help='Target host/IPv4 for PMTUD and ICMP handshake probe')
    p.add_argument('--http-url', help='HTTP test URL')
    p.add_argument('--https-url', help='Classical TLS HTTPS URL')
    p.add_argument('--pqtls-url', help='PQ TLSv1.3 (X25519MLKEM768) HTTPS URL')
    p.add_argument('--dns-server', default='1.1.1.1', help='UDP DNS resolver inside tunnel')
    p.add_argument('--large-url', help='URL returning >= 256 KiB payload')
    p.add_argument('--mtus', type=int, nargs='+', default=list(DEFAULT_MTU_MATRIX))
    p.add_argument('--dry-run', action='store_true', help='Compute matrix offline without network probes')
    p.add_argument('--output-json', type=Path, help='Write JSON report to path')
    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    protocol = PROTOCOL_WIREGUARD if args.wg_only else PROTOCOL_AWG31
    try:
        report = run_mtu_matrix(
            protocol=protocol,
            s4=args.s4,
            mtus=tuple(args.mtus),
            target_host=args.target,
            http_url=args.http_url,
            https_url=args.https_url,
            pqtls_url=args.pqtls_url,
            dns_server=args.dns_server,
            large_url=args.large_url,
            dry_run=args.dry_run,
        )
    except ValueError as exc:
        print(f'ERROR: {exc}', file=sys.stderr)
        return 2

    text = json.dumps(report, indent=2, ensure_ascii=False) + '\n'
    if args.output_json:
        args.output_json.parent.mkdir(parents=True, exist_ok=True)
        args.output_json.write_text(text, encoding='utf-8')
    print(text, end='')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
