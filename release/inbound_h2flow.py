#!/usr/bin/env python3
"""Preset generator, key materializer, and client exporter for xhttp-reality-encryption-xtls-h2Flow."""
import copy
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import time
import urllib.parse
import uuid

try:
    import path_safety
    import preview_panel_api as panel_api_mod
    import preview_two_domain as two_domain
    import xhttp_hardening
    import xray_core_manager as core_mgr
    import xray_preflight as preflight
    import vps_geo_remark
except ImportError:  # pragma: no cover
    from release import path_safety
    from release import preview_panel_api as panel_api_mod
    from release import preview_two_domain as two_domain
    from release import xhttp_hardening
    from release import xray_core_manager as core_mgr
    from release import xray_preflight as preflight
    from release import vps_geo_remark


PRESET_NAME = 'xhttp-reality-encryption-xtls-h2Flow'
DEFAULT_TAG = 'XHTTP-REALITY-ENC-H2FLOW'
DEFAULT_XHTTP_PATH = '/xhttp-h2f/'
DEFAULT_XHTTP_MODE = 'stream-up'
DEFAULT_PRIMARY_TARGET = 'www.microsoft.com:443'
DEFAULT_FALLBACK_TARGETS = ('www.apple.com:443', 'dl.google.com:443')
DEFAULT_PANEL_STATE_FILE = Path('/var/lib/3xui-work-sun/preview-panel.json')
DEFAULT_DB_FILE = Path('/var/lib/3xui-work-sun/x-ui.db')
DEFAULT_XRAY_CONFIG_FILE = Path('/opt/3xui-work-sun/panel/bin/config.json')
REALITY_MODES = ('auto', 'self-steal', 'external')
DEFAULT_NGINX_DECOY_CONFS = (
    Path('/etc/nginx/conf.d/3xui-work-sun-preview.conf'),
    Path('/etc/nginx/conf.d/3xui-work-sun-preview.conf'),
)

# Architecture invariant documented in UI/CLI hints:
# xtls-rprx-vision only operates over raw/tcp and is incompatible with xhttp.
# Therefore clients[].flow MUST remain "" in xhttp-reality-encryption-xtls-h2Flow;
# obfuscation and performance rely on xhttp + REALITY + VLESS Encryption (vlessenc)
# + h2Flow governor + server-side h2mux/Mux.Cool.
FLOW_ARCHITECTURE_NOTE = (
    'clients[].flow is pinned to "" (disableFlow=true): xtls-rprx-vision is raw/tcp-only '
    'and incompatible with XHTTP; DPI resistance and throughput use XHTTP + REALITY + '
    'VLESS Encryption (mlkem768x25519plus) + h2Flow + h2mux/Mux.Cool.'
)

WEB_FORM_WARNING = (
    '3x-ui v3.11.0 web form Zod schema strips custom xhttpSettings keys (h2Flow, '
    'muxKeepAliveSecs, muxKeepAliveBytes) on UI save; manage this inbound via Panel API '
    'or `3xui-work-sun inbound` CLI.'
)

DEFAULT_H2FLOW = {
    'enabled': True,
    'maxStreamReceiveWindow': 6291456,
    'maxConnectionReceiveWindow': 16777216,
    'maxConnectionSendWindow': 4194304,
    'queueCuts': True,
}

DEFAULT_XMUX = {
    'maxConcurrency': '16-32',
    'hMaxRequestTimes': '600-900',
    'hMaxReusableSecs': '1800-3000',
    'hKeepAlivePeriod': 0,
}


class InboundH2FlowError(RuntimeError):
    """Base error for xhttp-reality-encryption-xtls-h2Flow operations."""


class CoreCompatibilityError(InboundH2FlowError):
    """Raised when the active Xray core lacks h2Flow/h2mux support in strict mode."""


def _default_run_cmd(args, *, timeout=30, env=None):
    return subprocess.run(
        list(args),
        capture_output=True,
        text=True,
        timeout=timeout,
        env=env,
        check=True,
    )


def parse_x25519_output(output: str) -> tuple[str, str]:
    """Parse `xray x25519` output into (private_key, public_key)."""
    values: dict[str, str] = {}
    for line in (output or '').splitlines():
        if ': ' in line:
            key, val = line.split(': ', 1)
            values[key.strip()] = val.strip()
    private_key = values.get('PrivateKey')
    public_key = next(
        (values[k] for k in ('Password (PublicKey)', 'Password', 'PublicKey') if values.get(k)),
        None,
    )
    if not private_key or not public_key:
        raise InboundH2FlowError('failed to parse PrivateKey/PublicKey from `xray x25519` output')
    return private_key, public_key


def parse_vlessenc_output(output: str, *, variant: str = 'mlkem768') -> tuple[str, str]:
    """Parse `xray vlessenc` output into (server_decryption, client_encryption)."""
    target_variant = variant.lower().strip()
    sections: list[tuple[str, str | None, str | None]] = []
    cur_header = ''
    cur_dec = None
    cur_enc = None
    for raw_line in (output or '').splitlines():
        line = raw_line.strip()
        if line.startswith('Authentication:'):
            if cur_header:
                sections.append((cur_header, cur_dec, cur_enc))
            cur_header = line
            cur_dec = None
            cur_enc = None
            continue
        m_dec = re.match(r'^"decryption"\s*:\s*"([^"]+)"', line)
        if m_dec:
            cur_dec = m_dec.group(1)
        m_enc = re.match(r'^"encryption"\s*:\s*"([^"]+)"', line)
        if m_enc:
            cur_enc = m_enc.group(1)
    if cur_header:
        sections.append((cur_header, cur_dec, cur_enc))

    for header, dec, enc in sections:
        hlow = header.lower()
        if target_variant in ('mlkem768', 'pq', 'post-quantum') and 'ml-kem-768' in hlow:
            if dec and enc:
                return dec, enc
        elif target_variant == 'x25519' and 'x25519' in hlow:
            if dec and enc:
                return dec, enc

    # Fallback: first valid pair if header naming differs slightly
    for _, dec, enc in sections:
        if dec and enc:
            return dec, enc
    raise InboundH2FlowError('failed to parse decryption/encryption pair from `xray vlessenc` output')


def generate_reality_keys(xray_bin: Path, *, run_cmd_fn=None) -> tuple[str, str]:
    """Generate a REALITY X25519 key pair using the installed Xray binary."""
    runner = run_cmd_fn or _default_run_cmd
    res = runner([str(xray_bin), 'x25519'])
    return parse_x25519_output((res.stdout or '') + (res.stderr or ''))


def generate_vless_encryption_pair(
    xray_bin: Path,
    *,
    variant: str = 'mlkem768',
    run_cmd_fn=None,
) -> tuple[str, str]:
    """Generate (server_decryption, client_encryption) using `xray vlessenc`."""
    runner = run_cmd_fn or _default_run_cmd
    res = runner([str(xray_bin), 'vlessenc'])
    return parse_vlessenc_output((res.stdout or '') + (res.stderr or ''), variant=variant)


def generate_uuid(xray_bin: Path | None = None, *, run_cmd_fn=None) -> str:
    """Generate a UUIDv4 using `xray uuid` if available, else Python uuid4."""
    if xray_bin is not None:
        runner = run_cmd_fn or _default_run_cmd
        try:
            res = runner([str(xray_bin), 'uuid'])
            cand = (res.stdout or '').strip().splitlines()[0].strip()
            uuid.UUID(cand)
            return cand
        except (OSError, subprocess.SubprocessError, IndexError, ValueError):
            pass
    return str(uuid.uuid4())


def generate_short_id(byte_len: int = 8) -> str:
    """Generate a hex REALITY shortId (default 16 hex characters / 8 bytes)."""
    if not 1 <= byte_len <= 8:
        raise ValueError('shortId byte length must be between 1 and 8')
    return secrets.token_hex(byte_len)


def _extract_self_steal_candidate(inbound_obj: dict, source: str) -> dict | None:
    """Extract a local Self-Steal REALITY candidate from an inbound dict if valid."""
    if not isinstance(inbound_obj, dict):
        return None
    if inbound_obj.get('enable') is False:
        return None
    stream = inbound_obj.get('streamSettings')
    if isinstance(stream, str):
        try:
            stream = json.loads(stream)
        except ValueError:
            return None
    if not isinstance(stream, dict) or str(stream.get('security', '')).lower() != 'reality':
        return None
    rs = stream.get('realitySettings') or {}
    if not isinstance(rs, dict):
        return None
    dest = str(rs.get('target') or rs.get('dest') or '').strip()
    if not dest or not preflight.is_local_reality_dest(dest):
        return None
    server_names = [
        str(sn).strip()
        for sn in (rs.get('serverNames') or [])
        if isinstance(sn, str) and preflight.is_valid_hostname(sn)
    ]
    if not server_names:
        return None
    xver = rs.get('xver', 0)
    if type(xver) is not int or xver not in (0, 1, 2):
        xver = 0
    return {
        'dest': dest,
        'serverNames': server_names,
        'serverName': server_names[0],
        'xver': xver,
        'source': source,
    }


def _parse_nginx_server_blocks(text: str) -> list[dict]:
    """Parse Nginx server {} blocks linearly to locate local TLS decoy listeners."""
    blocks: list[dict] = []
    in_server = False
    depth = 0
    cur_lines: list[str] = []
    for raw_line in (text or '').splitlines():
        line = raw_line.split('#', 1)[0].strip()
        if not line:
            continue
        if not in_server and line.startswith('server') and '{' in line:
            in_server = True
            depth = line.count('{') - line.count('}')
            cur_lines = [line]
            if depth <= 0:
                blocks.append({'raw': '\n'.join(cur_lines)})
                in_server = False
            continue
        if in_server:
            cur_lines.append(line)
            depth += line.count('{') - line.count('}')
            if depth <= 0:
                blocks.append({'raw': '\n'.join(cur_lines)})
                in_server = False
    return blocks


def _candidate_from_nginx_block(raw_block: str, source: str) -> dict | None:
    if 'ssl_reject_handshake' in raw_block:
        return None
    stmts = [s.strip() for s in raw_block.replace('{', ';').replace('}', ';').split(';') if s.strip()]
    local_dest = None
    has_ssl = False
    has_proxy = False
    has_tls13 = False
    names: list[str] = []
    for st in stmts:
        toks = st.split()
        if not toks:
            continue
        if toks[0] == 'listen' and len(toks) >= 2:
            addr = toks[1]
            opts = {t.lower() for t in toks[2:]}
            if 'ssl' in opts and preflight.is_local_reality_dest(addr):
                local_dest = addr[5:] if addr.startswith('unix:') else addr
                has_ssl = True
                has_proxy = 'proxy_protocol' in opts
        elif toks[0] == 'server_name':
            for nm in toks[1:]:
                if preflight.is_valid_hostname(nm):
                    names.append(nm)
        elif toks[0] == 'ssl_protocols' and any('tlsv1.3' in t.lower() for t in toks[1:]):
            has_tls13 = True
    if not (has_ssl and local_dest and names):
        return None
    return {
        'dest': local_dest,
        'serverNames': names,
        'serverName': names[0],
        'xver': 1 if has_proxy else 0,
        'tls13Explicit': has_tls13,
        'source': source,
    }


def _discover_self_steal_from_nginx(conf_paths: tuple[Path, ...] | list[Path]) -> list[dict]:
    found: list[dict] = []
    for raw_path in conf_paths:
        try:
            cpath = path_safety.safe_confined_path(raw_path)
        except ValueError:
            continue
        if not cpath.is_file() or cpath.is_symlink():
            continue
        try:
            text = cpath.read_text(encoding='utf-8')
        except OSError:
            continue
        for blk in _parse_nginx_server_blocks(text):
            cand = _candidate_from_nginx_block(blk['raw'], f'nginx:{cpath.name}')
            if cand is not None:
                found.append(cand)
    # Prefer explicit TLSv1.3 decoy servers (e.g. dedicated Self-Steal backend on 19444)
    found.sort(key=lambda item: (0 if item.get('tls13Explicit') else 1, item['dest']))
    return found


def discover_self_steal_candidates(
    *,
    api_client=None,
    panel_state_file: Path | None = None,
    db_path: Path | None = None,
    config_path: Path | None = None,
    nginx_conf_paths: tuple[Path, ...] | list[Path] | None = None,
) -> list[dict]:
    """Discover local Self-Steal REALITY endpoints from Panel API, SQLite, config.json, and Nginx."""
    candidates: list[dict] = []
    seen: set[tuple[str, str, int]] = set()

    def add_cand(cand: dict | None) -> None:
        if not cand:
            return
        key = (cand['dest'], cand['serverName'], int(cand.get('xver', 0)))
        if key not in seen:
            seen.add(key)
            candidates.append(cand)

    client = api_client
    if client is None and panel_state_file is not None:
        try:
            pstate = path_safety.safe_confined_path(panel_state_file)
            if pstate.is_file():
                client = panel_api_mod.PanelAPI(json.loads(pstate.read_text(encoding='utf-8')))
        except Exception:
            client = None

    if client is not None:
        try:
            for row in client.call('inbounds/list') or []:
                add_cand(_extract_self_steal_candidate(row, f'panel_api:{row.get("tag", row.get("id", ""))}'))
        except Exception:
            pass

    if db_path is not None:
        try:
            import sqlite3
            from contextlib import closing
            dpath = path_safety.safe_confined_path(db_path)
            if dpath.is_file():
                with closing(sqlite3.connect(f'{dpath.as_uri()}?mode=ro', uri=True)) as conn:
                    rows = conn.execute(
                        'SELECT id, tag, enable, stream_settings FROM inbounds WHERE enable = 1 ORDER BY id'
                    ).fetchall()
                    for rid, rtag, _, rss in rows:
                        add_cand(_extract_self_steal_candidate(
                            {'enable': True, 'streamSettings': rss},
                            f'sqlite:{rtag or rid}',
                        ))
        except Exception:
            pass

    if config_path is not None:
        try:
            cpath = path_safety.safe_confined_path(config_path)
            if cpath.is_file() and not cpath.is_symlink():
                cfg = json.loads(cpath.read_text(encoding='utf-8'))
                for ib in cfg.get('inbounds') or []:
                    add_cand(_extract_self_steal_candidate(ib, f'config:{ib.get("tag", "")}'))
        except Exception:
            pass

    if nginx_conf_paths:
        for cand in _discover_self_steal_from_nginx(nginx_conf_paths):
            add_cand(cand)

    return candidates


def _run_self_steal_probe(prober, cand: dict, timeout: float) -> dict:
    try:
        return prober(
            cand['dest'],
            server_name=cand['serverName'],
            xver=int(cand.get('xver', 0)),
            timeout=timeout,
            require_h2=True,
        )
    except TypeError:
        return prober(cand['dest'], server_name=cand['serverName'], timeout=timeout)


def resolve_reality_settings(
    *,
    reality_mode: str = 'auto',
    self_steal_dest: str | None = None,
    self_steal_sni: str | None = None,
    self_steal_xver: int | None = None,
    external_target: str = DEFAULT_PRIMARY_TARGET,
    fallback_targets: tuple[str, ...] | list[str] = DEFAULT_FALLBACK_TARGETS,
    external_sni: str | None = None,
    probe_target: bool = True,
    probe_fn=None,
    api_client=None,
    panel_state_file: Path | None = None,
    db_path: Path | None = None,
    config_path: Path | None = None,
    nginx_conf_paths: tuple[Path, ...] | list[Path] | None = None,
    timeout: float = 5.0,
) -> dict:
    """Resolve REALITY dest, serverNames, and xver across auto | self-steal | external modes."""
    if reality_mode not in REALITY_MODES:
        raise InboundH2FlowError(f'unsupported reality_mode: {reality_mode!r}')

    if self_steal_xver is not None:
        try:
            preflight.validate_reality_xver(self_steal_xver)
        except preflight.PreflightError as exc:
            raise InboundH2FlowError(str(exc)) from exc

    if reality_mode == 'external':
        sni = external_sni or external_target.split(':', 1)[0]
        if probe_target:
            try:
                selected, audit = preflight.select_reality_target(
                    external_target,
                    fallback_targets,
                    server_name=external_sni,
                    timeout=timeout,
                    probe_fn=probe_fn,
                )
            except preflight.PreflightError as exc:
                raise InboundH2FlowError(str(exc)) from exc
            chosen_target = selected['target']
            if not external_sni:
                sni = selected['host']
            return {
                'realityMode': 'external',
                'target': chosen_target,
                'serverNames': [sni],
                'xver': 0,
                'source': 'external-probe',
                'selected': selected,
                'probes': audit,
                'discoveredSelfSteal': [],
                'fallbackReason': None,
            }
        return {
            'realityMode': 'external',
            'target': external_target,
            'serverNames': [sni],
            'xver': 0,
            'source': 'external-unprobed',
            'selected': {'target': external_target, 'host': sni, 'ok': True, 'alpn': 'h2'},
            'probes': [],
            'discoveredSelfSteal': [],
            'fallbackReason': None,
        }

    # Build ordered Self-Steal candidates: explicit overrides first, then auto-discovered decoys
    discovered = discover_self_steal_candidates(
        api_client=api_client,
        panel_state_file=panel_state_file,
        db_path=db_path,
        config_path=config_path,
        nginx_conf_paths=nginx_conf_paths,
    )
    candidates: list[dict] = []
    if self_steal_dest or self_steal_sni:
        eff_dest = self_steal_dest or (discovered[0]['dest'] if discovered else '')
        eff_sni = self_steal_sni or (discovered[0]['serverName'] if discovered else '')
        eff_xver = self_steal_xver if self_steal_xver is not None else (discovered[0]['xver'] if discovered else 0)
        if eff_dest and eff_sni:
            try:
                preflight.validate_reality_dest(eff_dest)
            except (preflight.PreflightError, ValueError) as exc:
                raise InboundH2FlowError(f'invalid self-steal dest {eff_dest!r}: {exc}') from exc
            if not preflight.is_local_reality_dest(eff_dest):
                raise InboundH2FlowError(f'--self-steal-dest must point to loopback TCP or local Unix socket: {eff_dest!r}')
            if not preflight.is_valid_hostname(eff_sni):
                raise InboundH2FlowError(f'invalid self-steal SNI hostname: {eff_sni!r}')
            candidates.append({
                'dest': eff_dest,
                'serverNames': [eff_sni],
                'serverName': eff_sni,
                'xver': eff_xver,
                'source': 'explicit-override',
            })
        elif reality_mode == 'self-steal':
            raise InboundH2FlowError('self-steal requires both local dest and valid SNI hostname (none provided or discovered)')

    for cand in discovered:
        eff_xver = self_steal_xver if self_steal_xver is not None else cand['xver']
        eff_sni = self_steal_sni or cand['serverName']
        eff_dest = self_steal_dest or cand['dest']
        candidates.append({
            'dest': eff_dest,
            'serverNames': [eff_sni] if self_steal_sni else list(cand['serverNames']),
            'serverName': eff_sni,
            'xver': eff_xver,
            'source': cand['source'],
        })

    prober = probe_fn or preflight.probe_reality_target
    ss_probes: list[dict] = []
    if candidates:
        if not probe_target:
            chosen = candidates[0]
            return {
                'realityMode': 'self-steal',
                'target': chosen['dest'],
                'serverNames': list(chosen['serverNames']),
                'xver': int(chosen['xver']),
                'source': chosen['source'],
                'selected': {
                    'target': chosen['dest'],
                    'host': chosen['serverName'],
                    'serverName': chosen['serverName'],
                    'xver': int(chosen['xver']),
                    'isLocal': True,
                    'ok': True,
                    'alpn': 'h2',
                },
                'probes': [],
                'discoveredSelfSteal': discovered,
                'fallbackReason': None,
            }
        for cand in candidates:
            probe_res = _run_self_steal_probe(prober, cand, timeout)
            probe_res['source'] = cand['source']
            ss_probes.append(probe_res)
            if probe_res.get('ok'):
                return {
                    'realityMode': 'self-steal',
                    'target': cand['dest'],
                    'serverNames': list(cand['serverNames']),
                    'xver': int(cand['xver']),
                    'source': cand['source'],
                    'selected': probe_res,
                    'probes': ss_probes,
                    'discoveredSelfSteal': discovered,
                    'fallbackReason': None,
                }

    reason = (
        '; '.join(f"{r.get('target')} ({r.get('serverName')}): {r.get('error')}" for r in ss_probes)
        if ss_probes
        else 'no local Self-Steal decoy configured or discovered'
    )
    if reality_mode == 'self-steal':
        raise InboundH2FlowError(f'Self-Steal REALITY validation failed: {reason}')

    # auto mode fallback to verified external target
    ext_sni = external_sni or external_target.split(':', 1)[0]
    if probe_target:
        try:
            selected, ext_probes = preflight.select_reality_target(
                external_target,
                fallback_targets,
                server_name=external_sni,
                timeout=timeout,
                probe_fn=probe_fn,
            )
        except preflight.PreflightError as exc:
            raise InboundH2FlowError(str(exc)) from exc
        if not external_sni:
            ext_sni = selected['host']
        return {
            'realityMode': 'external',
            'target': selected['target'],
            'serverNames': [ext_sni],
            'xver': 0,
            'source': 'external-fallback',
            'selected': selected,
            'probes': ss_probes + ext_probes,
            'discoveredSelfSteal': discovered,
            'fallbackReason': reason,
        }
    return {
        'realityMode': 'external',
        'target': external_target,
        'serverNames': [ext_sni],
        'xver': 0,
        'source': 'external-fallback-unprobed',
        'selected': {'target': external_target, 'host': ext_sni, 'ok': True, 'alpn': 'h2'},
        'probes': ss_probes,
        'discoveredSelfSteal': discovered,
        'fallbackReason': reason,
    }


def build_h2flow_inbound(
    *,
    port: int,
    server_host: str,
    listen: str = '0.0.0.0',
    xray_bin: Path | None = None,
    core_status: dict | None = None,
    compat_mode: str = 'strict',
    tag: str = DEFAULT_TAG,
    remark: str | None = None,
    email: str = 'starter-vless-xhttp-h2flow',
    client_uuid: str | None = None,
    private_key: str | None = None,
    public_key: str | None = None,
    short_id: str | None = None,
    server_decryption: str | None = None,
    client_encryption: str | None = None,
    vlessenc_variant: str = 'mlkem768',
    target: str = DEFAULT_PRIMARY_TARGET,
    fallback_targets: tuple[str, ...] | list[str] = DEFAULT_FALLBACK_TARGETS,
    server_name: str | None = None,
    reality_mode: str = 'auto',
    self_steal_dest: str | None = None,
    self_steal_sni: str | None = None,
    self_steal_xver: int | None = None,
    external_target: str | None = None,
    external_sni: str | None = None,
    panel_state_file: Path | None = None,
    db_path: Path | None = None,
    config_path: Path | None = None,
    nginx_conf_paths: tuple[Path, ...] | list[Path] | None = None,
    api_client=None,
    probe_target: bool = True,
    probe_fn=None,
    path: str = DEFAULT_XHTTP_PATH,
    xhttp_host: str = '',
    mode: str = DEFAULT_XHTTP_MODE,
    fingerprint: str = 'chrome',
    h2flow_config: dict | None = None,
    mux_keepalive_secs: str | None = '25-45',
    mux_keepalive_bytes: str | None = '64-256',
    switch_core_fn=None,
    run_cmd_fn=None,
) -> dict:
    """Build a validated `xhttp-reality-encryption-xtls-h2Flow` inbound bundle and client metadata."""
    if type(port) is not int or not 1 <= port <= 65535:
        raise InboundH2FlowError(f'invalid TCP port: {port!r}')
    if mode not in ('auto', 'packet-up', 'stream-up', 'stream-one'):
        raise InboundH2FlowError(f'unsupported XHTTP mode: {mode!r}')
    if not path.startswith('/'):
        raise InboundH2FlowError(f'XHTTP path must start with "/": {path!r}')
    if compat_mode not in ('strict', 'fallback', 'auto-switch'):
        raise InboundH2FlowError(f'invalid compat_mode: {compat_mode!r}')

    status = core_status or core_mgr.get_active_core_status(bin_path=xray_bin, run_cmd_fn=run_cmd_fn)
    active_bin = Path(xray_bin) if xray_bin else Path(status['binaryPath'])
    features = dict(status.get('features') or {})
    h2flow_supported = bool(features.get('h2Flow', status.get('h2flowSupported', False)))

    warnings: list[str] = [WEB_FORM_WARNING]
    fallback_applied = False
    auto_switched = False

    if not h2flow_supported:
        if compat_mode == 'strict':
            raise CoreCompatibilityError(
                f'Active Xray core ({status.get("version") or "unknown"}) does not support h2Flow/h2mux. '
                'Run `3xui-work-sun core switch jolymmiles-h2flow`, pass --auto-switch-core, '
                'or pass --fallback-upstream for an official-core-compatible config.'
            )
        if compat_mode == 'auto-switch':
            switcher = switch_core_fn or core_mgr.switch_core
            switch_res = switcher('jolymmiles-h2flow', bin_path=active_bin, run_cmd_fn=run_cmd_fn)
            features = dict(switch_res.get('features') or {})
            h2flow_supported = bool(features.get('h2Flow', False))
            if not h2flow_supported:
                raise CoreCompatibilityError('auto-switch to jolymmiles-h2flow did not yield h2Flow support')
            auto_switched = True
        elif compat_mode == 'fallback':
            fallback_applied = True
            warnings.append(
                'Active core lacks Jolymmiles h2Flow/muxKeepAlive; generated upstream-compatible fallback '
                'without h2Flow, muxKeepAliveSecs, or muxKeepAliveBytes.'
            )

    # Resolve REALITY settings (`auto` prefers validated Self-Steal and falls back to external SNI)
    eff_ext_target = external_target or target
    eff_ext_sni = external_sni or server_name
    reality_res = resolve_reality_settings(
        reality_mode=reality_mode,
        self_steal_dest=self_steal_dest,
        self_steal_sni=self_steal_sni,
        self_steal_xver=self_steal_xver,
        external_target=eff_ext_target,
        fallback_targets=fallback_targets,
        external_sni=eff_ext_sni,
        probe_target=probe_target,
        probe_fn=probe_fn,
        api_client=api_client,
        panel_state_file=panel_state_file,
        db_path=db_path,
        config_path=config_path,
        nginx_conf_paths=nginx_conf_paths,
    )
    chosen_target = reality_res['target']
    server_names = list(reality_res['serverNames'])
    sni = server_names[0]
    chosen_xver = int(reality_res.get('xver', 0))
    probe_audit = list(reality_res.get('probes') or [])
    if reality_res['realityMode'] == 'external' and reality_res.get('fallbackReason'):
        warnings.append(
            f'Self-Steal unavailable ({reality_res["fallbackReason"]}); using external REALITY target {chosen_target}'
        )
    elif reality_res['realityMode'] == 'external' and chosen_target != eff_ext_target:
        warnings.append(f'Primary REALITY target {eff_ext_target} unreachable; fell back to {chosen_target}')

    # Generate cryptographic material using the active Xray binary when omitted
    if not private_key or not public_key:
        private_key, public_key = generate_reality_keys(active_bin, run_cmd_fn=run_cmd_fn)
    if not server_decryption or not client_encryption:
        server_decryption, client_encryption = generate_vless_encryption_pair(
            active_bin,
            variant=vlessenc_variant,
            run_cmd_fn=run_cmd_fn,
        )
    uid = client_uuid or generate_uuid(active_bin, run_cmd_fn=run_cmd_fn)
    uuid.UUID(uid)
    sid = short_id or generate_short_id(8)

    xhttp_settings: dict = {
        'host': xhttp_host,
        'path': path,
        'mode': mode,
    }
    if mode in xhttp_hardening.NGINX_COMPATIBLE_MODES:
        xhttp_settings = xhttp_hardening.apply_anti_16kb(xhttp_settings, mode=mode)
    else:
        xhttp_settings.setdefault('xPaddingBytes', xhttp_hardening.ANTI_16KB_SERVER['xPaddingBytes'])
        xhttp_settings.setdefault('xmux', dict(xhttp_hardening.ANTI_16KB_XMUX))
    if h2flow_supported and not fallback_applied:
        xhttp_settings['h2Flow'] = copy.deepcopy(h2flow_config or DEFAULT_H2FLOW)
        if mode != 'stream-one':
            if mux_keepalive_secs:
                xhttp_settings['muxKeepAliveSecs'] = mux_keepalive_secs
            if mux_keepalive_bytes:
                xhttp_settings['muxKeepAliveBytes'] = mux_keepalive_bytes

    client_entry = {
        'id': uid,
        'email': email,
        'flow': '',  # MUST remain "" on XHTTP (xtls-rprx-vision is raw/tcp-only)
        'enable': True,
        'expiryTime': 0,
        'totalGB': 0,
        'subId': secrets.token_urlsafe(16),
    }

    xray_inbound = {
        'listen': listen,
        'port': port,
        'protocol': 'vless',
        'tag': tag,
        'settings': {
            'clients': [
                {
                    'id': uid,
                    'email': email,
                    'flow': '',
                }
            ],
            'decryption': server_decryption,
        },
        'streamSettings': {
            'network': 'xhttp',
            'security': 'reality',
            'realitySettings': {
                'show': False,
                'xver': chosen_xver,
                'target': chosen_target,
                'serverNames': server_names,
                'privateKey': private_key,
                'shortIds': [sid],
                'settings': {
                    'publicKey': public_key,
                    'fingerprint': fingerprint,
                    'spiderX': '/',
                },
            },
            'xhttpSettings': xhttp_settings,
        },
        'sniffing': {
            'enabled': True,
            'destOverride': ['http', 'tls', 'quic'],
        },
    }

    # Validate constructed inbound against preflight rules
    probe_cfg = {
        'log': {'loglevel': 'warning'},
        'inbounds': [xray_inbound],
        'outbounds': [{'protocol': 'freedom', 'tag': 'direct'}],
    }
    report = preflight.validate_xray_config(
        probe_cfg,
        core_features=None if fallback_applied else features,
    )
    if not report.ok:
        raise InboundH2FlowError('generated inbound failed preflight: ' + '; '.join(report.errors))

    resolved_remark = (remark or '').strip() if remark is not None else ''
    if not resolved_remark:
        resolved_remark = vps_geo_remark.format_inbound_remark(DEFAULT_TAG)

    panel_payload = {
        'tag': tag,
        'remark': resolved_remark,
        'enable': True,
        'listen': listen,
        'port': port,
        'protocol': 'vless',
        'settings': {
            'clients': [client_entry],
            'decryption': server_decryption,
            'encryption': client_encryption,
        },
        'streamSettings': copy.deepcopy(xray_inbound['streamSettings']),
        'sniffing': copy.deepcopy(xray_inbound['sniffing']),
        'disableFlow': True,
        'shareAddrStrategy': 'custom',
        'shareAddr': server_host,
        'expiryTime': 0,
        'up': 0,
        'down': 0,
        'total': 0,
    }

    exports = export_client_configs(
        server_host=server_host,
        port=port,
        client_uuid=uid,
        client_encryption=client_encryption,
        public_key=public_key,
        short_id=sid,
        sni=sni,
        fingerprint=fingerprint,
        path=path,
        xhttp_host=xhttp_host,
        mode=mode,
        tag=tag,
        h2flow=xhttp_settings.get('h2Flow'),
        mux_keepalive_secs=xhttp_settings.get('muxKeepAliveSecs'),
        mux_keepalive_bytes=xhttp_settings.get('muxKeepAliveBytes'),
    )

    return {
        'preset': PRESET_NAME,
        'flowNote': FLOW_ARCHITECTURE_NOTE,
        'warnings': warnings,
        'fallbackApplied': fallback_applied,
        'autoSwitchedCore': auto_switched,
        'coreProfile': 'jolymmiles-h2flow' if h2flow_supported and not fallback_applied else 'upstream',
        'realityMode': reality_res['realityMode'],
        'realityResolution': {
            'mode': reality_res['realityMode'],
            'source': reality_res['source'],
            'target': chosen_target,
            'serverNames': server_names,
            'xver': chosen_xver,
            'fallbackReason': reality_res.get('fallbackReason'),
            'discoveredSelfSteal': reality_res.get('discoveredSelfSteal') or [],
        },
        'targetProbe': probe_audit,
        'xrayInbound': xray_inbound,
        'panelPayload': panel_payload,
        'secrets': {
            'uuid': uid,
            'email': email,
            'privateKey': private_key,
            'publicKey': public_key,
            'shortId': sid,
            'serverDecryption': server_decryption,
            'clientEncryption': client_encryption,
        },
        'clientExports': exports,
    }


def export_client_configs(
    *,
    server_host: str,
    port: int,
    client_uuid: str,
    client_encryption: str,
    public_key: str,
    short_id: str,
    sni: str,
    fingerprint: str = 'chrome',
    path: str = DEFAULT_XHTTP_PATH,
    xhttp_host: str = '',
    mode: str = DEFAULT_XHTTP_MODE,
    tag: str = DEFAULT_TAG,
    h2flow: dict | None = None,
    mux_keepalive_secs: str | None = '25-45',
    mux_keepalive_bytes: str | None = '64-256',
    socks_port: int = 10808,
) -> dict:
    """Export VLESS URI, Jolymmiles Xray JSON (h2Flow+h2mux), official Xray JSON, sing-box, and Mihomo configs."""
    extra_uri_obj: dict = {'xmux': copy.deepcopy(DEFAULT_XMUX)}
    if h2flow:
        extra_uri_obj['h2Flow'] = copy.deepcopy(h2flow)

    query_params = [
        ('type', 'xhttp'),
        ('security', 'reality'),
        ('encryption', client_encryption),
        ('pbk', public_key),
        ('fp', fingerprint),
        ('sni', sni),
        ('sid', short_id),
        ('spx', '/'),
        ('path', path),
        ('mode', mode),
    ]
    if xhttp_host:
        query_params.append(('host', xhttp_host))
    query_params.append(('extra', json.dumps(extra_uri_obj, separators=(',', ':'))))

    vless_uri = (
        f'vless://{client_uuid}@{server_host}:{port}?'
        + urllib.parse.urlencode(query_params, quote_via=urllib.parse.quote)
        + f'#{urllib.parse.quote(tag)}'
    )

    client_xhttp_jolymmiles: dict = {
        'host': xhttp_host,
        'path': path,
        'mode': mode,
        'xmux': copy.deepcopy(DEFAULT_XMUX),
    }
    if h2flow:
        client_xhttp_jolymmiles['h2Flow'] = copy.deepcopy(h2flow)
    if mode != 'stream-one':
        if mux_keepalive_secs:
            client_xhttp_jolymmiles['muxKeepAliveSecs'] = mux_keepalive_secs
        if mux_keepalive_bytes:
            client_xhttp_jolymmiles['muxKeepAliveBytes'] = mux_keepalive_bytes

    base_client_skeleton = lambda outbound: {
        'log': {'loglevel': 'warning'},
        'inbounds': [
            {
                'listen': '127.0.0.1',
                'port': socks_port,
                'protocol': 'socks',
                'settings': {'auth': 'noauth', 'udp': True},
            }
        ],
        'outbounds': [
            outbound,
            {'protocol': 'freedom', 'tag': 'direct'},
        ],
    }

    jolymmiles_outbound = {
        'protocol': 'vless',
        'tag': 'proxy',
        'settings': {
            'vnext': [
                {
                    'address': server_host,
                    'port': port,
                    'users': [
                        {
                            'id': client_uuid,
                            'encryption': client_encryption,
                            'flow': '',
                        }
                    ],
                }
            ]
        },
        'streamSettings': {
            'network': 'xhttp',
            'security': 'reality',
            'realitySettings': {
                'serverName': sni,
                'fingerprint': fingerprint,
                'publicKey': public_key,
                'shortId': short_id,
                'spiderX': '/',
            },
            'xhttpSettings': client_xhttp_jolymmiles,
        },
        'smux': {
            'enabled': True,
            'protocol': 'h2mux',
            'maxConnections': 4,
            'minStreams': 4,
            'padding': True,
        },
    }

    official_outbound = copy.deepcopy(jolymmiles_outbound)
    official_outbound.pop('smux', None)
    official_xhttp = official_outbound['streamSettings']['xhttpSettings']
    official_xhttp.pop('h2Flow', None)
    official_xhttp.pop('muxKeepAliveSecs', None)
    official_xhttp.pop('muxKeepAliveBytes', None)

    singbox_outbound = {
        'type': 'vless',
        'tag': 'proxy',
        'server': server_host,
        'server_port': port,
        'uuid': client_uuid,
        'flow': '',
        'packet_encoding': 'xudp',
        'tls': {
            'enabled': True,
            'server_name': sni,
            'utls': {'enabled': True, 'fingerprint': fingerprint},
            'reality': {
                'enabled': True,
                'public_key': public_key,
                'short_id': short_id,
            },
        },
        'transport': {
            'type': 'xhttp',
            'host': xhttp_host or sni,
            'path': path,
            'mode': mode,
        },
        'multiplex': {
            'enabled': True,
            'protocol': 'h2mux',
            'max_connections': 4,
            'min_streams': 4,
            'padding': True,
        },
        '_note': (
            f'Requires VLESS Encryption client support (encryption={client_encryption[:28]}...) '
            'and XHTTP transport; Jolymmiles/Xray-core server accepts sing-box/Mihomo h2mux automatically.'
        ),
    }

    mihomo_proxy = {
        'name': tag,
        'type': 'vless',
        'server': server_host,
        'port': port,
        'uuid': client_uuid,
        'udp': True,
        'tls': True,
        'servername': sni,
        'client-fingerprint': fingerprint,
        'network': 'xhttp',
        'xhttp-opts': {
            'path': path,
            'mode': mode,
            'host': xhttp_host or sni,
        },
        'reality-opts': {
            'public-key': public_key,
            'short-id': short_id,
        },
        'smux': {
            'enabled': True,
            'protocol': 'h2mux',
            'max-connections': 4,
            'min-streams': 4,
            'padding': True,
        },
        '_note': 'Requires Mihomo build with xhttp + vless encryption support.',
    }

    return {
        'vlessUri': vless_uri,
        'xrayJolymmilesClient': base_client_skeleton(jolymmiles_outbound),
        'xrayOfficialClient': base_client_skeleton(official_outbound),
        'singboxOutbound': singbox_outbound,
        'mihomoProxy': mihomo_proxy,
    }


def _serialize_panel_payload(payload: dict) -> dict:
    wire = copy.deepcopy(payload)
    for key in ('settings', 'streamSettings', 'sniffing'):
        if key in wire and not isinstance(wire[key], str):
            wire[key] = json.dumps(wire[key])
    return wire


def apply_inbound_via_panel_api(
    bundle: dict,
    *,
    panel_state_file: Path = DEFAULT_PANEL_STATE_FILE,
    config_path: Path = Path('/opt/3xui-work-sun/panel/bin/config.json'),
    xray_bin: Path = Path('/opt/3xui-work-sun/panel/bin/xray-linux-amd64'),
    api_client=None,
    wait_seconds: float = 20.0,
    run_cmd_fn=None,
) -> dict:
    """Safely pre-test, apply via 3x-ui Panel API, and verify h2Flow survival in live config.json."""
    pstate = path_safety.safe_confined_path(panel_state_file)
    cpath = path_safety.safe_confined_path(config_path)
    xbin = path_safety.safe_xray_binary_path(xray_bin)

    if api_client is None:
        state = json.loads(pstate.read_text(encoding='utf-8'))
        api_client = panel_api_mod.PanelAPI(state)

    payload = bundle['panelPayload']
    xray_inbound = bundle['xrayInbound']
    port = payload['port']
    tag = payload['tag']

    existing = api_client.call('inbounds/list') or []
    for row in existing:
        if row.get('tag') == tag:
            raise InboundH2FlowError(f'panel inbound with tag {tag!r} already exists (id={row.get("id")})')
        if row.get('port') == port:
            raise InboundH2FlowError(f'panel inbound already uses port {port} (tag={row.get("tag")!r})')

    if cpath.is_file():
        live_cfg = json.loads(cpath.read_text(encoding='utf-8'))
        candidate = copy.deepcopy(live_cfg)
        candidate.setdefault('inbounds', []).append(copy.deepcopy(xray_inbound))
        preflight.check_ports_available(candidate, existing_config=live_cfg)
        runner = run_cmd_fn or _default_run_cmd
        import tempfile
        with tempfile.TemporaryDirectory(prefix='3xui-h2flow-test-') as tdir:
            tmp_cfg = Path(tdir) / 'candidate.json'
            tmp_cfg.write_text(json.dumps(candidate, indent=2) + '\n', encoding='utf-8')
            try:
                if runner is _default_run_cmd and (cpath.parent / 'geoip.dat').exists():
                    env = {**os.environ, 'XRAY_LOCATION_ASSET': str(cpath.parent)}
                    _default_run_cmd([str(xbin), 'run', '-test', '-c', str(tmp_cfg)], env=env)
                else:
                    runner([str(xbin), 'run', '-test', '-c', str(tmp_cfg)])
            except (OSError, subprocess.SubprocessError) as exc:
                stderr = getattr(exc, 'stderr', '') or getattr(exc, 'stdout', '') or str(exc)
                raise InboundH2FlowError(f'`xray run -test` failed with new inbound: {stderr}') from exc

    added = api_client.call('inbounds/add', _serialize_panel_payload(payload))
    inbound_id = added.get('id') if isinstance(added, dict) else None
    want_h2flow = xray_inbound['streamSettings']['xhttpSettings'].get('h2Flow')

    # 3x-ui hot-adds the inbound to Xray via gRPC immediately and persists it to SQLite,
    # while config.json on disk is rewritten on full core restart / reconcile.
    # Verify via inbounds/get/{id} (or inbounds/list) that streamSettings.xhttpSettings.h2Flow
    # survived panel normalization verbatim, and check config.json if it already contains the tag.
    persisted_row = None
    if inbound_id is not None:
        persisted_row = api_client.call(f'inbounds/get/{inbound_id}')
    else:
        for row in api_client.call('inbounds/list') or []:
            if row.get('tag') == tag:
                persisted_row = row
                inbound_id = row.get('id')
                break

    if not isinstance(persisted_row, dict):
        raise InboundH2FlowError(f'inbound {tag!r} was added (id={inbound_id}) but could not be read back from Panel API')

    stored_stream = persisted_row.get('streamSettings')
    if isinstance(stored_stream, str):
        stored_stream = json.loads(stored_stream)
    got_h2flow = ((stored_stream or {}).get('xhttpSettings') or {}).get('h2Flow')
    if want_h2flow is not None and got_h2flow != want_h2flow:
        raise InboundH2FlowError(
            f'panel stripped or altered xhttpSettings.h2Flow: expected {want_h2flow}, got {got_h2flow}'
        )

    # Also poll briefly for runtime tag presence in config.json or xray api lsi
    deadline = time.monotonic() + min(wait_seconds, 5.0)
    in_config_json = False
    while time.monotonic() < deadline:
        if cpath.is_file():
            try:
                cur_cfg = json.loads(cpath.read_text(encoding='utf-8'))
                matches = [ib for ib in cur_cfg.get('inbounds', []) if ib.get('tag') == tag]
                if matches:
                    in_config_json = True
                    cfg_h2flow = ((matches[0].get('streamSettings') or {}).get('xhttpSettings') or {}).get('h2Flow')
                    if want_h2flow is not None and cfg_h2flow != want_h2flow:
                        raise InboundH2FlowError(
                            f'panel config.json altered xhttpSettings.h2Flow: expected {want_h2flow}, got {cfg_h2flow}'
                        )
                    break
            except (OSError, ValueError):
                pass
        time.sleep(0.5)

    return {
        'status': 'APPLIED_PANEL_INBOUND',
        'inboundId': inbound_id,
        'tag': tag,
        'port': port,
        'h2FlowPreserved': True if want_h2flow is None else (got_h2flow == want_h2flow),
        'persistedInConfigJson': in_config_json,
        'configPath': str(cpath),
    }


def ensure_h2flow_preserved(
    api_client,
    inbound_id: int,
    expected_xhttp: dict,
) -> dict:
    """Repair xhttpSettings custom fields via Panel API if a web UI form edit stripped them."""
    row = api_client.call(f'inbounds/get/{inbound_id}')
    if not isinstance(row, dict):
        raise InboundH2FlowError(f'inbound id={inbound_id} not found')
    stream = row.get('streamSettings')
    if isinstance(stream, str):
        stream = json.loads(stream)
    xhttp = stream.setdefault('xhttpSettings', {})
    changed = False
    for key in ('h2Flow', 'muxKeepAliveSecs', 'muxKeepAliveBytes'):
        if key in expected_xhttp and xhttp.get(key) != expected_xhttp[key]:
            xhttp[key] = copy.deepcopy(expected_xhttp[key])
            changed = True
    if not changed and row.get('disableFlow') is True:
        return {'status': 'UNCHANGED', 'inboundId': inbound_id}
    row['streamSettings'] = json.dumps(stream)
    row['disableFlow'] = True
    api_client.call(f'inbounds/update/{inbound_id}', _serialize_panel_payload(row))
    return {'status': 'REPAIRED', 'inboundId': inbound_id}


def _inspect_inbound_h2flow_state(
    inbound_obj: dict,
    *,
    source_label: str,
    check_disable_flow: bool = False,
) -> list[str]:
    issues: list[str] = []
    proto = str(inbound_obj.get('protocol', '')).lower()
    if proto != 'vless':
        issues.append(f'{source_label}: protocol={proto!r} (expected "vless")')
        return issues

    settings = inbound_obj.get('settings')
    if isinstance(settings, str):
        settings = json.loads(settings)
    settings = settings or {}

    decryption = settings.get('decryption')
    if not decryption or decryption == 'none':
        issues.append(f'{source_label}: missing VLESS decryption (vlessenc)')

    for idx, client in enumerate(settings.get('clients') or []):
        if isinstance(client, dict) and client.get('flow'):
            issues.append(f'{source_label}: clients[{idx}].flow={client["flow"]!r} (must be "")')

    if check_disable_flow and not inbound_obj.get('disableFlow') and inbound_obj.get('disable_flow') != 1:
        issues.append(f'{source_label}: disableFlow is not enabled (risk of Vision flow restoration)')

    stream = inbound_obj.get('streamSettings')
    if isinstance(stream, str):
        stream = json.loads(stream)
    stream = stream or {}

    net = str(stream.get('network') or stream.get('method') or '').lower()
    if net == 'splithttp':
        net = 'xhttp'
    if net != 'xhttp':
        issues.append(f'{source_label}: streamSettings.network={net!r} (expected "xhttp")')
        return issues

    if str(stream.get('security', '')).lower() == 'reality':
        preflight._validate_reality_settings(
            {
                'tag': inbound_obj.get('tag', source_label),
                'streamSettings': stream,
            },
            issues,
        )

    xhttp = stream.get('xhttpSettings') or {}
    h2flow = xhttp.get('h2Flow')
    if not isinstance(h2flow, dict) or h2flow.get('enabled') is not True:
        issues.append(f'{source_label}: xhttpSettings.h2Flow missing or enabled!=true')
    else:
        h2_errs: list[str] = []
        preflight._validate_h2flow_block(h2flow, source_label, h2_errs)
        issues.extend(h2_errs)

    if str(xhttp.get('mode', '')).lower() != 'stream-one':
        if not xhttp.get('muxKeepAliveSecs'):
            issues.append(f'{source_label}: missing xhttpSettings.muxKeepAliveSecs')
        if not xhttp.get('muxKeepAliveBytes'):
            issues.append(f'{source_label}: missing xhttpSettings.muxKeepAliveBytes')
    return issues


def _load_db_inbound_row(db_path: Path, *, tag: str | None, inbound_id: int | None) -> dict | None:
    import sqlite3
    from contextlib import closing
    dpath = path_safety.safe_confined_path(db_path)
    if not dpath.is_file():
        return None
    with closing(sqlite3.connect(f'{dpath.as_uri()}?mode=ro', uri=True)) as conn:
        if inbound_id is not None:
            row = conn.execute(
                'SELECT id, tag, protocol, port, enable, settings, stream_settings, sniffing, disable_flow '
                'FROM inbounds WHERE id = ?',
                (inbound_id,),
            ).fetchone()
        else:
            row = conn.execute(
                'SELECT id, tag, protocol, port, enable, settings, stream_settings, sniffing, disable_flow '
                'FROM inbounds WHERE tag = ?',
                (tag,),
            ).fetchone()
    if not row:
        return None
    return {
        'id': row[0],
        'tag': row[1],
        'protocol': row[2],
        'port': row[3],
        'enable': bool(row[4]),
        'settings': json.loads(row[5]) if row[5] else {},
        'streamSettings': json.loads(row[6]) if row[6] else {},
        'sniffing': json.loads(row[7]) if row[7] else {},
        'disableFlow': bool(row[8]),
        'disable_flow': row[8],
    }


def verify_h2flow_drift(
    *,
    tag: str = DEFAULT_TAG,
    inbound_id: int | None = None,
    repair: bool = False,
    expected_h2flow: dict | None = None,
    expected_mux_keepalive_secs: str = '25-45',
    expected_mux_keepalive_bytes: str = '64-256',
    panel_state_file: Path = DEFAULT_PANEL_STATE_FILE,
    db_path: Path = Path('/var/lib/3xui-work-sun/x-ui.db'),
    config_path: Path = Path('/opt/3xui-work-sun/panel/bin/config.json'),
    xray_bin: Path = Path('/opt/3xui-work-sun/panel/bin/xray-linux-amd64'),
    service: str | None = '3xui-work-sun.service',
    restart: bool = True,
    api_client=None,
    run_cmd_fn=None,
    check_bind_fn=None,
) -> dict:
    """Detect (and optionally repair) h2Flow/muxKeepAlive/flow drift across Panel DB/API and config.json."""
    target_h2flow = copy.deepcopy(expected_h2flow or DEFAULT_H2FLOW)
    cpath = path_safety.safe_confined_path(config_path)
    dpath = path_safety.safe_confined_path(db_path)
    pstate = path_safety.safe_confined_path(panel_state_file)
    xbin = path_safety.safe_xray_binary_path(xray_bin)

    if api_client is None and pstate.is_file():
        try:
            state = json.loads(pstate.read_text(encoding='utf-8'))
            api_client = panel_api_mod.PanelAPI(state)
        except Exception:
            api_client = None

    panel_row = None
    if api_client is not None:
        if inbound_id is not None:
            panel_row = api_client.call(f'inbounds/get/{inbound_id}')
        else:
            for item in api_client.call('inbounds/list') or []:
                if item.get('tag') == tag:
                    panel_row = item
                    inbound_id = item.get('id')
                    break
    if panel_row is None:
        panel_row = _load_db_inbound_row(dpath, tag=tag, inbound_id=inbound_id)
        if panel_row is not None and inbound_id is None:
            inbound_id = panel_row.get('id')

    cfg_data = None
    cfg_inbound = None
    if cpath.is_file() and not cpath.is_symlink():
        cfg_data = json.loads(cpath.read_text(encoding='utf-8'))
        for ib in cfg_data.get('inbounds') or []:
            if ib.get('tag') == (panel_row.get('tag') if panel_row else tag):
                cfg_inbound = ib
                break

    if panel_row is None and cfg_inbound is None:
        raise InboundH2FlowError(f'h2Flow inbound not found (tag={tag!r}, id={inbound_id})')

    issues: list[str] = []
    if panel_row is not None:
        issues.extend(_inspect_inbound_h2flow_state(panel_row, source_label='panel_db', check_disable_flow=True))
    if cfg_inbound is not None:
        issues.extend(_inspect_inbound_h2flow_state(cfg_inbound, source_label='config.json', check_disable_flow=False))
    elif panel_row is not None and panel_row.get('enable'):
        issues.append('config.json: enabled inbound tag missing from live config.json')

    if panel_row is not None and cfg_inbound is not None:
        p_stream = panel_row.get('streamSettings')
        if isinstance(p_stream, str):
            p_stream = json.loads(p_stream)
        p_xhttp = (p_stream or {}).get('xhttpSettings') or {}
        c_xhttp = (cfg_inbound.get('streamSettings') or {}).get('xhttpSettings') or {}
        if p_xhttp.get('h2Flow') != c_xhttp.get('h2Flow'):
            issues.append('drift: panel_db and config.json disagree on xhttpSettings.h2Flow')
        p_real = (p_stream or {}).get('realitySettings') or {}
        c_real = (cfg_inbound.get('streamSettings') or {}).get('realitySettings') or {}
        p_dest = p_real.get('target') or p_real.get('dest')
        c_dest = c_real.get('target') or c_real.get('dest')
        if (
            p_dest != c_dest
            or (p_real.get('serverNames') or []) != (c_real.get('serverNames') or [])
            or int(p_real.get('xver', 0)) != int(c_real.get('xver', 0))
        ):
            issues.append('drift: panel_db and config.json disagree on realitySettings (target/serverNames/xver)')

    if not issues:
        return {
            'status': 'OK',
            'inboundId': inbound_id,
            'tag': panel_row.get('tag') if panel_row else tag,
            'issues': [],
            'repaired': False,
            'configApplied': None,
        }

    if not repair:
        return {
            'status': 'DRIFT_DETECTED',
            'inboundId': inbound_id,
            'tag': panel_row.get('tag') if panel_row else tag,
            'issues': issues,
            'repaired': False,
            'configApplied': None,
        }

    # Repair Panel API / DB first if available
    panel_repaired = False
    if panel_row is not None and api_client is not None and inbound_id is not None:
        fixed_row = copy.deepcopy(panel_row)
        p_settings = fixed_row.get('settings')
        if isinstance(p_settings, str):
            p_settings = json.loads(p_settings)
        for cl in p_settings.get('clients') or []:
            if isinstance(cl, dict):
                cl['flow'] = ''
        fixed_row['settings'] = json.dumps(p_settings)
        p_stream = fixed_row.get('streamSettings')
        if isinstance(p_stream, str):
            p_stream = json.loads(p_stream)
        xhttp = p_stream.setdefault('xhttpSettings', {})
        xhttp['h2Flow'] = copy.deepcopy(target_h2flow)
        if str(xhttp.get('mode', '')).lower() != 'stream-one':
            xhttp.setdefault('muxKeepAliveSecs', expected_mux_keepalive_secs)
            xhttp.setdefault('muxKeepAliveBytes', expected_mux_keepalive_bytes)
            if not xhttp.get('muxKeepAliveSecs'):
                xhttp['muxKeepAliveSecs'] = expected_mux_keepalive_secs
            if not xhttp.get('muxKeepAliveBytes'):
                xhttp['muxKeepAliveBytes'] = expected_mux_keepalive_bytes
        fixed_row['streamSettings'] = json.dumps(p_stream)
        fixed_row['disableFlow'] = True
        api_client.call(f'inbounds/update/{inbound_id}', _serialize_panel_payload(fixed_row))
        panel_repaired = True

    config_applied = None
    if cfg_data is not None and cfg_inbound is not None:
        repaired_cfg = copy.deepcopy(cfg_data)
        for ib in repaired_cfg.get('inbounds') or []:
            if ib.get('tag') == (panel_row.get('tag') if panel_row else tag):
                for cl in (ib.get('settings') or {}).get('clients') or []:
                    if isinstance(cl, dict):
                        cl['flow'] = ''
                cx = ib.setdefault('streamSettings', {}).setdefault('xhttpSettings', {})
                cx['h2Flow'] = copy.deepcopy(target_h2flow)
                if str(cx.get('mode', '')).lower() != 'stream-one':
                    if not cx.get('muxKeepAliveSecs'):
                        cx['muxKeepAliveSecs'] = expected_mux_keepalive_secs
                    if not cx.get('muxKeepAliveBytes'):
                        cx['muxKeepAliveBytes'] = expected_mux_keepalive_bytes
                if panel_row is not None:
                    p_stream_raw = panel_row.get('streamSettings')
                    p_stream_obj = json.loads(p_stream_raw) if isinstance(p_stream_raw, str) else (p_stream_raw or {})
                    p_real_obj = p_stream_obj.get('realitySettings') or {}
                    c_real_obj = ib.setdefault('streamSettings', {}).setdefault('realitySettings', {})
                    if p_real_obj.get('target') or p_real_obj.get('dest'):
                        c_real_obj['target'] = p_real_obj.get('target') or p_real_obj.get('dest')
                        c_real_obj.pop('dest', None)
                    if p_real_obj.get('serverNames'):
                        c_real_obj['serverNames'] = copy.deepcopy(p_real_obj['serverNames'])
                    if 'xver' in p_real_obj:
                        c_real_obj['xver'] = int(p_real_obj['xver'])
        config_applied = preflight.safer_apply_xray_config(
            repaired_cfg,
            config_path=cpath,
            xray_bin=Path(xray_bin),
            service=service,
            core_features={'h2Flow': True, 'h2mux': True, 'muxKeepAlive': True},
            restart=restart,
            run_cmd_fn=run_cmd_fn,
            check_bind_fn=check_bind_fn,
        )

    return {
        'status': 'REPAIRED',
        'inboundId': inbound_id,
        'tag': panel_row.get('tag') if panel_row else tag,
        'previousIssues': issues,
        'issues': [],
        'panelRepaired': panel_repaired,
        'repaired': True,
        'configApplied': config_applied,
    }
