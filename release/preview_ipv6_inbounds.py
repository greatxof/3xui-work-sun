#!/usr/bin/env python3
"""Idempotent provisioning of dedicated IPv6 starter inbounds (VLESS REALITY Vision & XHTTP)."""
from __future__ import annotations

import copy
import json
from pathlib import Path
import secrets
import subprocess
import urllib.parse
import uuid

try:
    import net_dualstack as dualstack
    import preview_panel_api as panel_api_mod
    import sub_sort_order
    import vps_geo_remark
    import xhttp_hardening
except ImportError:  # pragma: no cover
    from release import net_dualstack as dualstack
    from release import preview_panel_api as panel_api_mod
    from release import sub_sort_order
    from release import vps_geo_remark
    from release import xhttp_hardening


DEFAULT_VISION_V6_TAG = 'VLESS-REALITY-VISION-IPV6'
DEFAULT_XHTTP_V6_TAG = 'VLESS-REALITY-XHTTP-H2-IPV6'
IPV6_INBOUND_TAGS = (DEFAULT_VISION_V6_TAG, DEFAULT_XHTTP_V6_TAG)

DEFAULT_VISION_V6_PORT = 20443
DEFAULT_XHTTP_V6_PORT = 20444
DEFAULT_IPV6_TCP_PORTS = (DEFAULT_VISION_V6_PORT, DEFAULT_XHTTP_V6_PORT)

DEFAULT_VISION_V6_EMAIL = 'starter-reality-vision-v6'
DEFAULT_XHTTP_V6_EMAIL = 'starter-xhttp-reality-v6'
DEFAULT_XHTTP_V6_PATH = '/xhttp-v6/'
DEFAULT_COVER_TARGET = '127.0.0.1:19444'
DEFAULT_PANEL_STATE_FILE = Path('/var/lib/3xui-pro-fork/preview-panel.json')
DEFAULT_XRAY_BIN = Path('/opt/3xui-pro-fork/panel/bin/xray-linux-amd64')


class Ipv6InboundError(RuntimeError):
    """Raised when dedicated IPv6 starter inbound provisioning cannot proceed."""


def _json_obj(value) -> dict:
    if isinstance(value, dict):
        return value
    if isinstance(value, str) and value.strip():
        try:
            parsed = json.loads(value)
            if isinstance(parsed, dict):
                return parsed
        except ValueError:
            pass
    return {}


def _validate_ipv6_listen(address6: str, *, allow_documentation: bool = False) -> str:
    raw = str(address6 or '').strip().strip('[]')
    if not raw:
        raise Ipv6InboundError('global IPv6 address is required to provision IPv6 inbounds')
    try:
        norm = dualstack.normalize_ipv6(raw)
    except ValueError as exc:
        raise Ipv6InboundError(f'invalid IPv6 address: {address6!r}') from exc
    if not allow_documentation and not dualstack.is_global_ipv6(norm):
        raise Ipv6InboundError(f'IPv6 address is not globally routable: {norm}')
    return norm


def _default_run_cmd(args: list[str], *, timeout: int = 30) -> subprocess.CompletedProcess:
    return subprocess.run(
        list(args),
        capture_output=True,
        text=True,
        timeout=timeout,
        check=True,
    )


def _parse_x25519(output: str) -> tuple[str, str]:
    values: dict[str, str] = {}
    for line in (output or '').splitlines():
        if ': ' in line:
            k, v = line.split(': ', 1)
            values[k.strip()] = v.strip()
    priv = values.get('PrivateKey', '')
    pub = next(
        (values[k] for k in ('Password (PublicKey)', 'Password', 'PublicKey') if values.get(k)),
        '',
    )
    if not priv or not pub:
        raise Ipv6InboundError('failed to parse PrivateKey/PublicKey from `xray x25519` output')
    return priv, pub


def _extract_reality_template(existing_inbounds: list[dict], domain: str) -> dict:
    """Reuse local Self-Steal target/SNI/xver (and fallback keys) from existing REALITY inbounds."""
    preferred_order = ('VLESS-REALITY-VISION', 'VLESS-REALITY-XHTTP-H2', 'XHTTP-REALITY-ENC-H2FLOW')
    by_tag = {str(r.get('tag') or ''): r for r in existing_inbounds if isinstance(r, dict)}

    target = DEFAULT_COVER_TARGET
    server_names = [domain] if domain else ['www.microsoft.com']
    xver = 1 if domain else 0
    priv_key = ''
    pub_key = ''
    xhttp_path = DEFAULT_XHTTP_V6_PATH

    for tag in preferred_order:
        row = by_tag.get(tag)
        if not row:
            continue
        stream = _json_obj(row.get('streamSettings'))
        rs = stream.get('realitySettings') if isinstance(stream.get('realitySettings'), dict) else {}
        if rs:
            if rs.get('target'):
                target = str(rs['target'])
            elif rs.get('dest'):
                target = str(rs['dest'])
            snames = [str(s).strip() for s in (rs.get('serverNames') or []) if str(s).strip()]
            if snames:
                server_names = snames
            if type(rs.get('xver')) is int and rs['xver'] in (0, 1, 2):
                xver = rs['xver']
            if not priv_key and rs.get('privateKey'):
                priv_key = str(rs['privateKey'])
            rs_settings = rs.get('settings') if isinstance(rs.get('settings'), dict) else {}
            if not pub_key and rs_settings.get('publicKey'):
                pub_key = str(rs_settings['publicKey'])
            break

    p0 = by_tag.get('VLESS-REALITY-XHTTP-H2')
    if p0:
        p0_stream = _json_obj(p0.get('streamSettings'))
        xs = p0_stream.get('xhttpSettings') if isinstance(p0_stream.get('xhttpSettings'), dict) else {}
        if xs.get('path'):
            base_path = str(xs['path']).strip('/')
            if base_path:
                xhttp_path = f'/{base_path}-v6/'

    return {
        'target': target,
        'serverNames': server_names,
        'xver': xver,
        'privateKey': priv_key,
        'publicKey': pub_key,
        'xhttpPath': xhttp_path,
    }


def _generate_reality_keys(
    xray_bin: Path | None,
    *,
    fallback_priv: str = '',
    fallback_pub: str = '',
    run_cmd_fn=None,
) -> tuple[str, str]:
    runner = run_cmd_fn or _default_run_cmd
    if run_cmd_fn is not None or (xray_bin is not None and Path(xray_bin).is_file()):
        try:
            res = runner([str(xray_bin or DEFAULT_XRAY_BIN), 'x25519'])
            return _parse_x25519((res.stdout or '') + '\n' + (res.stderr or ''))
        except (OSError, subprocess.SubprocessError, Ipv6InboundError):
            if fallback_priv and fallback_pub:
                return fallback_priv, fallback_pub
            raise
    if fallback_priv and fallback_pub:
        return fallback_priv, fallback_pub
    raise Ipv6InboundError('xray binary unavailable and no existing REALITY keypair found')


def _pick_free_port(preferred: int, used_ports: set[int]) -> int:
    if type(preferred) is not int or not 1024 <= preferred <= 65535:
        raise Ipv6InboundError(f'invalid preferred IPv6 port: {preferred!r}')
    if preferred not in used_ports:
        used_ports.add(preferred)
        return preferred
    for cand in range(preferred + 1, min(preferred + 200, 65535)):
        if cand not in used_ports:
            used_ports.add(cand)
            return cand
    raise Ipv6InboundError(f'no free TCP port available near {preferred}')


def _unique_email(base_email: str, existing_emails_lower: set[str]) -> str:
    cand = base_email
    suffix = 2
    while cand.casefold() in existing_emails_lower:
        cand = f'{base_email}-{suffix}'
        suffix += 1
    existing_emails_lower.add(cand.casefold())
    return cand


def _unique_sub_id(existing_sub_ids: set[str], preferred: str | None = None) -> str:
    if preferred and preferred not in existing_sub_ids:
        existing_sub_ids.add(preferred)
        return preferred
    while True:
        cand = secrets.token_urlsafe(24)
        if cand not in existing_sub_ids:
            existing_sub_ids.add(cand)
            return cand


def _parse_client_entries(existing_clients: list[dict]) -> list[tuple[str, str, set[int]]]:
    parsed: list[tuple[str, str, set[int]]] = []
    for entry in existing_clients or []:
        if not isinstance(entry, dict):
            continue
        rec = entry.get('client') if isinstance(entry.get('client'), dict) else entry
        email = str(rec.get('email') or '').strip()
        sid = str(rec.get('subId') or rec.get('sub_id') or '').strip()
        raw_ids = entry.get('inboundIds') or rec.get('inboundIds') or []
        ib_ids = {int(i) for i in raw_ids if str(i).isdigit()}
        parsed.append((email, sid, ib_ids))
    return parsed


def _inbound_has_clients(row: dict, inbound_id: int, client_entries: list[tuple[str, str, set[int]]]) -> bool:
    settings = _json_obj(row.get('settings'))
    clients = settings.get('clients')
    if isinstance(clients, list) and len(clients) > 0:
        return True
    return any(inbound_id in ib_ids for _, _, ib_ids in client_entries)


def build_ipv6_inbound_specs(
    *,
    address6: str,
    domain: str = '',
    existing_inbounds: list[dict] | None = None,
    existing_emails: set[str] | list[str] | None = None,
    existing_sub_ids: set[str] | list[str] | None = None,
    vision_port: int = DEFAULT_VISION_V6_PORT,
    xhttp_port: int = DEFAULT_XHTTP_V6_PORT,
    xray_bin: Path | None = DEFAULT_XRAY_BIN,
    run_cmd_fn=None,
    vps_flag: str | None = None,
    sub_id: str | None = None,
    allow_documentation: bool = False,
) -> list[dict]:
    """Build dedicated IPv6 VLESS-REALITY Vision and XHTTP inbound + starter client specs."""
    norm_v6 = _validate_ipv6_listen(address6, allow_documentation=allow_documentation)
    rows = list(existing_inbounds or [])
    used_ports = {int(r['port']) for r in rows if isinstance(r, dict) and r.get('port')}
    emails_lower = {str(e).casefold() for e in (existing_emails or []) if str(e).strip()}
    used_sub_ids = {str(s).strip() for s in (existing_sub_ids or []) if str(s).strip()}

    tpl = _extract_reality_template(rows, domain)
    priv_key, pub_key = _generate_reality_keys(
        xray_bin,
        fallback_priv=tpl['privateKey'],
        fallback_pub=tpl['publicKey'],
        run_cmd_fn=run_cmd_fn,
    )
    resolved_flag = vps_flag if vps_flag is not None else vps_geo_remark.detect_vps_flag()
    vision_sub_id = _unique_sub_id(used_sub_ids, sub_id)
    xhttp_sub_id = _unique_sub_id(used_sub_ids)

    def _reality_settings() -> dict:
        return {
            'show': False,
            'xver': tpl['xver'],
            'target': tpl['target'],
            'serverNames': list(tpl['serverNames']),
            'privateKey': priv_key,
            'minClientVer': '',
            'maxClientVer': '',
            'maxTimediff': 0,
            'shortIds': [secrets.token_hex(8)],
            'settings': {
                'publicKey': pub_key,
                'fingerprint': 'chrome',
                'spiderX': '/',
            },
        }

    p_vision = _pick_free_port(vision_port, used_ports)
    p_xhttp = _pick_free_port(xhttp_port, used_ports)

    vision_email = _unique_email(DEFAULT_VISION_V6_EMAIL, emails_lower)
    xhttp_email = _unique_email(DEFAULT_XHTTP_V6_EMAIL, emails_lower)

    vision_inbound = {
        'tag': DEFAULT_VISION_V6_TAG,
        'remark': vps_geo_remark.format_inbound_remark(DEFAULT_VISION_V6_TAG, flag=resolved_flag),
        'enable': True,
        'listen': norm_v6,
        'port': p_vision,
        'protocol': 'vless',
        'settings': {'clients': [], 'decryption': 'none'},
        'streamSettings': {
            'network': 'tcp',
            'security': 'reality',
            'realitySettings': _reality_settings(),
            'tcpSettings': {'acceptProxyProtocol': False, 'header': {'type': 'none'}},
        },
        'sniffing': {'enabled': False, 'destOverride': []},
        'shareAddrStrategy': 'custom',
        'shareAddr': norm_v6,
        'disableFlow': False,
        'subSortIndex': sub_sort_order.DEFAULT_TAG_ORDER[DEFAULT_VISION_V6_TAG],
        'expiryTime': 0,
        'up': 0,
        'down': 0,
        'total': 0,
    }
    vision_client = {
        'id': str(uuid.uuid4()),
        'email': vision_email,
        'flow': 'xtls-rprx-vision',
        'enable': True,
        'expiryTime': 0,
        'totalGB': 0,
        'subId': vision_sub_id,
    }

    xhttp_settings = xhttp_hardening.apply_anti_16kb({
        'host': domain or tpl['serverNames'][0],
        'path': tpl['xhttpPath'],
        'mode': 'stream-up',
    })
    xhttp_inbound = {
        'tag': DEFAULT_XHTTP_V6_TAG,
        'remark': vps_geo_remark.format_inbound_remark(DEFAULT_XHTTP_V6_TAG, flag=resolved_flag),
        'enable': True,
        'listen': norm_v6,
        'port': p_xhttp,
        'protocol': 'vless',
        'settings': {'clients': [], 'decryption': 'none'},
        'streamSettings': {
            'network': 'xhttp',
            'security': 'reality',
            'realitySettings': _reality_settings(),
            'xhttpSettings': xhttp_settings,
        },
        'sniffing': {'enabled': False, 'destOverride': []},
        'shareAddrStrategy': 'custom',
        'shareAddr': norm_v6,
        'disableFlow': True,
        'subSortIndex': sub_sort_order.DEFAULT_TAG_ORDER[DEFAULT_XHTTP_V6_TAG],
        'expiryTime': 0,
        'up': 0,
        'down': 0,
        'total': 0,
    }
    xhttp_client = {
        'id': str(uuid.uuid4()),
        'email': xhttp_email,
        'flow': '',
        'enable': True,
        'expiryTime': 0,
        'totalGB': 0,
        'subId': xhttp_sub_id,
    }

    return [
        {'tag': DEFAULT_VISION_V6_TAG, 'inbound': vision_inbound, 'client': vision_client},
        {'tag': DEFAULT_XHTTP_V6_TAG, 'inbound': xhttp_inbound, 'client': xhttp_client},
    ]


def provision_ipv6_inbounds(
    api,
    *,
    address6: str,
    domain: str = '',
    vision_port: int = DEFAULT_VISION_V6_PORT,
    xhttp_port: int = DEFAULT_XHTTP_V6_PORT,
    xray_bin: Path | None = DEFAULT_XRAY_BIN,
    run_cmd_fn=None,
    vps_flag: str | None = None,
    sub_id: str | None = None,
    apply_firewall: bool = False,
    firewall_kwargs: dict | None = None,
    allow_documentation: bool = False,
) -> dict:
    """Idempotently create dedicated IPv6 starter inbounds and attach starter clients via Panel API."""
    norm_v6 = _validate_ipv6_listen(address6, allow_documentation=allow_documentation)
    existing_inbounds = list(api.call('inbounds/list') or [])
    existing_clients = list(api.call('clients/list') or [])

    by_tag = {str(r.get('tag') or ''): r for r in existing_inbounds if isinstance(r, dict)}
    client_entries = _parse_client_entries(existing_clients)
    existing_emails = {email for email, _, _ in client_entries if email}
    existing_sub_ids = {sid for _, sid, _ in client_entries if sid}
    by_sub_id = {sid: (email, ib_ids) for email, sid, ib_ids in client_entries if sid and email}
    by_email_lower = {email.casefold(): (email, sid, ib_ids) for email, sid, ib_ids in client_entries if email}

    target_existing_client = by_sub_id.get(sub_id.strip()) if isinstance(sub_id, str) and sub_id.strip() else None

    missing_tags = [tag for tag in IPV6_INBOUND_TAGS if tag not in by_tag]
    created_items: list[dict] = []
    preserved_items: list[dict] = []
    attached_items: list[dict] = []
    active_ports: list[int] = []
    tag_to_id: dict[str, int] = {}
    tag_has_clients: dict[str, bool] = {}

    for tag in IPV6_INBOUND_TAGS:
        if tag in by_tag:
            row = by_tag[tag]
            ib_id = int(row['id'])
            port = int(row.get('port') or 0)
            if port:
                active_ports.append(port)
            tag_to_id[tag] = ib_id
            tag_has_clients[tag] = _inbound_has_clients(row, ib_id, client_entries)
            preserved_items.append({
                'id': ib_id,
                'tag': tag,
                'port': port,
                'listen': row.get('listen'),
                'remark': row.get('remark'),
            })

    need_specs = bool(missing_tags) or (
        target_existing_client is None
        and any(not tag_has_clients.get(tag, False) for tag in tag_to_id)
    )
    specs_by_tag: dict[str, dict] = {}
    if need_specs:
        specs = build_ipv6_inbound_specs(
            address6=norm_v6,
            domain=domain,
            existing_inbounds=existing_inbounds,
            existing_emails=existing_emails,
            existing_sub_ids=existing_sub_ids,
            vision_port=vision_port,
            xhttp_port=xhttp_port,
            xray_bin=xray_bin,
            run_cmd_fn=run_cmd_fn,
            vps_flag=vps_flag,
            sub_id=None if target_existing_client else sub_id,
            allow_documentation=allow_documentation,
        )
        specs_by_tag = {spec['tag']: spec for spec in specs}

    created_by_tag: dict[str, dict] = {}
    for tag in missing_tags:
        spec = specs_by_tag[tag]
        payload = copy.deepcopy(spec['inbound'])
        created = api.call('inbounds/add', payload)
        inbound_id = int(created['id'])
        rank = sub_sort_order.DEFAULT_TAG_ORDER.get(tag)
        if rank is not None:
            api.call(sub_sort_order.SUB_SORT_ROUTE.format(id=inbound_id), {'subSortIndex': rank})
        active_ports.append(int(payload['port']))
        tag_to_id[tag] = inbound_id
        tag_has_clients[tag] = False
        item = {
            'id': inbound_id,
            'tag': tag,
            'port': int(payload['port']),
            'listen': payload['listen'],
            'remark': payload['remark'],
            'email': '',
            'subSortIndex': rank,
        }
        created_items.append(item)
        created_by_tag[tag] = item

    if target_existing_client is not None:
        target_email, attached_ids = target_existing_client
        missing_attach_ids = [
            tag_to_id[tag] for tag in IPV6_INBOUND_TAGS
            if tag in tag_to_id and tag_to_id[tag] not in attached_ids
        ]
        if missing_attach_ids:
            api.call(
                f'clients/{urllib.parse.quote(target_email, safe="")}/attach',
                {'inboundIds': missing_attach_ids},
            )
            for tag in IPV6_INBOUND_TAGS:
                ib_id = tag_to_id.get(tag)
                if ib_id in missing_attach_ids:
                    if tag in created_by_tag:
                        created_by_tag[tag]['email'] = target_email
                    attached_items.append({'inboundId': ib_id, 'tag': tag, 'email': target_email})
    else:
        default_emails = {
            DEFAULT_VISION_V6_TAG: DEFAULT_VISION_V6_EMAIL,
            DEFAULT_XHTTP_V6_TAG: DEFAULT_XHTTP_V6_EMAIL,
        }
        for tag in IPV6_INBOUND_TAGS:
            ib_id = tag_to_id.get(tag)
            if ib_id is None or tag_has_clients.get(tag, False):
                continue
            default_email = default_emails[tag]
            existing_match = by_email_lower.get(default_email.casefold())
            if existing_match is not None and tag not in created_by_tag:
                ex_email, _, ex_ib_ids = existing_match
                if ib_id not in ex_ib_ids:
                    api.call(
                        f'clients/{urllib.parse.quote(ex_email, safe="")}/attach',
                        {'inboundIds': [ib_id]},
                    )
                    ex_ib_ids.add(ib_id)
                    attached_items.append({'inboundId': ib_id, 'tag': tag, 'email': ex_email})
            else:
                client_payload = copy.deepcopy(specs_by_tag[tag]['client'])
                api.call('clients/add', {'client': client_payload, 'inboundIds': [ib_id]})
                c_email = client_payload['email']
                by_email_lower[c_email.casefold()] = (c_email, client_payload['subId'], {ib_id})
                if tag in created_by_tag:
                    created_by_tag[tag]['email'] = c_email
                else:
                    attached_items.append({'inboundId': ib_id, 'tag': tag, 'email': c_email})

    firewall_result = None
    if apply_firewall and active_ports:
        fw_args = dict(firewall_kwargs or {})
        fw_args.setdefault('ipv6_enabled', True)
        fw_args['ipv6_tcp_ports'] = sorted(set(active_ports))
        firewall_result = dualstack.ensure_firewall_and_forwarding(**fw_args)

    return {
        'status': 'created' if created_items else ('repaired' if attached_items else 'unchanged'),
        'address6': norm_v6,
        'created': created_items,
        'preserved': preserved_items,
        'attached': attached_items,
        'ports': sorted(set(active_ports)),
        'firewall': firewall_result,
    }


def provision_ipv6_inbounds_from_state(
    *,
    panel_state_file: Path = DEFAULT_PANEL_STATE_FILE,
    address6: str | None = None,
    domain: str = '',
    sub_domain: str = '',
    vision_port: int = DEFAULT_VISION_V6_PORT,
    xhttp_port: int = DEFAULT_XHTTP_V6_PORT,
    xray_bin: Path | None = DEFAULT_XRAY_BIN,
    apply_firewall: bool = True,
    write_state: bool = True,
    dualstack_state_file: Path = dualstack.DEFAULT_STATE_FILE,
    expose_legacy_ports: bool = False,
    udp_443_hysteria2: bool = True,
    hy2_port: int = 24443,
) -> dict:
    """Resolve global IPv6 (when omitted), connect to Panel API, and provision IPv6 inbounds."""
    state_path = Path(panel_state_file)
    panel_state = json.loads(state_path.read_text(encoding='utf-8'))
    eff_domain = domain or str(panel_state.get('domain') or panel_state.get('decoyDomain') or '').strip()

    resolved_v6 = address6
    decision = None
    if not resolved_v6:
        if eff_domain:
            decision = dualstack.resolve_ipv6_mode(
                'enable',
                eff_domain,
                sub_domain or None,
                None,
            )
            resolved_v6 = decision.public_ipv6
        else:
            hosts = dualstack.detect_host_ipv6()
            if not hosts:
                raise Ipv6InboundError('--ipv6 enable: no global IPv6 address on host')
            resolved_v6 = hosts[0]
            decision = dualstack.DualStackDecision(
                requested_mode='enable',
                enabled=True,
                public_ipv6=resolved_v6,
                reason='dual-stack active',
                status_line=f'IPv6 Mode: enabled ({resolved_v6})',
            )
    else:
        norm = _validate_ipv6_listen(resolved_v6)
        resolved_v6 = norm
        decision = dualstack.DualStackDecision(
            requested_mode='enable',
            enabled=True,
            public_ipv6=norm,
            reason='dual-stack active',
            status_line=f'IPv6 Mode: enabled ({norm})',
        )

    api = panel_api_mod.PanelAPI(panel_state)
    result = provision_ipv6_inbounds(
        api,
        address6=resolved_v6,
        domain=eff_domain,
        vision_port=vision_port,
        xhttp_port=xhttp_port,
        xray_bin=xray_bin,
        apply_firewall=apply_firewall,
        firewall_kwargs={
            'ipv6_enabled': True,
            'udp_443_hysteria2': udp_443_hysteria2,
            'hy2_port': hy2_port,
            'expose_legacy_ports': expose_legacy_ports,
        },
    )

    if write_state and decision is not None:
        dualstack.write_dualstack_state(
            decision,
            state_file=dualstack_state_file,
            domain=eff_domain or None,
            sub_domain=sub_domain or None,
            udp_443_hysteria2=udp_443_hysteria2,
            hy2_port=hy2_port,
            expose_legacy_ports=expose_legacy_ports,
            ipv6_tcp_ports=result['ports'],
        )
    return result
