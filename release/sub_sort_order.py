"""Default subscription order (SubSortIndex) for the managed inbounds."""
from __future__ import annotations

# 1 VLESS XHTTP TLS (:443), 2 VLESS XHTTP h2Flow, 3 REALITY Vision, 4 Hysteria2,
# 5 AmneziaWG 3.1, 6 VLESS XHTTP REALITY (fallback), 7 WireGuard, 8 OpenVPN (Error-Free),
# 9 REALITY Vision [IPv6], 10 VLESS XHTTP REALITY [IPv6],
# 11 OpenVPN [IPv6 UDP], 12 OpenVPN [IPv6 TCP],
# 13 TT-H2-STEALTH, 14 TT-QUIC-MOBILE, 15 TT-DECOY-SNI, 16 TT-MUX443-H2,
# 17 TRUSTTUNNEL-IPV6.
DEFAULT_TAG_ORDER = {
    'VLESS-TLS-XHTTP-H2': 1,
    'XHTTP-REALITY-ENC-H2FLOW': 2,
    'VLESS-REALITY-VISION': 3,
    'HYSTERIA2': 4,
    'AMNEZIAWG-3.1': 5,
    'VLESS-REALITY-XHTTP-H2': 6,
    'WIREGUARD': 7,
    'VLESS-REALITY-VISION-IPV6': 9,
    'VLESS-REALITY-XHTTP-H2-IPV6': 10,
    'OPENVPN-UDP-IPV6': 11,
    'OPENVPN-TCP-IPV6': 12,
    'TT-H2-STEALTH': 13,
    'TT-QUIC-MOBILE': 14,
    'TT-DECOY-SNI': 15,
    'TT-MUX443-H2': 16,
    'TRUSTTUNNEL-IPV6': 17,
    'CASCADE-VLESS-XHTTP-TLS': 18,
    'CASCADE-VLESS-REALITY-VISION': 19,
    'CASCADE-TRUSTTUNNEL': 20,
    'CASCADE-HYSTERIA2': 21,
    'CASCADE-AMNEZIAWG-3.1': 22,
}
OPENVPN_INDEX = 8
TRUSTTUNNEL_INDEX = 13
SUB_SORT_ROUTE = 'inbounds/{id}/subSortIndex'


def rank_for(inbound: dict) -> int | None:
    """Return the default index for a managed inbound or None when unmanaged."""
    tag = str(inbound.get('tag') or '')
    if tag in DEFAULT_TAG_ORDER:
        return DEFAULT_TAG_ORDER[tag]
    if tag.startswith('CASCADE-'):
        cur = int(inbound.get('subSortIndex') or 0)
        if cur >= 18:
            return cur
        if tag.endswith('-VLESS-XHTTP-TLS'):
            return 18
        if tag.endswith('-VLESS-REALITY-VISION'):
            return 19
        if tag.endswith('-TRUSTTUNNEL'):
            return 20
        if tag.endswith('-HYSTERIA2'):
            return 21
        if tag.endswith('-AMNEZIAWG-3.1'):
            return 22
        return 18
    if tag.startswith(('REVERSE-PORTAL-', 'REVERSE-PUB-')):
        return None
    if tag.startswith('REVERSE-'):
        cur = int(inbound.get('subSortIndex') or 0)
        if cur >= 58:
            return cur
        if tag.endswith('-VLESS-XHTTP-TLS'):
            return 58
        if tag.endswith('-VLESS-REALITY-VISION'):
            return 59
        if tag.endswith('-TRUSTTUNNEL'):
            return 60
        if tag.endswith('-HYSTERIA2'):
            return 61
        if tag.endswith('-AMNEZIAWG-3.1'):
            return 62
        return 58
    if str(inbound.get('protocol') or '').lower() == 'openvpn' or tag.startswith('ovpn-'):
        return OPENVPN_INDEX
    if str(inbound.get('protocol') or '').lower() == 'trusttunnel' or tag.startswith('tt-'):
        return TRUSTTUNNEL_INDEX
    return None


def _is_untouched(inbounds: list[dict]) -> bool:
    for item in inbounds:
        cur = int(item.get('subSortIndex') or 0)
        want = rank_for(item)
        if cur > 1 and cur != want:
            return False
    return True


def plan_order(inbounds: list[dict], *, force: bool = False) -> list[tuple[int, int]]:
    """Return [(inbound_id, new_index)] for managed inbounds that need a change.

    Without ``force`` an operator-customized order (any managed inbound with an
    index above the legacy default 1) is left untouched.
    """
    managed = [i for i in inbounds if rank_for(i) is not None]
    if not managed:
        return []
    if not force and not _is_untouched(managed):
        return []
    changes = []
    for item in sorted(managed, key=lambda i: int(i['id'])):
        want = rank_for(item)
        if int(item.get('subSortIndex') or 0) != want:
            changes.append((int(item['id']), want))
    return changes


def apply_default_order(api, *, force: bool = False, dry_run: bool = False) -> dict:
    """Apply the default order through the panel API (idempotent)."""
    rows = api.call('inbounds/list') or []
    changes = plan_order(list(rows), force=force)
    if not dry_run:
        for inbound_id, index in changes:
            api.call(SUB_SORT_ROUTE.format(id=inbound_id), {'subSortIndex': index})
    return {
        'status': 'dry_run' if dry_run else ('changed' if changes else 'unchanged'),
        'changes': [{'id': i, 'subSortIndex': n} for i, n in changes],
    }
