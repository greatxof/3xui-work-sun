#!/usr/bin/env python3
"""Unified CLI for 3xui-work-sun Xray core management, h2Flow inbound preset, and preflight."""
import argparse
import json
from pathlib import Path
import sys

try:
    import cascade_relay as cascade_mod
    import finalmask_presets as fm_mod
    import inbound_h2flow as h2flow_mod
    import panel_gate as gate_mod
    import panel_rollback as rollback_mod
    import path_safety
    import preview_ipv6_inbounds as ipv6_mod
    import preview_openvpn as ovpn_mod
    import preview_trusttunnel as tt_mod
    import reverse_tunnel as rev_mod
    import roscomvpn_sync as rosvpn_mod
    import router_export as router_mod
    import security_hardening as sec_mod
    import sub_aggregator as subagg_mod
    import warp_presets as warp_mod
    import xray_core_manager as core_mgr
    import xray_preflight as preflight
except ImportError:  # pragma: no cover
    from release import cascade_relay as cascade_mod
    from release import finalmask_presets as fm_mod
    from release import inbound_h2flow as h2flow_mod
    from release import panel_gate as gate_mod
    from release import panel_rollback as rollback_mod
    from release import path_safety
    from release import preview_ipv6_inbounds as ipv6_mod
    from release import preview_openvpn as ovpn_mod
    from release import preview_trusttunnel as tt_mod
    from release import reverse_tunnel as rev_mod
    from release import roscomvpn_sync as rosvpn_mod
    from release import router_export as router_mod
    from release import security_hardening as sec_mod
    from release import sub_aggregator as subagg_mod
    from release import warp_presets as warp_mod
    from release import xray_core_manager as core_mgr
    from release import xray_preflight as preflight


def _emit(payload, as_json: bool) -> None:
    if as_json:
        print(json.dumps(payload, indent=2, ensure_ascii=False))
        return
    if isinstance(payload, list):
        for item in payload:
            if isinstance(item, dict) and 'profile_id' in item:
                feats = ', '.join(k for k, v in (item.get('features') or {}).items() if v)
                print(f"{item['profile_id']:20s} {item['repo']:24s} [{feats}]")
            else:
                print(item)
        return
    if isinstance(payload, dict):
        for key, val in payload.items():
            if isinstance(val, (dict, list)):
                print(f'{key}: {json.dumps(val, ensure_ascii=False)}')
            else:
                print(f'{key}: {val}')
        return
    print(payload)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog='3xui-work-sun',
        description='3xui-work-sun Xray core, h2Flow inbound, and preflight CLI',
    )
    sub_root = parser.add_subparsers(dest='section', required=True)

    # --- cascade ---
    cas_p = sub_root.add_parser('cascade', help='Manage native Entry -> Exit cascade (dedicated CASCADE-* inbounds)')
    cas_sub = cas_p.add_subparsers(dest='action', required=True)

    p_cexp = cas_sub.add_parser('export-bundle', help='Export 0600 Exit pairing bundle (run on Exit VPS)')
    p_cexp.add_argument('--out', type=Path, default=Path('/root/exit-cascade-bundle.json'), help='Output bundle path (0600)')
    p_cexp.add_argument('--trunk-email', default='cascade-entry-trunk', help='Service client email on Exit inbounds')
    p_cexp.add_argument('--allow-on-entry', action='store_true', default=False, help='Explicitly allow exporting local direct inbounds while Entry exits are active')
    p_cexp.add_argument('--state-file', type=Path, default=cascade_mod.DEFAULT_CASCADE_STATE_FILE)
    p_cexp.add_argument('--panel-state-file', type=Path, default=cascade_mod.DEFAULT_PANEL_STATE_FILE)
    p_cexp.add_argument('--web-state-file', type=Path, default=cascade_mod.DEFAULT_WEB_STATE_FILE)
    p_cexp.add_argument('--dualstack-state-file', type=Path, default=cascade_mod.DEFAULT_DUALSTACK_STATE_FILE)
    p_cexp.add_argument('--json', action='store_true')

    p_cset = cas_sub.add_parser('set-exit', help='Add or update an Exit node on Entry VPS from pairing bundle')
    p_cset.add_argument('--bundle', type=str, required=True, help='Path to Exit cascade-bundle-v1 JSON file or "-" for stdin')
    p_cset.add_argument('--exit-id', default=None, help='Stable exit slug ([a-z0-9-]{2,16}); derived from exit domain if omitted')
    p_cset.add_argument('--label', default=None, help='Human-readable exit label for UI and inbound remarks')
    p_cset.add_argument('--ip-family', default='ipv4', choices=('ipv4', 'ipv6', 'auto'), help='Entry -> Exit IP family (default: ipv4)')
    p_cset.add_argument('--tt-preset', default='ru-direct', choices=('ru-direct', 'full', 'all-tunnel'), help='Legacy TrustTunnel preset alias')
    p_cset.add_argument('--routing-preset', default=None, choices=('full', 'ru-direct', 'all-tunnel'), help='Cascade routing preset (full or ru-direct Bypass RU)')
    p_cset.add_argument('--with-xhttp', dest='enable_xhttp', action='store_true', default=True, help='Create CASCADE-*-VLESS-XHTTP-TLS inbound (default)')
    p_cset.add_argument('--no-xhttp', dest='enable_xhttp', action='store_false', help='Skip CASCADE-*-VLESS-XHTTP-TLS inbound')
    p_cset.add_argument('--with-vision', dest='enable_vision', action='store_true', default=True, help='Create CASCADE-*-VLESS-REALITY-VISION inbound (default)')
    p_cset.add_argument('--no-vision', dest='enable_vision', action='store_false', help='Skip CASCADE-*-VLESS-REALITY-VISION inbound')
    p_cset.add_argument('--with-trusttunnel', dest='enable_trusttunnel', action='store_true', default=True, help='Create native CASCADE-*-TRUSTTUNNEL inbound (default)')
    p_cset.add_argument('--no-trusttunnel', dest='enable_trusttunnel', action='store_false', help='Skip CASCADE-*-TRUSTTUNNEL inbound')
    p_cset.add_argument('--with-hysteria2', dest='enable_hysteria2', action='store_true', default=False, help='Also create CASCADE-*-HYSTERIA2 inbound')
    p_cset.add_argument('--with-amneziawg', dest='enable_amneziawg', action='store_true', default=False, help='Also create CASCADE-*-AMNEZIAWG-3.1 inbound')
    p_cset.add_argument('--out-dir', type=Path, default=cascade_mod.DEFAULT_TT_OUT_DIR, help='Directory for exported artifacts')
    p_cset.add_argument('--state-file', type=Path, default=cascade_mod.DEFAULT_CASCADE_STATE_FILE)
    p_cset.add_argument('--db-path', type=Path, default=cascade_mod.DEFAULT_DB_FILE)
    p_cset.add_argument('--config-path', type=Path, default=cascade_mod.DEFAULT_XRAY_CONFIG_FILE)
    p_cset.add_argument('--bin-path', type=Path, default=cascade_mod.DEFAULT_XRAY_BIN)
    p_cset.add_argument('--web-state-file', type=Path, default=cascade_mod.DEFAULT_WEB_STATE_FILE)
    p_cset.add_argument('--dualstack-state-file', type=Path, default=cascade_mod.DEFAULT_DUALSTACK_STATE_FILE)
    p_cset.add_argument('--stream-conf', type=Path, default=cascade_mod.DEFAULT_STREAM_CONF)
    p_cset.add_argument('--http-conf', type=Path, default=cascade_mod.DEFAULT_HTTP_CONF)
    p_cset.add_argument('--service', default=cascade_mod.DEFAULT_PANEL_SERVICE)
    p_cset.add_argument('--no-restart', action='store_true')
    p_cset.add_argument('--allow-private-ips', action='store_true', help='Allow RFC 1918/5737 non-global Exit IPs (lab/staging only)')
    p_cset.add_argument('--dry-run', action='store_true')
    p_cset.add_argument('--json', action='store_true')

    p_cupd = cas_sub.add_parser('update-exit', help='Update settings/protocols of an existing Exit without re-uploading its bundle')
    p_cupd.add_argument('--exit-id', required=True, help='Target exit slug ([a-z0-9-]{2,16})')
    p_cupd.add_argument('--label', default=None)
    p_cupd.add_argument('--ip-family', default=None, choices=('ipv4', 'ipv6', 'auto'))
    p_cupd.add_argument('--routing-preset', default=None, choices=('full', 'ru-direct', 'all-tunnel'))
    p_cupd.add_argument('--with-xhttp', dest='enable_xhttp', action='store_true', default=None)
    p_cupd.add_argument('--no-xhttp', dest='enable_xhttp', action='store_false')
    p_cupd.add_argument('--with-vision', dest='enable_vision', action='store_true', default=None)
    p_cupd.add_argument('--no-vision', dest='enable_vision', action='store_false')
    p_cupd.add_argument('--with-trusttunnel', dest='enable_trusttunnel', action='store_true', default=None)
    p_cupd.add_argument('--no-trusttunnel', dest='enable_trusttunnel', action='store_false')
    p_cupd.add_argument('--with-hysteria2', dest='enable_hysteria2', action='store_true', default=None)
    p_cupd.add_argument('--no-hysteria2', dest='enable_hysteria2', action='store_false')
    p_cupd.add_argument('--with-amneziawg', dest='enable_amneziawg', action='store_true', default=None)
    p_cupd.add_argument('--no-amneziawg', dest='enable_amneziawg', action='store_false')
    p_cupd.add_argument('--state-file', type=Path, default=cascade_mod.DEFAULT_CASCADE_STATE_FILE)
    p_cupd.add_argument('--db-path', type=Path, default=cascade_mod.DEFAULT_DB_FILE)
    p_cupd.add_argument('--config-path', type=Path, default=cascade_mod.DEFAULT_XRAY_CONFIG_FILE)
    p_cupd.add_argument('--bin-path', type=Path, default=cascade_mod.DEFAULT_XRAY_BIN)
    p_cupd.add_argument('--web-state-file', type=Path, default=cascade_mod.DEFAULT_WEB_STATE_FILE)
    p_cupd.add_argument('--dualstack-state-file', type=Path, default=cascade_mod.DEFAULT_DUALSTACK_STATE_FILE)
    p_cupd.add_argument('--stream-conf', type=Path, default=cascade_mod.DEFAULT_STREAM_CONF)
    p_cupd.add_argument('--http-conf', type=Path, default=cascade_mod.DEFAULT_HTTP_CONF)
    p_cupd.add_argument('--service', default=cascade_mod.DEFAULT_PANEL_SERVICE)
    p_cupd.add_argument('--no-restart', action='store_true')
    p_cupd.add_argument('--allow-private-ips', action='store_true')
    p_cupd.add_argument('--json', action='store_true')

    p_cmode = cas_sub.add_parser('mode', help='Toggle Entry cascade mode between cascade (Exit) and direct (bypass)')
    p_cmode.add_argument('target_mode', choices=('cascade', 'direct'))
    p_cmode.add_argument('--exit-id', default=None, help='Target exit slug or "all"')
    p_cmode.add_argument('--state-file', type=Path, default=cascade_mod.DEFAULT_CASCADE_STATE_FILE)
    p_cmode.add_argument('--db-path', type=Path, default=cascade_mod.DEFAULT_DB_FILE)
    p_cmode.add_argument('--config-path', type=Path, default=cascade_mod.DEFAULT_XRAY_CONFIG_FILE)
    p_cmode.add_argument('--bin-path', type=Path, default=cascade_mod.DEFAULT_XRAY_BIN)
    p_cmode.add_argument('--service', default=cascade_mod.DEFAULT_PANEL_SERVICE)
    p_cmode.add_argument('--no-restart', action='store_true')
    p_cmode.add_argument('--json', action='store_true')

    p_cstatus = cas_sub.add_parser('status', help='Show redacted Entry -> Exit cascade status (never prints secrets)')
    p_cstatus.add_argument('--state-file', type=Path, default=cascade_mod.DEFAULT_CASCADE_STATE_FILE)
    p_cstatus.add_argument('--web-state-file', type=Path, default=cascade_mod.DEFAULT_WEB_STATE_FILE)
    p_cstatus.add_argument('--stream-conf', type=Path, default=cascade_mod.DEFAULT_STREAM_CONF)
    p_cstatus.add_argument('--http-conf', type=Path, default=cascade_mod.DEFAULT_HTTP_CONF)
    p_cstatus.add_argument('--db-path', type=Path, default=cascade_mod.DEFAULT_DB_FILE)
    p_cstatus.add_argument('--json', action='store_true')

    p_cexptt = cas_sub.add_parser('export-trusttunnel', help='Re-export rewritten TrustTunnel .toml profiles')
    p_cexptt.add_argument('--out-dir', type=Path, default=cascade_mod.DEFAULT_TT_OUT_DIR)
    p_cexptt.add_argument('--tt-preset', choices=('ru-direct', 'full', 'all-tunnel'), default=None)
    p_cexptt.add_argument('--state-file', type=Path, default=cascade_mod.DEFAULT_CASCADE_STATE_FILE)
    p_cexptt.add_argument('--web-state-file', type=Path, default=cascade_mod.DEFAULT_WEB_STATE_FILE)
    p_cexptt.add_argument('--dualstack-state-file', type=Path, default=cascade_mod.DEFAULT_DUALSTACK_STATE_FILE)
    p_cexptt.add_argument('--db-path', type=Path, default=cascade_mod.DEFAULT_DB_FILE)
    p_cexptt.add_argument('--json', action='store_true')

    p_cresync = cas_sub.add_parser('resync', aliases=['rollback'], help='Re-sync Nginx stream/http SHA-256 and cascade routing state')
    p_cresync.add_argument('--state-file', type=Path, default=cascade_mod.DEFAULT_CASCADE_STATE_FILE)
    p_cresync.add_argument('--db-path', type=Path, default=cascade_mod.DEFAULT_DB_FILE)
    p_cresync.add_argument('--config-path', type=Path, default=cascade_mod.DEFAULT_XRAY_CONFIG_FILE)
    p_cresync.add_argument('--bin-path', type=Path, default=cascade_mod.DEFAULT_XRAY_BIN)
    p_cresync.add_argument('--web-state-file', type=Path, default=cascade_mod.DEFAULT_WEB_STATE_FILE)
    p_cresync.add_argument('--dualstack-state-file', type=Path, default=cascade_mod.DEFAULT_DUALSTACK_STATE_FILE)
    p_cresync.add_argument('--stream-conf', type=Path, default=cascade_mod.DEFAULT_STREAM_CONF)
    p_cresync.add_argument('--http-conf', type=Path, default=cascade_mod.DEFAULT_HTTP_CONF)
    p_cresync.add_argument('--service', default=cascade_mod.DEFAULT_PANEL_SERVICE)
    p_cresync.add_argument('--no-restart', action='store_true')
    p_cresync.add_argument('--json', action='store_true')

    p_cdis = cas_sub.add_parser('disable', help='Disable one exitId or all cascades')
    p_cdis.add_argument('--exit-id', default=None, help='Target exit slug or "all"')
    p_cdis.add_argument('--purge-state', action='store_true', help='Also delete cascade inbounds and state')
    p_cdis.add_argument('--state-file', type=Path, default=cascade_mod.DEFAULT_CASCADE_STATE_FILE)
    p_cdis.add_argument('--db-path', type=Path, default=cascade_mod.DEFAULT_DB_FILE)
    p_cdis.add_argument('--config-path', type=Path, default=cascade_mod.DEFAULT_XRAY_CONFIG_FILE)
    p_cdis.add_argument('--bin-path', type=Path, default=cascade_mod.DEFAULT_XRAY_BIN)
    p_cdis.add_argument('--web-state-file', type=Path, default=cascade_mod.DEFAULT_WEB_STATE_FILE)
    p_cdis.add_argument('--dualstack-state-file', type=Path, default=cascade_mod.DEFAULT_DUALSTACK_STATE_FILE)
    p_cdis.add_argument('--stream-conf', type=Path, default=cascade_mod.DEFAULT_STREAM_CONF)
    p_cdis.add_argument('--http-conf', type=Path, default=cascade_mod.DEFAULT_HTTP_CONF)
    p_cdis.add_argument('--service', default=cascade_mod.DEFAULT_PANEL_SERVICE)
    p_cdis.add_argument('--no-restart', action='store_true')
    p_cdis.add_argument('--json', action='store_true')

    p_cdel = cas_sub.add_parser('delete', help='Completely remove one exitId or all cascades, CASCADE-* inbounds, state, and Nginx routes')
    p_cdel.add_argument('--exit-id', default=None, help='Target exit slug or "all"')
    p_cdel.add_argument('--state-file', type=Path, default=cascade_mod.DEFAULT_CASCADE_STATE_FILE)
    p_cdel.add_argument('--db-path', type=Path, default=cascade_mod.DEFAULT_DB_FILE)
    p_cdel.add_argument('--config-path', type=Path, default=cascade_mod.DEFAULT_XRAY_CONFIG_FILE)
    p_cdel.add_argument('--bin-path', type=Path, default=cascade_mod.DEFAULT_XRAY_BIN)
    p_cdel.add_argument('--web-state-file', type=Path, default=cascade_mod.DEFAULT_WEB_STATE_FILE)
    p_cdel.add_argument('--dualstack-state-file', type=Path, default=cascade_mod.DEFAULT_DUALSTACK_STATE_FILE)
    p_cdel.add_argument('--stream-conf', type=Path, default=cascade_mod.DEFAULT_STREAM_CONF)
    p_cdel.add_argument('--http-conf', type=Path, default=cascade_mod.DEFAULT_HTTP_CONF)
    p_cdel.add_argument('--service', default=cascade_mod.DEFAULT_PANEL_SERVICE)
    p_cdel.add_argument('--no-restart', action='store_true')
    p_cdel.add_argument('--json', action='store_true')

    # --- core ---
    core_p = sub_root.add_parser('core', help='Manage Xray core profiles (upstream vs Jolymmiles h2Flow)')
    core_sub = core_p.add_subparsers(dest='action', required=True)

    def add_core_paths(p):
        p.add_argument('--bin-path', type=Path, help='Override target xray binary path')
        p.add_argument('--config-path', type=Path, help='Override Xray config.json path')
        p.add_argument('--service', help='Override systemd service name')
        p.add_argument('--state-file', type=Path, default=core_mgr.DEFAULT_STATE_FILE)
        p.add_argument('--json', action='store_true', help='Output JSON')

    p_clist = core_sub.add_parser('list', help='List registered Xray core profiles')
    p_clist.add_argument('--json', action='store_true', help='Output JSON')

    p_cstatus = core_sub.add_parser('status', help='Show active Xray core binary, version, and features')
    add_core_paths(p_cstatus)

    p_cverify = core_sub.add_parser('verify', help='Verify an Xray binary (version + minimal/h2Flow/live test)')
    add_core_paths(p_cverify)
    p_cverify.add_argument('--expect-h2flow', action='store_true', help='Fail if h2Flow probe fails')

    p_cswitch = core_sub.add_parser('switch', help='Download, verify, backup, and switch active Xray core')
    p_cswitch.add_argument('profile_id', help='Profile ID (e.g. upstream, jolymmiles-h2flow)')
    p_cswitch.add_argument('--tag', default='latest', help='Release tag (default: latest)')
    p_cswitch.add_argument('--backup-root', type=Path, default=core_mgr.DEFAULT_BACKUP_ROOT)
    p_cswitch.add_argument('--no-restart', action='store_true', help='Do not restart systemd service')
    p_cswitch.add_argument('--dry-run', action='store_true', help='Download and test without replacing live binary')
    add_core_paths(p_cswitch)

    p_croll = core_sub.add_parser('rollback', help='Roll back to previous backed-up Xray binary')
    p_croll.add_argument('--backup-root', type=Path, default=core_mgr.DEFAULT_BACKUP_ROOT)
    p_croll.add_argument('--no-restart', action='store_true', help='Do not restart systemd service')
    add_core_paths(p_croll)

    p_ccheck = core_sub.add_parser('check-update', help='Check if the active Xray fork has a newer release')
    p_ccheck.add_argument('--profile', help='Optional core profile ID override')
    add_core_paths(p_ccheck)

    p_cupdate = core_sub.add_parser('update', help='Safely update active Xray fork binary with backup and rollback')
    p_cupdate.add_argument('--profile', help='Optional core profile ID override')
    p_cupdate.add_argument('--tag', '--version', dest='tag', default='latest', help='Release tag (default: latest)')
    p_cupdate.add_argument('--backup-root', type=Path, default=core_mgr.DEFAULT_BACKUP_ROOT)
    p_cupdate.add_argument('--no-restart', action='store_true', help='Do not restart systemd service')
    p_cupdate.add_argument('--dry-run', action='store_true', help='Download and test without replacing live binary')
    p_cupdate.add_argument('--force', action='store_true', help='Reinstall even if already on latest tag')
    add_core_paths(p_cupdate)

    # --- inbound ---
    ib_p = sub_root.add_parser('inbound', help='Create and export xhttp-reality-encryption-xtls-h2Flow inbounds')
    ib_sub = ib_p.add_subparsers(dest='action', required=True)

    p_create = ib_sub.add_parser(
        'create-h2flow',
        help='Generate (and optionally apply to Panel API) xhttp-reality-encryption-xtls-h2Flow inbound',
    )
    p_create.add_argument('--port', type=int, required=True, help='TCP port for inbound')
    p_create.add_argument('--server-host', required=True, help='Public domain or IP for client export')
    p_create.add_argument('--listen', default='0.0.0.0', help='Bind IP address (default: 0.0.0.0)')
    p_create.add_argument('--tag', default=h2flow_mod.DEFAULT_TAG)
    p_create.add_argument('--remark', default=None, help='Optional custom remark (auto-detected VPS flag + emoji if omitted)')
    p_create.add_argument('--email', default='starter-vless-xhttp-h2flow')
    p_create.add_argument('--path', default=h2flow_mod.DEFAULT_XHTTP_PATH)
    p_create.add_argument('--mode', default=h2flow_mod.DEFAULT_XHTTP_MODE, choices=('auto', 'packet-up', 'stream-up', 'stream-one'))
    p_create.add_argument('--xhttp-host', default='')
    p_create.add_argument('--target', default=h2flow_mod.DEFAULT_PRIMARY_TARGET, help='Primary external REALITY target host:port')
    p_create.add_argument('--fallback-target', action='append', dest='fallback_targets', help='Spare REALITY target host:port')
    p_create.add_argument('--sni', dest='server_name', help='Override REALITY serverName (SNI)')
    p_create.add_argument('--reality-mode', default='auto', choices=('auto', 'self-steal', 'external'), help='REALITY camouflage mode (default: auto)')
    p_create.add_argument('--self-steal-dest', help='Override local Self-Steal target (loopback host:port or Unix socket)')
    p_create.add_argument('--self-steal-sni', help='Override local Self-Steal TLS certificate domain (SNI)')
    p_create.add_argument('--self-steal-xver', type=int, help='Override Self-Steal PROXY protocol version (0, 1, or 2)')
    p_create.add_argument('--external-target', help='Explicit external REALITY target host:port')
    p_create.add_argument('--external-sni', help='Explicit external REALITY serverName (SNI)')
    p_create.add_argument('--fp', dest='fingerprint', default='chrome', help='uTLS fingerprint (default: chrome)')
    p_create.add_argument('--no-probe', action='store_true', help='Skip live TLS 1.3 probe of REALITY target')
    p_create.add_argument('--bin-path', type=Path, help='Override Xray binary path')
    p_create.add_argument('--config-path', type=Path, help='Override Xray config.json path')
    p_create.add_argument('--db-path', type=Path, default=h2flow_mod.DEFAULT_DB_FILE, help='Panel SQLite path for Self-Steal auto-discovery')
    p_create.add_argument('--state-file', type=Path, default=core_mgr.DEFAULT_STATE_FILE)
    p_create.add_argument('--fallback-upstream', action='store_true', help='Strip h2Flow/muxKeepAlive if core is upstream')
    p_create.add_argument('--auto-switch-core', action='store_true', help='Auto-switch core to jolymmiles-h2flow if needed')
    p_create.add_argument('--apply-panel', action='store_true', help='Add inbound via 3x-ui Panel API and verify config.json')
    p_create.add_argument('--panel-state-file', type=Path, default=h2flow_mod.DEFAULT_PANEL_STATE_FILE)
    p_create.add_argument('--out-file', type=Path, help='Optional file path to write JSON output (0600)')
    p_create.add_argument('--json', action='store_true', help='Output JSON')

    p_probe = ib_sub.add_parser('probe-reality', help='Resolve and probe Self-Steal or external REALITY targets (TLS 1.3 + ALPN)')
    p_probe.add_argument('--target', default=h2flow_mod.DEFAULT_PRIMARY_TARGET)
    p_probe.add_argument('--fallback-target', action='append', dest='fallback_targets')
    p_probe.add_argument('--sni', dest='server_name')
    p_probe.add_argument('--reality-mode', default='auto', choices=('auto', 'self-steal', 'external'))
    p_probe.add_argument('--self-steal-dest')
    p_probe.add_argument('--self-steal-sni')
    p_probe.add_argument('--self-steal-xver', type=int)
    p_probe.add_argument('--external-target')
    p_probe.add_argument('--external-sni')
    p_probe.add_argument('--panel-state-file', type=Path, default=h2flow_mod.DEFAULT_PANEL_STATE_FILE)
    p_probe.add_argument('--db-path', type=Path, default=h2flow_mod.DEFAULT_DB_FILE)
    p_probe.add_argument('--config-path', type=Path, default=h2flow_mod.DEFAULT_XRAY_CONFIG_FILE)
    p_probe.add_argument('--timeout', type=float, default=5.0)
    p_probe.add_argument('--json', action='store_true')

    p_vfy = ib_sub.add_parser(
        'verify-h2flow',
        help='Check (and optionally repair) h2Flow/muxKeepAlive/flow="" drift across Panel DB and config.json',
    )
    p_vfy.add_argument('--tag', default=h2flow_mod.DEFAULT_TAG)
    p_vfy.add_argument('--inbound-id', type=int)
    p_vfy.add_argument('--repair', action='store_true', help='Repair detected drift via Panel API and safer_apply_xray_config')
    p_vfy.add_argument('--panel-state-file', type=Path, default=h2flow_mod.DEFAULT_PANEL_STATE_FILE)
    p_vfy.add_argument('--db-path', type=Path, default=Path('/var/lib/3xui-work-sun/x-ui.db'))
    p_vfy.add_argument('--config-path', type=Path, default=Path('/opt/3xui-work-sun/panel/bin/config.json'))
    p_vfy.add_argument('--bin-path', type=Path, default=Path('/opt/3xui-work-sun/panel/bin/xray-linux-amd64'))
    p_vfy.add_argument('--service', default='3xui-work-sun.service')
    p_vfy.add_argument('--no-restart', action='store_true')
    p_vfy.add_argument('--json', action='store_true')

    p_ovpn = ib_sub.add_parser(
        'create-openvpn',
        help='Idempotently provision starter OpenVPN (Error-Free) inbound and export .ovpn',
    )
    p_ovpn.add_argument('--port', type=int, default=ovpn_mod.OPENVPN_DEFAULT_PORT, help='Preferred UDP port (default: 41194)')
    p_ovpn.add_argument('--explicit-port', action='store_true', help='Fail instead of auto-selecting if port is busy')
    p_ovpn.add_argument('--server-host', help='Override public domain/IP for .ovpn remote host')
    p_ovpn.add_argument('--subnet', default=ovpn_mod.OPENVPN_DEFAULT_SUBNET, help='OpenVPN IPv4 tunnel CIDR')
    p_ovpn.add_argument('--email', default=ovpn_mod.OPENVPN_DEFAULT_CLIENT_EMAIL, help='Starter OpenVPN client email')
    p_ovpn.add_argument('--out-ovpn', type=Path, help='Optional output file path for client .ovpn profile (0600)')
    p_ovpn.add_argument('--panel-state-file', type=Path, default=ovpn_mod.DEFAULT_PANEL_STATE_FILE)
    p_ovpn.add_argument('--no-verify-systemd', action='store_true', help='Skip waiting for x-ui-openvpn@<id>.service active state')
    p_ovpn.add_argument('--json', action='store_true')

    p_tt = ib_sub.add_parser(
        'create-trusttunnel',
        help='Idempotently provision starter TrustTunnel inbound and export .toml / tt://?',
    )
    p_tt.add_argument('--port', type=int, default=tt_mod.TRUSTTUNNEL_DEFAULT_PORT, help='Preferred TCP+UDP port (default: 28443)')
    p_tt.add_argument('--explicit-port', action='store_true', help='Fail instead of auto-selecting if port is busy')
    p_tt.add_argument('--server-host', help='Override public domain/IP for TrustTunnel hostname/address')
    p_tt.add_argument('--upstream-protocol', default=tt_mod.TRUSTTUNNEL_DEFAULT_UPSTREAM, choices=('http2', 'http3'))
    p_tt.add_argument('--tls-profile', default=tt_mod.TRUSTTUNNEL_DEFAULT_TLS_PROFILE, choices=sorted(tt_mod.TRUSTTUNNEL_VALID_TLS_PROFILES))
    p_tt.add_argument('--anti-dpi', action='store_true', help='Enable Anti-DPI in client config')
    p_tt.add_argument('--email', default=tt_mod.TRUSTTUNNEL_DEFAULT_CLIENT_EMAIL, help='Starter TrustTunnel client email')
    p_tt.add_argument('--out-toml', type=Path, help='Optional output file path for client .toml profile (0600)')
    p_tt.add_argument('--panel-state-file', type=Path, default=tt_mod.DEFAULT_PANEL_STATE_FILE)
    p_tt.add_argument('--no-verify-systemd', action='store_true', help='Skip waiting for x-ui-trusttunnel@<id>.service active state')
    p_tt.add_argument('--json', action='store_true')

    p_tt_suite = ib_sub.add_parser(
        'create-trusttunnel-suite',
        help='Idempotently provision 4 specialized TSPU-bypass TrustTunnel inbounds (H2-STEALTH, QUIC-MOBILE, DECOY-SNI, MUX443-H2)',
    )
    p_tt_suite.add_argument('--port', type=int, default=tt_mod.TRUSTTUNNEL_DEFAULT_PORT, help='Preferred TCP port for TT-H2-STEALTH (default: 28443)')
    p_tt_suite.add_argument('--quic-port', type=int, default=tt_mod.TRUSTTUNNEL_QUIC_DEFAULT_PORT, help='Preferred UDP/TCP port for TT-QUIC-MOBILE (default: 28445)')
    p_tt_suite.add_argument('--decoy-port', type=int, default=tt_mod.TRUSTTUNNEL_DECOY_DEFAULT_PORT, help='Preferred TCP port for TT-DECOY-SNI (default: 28446)')
    p_tt_suite.add_argument('--mux443-port', type=int, default=tt_mod.TRUSTTUNNEL_MUX443_PORT, help='Loopback TCP port for TT-MUX443-H2 behind Nginx :443 (default: 19445)')
    p_tt_suite.add_argument('--server-host', help='Override public domain/IP for TrustTunnel hostname/address')
    p_tt_suite.add_argument('--decoy-sni', help='Custom SNI for TT-DECOY-SNI (default: cdn.<domain>)')
    p_tt_suite.add_argument('--mux443-sni', help='Custom SNI routed on TCP :443 via Nginx ssl_preread to TT-MUX443-H2 (default: tt.<domain>)')
    p_tt_suite.add_argument('--sub-id', help='Optional shared subId across all 4 TrustTunnel suite profiles')
    p_tt_suite.add_argument('--out-toml', type=Path, help='Optional output file path for primary client .toml profile (0600)')
    p_tt_suite.add_argument('--panel-state-file', type=Path, default=tt_mod.DEFAULT_PANEL_STATE_FILE)
    p_tt_suite.add_argument('--nginx-stream-conf', type=Path, default=tt_mod.DEFAULT_NGINX_STREAM_CONF)
    p_tt_suite.add_argument('--no-nginx-mux', action='store_true', help='Skip updating Nginx stream ssl_preread map for TT-MUX443-H2')
    p_tt_suite.add_argument('--no-verify-systemd', action='store_true', help='Skip waiting for x-ui-trusttunnel@<id>.service active state')
    p_tt_suite.add_argument('--json', action='store_true')

    p_v6 = ib_sub.add_parser(
        'create-ipv6',
        help='Idempotently provision dedicated IPv6 VLESS-REALITY & OpenVPN (UDP/TCP) inbounds and firewall rules',
    )
    p_v6.add_argument('--public-bind-ipv6', dest='public_bind_ipv6', help='Explicit global IPv6 bind address (auto-detected if omitted)')
    p_v6.add_argument('--domain', default='', help='Primary domain for REALITY SNI / AAAA verification')
    p_v6.add_argument('--sub-domain', dest='sub_domain', default='', help='Subscription domain for AAAA verification')
    p_v6.add_argument('--vision-port', type=int, default=ipv6_mod.DEFAULT_VISION_V6_PORT, help='TCP port for VLESS-REALITY-VISION-IPV6 (default: 20443)')
    p_v6.add_argument('--xhttp-port', type=int, default=ipv6_mod.DEFAULT_XHTTP_V6_PORT, help='TCP port for VLESS-REALITY-XHTTP-H2-IPV6 (default: 20444)')
    p_v6.add_argument('--ovpn-udp-port', type=int, default=ipv6_mod.DEFAULT_OVPN_UDP_V6_PORT, help='UDP port for OPENVPN-UDP-IPV6 (default: 21194)')
    p_v6.add_argument('--ovpn-tcp-port', type=int, default=ipv6_mod.DEFAULT_OVPN_TCP_V6_PORT, help='TCP port for OPENVPN-TCP-IPV6 (default: 21195)')
    p_v6.add_argument('--trusttunnel-port', type=int, default=ipv6_mod.DEFAULT_TRUSTTUNNEL_V6_PORT, help='TCP+UDP port for TRUSTTUNNEL-IPV6 (default: 28444)')
    p_v6.add_argument('--panel-state-file', type=Path, default=ipv6_mod.DEFAULT_PANEL_STATE_FILE)
    p_v6.add_argument('--bin-path', type=Path, default=ipv6_mod.DEFAULT_XRAY_BIN)
    p_v6.add_argument('--no-firewall', action='store_true', help='Skip nftables/ufw/ip6tables firewall update')
    p_v6.add_argument('--expose-legacy-ports', action='store_true', help='Keep legacy REALITY ports exposed in firewall')
    p_v6.add_argument('--no-udp-443-hysteria2', action='store_true', help='Disable UDP 443 -> Hysteria2 redirect in firewall')
    p_v6.add_argument('--json', action='store_true')

    # --- preflight ---
    pf_p = sub_root.add_parser('preflight', help='Xray v26.11.9+ preflight checks and safer config apply')
    pf_sub = pf_p.add_subparsers(dest='action', required=True)

    p_chk = pf_sub.add_parser('check-config', help='Run Xray v26.11.9+ preflight validation on a config JSON')
    p_chk.add_argument('--config', type=Path, required=True)
    p_chk.add_argument('--bin-path', type=Path, help='Optional Xray binary to check core capabilities')
    p_chk.add_argument('--state-file', type=Path, default=core_mgr.DEFAULT_STATE_FILE)
    p_chk.add_argument('--auto-fix-freedom', action='store_true', help='Normalize deprecated freedom blockDelay in preview')
    p_chk.add_argument('--json', action='store_true')

    p_apply = pf_sub.add_parser('apply-config', help='Safely apply a candidate Xray config with port check, -test, and rollback')
    p_apply.add_argument('--candidate', type=Path, required=True)
    p_apply.add_argument('--config', type=Path, required=True)
    p_apply.add_argument('--bin-path', type=Path, required=True)
    p_apply.add_argument('--service', help='Systemd unit to restart after atomic replace')
    p_apply.add_argument('--backup-dir', type=Path)
    p_apply.add_argument('--no-restart', action='store_true')
    p_apply.add_argument('--json', action='store_true')

    # --- rollback ---
    rb_p = sub_root.add_parser('rollback', help='List backups and safely roll back panel binary and SQLite DB')
    rb_p.add_argument('--list', action='store_true', help='List discovered backups and exit')
    rb_p.add_argument('--to', dest='backup_id', help='Target backup ID to restore')
    rb_p.add_argument('--dry-run', action='store_true', help='Validate backup and print rollback plan without mutating')
    rb_p.add_argument('--yes', action='store_true', help='Skip interactive confirmation prompt')
    rb_p.add_argument('--backup-root', type=Path, default=rollback_mod.DEFAULT_BACKUP_ROOT)
    rb_p.add_argument('--data-dir', type=Path, default=rollback_mod.DEFAULT_DATA_DIR)
    rb_p.add_argument('--state-dir', type=Path, default=rollback_mod.DEFAULT_STATE_DIR)
    rb_p.add_argument('--opt-panel', type=Path, default=rollback_mod.DEFAULT_OPT_PANEL)
    rb_p.add_argument('--opt-work-sun', type=Path, default=rollback_mod.DEFAULT_OPT_WORK_SUN)
    rb_p.add_argument('--service', help='Override panel systemd service unit')
    rb_p.add_argument('--config-path', type=Path, help='Override Xray config.json path')
    rb_p.add_argument('--bin-path', type=Path, help='Override Xray binary path for post-rollback test')
    rb_p.add_argument('--json', action='store_true', help='Output JSON')

    # --- routing ---
    rt_p = sub_root.add_parser('routing', help='Manage warp-masque presets and roscomvpn-routing rules')
    rt_sub = rt_p.add_subparsers(dest='action', required=True)

    wp_p = rt_sub.add_parser('warp-preset', help='Manage warp-masque routing presets')
    wp_sub = wp_p.add_subparsers(dest='wp_action', required=True)

    wp_list = wp_sub.add_parser('list', help='List available warp-masque presets')
    wp_list.add_argument('--json', action='store_true')

    wp_status = wp_sub.add_parser('status', help='Show active warp-masque preset status')
    wp_status.add_argument('--db-path', type=Path, default=warp_mod.DEFAULT_DB_FILE)
    wp_status.add_argument('--config-path', type=Path, default=warp_mod.DEFAULT_XRAY_CONFIG_FILE)
    wp_status.add_argument('--json', action='store_true')

    for wp_act in ('apply', 'remove'):
        wp_mut = wp_sub.add_parser(wp_act, help=f'{wp_act.capitalize()} warp-masque preset(s)')
        wp_mut.add_argument('preset', choices=('ai', 'streaming', 'antibot', 'google', 'youtube-antibot', 'all'))
        wp_mut.add_argument('--db-path', type=Path, default=warp_mod.DEFAULT_DB_FILE)
        wp_mut.add_argument('--config-path', type=Path, default=warp_mod.DEFAULT_XRAY_CONFIG_FILE)
        wp_mut.add_argument('--bin-path', type=Path, default=warp_mod.DEFAULT_XRAY_BIN)
        wp_mut.add_argument(
            '--service',
            default=warp_mod.DEFAULT_PANEL_SERVICE,
            choices=('3xui-work-sun.service', '3xui-work-sun', '3xui-pro-fork.service', '3xui-pro-fork', 'x-ui.service', 'x-ui'),
        )
        wp_mut.add_argument('--no-restart', action='store_true')
        wp_mut.add_argument('--dry-run', action='store_true')
        wp_mut.add_argument('--json', action='store_true')

    wp_clear = wp_sub.add_parser('clear', help='Remove all managed warp-masque presets')
    wp_clear.add_argument('--db-path', type=Path, default=warp_mod.DEFAULT_DB_FILE)
    wp_clear.add_argument('--config-path', type=Path, default=warp_mod.DEFAULT_XRAY_CONFIG_FILE)
    wp_clear.add_argument('--bin-path', type=Path, default=warp_mod.DEFAULT_XRAY_BIN)
    wp_clear.add_argument(
        '--service',
        default=warp_mod.DEFAULT_PANEL_SERVICE,
        choices=('3xui-work-sun.service', '3xui-work-sun', '3xui-pro-fork.service', '3xui-pro-fork', 'x-ui.service', 'x-ui'),
    )
    wp_clear.add_argument('--no-restart', action='store_true')
    wp_clear.add_argument('--dry-run', action='store_true')
    wp_clear.add_argument('--json', action='store_true')

    rv_p = rt_sub.add_parser('roscomvpn', help='Manage hydraponique/roscomvpn-routing local cache')
    rv_sub = rv_p.add_subparsers(dest='rv_action', required=True)

    rv_status = rv_sub.add_parser('status', help='Show roscomvpn-routing cache and sync status')
    rv_status.add_argument('--cache-dir', type=Path, default=rosvpn_mod.DEFAULT_CACHE_DIR)
    rv_status.add_argument('--db-path', type=Path, default=rosvpn_mod.DEFAULT_DB_FILE)
    rv_status.add_argument('--json', action='store_true')

    rv_sync = rv_sub.add_parser('sync', help='Synchronize and verify roscomvpn-routing rulesets')
    rv_sync.add_argument('--cache-dir', type=Path, default=rosvpn_mod.DEFAULT_CACHE_DIR)
    rv_sync.add_argument('--db-path', type=Path, default=rosvpn_mod.DEFAULT_DB_FILE)
    rv_sync.add_argument('--dry-run', action='store_true')
    rv_sync.add_argument('--json', action='store_true')

    # --- router ---
    rtr_p = sub_root.add_parser('router', help='Export router profiles (MikroTik RouterOS 7)')
    rtr_sub = rtr_p.add_subparsers(dest='action', required=True)

    rtr_exp = rtr_sub.add_parser('export', help='Export WireGuard .rsc profile for MikroTik RouterOS 7')
    rtr_exp.add_argument('--inbound', type=int, required=True, help='WireGuard inbound ID')
    rtr_exp.add_argument('--client', help='Client email or 0-based index (default: first client)')
    rtr_exp.add_argument('--target', default='mikrotik', choices=('mikrotik',), help='Target router OS')
    rtr_exp.add_argument('--mode', default='full', choices=('full',), help='Routing mode (full tunnel)')
    rtr_exp.add_argument('--endpoint', help='Override public server endpoint host')
    rtr_exp.add_argument('--db-path', type=Path, default=router_mod.DEFAULT_DB_FILE)
    rtr_exp.add_argument('--out', type=Path, help='Optional output file path (.rsc)')
    rtr_exp.add_argument('--json', action='store_true')

    # --- reverse ---
    rev_p = sub_root.add_parser('reverse', help='Manage native Reverse Tunnels (Reverse Exit & Reverse Publish behind NAT)')
    rev_sub = rev_p.add_subparsers(dest='action', required=True)

    def _add_rev_runtime_paths(p):
        p.add_argument('--state-file', type=Path, default=rev_mod.DEFAULT_STATE_FILE)
        p.add_argument('--etc-dir', type=Path, default=rev_mod.DEFAULT_ETC_DIR)
        p.add_argument('--db-path', type=Path, default=rev_mod.DEFAULT_DB_FILE)
        p.add_argument('--config-path', type=Path, default=rev_mod.DEFAULT_XRAY_CONFIG_FILE)
        p.add_argument('--bin-path', type=Path, default=rev_mod.DEFAULT_XRAY_BIN)
        p.add_argument('--web-state-file', type=Path, default=rev_mod.DEFAULT_WEB_STATE_FILE)
        p.add_argument('--panel-gate-file', type=Path, default=rev_mod.DEFAULT_PANEL_GATE_FILE)
        p.add_argument('--dualstack-state-file', type=Path, default=rev_mod.DEFAULT_DUALSTACK_STATE_FILE)
        p.add_argument('--cascade-state-file', type=Path, default=rev_mod.DEFAULT_CASCADE_STATE_FILE)
        p.add_argument('--stream-conf', type=Path, default=rev_mod.DEFAULT_STREAM_CONF)
        p.add_argument('--http-conf', type=Path, default=rev_mod.DEFAULT_HTTP_CONF)
        p.add_argument('--service', default=rev_mod.DEFAULT_PANEL_SERVICE)
        p.add_argument('--no-restart', action='store_true')
        p.add_argument('--json', action='store_true')

    p_rexit = rev_sub.add_parser('add-exit', help='Add or update a Reverse Exit tunnel (Portal <- remote Bridge behind NAT)')
    p_rexit.add_argument('--id', dest='tunnel_id', required=True, help='Tunnel slug (^[a-z0-9][a-z0-9-]{1,30}$)')
    p_rexit.add_argument('--label', default=None, help='Human-readable tunnel label')
    p_rexit.add_argument('--routing-mode', default='rules', choices=('rules', 'inbounds', 'both'))
    p_rexit.add_argument('--preset', default=None, choices=tuple(sorted(rev_mod.EXIT_PRESET_DOMAINS)), help='Domain routing preset')
    p_rexit.add_argument('--domains', default='', help='Comma-separated domain/geosite selectors')
    p_rexit.add_argument('--ips', default='', help='Comma-separated IP/CIDR/geoip selectors')
    p_rexit.add_argument('--source-inbounds', default='', help='Comma-separated inbound tags for selective routing')
    p_rexit.add_argument('--with-xhttp', dest='enable_xhttp', action='store_true', default=True)
    p_rexit.add_argument('--no-xhttp', dest='enable_xhttp', action='store_false')
    p_rexit.add_argument('--with-vision', dest='enable_vision', action='store_true', default=True)
    p_rexit.add_argument('--no-vision', dest='enable_vision', action='store_false')
    p_rexit.add_argument('--on-disconnect', default='block', choices=('block', 'direct'))
    p_rexit.add_argument('--dry-run', action='store_true')
    _add_rev_runtime_paths(p_rexit)

    p_rpub = rev_sub.add_parser('add-publish', help='Add or update a Reverse Publish tunnel (HTTPS /pub-<slug>/ or L4 30000..32767)')
    p_rpub.add_argument('--id', dest='tunnel_id', required=True, help='Tunnel slug (^[a-z0-9][a-z0-9-]{1,30}$)')
    p_rpub.add_argument('--mode', dest='publish_mode', required=True, choices=('https', 'l4'))
    p_rpub.add_argument('--target', required=True, help='Bridge-side literal target IP:port (e.g. 127.0.0.1:8080)')
    p_rpub.add_argument('--listen-port', type=int, default=None, help='External port in 30000..32767 (required for --mode l4)')
    p_rpub.add_argument('--network', default='tcp', choices=('tcp', 'udp', 'tcp,udp'))
    p_rpub.add_argument('--upstream-host', default=None, help='Optional Host header override for --mode https')
    p_rpub.add_argument('--label', default=None)
    p_rpub.add_argument('--with-xhttp', dest='enable_xhttp', action='store_true', default=True)
    p_rpub.add_argument('--no-xhttp', dest='enable_xhttp', action='store_false')
    p_rpub.add_argument('--with-vision', dest='enable_vision', action='store_true', default=True)
    p_rpub.add_argument('--no-vision', dest='enable_vision', action='store_false')
    p_rpub.add_argument('--dry-run', action='store_true')
    _add_rev_runtime_paths(p_rpub)

    for act_name, act_help in (
        ('enable', 'Enable a reverse tunnel (or --id all)'),
        ('disable', 'Disable a reverse tunnel (or --id all)'),
        ('delete', 'Delete a reverse tunnel (or --id all) and clean DB/Xray/Nginx/firewall state'),
    ):
        p_rmut = rev_sub.add_parser(act_name, help=act_help)
        p_rmut.add_argument('--id', dest='tunnel_id', required=True, help='Tunnel slug or "all"')
        _add_rev_runtime_paths(p_rmut)

    p_rresync = rev_sub.add_parser('resync', help='Re-sync Reverse Tunnel Nginx snippets, stream mux, Xray config, and firewall')
    _add_rev_runtime_paths(p_rresync)

    p_rstat = rev_sub.add_parser('status', help='Show redacted Reverse Tunnel status (never prints secrets)')
    p_rstat.add_argument('--id', dest='tunnel_id', default=None)
    p_rstat.add_argument('--state-file', type=Path, default=rev_mod.DEFAULT_STATE_FILE)
    p_rstat.add_argument('--etc-dir', type=Path, default=rev_mod.DEFAULT_ETC_DIR)
    p_rstat.add_argument('--web-state-file', type=Path, default=rev_mod.DEFAULT_WEB_STATE_FILE)
    p_rstat.add_argument('--db-path', type=Path, default=rev_mod.DEFAULT_DB_FILE)
    p_rstat.add_argument('--panel-gate-file', type=Path, default=rev_mod.DEFAULT_PANEL_GATE_FILE)
    p_rstat.add_argument('--stream-conf', type=Path, default=rev_mod.DEFAULT_STREAM_CONF)
    p_rstat.add_argument('--json', action='store_true')

    p_rexp = rev_sub.add_parser('export-bridge', help='Export 0600 3-file Bridge kit (bridge-bundle.json, xray-bridge.json, router-xkeen-openwrt.json)')
    p_rexp.add_argument('--id', dest='tunnel_id', required=True)
    p_rexp.add_argument('--out-dir', type=Path, default=None, help='Output directory (default: /root/reverse-bridge-<id>)')
    p_rexp.add_argument('--allow-lan-cidr', action='append', dest='allow_lan_cidrs', default=[], help='SSH-only opt-in private RFC1918/ULA CIDR for Reverse Exit (forbids loopback & link-local)')
    p_rexp.add_argument('--state-file', type=Path, default=rev_mod.DEFAULT_STATE_FILE)
    p_rexp.add_argument('--web-state-file', type=Path, default=rev_mod.DEFAULT_WEB_STATE_FILE)
    p_rexp.add_argument('--db-path', type=Path, default=rev_mod.DEFAULT_DB_FILE)
    p_rexp.add_argument('--panel-gate-file', type=Path, default=rev_mod.DEFAULT_PANEL_GATE_FILE)
    p_rexp.add_argument('--json', action='store_true')

    p_rtest = rev_sub.add_parser('test', help='Probe local Portal listener and active Bridge sessions')
    p_rtest.add_argument('--id', dest='tunnel_id', required=True)
    p_rtest.add_argument('--timeout', type=float, default=5.0)
    p_rtest.add_argument('--state-file', type=Path, default=rev_mod.DEFAULT_STATE_FILE)
    p_rtest.add_argument('--json', action='store_true')

    p_rdoc = rev_sub.add_parser('doctor', help='Run read-only Reverse Tunnel consistency and security audit')
    p_rdoc.add_argument('--state-file', type=Path, default=rev_mod.DEFAULT_STATE_FILE)
    p_rdoc.add_argument('--etc-dir', type=Path, default=rev_mod.DEFAULT_ETC_DIR)
    p_rdoc.add_argument('--db-path', type=Path, default=rev_mod.DEFAULT_DB_FILE)
    p_rdoc.add_argument('--config-path', type=Path, default=rev_mod.DEFAULT_XRAY_CONFIG_FILE)
    p_rdoc.add_argument('--web-state-file', type=Path, default=rev_mod.DEFAULT_WEB_STATE_FILE)
    p_rdoc.add_argument('--panel-gate-file', type=Path, default=rev_mod.DEFAULT_PANEL_GATE_FILE)
    p_rdoc.add_argument('--stream-conf', type=Path, default=rev_mod.DEFAULT_STREAM_CONF)
    p_rdoc.add_argument('--json', action='store_true')

    # --- sub-agg ---
    agg_p = sub_root.add_parser('sub-agg', help='Manage multi-VPS subscription aggregation sources')
    agg_sub = agg_p.add_subparsers(dest='action', required=True)

    agg_list = agg_sub.add_parser('list', help='List external subscription sources')
    agg_list.add_argument('--db-path', type=Path, default=subagg_mod.DEFAULT_DB_FILE)
    agg_list.add_argument('--json', action='store_true')

    agg_add = agg_sub.add_parser('add', help='Add an external HTTPS subscription source')
    agg_add.add_argument('--name', default='', help='Source label')
    agg_add.add_argument('--url', required=True, help='HTTPS subscription URL')
    agg_add.add_argument('--country', default='', help='Two-letter ISO country code')
    agg_add.add_argument('--timeout', type=int, default=5, help='HTTP timeout (2..15s)')
    agg_add.add_argument('--ttl', type=int, default=300, help='Cache TTL (30..86400s)')
    agg_add.add_argument('--priority', type=int, default=10, help='Display priority')
    agg_add.add_argument('--db-path', type=Path, default=subagg_mod.DEFAULT_DB_FILE)
    agg_add.add_argument('--json', action='store_true')

    agg_test = agg_sub.add_parser('test', help='Test live fetch from an external source')
    agg_test.add_argument('--id', required=True, help='Source ID')
    agg_test.add_argument('--db-path', type=Path, default=subagg_mod.DEFAULT_DB_FILE)
    agg_test.add_argument('--json', action='store_true')

    agg_rm = agg_sub.add_parser('remove', help='Remove an external subscription source')
    agg_rm.add_argument('--id', required=True, help='Source ID')
    agg_rm.add_argument('--db-path', type=Path, default=subagg_mod.DEFAULT_DB_FILE)
    agg_rm.add_argument('--json', action='store_true')

    agg_ren = agg_sub.add_parser('render', help='Fetch and preview aggregated subscription output')
    agg_ren.add_argument('--format', default='raw', choices=('raw', 'mihomo'))
    agg_ren.add_argument('--db-path', type=Path, default=subagg_mod.DEFAULT_DB_FILE)
    agg_ren.add_argument('--json', action='store_true')

    # --- security ---
    sec_p = sub_root.add_parser('security', help='Panel endpoint security hardening helpers')
    sec_sub = sec_p.add_subparsers(dest='action', required=True)

    sec_harden = sec_sub.add_parser(
        'harden-endpoints',
        help='Randomize default webPort (2053), subPath (/sub/), and subJsonPath (/json/) with atomic Nginx + SQLite rollback',
    )
    sec_harden.add_argument('--db-path', type=Path, default=sec_mod.DEFAULT_DB_FILE)
    sec_harden.add_argument('--nginx-conf', type=Path, help='Override Nginx configuration path')
    sec_harden.add_argument(
        '--service',
        default=sec_mod.DEFAULT_PANEL_SERVICE,
        choices=('3xui-work-sun.service', '3xui-work-sun', '3xui-pro-fork.service', '3xui-pro-fork', 'x-ui.service', 'x-ui'),
    )
    sec_harden.add_argument('--backup-root', type=Path, default=sec_mod.DEFAULT_BACKUP_ROOT)
    sec_harden.add_argument('--dry-run', action='store_true', help='Preview endpoint hardening without mutating files')
    sec_harden.add_argument('--json', action='store_true')

    sec_fm = sec_sub.add_parser(
        'finalmask',
        help='Manage client-side JSON subscription finalmask presets (tlshello-6-98, tlshello-0-len, udphop)',
    )
    fm_sub = sec_fm.add_subparsers(dest='fm_action', required=True)

    fm_list = fm_sub.add_parser('list', help='List built-in finalmask presets')
    fm_list.add_argument('--json', action='store_true')

    fm_status = fm_sub.add_parser('status', help='Show active subJsonFinalMask setting from panel DB')
    fm_status.add_argument('--db-path', type=Path, default=fm_mod.DEFAULT_DB_FILE)
    fm_status.add_argument('--json', action='store_true')

    fm_apply = fm_sub.add_parser('apply', help='Apply a finalmask preset (and optional --udphop-range)')
    fm_apply.add_argument('preset', choices=('none', 'tlshello-6-98', 'tlshello-0-len'))
    fm_apply.add_argument('--udphop-range', help='Optional Hysteria2 UDP port-hopping range (<start>-<end>)')
    fm_apply.add_argument('--db-path', type=Path, default=fm_mod.DEFAULT_DB_FILE)
    fm_apply.add_argument('--backup-root', type=Path, default=fm_mod.DEFAULT_BACKUP_ROOT)
    fm_apply.add_argument(
        '--service',
        default=fm_mod.DEFAULT_PANEL_SERVICE,
        choices=('3xui-work-sun.service', '3xui-work-sun', '3xui-pro-fork.service', '3xui-pro-fork', 'x-ui.service', 'x-ui'),
    )
    fm_apply.add_argument('--no-restart', action='store_true')
    fm_apply.add_argument('--dry-run', action='store_true')
    fm_apply.add_argument('--json', action='store_true')

    fm_clear = fm_sub.add_parser('clear', help='Clear subJsonFinalMask (reset to none)')
    fm_clear.add_argument('--db-path', type=Path, default=fm_mod.DEFAULT_DB_FILE)
    fm_clear.add_argument('--backup-root', type=Path, default=fm_mod.DEFAULT_BACKUP_ROOT)
    fm_clear.add_argument(
        '--service',
        default=fm_mod.DEFAULT_PANEL_SERVICE,
        choices=('3xui-work-sun.service', '3xui-work-sun', '3xui-pro-fork.service', '3xui-pro-fork', 'x-ui.service', 'x-ui'),
    )
    fm_clear.add_argument('--no-restart', action='store_true')
    fm_clear.add_argument('--dry-run', action='store_true')
    fm_clear.add_argument('--json', action='store_true')

    sec_pg = sec_sub.add_parser(
        'panel-gate',
        help='Manage Stealth Panel Gate (Knock-Cookie Access: status, show, enable, disable, rotate)',
    )
    pg_sub = sec_pg.add_subparsers(dest='pg_action', required=True)

    def _add_pg_common(p):
        p.add_argument('--data-dir', type=Path, default=gate_mod.DEFAULT_DATA_DIR)
        p.add_argument('--etc-dir', type=Path, default=gate_mod.DEFAULT_ETC_DIR)
        p.add_argument('--nginx-conf', type=Path, default=gate_mod.DEFAULT_NGINX_CONF)
        p.add_argument('--json', action='store_true')

    pg_status = pg_sub.add_parser('status', help='Show redacted Stealth Panel Gate status (never prints secrets)')
    _add_pg_common(pg_status)

    pg_show = pg_sub.add_parser('show', help='Show full Stealth Panel Gate secret knock URL and cookie settings')
    _add_pg_common(pg_show)

    for pg_act, pg_help in (
        ('enable', 'Enable Stealth Panel Gate and ensure Nginx wiring'),
        ('rotate', 'Rotate all 4 secrets and immediately invalidate all prior browser cookies'),
    ):
        pg_mut = pg_sub.add_parser(pg_act, help=pg_help)
        pg_mut.add_argument('--ttl-days', type=int, default=None, help='Cookie lifetime in days (1..365, default: 30)')
        pg_mut.add_argument('--save-card', type=Path, default=gate_mod.DEFAULT_ACCESS_CARD)
        pg_mut.add_argument('--no-reload', action='store_true', help='Write snippets without running nginx -t / reload')
        _add_pg_common(pg_mut)

    pg_dis = pg_sub.add_parser('disable', help='Disable Stealth Panel Gate (switch Nginx snippets to pass-through)')
    pg_dis.add_argument('--save-card', type=Path, default=gate_mod.DEFAULT_ACCESS_CARD)
    pg_dis.add_argument('--no-reload', action='store_true', help='Write pass-through snippets without running nginx -t / reload')
    _add_pg_common(pg_dis)

    uninstall_p = sub_root.add_parser(
        'uninstall',
        help='Safely uninstall the 3xui-work-sun stack via unified uninstall.sh',
    )
    uninstall_p.add_argument(
        '--full',
        action='store_true',
        help='Remove all managed services, binaries, SQLite DB, and configs (preserves ACME by default)',
    )
    uninstall_p.add_argument(
        '--yes',
        '-y',
        action='store_true',
        help='Skip interactive confirmation (required in non-interactive shells)',
    )
    uninstall_p.add_argument(
        '--purge-acme',
        action='store_true',
        help='Also delete /var/lib/3xui-preview-acme certificate lineage',
    )
    uninstall_p.add_argument(
        '--purge-backups',
        action='store_true',
        help='Also delete /var/backups/3xui-work-sun and /root/backups/3xui-work-sun',
    )
    uninstall_p.add_argument(
        '--script-path',
        type=Path,
        default=None,
        help='Override path to uninstall.sh (defaults to /opt/3xui-work-sun/uninstall.sh)',
    )
    uninstall_p.add_argument('--dry-run', action='store_true')
    uninstall_p.add_argument('--json', action='store_true')

    for info_name in ('info', 'status'):
        info_p = sub_root.add_parser(
            info_name,
            help='Show formatted server summary table (panel URL, domains, subscriptions, all protocols & clients)',
        )
        info_p.add_argument('--data-dir', type=Path, default=Path('/var/lib/3xui-work-sun'))
        info_p.add_argument('--opt-dir', type=Path, default=Path('/opt/3xui-work-sun'))
        info_p.add_argument('--save-card', type=Path, default=None, help='Also save plain-text access card (mode 0600)')
        info_p.add_argument('--no-color', action='store_true')
        info_p.add_argument('--json', action='store_true')

    return parser


def _opt_path(val: Path | str | None) -> Path | None:
    return path_safety.safe_confined_path(val) if val is not None else None


def _opt_bin(val: Path | str | None) -> Path | None:
    return path_safety.safe_xray_binary_path(val) if val is not None else None


def _sanitize_self_steal_dest(dest: str | None) -> str | None:
    if dest is None:
        return None
    text = dest.strip()
    if text.startswith('unix:'):
        return f'unix:{path_safety.safe_socket_or_file_path(text[5:])}'
    if text.startswith('/'):
        return str(path_safety.safe_socket_or_file_path(text))
    preflight.validate_reality_dest(text)
    return text


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        if hasattr(args, 'out'):
            args.out = _opt_path(args.out)
        for attr in ('config_path', 'state_file', 'backup_root', 'backup_dir', 'panel_state_file', 'db_path', 'out_file', 'out_ovpn', 'config', 'candidate', 'data_dir', 'state_dir', 'opt_panel', 'opt_work_sun'):
            if hasattr(args, attr):
                setattr(args, attr, _opt_path(getattr(args, attr)))
        if hasattr(args, 'bin_path'):
            args.bin_path = _opt_bin(args.bin_path)
        if hasattr(args, 'self_steal_dest'):
            args.self_steal_dest = _sanitize_self_steal_dest(args.self_steal_dest)

        if args.section == 'core':
            if args.action == 'list':
                res = core_mgr.list_core_profiles()
            elif args.action == 'status':
                res = core_mgr.get_active_core_status(
                    bin_path=args.bin_path,
                    config_path=args.config_path,
                    service=args.service,
                    state_file=args.state_file,
                )
            elif args.action == 'verify':
                bpath, cpath, _ = core_mgr.detect_live_layout(
                    bin_path=args.bin_path,
                    config_path=args.config_path,
                    service=args.service,
                )
                expected = {'h2Flow': True} if args.expect_h2flow else None
                res = core_mgr.verify_xray_binary(bpath, expected_features=expected, live_config_path=cpath)
            elif args.action == 'switch':
                res = core_mgr.switch_core(
                    args.profile_id,
                    tag=args.tag,
                    bin_path=args.bin_path,
                    config_path=args.config_path,
                    service=args.service,
                    state_file=args.state_file,
                    backup_root=args.backup_root,
                    restart=not args.no_restart,
                    dry_run=args.dry_run,
                )
            elif args.action == 'rollback':
                res = core_mgr.rollback_core(
                    bin_path=args.bin_path,
                    config_path=args.config_path,
                    service=args.service,
                    state_file=args.state_file,
                    backup_root=args.backup_root,
                    restart=not args.no_restart,
                )
            elif args.action == 'check-update':
                res = core_mgr.check_core_update(
                    profile_id=args.profile,
                    bin_path=args.bin_path,
                    config_path=args.config_path,
                    service=args.service,
                    state_file=args.state_file,
                )
            elif args.action == 'update':
                res = core_mgr.update_core(
                    profile_id=args.profile,
                    tag=args.tag,
                    bin_path=args.bin_path,
                    config_path=args.config_path,
                    service=args.service,
                    state_file=args.state_file,
                    backup_root=args.backup_root,
                    restart=not args.no_restart,
                    dry_run=args.dry_run,
                    force=args.force,
                )
            else:
                parser.error(f'unsupported core action: {args.action}')
                return 2

        elif args.section == 'inbound':
            if args.action == 'probe-reality':
                fallbacks = tuple(args.fallback_targets) if args.fallback_targets else h2flow_mod.DEFAULT_FALLBACK_TARGETS
                res = h2flow_mod.resolve_reality_settings(
                    reality_mode=args.reality_mode,
                    self_steal_dest=args.self_steal_dest,
                    self_steal_sni=args.self_steal_sni,
                    self_steal_xver=args.self_steal_xver,
                    external_target=args.external_target or args.target,
                    fallback_targets=fallbacks,
                    external_sni=args.external_sni or args.server_name,
                    probe_target=True,
                    panel_state_file=args.panel_state_file,
                    db_path=args.db_path,
                    config_path=args.config_path,
                    nginx_conf_paths=h2flow_mod.DEFAULT_NGINX_DECOY_CONFS,
                    timeout=args.timeout,
                )
            elif args.action == 'create-h2flow':
                compat = 'auto-switch' if args.auto_switch_core else ('fallback' if args.fallback_upstream else 'strict')
                fallbacks = tuple(args.fallback_targets) if args.fallback_targets else h2flow_mod.DEFAULT_FALLBACK_TARGETS
                bpath, cpath, svc = core_mgr.detect_live_layout(
                    bin_path=args.bin_path,
                    config_path=args.config_path,
                )
                status = core_mgr.get_active_core_status(
                    bin_path=bpath,
                    config_path=cpath,
                    service=svc,
                    state_file=args.state_file,
                )
                bundle = h2flow_mod.build_h2flow_inbound(
                    port=args.port,
                    server_host=args.server_host,
                    listen=args.listen,
                    xray_bin=bpath,
                    core_status=status,
                    compat_mode=compat,
                    tag=args.tag,
                    remark=args.remark,
                    email=args.email,
                    path=args.path,
                    xhttp_host=args.xhttp_host,
                    mode=args.mode,
                    target=args.target,
                    fallback_targets=fallbacks,
                    server_name=args.server_name,
                    reality_mode=args.reality_mode,
                    self_steal_dest=args.self_steal_dest,
                    self_steal_sni=args.self_steal_sni,
                    self_steal_xver=args.self_steal_xver,
                    external_target=args.external_target,
                    external_sni=args.external_sni,
                    panel_state_file=args.panel_state_file,
                    db_path=args.db_path,
                    config_path=cpath or h2flow_mod.DEFAULT_XRAY_CONFIG_FILE,
                    nginx_conf_paths=h2flow_mod.DEFAULT_NGINX_DECOY_CONFS,
                    probe_target=not args.no_probe,
                    fingerprint=args.fingerprint,
                )
                if args.apply_panel:
                    apply_res = h2flow_mod.apply_inbound_via_panel_api(
                        bundle,
                        panel_state_file=args.panel_state_file,
                        config_path=cpath or Path('/opt/3xui-work-sun/panel/bin/config.json'),
                        xray_bin=bpath,
                    )
                    bundle['panelApply'] = apply_res
                if args.out_file:
                    preflight._atomic_write_json_file(args.out_file, bundle, mode=0o600)
                res = bundle
            elif args.action == 'verify-h2flow':
                res = h2flow_mod.verify_h2flow_drift(
                    tag=args.tag,
                    inbound_id=args.inbound_id,
                    repair=args.repair,
                    panel_state_file=args.panel_state_file,
                    db_path=args.db_path,
                    config_path=args.config_path,
                    xray_bin=args.bin_path,
                    service=args.service,
                    restart=not args.no_restart,
                )
                _emit(res, args.json)
                return 0 if res.get('status') in ('OK', 'REPAIRED') else 1
            elif args.action == 'create-openvpn':
                res = ovpn_mod.provision_openvpn_inbound(
                    panel_state_file=args.panel_state_file,
                    port=args.port,
                    explicit_port=args.explicit_port,
                    share_host=args.server_host,
                    subnet=args.subnet,
                    client_email=args.email,
                    out_ovpn_path=args.out_ovpn,
                    verify_systemd=not args.no_verify_systemd,
                )
            elif args.action == 'create-trusttunnel':
                res = tt_mod.provision_trusttunnel_inbound(
                    panel_state_file=args.panel_state_file,
                    port=args.port,
                    explicit_port=args.explicit_port,
                    share_host=args.server_host,
                    upstream_protocol=args.upstream_protocol,
                    tls_profile=args.tls_profile,
                    anti_dpi=args.anti_dpi,
                    client_email=args.email,
                    out_toml_path=args.out_toml,
                    verify_systemd=not args.no_verify_systemd,
                )
            elif args.action == 'create-trusttunnel-suite':
                res = tt_mod.provision_trusttunnel_suite(
                    panel_state_file=args.panel_state_file,
                    h2_port=args.port,
                    quic_port=args.quic_port,
                    decoy_port=args.decoy_port,
                    mux443_port=args.mux443_port,
                    share_host=args.server_host,
                    decoy_sni=args.decoy_sni,
                    mux443_sni=args.mux443_sni,
                    sub_id=args.sub_id,
                    out_toml_path=args.out_toml,
                    verify_systemd=not args.no_verify_systemd,
                    configure_nginx_mux=not args.no_nginx_mux,
                    nginx_stream_conf=args.nginx_stream_conf,
                )
            elif args.action == 'create-ipv6':
                res = ipv6_mod.provision_ipv6_inbounds_from_state(
                    panel_state_file=args.panel_state_file,
                    address6=args.public_bind_ipv6,
                    domain=args.domain,
                    sub_domain=args.sub_domain,
                    vision_port=args.vision_port,
                    xhttp_port=args.xhttp_port,
                    ovpn_udp_port=args.ovpn_udp_port,
                    ovpn_tcp_port=args.ovpn_tcp_port,
                    trusttunnel_port=args.trusttunnel_port,
                    xray_bin=args.bin_path,
                    apply_firewall=not args.no_firewall,
                    expose_legacy_ports=args.expose_legacy_ports,
                    udp_443_hysteria2=not args.no_udp_443_hysteria2,
                )
            else:
                parser.error(f'unsupported inbound action: {args.action}')
                return 2

        elif args.section == 'preflight':
            if args.action == 'check-config':
                cfg_path = path_safety.safe_confined_path(args.config)
                cfg = json.loads(cfg_path.read_text(encoding='utf-8'))
                features = None
                st_path = path_safety.safe_confined_path(args.state_file)
                b_path = path_safety.safe_xray_binary_path(args.bin_path) if args.bin_path else None
                if b_path or st_path.exists():
                    st = core_mgr.get_active_core_status(bin_path=b_path, state_file=st_path)
                    features = st.get('features')
                report = preflight.validate_xray_config(
                    cfg,
                    core_features=features,
                    auto_fix_freedom=args.auto_fix_freedom,
                )
                res = {
                    'ok': report.ok,
                    'errors': report.errors,
                    'warnings': report.warnings,
                }
                _emit(res, args.json)
                return 0 if report.ok else 1
            elif args.action == 'apply-config':
                cand_path = path_safety.safe_confined_path(args.candidate)
                cand = json.loads(cand_path.read_text(encoding='utf-8'))
                res = preflight.safer_apply_xray_config(
                    cand,
                    config_path=args.config,
                    xray_bin=args.bin_path,
                    service=args.service,
                    backup_dir=args.backup_dir,
                    restart=not args.no_restart,
                )
            else:
                parser.error(f'unsupported preflight action: {args.action}')
                return 2
        elif args.section == 'rollback':
            if args.list:
                res = rollback_mod.discover_backups(backup_root=args.backup_root)
            else:
                res = rollback_mod.execute_rollback(
                    args.backup_id,
                    dry_run=args.dry_run,
                    yes=args.yes,
                    backup_root=args.backup_root,
                    opt_panel=args.opt_panel,
                    opt_work_sun=args.opt_work_sun,
                    data_dir=args.data_dir,
                    state_dir=args.state_dir,
                    service=args.service,
                    config_path=args.config_path,
                    xray_bin=args.bin_path,
                )
        elif args.section == 'routing':
            if args.action == 'warp-preset':
                if args.wp_action == 'list':
                    res = warp_mod.list_presets()
                elif args.wp_action == 'status':
                    res = warp_mod.get_status(db_path=args.db_path, config_path=args.config_path)
                elif args.wp_action in ('apply', 'remove'):
                    res = warp_mod.mutate_preset(
                        args.preset,
                        apply=(args.wp_action == 'apply'),
                        db_path=args.db_path,
                        config_path=args.config_path,
                        xray_bin=args.bin_path,
                        service=args.service,
                        dry_run=args.dry_run,
                        restart=not args.no_restart,
                    )
                elif args.wp_action == 'clear':
                    res = warp_mod.mutate_preset(
                        'all',
                        apply=False,
                        db_path=args.db_path,
                        config_path=args.config_path,
                        xray_bin=args.bin_path,
                        service=args.service,
                        dry_run=args.dry_run,
                        restart=not args.no_restart,
                    )
                else:
                    parser.error(f'unsupported warp-preset action: {args.wp_action}')
                    return 2
            elif args.action == 'roscomvpn':
                if args.rv_action == 'status':
                    res = rosvpn_mod.get_status(cache_dir=args.cache_dir, db_path=args.db_path)
                elif args.rv_action == 'sync':
                    res = rosvpn_mod.sync_now(
                        cache_dir=args.cache_dir,
                        db_path=args.db_path,
                        dry_run=args.dry_run,
                    )
                else:
                    parser.error(f'unsupported roscomvpn action: {args.rv_action}')
                    return 2
            else:
                parser.error(f'unsupported routing action: {args.action}')
                return 2
        elif args.section == 'router':
            if args.action == 'export':
                res = router_mod.export_router_profile(
                    inbound_id=args.inbound,
                    client_selector=args.client,
                    target=args.target,
                    mode=args.mode,
                    endpoint_host=args.endpoint,
                    db_path=args.db_path,
                    out_path=args.out,
                )
                if not args.json and not args.out:
                    print(res['script'], end='')
                    return 0
            else:
                parser.error(f'unsupported router action: {args.action}')
                return 2
        elif args.section == 'reverse':
            if args.action == 'add-exit':
                res = rev_mod.add_exit(
                    tunnel_id=args.tunnel_id,
                    label=args.label,
                    routing_mode=args.routing_mode,
                    preset=args.preset,
                    domains=[x.strip() for x in str(args.domains or '').split(',') if x.strip()],
                    ips=[x.strip() for x in str(args.ips or '').split(',') if x.strip()],
                    source_inbounds=[x.strip() for x in str(args.source_inbounds or '').split(',') if x.strip()],
                    enable_xhttp=args.enable_xhttp,
                    enable_vision=args.enable_vision,
                    on_disconnect=args.on_disconnect,
                    state_file=args.state_file,
                    etc_dir=args.etc_dir,
                    db_path=args.db_path,
                    config_path=args.config_path,
                    xray_bin=args.bin_path,
                    web_state_file=args.web_state_file,
                    panel_gate_file=args.panel_gate_file,
                    dualstack_state_file=args.dualstack_state_file,
                    cascade_state_file=args.cascade_state_file,
                    stream_conf_path=args.stream_conf,
                    http_conf_path=args.http_conf,
                    service=args.service,
                    dry_run=args.dry_run,
                    restart=not args.no_restart,
                )
            elif args.action == 'add-publish':
                res = rev_mod.add_publish(
                    tunnel_id=args.tunnel_id,
                    publish_mode=args.publish_mode,
                    target=args.target,
                    listen_port=args.listen_port,
                    network=args.network,
                    upstream_host=args.upstream_host,
                    label=args.label,
                    enable_xhttp=args.enable_xhttp,
                    enable_vision=args.enable_vision,
                    state_file=args.state_file,
                    etc_dir=args.etc_dir,
                    db_path=args.db_path,
                    config_path=args.config_path,
                    xray_bin=args.bin_path,
                    web_state_file=args.web_state_file,
                    panel_gate_file=args.panel_gate_file,
                    dualstack_state_file=args.dualstack_state_file,
                    cascade_state_file=args.cascade_state_file,
                    stream_conf_path=args.stream_conf,
                    http_conf_path=args.http_conf,
                    service=args.service,
                    dry_run=args.dry_run,
                    restart=not args.no_restart,
                )
            elif args.action in ('enable', 'disable'):
                res = rev_mod.set_tunnel_enabled(
                    args.tunnel_id,
                    enabled=(args.action == 'enable'),
                    state_file=args.state_file,
                    etc_dir=args.etc_dir,
                    db_path=args.db_path,
                    config_path=args.config_path,
                    xray_bin=args.bin_path,
                    web_state_file=args.web_state_file,
                    panel_gate_file=args.panel_gate_file,
                    dualstack_state_file=args.dualstack_state_file,
                    cascade_state_file=args.cascade_state_file,
                    stream_conf_path=args.stream_conf,
                    http_conf_path=args.http_conf,
                    service=args.service,
                    restart=not args.no_restart,
                )
            elif args.action == 'delete':
                res = rev_mod.delete_tunnel(
                    args.tunnel_id,
                    state_file=args.state_file,
                    etc_dir=args.etc_dir,
                    db_path=args.db_path,
                    config_path=args.config_path,
                    xray_bin=args.bin_path,
                    web_state_file=args.web_state_file,
                    panel_gate_file=args.panel_gate_file,
                    dualstack_state_file=args.dualstack_state_file,
                    cascade_state_file=args.cascade_state_file,
                    stream_conf_path=args.stream_conf,
                    http_conf_path=args.http_conf,
                    service=args.service,
                    restart=not args.no_restart,
                )
            elif args.action == 'resync':
                res = rev_mod.resync_reverse(
                    state_file=args.state_file,
                    etc_dir=args.etc_dir,
                    db_path=args.db_path,
                    config_path=args.config_path,
                    xray_bin=args.bin_path,
                    web_state_file=args.web_state_file,
                    panel_gate_file=args.panel_gate_file,
                    dualstack_state_file=args.dualstack_state_file,
                    cascade_state_file=args.cascade_state_file,
                    stream_conf_path=args.stream_conf,
                    http_conf_path=args.http_conf,
                    service=args.service,
                    restart=not args.no_restart,
                )
            elif args.action == 'status':
                res = rev_mod.get_reverse_status(
                    tunnel_id=args.tunnel_id,
                    state_file=args.state_file,
                    etc_dir=args.etc_dir,
                    web_state_file=args.web_state_file,
                    db_path=args.db_path,
                    panel_gate_file=args.panel_gate_file,
                    stream_conf_path=args.stream_conf,
                )
            elif args.action == 'export-bridge':
                out_dir = _opt_path(args.out_dir) if args.out_dir is not None else Path(f'/root/reverse-bridge-{args.tunnel_id}')
                res = rev_mod.export_bridge_artifacts(
                    tunnel_id=args.tunnel_id,
                    out_dir=out_dir,
                    allow_lan_cidrs=list(args.allow_lan_cidrs or []),
                    state_file=args.state_file,
                    web_state_file=args.web_state_file,
                    db_path=args.db_path,
                    panel_gate_file=args.panel_gate_file,
                )
            elif args.action == 'test':
                res = rev_mod.test_reverse_tunnel(
                    tunnel_id=args.tunnel_id,
                    timeout=args.timeout,
                    state_file=args.state_file,
                )
            elif args.action == 'doctor':
                res = rev_mod.doctor_reverse(
                    state_file=args.state_file,
                    etc_dir=args.etc_dir,
                    db_path=args.db_path,
                    config_path=args.config_path,
                    web_state_file=args.web_state_file,
                    panel_gate_file=args.panel_gate_file,
                    stream_conf_path=args.stream_conf,
                )
                _emit(res, args.json)
                return 0 if res.get('ok') else 1
            else:
                parser.error(f'unsupported reverse action: {args.action}')
                return 2
        elif args.section == 'sub-agg':
            if args.action == 'list':
                res = subagg_mod.list_sources(db_path=args.db_path)
            elif args.action == 'add':
                res = subagg_mod.add_source(
                    name=args.name,
                    url=args.url,
                    country_code=args.country,
                    timeout_sec=args.timeout,
                    cache_ttl_sec=args.ttl,
                    priority=args.priority,
                    db_path=args.db_path,
                )
            elif args.action == 'test':
                res = subagg_mod.test_source(source_id=args.id, db_path=args.db_path)
            elif args.action == 'remove':
                res = subagg_mod.remove_source(source_id=args.id, db_path=args.db_path)
            elif args.action == 'render':
                res = subagg_mod.render_aggregated(fmt=args.format, db_path=args.db_path)
                if not args.json:
                    print(res['content'], end='')
                    return 0
            else:
                parser.error(f'unsupported sub-agg action: {args.action}')
                return 2
        elif args.section == 'security':
            if args.action == 'harden-endpoints':
                res = sec_mod.harden_endpoints(
                    db_path=args.db_path,
                    nginx_conf=args.nginx_conf,
                    service=args.service,
                    backup_root=args.backup_root,
                    dry_run=args.dry_run,
                )
            elif args.action == 'finalmask':
                if args.fm_action == 'list':
                    res = fm_mod.list_presets()
                elif args.fm_action == 'status':
                    res = fm_mod.get_status(db_path=args.db_path)
                elif args.fm_action == 'apply':
                    res = fm_mod.apply_finalmask(
                        args.preset,
                        udphop_range=args.udphop_range,
                        db_path=args.db_path,
                        backup_root=args.backup_root,
                        service=args.service,
                        restart=not args.no_restart,
                        dry_run=args.dry_run,
                    )
                elif args.fm_action == 'clear':
                    res = fm_mod.apply_finalmask(
                        'none',
                        db_path=args.db_path,
                        backup_root=args.backup_root,
                        service=args.service,
                        restart=not args.no_restart,
                        dry_run=args.dry_run,
                    )
                else:
                    parser.error(f'unsupported finalmask action: {args.fm_action}')
                    return 2
            elif args.action == 'panel-gate':
                if args.pg_action == 'status':
                    res = gate_mod.get_status(
                        data_dir=args.data_dir,
                        etc_dir=args.etc_dir,
                        nginx_conf=args.nginx_conf,
                    )
                elif args.pg_action == 'show':
                    res = gate_mod.show_gate(
                        data_dir=args.data_dir,
                        etc_dir=args.etc_dir,
                    )
                elif args.pg_action == 'enable':
                    res = gate_mod.enable_gate(
                        ttl_days=args.ttl_days,
                        data_dir=args.data_dir,
                        etc_dir=args.etc_dir,
                        nginx_conf=args.nginx_conf,
                        access_card=args.save_card,
                        reload_nginx=not args.no_reload,
                    )
                elif args.pg_action == 'disable':
                    res = gate_mod.disable_gate(
                        data_dir=args.data_dir,
                        etc_dir=args.etc_dir,
                        nginx_conf=args.nginx_conf,
                        access_card=args.save_card,
                        reload_nginx=not args.no_reload,
                    )
                elif args.pg_action == 'rotate':
                    res = gate_mod.rotate_gate(
                        ttl_days=args.ttl_days,
                        data_dir=args.data_dir,
                        etc_dir=args.etc_dir,
                        nginx_conf=args.nginx_conf,
                        access_card=args.save_card,
                        reload_nginx=not args.no_reload,
                    )
                else:
                    parser.error(f'unsupported panel-gate action: {args.pg_action}')
                    return 2
            else:
                parser.error(f'unsupported security action: {args.action}')
                return 2
        elif args.section == 'cascade':
            if args.action == 'export-bundle':
                res = cascade_mod.export_de_bundle(
                    out_path=args.out,
                    trunk_email=args.trunk_email,
                    panel_state_file=args.panel_state_file,
                    web_state_file=args.web_state_file,
                    dualstack_state_file=args.dualstack_state_file,
                    state_file=args.state_file,
                    allow_on_entry=args.allow_on_entry,
                )
            elif args.action == 'set-exit':
                bundle_path = None
                bundle_data = None
                if str(args.bundle).strip() == '-':
                    raw_stdin = sys.stdin.buffer.read(cascade_mod.MAX_BUNDLE_STDIN_BYTES + 1)
                    if len(raw_stdin) > cascade_mod.MAX_BUNDLE_STDIN_BYTES:
                        raise cascade_mod.CascadeRelayError('cascade bundle exceeds 256 KiB limit')
                    if not raw_stdin.strip():
                        raise cascade_mod.CascadeRelayError('cascade bundle stdin is empty')
                    try:
                        bundle_data = json.loads(raw_stdin.decode('utf-8'))
                    except (UnicodeDecodeError, ValueError) as exc:
                        raise cascade_mod.CascadeRelayError(f'invalid JSON bundle on stdin: {exc}') from exc
                else:
                    bundle_path = path_safety.safe_confined_path(Path(args.bundle))
                res = cascade_mod.set_exit(
                    bundle_path=bundle_path,
                    bundle_data=bundle_data,
                    exit_id=args.exit_id,
                    label=args.label,
                    ip_family=args.ip_family,
                    tt_preset=args.tt_preset,
                    routing_preset=args.routing_preset,
                    enable_xhttp=args.enable_xhttp,
                    enable_vision=args.enable_vision,
                    enable_trusttunnel=args.enable_trusttunnel,
                    enable_hysteria2=args.enable_hysteria2,
                    enable_amneziawg=args.enable_amneziawg,
                    out_dir=args.out_dir,
                    state_file=args.state_file,
                    db_path=args.db_path,
                    config_path=args.config_path,
                    xray_bin=args.bin_path,
                    web_state_file=args.web_state_file,
                    dualstack_state_file=args.dualstack_state_file,
                    stream_conf_path=args.stream_conf,
                    http_conf_path=args.http_conf,
                    service=args.service,
                    dry_run=args.dry_run,
                    restart=not args.no_restart,
                    allow_private_ips=args.allow_private_ips,
                )
            elif args.action == 'update-exit':
                res = cascade_mod.update_exit(
                    exit_id=args.exit_id,
                    label=args.label,
                    ip_family=args.ip_family,
                    routing_preset=args.routing_preset,
                    enable_xhttp=args.enable_xhttp,
                    enable_vision=args.enable_vision,
                    enable_trusttunnel=args.enable_trusttunnel,
                    enable_hysteria2=args.enable_hysteria2,
                    enable_amneziawg=args.enable_amneziawg,
                    state_file=args.state_file,
                    db_path=args.db_path,
                    config_path=args.config_path,
                    xray_bin=args.bin_path,
                    web_state_file=args.web_state_file,
                    dualstack_state_file=args.dualstack_state_file,
                    stream_conf_path=args.stream_conf,
                    http_conf_path=args.http_conf,
                    service=args.service,
                    restart=not args.no_restart,
                    allow_private_ips=args.allow_private_ips,
                )
            elif args.action == 'mode':
                res = cascade_mod.switch_cascade_mode(
                    args.target_mode,
                    exit_id=args.exit_id,
                    state_file=args.state_file,
                    db_path=args.db_path,
                    config_path=args.config_path,
                    xray_bin=args.bin_path,
                    service=args.service,
                    restart=not args.no_restart,
                )
            elif args.action == 'status':
                res = cascade_mod.get_cascade_status(
                    state_file=args.state_file,
                    web_state_file=args.web_state_file,
                    stream_conf_path=args.stream_conf,
                    http_conf_path=args.http_conf,
                    db_path=args.db_path,
                )
            elif args.action == 'export-trusttunnel':
                res = cascade_mod.export_trusttunnel_profiles(
                    out_dir=args.out_dir,
                    tt_preset=args.tt_preset,
                    state_file=args.state_file,
                    web_state_file=args.web_state_file,
                    dualstack_state_file=args.dualstack_state_file,
                    db_path=args.db_path,
                )
            elif args.action in ('resync', 'rollback'):
                res = cascade_mod.resync_cascade(
                    state_file=args.state_file,
                    db_path=args.db_path,
                    config_path=args.config_path,
                    xray_bin=args.bin_path,
                    web_state_file=args.web_state_file,
                    dualstack_state_file=args.dualstack_state_file,
                    stream_conf_path=args.stream_conf,
                    http_conf_path=args.http_conf,
                    service=args.service,
                    restart=not args.no_restart,
                )
            elif args.action == 'disable':
                res = cascade_mod.disable_cascade(
                    exit_id=args.exit_id,
                    purge_state=args.purge_state,
                    state_file=args.state_file,
                    db_path=args.db_path,
                    config_path=args.config_path,
                    xray_bin=args.bin_path,
                    web_state_file=args.web_state_file,
                    dualstack_state_file=args.dualstack_state_file,
                    stream_conf_path=args.stream_conf,
                    http_conf_path=args.http_conf,
                    service=args.service,
                    restart=not args.no_restart,
                )
            elif args.action == 'delete':
                res = cascade_mod.delete_cascade(
                    exit_id=args.exit_id,
                    state_file=args.state_file,
                    db_path=args.db_path,
                    config_path=args.config_path,
                    xray_bin=args.bin_path,
                    web_state_file=args.web_state_file,
                    dualstack_state_file=args.dualstack_state_file,
                    stream_conf_path=args.stream_conf,
                    http_conf_path=args.http_conf,
                    service=args.service,
                    restart=not args.no_restart,
                )
            else:
                parser.error(f'unsupported cascade action: {args.action}')
                return 2
        elif args.section == 'uninstall':
            if not args.full:
                raise ValueError('UNINSTALL_REFUSED: pass --full to run full stack uninstall')
            if not args.yes and not args.dry_run:
                if not sys.stdin.isatty():
                    raise ValueError('UNINSTALL_REFUSED: non-interactive uninstall requires --yes')
                reply = input("Type 'UNINSTALL' to confirm full removal of 3xui-work-sun: ").strip()
                if reply != 'UNINSTALL':
                    raise ValueError('UNINSTALL_REFUSED: confirmation mismatch')
            candidates = []
            if args.script_path is not None:
                candidates.append(_opt_path(args.script_path))
            else:
                candidates.extend([
                    Path('/opt/3xui-work-sun/uninstall.sh'),
                    Path(__file__).resolve().parent.parent / 'uninstall.sh',
                ])
            script_src = next((p for p in candidates if p is not None and p.is_file()), None)
            if script_src is None:
                raise ValueError('UNINSTALL_REFUSED: uninstall.sh not found in /opt/3xui-work-sun/uninstall.sh')
            u_args = ['--confirm-uninstall', '--purge-data', '--confirm-purge-data']
            if args.purge_acme:
                u_args.append('--purge-acme')
            if args.purge_backups:
                u_args.append('--purge-backups')
            if args.dry_run:
                res = {
                    'status': 'DRY_RUN_OK',
                    'script': str(script_src),
                    'args': u_args,
                    'purgeAcme': bool(args.purge_acme),
                    'purgeBackups': bool(args.purge_backups),
                }
            else:
                import os as _os
                import shutil as _shutil
                import subprocess as _subprocess
                import tempfile as _tempfile
                fd, tmp_script = _tempfile.mkstemp(prefix='.3xui-uninstall-', suffix='.sh')
                _os.close(fd)
                try:
                    _shutil.copyfile(script_src, tmp_script)
                    _os.chmod(tmp_script, 0o700)
                    proc = _subprocess.run(['/bin/sh', tmp_script, *u_args], check=False)
                    return int(proc.returncode)
                finally:
                    Path(tmp_script).unlink(missing_ok=True)
        elif args.section in ('info', 'status'):
            import os as _os
            try:
                import install_ui as ui_mod
            except ImportError:
                from release import install_ui as ui_mod
            summary = ui_mod.collect_full_summary(
                data_dir=args.data_dir,
                opt_dir=args.opt_dir,
            )
            saved_card = None
            if args.save_card is not None:
                saved_card = ui_mod.save_access_card(summary, args.save_card, mode='info')
                summary['access_card'] = str(saved_card)
            if args.json:
                print(json.dumps(summary, indent=2, ensure_ascii=False))
            else:
                use_color = (not args.no_color) and (not _os.environ.get('NO_COLOR')) and sys.stdout.isatty()
                print(
                    ui_mod.render_summary_card(
                        summary,
                        use_color=use_color,
                        mode='info',
                        access_card_path=saved_card or (ui_mod.DEFAULT_ACCESS_CARD if ui_mod.DEFAULT_ACCESS_CARD.is_file() else None),
                    )
                )
            return 0
        else:
            parser.error(f'unsupported section: {args.section}')
            return 2

        _emit(res, args.json)
        return 0
    except (cascade_mod.CascadeRelayError, rev_mod.ReverseTunnelError, core_mgr.CoreManagerError, preflight.PreflightError, h2flow_mod.InboundH2FlowError, ovpn_mod.OpenVPNProvisionError, rollback_mod.RollbackError, warp_mod.WarpPresetError, rosvpn_mod.RoscomVPNSyncError, router_mod.RouterExportError, sec_mod.SecurityHardeningError, fm_mod.FinalMaskError, subagg_mod.SubAggregatorError, gate_mod.PanelGateError, OSError, ValueError) as exc:
        if getattr(args, 'json', False):
            print(json.dumps({'status': 'ERROR', 'error': str(exc)}, ensure_ascii=False))
        else:
            print(f'ERROR: {exc}', file=sys.stderr)
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
