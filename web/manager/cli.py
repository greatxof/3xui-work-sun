"""Command-line interface for 3xui-work-sun web placeholder manager."""
import argparse
import json
from pathlib import Path
import sys

from .admin_web import run_admin_server
from .deployer import deploy_site, preview_site, status_report, verify_active
from .nginx_integrator import map_domain, unmap_domain
from .registry import list_sites
from .rollback import repair_site, reset_site, rollback_site
from .selector import select_site
from .validator import WebManagerError


def _emit(payload, as_json: bool) -> None:
    if as_json:
        print(json.dumps(payload, indent=2, ensure_ascii=False))
        return
    if isinstance(payload, list):
        for item in payload:
            flag = 'enabled' if item.get('enabled') else 'disabled'
            print(f"{item['id']:22s} [{flag}] {item['name']} ({item['type']})")
        return
    if isinstance(payload, dict):
        for k, v in payload.items():
            print(f'{k}: {v}')
        return
    print(payload)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog='3xui-work-sun', description='3xui-work-sun CLI')
    sub_root = parser.add_subparsers(dest='section', required=True)

    web_p = sub_root.add_parser('web', help='Manage multi-site web placeholders')
    web_sub = web_p.add_subparsers(dest='action', required=True)

    def add_common(p):
        p.add_argument('--web-root', type=Path, help='Web placeholder root directory')
        p.add_argument('--state-file', type=Path, help='Path to durable web-state.json')
        p.add_argument('--registry', type=Path, help='Path to registry.json')
        p.add_argument('--placeholders-dir', type=Path, help='Path to placeholders directory')
        p.add_argument('--json', action='store_true', help='Output JSON')

    p_list = web_sub.add_parser('list', help='List registered placeholders')
    p_list.add_argument('--enabled-only', action='store_true')
    add_common(p_list)

    p_status = web_sub.add_parser('status', help='Show current active placeholder status')
    add_common(p_status)

    p_preview = web_sub.add_parser('preview', help='Preview a placeholder locally on 127.0.0.1')
    p_preview.add_argument('site_id')
    p_preview.add_argument('--port', type=int, default=18088)
    p_preview.add_argument('--check', action='store_true', help='Run one-shot verification and exit')
    add_common(p_preview)

    p_select = web_sub.add_parser('select', help='Interactively select a placeholder')
    p_select.add_argument('site_id', nargs='?')
    add_common(p_select)

    p_set = web_sub.add_parser('set', help='Atomically activate a placeholder site')
    p_set.add_argument('site_id')
    p_set.add_argument('--reload-nginx', action='store_true')
    p_set.add_argument('--verify-url', help='Optional HTTP(S) URL to verify after switch')
    p_set.add_argument('--legacy-decoy-dir', type=Path, help='Optional owned legacy decoy directory to sync')
    add_common(p_set)

    p_verify = web_sub.add_parser('verify', help='Verify active placeholder release and HTTP endpoint')
    p_verify.add_argument('--url', dest='verify_url', help='Optional HTTP(S) URL to verify')
    add_common(p_verify)

    p_rb = web_sub.add_parser('rollback', help='Roll back to previous placeholder release')
    p_rb.add_argument('--reload-nginx', action='store_true')
    p_rb.add_argument('--verify-url')
    p_rb.add_argument('--legacy-decoy-dir', type=Path)
    add_common(p_rb)

    p_rst = web_sub.add_parser('reset', help='Reset active placeholder to registry default (xonix)')
    p_rst.add_argument('--reload-nginx', action='store_true')
    p_rst.add_argument('--verify-url')
    p_rst.add_argument('--legacy-decoy-dir', type=Path)
    add_common(p_rst)

    p_rep = web_sub.add_parser('repair', help='Repair broken active symlink or staging permissions')
    p_rep.add_argument('--reload-nginx', action='store_true')
    p_rep.add_argument('--verify-url')
    add_common(p_rep)

    p_map = web_sub.add_parser('map-domain', help='Map an existing TLS hostname to a placeholder (Mode 2)')
    p_map.add_argument('host')
    p_map.add_argument('site_id')
    p_map.add_argument('--cert', type=Path, required=True)
    p_map.add_argument('--key', type=Path, required=True)
    p_map.add_argument('--nginx-conf', type=Path)
    p_map.add_argument('--no-nginx', action='store_true')
    add_common(p_map)

    p_unmap = web_sub.add_parser('unmap-domain', help='Remove a domain placeholder mapping')
    p_unmap.add_argument('host')
    p_unmap.add_argument('--nginx-conf', type=Path)
    p_unmap.add_argument('--no-nginx', action='store_true')
    add_common(p_unmap)

    p_admin = web_sub.add_parser('admin', help='Run loopback Admin Web UI/API for Xray core & h2Flow')
    p_admin.add_argument('--host', default='127.0.0.1')
    p_admin.add_argument('--port', type=int, default=18090)
    p_admin.add_argument('--check', action='store_true', help='Run self-check against loopback server and exit')
    p_admin.add_argument('--json', action='store_true', help='Output JSON')

    return parser


def main(argv: list[str] | None = None) -> int:
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    if raw_argv and raw_argv[0] in ('cascade', 'core', 'inbound', 'info', 'preflight', 'reverse', 'rollback', 'routing', 'router', 'security', 'status', 'sub-agg', 'uninstall'):
        release_dir = str(Path(__file__).resolve().parents[2] / 'release')
        if release_dir not in sys.path:
            sys.path.insert(0, release_dir)
        from release.work_sun_cli import main as release_main
        return release_main(raw_argv)
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.section != 'web':
        parser.error('unsupported section')

    action = args.action
    try:
        if action == 'list':
            result = list_sites(args.registry, args.placeholders_dir, enabled_only=args.enabled_only)
        elif action == 'status':
            result = status_report(
                web_root=args.web_root,
                state_file=args.state_file,
                registry_path=args.registry,
                placeholders_dir=args.placeholders_dir,
            )
        elif action == 'preview':
            result = preview_site(
                args.site_id,
                port=args.port,
                check=args.check,
                registry_path=args.registry,
                placeholders_dir=args.placeholders_dir,
            )
        elif action == 'select':
            result = select_site(
                args.site_id,
                registry_path=args.registry,
                placeholders_dir=args.placeholders_dir,
            )
        elif action == 'set':
            result = deploy_site(
                args.site_id,
                web_root=args.web_root,
                state_file=args.state_file,
                registry_path=args.registry,
                placeholders_dir=args.placeholders_dir,
                reload_nginx=args.reload_nginx,
                verify_url=args.verify_url,
                legacy_decoy_dir=args.legacy_decoy_dir,
            )
        elif action == 'verify':
            result = verify_active(
                web_root=args.web_root,
                state_file=args.state_file,
                registry_path=args.registry,
                placeholders_dir=args.placeholders_dir,
                verify_url=args.verify_url,
            )
        elif action == 'rollback':
            result = rollback_site(
                web_root=args.web_root,
                state_file=args.state_file,
                registry_path=args.registry,
                placeholders_dir=args.placeholders_dir,
                reload_nginx=args.reload_nginx,
                verify_url=args.verify_url,
                legacy_decoy_dir=args.legacy_decoy_dir,
            )
        elif action == 'reset':
            result = reset_site(
                web_root=args.web_root,
                state_file=args.state_file,
                registry_path=args.registry,
                placeholders_dir=args.placeholders_dir,
                reload_nginx=args.reload_nginx,
                verify_url=args.verify_url,
                legacy_decoy_dir=args.legacy_decoy_dir,
            )
        elif action == 'repair':
            result = repair_site(
                web_root=args.web_root,
                state_file=args.state_file,
                registry_path=args.registry,
                placeholders_dir=args.placeholders_dir,
                reload_nginx=args.reload_nginx,
                verify_url=args.verify_url,
            )
        elif action == 'map-domain':
            result = map_domain(
                args.host,
                args.site_id,
                cert_path=args.cert,
                key_path=args.key,
                web_root=args.web_root,
                state_file=args.state_file,
                registry_path=args.registry,
                placeholders_dir=args.placeholders_dir,
                nginx_conf=args.nginx_conf,
                apply_nginx=not args.no_nginx,
            )
        elif action == 'unmap-domain':
            result = unmap_domain(
                args.host,
                web_root=args.web_root,
                state_file=args.state_file,
                nginx_conf=args.nginx_conf,
                apply_nginx=not args.no_nginx,
            )
        elif action == 'admin':
            result = run_admin_server(
                host=args.host,
                port=args.port,
                check=args.check,
            )
        else:
            parser.error(f'unsupported action: {action}')
            return 2

        _emit(result, args.json)
        return 0
    except WebManagerError as exc:
        if getattr(args, 'json', False):
            print(json.dumps({'status': 'ERROR', 'error': str(exc)}, ensure_ascii=False))
        else:
            print(f'ERROR: {exc}', file=sys.stderr)
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
