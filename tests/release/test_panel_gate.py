"""Unit and contract tests for Stealth Panel Gate (ADR-029, v1.15.0)."""
from __future__ import annotations

from contextlib import closing
import hashlib
import io
import json
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / 'release'))

import host_migration
import install_ui
import panel_gate
import panel_rollback
import preview_install
import preview_two_domain
import security_hardening
import universal_installer
import work_sun_cli


FIXTURE_DOMAIN = 'vpn.example.com'
FIXTURE_SUB = 'sub.example.com'
FIXTURE_PANEL_PATH = '/console-0123456789abcdef/'
FIXTURE_PANEL_TRIM = '/console-0123456789abcdef'


class PanelGateCoreTests(unittest.TestCase):
    def test_generate_secret_quad_is_base62_16_and_distinct(self):
        quad = panel_gate.generate_secret_quad()
        self.assertEqual(len(quad), 4)
        self.assertEqual(len(set(quad)), 4)
        for token in quad:
            self.assertRegex(token, r'^[A-Za-z0-9]{16}$')

        next_quad = panel_gate.generate_secret_quad(avoid=set(quad))
        self.assertEqual(len(set(next_quad)), 4)
        self.assertTrue(set(quad).isdisjoint(set(next_quad)))

    def test_cookie_path_strips_trailing_slash_per_rfc6265(self):
        self.assertEqual(panel_gate.cookie_path_for_panel('/console-0123456789abcdef/'), '/console-0123456789abcdef')
        self.assertEqual(panel_gate.cookie_path_for_panel('/console-0123456789abcdef'), '/console-0123456789abcdef')
        self.assertEqual(panel_gate.cookie_path_for_panel('/'), '/')

    def test_render_snippets_enabled_and_disabled_passthrough(self):
        k, v, cname, cval = panel_gate.generate_secret_quad()
        state = {
            'schemaVersion': 1,
            'enabled': True,
            'domain': FIXTURE_DOMAIN,
            'panelPath': FIXTURE_PANEL_PATH,
            'knockPath': '/auth/login',
            'paramName': k,
            'paramValue': v,
            'cookieName': cname,
            'cookieValue': cval,
            'cookieTtlDays': 30,
        }
        http_snip = panel_gate.render_http_snippet(state)
        self.assertIn(f'"~(?:^|&){k}={v}(?:&|$)" 1;', http_snip)
        self.assertIn(f'"~(?:^|;\\s*){cname}={cval}(?:;|$)" 1;', http_snip)

        srv_snip = panel_gate.render_server_snippet(state)
        self.assertIn('location = /auth/login {', srv_snip)
        self.assertIn('error_page 418 = @panel_gate_knock;', srv_snip)
        self.assertIn('if ($panel_gate_knock) { return 418; }', srv_snip)
        self.assertIn(
            f'Set-Cookie "{cname}={cval}; Path={FIXTURE_PANEL_TRIM}; Max-Age=2592000; HttpOnly; Secure; SameSite=Lax" always;',
            srv_snip,
        )
        self.assertIn('Cache-Control "no-store, no-cache, must-revalidate" always;', srv_snip)
        self.assertIn('Referrer-Policy "no-referrer" always;', srv_snip)
        self.assertIn(f'return 302 https://{FIXTURE_DOMAIN}{FIXTURE_PANEL_PATH};', srv_snip)

        state['enabled'] = False
        http_off = panel_gate.render_http_snippet(state)
        self.assertIn('map $args $panel_gate_knock {\n    default 0;\n}', http_off)
        self.assertIn('map $http_cookie $panel_gate_cookie {\n    default 1;\n}', http_off)
        self.assertNotIn(k, http_off)
        self.assertNotIn(cval, http_off)

        srv_off = panel_gate.render_server_snippet(state)
        self.assertIn('location = /auth/login {\n    return 404;\n}', srv_off)
        self.assertIn('location @panel_gate_knock {\n    return 404;\n}', srv_off)
        self.assertNotIn('Set-Cookie', srv_off)

    def test_two_domain_and_single_domain_nginx_wiring_and_mcp_priority(self):
        spec = {
            'subscription_domain': FIXTURE_SUB,
            'panel_path': FIXTURE_PANEL_PATH,
            'web_port': 2053,
        }
        cfg = preview_two_domain.nginx(
            FIXTURE_DOMAIN,
            80,
            ('/tmp/cert.pem', '/tmp/key.pem'),
            {'port': 2096, 'paths': ['/sub/']},
            '198.51.100.10',
            spec,
        ).decode('utf-8')
        self.assertIn('include /etc/3xui-work-sun/panel-gate-http.conf;', cfg)
        # Must appear in both TLS blocks (18443 and Self-Steal 19444)
        self.assertEqual(cfg.count('include /etc/3xui-work-sun/panel-gate-server.conf;'), 2)
        self.assertEqual(
            cfg.count(f'location = {FIXTURE_PANEL_TRIM} {{ if ($panel_gate_cookie = 0) {{ return 404; }} return 308 https://{FIXTURE_DOMAIN}{FIXTURE_PANEL_PATH}; }}'),
            2,
        )
        self.assertEqual(cfg.count('if ($panel_gate_cookie = 0) { return 404; }'), 4)
        # MCP WAN 404 guard precedes location ^~ /<panel_path>/ in both blocks
        mcp_exact = f'location = {FIXTURE_PANEL_PATH}panel/api/mcp {{ return 404; }}'
        self.assertEqual(cfg.count(mcp_exact), 2)
        self.assertLess(cfg.index(mcp_exact), cfg.index(f'location ^~ {FIXTURE_PANEL_PATH} {{'))
        # Subscription vhost must not include panel-gate
        sub_block = cfg.split(f'server_name {FIXTURE_SUB};')[-1].split('server {')[0]
        self.assertNotIn('panel-gate', sub_block)
        self.assertNotIn('$panel_gate_cookie', sub_block)

        # Single-domain config also gets access_log off and panel-gate wiring
        single = preview_install.nginx_config(
            FIXTURE_DOMAIN,
            80,
            sandbox=('/tmp/cert.pem', '/tmp/key.pem'),
        ).decode('utf-8')
        self.assertIn('include /etc/3xui-work-sun/panel-gate-http.conf;', single)
        self.assertIn('include /etc/3xui-work-sun/panel-gate-server.conf;', single)
        self.assertIn('if ($panel_gate_cookie = 0) { return 404; }', single)
        self.assertGreaterEqual(single.count('access_log off; error_log /dev/null crit;'), 3)

        # security_hardening.patch_nginx_config_text must preserve panel-gate directives
        patched = security_hardening.patch_nginx_config_text(
            cfg,
            old_web_port=2053,
            new_web_port=41234,
            old_sub_path='/sub/',
            new_sub_path='/sub-012345abcdef/',
            old_sub_json_path='/json/',
            new_sub_json_path='/json-abcdef012345/',
        )
        self.assertIn('proxy_pass http://127.0.0.1:41234;', patched)
        self.assertIn('include /etc/3xui-work-sun/panel-gate-http.conf;', patched)
        self.assertEqual(patched.count('include /etc/3xui-work-sun/panel-gate-server.conf;'), 2)


class PanelGateLifecycleAndCLITests(unittest.TestCase):
    def _seed_legacy_host(self, root: Path) -> tuple[Path, Path, Path, Path]:
        data_dir = root / 'var_lib'
        etc_dir = root / 'etc_3xui'
        nginx_conf = root / '3xui-work-sun-preview.conf'
        access_card = root / '3xui-work-sun-access.txt'
        data_dir.mkdir(mode=0o700, parents=True)
        etc_dir.mkdir(mode=0o700, parents=True)

        (data_dir / 'preview-panel.json').write_text(
            json.dumps({
                'phase': 'READY',
                'domain': FIXTURE_DOMAIN,
                'layout': {
                    'subscription_domain': FIXTURE_SUB,
                    'panel_path': FIXTURE_PANEL_PATH,
                    'web_port': 2053,
                },
            }),
            encoding='utf-8',
        )
        legacy_nginx = (
            'map $http_upgrade $preview_connection_upgrade { default upgrade; \'\' close; }\n'
            'server {\n'
            f'    server_name {FIXTURE_DOMAIN};\n'
            f'    location = {FIXTURE_PANEL_TRIM} {{ return 308 {FIXTURE_PANEL_PATH}; }}\n'
            f'    location = {FIXTURE_PANEL_PATH}panel/api/mcp {{ return 404; }}\n'
            f'    location ^~ {FIXTURE_PANEL_PATH}panel/api/mcp/ {{ return 404; }}\n'
            f'    location ^~ {FIXTURE_PANEL_PATH} {{\n'
            '        proxy_pass http://127.0.0.1:2053;\n'
            '    }\n'
            '}\n'
        )
        nginx_conf.write_text(legacy_nginx, encoding='utf-8')
        (data_dir / 'preview-web.json').write_text(
            json.dumps({
                'phase': 'READY',
                'domain': FIXTURE_DOMAIN,
                'nginx': hashlib.sha256(legacy_nginx.encode('utf-8')).hexdigest(),
            }),
            encoding='utf-8',
        )
        access_card.write_text('old card\n', encoding='utf-8')
        return data_dir, etc_dir, nginx_conf, access_card

    def test_enable_wires_legacy_nginx_rotate_preserves_sha_and_status_redacts(self):
        with tempfile.TemporaryDirectory() as tmp:
            data_dir, etc_dir, nginx_conf, access_card = self._seed_legacy_host(Path(tmp))
            cmds: list[list[str]] = []

            def fake_run(argv, timeout=30):
                cmds.append(list(argv))
                return subprocess.CompletedProcess(argv, 0, '', '')

            res_en = panel_gate.enable_gate(
                ttl_days=45,
                data_dir=data_dir,
                etc_dir=etc_dir,
                nginx_conf=nginx_conf,
                access_card=access_card,
                reload_nginx=True,
                run_cmd=fake_run,
            )
            self.assertTrue(res_en['enabled'])
            self.assertTrue(res_en['nginxWired'])
            self.assertEqual(res_en['cookieTtlDays'], 45)
            self.assertIn(['nginx', '-t'], cmds)
            self.assertIn(['systemctl', 'reload', 'nginx'], cmds)
            # Never restarts panel service
            self.assertFalse(any('3xui-work-sun' in ' '.join(c) for c in cmds))

            wired_bytes = nginx_conf.read_bytes()
            wired_sha = hashlib.sha256(wired_bytes).hexdigest()
            web_state = json.loads((data_dir / 'preview-web.json').read_text(encoding='utf-8'))
            self.assertEqual(web_state['nginx'], wired_sha)

            st_before = panel_gate.read_state(data_dir / 'panel-gate.json')
            assert st_before is not None

            # Status must NOT expose any raw secret
            status = panel_gate.get_status(data_dir=data_dir, etc_dir=etc_dir, nginx_conf=nginx_conf)
            status_json = json.dumps(status)
            for secret_key in ('paramName', 'paramValue', 'cookieName', 'cookieValue'):
                self.assertNotIn(st_before[secret_key], status_json)
            self.assertTrue(status['enabled'])
            self.assertTrue(status['nginxWired'])

            # Rotate changes all 4 secrets and does NOT alter 3xui-work-sun-preview.conf SHA-256
            cmds.clear()
            res_rot = panel_gate.rotate_gate(
                data_dir=data_dir,
                etc_dir=etc_dir,
                nginx_conf=nginx_conf,
                access_card=access_card,
                reload_nginx=True,
                run_cmd=fake_run,
            )
            self.assertEqual(res_rot['status'], 'ROTATED')
            self.assertFalse(res_rot['nginxWired'])
            self.assertEqual(hashlib.sha256(nginx_conf.read_bytes()).hexdigest(), wired_sha)
            st_after = panel_gate.read_state(data_dir / 'panel-gate.json')
            assert st_after is not None
            for secret_key in ('paramName', 'paramValue', 'cookieName', 'cookieValue'):
                self.assertNotEqual(st_before[secret_key], st_after[secret_key])
            # Access card refreshed with full untruncated new knock URL
            card_txt = access_card.read_text(encoding='utf-8')
            self.assertIn(res_rot['knockUrl'], card_txt)

            # Disable switches to pass-through
            res_dis = panel_gate.disable_gate(
                data_dir=data_dir,
                etc_dir=etc_dir,
                nginx_conf=nginx_conf,
                access_card=access_card,
                reload_nginx=True,
                run_cmd=fake_run,
            )
            self.assertFalse(res_dis['enabled'])
            http_snip, _ = panel_gate.snippet_paths(etc_dir)
            self.assertIn('default 1;', http_snip.read_text(encoding='utf-8'))

    def test_enable_rolls_back_on_nginx_test_failure(self):
        with tempfile.TemporaryDirectory() as tmp:
            data_dir, etc_dir, nginx_conf, access_card = self._seed_legacy_host(Path(tmp))
            orig_nginx = nginx_conf.read_bytes()

            def fail_nginx(argv, timeout=30):
                return subprocess.CompletedProcess(argv, 1, '', 'nginx: configuration file test failed')

            with self.assertRaises(panel_gate.PanelGateError):
                panel_gate.enable_gate(
                    data_dir=data_dir,
                    etc_dir=etc_dir,
                    nginx_conf=nginx_conf,
                    access_card=access_card,
                    reload_nginx=True,
                    run_cmd=fail_nginx,
                )
            self.assertEqual(nginx_conf.read_bytes(), orig_nginx)
            self.assertFalse((data_dir / 'panel-gate.json').exists())

    def test_upgrade_migration_initializes_disabled_passthrough_idempotently(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            data_dir = root / 'var/lib/3xui-work-sun'
            etc_dir = root / 'etc/3xui-work-sun'
            nginx_conf = root / 'etc/nginx/conf.d/3xui-work-sun-preview.conf'
            data_dir.mkdir(parents=True)
            nginx_conf.parent.mkdir(parents=True)

            (data_dir / 'preview-panel.json').write_text(
                json.dumps({
                    'phase': 'READY',
                    'domain': FIXTURE_DOMAIN,
                    'layout': {'subscription_domain': FIXTURE_SUB, 'panel_path': FIXTURE_PANEL_PATH},
                }),
                encoding='utf-8',
            )
            legacy_cfg = (
                'map $http_upgrade $preview_connection_upgrade { default upgrade; \'\' close; }\n'
                'server {\n'
                f'    location = {FIXTURE_PANEL_TRIM} {{ return 308 {FIXTURE_PANEL_PATH}; }}\n'
                f'    location = {FIXTURE_PANEL_PATH}panel/api/mcp {{ return 404; }}\n'
                f'    location ^~ {FIXTURE_PANEL_PATH}panel/api/mcp/ {{ return 404; }}\n'
                f'    location ^~ {FIXTURE_PANEL_PATH} {{ proxy_pass http://127.0.0.1:2053; }}\n'
                '}\n'
            )
            nginx_conf.write_text(legacy_cfg, encoding='utf-8')
            (data_dir / 'preview-web.json').write_text(json.dumps({'nginx': 'old'}), encoding='utf-8')

            res1 = host_migration.migrate_legacy_host(root_prefix=root, skip_service_ops=True)
            pg_res = res1['panelGate']
            self.assertEqual(pg_res['status'], 'INITIALIZED_PASSTHROUGH')
            self.assertFalse(pg_res['enabled'])
            self.assertTrue(pg_res['nginxWired'])
            self.assertTrue((etc_dir / 'panel-gate-http.conf').is_file())
            self.assertTrue((etc_dir / 'panel-gate-server.conf').is_file())

            # Second run is idempotent no-op
            res2 = host_migration.migrate_legacy_host(root_prefix=root, skip_service_ops=True)
            self.assertEqual(res2['panelGate']['status'], 'UNCHANGED')
            self.assertFalse(res2['panelGate']['enabled'])

    def test_install_ui_and_universal_summary_never_truncate_long_knock_url(self):
        long_domain = 'very-long-stealth-gateway-node-01.panel.example.com'
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            data_dir = root / 'data'
            etc_dir = root / 'etc'
            data_dir.mkdir(mode=0o700)
            (data_dir / 'preview-panel.json').write_text(
                json.dumps({
                    'domain': long_domain,
                    'layout': {
                        'subscription_domain': 'sub.example.com',
                        'panel_path': '/console-0123456789abcdef0123456789abcdef/',
                        'web_port': 2053,
                    },
                }),
                encoding='utf-8',
            )
            gate = panel_gate.ensure_install_gate(
                long_domain,
                '/console-0123456789abcdef0123456789abcdef/',
                enabled=True,
                data_dir=data_dir,
                etc_dir=etc_dir,
            )
            expected_knock = panel_gate.build_knock_url(long_domain, gate['paramName'], gate['paramValue'])
            self.assertGreater(len(expected_knock), 85)

            summary = install_ui.collect_full_summary(data_dir=data_dir, opt_dir=root / 'opt', journal_fn=lambda: '')
            rendered = install_ui.render_summary_card(summary, use_color=False, mode='info')
            self.assertIn(expected_knock, rendered)
            self.assertIn('ВКЛЮЧЁН', rendered)

            card_path = install_ui.save_access_card(summary, root / 'access.txt', mode='install')
            self.assertIn(expected_knock, card_path.read_text(encoding='utf-8'))

            uni_sum = universal_installer.collect_install_summary(data_dir=data_dir, journal_fn=lambda: '')
            uni_txt = universal_installer.format_install_summary(uni_sum)
            self.assertIn(expected_knock, uni_txt)

            # Disabled mode prints explicit enable hint
            gate['enabled'] = False
            panel_gate.save_state(gate, data_dir / 'panel-gate.json')
            summary_off = install_ui.collect_full_summary(data_dir=data_dir, opt_dir=root / 'opt', journal_fn=lambda: '')
            rendered_off = install_ui.render_summary_card(summary_off, use_color=False, mode='upgrade')
            self.assertIn('ВЫКЛЮЧЕН', rendered_off)
            self.assertIn('sudo 3xui-work-sun security panel-gate enable', rendered_off)
            self.assertNotIn(expected_knock, rendered_off)

    def test_cli_panel_gate_subcommands_roundtrip(self):
        with tempfile.TemporaryDirectory() as tmp:
            data_dir, etc_dir, nginx_conf, access_card = self._seed_legacy_host(Path(tmp))
            base_args = [
                'security', 'panel-gate',
            ]
            tail = [
                '--data-dir', str(data_dir),
                '--etc-dir', str(etc_dir),
                '--nginx-conf', str(nginx_conf),
                '--json',
            ]

            def run_cli(sub_args: list[str]) -> dict:
                buf = io.StringIO()
                with mock.patch.object(sys, 'stdout', buf):
                    rc = work_sun_cli.main(base_args + sub_args)
                self.assertEqual(rc, 0)
                return json.loads(buf.getvalue())

            st0 = run_cli(['status', *tail])
            self.assertEqual(st0['status'], 'NOT_INITIALIZED')

            en = run_cli(['enable', '--ttl-days', '14', '--save-card', str(access_card), '--no-reload', *tail])
            self.assertEqual(en['status'], 'ENABLED')
            self.assertEqual(en['cookieTtlDays'], 14)
            self.assertIn('/auth/login?', en['knockUrl'])

            sh = run_cli(['show', *tail])
            self.assertEqual(sh['knockUrl'], en['knockUrl'])

            rot = run_cli(['rotate', '--save-card', str(access_card), '--no-reload', *tail])
            self.assertEqual(rot['status'], 'ROTATED')
            self.assertNotEqual(rot['knockUrl'], en['knockUrl'])

            dis = run_cli(['disable', '--save-card', str(access_card), '--no-reload', *tail])
            self.assertEqual(dis['status'], 'DISABLED')
            self.assertFalse(dis['enabled'])

    def test_panel_rollback_snapshot_includes_panel_gate_json(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            data_dir = root / 'data'
            opt_dir = root / 'opt'
            bkp_root = root / 'backups'
            etc_dir = root / 'etc'
            data_dir.mkdir(mode=0o700)
            (opt_dir / 'panel').mkdir(parents=True)
            # Minimal valid ELF64 amd64 header
            (opt_dir / 'panel' / 'x-ui').write_bytes(b'\x7fELF\x02\x01\x01' + b'\x00' * 11 + b'\x3e\x00' + b'\x00' * 44)
            with closing(sqlite3.connect(data_dir / 'x-ui.db')) as conn:
                conn.execute('CREATE TABLE settings (key TEXT, value TEXT)')
                conn.commit()
            panel_gate.ensure_install_gate(
                FIXTURE_DOMAIN, FIXTURE_PANEL_PATH, enabled=True, data_dir=data_dir, etc_dir=etc_dir
            )
            snap = panel_rollback.create_backup_snapshot(
                version='v1.15.0',
                backup_root=bkp_root,
                opt_panel=opt_dir,
                opt_work_sun=opt_dir,
                data_dir=data_dir,
                state_dir=data_dir,
                arch='amd64',
            )
            self.assertIn('panel-gate.json', snap['files'])
            self.assertTrue((Path(snap['path']) / 'panel-gate.json').is_file())


if __name__ == '__main__':
    unittest.main()
