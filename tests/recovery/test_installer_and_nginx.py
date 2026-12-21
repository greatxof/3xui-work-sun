"""Integration contracts for universal_installer, Nginx web root, and uninstall guards."""
import argparse
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import socket
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[2]
RELEASE_DIR = REPO_ROOT / 'release'
if str(RELEASE_DIR) not in sys.path:
    sys.path.insert(0, str(RELEASE_DIR))

import preview_install as preview_install
import preview_transport as preview_transport
import preview_two_domain as two
import universal_installer as ui

SPEC = {
    'subscription_domain': 'sub.example.com',
    'p0_port': 8443,
    'p3_port': 9443,
    'subscription_port': 2096,
    'panel_path': '/console-0123456789abcdef/',
}


class InstallerAndNginxContractTests(unittest.TestCase):
    def test_nginx_uses_work_sun_active_root_and_preserves_routes(self):
        cfg = two.nginx(
            'example.com',
            80,
            ('/etc/ssl/cert.pem', '/etc/ssl/key.pem'),
            {'port': 2096, 'paths': ['/sub/', '/json/', '/clash/']},
            '203.0.113.10',
            SPEC,
            use_work_sun_web=True,
        ).decode('utf-8')
        self.assertIn('location = / { root /var/www/3xui-work-sun/active; try_files /index.html =404;', cfg)
        self.assertIn('location ^~ /assets/ { root /var/www/3xui-work-sun/active; try_files $uri =404;', cfg)
        self.assertIn('location = /favicon.ico { return 204; access_log off; log_not_found off; }', cfg)
        self.assertIn('Cache-Control "no-cache, must-revalidate"', cfg)
        self.assertIn('X-Content-Type-Options "nosniff"', cfg)
        self.assertIn('Referrer-Policy "no-referrer"', cfg)
        # ACME challenge lives in unified 3xui-work-sun decoy directory
        self.assertIn('location ^~ /.well-known/acme-challenge/ { root /var/www/3xui-work-sun/decoy;', cfg)
        self.assertIn('location ^~ /xhttp/', cfg)
        self.assertIn('location ^~ /console-0123456789abcdef/', cfg)
        self.assertIn('location ~ (^|/)\\. { return 404; }', cfg)

        single_cfg = preview_install.nginx_config(
            'example.com',
            80,
            ('/etc/ssl/cert.pem', '/etc/ssl/key.pem'),
            transports=True,
            use_work_sun_web=True,
        ).decode('utf-8')
        self.assertIn('location = / { root /var/www/3xui-work-sun/active; try_files /index.html =404;', single_cfg)
        self.assertIn('location ^~ /assets/ { root /var/www/3xui-work-sun/active; try_files $uri =404;', single_cfg)
        self.assertIn('location = /favicon.ico { return 204; access_log off; log_not_found off; }', single_cfg)

    def test_nginx_stream_ssl_preread_trusttunnel_mux443_route(self):
        stream_cfg = preview_transport.stream_config(
            'example.com',
            '198.51.100.10',
            SPEC,
            expose_legacy_ports=False,
            trusttunnel_mux443_sni='tt.example.com',
        ).decode('utf-8')
        self.assertIn('ssl_preread on;', stream_cfg)
        self.assertIn('tt.example.com 127.0.0.1:19445;', stream_cfg)
        self.assertIn('example.com 127.0.0.1:9443;', stream_cfg)
        self.assertIn('sub.example.com 127.0.0.1:18443;', stream_cfg)

        with self.assertRaises(RuntimeError):
            preview_transport.stream_config(
                'example.com',
                '198.51.100.10',
                SPEC,
                trusttunnel_mux443_sni='example.com',
            )

    def test_deploy_work_sun_tree_and_wrapper_cli(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            opt_root = root / 'opt' / '3xui-work-sun'
            wrapper = root / 'usr' / 'local' / 'bin' / '3xui-work-sun'
            web_root = root / 'var' / 'www' / '3xui-work-sun'
            state_dir = root / 'var' / 'lib' / '3xui-work-sun'

            active_site = ui.deploy_work_sun_tree(
                REPO_ROOT,
                opt_root=opt_root,
                wrapper_bin=wrapper,
                install_all_placeholders=True,
                selected_site='screenlab-v2',
                web_root=web_root,
                state_dir=state_dir,
            )
            self.assertEqual(active_site, 'screenlab-v2')
            self.assertTrue((opt_root / 'web' / 'manager' / 'cli.py').is_file())
            self.assertTrue((opt_root / 'web' / 'placeholders' / 'registry.json').is_file())
            self.assertTrue((opt_root / 'scripts' / 'verify_release_consistency.py').is_file())
            if (REPO_ROOT / 'release-manifest.json').is_file():
                self.assertTrue((opt_root / 'release-manifest.json').is_file())
                self.assertTrue((opt_root / 'release-manifest.json.sig').is_file())
            self.assertTrue((web_root / 'active').is_symlink())
            self.assertTrue((web_root / 'active' / 'index.html').is_file())
            self.assertIn('screenlab-v2-', str((web_root / 'active').resolve()))

            # Check systemd templates copy cleanly
            sys_dir = root / 'systemd'
            sys_dir.mkdir(parents=True)
            copied = ui.install_systemd_templates(REPO_ROOT, systemd_dir=sys_dir)
            self.assertEqual(
            {p.name for p in copied},
            {
                '3xui-work-sun.service',
                '3xui-work-sun-awg.service',
                '3xui-work-sun-firewall.service',
                'x-ui-openvpn@.service',
                'x-ui-trusttunnel@.service',
            },
        )
            unit_text = (sys_dir / '3xui-work-sun.service').read_text(encoding='utf-8')
            self.assertIn('UMask=0077', unit_text)
            self.assertIn('NoNewPrivileges=true', unit_text)

            if os.name == 'posix':
                out = subprocess.check_output(
                    [str(wrapper), 'web', 'status', '--web-root', str(web_root), '--state-file', str(state_dir / 'web-state.json'), '--json'],
                    text=True,
                )
                status = json.loads(out)
                self.assertEqual(status['activeSite'], 'screenlab-v2')

    def test_build_preview_install_cmd_translates_documented_quickstart_flags(self):
        args = argparse.Namespace(
            domain='example.com',
            subscription_domain='sub.example.com',
            acme_email='admin@example.com',
            public_bind=None,
            awg_subnet=None,
            panel_inbounds=False,
            migrate_panel_inbounds=False,
            vless_only=False,
            web_site='screenlab-v2',
        )
        seen_calls = []

        def fake_resolve(domain, sub_domain=None, *, allow_private=False):
            seen_calls.append((domain, sub_domain, allow_private))
            return '198.51.100.10'

        active_site, cmd = ui.build_preview_install_cmd(
            REPO_ROOT,
            args,
            ['--wg-port', '51821'],
            resolve_ip_fn=fake_resolve,
        )
        self.assertEqual(active_site, 'screenlab-v2')
        self.assertEqual(seen_calls, [('example.com', 'sub.example.com', False)])
        self.assertEqual(
            cmd,
            [
                sys.executable,
                str(REPO_ROOT / 'release' / 'preview_install.py'),
                '--domain', 'example.com',
                '--subscription-domain', 'sub.example.com',
                '--panel-inbounds',
                '--awg-subnet', '10.88.32.0/24',
                '--public-bind', '198.51.100.10',
                '--acme-email', 'admin@example.com',
                '--web-site', 'screenlab-v2',
                '--wg-port', '51821',
            ],
        )

    def test_build_preview_install_cmd_respects_explicit_overrides_and_guards(self):
        args = argparse.Namespace(
            domain='example.com',
            subscription_domain='sub.example.com',
            acme_email='admin@example.com',
            public_bind='203.0.113.20',
            awg_subnet='10.88.40.0/24',
            panel_inbounds=True,
            migrate_panel_inbounds=False,
            vless_only=False,
            web_site=None,
        )

        def fail_if_called(*_a, **_kw):
            raise AssertionError('DNS resolver should not run when --public-bind is explicit')

        active_site, cmd = ui.build_preview_install_cmd(
            REPO_ROOT,
            args,
            ['--hy2-port', '24444'],
            resolve_ip_fn=fail_if_called,
        )
        self.assertEqual(active_site, 'xonix')
        self.assertIn('--public-bind', cmd)
        self.assertIn('203.0.113.20', cmd)
        self.assertIn('10.88.40.0/24', cmd)
        self.assertEqual(cmd.count('--panel-inbounds'), 1)

        # --vless-only requires an explicit /30 --awg-subnet
        vless_missing = argparse.Namespace(
            domain='example.com',
            subscription_domain=None,
            acme_email=None,
            public_bind=None,
            awg_subnet=None,
            panel_inbounds=False,
            migrate_panel_inbounds=False,
            vless_only=True,
            web_site='xonix',
        )
        with self.assertRaisesRegex(ValueError, '--vless-only requires an explicit /30 --awg-subnet'):
            ui.build_preview_install_cmd(REPO_ROOT, vless_missing, [])

        vless_valid = argparse.Namespace(**{**vars(vless_missing), 'awg_subnet': '10.88.31.0/30'})
        _, vless_cmd = ui.build_preview_install_cmd(REPO_ROOT, vless_valid, [])
        self.assertIn('--vless-only', vless_cmd)
        self.assertIn('10.88.31.0/30', vless_cmd)

        # Unknown web placeholder fails before any deploy mutation
        bad_site = argparse.Namespace(**{**vars(args), 'web_site': 'nonexistent-site'})
        with self.assertRaisesRegex(ValueError, 'unknown web placeholder'):
            ui.build_preview_install_cmd(REPO_ROOT, bad_site, [], resolve_ip_fn=fail_if_called)

    def test_resolve_public_bind_ipv4_fail_closed_cases(self):
        def fake_addr(ip):
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, '', (ip, 80))]

        # Happy path: single global IPv4 bound locally
        bound = []
        ip = ui.resolve_public_bind_ipv4(
            'example.com',
            'sub.example.com',
            getaddrinfo_fn=lambda _h, _p, _f, _t: fake_addr('93.184.216.34'),
            bind_check_fn=lambda addr: bound.append(addr),
        )
        self.assertEqual(ip, '93.184.216.34')
        self.assertEqual(bound, ['93.184.216.34'])

        # Multiple A records
        with self.assertRaisesRegex(RuntimeError, 'multiple IPv4 addresses'):
            ui.resolve_public_bind_ipv4(
                'example.com',
                getaddrinfo_fn=lambda _h, _p, _f, _t: fake_addr('93.184.216.1') + fake_addr('93.184.216.2'),
                bind_check_fn=lambda _a: None,
            )

        # Domain vs sub-domain A-record mismatch
        with self.assertRaisesRegex(RuntimeError, 'DNS mismatch'):
            ui.resolve_public_bind_ipv4(
                'example.com',
                'sub.example.com',
                getaddrinfo_fn=lambda h, _p, _f, _t: fake_addr('93.184.216.1' if h == 'example.com' else '93.184.216.2'),
                bind_check_fn=lambda _a: None,
            )

        # Private IP rejected in public mode
        with self.assertRaisesRegex(RuntimeError, 'non-global IPv4'):
            ui.resolve_public_bind_ipv4(
                'example.com',
                getaddrinfo_fn=lambda _h, _p, _f, _t: fake_addr('10.0.0.5'),
                bind_check_fn=lambda _a: None,
            )

        # IP not bound on local host
        def fail_bind(_addr):
            raise OSError('Cannot assign requested address')

        with self.assertRaisesRegex(RuntimeError, 'not bound on this host'):
            ui.resolve_public_bind_ipv4(
                'example.com',
                getaddrinfo_fn=lambda _h, _p, _f, _t: fake_addr('93.184.216.34'),
                bind_check_fn=fail_bind,
            )

    def test_universal_installer_dry_run_and_preview_aliases(self):
        argv = [
            'universal_installer.py',
            '--repo-root', str(REPO_ROOT),
            '--domain', 'example.com',
            '--sub-domain', 'sub.example.com',
            '--acme-email', 'admin@example.com',
            '--public-bind', '198.51.100.99',
            '--web-placeholder', 'screenlab-v2',
            '--dry-run',
        ]
        stdout = io.StringIO()
        with mock.patch.object(sys, 'argv', argv), \
                mock.patch.object(ui, 'preflight_system', return_value=None), \
                mock.patch.object(ui, 'deploy_work_sun_tree', side_effect=AssertionError('must not deploy on dry-run')), \
                mock.patch.object(ui, 'install_systemd_templates', side_effect=AssertionError('must not write systemd on dry-run')), \
                mock.patch('sys.stdout', stdout):
            ui.main()
        payload = json.loads(stdout.getvalue())
        self.assertEqual(payload['status'], 'DRY_RUN_OK')
        self.assertEqual(payload['active_placeholder'], 'screenlab-v2')
        self.assertIn('--subscription-domain', payload['command'])
        self.assertIn('--web-site', payload['command'])
        self.assertIn('screenlab-v2', payload['command'])

        help_res = subprocess.run(
            [sys.executable, str(REPO_ROOT / 'release' / 'preview_install.py'), '--help'],
            capture_output=True,
            text=True,
            check=True,
        )
        self.assertIn('--sub-domain', help_res.stdout)
        self.assertIn('--web-placeholder', help_res.stdout)

    def test_parse_credentials_collect_and_format_install_summary(self):
        old_line = 'Nov 25 08:00:00 h x-ui[1]: 2026/11/25 No panel user existed, so one was generated. Username: OldUser1 Password: OldPass123'
        new_line = 'Nov 25 08:41:25 h x-ui[2]: 2026/11/25 No panel user existed, so one was generated. Username: FreshUser9 Password: FreshPass987 (shown once)'
        self.assertEqual(
            ui.parse_generated_panel_credentials(f'{old_line}\n{new_line}\n'),
            ('FreshUser9', 'FreshPass987'),
        )
        self.assertEqual(ui.parse_generated_panel_credentials('nothing here'), (None, None))

        with tempfile.TemporaryDirectory() as tmp:
            data_dir = Path(tmp)
            (data_dir / 'preview-panel.json').write_text(json.dumps({
                'phase': 'READY',
                'domain': 'example.com',
                'api_token': 'tok-test-token-123',
                'layout': {
                    'subscription_domain': 'sub.example.com',
                    'p0_port': 8443,
                    'p3_port': 9443,
                    'subscription_port': 2096,
                    'panel_path': '/console-0123456789abcdef/',
                },
            }), encoding='utf-8')
            (data_dir / 'preview-vpn-inbounds.json').write_text(json.dumps({
                'wg_port': 51820,
                'wg_subnet': '10.89.8.0/24',
                'awg_port': 29177,
                'awg_subnet': '10.88.32.0/24',
                'hy2_port': 24443,
            }), encoding='utf-8')
            db_path = data_dir / 'x-ui.db'
            with sqlite3.connect(db_path) as db:
                db.execute('CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT)')
                db.execute('CREATE TABLE settings (key TEXT PRIMARY KEY, value TEXT)')
                db.execute("INSERT INTO users (id, username) VALUES (1, 'SqliteFallbackUser')")
                db.execute("INSERT INTO settings (key, value) VALUES ('subURI', 'https://sub.example.com/customsub/')")
                db.commit()

            summary = ui.collect_install_summary(
                data_dir=data_dir,
                active_site='screenlab-v2',
                panel_version='3.11.0-work-sun',
                binary_source='gh-release',
                consistency_result={'status': 'CONSISTENT', 'signature_verified': True},
                journal_fn=lambda: f'{old_line}\n{new_line}\n',
            )
            self.assertEqual(summary['panel_url'], 'https://example.com/console-0123456789abcdef/')
            self.assertEqual(summary['username'], 'FreshUser9')
            self.assertEqual(summary['password'], 'FreshPass987')
            self.assertEqual(summary['api_token'], 'tok-test-token-123')
            self.assertEqual(summary['subscription_urls']['sub'], 'https://sub.example.com/customsub/')
            self.assertEqual(len(summary['inbounds']), 6)

            rendered = ui.format_install_summary(summary)
            self.assertIn('https://example.com/console-0123456789abcdef/', rendered)
            self.assertIn('FreshUser9', rendered)
            self.assertIn('FreshPass987', rendered)
            self.assertIn('tok-test-token-123', rendered)
            self.assertIn('CONSISTENT (Ed25519 OK)', rendered)
            self.assertIn('screenlab-v2', rendered)
            self.assertIn('AMNEZIAWG-3.1', rendered)

            # Fallback to SQLite username when journal does not contain fresh password
            fallback = ui.collect_install_summary(
                data_dir=data_dir,
                active_site='screenlab-v2',
                journal_fn=lambda: '',
            )
            self.assertEqual(fallback['username'], 'SqliteFallbackUser')
            self.assertIsNone(fallback['password'])

    def test_obtain_work_sun_panel_binary_verification(self):
        fake_elf = b'\x7fELF\x02\x01' + (b'\x00' * 12) + b'\x3e\x00' + (b'\x00' * 100)
        expected_sha = hashlib.sha256(fake_elf).hexdigest()

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            dist_bin = root / 'dist' / 'x-ui-linux-amd64'
            dist_bin.parent.mkdir(parents=True)
            dist_bin.write_bytes(fake_elf)
            out_bin = root / 'staged-x-ui'

            src = ui.obtain_work_sun_panel_binary(root, expected_sha, out_bin)
            self.assertEqual(src, 'local-dist')
            self.assertEqual(hashlib.sha256(out_bin.read_bytes()).hexdigest(), expected_sha)

            explicit_bin = root / 'custom-x-ui'
            explicit_bin.write_bytes(fake_elf)
            out_bin2 = root / 'staged-x-ui-2'
            self.assertEqual(
                ui.obtain_work_sun_panel_binary(root, expected_sha, out_bin2, panel_binary=explicit_bin),
                'explicit',
            )

            # Bad SHA256 on explicit --panel-binary must fail closed
            with self.assertRaisesRegex(RuntimeError, 'SHA256 mismatch'):
                ui.obtain_work_sun_panel_binary(
                    root,
                    '0' * 64,
                    root / 'staged-fail',
                    panel_binary=explicit_bin,
                )

    def test_uninstall_script_requires_explicit_confirmations(self):
        uninstall_text = (REPO_ROOT / 'uninstall.sh').read_text(encoding='utf-8')
        self.assertIn('/opt/3xui-pro-fork', uninstall_text)
        self.assertIn('/var/www/3xui-pro-fork', uninstall_text)
        self.assertIn('--purge-acme', uninstall_text)

        sh = shutil.which('sh')
        if not sh:
            self.skipTest('requires POSIX sh')
        res1 = subprocess.run([sh, str(REPO_ROOT / 'uninstall.sh')], capture_output=True, text=True)
        self.assertNotEqual(res1.returncode, 0)
        if os.name == 'posix' and os.geteuid() == 0:
            self.assertIn('--confirm-uninstall', res1.stderr)
            res2 = subprocess.run(
                [sh, str(REPO_ROOT / 'uninstall.sh'), '--confirm-uninstall', '--purge-data'],
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(res2.returncode, 0)
            self.assertIn('--confirm-purge-data', res2.stderr)
            res3 = subprocess.run(
                [sh, str(REPO_ROOT / 'uninstall.sh'), '--confirm-uninstall', '--purge-acme'],
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(res3.returncode, 0)
            self.assertIn('--purge-acme requires', res3.stderr)

    def test_ensure_nginx_trusttunnel_mux443_syncs_state_and_http_cascade_path(self):
        import hashlib
        import preview_transport
        import preview_trusttunnel
        import preview_two_domain

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            stream_path = root / '99-3xui-preview-stream.conf'
            http_path = root / '3xui-pro-fork-preview.conf'
            web_state_path = root / 'preview-web.json'
            web_lock_path = root / 'preview-web.lock'

            layout = {
                'subscription_domain': 'sub.example.com',
                'p0_port': 8443,
                'p3_port': 9443,
                'subscription_port': 2096,
                'panel_path': '/panel-test-path/',
                'xhttp_path': '/assets/stream-0123456789ab/',
            }
            initial_stream = preview_transport.stream_config(
                'entry.example.com',
                address='198.51.100.10',
                layout=layout,
                expose_legacy_ports=False,
            )
            stream_path.write_bytes(initial_stream)
            initial_http = preview_two_domain.nginx(
                'entry.example.com',
                80,
                ('/tmp/cert.pem', '/tmp/key.pem'),
                {'port': 2096, 'paths': ['/sub/']},
                '198.51.100.10',
                layout,
            )
            http_path.write_bytes(initial_http)
            web_state_path.write_text(json.dumps({
                'phase': 'READY',
                'domain': 'entry.example.com',
                'public_address': '198.51.100.10',
                'layout': layout,
                'nginx': hashlib.sha256(initial_http).hexdigest(),
                'transport': {'stream': hashlib.sha256(initial_stream).hexdigest()},
            }), encoding='utf-8')

            ok_runner = lambda argv: subprocess.CompletedProcess(argv, 0, '', '')
            res = preview_trusttunnel.ensure_nginx_trusttunnel_mux443(
                'tt.entry.example.com',
                stream_conf_path=stream_path,
                web_state_path=web_state_path,
                web_lock_path=web_lock_path,
                run_cmd_fn=ok_runner,
            )
            self.assertEqual(res['status'], 'UPDATED')
            self.assertTrue(res['stateUpdated'])
            state_after = json.loads(web_state_path.read_text(encoding='utf-8'))
            self.assertEqual(
                state_after['transport']['stream'],
                hashlib.sha256(stream_path.read_bytes()).hexdigest(),
            )
            self.assertEqual(state_after['layout']['trusttunnel_mux443_sni'], 'tt.entry.example.com')

            cascade_path = '/assets/cascade-fedcba987654/'
            http_with_cascade = preview_two_domain.nginx(
                'entry.example.com',
                80,
                ('/tmp/cert.pem', '/tmp/key.pem'),
                {'port': 2096, 'paths': ['/sub/']},
                '198.51.100.10',
                layout,
                cascade_xhttp_path=cascade_path,
            )
            self.assertIn(f'location ^~ {cascade_path}'.encode(), http_with_cascade)
            self.assertIn(b'grpc_pass grpc://127.0.0.1:19446;', http_with_cascade)
            http_res = preview_transport.update_managed_http_config(
                http_with_cascade,
                http_path=http_path,
                state_path=web_state_path,
                lock_path=web_lock_path,
                cascade_xhttp_path=cascade_path,
                run_cmd_fn=ok_runner,
            )
            self.assertEqual(http_res['status'], 'UPDATED')
            state_http = json.loads(web_state_path.read_text(encoding='utf-8'))
            self.assertEqual(
                state_http['nginx'],
                hashlib.sha256(http_path.read_bytes()).hexdigest(),
            )
            self.assertEqual(state_http['layout']['cascade_xhttp_path'], cascade_path)


if __name__ == '__main__':
    unittest.main()
