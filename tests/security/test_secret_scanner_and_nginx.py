"""Security tests for secret_scan.py and Nginx placeholder templates."""
from pathlib import Path
import sys
import tempfile
import unittest

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT))
sys.path.insert(0, str(REPO_ROOT / 'scripts'))

import secret_scan as scanner
from web.manager.nginx_integrator import render_multi_domain_nginx_config, render_single_nginx_config


class SecretScannerAndNginxTests(unittest.TestCase):
    def test_clean_repository_passes_secret_scan(self):
        findings = scanner.scan_repo(REPO_ROOT)
        self.assertEqual(findings, [], f'Unexpected secret scan findings: {findings[:5]}')

    def test_public_keys_and_synthetic_fixtures_allowed(self):
        pub = REPO_ROOT / 'configs' / 'release' / 'release-signing-pub.pem'
        self.assertEqual(scanner.scan_bytes(pub.read_bytes(), 'configs/release/release-signing-pub.pem'), [])
        fixture_blob = (
            'host = "example.com"\n'
            'ip = "203.0.113.10"\n'
            'panel = "/console-0123456789abcdef/"\n'
        ).encode('utf-8')
        self.assertEqual(scanner.scan_bytes(fixture_blob, 'tests/sample.py'), [])

    def test_scanner_catches_injected_secrets_paths_crlf_sqlite_and_denylist(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / 'repo'
            root.mkdir()
            priv_header = '-----BEGIN ' + 'RSA PRIVATE KEY-----'
            (root / 'leak_key.txt').write_text(priv_header + '\nabc\n', encoding='utf-8')

            real_console = '/console-' + 'deadbeefcafebabe' + '/'
            (root / 'leak_console.py').write_text(f'PANEL = "{real_console}"\n', encoding='utf-8')

            fake_gh = 'gho_' + 'A1B2C3D4E5F6G7H8I9J0'
            (root / 'leak_token.txt').write_text(f'token={fake_gh}\n', encoding='utf-8')

            win_path = 'C:' + '\\' + 'Users' + '\\' + 'alice' + '\\' + 'key.txt'
            (root / 'leak_win.md').write_text(win_path + '\n', encoding='utf-8')

            (root / 'bad_crlf.sh').write_bytes(b'#!/usr/bin/env bash\r\necho hi\r\n')
            (root / 'leak.db').write_bytes(b'SQLite format 3\x00' + b'\x00' * 16)

            deny_file = Path(tmp) / 'denylist.txt'
            bad_host = 'forbidden-' + 'node999.invalid'
            deny_file.write_text(f'# comment\n{bad_host}\n', encoding='utf-8')
            (root / 'leak_deny.txt').write_text(f'url = {bad_host}\n', encoding='utf-8')

            denylist = scanner.load_denylist(deny_file)
            findings = scanner.scan_repo(root, denylist=denylist, ignore_self_patterns=False)
            rules = {item['rule'] for item in findings}
            self.assertEqual(
                rules,
                {'private_key', 'console_path', 'api_token', 'windows_path', 'crlf_line_ending', 'sqlite_binary', 'denylist'},
            )

    def test_nginx_templates_enforce_strict_isolation_and_block_dotfiles(self):
        single = render_single_nginx_config(
            main_domain='example.com',
            sub_domain='sub.example.com',
            panel_path='/console-0123456789abcdef/',
            cert_path='/etc/ssl/example/fullchain.pem',
            key_path='/etc/ssl/example/privkey.pem',
            active_root='/var/www/3xui-work-sun/active',
        )
        self.assertIn('autoindex off;', single)
        self.assertIn('location ~ (^|/)\\. { return 404; }', single)
        self.assertIn('location = / {\n        root /var/www/3xui-work-sun/active;\n        try_files /index.html =404;', single)
        self.assertIn('location ^~ /assets/ {\n        root /var/www/3xui-work-sun/active;\n        try_files $uri =404;', single)
        self.assertIn('location = /favicon.ico {\n        return 204;', single)
        self.assertNotIn('.git', single)
        self.assertNotIn('.secret', single)
        self.assertNotIn('xray', single.lower())

        # Subdomain vhost must never expose panel path, /xhttp/, or decoy index.html
        sub_block = single.split('server_name sub.example.com;')[-1].split('server {')[0]
        self.assertIn('proxy_pass http://127.0.0.1:2096;', sub_block)
        self.assertNotIn('/xhttp/', sub_block)
        self.assertNotIn('2053', sub_block)
        self.assertNotIn('index.html', sub_block)

        multi = render_multi_domain_nginx_config({
            'site-a.example.com': {
                'site': 'xonix',
                'release': '/var/www/3xui-work-sun/releases/xonix-1',
                'cert': '/etc/ssl/a/fullchain.pem',
                'key': '/etc/ssl/a/privkey.pem',
            }
        })
        self.assertIn('location ~ (^|/)\\. { return 404; }', multi)
        self.assertIn('location / { return 404; }', multi)
        self.assertNotIn('/xhttp/', multi)
        self.assertNotIn('/sub/', multi)
        self.assertNotIn('/json/', multi)
        self.assertNotIn('/clash/', multi)
        self.assertNotIn('2053', multi)
        self.assertNotIn('console-', multi)


if __name__ == '__main__':
    unittest.main()
