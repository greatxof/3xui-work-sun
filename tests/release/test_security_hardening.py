"""Unit tests for release/security_hardening.py and clean-install endpoint randomization."""
from __future__ import annotations

import hashlib
import ipaddress
import json
from pathlib import Path
import re
import sqlite3
import subprocess
import sys
import tempfile
import unittest

REPO_ROOT = Path(__file__).resolve().parents[2]
RELEASE_DIR = REPO_ROOT / 'release'
if str(RELEASE_DIR) not in sys.path:
    sys.path.insert(0, str(RELEASE_DIR))

import security_hardening as sec  # noqa: E402

LOOPBACK = str(ipaddress.IPv4Address(0x7F000001))


def _seed_db(
    db_path: Path,
    *,
    web_port: str = '2053',
    sub_path: str = '/sub/',
    sub_json_path: str = '/json/',
) -> None:
    conn = sqlite3.connect(str(db_path))
    conn.execute('CREATE TABLE settings (id INTEGER PRIMARY KEY, key TEXT, value TEXT)')
    conn.execute('CREATE TABLE inbounds (id INTEGER PRIMARY KEY, port INTEGER)')
    conn.executemany(
        'INSERT INTO settings (key, value) VALUES (?, ?)',
        [
            ('webPort', web_port),
            ('webBasePath', '/console-0123456789abcdef0123456789abcdef/'),
            ('subPath', sub_path),
            ('subURI', f'https://sub.example.test{sub_path}'),
            ('subJsonPath', sub_json_path),
            ('subJsonURI', f'https://sub.example.test{sub_json_path}'),
            ('subClashRules', f'https://sub.example.test{sub_path}roscomvpn/mihomo-default.yaml'),
        ],
    )
    conn.executemany('INSERT INTO inbounds (id, port) VALUES (?, ?)', [(1, 8443), (2, 19441), (4, 51820)])
    conn.commit()
    conn.close()


def _sample_nginx_conf(web_port: int = 2053, sub_path: str = '/sub/', sub_json_path: str = '/json/') -> str:
    return (
        '# Managed by 3xui-pro-fork preview; strict two-domain mode.\n'
        'server {\n'
        '    location ^~ /xhttp/ { grpc_pass grpc://' + LOOPBACK + ':19441; }\n'
        '    location ^~ /console-0123456789abcdef0123456789abcdef/ {\n'
        f'        proxy_pass http://{LOOPBACK}:{web_port};\n'
        '    }\n'
        '}\n'
        'server {\n'
        f'    location ^~ {sub_path} {{\n'
        f'        proxy_pass http://{LOOPBACK}:2096;\n'
        '    }\n'
        f'    location ^~ {sub_json_path} {{\n'
        f'        proxy_pass http://{LOOPBACK}:2096;\n'
        '    }\n'
        '}\n'
    )


class SecurityHardeningTests(unittest.TestCase):
    def test_random_generators_respect_formats_and_reserved_ports(self):
        for _ in range(10):
            port = sec.generate_random_web_port(probe_fn=lambda p: p not in (20000, 20001))
            self.assertGreaterEqual(port, sec.WEB_PORT_MIN)
            self.assertLessEqual(port, sec.WEB_PORT_MAX)
            self.assertNotIn(port, sec.RESERVED_PORTS)
            self.assertRegex(sec.generate_random_sub_path(), r'^/sub-[0-9a-f]{12}/$')
            self.assertRegex(sec.generate_random_sub_json_path(), r'^/json-[0-9a-f]{12}/$')

    def test_nginx_patch_is_idempotent_and_preserves_other_upstreams(self):
        orig = _sample_nginx_conf()
        patched = sec.patch_nginx_config_text(
            orig,
            old_web_port=2053,
            new_web_port=45123,
            old_sub_path='/sub/',
            new_sub_path='/sub-a1b2c3d4e5f6/',
            old_sub_json_path='/json/',
            new_sub_json_path='/json-0f1e2d3c4b5a/',
        )
        self.assertIn(f'proxy_pass http://{LOOPBACK}:45123;', patched)
        self.assertIn(f'grpc_pass grpc://{LOOPBACK}:19441;', patched)
        self.assertIn(f'proxy_pass http://{LOOPBACK}:2096;', patched)
        self.assertIn('location ^~ /console-0123456789abcdef0123456789abcdef/ {', patched)
        self.assertIn('location ^~ /sub-a1b2c3d4e5f6/ {', patched)
        self.assertIn('location ^~ /json-0f1e2d3c4b5a/ {', patched)
        self.assertNotIn(f'proxy_pass http://{LOOPBACK}:2053;', patched)

    def test_harden_endpoints_dry_run_live_and_idempotent(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            db_path = root / 'x-ui.db'
            nginx_conf = root / '3xui-pro-fork-preview.conf'
            backup_root = root / 'backups'
            panel_state = root / 'preview-panel.json'
            web_state = root / 'preview-web.json'

            _seed_db(db_path)
            orig_nginx = _sample_nginx_conf()
            nginx_conf.write_text(orig_nginx, encoding='utf-8')
            panel_state.write_text(
                json.dumps({'domain': 'vpn.example.test', 'layout': {'panel_path': '/console-x/'}}),
                encoding='utf-8',
            )
            web_state.write_text(
                json.dumps({
                    'nginx': hashlib.sha256(orig_nginx.encode('utf-8')).hexdigest(),
                    'subscriptions': {'port': 2096, 'paths': ['/sub/', '/json/', '/clash/']},
                }),
                encoding='utf-8',
            )

            dry = sec.harden_endpoints(
                db_path=db_path,
                nginx_conf=nginx_conf,
                backup_root=backup_root,
                state_dir=root,
                dry_run=True,
                probe_fn=lambda _p: True,
            )
            self.assertEqual(dry['status'], 'dry_run')
            self.assertTrue(dry['changed'])
            # Dry-run must leave DB and Nginx untouched.
            self.assertEqual(nginx_conf.read_text(encoding='utf-8'), orig_nginx)

            calls: list[list[str]] = []

            def fake_run(argv: list[str]) -> subprocess.CompletedProcess:
                calls.append(argv)
                return subprocess.CompletedProcess(argv, 0, '', '')

            res = sec.harden_endpoints(
                db_path=db_path,
                nginx_conf=nginx_conf,
                backup_root=backup_root,
                state_dir=root,
                dry_run=False,
                probe_fn=lambda _p: True,
                run_cmd=fake_run,
                wait_port_fn=lambda _p: None,
            )
            self.assertEqual(res['status'], 'changed')
            self.assertTrue(res['changed'])
            self.assertIn('subClashRules', res['roscomvpnRewritten'])
            self.assertEqual(
                calls,
                [
                    ['nginx', '-t'],
                    ['systemctl', 'restart', '3xui-pro-fork.service'],
                    ['systemctl', 'reload', 'nginx'],
                ],
            )

            new_port = res['changes']['webPort']['to']
            new_sub = res['changes']['subPath']['to']
            new_json = res['changes']['subJsonPath']['to']
            self.assertNotEqual(new_port, 2053)
            self.assertRegex(new_sub, r'^/sub-[0-9a-f]{12}/$')
            self.assertRegex(new_json, r'^/json-[0-9a-f]{12}/$')

            conn = sqlite3.connect(str(db_path))
            vals = dict(conn.execute('SELECT key, value FROM settings').fetchall())
            conn.close()
            self.assertEqual(vals['webPort'], str(new_port))
            self.assertEqual(vals['subPath'], new_sub)
            self.assertEqual(vals['subJsonPath'], new_json)
            self.assertEqual(vals['subURI'], f'https://sub.example.test{new_sub}')
            self.assertEqual(vals['subJsonURI'], f'https://sub.example.test{new_json}')
            self.assertEqual(vals['subClashRules'], f'https://sub.example.test{new_sub}roscomvpn/mihomo-default.yaml')

            new_nginx_bytes = nginx_conf.read_bytes()
            wdata = json.loads(web_state.read_text(encoding='utf-8'))
            self.assertEqual(wdata['nginx'], hashlib.sha256(new_nginx_bytes).hexdigest())
            self.assertEqual(wdata['subscriptions']['paths'], [new_sub, new_json, '/clash/'])

            # Second invocation is already_hardened no-op.
            again = sec.harden_endpoints(
                db_path=db_path,
                nginx_conf=nginx_conf,
                backup_root=backup_root,
                state_dir=root,
                dry_run=False,
                probe_fn=lambda _p: True,
                run_cmd=fake_run,
                wait_port_fn=lambda _p: None,
            )
            self.assertEqual(again['status'], 'already_hardened')
            self.assertFalse(again['changed'])

    def test_rollback_on_nginx_test_failure(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            db_path = root / 'x-ui.db'
            nginx_conf = root / '3xui-pro-fork-preview.conf'
            backup_root = root / 'backups'
            _seed_db(db_path)
            orig_nginx = _sample_nginx_conf()
            nginx_conf.write_text(orig_nginx, encoding='utf-8')

            def fail_nginx_t(argv: list[str]) -> subprocess.CompletedProcess:
                if argv == ['nginx', '-t']:
                    return subprocess.CompletedProcess(argv, 1, '', 'syntax error')
                return subprocess.CompletedProcess(argv, 0, '', '')

            with self.assertRaisesRegex(sec.SecurityHardeningError, 'nginx -t failed'):
                sec.harden_endpoints(
                    db_path=db_path,
                    nginx_conf=nginx_conf,
                    backup_root=backup_root,
                    state_dir=root,
                    probe_fn=lambda _p: True,
                    run_cmd=fail_nginx_t,
                    wait_port_fn=lambda _p: None,
                )

            self.assertEqual(nginx_conf.read_text(encoding='utf-8'), orig_nginx)
            conn = sqlite3.connect(str(db_path))
            vals = dict(conn.execute('SELECT key, value FROM settings').fetchall())
            conn.close()
            self.assertEqual(vals['webPort'], '2053')
            self.assertEqual(vals['subPath'], '/sub/')

    def test_rollback_restores_db_and_nginx_when_restart_fails(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            db_path = root / 'x-ui.db'
            nginx_conf = root / '3xui-pro-fork-preview.conf'
            backup_root = root / 'backups'
            _seed_db(db_path)
            orig_nginx = _sample_nginx_conf()
            nginx_conf.write_text(orig_nginx, encoding='utf-8')

            def fail_restart(argv: list[str]) -> subprocess.CompletedProcess:
                if argv[:2] == ['systemctl', 'restart'] and not hasattr(fail_restart, 'failed_once'):
                    fail_restart.failed_once = True
                    return subprocess.CompletedProcess(argv, 1, '', 'restart failed')
                return subprocess.CompletedProcess(argv, 0, '', '')

            with self.assertRaisesRegex(sec.SecurityHardeningError, 'rolled back'):
                sec.harden_endpoints(
                    db_path=db_path,
                    nginx_conf=nginx_conf,
                    backup_root=backup_root,
                    state_dir=root,
                    probe_fn=lambda _p: True,
                    run_cmd=fail_restart,
                    wait_port_fn=lambda _p: None,
                )

            self.assertEqual(nginx_conf.read_text(encoding='utf-8'), orig_nginx)
            conn = sqlite3.connect(str(db_path))
            vals = dict(conn.execute('SELECT key, value FROM settings').fetchall())
            conn.close()
            self.assertEqual(vals['webPort'], '2053')
            self.assertEqual(vals['subPath'], '/sub/')
            self.assertEqual(vals['subJsonPath'], '/json/')

    def test_top_level_bin_wrapper_dispatches_security_harden_endpoints(self):
        with tempfile.TemporaryDirectory() as td:
            db_path = Path(td) / 'x-ui.db'
            _seed_db(db_path)
            wrapper = REPO_ROOT / 'bin' / '3xui-work-sun'
            proc = subprocess.run(
                [sys.executable, str(wrapper), 'security', 'harden-endpoints', '--dry-run', '--json', '--db-path', str(db_path)],
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            payload = json.loads(proc.stdout)
            self.assertEqual(payload['status'], 'dry_run')
            self.assertTrue(payload['changed'])


if __name__ == '__main__':
    unittest.main()
