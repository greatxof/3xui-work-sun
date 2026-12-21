import json
import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
import sys

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT / 'release') not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / 'release'))

import host_migration as hm


def _seed_legacy_db(db_path: Path) -> None:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    with closing(sqlite3.connect(str(db_path))) as conn:
        conn.executescript(
            """
            CREATE TABLE clients (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                email TEXT UNIQUE NOT NULL,
                sub_id TEXT,
                uuid TEXT,
                wg_public_key TEXT,
                enable INTEGER DEFAULT 1
            );
            CREATE TABLE client_traffics (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                inbound_id INTEGER,
                email TEXT,
                up INTEGER DEFAULT 0,
                down INTEGER DEFAULT 0
            );
            CREATE TABLE inbound_client_ips (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                client_email TEXT,
                ips TEXT
            );
            CREATE TABLE inbounds (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                tag TEXT,
                protocol TEXT,
                port INTEGER,
                enable INTEGER DEFAULT 1,
                settings TEXT
            );
            """
        )
        clients = [
            ('preview-P1', 'sub-p1', '11111111-1111-1111-1111-111111111111', ''),
            ('preview-P0', 'sub-p0', '22222222-2222-2222-2222-222222222222', ''),
            ('preview-P3', 'sub-p3', '33333333-3333-3333-3333-333333333333', ''),
            ('h2flow-client', 'sub-h2', '44444444-4444-4444-4444-444444444444', ''),
            ('starter-amneziawg31', 'sub-awg', '', 'awg-pub-key-123'),
            ('starter-reality-vision-v6', 'sub-v6v', '55555555-5555-5555-5555-555555555555', ''),
            ('starter-xhttp-reality-v6', 'sub-v6x', '66666666-6666-6666-6666-666666666666', ''),
            ('alice@example.com', 'sub-alice', '77777777-7777-7777-7777-777777777777', ''),
        ]
        for idx, (email, sid, uid, pub) in enumerate(clients, 1):
            conn.execute(
                'INSERT INTO clients (email, sub_id, uuid, wg_public_key) VALUES (?, ?, ?, ?)',
                (email, sid, uid, pub),
            )
            conn.execute(
                'INSERT INTO client_traffics (inbound_id, email, up, down) VALUES (?, ?, ?, ?)',
                (idx, email, idx * 1000, idx * 5000),
            )
            conn.execute(
                'INSERT INTO inbound_client_ips (client_email, ips) VALUES (?, ?)',
                (email, '["198.51.100.10"]'),
            )
            settings = json.dumps({'clients': [{'id': uid or email, 'email': email, 'subId': sid}]})
            conn.execute(
                'INSERT INTO inbounds (tag, protocol, port, settings) VALUES (?, ?, ?, ?)',
                (f'IB-{idx}', 'vless', 10000 + idx, settings),
            )
        conn.commit()


class TestHostMigration(unittest.TestCase):
    def test_full_legacy_host_migration_and_client_normalization(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            # Seed legacy 3xui-pro-fork filesystem
            (root / 'opt/3xui-pro-fork/panel/bin').mkdir(parents=True)
            (root / 'opt/3xui-pro-fork/panel/x-ui').write_bytes(b'fake-x-ui')
            (root / 'opt/3xui-pro-fork/awg').mkdir(parents=True)
            (root / 'opt/3xui-pro-fork/awg/awg').write_bytes(b'fake-awg')
            (root / 'opt/3xui-work-sun/configs/systemd').mkdir(parents=True)
            (root / 'opt/3xui-work-sun/configs/systemd/3xui-work-sun.service').write_text(
                '[Unit]\nDescription=3xui-work-sun\n', encoding='utf-8'
            )

            legacy_data = root / 'var/lib/3xui-pro-fork'
            _seed_legacy_db(legacy_data / 'x-ui.db')
            (legacy_data / 'preview-panel.json').write_text(
                json.dumps({'domain': 'example.com', 'layout': {'panel_path': '/console-0123456789abcdef/'}}),
                encoding='utf-8',
            )
            (legacy_data / 'preview-web.json').write_text(
                json.dumps({'phase': 'READY', 'domain': 'example.com', 'nginx_sha256': 'old'}),
                encoding='utf-8',
            )
            (root / 'var/www/3xui-pro-fork/decoy/.well-known/acme-challenge').mkdir(parents=True)
            (root / 'var/www/3xui-pro-fork/decoy/index.html').write_text('<html>decoy</html>', encoding='utf-8')
            (root / 'var/log/3xui-pro-fork').mkdir(parents=True)

            nginx_old = root / 'etc/nginx/conf.d/3xui-pro-fork-preview.conf'
            nginx_old.parent.mkdir(parents=True)
            nginx_old.write_text(
                '# Managed by 3xui-pro-fork preview\nroot /var/www/3xui-pro-fork/decoy;\n',
                encoding='utf-8',
            )

            acme_conf = root / 'var/lib/3xui-preview-acme/config/renewal/3xui-preview.conf'
            acme_conf.parent.mkdir(parents=True)
            acme_conf.write_text(
                'webroot_path = /var/www/3xui-pro-fork/decoy,\n[[webroot_map]]\nexample.com = /var/www/3xui-pro-fork/decoy\n',
                encoding='utf-8',
            )
            renew_svc = root / 'etc/systemd/system/3xui-preview-renew.service'
            renew_svc.parent.mkdir(parents=True)
            renew_svc.write_text(
                'ExecStart=/usr/bin/flock /var/lib/3xui-pro-fork/preview-web.lock /usr/bin/certbot renew\n',
                encoding='utf-8',
            )
            (root / 'etc/systemd/system/3xui-pro-fork.service').write_text('[Unit]\n', encoding='utf-8')

            commands: list[list[str]] = []

            def fake_run(argv, *, check=True, timeout=30):
                commands.append(list(argv))
                return None

            res = hm.migrate_legacy_host(root_prefix=root, run_cmd=fake_run, skip_service_ops=False)
            self.assertEqual(res['status'], 'MIGRATED')
            self.assertTrue(res['migrated'])
            self.assertTrue(res['nginxMigrated'])
            self.assertTrue(res['acmeRenewalUpdated'])

            # Legacy directories and units must be completely gone
            self.assertFalse((root / 'opt/3xui-pro-fork').exists())
            self.assertFalse((root / 'var/lib/3xui-pro-fork').exists())
            self.assertFalse((root / 'var/www/3xui-pro-fork').exists())
            self.assertFalse((root / 'var/log/3xui-pro-fork').exists())
            self.assertFalse(nginx_old.exists())
            self.assertFalse((root / 'etc/systemd/system/3xui-pro-fork.service').exists())

            # Unified paths must exist with rewritten content
            self.assertTrue((root / 'opt/3xui-work-sun/panel/x-ui').is_file())
            self.assertTrue((root / 'opt/3xui-work-sun/awg/awg').is_file())
            nginx_new = root / 'etc/nginx/conf.d/3xui-work-sun-preview.conf'
            self.assertTrue(nginx_new.is_file())
            self.assertIn('/var/www/3xui-work-sun/decoy', nginx_new.read_text(encoding='utf-8'))
            self.assertNotIn('3xui-pro-fork', acme_conf.read_text(encoding='utf-8'))
            self.assertIn('/var/lib/3xui-work-sun/preview-web.lock', renew_svc.read_text(encoding='utf-8'))

            # Verify client renames preserved UUID, keys, subId, traffic, and custom users
            new_db = root / 'var/lib/3xui-work-sun/x-ui.db'
            with closing(sqlite3.connect(str(new_db))) as conn:
                rows = dict(conn.execute('SELECT email, uuid FROM clients').fetchall())
                self.assertEqual(rows['starter-vless-xhttp-tls'], '11111111-1111-1111-1111-111111111111')
                self.assertEqual(rows['starter-vless-reality-xhttp'], '22222222-2222-2222-2222-222222222222')
                self.assertEqual(rows['starter-vless-reality-vision'], '33333333-3333-3333-3333-333333333333')
                self.assertEqual(rows['starter-vless-xhttp-h2flow'], '44444444-4444-4444-4444-444444444444')
                self.assertIn('starter-amneziawg', rows)
                self.assertIn('starter-vless-reality-vision-v6', rows)
                self.assertIn('starter-vless-reality-xhttp-v6', rows)
                self.assertIn('alice@example.com', rows)
                self.assertNotIn('preview-P1', rows)
                self.assertNotIn('h2flow-client', rows)

                tr = dict(conn.execute('SELECT email, down FROM client_traffics').fetchall())
                self.assertEqual(tr['starter-vless-xhttp-tls'], 5000)
                self.assertEqual(tr['alice@example.com'], 40000)

            # Second run must be idempotent ALREADY_UNIFIED
            res2 = hm.migrate_legacy_host(root_prefix=root, run_cmd=fake_run, skip_service_ops=False)
            self.assertEqual(res2['status'], 'ALREADY_UNIFIED')
            self.assertFalse(res2['migrated'])

    def test_migration_rollback_on_service_start_failure(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / 'opt/3xui-pro-fork/panel').mkdir(parents=True)
            (root / 'opt/3xui-pro-fork/panel/x-ui').write_bytes(b'xui')
            (root / 'opt/3xui-work-sun/configs/systemd').mkdir(parents=True)
            (root / 'opt/3xui-work-sun/configs/systemd/3xui-work-sun.service').write_text('[Unit]\n', encoding='utf-8')
            _seed_legacy_db(root / 'var/lib/3xui-pro-fork/x-ui.db')
            nginx_old = root / 'etc/nginx/conf.d/3xui-pro-fork-preview.conf'
            nginx_old.parent.mkdir(parents=True)
            nginx_old.write_text('root /var/www/3xui-pro-fork/decoy;\n', encoding='utf-8')
            (root / 'etc/systemd/system/3xui-pro-fork.service').parent.mkdir(parents=True)
            (root / 'etc/systemd/system/3xui-pro-fork.service').write_text('[Unit]\n', encoding='utf-8')

            restarted_legacy = []

            def failing_run(argv, *, check=True, timeout=30):
                if argv[:3] == ['systemctl', 'enable', '--now']:
                    raise RuntimeError('simulated systemd start failure')
                if argv == ['systemctl', 'start', '3xui-pro-fork.service']:
                    restarted_legacy.append(True)
                return None

            with self.assertRaises(hm.HostMigrationError):
                hm.migrate_legacy_host(root_prefix=root, run_cmd=failing_run, skip_service_ops=False)

            # Rollback must restore legacy nginx conf, keep legacy paths, and restart legacy service
            self.assertTrue(nginx_old.is_file())
            self.assertFalse((root / 'etc/nginx/conf.d/3xui-work-sun-preview.conf').exists())
            self.assertTrue((root / 'var/lib/3xui-pro-fork/x-ui.db').is_file())
            self.assertTrue(restarted_legacy)

    def test_migration_syncs_live_xray_binary_and_rewrites_xray_core_state_integrity(self):
        import recovery_journal

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            # Pre-existing /opt/3xui-work-sun/panel with stale upstream Xray binary
            dst_xray = root / 'opt/3xui-work-sun/panel/bin/xray-linux-amd64'
            dst_xray.parent.mkdir(parents=True)
            dst_xray.write_bytes(b'upstream-xray-26.11.9')

            # Legacy /opt/3xui-pro-fork/panel with live switched jolymmiles Xray binary
            src_xray = root / 'opt/3xui-pro-fork/panel/bin/xray-linux-amd64'
            src_xray.parent.mkdir(parents=True)
            src_xray.write_bytes(b'jolymmiles-xray-26.11.10-1249')
            (root / 'opt/3xui-pro-fork/panel/x-ui').write_bytes(b'fake-x-ui')

            (root / 'opt/3xui-work-sun/configs/systemd').mkdir(parents=True)
            (root / 'opt/3xui-work-sun/configs/systemd/3xui-work-sun.service').write_text('[Unit]\n', encoding='utf-8')
            _seed_legacy_db(root / 'var/lib/3xui-pro-fork/x-ui.db')

            # Pre-existing /var/lib/3xui-work-sun/xray-core-state.json with legacy 3xui-pro-fork paths
            state_path = root / 'var/lib/3xui-work-sun/xray-core-state.json'
            state_path.parent.mkdir(parents=True, exist_ok=True)
            recovery_journal.atomic_write_json(
                state_path,
                {
                    'activeProfile': 'jolymmiles-h2flow',
                    'binaryPath': '/opt/3xui-pro-fork/panel/bin/xray-linux-amd64',
                    'configPath': '/opt/3xui-pro-fork/panel/bin/config.json',
                    'service': '3xui-pro-fork.service',
                    'version': '26.11.10-1249',
                },
                mode=0o600,
                embed_integrity=True,
                write_sidecar=True,
            )

            res = hm.migrate_legacy_host(root_prefix=root, skip_service_ops=True)
            self.assertEqual(res['status'], 'MIGRATED')
            self.assertIn('panel/bin/xray-linux-amd64', res['optDirs'])
            self.assertEqual(dst_xray.read_bytes(), b'jolymmiles-xray-26.11.10-1249')

            # Rewritten xray-core-state.json must have 3xui-work-sun paths AND valid integrity digest
            verified = recovery_journal.read_verified_json(state_path, require_private=False)
            self.assertEqual(verified['binaryPath'], '/opt/3xui-work-sun/panel/bin/xray-linux-amd64')
            self.assertEqual(verified['configPath'], '/opt/3xui-work-sun/panel/bin/config.json')
            self.assertEqual(verified['service'], '3xui-work-sun.service')
            self.assertNotIn('3xui-pro-fork', json.dumps(verified))


if __name__ == '__main__':
    unittest.main()
