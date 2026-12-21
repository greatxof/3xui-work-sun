#!/usr/bin/env python3
"""Tests for Ubuntu 24.04/26.04 LTS, Debian 13, arm64 support, Nginx HTTP/2 adaptation, and v1.13.0 fixes."""
import hashlib
import json
from pathlib import Path
import sqlite3
import sys
import tempfile
import unittest
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / 'release'))
sys.path.insert(0, str(REPO_ROOT / 'scripts'))
sys.path.insert(0, str(REPO_ROOT))

import host_platform
import host_migration
import preview_nginx_packages as nginx_pkgs
import preview_transport
import preview_two_domain
import recovery_journal
import verify_release_consistency as vrc
from web.manager import nginx_integrator


class HostPlatformAndNginxTests(unittest.TestCase):
    def test_supported_os_matrix(self):
        for text, exp_id, exp_ver, machine, exp_arch in (
            ('ID=debian\nVERSION_ID="13"\nVERSION_CODENAME=trixie\n', 'debian', '13', 'x86_64', 'amd64'),
            ('ID=debian\nVERSION_ID="13"\nVERSION_CODENAME=trixie\n', 'debian', '13', 'aarch64', 'arm64'),
            ('ID=ubuntu\nVERSION_ID="24.04"\nVERSION_CODENAME=noble\n', 'ubuntu', '24.04', 'x86_64', 'amd64'),
            ('ID=ubuntu\nVERSION_ID="24.04"\nVERSION_CODENAME=noble\n', 'ubuntu', '24.04', 'aarch64', 'arm64'),
            ('ID=ubuntu\nVERSION_ID="26.04"\nVERSION_CODENAME=resolute\n', 'ubuntu', '26.04', 'x86_64', 'amd64'),
            ('ID=ubuntu\nVERSION_ID="26.04"\nVERSION_CODENAME=resolute\n', 'ubuntu', '26.04', 'aarch64', 'arm64'),
        ):
            hp = host_platform.validate_supported_host(os_release_text=text, machine=machine)
            self.assertEqual(hp.os_id, exp_id)
            self.assertEqual(hp.version_id, exp_ver)
            self.assertEqual(hp.arch, exp_arch)
            self.assertEqual(hp.xray_binary_name, f'xray-linux-{exp_arch}')

    def test_unsupported_os_and_arch_fail_closed(self):
        with self.assertRaises(RuntimeError):
            host_platform.validate_supported_host(
                os_release_text='ID=ubuntu\nVERSION_ID="22.04"\n', machine='x86_64'
            )
        with self.assertRaises(RuntimeError):
            host_platform.validate_supported_host(
                os_release_text='ID=debian\nVERSION_ID="12"\n', machine='x86_64'
            )
        with self.assertRaises(RuntimeError):
            host_platform.validate_supported_host(
                os_release_text='ID=debian\nVERSION_ID="13"\n', machine='riscv64'
            )

    def test_nginx_package_policy_per_os(self):
        self.assertTrue(nginx_pkgs.is_supported_version('1.26.3-3+deb13u11', os_id='debian', version_id='13'))
        self.assertFalse(nginx_pkgs.is_supported_version('1.26.3-3+deb13u2', os_id='debian', version_id='13'))
        self.assertTrue(nginx_pkgs.is_supported_version('1.24.0-2ubuntu7.6', os_id='ubuntu', version_id='24.04'))
        self.assertFalse(nginx_pkgs.is_supported_version('1.26.3-3+deb13u11', os_id='ubuntu', version_id='24.04'))
        self.assertTrue(nginx_pkgs.is_supported_version('1.28.0-1ubuntu2', os_id='ubuntu', version_id='26.04'))
        self.assertTrue(nginx_pkgs.is_supported_version('1.26.3-2ubuntu1', os_id='ubuntu', version_id='26.04'))

    def test_nginx_http2_adaptive_rendering(self):
        self.assertEqual(nginx_pkgs.parse_nginx_version('nginx version: nginx/1.24.0 (Ubuntu)'), (1, 24, 0))
        self.assertEqual(nginx_pkgs.parse_nginx_version('nginx version: nginx/1.26.3'), (1, 26, 3))
        self.assertFalse(nginx_pkgs.supports_http2_directive((1, 24, 0)))
        self.assertTrue(nginx_pkgs.supports_http2_directive((1, 25, 1)))
        self.assertTrue(nginx_pkgs.supports_http2_directive((1, 26, 3)))

        spec = {
            'subscription_domain': 'sub.example.com',
            'panel_path': '/panel-secret/',
            'web_port': 2053,
        }
        with mock.patch.object(nginx_pkgs, 'supports_http2_directive', return_value=False):
            rendered_24 = preview_two_domain.nginx(
                'vpn.example.com', 80, ('/etc/cert.pem', '/etc/key.pem'), None, '198.51.100.10', spec
            ).decode('utf-8')
            self.assertIn('listen 127.0.0.1:18443 ssl http2;', rendered_24)
            self.assertNotIn('http2 on;', rendered_24)
            _, _, defaults_24 = preview_transport.web_extras('vpn.example.com', '/etc/cert.pem', '/etc/key.pem')
            self.assertIn('ssl http2;', defaults_24)
            self.assertNotIn('http2 on;', defaults_24)
            multi_24 = nginx_integrator.render_multi_domain_nginx_config(
                {'vpn.example.com': {'release': '/var/www/r', 'cert': '/etc/c.pem', 'key': '/etc/k.pem'}}
            )
            self.assertIn('listen 127.0.0.1:18443 ssl http2;', multi_24)
            self.assertNotIn('http2 on;', multi_24)

        with mock.patch.object(nginx_pkgs, 'supports_http2_directive', return_value=True):
            rendered_26 = preview_two_domain.nginx(
                'vpn.example.com', 80, ('/etc/cert.pem', '/etc/key.pem'), None, '198.51.100.10', spec
            ).decode('utf-8')
            self.assertIn('listen 127.0.0.1:18443 ssl; http2 on;', rendered_26)


class MigrationAndConsistencyFixesTests(unittest.TestCase):
    def test_host_migration_heals_nginx_sha_key_and_renames_dynamic_cascade_starters(self):
        with tempfile.TemporaryDirectory() as tmp:
            tdir = Path(tmp)
            web_state = tdir / 'preview-web.json'
            nginx_conf = tdir / '3xui-work-sun-preview.conf'
            nginx_conf.write_text('# test nginx config\n', encoding='utf-8')
            expected_sha = hashlib.sha256(nginx_conf.read_bytes()).hexdigest()
            web_state.write_text(
                json.dumps({'domain': 'vpn.example.com', 'nginx': 'stale', 'nginx_sha256': expected_sha}),
                encoding='utf-8',
            )
            healed = host_migration._sync_web_state_nginx_sha(web_state, nginx_conf)
            self.assertTrue(healed)
            updated = json.loads(web_state.read_text(encoding='utf-8'))
            self.assertEqual(updated['nginx'], expected_sha)
            self.assertNotIn('nginx_sha256', updated)

            # Dynamic cascade starter rename preserves custom clients
            db_path = tdir / 'x-ui.db'
            conn = sqlite3.connect(str(db_path))
            try:
                conn.execute('CREATE TABLE clients (id INTEGER PRIMARY KEY, email TEXT)')
                conn.execute('CREATE TABLE client_traffics (id INTEGER PRIMARY KEY, email TEXT)')
                conn.execute('CREATE TABLE inbounds (id INTEGER PRIMARY KEY, settings TEXT)')
                conn.executemany(
                    'INSERT INTO clients (email) VALUES (?)',
                    [
                        ('cascade-de-hysteria2-starter',),
                        ('cascade-amneziawg31-starter',),
                        ('alice-custom',),
                    ],
                )
                conn.executemany(
                    'INSERT INTO client_traffics (email) VALUES (?)',
                    [
                        ('cascade-de-hysteria2-starter',),
                        ('cascade-amneziawg31-starter',),
                        ('alice-custom',),
                    ],
                )
                conn.execute(
                    'INSERT INTO inbounds (settings) VALUES (?)',
                    (json.dumps({'clients': [
                        {'email': 'cascade-de-hysteria2-starter', 'id': 'u1'},
                        {'email': 'cascade-amneziawg31-starter', 'id': 'u2'},
                        {'email': 'alice-custom', 'id': 'u3'},
                    ]}),),
                )
                conn.commit()
            finally:
                conn.close()

            res = host_migration.normalize_legacy_client_names(db_path, dry_run=False)
            self.assertEqual(res['status'], 'RENAMED')
            conn = sqlite3.connect(str(db_path))
            try:
                emails = {r[0] for r in conn.execute('SELECT email FROM clients').fetchall()}
            finally:
                conn.close()
            self.assertIn('starter-cascade-de-hysteria2', emails)
            self.assertIn('starter-cascade-exit-amneziawg', emails)
            self.assertIn('alice-custom', emails)

    def test_verify_installed_accepts_switched_jolymmiles_h2flow_xray(self):
        manifest_path = REPO_ROOT / 'release-manifest.json'
        manifest = json.loads(manifest_path.read_text(encoding='utf-8'))
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            prefix = root / 'opt'
            data_dir = root / 'data'
            web_dir = root / 'www'
            data_dir.mkdir(parents=True)
            (web_dir / 'releases' / 'xonix-1').mkdir(parents=True)
            xonix_src = REPO_ROOT / 'web' / 'placeholders' / 'xonix' / 'index.html'
            (web_dir / 'releases' / 'xonix-1' / 'index.html').write_bytes(xonix_src.read_bytes())
            (web_dir / 'active').symlink_to(web_dir / 'releases' / 'xonix-1')

            # Fake ELF64 amd64 jolymmiles-h2flow xray binary
            fake_xray = b'\x7fELF\x02\x01' + b'\x00' * 12 + b'\x3e\x00' + b'jolymmiles-h2flow-test'
            xray_sha = hashlib.sha256(fake_xray).hexdigest()

            # Write matching artifactFiles except xray uses switched hash
            for rel, digest in manifest['artifactFiles'].items():
                p = prefix / rel
                p.parent.mkdir(parents=True, exist_ok=True)
                if rel == 'panel/bin/xray-linux-amd64':
                    p.write_bytes(fake_xray)
                else:
                    p.write_bytes(b'placeholder-' + rel.encode('utf-8'))

            # Create minimal valid SQLite DB with all expected tables
            db_path = data_dir / 'x-ui.db'
            conn = sqlite3.connect(str(db_path))
            try:
                import release_contract as contract
                for tbl in contract.EXPECTED_APP_TABLES:
                    conn.execute(f'CREATE TABLE "{tbl}" (id INTEGER PRIMARY KEY)')
                conn.commit()
            finally:
                conn.close()

            # Write xray-core-state.json with top-level activeProfile + sha256 (live v1.12/v1.13 schema)
            recovery_journal.atomic_write_json(
                data_dir / 'xray-core-state.json',
                {'activeProfile': 'jolymmiles-h2flow', 'sha256': xray_sha},
                mode=0o600,
                embed_integrity=True,
                write_sidecar=True,
            )
            # Write installed-release.json
            recovery_journal.atomic_write_json(
                data_dir / 'installed-release.json',
                {
                    'version': manifest['version'],
                    'manifestSha256': hashlib.sha256(manifest_path.read_bytes()).hexdigest(),
                },
                mode=0o600,
                embed_integrity=True,
                write_sidecar=True,
            )

            # Patch sha256_file for non-xray placeholder files so only xray uses real sha256
            real_sha256_file = vrc.contract.sha256_file

            def fake_sha(p):
                p = Path(p)
                if p.name == 'xray-linux-amd64' or p.name == 'index.html':
                    return real_sha256_file(p)
                rel = p.relative_to(prefix).as_posix()
                return manifest['artifactFiles'].get(rel, real_sha256_file(p))

            with mock.patch.object(vrc.contract, 'sha256_file', side_effect=fake_sha):
                with mock.patch('platform.machine', return_value='x86_64'):
                    res = vrc.verify_installed(
                        manifest_path=manifest_path,
                        installed_json=data_dir / 'installed-release.json',
                        prefix=prefix,
                        data_dir=data_dir,
                        web_active=web_dir / 'active',
                        require_signature=False,
                        skip_systemd=True,
                    )
            self.assertEqual(res['status'], 'CONSISTENT')


if __name__ == '__main__':
    unittest.main()
