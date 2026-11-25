"""Tests for H04 9-stage safe_updater.py: signature, pins, dry-run, rollback, and recovery."""
from contextlib import closing
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[2]
RELEASE_DIR = REPO_ROOT / 'release'
SCRIPTS_DIR = REPO_ROOT / 'scripts'
for p in (RELEASE_DIR, SCRIPTS_DIR):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

import generate_release_manifest as gen_manifest
import recovery_journal as rj
import release_contract as contract
import safe_updater as su
import upgrade_candidate as ownership


def _make_elf64_payload(tag_bytes):
    # Valid ELF64 little-endian x86_64 header (e_machine == 0x003e) + custom body
    header = bytearray(64)
    header[0:6] = b'\x7fELF\x02\x01'
    header[6] = 1
    header[16:18] = b'\x02\x00'
    header[18:20] = b'\x3e\x00'
    return bytes(header) + tag_bytes


def _gen_ed25519_keypair(outside_dir):
    ssl_exe = contract.find_openssl_binary()
    priv = outside_dir / 'signing-priv.pem'
    pub = outside_dir / 'signing-pub.pem'
    if ssl_exe:
        subprocess.run([ssl_exe, 'genpkey', '-algorithm', 'Ed25519', '-out', str(priv)], check=True, capture_output=True)
        subprocess.run([ssl_exe, 'pkey', '-in', str(priv), '-pubout', '-out', str(pub)], check=True, capture_output=True)
    else:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from cryptography.hazmat.primitives import serialization
        key = Ed25519PrivateKey.generate()
        priv.write_bytes(key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
        ))
        pub.write_bytes(key.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        ))
    return priv, pub


def _make_sqlite_db(path):
    with closing(sqlite3.connect(path)) as db:
        db.execute('PRAGMA journal_mode=WAL')
        db.execute('CREATE TABLE settings (id INTEGER PRIMARY KEY AUTOINCREMENT, key TEXT, value TEXT)')
        db.execute("INSERT INTO settings (key, value) VALUES ('webListen', '127.0.0.1')")
        db.commit()
    if os.name == 'posix':
        path.chmod(0o600)


class SafeUpdaterTests(unittest.TestCase):
    def _build_fixture(self, root, *, tamper_sig=False, tamper_sha=False, bad_version=False):
        key_dir = root / 'keys'
        key_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        priv, pub = _gen_ed25519_keypair(key_dir)

        prefix = root / 'opt' / '3xui-work-sun'
        data_dir = root / 'var' / 'lib' / '3xui-pro-fork'
        ws_dir = root / 'var' / 'lib' / '3xui-work-sun'
        backup_root = root / 'var' / 'backups' / '3xui-pro-fork'
        staging_root = ws_dir / 'staging'
        systemd_dir = root / 'etc' / 'systemd' / 'system'
        nginx_conf = root / 'etc' / 'nginx' / 'conf.d' / '3xui-pro-fork-preview.conf'
        web_root = root / 'var' / 'www' / '3xui-work-sun'

        for d, m in (
            (prefix, 0o700),
            (data_dir, 0o700),
            (ws_dir, 0o700),
            (backup_root, 0o700),
            (systemd_dir, 0o755),
            (nginx_conf.parent, 0o755),
            (web_root / 'releases' / 'xonix-1', 0o755),
        ):
            d.mkdir(mode=m, parents=True, exist_ok=True)

        _make_sqlite_db(data_dir / 'x-ui.db')
        for j in ('preview-panel.json', 'preview-panel-inbounds.json', 'preview-vpn-inbounds.json', 'preview-web.json'):
            rj.atomic_write_json(data_dir / j, {'phase': 'READY'}, mode=0o600)

        nginx_conf.write_text('# old nginx config\n', encoding='utf-8')
        nginx_conf.chmod(0o644)
        (web_root / 'releases' / 'xonix-1' / 'index.html').write_text('<html>xonix</html>', encoding='utf-8')
        (web_root / 'active').symlink_to(web_root / 'releases' / 'xonix-1')
        rj.atomic_write_json(ws_dir / 'web-state.json', {'activeSite': 'xonix'}, mode=0o600)
        (systemd_dir / '3xui-work-sun.service').write_text('[Unit]\nDescription=old\n', encoding='utf-8')
        (systemd_dir / '3xui-work-sun.service').chmod(0o644)

        # Populate current installed binaries
        old_contents = {}
        for rel, (_, mode, is_elf) in su.ARTIFACT_TARGETS.items():
            dst = prefix / rel
            dst.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
            raw = _make_elf64_payload(b'OLD-' + rel.encode()) if is_elf else (b'OLD-DATA-' + rel.encode())
            dst.write_bytes(raw)
            dst.chmod(mode)
            old_contents[rel] = raw

        # Populate new bundle
        bundle_dir = root / 'bundle'
        new_contents = {}
        artifact_hashes = {}
        for rel, (_, mode, is_elf) in su.ARTIFACT_TARGETS.items():
            src = bundle_dir / rel
            src.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
            raw = _make_elf64_payload(b'NEW-' + rel.encode()) if is_elf else (b'NEW-DATA-' + rel.encode())
            src.write_bytes(raw)
            src.chmod(mode)
            new_contents[rel] = raw
            artifact_hashes[rel] = contract.sha256_bytes(raw)

        # Build manifest with pinned versions (mocking PINNED_FILES check for synthetic test binaries)
        manifest = {
            'schemaVersion': 1,
            'project': contract.PROJECT_NAME,
            'version': '3.11.0-work-sun.2',
            'releaseStatus': 'RELEASED',
            'generatedAtUtc': '2026-11-24T10:00:00Z',
            'git': {
                'repository': contract.GIT_REPOSITORY,
                'sourceCommit': 'a' * 40,
                'buildCommit': 'a' * 40,
                'branch': 'main',
            },
            'compiler': {'go': 'go1.27.3', 'node': 'none', 'python': 'Python 3.13'},
            'components': {
                'x-ui': {'version': '3.11.0-work-sun.2', 'sha256': artifact_hashes['panel/x-ui'], 'binaryPath': 'panel/x-ui'},
                'xray': {'version': '26.11.99' if bad_version else '26.11.9', 'sha256': artifact_hashes['panel/bin/xray-linux-amd64'], 'binaryPath': 'panel/bin/xray-linux-amd64'},
                'amneziawg-go': {'version': '3.1.20260828', 'sha256': artifact_hashes['awg/amneziawg-go'], 'binaryPath': 'awg/amneziawg-go'},
                'awg': {'version': '3.1.20260812', 'sha256': artifact_hashes['awg/awg'], 'binaryPath': 'awg/awg'},
                'nginx': {
                    'version': '1.26.3-3+deb13u11',
                    'packages': {
                        k: {'arch': v[0], 'sha256': v[1]}
                        for k, v in contract._nginx_pkgs.PACKAGES.items()
                    },
                },
            },
            'artifactFiles': artifact_hashes,
            'webPlaceholders': {'registrySha256': '0' * 64, 'defaultSite': 'xonix', 'sites': {}},
            'databaseSchema': {
                'schemaVersion': 1,
                'engine': 'sqlite',
                'tableCount': len(contract.EXPECTED_SQLITE_TABLES),
                'appTables': list(contract.EXPECTED_APP_TABLES),
                'systemTables': ['sqlite_sequence'],
                'tables': list(contract.EXPECTED_SQLITE_TABLES),
                'schemaFingerprint': contract.compute_schema_fingerprint(),
            },
            'signature': {
                'algorithm': 'Ed25519',
                'publicKeyPath': contract.DEFAULT_SIGNING_PUBKEY_REL,
                'signatureFile': 'release-manifest.json.sig',
            },
        }
        mpath = bundle_dir / 'release-manifest.json'
        mbytes = (json.dumps(manifest, indent=2, sort_keys=True) + '\n').encode('utf-8')
        mpath.write_bytes(mbytes)
        sig_bytes = contract.sign_ed25519(mbytes, priv)
        if tamper_sig:
            mutated = bytearray(sig_bytes)
            mutated[0] ^= 0x01
            sig_bytes = bytes(mutated)
        spath = bundle_dir / 'release-manifest.json.sig'
        spath.write_bytes(sig_bytes)

        if tamper_sha:
            (bundle_dir / 'panel/x-ui').write_bytes(_make_elf64_payload(b'CORRUPTED'))

        cmds = []

        def fake_probe(_prefix, _backup):
            return {
                'os_id': 'debian',
                'version_id': '13',
                'arch': 'x86_64',
                'systemd': True,
                'disk_free_bytes': 4 * 1024 * 1024 * 1024,
                'ram_available_bytes': 1024 * 1024 * 1024,
            }

        def fake_cmd(args, *, timeout=30):
            cmds.append(list(args))
            return mock.Mock(returncode=0, stdout='', stderr='')

        return {
            'prefix': prefix,
            'data_dir': data_dir,
            'ws_dir': ws_dir,
            'backup_root': backup_root,
            'staging_root': staging_root,
            'systemd_dir': systemd_dir,
            'nginx_conf': nginx_conf,
            'web_root': web_root,
            'pub': pub,
            'bundle_dir': bundle_dir,
            'old_contents': old_contents,
            'new_contents': new_contents,
            'fake_probe': fake_probe,
            'fake_cmd': fake_cmd,
            'cmds': cmds,
        }

    def _updater(self, fx, health_fn=None):
        return su.SafeUpdater(
            prefix=fx['prefix'],
            data_dir=fx['data_dir'],
            work_sun_state_dir=fx['ws_dir'],
            backup_root=fx['backup_root'],
            staging_root=fx['staging_root'],
            systemd_dir=fx['systemd_dir'],
            nginx_conf=fx['nginx_conf'],
            web_root=fx['web_root'],
            pubkey_path=fx['pub'],
            system_probe_fn=fx['fake_probe'],
            run_cmd_fn=fx['fake_cmd'],
            health_check_fn=health_fn or (lambda ctx: None),
        )

    @unittest.skipUnless(os.name == 'posix' and os.geteuid() == 0, 'requires POSIX root backup permissions')
    def test_all_9_stages_happy_path_with_real_ed25519(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            root.chmod(0o700)
            fx = self._build_fixture(root)
            updater = self._updater(fx)
            result = updater.run_update(fx['bundle_dir'])
            self.assertEqual(result['status'], 'COMPLETE')
            self.assertEqual(result['phase'], 'READY')
            self.assertEqual(result['stages'], ['CHECK', 'VERIFY', 'BACKUP', 'DRY_RUN', 'STAGING', 'TEST', 'DEPLOY', 'VERIFY_POST', 'COMPLETE'])
            for rel, expected in fx['new_contents'].items():
                self.assertEqual((fx['prefix'] / rel).read_bytes(), expected)
            self.assertEqual(rj.read_verified_json(updater.journal_path)['phase'], 'READY')
            self.assertEqual(rj.read_verified_json(updater.installed_release_path)['version'], '3.11.0-work-sun.2')
            # Verify backup includes nginx & active placeholder metadata
            bdir = Path(result['backup'])
            self.assertTrue((bdir / 'extras/nginx/3xui-pro-fork-preview.conf').is_file())
            self.assertTrue((bdir / 'extras/web/active-placeholder.json').is_file())

    def test_signature_tamper_sha_mismatch_and_bad_pin_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            if os.name == 'posix':
                root.chmod(0o700)
            fx1 = self._build_fixture(root / 'sig', tamper_sig=True)
            with self.assertRaises(contract.SignatureVerificationError):
                self._updater(fx1).run_update(fx1['bundle_dir'])
            for rel, old in fx1['old_contents'].items():
                self.assertEqual((fx1['prefix'] / rel).read_bytes(), old)

            fx2 = self._build_fixture(root / 'sha', tamper_sha=True)
            with self.assertRaisesRegex(contract.ManifestValidationError, 'SHA256 mismatch'):
                self._updater(fx2).run_update(fx2['bundle_dir'])

            fx3 = self._build_fixture(root / 'ver', bad_version=True)
            with self.assertRaisesRegex(contract.ManifestValidationError, 'pinned version mismatch'):
                self._updater(fx3).run_update(fx3['bundle_dir'])

    def test_dirty_recovery_required_journal_and_dry_run_make_zero_mutations(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            if os.name == 'posix':
                root.chmod(0o700)
            fx = self._build_fixture(root)
            updater = self._updater(fx)

            # Dry run makes zero mutations
            dry = updater.run_update(fx['bundle_dir'], dry_run=True)
            self.assertEqual(dry['status'], 'DRY_RUN_OK')
            self.assertFalse(updater.journal_path.exists())
            self.assertEqual(list(fx['backup_root'].iterdir()), [])
            for rel, old in fx['old_contents'].items():
                self.assertEqual((fx['prefix'] / rel).read_bytes(), old)

            # Dirty RECOVERY_REQUIRED journal blocks update
            rj.atomic_write_json(fx['data_dir'] / 'preview-panel-inbounds.json', {'phase': 'RECOVERY_REQUIRED'}, mode=0o600)
            with self.assertRaisesRegex(rj.RecoveryRequiredError, 'RECOVERY_REQUIRED:'):
                updater.run_update(fx['bundle_dir'])

    @unittest.skipUnless(os.name == 'posix' and os.geteuid() == 0, 'requires POSIX root backup permissions')
    def test_post_deploy_health_failure_triggers_safe_rollback_restoring_exact_bytes(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            root.chmod(0o700)
            fx = self._build_fixture(root)

            calls = []

            def failing_health(ctx):
                calls.append(ctx['mode'])
                if ctx['mode'] == 'post_deploy_verify':
                    raise RuntimeError('simulated post-deploy panel crash')

            updater = self._updater(fx, health_fn=failing_health)
            with self.assertRaises(su.SafeRollbackSucceededError) as caught:
                updater.run_update(fx['bundle_dir'])

            self.assertEqual(calls, ['post_deploy_verify', 'rollback_verify'])
            self.assertEqual(caught.exception.result['phase'], 'ROLLED_BACK')
            self.assertEqual(rj.read_verified_json(updater.journal_path)['phase'], 'ROLLED_BACK')
            for rel, old in fx['old_contents'].items():
                self.assertEqual((fx['prefix'] / rel).read_bytes(), old)

    @unittest.skipUnless(os.name == 'posix' and os.geteuid() == 0, 'requires POSIX root backup permissions')
    def test_rollback_failure_transitions_to_recovery_required_preserving_backup(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            root.chmod(0o700)
            fx = self._build_fixture(root)

            def always_fail(ctx):
                raise RuntimeError('simulated persistent service failure')

            updater = self._updater(fx, health_fn=always_fail)
            with self.assertRaisesRegex(rj.RecoveryRequiredError, 'RECOVERY_REQUIRED:'):
                updater.run_update(fx['bundle_dir'])

            journal = rj.read_verified_json(updater.journal_path)
            self.assertEqual(journal['phase'], 'RECOVERY_REQUIRED')
            self.assertTrue(Path(journal['backup']).is_dir())

    @unittest.skipUnless(os.name == 'posix' and os.geteuid() == 0, 'requires POSIX root backup permissions')
    def test_interrupted_update_recovery_and_explicit_backup_restore(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            root.chmod(0o700)
            fx = self._build_fixture(root)
            updater = self._updater(fx)

            # Create a pre-update verified backup
            bkp = updater.stage_backup(json.loads((fx['bundle_dir'] / 'release-manifest.json').read_text(encoding='utf-8')))
            bpath = bkp['backup_path']

            # Simulate interrupted pre-live STAGING update
            sdir = fx['staging_root'] / 'run-1'
            sdir.mkdir(mode=0o700, parents=True)
            (sdir / 'junk').write_text('x', encoding='utf-8')
            rj.atomic_write_json(
                updater.journal_path,
                {
                    'schema': 1,
                    'phase': 'STAGING',
                    'live_mutated': False,
                    'staging_dir': str(sdir),
                    'backup': str(bpath),
                },
                mode=0o600,
                embed_integrity=True,
            )
            status = updater.recover_status()
            self.assertEqual(status['overall_status'], 'INTERRUPTED_UPDATE')
            resumed = updater.resume_interrupted()
            self.assertEqual(resumed['status'], 'RECOVERED_PRE_LIVE')
            self.assertFalse(sdir.exists())

            # Simulate interrupted live DEPLOYING update -> fails closed to RECOVERY_REQUIRED
            rj.atomic_write_json(
                updater.journal_path,
                {
                    'schema': 1,
                    'phase': 'DEPLOYING',
                    'live_mutated': True,
                    'backup': str(bpath),
                },
                mode=0o600,
                embed_integrity=True,
            )
            with self.assertRaisesRegex(rj.RecoveryRequiredError, 'RECOVERY_REQUIRED:'):
                updater.resume_interrupted()
            self.assertEqual(rj.read_verified_json(updater.journal_path)['phase'], 'RECOVERY_REQUIRED')

            # Explicit backup restore requires --confirm-restore
            with self.assertRaisesRegex(su.SafeUpdateError, 'confirm-restore'):
                updater.restore_backup_explicit(bpath.name, confirm=False)
            # Mutate live file and restore explicitly
            (fx['prefix'] / 'panel/x-ui').write_bytes(b'corrupted-live')
            restored = updater.restore_backup_explicit(bpath.name, confirm=True)
            self.assertEqual(restored['status'], 'RESTORED_FROM_BACKUP')
            self.assertEqual((fx['prefix'] / 'panel/x-ui').read_bytes(), fx['old_contents']['panel/x-ui'])


if __name__ == '__main__':
    unittest.main()
