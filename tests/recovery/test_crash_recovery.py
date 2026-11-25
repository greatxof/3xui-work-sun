"""Unit tests for H02 crash recovery journals, integrity checks, and SQLite verification."""
from contextlib import closing
import json
import os
from pathlib import Path
import sqlite3
import sys
import tempfile
import unittest

RELEASE_DIR = Path(__file__).resolve().parents[2] / 'release'
if str(RELEASE_DIR) not in sys.path:
    sys.path.insert(0, str(RELEASE_DIR))

import backup_candidate as backup
import recovery_journal as rj


def _make_sqlite_db(path, mode=0o600):
    with closing(sqlite3.connect(path)) as db:
        db.execute('PRAGMA journal_mode=WAL')
        db.execute('CREATE TABLE settings (id INTEGER PRIMARY KEY AUTOINCREMENT, key TEXT, value TEXT)')
        db.execute("INSERT INTO settings (key, value) VALUES ('webListen', '127.0.0.1')")
        db.commit()
    if os.name == 'posix':
        path.chmod(mode)


class CrashRecoveryJournalTests(unittest.TestCase):
    def test_atomic_write_and_read_verified_json_roundtrip(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            if os.name == 'posix':
                root.chmod(0o700)
            target = root / 'update-journal.json'
            payload = {'schema': 1, 'phase': 'STAGING', 'live_mutated': False}
            rj.atomic_write_json(target, payload, mode=0o600, embed_integrity=True, write_sidecar=True)

            loaded = rj.read_verified_json(
                target,
                require_private=True,
                require_integrity=True,
                allowed_phases={'STAGING', 'READY'},
            )
            self.assertEqual(loaded['phase'], 'STAGING')
            self.assertIn('_integrity', loaded)
            self.assertTrue(rj.integrity_sidecar_path(target).is_file())
            if os.name == 'posix':
                self.assertEqual(target.stat().st_mode & 0o777, 0o600)

    def test_corrupted_truncated_or_unknown_phase_fails_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            if os.name == 'posix':
                root.chmod(0o700)
            target = root / 'update-journal.json'

            # Truncated JSON
            target.write_text('{"phase": "STAG', encoding='utf-8')
            if os.name == 'posix':
                target.chmod(0o600)
            with self.assertRaisesRegex(rj.RecoveryRequiredError, '^RECOVERY_REQUIRED:'):
                rj.read_verified_json(target)

            # Unknown phase
            rj.atomic_write_json(target, {'phase': 'BOGUS_PHASE'}, mode=0o600)
            with self.assertRaisesRegex(rj.RecoveryRequiredError, 'unknown or unsupported phase'):
                rj.read_verified_json(target, allowed_phases={'READY', 'STAGING'})

            # Tampered payload without updating sidecar
            rj.atomic_write_json(target, {'phase': 'READY'}, mode=0o600, embed_integrity=True, write_sidecar=True)
            tampered = json.loads(target.read_text(encoding='utf-8'))
            tampered['phase'] = 'STAGING'
            target.write_text(json.dumps(tampered, indent=2) + '\n', encoding='utf-8')
            with self.assertRaisesRegex(rj.RecoveryRequiredError, 'RECOVERY_REQUIRED:'):
                rj.read_verified_json(target, require_integrity=True)

    @unittest.skipUnless(os.name == 'posix' and os.geteuid() == 0, 'requires POSIX root permissions')
    def test_refuses_symlinks_and_non_private_permissions(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            root.chmod(0o700)
            real_file = root / 'real.json'
            real_file.write_text('{"phase":"READY"}', encoding='utf-8')
            real_file.chmod(0o644)
            with self.assertRaisesRegex(rj.RecoveryRequiredError, 'private permissions'):
                rj.read_verified_json(real_file, require_private=True)

            real_file.chmod(0o600)
            link_file = root / 'link.json'
            link_file.symlink_to(real_file)
            with self.assertRaisesRegex(rj.RecoveryRequiredError, 'symlink'):
                rj.read_verified_json(link_file, require_private=True)
            with self.assertRaisesRegex(rj.RecoveryRequiredError, 'symlink'):
                rj.atomic_write_json(link_file, {'phase': 'READY'})

    def test_sqlite_integrity_detection(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            db_path = root / 'x-ui.db'
            _make_sqlite_db(db_path)
            self.assertTrue(rj.validate_sqlite_integrity(db_path))

            corrupt = root / 'corrupt.db'
            corrupt.write_bytes(b'not a sqlite database at all')
            with self.assertRaisesRegex(rj.RecoveryRequiredError, 'SQLite integrity failure'):
                rj.validate_sqlite_integrity(corrupt)

            # Corrupt database B-tree payload while keeping header
            raw = bytearray(db_path.read_bytes())
            for idx in range(len(raw) // 2, len(raw)):
                raw[idx] ^= 0xFF
            bad_btree = root / 'bad_btree.db'
            bad_btree.write_bytes(bytes(raw))
            with self.assertRaisesRegex(rj.RecoveryRequiredError, 'SQLite integrity failure'):
                rj.validate_sqlite_integrity(bad_btree)

    def test_inspect_distinguishes_update_reconcile_ready_and_never_auto_rollbacks_ready(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            if os.name == 'posix':
                root.chmod(0o700)
            data_dir = root / 'data'
            data_dir.mkdir(mode=0o700)
            _make_sqlite_db(data_dir / 'x-ui.db')

            for name in ('preview-panel.json', 'preview-panel-inbounds.json', 'preview-vpn-inbounds.json', 'preview-web.json'):
                rj.atomic_write_json(data_dir / name, {'phase': 'READY'}, mode=0o600)

            report = rj.inspect_system_recovery(data_dir)
            self.assertEqual(report['overall_status'], 'READY')
            self.assertFalse(report['recovery_required'])
            self.assertEqual(report['sqlite_status'], 'OK')

            # READY journal must NEVER be rolled back by recovery helper.
            res = rj.recover_unfinished_journal(data_dir / 'preview-panel-inbounds.json')
            self.assertEqual(res['status'], 'PRESERVED_READY')
            self.assertEqual(rj.read_verified_json(data_dir / 'preview-panel-inbounds.json')['phase'], 'READY')

            # Interrupted update in STAGING (pre-live)
            staging_dir = root / 'stage1'
            staging_dir.mkdir(mode=0o700)
            (staging_dir / 'bin').write_text('staged', encoding='utf-8')
            rj.atomic_write_json(
                data_dir / 'update-journal.json',
                {'phase': 'STAGING', 'live_mutated': False, 'staging_dir': str(staging_dir)},
                mode=0o600,
                embed_integrity=True,
            )
            upd_report = rj.inspect_system_recovery(data_dir)
            self.assertEqual(upd_report['overall_status'], 'INTERRUPTED_UPDATE')
            self.assertTrue(upd_report['interrupted_update'])
            self.assertFalse(upd_report['interrupted_reconcile'])
            self.assertFalse(upd_report['recovery_required'])

            # Idempotent cleanup of pre-live STAGING update
            import shutil
            cleanup = rj.recover_unfinished_journal(
                data_dir / 'update-journal.json',
                staging_cleanup_fn=lambda d: shutil.rmtree(d['staging_dir'], ignore_errors=True),
            )
            self.assertEqual(cleanup['status'], 'RECOVERED_PRE_LIVE')
            self.assertEqual(cleanup['to_phase'], 'ROLLED_BACK')
            self.assertFalse(staging_dir.exists())
            # Second call is idempotent
            cleanup2 = rj.recover_unfinished_journal(data_dir / 'update-journal.json')
            self.assertEqual(cleanup2['status'], 'ALREADY_TERMINAL')

            # Interrupted reconcile in VERIFYING with live_mutated=False
            (data_dir / 'update-journal.json').unlink()
            rj.integrity_sidecar_path(data_dir / 'update-journal.json').unlink()
            rj.atomic_write_json(
                data_dir / 'reconcile-journal.json',
                {'phase': 'VERIFYING', 'live_mutated': False},
                mode=0o600,
                embed_integrity=True,
            )
            rec_report = rj.inspect_system_recovery(data_dir)
            self.assertEqual(rec_report['overall_status'], 'INTERRUPTED_RECONCILE')
            self.assertTrue(rec_report['interrupted_reconcile'])
            self.assertFalse(rec_report['recovery_required'])
            rec_cleanup = rj.recover_unfinished_journal(data_dir / 'reconcile-journal.json')
            self.assertEqual(rec_cleanup['to_phase'], 'ABORTED_CLEAN')

            # Unconfirmed live mutation during DEPLOYING -> fails closed to RECOVERY_REQUIRED
            rj.atomic_write_json(
                data_dir / 'update-journal.json',
                {'phase': 'DEPLOYING', 'live_mutated': True, 'backup': str(root / 'missing-backup')},
                mode=0o600,
                embed_integrity=True,
            )
            fail_report = rj.inspect_system_recovery(data_dir)
            self.assertEqual(fail_report['overall_status'], 'RECOVERY_REQUIRED')
            self.assertTrue(fail_report['recovery_required'])
            with self.assertRaisesRegex(rj.RecoveryRequiredError, 'RECOVERY_REQUIRED:'):
                rj.recover_unfinished_journal(data_dir / 'update-journal.json')
            self.assertEqual(rj.read_verified_json(data_dir / 'update-journal.json')['phase'], 'RECOVERY_REQUIRED')

    @unittest.skipUnless(os.name == 'posix' and os.geteuid() == 0, 'requires POSIX root permissions')
    def test_inspect_verifies_real_backup_snapshots(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            root.chmod(0o700)
            data_dir = root / 'data'
            data_dir.mkdir(mode=0o700)
            _make_sqlite_db(data_dir / 'x-ui.db')
            comp = root / 'x-ui'
            comp.write_text('bin', encoding='utf-8')
            comp.chmod(0o700)
            unit = root / 'unit.service'
            unit.write_text('[Unit]\n', encoding='utf-8')
            unit.chmod(0o644)
            snap = backup.create_backup(
                backup_root=root / 'backups',
                database=data_dir / 'x-ui.db',
                awg_dir=None,
                components={'panel/x-ui': comp},
                units={'panel.service': unit},
                versions={'panel': '3.11.0-work-sun'},
                require_awg_files=False,
            )
            rj.atomic_write_json(
                data_dir / 'update-journal.json',
                {'phase': 'READY', 'backup': str(snap)},
                mode=0o600,
            )
            rep = rj.inspect_system_recovery(data_dir, backup_root=root / 'backups')
            self.assertEqual(rep['overall_status'], 'READY')
            self.assertEqual(rep['backups'][0]['status'], 'VERIFIED')


if __name__ == '__main__':
    unittest.main()
