"""Comprehensive unit, CLI, and bash tests for standardized backups and one-click rollback."""
from contextlib import closing
import json
import os
from pathlib import Path
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import unittest

REPO_ROOT = Path(__file__).resolve().parents[2]
RELEASE_DIR = REPO_ROOT / 'release'
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))
if str(RELEASE_DIR) not in sys.path:
    sys.path.insert(0, str(RELEASE_DIR))

import panel_rollback as pr  # noqa: E402
import work_sun_cli  # noqa: E402


def _fake_elf64_amd64(tag: bytes) -> bytes:
    header = bytearray(64)
    header[0:6] = b'\x7fELF\x02\x01'
    header[6] = 1
    header[16:18] = b'\x02\x00'
    header[18:20] = b'\x3e\x00'
    return bytes(header) + tag


def _seed_sqlite_db(path: Path, remark: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with closing(sqlite3.connect(path)) as conn:
        conn.execute('CREATE TABLE IF NOT EXISTS inbounds (id INTEGER PRIMARY KEY, remark TEXT, port INTEGER)')
        conn.execute('INSERT OR REPLACE INTO inbounds (id, remark, port) VALUES (1, ?, 10443)', (remark,))
        conn.commit()


def _read_remark(path: Path) -> str:
    with closing(sqlite3.connect(path)) as conn:
        row = conn.execute('SELECT remark FROM inbounds WHERE id = 1').fetchone()
        return str(row[0]) if row else ''


def _find_bash() -> str:
    for cand in (
        shutil.which('bash'),
        r'C:\Program Files\Git\bin\bash.exe',
        r'C:\Program Files\Git\usr\bin\bash.exe',
    ):
        if cand and Path(cand).is_file():
            if os.name == 'nt' and cand.lower().endswith(r'\windows\system32\bash.exe'):
                continue
            return cand
    raise RuntimeError('GNU bash is required')


class PanelRollbackTests(unittest.TestCase):
    def _setup_fake_host(self, root: Path):
        opt_panel = root / 'opt' / '3xui-pro-fork'
        opt_ws = root / 'opt' / '3xui-work-sun'
        data_dir = root / 'var' / 'lib' / '3xui-pro-fork'
        state_dir = root / 'var' / 'lib' / '3xui-work-sun'
        backup_root = root / 'root' / 'backups' / '3xui-work-sun'
        legacy_parent = root / 'root' / 'backups'
        legacy_root = root / 'root'
        for d in (opt_panel / 'panel' / 'bin', opt_ws / 'panel', data_dir, state_dir, backup_root):
            d.mkdir(parents=True, exist_ok=True)

        cfg = opt_panel / 'panel' / 'bin' / 'config.json'
        cfg.write_text(
            json.dumps({
                'log': {'loglevel': 'warning'},
                'inbounds': [],
                'outbounds': [{'protocol': 'freedom', 'tag': 'direct'}],
            }),
            encoding='utf-8',
        )
        xray_bin = opt_panel / 'panel' / 'bin' / 'xray-linux-amd64'
        xray_bin.write_bytes(_fake_elf64_amd64(b'xray-v26.11.10'))
        return {
            'opt_panel': opt_panel,
            'opt_ws': opt_ws,
            'data_dir': data_dir,
            'state_dir': state_dir,
            'backup_root': backup_root,
            'legacy_parent': legacy_parent,
            'legacy_root': legacy_root,
            'cfg': cfg,
            'xray_bin': xray_bin,
        }

    def test_full_install_backup_upgrade_rollback_cycle(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            env = self._setup_fake_host(root)

            # v1.2.1 installed state
            v1_bin = _fake_elf64_amd64(b'panel-v1.2.1')
            (env['opt_panel'] / 'panel' / 'x-ui').write_bytes(v1_bin)
            (env['opt_ws'] / 'panel' / 'x-ui').write_bytes(v1_bin)
            _seed_sqlite_db(env['data_dir'] / 'x-ui.db', '🇩🇪 VLESS-v1.2.1')
            (env['state_dir'] / 'installed-release.json').write_text(
                json.dumps({'version': 'v1.2.1'}),
                encoding='utf-8',
            )

            cmds = []

            def fake_run_cmd(args, **_kwargs):
                cmd = list(args)
                cmds.append(cmd)
                return subprocess.CompletedProcess(cmd, 0, stdout='v1.2.1\n', stderr='')

            snap = pr.create_backup_snapshot(
                version='v1.2.1',
                backup_root=env['backup_root'],
                opt_panel=env['opt_panel'],
                opt_work_sun=env['opt_ws'],
                data_dir=env['data_dir'],
                state_dir=env['state_dir'],
                run_cmd_fn=fake_run_cmd,
                arch='amd64',
            )
            self.assertEqual(snap['status'], 'BACKUP_CREATED')
            self.assertTrue(snap['id'].endswith('-v1.2.1'))

            # Simulate upgrade to v1.3.0 + stale -wal/-shm files
            v2_bin = _fake_elf64_amd64(b'panel-v1.3.0')
            (env['opt_panel'] / 'panel' / 'x-ui').write_bytes(v2_bin)
            (env['opt_ws'] / 'panel' / 'x-ui').write_bytes(v2_bin)
            _seed_sqlite_db(env['data_dir'] / 'x-ui.db', '🇩🇪 VLESS-v1.3.0-mutated')
            (env['data_dir'] / 'x-ui.db-wal').write_bytes(b'stale-wal')
            (env['data_dir'] / 'x-ui.db-shm').write_bytes(b'stale-shm')
            (env['state_dir'] / 'installed-release.json').write_text(
                json.dumps({'version': 'v1.3.0'}),
                encoding='utf-8',
            )

            # Dry-run validates without mutating live files
            dry = pr.execute_rollback(
                dry_run=True,
                backup_root=env['backup_root'],
                legacy_backup_parent=env['legacy_parent'],
                legacy_root_dir=env['legacy_root'],
                opt_panel=env['opt_panel'],
                opt_work_sun=env['opt_ws'],
                data_dir=env['data_dir'],
                state_dir=env['state_dir'],
                config_path=env['cfg'],
                xray_bin=env['xray_bin'],
                expected_arch='amd64',
                run_cmd_fn=fake_run_cmd,
            )
            self.assertEqual(dry['status'], 'DRY_RUN_OK')
            self.assertEqual(dry['checks']['dbIntegrity'], 'ok')
            self.assertEqual((env['opt_panel'] / 'panel' / 'x-ui').read_bytes(), v2_bin)

            # Real rollback restores v1.2.1 binary in both paths, DB, cleans wal/shm, creates pre-rollback snapshot
            rb = pr.execute_rollback(
                yes=True,
                backup_root=env['backup_root'],
                legacy_backup_parent=env['legacy_parent'],
                legacy_root_dir=env['legacy_root'],
                opt_panel=env['opt_panel'],
                opt_work_sun=env['opt_ws'],
                data_dir=env['data_dir'],
                state_dir=env['state_dir'],
                service='3xui-pro-fork.service',
                config_path=env['cfg'],
                xray_bin=env['xray_bin'],
                expected_arch='amd64',
                run_cmd_fn=fake_run_cmd,
            )
            self.assertEqual(rb['status'], 'ROLLED_BACK')
            self.assertEqual(rb['restoredBackup'], snap['id'])
            self.assertEqual((env['opt_panel'] / 'panel' / 'x-ui').read_bytes(), v1_bin)
            self.assertEqual((env['opt_ws'] / 'panel' / 'x-ui').read_bytes(), v1_bin)
            self.assertEqual(_read_remark(env['data_dir'] / 'x-ui.db'), '🇩🇪 VLESS-v1.2.1')
            self.assertFalse((env['data_dir'] / 'x-ui.db-wal').exists())
            self.assertFalse((env['data_dir'] / 'x-ui.db-shm').exists())
            self.assertTrue(Path(rb['preRollbackSnapshot']).is_dir())
            self.assertIn(['systemctl', 'stop', '3xui-pro-fork.service'], cmds)
            self.assertIn(['systemctl', 'start', '3xui-pro-fork.service'], cmds)
            self.assertIn(['systemctl', 'is-active', '--quiet', '3xui-pro-fork.service'], cmds)
            self.assertTrue(any(c[1:3] == ['run', '-test'] for c in cmds))

            inst = json.loads((env['state_dir'] / 'installed-release.json').read_text(encoding='utf-8'))
            self.assertEqual(inst['version'], 'v1.2.1')

    def test_discovers_standard_and_legacy_backups(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            env = self._setup_fake_host(root)

            std_dir = env['backup_root'] / '20261201T024146Z-v1.2.1'
            (std_dir / 'panel').mkdir(parents=True)
            (std_dir / 'panel' / 'x-ui').write_bytes(_fake_elf64_amd64(b'std'))
            _seed_sqlite_db(std_dir / 'x-ui.db', 'std')

            leg1 = env['legacy_parent'] / '3xui-work-sun-v1.1.0-20261130T094742Z'
            leg1.mkdir(parents=True)
            _seed_sqlite_db(leg1 / 'x-ui.db', 'leg1')

            leg2 = env['legacy_root'] / 'backup-xui-20261129T010101Z'
            leg2.mkdir(parents=True)
            _seed_sqlite_db(leg2 / 'x-ui.db', 'leg2')

            # xray-* backups must be excluded from panel rollback discovery
            (env['backup_root'] / 'xray-20261201T000000Z-abcd').mkdir(parents=True)

            discovered = pr.discover_backups(
                backup_root=env['backup_root'],
                legacy_backup_parent=env['legacy_parent'],
                legacy_root_dir=env['legacy_root'],
            )
            ids = {item['id']: item for item in discovered}
            self.assertIn('20261201T024146Z-v1.2.1', ids)
            self.assertEqual(ids['20261201T024146Z-v1.2.1']['format'], 'standard')
            self.assertIn('3xui-work-sun-v1.1.0-20261130T094742Z', ids)
            self.assertEqual(ids['3xui-work-sun-v1.1.0-20261130T094742Z']['format'], 'legacy')
            self.assertIn('backup-xui-20261129T010101Z', ids)
            self.assertNotIn('xray-20261201T000000Z-abcd', ids)

    def test_refuses_corrupt_sqlite_and_path_traversal(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            env = self._setup_fake_host(root)

            live_bin = _fake_elf64_amd64(b'live-untouched')
            (env['opt_panel'] / 'panel' / 'x-ui').write_bytes(live_bin)
            _seed_sqlite_db(env['data_dir'] / 'x-ui.db', 'live-db-untouched')

            bad_dir = env['backup_root'] / '20261201T010000Z-v1.2.0'
            (bad_dir / 'panel').mkdir(parents=True)
            (bad_dir / 'panel' / 'x-ui').write_bytes(_fake_elf64_amd64(b'old-bin'))
            (bad_dir / 'x-ui.db').write_bytes(b'NOT-A-VALID-SQLITE-DATABASE')

            with self.assertRaises(pr.RollbackError):
                pr.execute_rollback(
                    backup_id='20261201T010000Z-v1.2.0',
                    yes=True,
                    backup_root=env['backup_root'],
                    legacy_backup_parent=env['legacy_parent'],
                    legacy_root_dir=env['legacy_root'],
                    opt_panel=env['opt_panel'],
                    opt_work_sun=env['opt_ws'],
                    data_dir=env['data_dir'],
                    state_dir=env['state_dir'],
                    expected_arch='amd64',
                )
            self.assertEqual((env['opt_panel'] / 'panel' / 'x-ui').read_bytes(), live_bin)
            self.assertEqual(_read_remark(env['data_dir'] / 'x-ui.db'), 'live-db-untouched')

            for bad_id in ('../escape', '/etc/passwd', 'a/b', 'bad id'):
                with self.assertRaises(pr.RollbackError):
                    pr.validate_backup_id(bad_id)

    def test_cli_and_quick_install_rollback_flags(self):
        parser = work_sun_cli.build_parser()
        args = parser.parse_args(['rollback', '--to', '20261201T024146Z-v1.2.1', '--dry-run', '--json'])
        self.assertEqual((args.section, args.backup_id, args.dry_run, args.json), ('rollback', '20261201T024146Z-v1.2.1', True, True))

        bash_bin = _find_bash()
        script = REPO_ROOT / 'quick-install.sh'
        res_rb = subprocess.run(
            [bash_bin, str(script), '--rollback', '20261201T024146Z-v1.2.1', '--dry-run'],
            capture_output=True, text=True,
        )
        self.assertEqual(res_rb.returncode, 0, res_rb.stderr)
        payload_rb = json.loads(res_rb.stdout)
        self.assertEqual(payload_rb['mode'], 'rollback')
        self.assertEqual(payload_rb['rollbackTarget'], '20261201T024146Z-v1.2.1')

        res_list = subprocess.run(
            [bash_bin, str(script), '--list-backups', '--dry-run'],
            capture_output=True, text=True,
        )
        self.assertEqual(res_list.returncode, 0, res_list.stderr)
        self.assertEqual(json.loads(res_list.stdout)['mode'], 'list-backups')


if __name__ == '__main__':
    unittest.main()
