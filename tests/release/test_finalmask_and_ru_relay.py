"""Unit tests for `3xui-work-sun security finalmask` and `--role ru-relay`."""
from __future__ import annotations

from contextlib import closing
import json
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'release'))

import finalmask_presets as fm
import ru_relay
import work_sun_cli as cli


class FinalMaskTests(unittest.TestCase):
    def test_build_presets_and_udphop_validation(self):
        self.assertIsNone(fm.build_finalmask('none'))
        m1 = fm.build_finalmask('tlshello-6-98')
        self.assertEqual(m1['tcp'][0]['settings']['length'], '6-98')
        m2 = fm.build_finalmask('tlshello-0-len', udphop_range='24443-24493')
        self.assertEqual(m2['tcp'][0]['settings']['length'], '1-3')
        self.assertEqual(m2['udp'][0]['type'], 'udphop')
        self.assertEqual(m2['udp'][0]['settings']['mode'], 'intervalRemote')
        self.assertEqual(m2['udp'][0]['settings']['remotePorts'], '24443-24493')
        self.assertNotIn('port', m2['udp'][0]['settings'])

        for bad in ('invalid', '50000-40000', '20-30', '29170-29180', '41190-41200', '51810-51830'):
            with self.assertRaises(fm.FinalMaskError):
                fm.validate_udphop_range(bad)

    def test_apply_status_and_clear_finalmask_in_sqlite(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            db = root / 'x-ui.db'
            with closing(sqlite3.connect(db)) as conn:
                conn.execute('CREATE TABLE settings (key TEXT PRIMARY KEY, value TEXT)')
                conn.commit()

            with mock.patch.object(fm.path_safety, 'safe_confined_path', side_effect=lambda p, **kw: Path(p)):
                res = fm.apply_finalmask(
                    'tlshello-6-98',
                    udphop_range='24443-24493',
                    db_path=db,
                    backup_root=root / 'backups',
                    restart=True,
                    run_cmd=lambda argv: subprocess.CompletedProcess(argv, 0, '', ''),
                )
                self.assertEqual(res['status'], 'changed')
                st = fm.get_status(db_path=db)
                self.assertTrue(st['enabled'])
                self.assertEqual(st['preset'], 'tlshello-6-98')
                self.assertEqual(st['subJsonFinalMask']['udp'][0]['settings']['mode'], 'intervalRemote')
                self.assertEqual(st['subJsonFinalMask']['udp'][0]['settings']['remotePorts'], '24443-24493')
                self.assertNotIn('port', st['subJsonFinalMask']['udp'][0]['settings'])

                # Idempotent re-apply
                res2 = fm.apply_finalmask(
                    'tlshello-6-98',
                    udphop_range='24443-24493',
                    db_path=db,
                    backup_root=root / 'backups',
                    restart=False,
                )
                self.assertEqual(res2['status'], 'unchanged')

                # Clear
                res3 = fm.apply_finalmask('none', db_path=db, backup_root=root / 'backups', restart=False)
                self.assertEqual(res3['status'], 'changed')
                st2 = fm.get_status(db_path=db)
                self.assertFalse(st2['enabled'])
                self.assertEqual(st2['preset'], 'none')

    def test_migrate_legacy_udphop_finalmask_and_strict_noop(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            db = root / 'x-ui.db'
            backups = root / 'backups'
            with closing(sqlite3.connect(db)) as conn:
                conn.execute('CREATE TABLE settings (key TEXT PRIMARY KEY, value TEXT)')
                conn.commit()

            with mock.patch.object(fm.path_safety, 'safe_confined_path', side_effect=lambda p, **kw: Path(p)):
                # 1. Absent subJsonFinalMask -> strict NOOP with zero backups created
                res_empty = fm.migrate_legacy_udphop_finalmask(db_path=db, backup_root=backups)
                self.assertEqual(res_empty['status'], 'NOOP')
                self.assertFalse(res_empty['migrated'])
                self.assertFalse(backups.exists())

                # 2. Already modern udphop -> strict NOOP with zero backups created
                modern = json.dumps({
                    'udp': [{'type': 'udphop', 'settings': {'mode': 'intervalRemote', 'remotePorts': '24443-24493', 'interval': '30-60'}}]
                })
                with closing(sqlite3.connect(db)) as conn:
                    conn.execute("INSERT INTO settings (key, value) VALUES ('subJsonFinalMask', ?)", (modern,))
                    conn.commit()
                res_modern = fm.migrate_legacy_udphop_finalmask(db_path=db, backup_root=backups)
                self.assertEqual(res_modern['status'], 'NOOP')
                self.assertFalse(res_modern['migrated'])
                self.assertFalse(backups.exists())

                # 3. Legacy udphop with 'port' -> migrates with backup, then second call is NOOP
                legacy = json.dumps({
                    'udp': [{'type': 'udphop', 'settings': {'port': '24443-24493', 'interval': '30-60'}}]
                })
                with closing(sqlite3.connect(db)) as conn:
                    conn.execute("UPDATE settings SET value = ? WHERE key = 'subJsonFinalMask'", (legacy,))
                    conn.commit()
                res_mig = fm.migrate_legacy_udphop_finalmask(db_path=db, backup_root=backups)
                self.assertEqual(res_mig['status'], 'MIGRATED')
                self.assertTrue(res_mig['migrated'])
                self.assertTrue(Path(res_mig['backup']).is_file())
                st = fm.get_status(db_path=db)
                udp_settings = st['subJsonFinalMask']['udp'][0]['settings']
                self.assertEqual(udp_settings['mode'], 'intervalRemote')
                self.assertEqual(udp_settings['remotePorts'], '24443-24493')
                self.assertNotIn('port', udp_settings)

                backup_count = len(list(backups.iterdir()))
                res_again = fm.migrate_legacy_udphop_finalmask(db_path=db, backup_root=backups)
                self.assertEqual(res_again['status'], 'NOOP')
                self.assertEqual(len(list(backups.iterdir())), backup_count)

    def test_cli_parses_security_finalmask_commands(self):
        parser = cli.build_parser()
        a1 = parser.parse_args(['security', 'finalmask', 'list', '--json'])
        self.assertEqual((a1.section, a1.action, a1.fm_action), ('security', 'finalmask', 'list'))
        a2 = parser.parse_args(['security', 'finalmask', 'apply', 'tlshello-6-98', '--udphop-range', '24443-24493', '--dry-run'])
        self.assertEqual(a2.preset, 'tlshello-6-98')
        self.assertEqual(a2.udphop_range, '24443-24493')
        a3 = parser.parse_args(['security', 'finalmask', 'clear', '--no-restart'])
        self.assertEqual(a3.fm_action, 'clear')


class RuRelayTests(unittest.TestCase):
    def test_render_dualstack_tcp_and_udp_stream_config(self):
        cfg = ru_relay.render_stream_config(
            domain='ru1.example.com',
            sub_domain='sub.example.com',
            upstream='vpn.example.com:443',
            listen_v4='203.0.113.10',
            listen_v6='2001:db8::2',
            relay_udp_443=True,
        )
        self.assertIn('ru1.example.com vpn.example.com:443;', cfg)
        self.assertIn('sub.example.com vpn.example.com:443;', cfg)
        self.assertIn('listen 203.0.113.10:443; ssl_preread on;', cfg)
        self.assertIn('listen [2001:db8::2]:443; ssl_preread on;', cfg)
        self.assertIn('listen 203.0.113.10:443 udp; proxy_pass vpn.example.com:443;', cfg)
        self.assertIn('listen [2001:db8::2]:443 udp; proxy_pass vpn.example.com:443;', cfg)

    def test_rejects_invalid_upstream_and_rolls_back_on_nginx_failure(self):
        with self.assertRaises(ru_relay.RuRelayError):
            ru_relay.validate_host_port('bad;host:443')
        with self.assertRaises(ru_relay.RuRelayError):
            ru_relay.validate_host_port('vpn.example.com:99999')

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            conf = root / '99-3xui-ru-relay-stream.conf'
            state = root / 'ru-relay-state.json'
            # Dry-run succeeds without touching disk
            dry = ru_relay.install_ru_relay(
                domain='ru1.example.com',
                upstream='vpn.example.com:443',
                stream_conf=conf,
                state_file=state,
                dry_run=True,
            )
            self.assertEqual(dry['status'], 'DRY_RUN_OK')
            self.assertFalse(conf.exists())

            # Failed nginx -t removes written file
            with self.assertRaises(ru_relay.RuRelayError):
                ru_relay.install_ru_relay(
                    domain='ru1.example.com',
                    upstream='vpn.example.com:443',
                    stream_conf=conf,
                    state_file=state,
                    which_fn=lambda name: '/usr/sbin/' + name,
                    run_fn=lambda argv: subprocess.CompletedProcess(argv, 1, '', 'syntax error'),
                )
            self.assertFalse(conf.exists())

            # Successful install writes conf + state
            ok = ru_relay.install_ru_relay(
                domain='ru1.example.com',
                upstream='vpn.example.com:443',
                stream_conf=conf,
                state_file=state,
                which_fn=lambda name: '/usr/sbin/' + name,
                run_fn=lambda argv: subprocess.CompletedProcess(argv, 0, '', ''),
            )
            self.assertEqual(ok['status'], 'INSTALLED')
            self.assertTrue(conf.is_file())
            self.assertEqual(json.loads(state.read_text(encoding='utf-8'))['role'], 'ru-relay')


if __name__ == '__main__':
    unittest.main()
