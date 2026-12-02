"""Unit tests for release/router_export.py (MikroTik RouterOS 7 .rsc)."""
from __future__ import annotations

import base64
import json
import os
from pathlib import Path
import sqlite3
import sys
import tempfile
import unittest

REPO_ROOT = Path(__file__).resolve().parents[2]
RELEASE_DIR = REPO_ROOT / 'release'
if str(RELEASE_DIR) not in sys.path:
    sys.path.insert(0, str(RELEASE_DIR))

import router_export  # noqa: E402


def _fake_wg_key(seed: int) -> str:
    raw = bytearray(os.urandom(32))
    raw[0] = (raw[0] & 248) | (seed & 7)
    raw[31] = (raw[31] & 127) | 64
    return base64.b64encode(bytes(raw)).decode('ascii')


class RouterExportTests(unittest.TestCase):
    def _seed_db(self, db_path: Path) -> None:
        server_priv = _fake_wg_key(1)
        client_priv = _fake_wg_key(2)
        conn = sqlite3.connect(str(db_path))
        conn.execute(
            'CREATE TABLE inbounds (id INTEGER PRIMARY KEY, tag TEXT, remark TEXT, listen TEXT, port INTEGER, protocol TEXT, settings TEXT, share_addr_strategy TEXT, share_addr TEXT)'
        )
        conn.execute('CREATE TABLE settings (id INTEGER PRIMARY KEY, key TEXT, value TEXT)')
        settings = {
            'secretKey': server_priv,
            'mtu': 1420,
            'clients': [
                {
                    'email': 'client-one\n; /system reset-configuration',
                    'privateKey': client_priv,
                    'preSharedKey': _fake_wg_key(3),
                    'allowedIPs': ['10.89.8.2/32'],
                    'keepAlive': 25,
                }
            ],
        }
        conn.execute(
            'INSERT INTO inbounds (id, tag, remark, listen, port, protocol, settings) VALUES (?, ?, ?, ?, ?, ?, ?)',
            (4, 'WIREGUARD', 'WG "inject" $cmd', '0.0.0.0', 51820, 'wireguard', json.dumps(settings)),
        )
        conn.execute(
            'INSERT INTO inbounds (id, tag, remark, listen, port, protocol, settings) VALUES (?, ?, ?, ?, ?, ?, ?)',
            (5, 'AMNEZIAWG-3.1', 'AWG', '0.0.0.0', 29177, 'amneziawg', '{}'),
        )
        conn.execute("INSERT INTO settings (key, value) VALUES ('webDomain', 'vpn.example.com')")
        conn.commit()
        conn.close()

    def test_mikrotik_full_only_and_injection_protection(self):
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            db_path = td_path / 'x-ui.db'
            out_path = td_path / 'wg-full.rsc'
            self._seed_db(db_path)

            res_full = router_export.export_router_profile(
                inbound_id=4,
                client_selector='0',
                target='mikrotik',
                db_path=db_path,
                out_path=out_path,
            )
            script = res_full['script']
            self.assertEqual(res_full['mode'], 'full')
            self.assertTrue(out_path.is_file())
            self.assertIn('persistent-keepalive=25s', script)
            self.assertIn(':local endpointIp [:resolve "vpn.example.com"]', script)
            self.assertIn('/ip route add dst-address=($endpointIp . "/32") gateway=$wanGw routing-table=main', script)
            self.assertIn('/routing table add name=vpn-wg fib', script)
            self.assertIn('dst-address-list=!vpn-bypass-list action=mark-routing new-routing-mark=vpn-wg', script)
            self.assertNotIn('list=vpn-route-list', script)
            self.assertNotIn('\n/system reset-configuration', script)
            self.assertNotIn('$cmd', script)

            with self.assertRaises(router_export.RouterExportError):
                router_export.export_router_profile(
                    inbound_id=4,
                    client_selector='0',
                    target='mikrotik',
                    mode='split',
                    db_path=db_path,
                )

            # AmneziaWG refuses MikroTik .rsc cleanly.
            with self.assertRaises(router_export.RouterExportError):
                router_export.export_router_profile(inbound_id=5, target='mikrotik', db_path=db_path)


if __name__ == '__main__':
    unittest.main()
