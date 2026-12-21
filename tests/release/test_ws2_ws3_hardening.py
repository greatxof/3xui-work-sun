"""Unit tests for WS-2 (:443 camouflage, UDP 443 Hysteria2, Alt-Svc) and WS-3 (Anti-16KB XHTTP, SubSortIndex)."""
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

import inbound_h2flow as h2flow
import preview_panel_inbounds as native
import preview_transport as transport
import preview_two_domain as two
import security_hardening as sec
import sub_sort_order as sort_order
import udp_443_redirect as udp443
import upgrade_candidate as ownership
import xhttp_hardening as xhttp


MAIN = 'vpn.example.com'
SUB = 'sub.example.com'
SPEC = {
    'subscription_domain': SUB,
    'p0_port': 8443,
    'p3_port': 9443,
    'subscription_port': 2096,
    'panel_path': '/console-0123456789abcdef/',
    'xhttp_path': '/assets/stream-0123456789ab/',
}


class Ws3XhttpHardeningTests(unittest.TestCase):
    def test_generate_and_validate_xhttp_path(self):
        path = xhttp.generate_xhttp_path()
        self.assertRegex(path, xhttp.RANDOM_XHTTP_PATH_RE)
        self.assertEqual(xhttp.validate_xhttp_path(path), path)
        self.assertFalse(xhttp.is_legacy_path(path))
        self.assertTrue(xhttp.is_legacy_path('/xhttp/'))
        with self.assertRaises(xhttp.XhttpHardeningError):
            xhttp.validate_xhttp_path('/bad path/')

    def test_apply_anti_16kb_modes_and_preserves_operator_overrides(self):
        stream_up = xhttp.apply_anti_16kb({'path': '/assets/stream-aabbccddeeff/', 'mode': 'stream-up'})
        self.assertEqual(stream_up['xPaddingBytes'], '100-1000')
        self.assertEqual(stream_up['scStreamUpServerSecs'], '20-80')
        self.assertEqual(stream_up['xmux']['maxConcurrency'], '16-32')
        self.assertEqual(stream_up['xmux']['hMaxRequestTimes'], '600-900')
        self.assertEqual(stream_up['xmux']['hMaxReusableSecs'], '1800-3000')

        packet_up = xhttp.apply_anti_16kb({'path': '/assets/stream-aabbccddeeff/', 'mode': 'packet-up'})
        self.assertNotIn('scStreamUpServerSecs', packet_up)
        self.assertEqual(packet_up['xPaddingBytes'], '100-1000')

        custom = xhttp.apply_anti_16kb({
            'mode': 'auto',
            'xPaddingBytes': '200-500',
            'xmux': {'maxConcurrency': '8-16'},
        })
        self.assertEqual(custom['xPaddingBytes'], '200-500')
        self.assertEqual(custom['xmux']['maxConcurrency'], '8-16')
        self.assertEqual(custom['xmux']['hMaxRequestTimes'], '600-900')

        with self.assertRaises(xhttp.XhttpHardeningError):
            xhttp.apply_anti_16kb({'mode': 'stream-one'})

    def test_nginx_location_carries_xhttp_validation(self):
        cfg = two.nginx(MAIN, 80, ('/cert', '/key'), None, '203.0.113.10', SPEC).decode()
        self.assertTrue(xhttp.nginx_location_carries_xhttp(cfg, SPEC['xhttp_path']))
        self.assertFalse(xhttp.nginx_location_carries_xhttp(cfg, '/xhttp/'))

    def test_h2flow_inbound_includes_anti_16kb_defaults(self):
        bundle = h2flow.build_h2flow_inbound(
            port=10443,
            server_host=MAIN,
            listen='127.0.0.1',
            core_status={'version': '26.11.9', 'binaryPath': '/usr/bin/xray', 'features': {'h2Flow': True}},
            private_key='A' * 43,
            public_key='B' * 43,
            server_decryption='mlkem768x25519plus.native.0rtt.dec',
            client_encryption='mlkem768x25519plus.native.0rtt.enc',
            reality_mode='external',
            probe_target=False,
        )
        xs = bundle['xrayInbound']['streamSettings']['xhttpSettings']
        self.assertEqual(xs['xPaddingBytes'], '100-1000')
        self.assertEqual(xs['scStreamUpServerSecs'], '20-80')
        self.assertEqual(xs['xmux']['maxConcurrency'], '16-32')
        self.assertEqual(xs['xmux']['hMaxRequestTimes'], '600-900')
        self.assertEqual(xs['xmux']['hMaxReusableSecs'], '1800-3000')

    def test_sub_sort_order_default_incremental_and_custom_preservation(self):
        rows = [
            {'id': 1, 'tag': 'VLESS-REALITY-XHTTP-H2', 'subSortIndex': 0},
            {'id': 2, 'tag': 'VLESS-TLS-XHTTP-H2', 'subSortIndex': 0},
            {'id': 3, 'tag': 'VLESS-REALITY-VISION', 'subSortIndex': 0},
            {'id': 4, 'tag': 'HYSTERIA2', 'subSortIndex': 0},
            {'id': 5, 'tag': 'AMNEZIAWG-3.1', 'subSortIndex': 0},
            {'id': 6, 'tag': 'WIREGUARD', 'subSortIndex': 0},
        ]
        planned = dict(sort_order.plan_order(rows))
        self.assertEqual(planned, {1: 6, 2: 1, 3: 3, 4: 4, 5: 5, 6: 7})

        # After applying defaults, adding h2Flow and OpenVPN still assigns ranks 2 and 8.
        for r in rows:
            r['subSortIndex'] = planned[r['id']]
        rows.append({'id': 7, 'tag': 'XHTTP-REALITY-ENC-H2FLOW', 'subSortIndex': 0})
        rows.append({'id': 8, 'tag': 'ovpn-41194', 'protocol': 'openvpn', 'subSortIndex': 0})
        incremental = dict(sort_order.plan_order(rows))
        self.assertEqual(incremental, {7: 2, 8: 8})

        # Operator-customized order is preserved unless force=True.
        rows[0]['subSortIndex'] = 99
        self.assertEqual(sort_order.plan_order(rows), [])
        self.assertTrue(len(sort_order.plan_order(rows, force=True)) >= 1)

    def test_security_hardening_randomizes_legacy_xhttp_and_applies_anti_16kb(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            db = root / 'x-ui.db'
            nginx = root / 'preview.conf'
            nginx.write_text(
                'server {\n'
                '    location ^~ /xhttp/ { grpc_pass grpc://127.0.0.1:19441; }\n'
                '    location ^~ /sub/ { proxy_pass http://127.0.0.1:2096; }\n'
                '    location ^~ /json/ { proxy_pass http://127.0.0.1:2096; }\n'
                '    location ^~ /panel/ { proxy_pass http://127.0.0.1:2053; }\n'
                '}\n',
                encoding='utf-8',
            )
            with closing(sqlite3.connect(db)) as conn:
                conn.execute('CREATE TABLE settings (key TEXT PRIMARY KEY, value TEXT)')
                conn.execute('CREATE TABLE inbounds (id INTEGER PRIMARY KEY, tag TEXT, port INTEGER, stream_settings TEXT)')
                conn.executemany(
                    'INSERT INTO settings VALUES (?, ?)',
                    [
                        ('webPort', '31234'),
                        ('subPath', '/sub-abcdef012345/'),
                        ('subJsonPath', '/json-abcdef012345/'),
                    ],
                )
                conn.execute(
                    'INSERT INTO inbounds VALUES (?, ?, ?, ?)',
                    (1, 'VLESS-TLS-XHTTP-H2', 19441, json.dumps({
                        'network': 'xhttp',
                        'security': 'none',
                        'xhttpSettings': {'host': MAIN, 'path': '/xhttp/', 'mode': 'stream-up'},
                    })),
                )
                conn.commit()
            with mock.patch.object(sec.path_safety, 'safe_confined_path', side_effect=lambda p, **kw: Path(p)):
                res = sec.harden_endpoints(
                    db_path=db,
                    nginx_conf=nginx,
                    backup_root=root / 'backups',
                    state_dir=root,
                    run_cmd=lambda argv: subprocess.CompletedProcess(argv, 0, '', ''),
                    wait_port_fn=lambda port: None,
                )
            self.assertEqual(res['status'], 'changed')
            new_path = res['changes']['xhttpPath']['to']
            self.assertRegex(new_path, xhttp.RANDOM_XHTTP_PATH_RE)
            self.assertIn(f'location ^~ {new_path}', nginx.read_text(encoding='utf-8'))
            with closing(sqlite3.connect(db)) as conn:
                ss = json.loads(conn.execute('SELECT stream_settings FROM inbounds WHERE id = 1').fetchone()[0])
            self.assertEqual(ss['xhttpSettings']['path'], new_path)
            self.assertEqual(ss['xhttpSettings']['xPaddingBytes'], '100-1000')
            self.assertEqual(ss['xhttpSettings']['scStreamUpServerSecs'], '20-80')


class Ws2CamouflageAndUdp443Tests(unittest.TestCase):
    def test_unified_443_hides_legacy_ports_and_sets_xver_1_and_alt_svc(self):
        with mock.patch.object(transport.subprocess, 'run'), \
                mock.patch.object(transport.subprocess, 'check_output', return_value='PrivateKey: PRIV\nPassword: PUB\n'):
            files = transport.new_files(
                MAIN, ('/cert', '/key'), '203.0.113.10',
                layout=SPEC, address6='2001:db8::2', expose_legacy_ports=False,
            )
        stream = files['stream'].decode()
        self.assertIn(f'{MAIN} 127.0.0.1:9443;', stream)
        self.assertIn(f'{SUB} 127.0.0.1:18443;', stream)
        self.assertIn('listen [2001:db8::2]:443;', stream)

        server = json.loads(files['xray'])
        clients = json.loads(files['clients'])
        by_tag = {i['tag']: i for i in server['inbounds']}
        self.assertEqual(by_tag['P0']['listen'], '127.0.0.1')
        self.assertEqual(by_tag['P3']['listen'], '127.0.0.1')
        self.assertEqual(by_tag['P0']['streamSettings']['realitySettings']['xver'], 1)
        self.assertEqual(by_tag['P3']['streamSettings']['realitySettings']['xver'], 1)
        self.assertEqual(clients['P3']['outbounds'][0]['settings']['vnext'][0]['port'], 443)

        # Native blueprint for P3 behind :443 attaches externalProxy port 443.
        bp, _ = native.blueprints(server, clients, MAIN)
        self.assertEqual(bp['P3']['streamSettings']['externalProxy'], [{'forceTls': 'same', 'dest': MAIN, 'port': 443}])

        # Nginx decoy serves Alt-Svc h3=":443" and live 19444 proxy_protocol decoy.
        nginx_cfg = two.nginx(MAIN, 80, ('/cert', '/key'), None, '203.0.113.10', SPEC, ipv6_enabled=True).decode()
        self.assertIn('Alt-Svc \'h3=":443"; ma=86400\'', nginx_cfg)
        self.assertTrue(
            'listen 127.0.0.1:19444 ssl proxy_protocol;' in nginx_cfg
            or 'listen 127.0.0.1:19444 ssl http2 proxy_protocol;' in nginx_cfg
        )
        self.assertIn('try_files /index.html =404;', nginx_cfg)

    def test_udp_443_nft_ruleset_and_protected_ports(self):
        ruleset = udp443.render_nft_ruleset(24443)
        self.assertIn('table inet xui_work_sun_hy2', ruleset)
        self.assertIn('udp dport 443 redirect to :24443', ruleset)
        for bad in (22, 80, 443, 29177, 41194, 51820):
            with self.assertRaises(udp443.Udp443RedirectError):
                udp443.render_nft_ruleset(bad)

        with tempfile.TemporaryDirectory() as tmp:
            calls = []
            def fake_run(argv, *, input_text=None):
                calls.append((argv, input_text))
                return subprocess.CompletedProcess(argv, 0, '', '')
            res = udp443.apply_udp_443_redirect(
                24443,
                nft_conf=Path(tmp) / 'hy2.nft',
                unit_path=Path(tmp) / 'hy2.service',
                which_fn=lambda name: f'/usr/sbin/{name}' if name in ('nft', 'systemctl') else None,
                run_fn=fake_run,
            )
            self.assertEqual(res['backend'], 'nftables')
            self.assertTrue(res['persisted'])
            self.assertTrue((Path(tmp) / 'hy2.nft').is_file())
            self.assertTrue((Path(tmp) / 'hy2.service').is_file())
            self.assertIn('udp dport 443 redirect to :24443', calls[0][1])

    def test_matches_pinned_files_accepts_signed_release_panel_sha(self):
        files_map = dict(ownership.PINNED_FILES)
        files_map['panel/x-ui'] = ownership.V1_5_0_RC1_PANEL_SHA256
        files_map['panel/bin/geoip.dat'] = 'a' * 64
        files_map['panel/bin/geosite.dat'] = 'b' * 64
        self.assertTrue(ownership.matches_pinned_files(files_map))
        files_map['panel/bin/geoip.dat'] = 'not-a-sha'
        self.assertFalse(ownership.matches_pinned_files(files_map))
        files_map['panel/bin/geoip.dat'] = 'a' * 64
        files_map['panel/x-ui'] = '0' * 64
        self.assertFalse(ownership.matches_pinned_files(files_map))
        self.assertTrue(ownership.matches_pinned_files(files_map, extra_panel_sha256s=('0' * 64,)))


if __name__ == '__main__':
    unittest.main()
