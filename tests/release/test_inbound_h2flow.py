"""Unit and CLI tests for release/inbound_h2flow.py and release/work_sun_cli.py."""
import json
from pathlib import Path
import sys
import tempfile
import unittest
import urllib.parse

REPO_ROOT = Path(__file__).resolve().parents[2]
RELEASE_DIR = REPO_ROOT / 'release'
if str(RELEASE_DIR) not in sys.path:
    sys.path.insert(0, str(RELEASE_DIR))

import inbound_h2flow as h2f  # noqa: E402
import work_sun_cli as cli  # noqa: E402


SAMPLE_X25519 = (
    'PrivateKey: test-private-key-abc\n'
    'Password (PublicKey): test-public-key-xyz\n'
    'Hash32: test-hash\n'
)

SAMPLE_VLESSENC = (
    'Authentication: X25519, not Post-Quantum\n'
    '"decryption": "mlkem768x25519plus.native.600s.x25519-dec"\n'
    '"encryption": "mlkem768x25519plus.native.0rtt.x25519-enc"\n\n'
    'Authentication: ML-KEM-768, Post-Quantum\n'
    '"decryption": "mlkem768x25519plus.native.600s.pq-dec"\n'
    '"encryption": "mlkem768x25519plus.native.0rtt.pq-enc"\n'
)


class _CmdResult:
    def __init__(self, stdout='', stderr=''):
        self.stdout = stdout
        self.stderr = stderr


def _fake_xray_runner(args, timeout=30):
    sub = args[1]
    if sub == 'x25519':
        return _CmdResult(SAMPLE_X25519)
    if sub == 'vlessenc':
        return _CmdResult(SAMPLE_VLESSENC)
    if sub == 'uuid':
        return _CmdResult('11111111-2222-4333-8444-555555555555\n')
    raise AssertionError(f'unexpected xray cmd: {args}')


class InboundH2FlowTests(unittest.TestCase):
    def test_key_parsers(self):
        priv, pub = h2f.parse_x25519_output(SAMPLE_X25519)
        self.assertEqual(priv, 'test-private-key-abc')
        self.assertEqual(pub, 'test-public-key-xyz')

        dec_pq, enc_pq = h2f.parse_vlessenc_output(SAMPLE_VLESSENC, variant='mlkem768')
        self.assertEqual(dec_pq, 'mlkem768x25519plus.native.600s.pq-dec')
        self.assertEqual(enc_pq, 'mlkem768x25519plus.native.0rtt.pq-enc')

        dec_x, enc_x = h2f.parse_vlessenc_output(SAMPLE_VLESSENC, variant='x25519')
        self.assertEqual(dec_x, 'mlkem768x25519plus.native.600s.x25519-dec')
        self.assertEqual(enc_x, 'mlkem768x25519plus.native.0rtt.x25519-enc')

    def test_build_h2flow_inbound_enforces_empty_flow_and_exports_clients(self):
        status = {
            'binaryPath': '/opt/3xui-pro-fork/panel/bin/xray-linux-amd64',
            'version': '26.11.10-1249',
            'h2flowSupported': True,
            'features': {'h2Flow': True, 'h2mux': True, 'muxKeepAlive': True},
        }
        bundle = h2f.build_h2flow_inbound(
            port=10443,
            server_host='vpn.example.com',
            core_status=status,
            probe_target=False,
            run_cmd_fn=_fake_xray_runner,
        )
        ib = bundle['xrayInbound']
        self.assertEqual(ib['protocol'], 'vless')
        self.assertEqual(ib['settings']['clients'][0]['flow'], '')
        self.assertTrue(bundle['panelPayload']['disableFlow'])
        self.assertEqual(ib['settings']['decryption'], 'mlkem768x25519plus.native.600s.pq-dec')
        self.assertTrue(ib['streamSettings']['xhttpSettings']['h2Flow']['enabled'])
        self.assertEqual(ib['streamSettings']['xhttpSettings']['muxKeepAliveSecs'], '25-45')

        # stream-one mode must omit muxKeepAlive*
        bundle_one = h2f.build_h2flow_inbound(
            port=10444,
            server_host='vpn.example.com',
            mode='stream-one',
            core_status=status,
            probe_target=False,
            run_cmd_fn=_fake_xray_runner,
        )
        self.assertNotIn('muxKeepAliveSecs', bundle_one['xrayInbound']['streamSettings']['xhttpSettings'])

        uri = bundle['clientExports']['vlessUri']
        parsed = urllib.parse.urlparse(uri)
        qs = urllib.parse.parse_qs(parsed.query)
        self.assertEqual(qs['type'], ['xhttp'])
        self.assertEqual(qs['security'], ['reality'])
        self.assertEqual(qs['encryption'], ['mlkem768x25519plus.native.0rtt.pq-enc'])
        self.assertEqual(qs['pbk'], ['test-public-key-xyz'])
        self.assertIn('h2Flow', json.loads(qs['extra'][0]))

        jol = bundle['clientExports']['xrayJolymmilesClient']
        self.assertEqual(jol['outbounds'][0]['smux']['protocol'], 'h2mux')
        self.assertNotIn('smux', bundle['clientExports']['xrayOfficialClient']['outbounds'][0])
        self.assertEqual(bundle['clientExports']['singboxOutbound']['multiplex']['protocol'], 'h2mux')
        self.assertEqual(bundle['clientExports']['mihomoProxy']['smux']['protocol'], 'h2mux')

    def test_upstream_core_compatibility_guard_strict_vs_fallback_vs_autoswitch(self):
        upstream_status = {
            'binaryPath': '/opt/3xui-pro-fork/panel/bin/xray-linux-amd64',
            'version': '26.11.9',
            'h2flowSupported': False,
            'features': {'h2Flow': False, 'h2mux': False, 'muxKeepAlive': False},
        }
        with self.assertRaises(h2f.CoreCompatibilityError):
            h2f.build_h2flow_inbound(
                port=10443,
                server_host='vpn.example.com',
                core_status=upstream_status,
                compat_mode='strict',
                probe_target=False,
                run_cmd_fn=_fake_xray_runner,
            )

        fb = h2f.build_h2flow_inbound(
            port=10443,
            server_host='vpn.example.com',
            core_status=upstream_status,
            compat_mode='fallback',
            probe_target=False,
            run_cmd_fn=_fake_xray_runner,
        )
        self.assertTrue(fb['fallbackApplied'])
        self.assertNotIn('h2Flow', fb['xrayInbound']['streamSettings']['xhttpSettings'])
        self.assertNotIn('muxKeepAliveSecs', fb['xrayInbound']['streamSettings']['xhttpSettings'])

        switched_calls = []

        def fake_switch(profile_id, **kwargs):
            switched_calls.append(profile_id)
            return {'features': {'h2Flow': True, 'h2mux': True, 'muxKeepAlive': True}}

        auto = h2f.build_h2flow_inbound(
            port=10443,
            server_host='vpn.example.com',
            core_status=upstream_status,
            compat_mode='auto-switch',
            probe_target=False,
            switch_core_fn=fake_switch,
            run_cmd_fn=_fake_xray_runner,
        )
        self.assertEqual(switched_calls, ['jolymmiles-h2flow'])
        self.assertTrue(auto['autoSwitchedCore'])
        self.assertTrue(auto['xrayInbound']['streamSettings']['xhttpSettings']['h2Flow']['enabled'])

    def test_cli_parser_accepts_core_inbound_and_preflight(self):
        parser = cli.build_parser()
        a1 = parser.parse_args(['core', 'list', '--json'])
        self.assertEqual((a1.section, a1.action, a1.json), ('core', 'list', True))
        a2 = parser.parse_args(['core', 'switch', 'jolymmiles-h2flow', '--dry-run'])
        self.assertEqual((a2.section, a2.action, a2.profile_id, a2.dry_run), ('core', 'switch', 'jolymmiles-h2flow', True))
        a3 = parser.parse_args(['inbound', 'create-h2flow', '--port', '10443', '--server-host', 'example.com', '--apply-panel'])
        self.assertEqual((a3.section, a3.action, a3.port, a3.apply_panel), ('inbound', 'create-h2flow', 10443, True))
        a4 = parser.parse_args(['preflight', 'check-config', '--config', 'config.json'])
        self.assertEqual((a4.section, a4.action), ('preflight', 'check-config'))
        a5 = parser.parse_args(['inbound', 'verify-h2flow', '--repair', '--json'])
        self.assertEqual((a5.section, a5.action, a5.repair, a5.json), ('inbound', 'verify-h2flow', True, True))

    def test_verify_h2flow_drift_detect_and_repair(self):
        status = {
            'binaryPath': '/opt/3xui-pro-fork/panel/bin/xray-linux-amd64',
            'version': '26.11.10-1249',
            'h2flowSupported': True,
            'features': {'h2Flow': True, 'h2mux': True, 'muxKeepAlive': True},
        }
        bundle = h2f.build_h2flow_inbound(
            port=10443,
            server_host='vpn.example.com',
            core_status=status,
            probe_target=False,
            run_cmd_fn=_fake_xray_runner,
        )

        class _FakeAPI:
            def __init__(self, row):
                self.row = row
                self.updates = []

            def call(self, route, payload=None, form=False):
                if route == 'inbounds/list':
                    return [self.row]
                if route == 'inbounds/get/7':
                    return self.row
                if route == 'inbounds/update/7':
                    self.updates.append(payload)
                    self.row = payload
                    return payload
                raise AssertionError(f'unexpected route {route}')

        with tempfile.TemporaryDirectory() as tmp:
            tdir = Path(tmp)
            cfg_path = tdir / 'config.json'
            xray_bin = tdir / 'xray'
            xray_bin.write_bytes(b'fake')
            cfg_obj = {
                'log': {'loglevel': 'warning'},
                'inbounds': [bundle['xrayInbound']],
                'outbounds': [{'protocol': 'freedom', 'tag': 'direct'}],
            }
            cfg_path.write_text(json.dumps(cfg_obj), encoding='utf-8')
            panel_row = dict(bundle['panelPayload'], id=7)
            panel_row['settings'] = json.dumps(panel_row['settings'])
            panel_row['streamSettings'] = json.dumps(panel_row['streamSettings'])
            panel_row['sniffing'] = json.dumps(panel_row['sniffing'])
            api = _FakeAPI(panel_row)

            ok_res = h2f.verify_h2flow_drift(
                tag=h2f.DEFAULT_TAG,
                inbound_id=7,
                config_path=cfg_path,
                xray_bin=xray_bin,
                api_client=api,
                db_path=tdir / 'missing.db',
            )
            self.assertEqual(ok_res['status'], 'OK')

            # Simulate 3x-ui web form stripping h2Flow and re-enabling Vision flow
            broken_stream = json.loads(panel_row['streamSettings'])
            broken_stream['xhttpSettings'].pop('h2Flow', None)
            broken_stream['xhttpSettings'].pop('muxKeepAliveSecs', None)
            broken_settings = json.loads(panel_row['settings'])
            broken_settings['clients'][0]['flow'] = 'xtls-rprx-vision'
            panel_row['streamSettings'] = json.dumps(broken_stream)
            panel_row['settings'] = json.dumps(broken_settings)
            panel_row['disableFlow'] = False

            drift_res = h2f.verify_h2flow_drift(
                tag=h2f.DEFAULT_TAG,
                inbound_id=7,
                repair=False,
                config_path=cfg_path,
                xray_bin=xray_bin,
                api_client=api,
                db_path=tdir / 'missing.db',
            )
            self.assertEqual(drift_res['status'], 'DRIFT_DETECTED')
            self.assertGreaterEqual(len(drift_res['issues']), 3)

            repaired_res = h2f.verify_h2flow_drift(
                tag=h2f.DEFAULT_TAG,
                inbound_id=7,
                repair=True,
                config_path=cfg_path,
                xray_bin=xray_bin,
                service=None,
                restart=False,
                api_client=api,
                db_path=tdir / 'missing.db',
                run_cmd_fn=lambda args, timeout=30: _CmdResult('Configuration OK.'),
                check_bind_fn=lambda l, p, s: None,
            )
            self.assertEqual(repaired_res['status'], 'REPAIRED')
            self.assertTrue(repaired_res['panelRepaired'])
            self.assertEqual(len(api.updates), 1)
            repaired_stream = json.loads(api.updates[0]['streamSettings'])
            self.assertTrue(repaired_stream['xhttpSettings']['h2Flow']['enabled'])
            self.assertEqual(json.loads(api.updates[0]['settings'])['clients'][0]['flow'], '')


if __name__ == '__main__':
    unittest.main()
