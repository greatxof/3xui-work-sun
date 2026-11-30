"""Unit tests for release/xray_preflight.py."""
import json
from pathlib import Path
import sys
import tempfile
import unittest

REPO_ROOT = Path(__file__).resolve().parents[2]
RELEASE_DIR = REPO_ROOT / 'release'
if str(RELEASE_DIR) not in sys.path:
    sys.path.insert(0, str(RELEASE_DIR))

import xray_preflight as preflight  # noqa: E402


class _CmdResult:
    def __init__(self, stdout='', stderr=''):
        self.stdout = stdout
        self.stderr = stderr


class XrayPreflightTests(unittest.TestCase):
    def test_unencrypted_vless_trojan_outbound_guard(self):
        bad_cgnat = {
            'outbounds': [{
                'protocol': 'vless',
                'tag': 'mesh-hop',
                'settings': {'vnext': [{'address': '100.64.0.10', 'port': 443, 'users': [{'id': 'u', 'encryption': 'none'}]}]},
                'streamSettings': {'network': 'tcp', 'security': 'none'},
            }]
        }
        rep = preflight.validate_xray_config(bad_cgnat)
        self.assertFalse(rep.ok)
        self.assertTrue(any('100.64.0.0/10' in e for e in rep.errors))

        bad_bench = {
            'outbounds': [{
                'protocol': 'trojan',
                'tag': 'bench-hop',
                'settings': {'servers': [{'address': '198.18.1.5', 'port': 443, 'password': 'p'}]},
                'streamSettings': {'network': 'tcp'},
            }]
        }
        rep_bench = preflight.validate_xray_config(bad_bench)
        self.assertFalse(rep_bench.ok)
        self.assertTrue(any('198.18.0.0/15' in e for e in rep_bench.errors))

        good_rfc1918 = {
            'outbounds': [{
                'protocol': 'vless',
                'tag': 'lan-hop',
                'settings': {'vnext': [{'address': '10.88.32.2', 'port': 443, 'users': [{'id': 'u', 'encryption': 'none'}]}]},
                'streamSettings': {'network': 'tcp', 'security': 'none'},
            }]
        }
        self.assertTrue(preflight.validate_xray_config(good_rfc1918).ok)

        good_vlessenc = {
            'outbounds': [{
                'protocol': 'vless',
                'tag': 'pq-hop',
                'settings': {'vnext': [{'address': '100.64.0.10', 'port': 443, 'users': [{'id': 'u', 'encryption': 'mlkem768x25519plus.native.0rtt.abc'}]}]},
                'streamSettings': {'network': 'tcp', 'security': 'none'},
            }]
        }
        self.assertTrue(preflight.validate_xray_config(good_vlessenc).ok)

    def test_geodata_validation_rules(self):
        bad_geo = {
            'geodata': {
                'cron': '@every 30s',
                'assets': [
                    {'file': 'bad.txt', 'url': 'http://insecure.example/a.dat'},
                ],
            }
        }
        rep = preflight.validate_xray_config(bad_geo)
        self.assertFalse(rep.ok)
        self.assertEqual(len(rep.errors), 3)

        too_many = {
            'geodata': {
                'cron': '@every 5m',
                'assets': [{'file': f'a{i}.dat', 'url': 'https://example.com/a.dat'} for i in range(101)],
            }
        }
        rep2 = preflight.validate_xray_config(too_many)
        self.assertFalse(rep2.ok)
        self.assertTrue(any('100' in e for e in rep2.errors))

        good_geo = {
            'geodata': {
                'cron': '0 3 * * *',
                'assets': [{'file': 'geosite.dat', 'url': 'https://github.com/XTLS/Xray-rules-dat/releases/latest/download/geosite.dat.gz'}],
            }
        }
        self.assertTrue(preflight.validate_xray_config(good_geo).ok)

    def test_freedom_finalrules_migration_and_validation(self):
        cfg = {
            'outbounds': [{
                'protocol': 'freedom',
                'tag': 'direct',
                'settings': {
                    'finalRules': [
                        {'action': 'block', 'blockDelay': {'from': 10, 'to': 20}, 'logLevel': 'info'},
                        {'action': 'allow', 'delay': {'from': 1, 'to': 2}, 'logLevel': 'debug'},
                    ]
                },
            }]
        }
        rep_strict = preflight.validate_xray_config(cfg, auto_fix_freedom=False)
        self.assertFalse(rep_strict.ok)
        self.assertTrue(any('blockDelay' in w for w in rep_strict.warnings))

        rep_fixed = preflight.validate_xray_config(cfg, auto_fix_freedom=True)
        self.assertTrue(rep_fixed.ok)
        rules = rep_fixed.normalized_config['outbounds'][0]['settings']['finalRules']
        self.assertNotIn('blockDelay', rules[0])
        self.assertEqual(rules[0]['delay'], {'from': 10, 'to': 20})
        self.assertNotIn('delay', rules[1])
        self.assertNotIn('logLevel', rules[1])

    def test_h2flow_bounds_and_xhttp_flow_forbidden(self):
        bad_flow = {
            'inbounds': [{
                'tag': 'bad-xhttp',
                'protocol': 'vless',
                'port': 10443,
                'settings': {'clients': [{'id': '11111111-2222-4333-8444-555555555555', 'flow': 'xtls-rprx-vision'}]},
                'streamSettings': {
                    'network': 'xhttp',
                    'security': 'reality',
                    'xhttpSettings': {
                        'path': '/x/',
                        'h2Flow': {'enabled': True, 'maxStreamReceiveWindow': 1000},
                    },
                },
            }]
        }
        rep = preflight.validate_xray_config(bad_flow, core_features={'h2Flow': False, 'h2mux': False})
        self.assertFalse(rep.ok)
        self.assertTrue(any('incompatible with XHTTP' in e for e in rep.errors))
        self.assertTrue(any('maxStreamReceiveWindow' in e for e in rep.errors))
        self.assertTrue(any('does not support' in e for e in rep.errors))

    def test_select_reality_target_fallback(self):
        def fake_probe(target, server_name=None, timeout=5.0):
            if target == 'dead.example:443':
                return {'target': target, 'host': 'dead.example', 'port': 443, 'ok': False, 'error': 'timeout'}
            return {'target': target, 'host': 'spare.example', 'port': 443, 'ok': True, 'tlsVersion': 'TLSv1.3', 'alpn': 'h2'}

        chosen, audit = preflight.select_reality_target(
            'dead.example:443',
            ('spare.example:443',),
            probe_fn=fake_probe,
        )
        self.assertEqual(chosen['target'], 'spare.example:443')
        self.assertEqual(len(audit), 2)

    def test_safer_apply_xray_config_rolls_back_on_restart_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cfg_path = root / 'config.json'
            xray_bin = root / 'xray'
            xray_bin.write_bytes(b'fake')
            old_cfg = {'log': {'loglevel': 'warning'}, 'inbounds': [], 'outbounds': [{'protocol': 'freedom', 'tag': 'direct'}]}
            cfg_path.write_text(json.dumps(old_cfg), encoding='utf-8')
            new_cfg = {
                'log': {'loglevel': 'info'},
                'inbounds': [{'listen': '127.0.0.1', 'port': 18555, 'protocol': 'dokodemo-door', 'tag': 'd1', 'settings': {'address': '127.0.0.1', 'port': 18556}}],
                'outbounds': [{'protocol': 'freedom', 'tag': 'direct'}],
            }

            def failing_restart(args, timeout=30):
                if args[:2] == ['systemctl', 'restart']:
                    cur = json.loads(cfg_path.read_text(encoding='utf-8'))
                    if cur['log']['loglevel'] == 'info':
                        raise RuntimeError('restart failed')
                return _CmdResult('ok')

            with self.assertRaises(preflight.SaferApplyRollbackError):
                preflight.safer_apply_xray_config(
                    new_cfg,
                    config_path=cfg_path,
                    xray_bin=xray_bin,
                    service='3xui-pro-fork.service',
                    backup_dir=root / 'bak',
                    run_cmd_fn=failing_restart,
                    check_bind_fn=lambda l, p, s: None,
                )
            self.assertEqual(json.loads(cfg_path.read_text(encoding='utf-8')), old_cfg)

    def test_reality_settings_consistency_and_xver_validation(self):
        good_self_steal = {
            'inbounds': [{
                'tag': 'h2f-ss',
                'protocol': 'vless',
                'port': 10443,
                'settings': {'clients': [{'id': '11111111-2222-4333-8444-555555555555', 'flow': ''}]},
                'streamSettings': {
                    'network': 'xhttp',
                    'security': 'reality',
                    'realitySettings': {
                        'target': '127.0.0.1:19444',
                        'serverNames': ['vpn.example.com'],
                        'xver': 1,
                    },
                    'xhttpSettings': {'path': '/x/'},
                },
            }],
        }
        self.assertTrue(preflight.validate_xray_config(good_self_steal).ok)

        bad_mismatch = {
            'inbounds': [{
                'tag': 'bad-ss',
                'protocol': 'vless',
                'port': 10443,
                'settings': {'clients': [{'id': '11111111-2222-4333-8444-555555555555', 'flow': ''}]},
                'streamSettings': {
                    'network': 'xhttp',
                    'security': 'reality',
                    'realitySettings': {
                        'target': 'www.microsoft.com:443',
                        'serverNames': ['vpn.example.com'],
                        'xver': 3,
                    },
                    'xhttpSettings': {'path': '/x/'},
                },
            }],
        }
        rep = preflight.validate_xray_config(bad_mismatch)
        self.assertFalse(rep.ok)
        self.assertTrue(any('xver' in e for e in rep.errors))
        self.assertTrue(any('Self-Steal' in e or 'does not match' in e for e in rep.errors))

        bad_bool_xver = {
            'inbounds': [{
                'tag': 'bad-bool',
                'protocol': 'vless',
                'port': 10444,
                'settings': {'clients': [{'id': '11111111-2222-4333-8444-555555555555', 'flow': ''}]},
                'streamSettings': {
                    'network': 'xhttp',
                    'security': 'reality',
                    'realitySettings': {
                        'target': '127.0.0.1:19444',
                        'serverNames': ['vpn.example.com'],
                        'xver': True,
                    },
                    'xhttpSettings': {'path': '/x/'},
                },
            }],
        }
        self.assertFalse(preflight.validate_xray_config(bad_bool_xver).ok)

    def test_proxy_protocol_header_builders_and_dest_classification(self):
        self.assertTrue(preflight.is_local_reality_dest('127.0.0.1:19444'))
        self.assertTrue(preflight.is_local_reality_dest('/run/nginx/decoy.sock'))
        self.assertFalse(preflight.is_local_reality_dest('www.microsoft.com:443'))
        v1 = preflight._build_proxy_v1_header(False, 19444)
        self.assertTrue(v1.startswith(b'PROXY TCP4 ') and v1.endswith(b' 19444\r\n'))
        v2 = preflight._build_proxy_v2_header(True, 19444)
        self.assertTrue(v2.startswith(b'\r\n\r\n\x00\r\nQUIT\n\x21\x21'))


if __name__ == '__main__':
    unittest.main()
