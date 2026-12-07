#!/usr/bin/env python3
"""Offline unit tests for TrustTunnel host-managed inbound provisioning & CLI."""
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / 'release'))

import preview_trusttunnel as tt_mod  # noqa: E402
import work_sun_cli  # noqa: E402


class _FakeResponse:
    def __init__(self, body: str, status: int = 200):
        self._body = body.encode('utf-8')
        self.status = status
        self.headers = {'Content-Type': 'application/json'}

    def read(self):
        return self._body

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False


class _FakeOpener:
    def __init__(self, payload: dict):
        self.payload = payload

    def open(self, request, timeout=20):
        return _FakeResponse(json.dumps({'success': True, 'obj': self.payload}))


class _FakePanelAPI:
    def __init__(self, inbounds=None):
        self.inbounds = list(inbounds or [])
        self.calls = []
        self.domain = 'vpn.example.com'
        self.port = 2053
        self.path = '/'
        self.token = 'test-token'
        self.opener = _FakeOpener({
            'email': 'starter-trusttunnel',
            'username': 'starter-trusttunnel',
            'deepLink': 'tt://?AQAC',
            'toml': 'hostname = "vpn.example.com"\naddresses = ["vpn.example.com:28443"]\n',
        })

    def call(self, route, payload=None):
        self.calls.append((route, payload))
        if route == 'inbounds/list':
            return list(self.inbounds)
        if route == 'inbounds/add':
            row = dict(payload)
            row['id'] = len(self.inbounds) + 1
            self.inbounds.append(row)
            return row
        return {}


class TestTrustTunnelProvisioning(unittest.TestCase):
    def test_validate_port_rejects_reserved_and_invalid(self):
        for bad in (0, 80, 443, 24443, 29177, 41194, 51820, 70000, True):
            with self.assertRaises(tt_mod.TrustTunnelProvisionError):
                tt_mod.validate_port(bad)
        self.assertEqual(tt_mod.validate_port(28443), 28443)

    def test_select_free_port_skips_busy_and_reserved(self):
        chosen = tt_mod.select_free_port(
            28443,
            used_ports={28443},
            probe_fn=lambda p: p != 28444,
        )
        self.assertEqual(chosen, 28445)

        with self.assertRaises(tt_mod.TrustTunnelProvisionError):
            tt_mod.select_free_port(28443, explicit_port=True, used_ports={28443}, probe_fn=lambda _: True)

    def test_provision_idempotent_and_ignores_ipv6_row(self):
        api = _FakePanelAPI(inbounds=[
            {
                'id': 9,
                'tag': 'TRUSTTUNNEL-IPV6',
                'protocol': 'trusttunnel',
                'listen': '2001:db8::10',
                'port': 28444,
                'settings': '{}',
            }
        ])
        with tempfile.TemporaryDirectory() as tmp:
            out_file = Path(tmp) / 'starter-trusttunnel.toml'
            res1 = tt_mod.provision_trusttunnel_inbound(
                api=api,
                share_host='vpn.example.com',
                out_toml_path=out_file,
                flag='🇩🇪',
                probe_fn=lambda _: True,
                verify_systemd=False,
            )
            self.assertEqual(res1['status'], 'CREATED')
            self.assertTrue(res1['created'])
            self.assertEqual(res1['port'], 28443)
            self.assertEqual(res1['deepLink'], 'tt://?AQAC')
            self.assertTrue(out_file.is_file())
            self.assertIn('vpn.example.com:28443', out_file.read_text(encoding='utf-8'))

            # Second run must be idempotent
            res2 = tt_mod.provision_trusttunnel_inbound(
                api=api,
                share_host='vpn.example.com',
                out_toml_path=out_file,
                flag='🇩🇪',
                probe_fn=lambda _: True,
                verify_systemd=False,
            )
            self.assertEqual(res2['status'], 'ALREADY_EXISTS')
            self.assertFalse(res2['created'])

    def test_cli_parser_accepts_create_trusttunnel(self):
        parser = work_sun_cli.build_parser()
        args = parser.parse_args([
            'inbound', 'create-trusttunnel',
            '--port', '28443',
            '--upstream-protocol', 'http3',
            '--tls-profile', 'firefox',
            '--anti-dpi',
            '--json',
        ])
        self.assertEqual(args.section, 'inbound')
        self.assertEqual(args.action, 'create-trusttunnel')
        self.assertEqual(args.port, 28443)
        self.assertEqual(args.upstream_protocol, 'http3')
        self.assertEqual(args.tls_profile, 'firefox')
        self.assertTrue(args.anti_dpi)


if __name__ == '__main__':
    unittest.main()
