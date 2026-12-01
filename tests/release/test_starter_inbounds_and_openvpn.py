"""Tests for starter 8-inbound provisioning including OpenVPN (Error-Free)."""
import json
from pathlib import Path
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

import preview_openvpn as ovpn  # noqa: E402
import work_sun_cli  # noqa: E402


class _FakeResponse:
    def __init__(self, body: str, filename: str = 'starter-openvpn.ovpn'):
        self._body = body.encode('utf-8')
        self.status = 200
        self.headers = {'Content-Disposition': f'attachment; filename="{filename}"'}

    def read(self):
        return self._body

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False


class _FakeOpener:
    def __init__(self, profile_text: str):
        self.profile_text = profile_text
        self.requested_urls = []

    def open(self, req, timeout=20):
        self.requested_urls.append(req.full_url)
        return _FakeResponse(self.profile_text)


class _FakePanelAPI:
    def __init__(self, initial_rows):
        self.rows = list(initial_rows)
        self.domain = 'vpn.example.com'
        self.path = '/panel-secret-path/'
        self.token = 'tok-synthetic'
        self.calls = []
        self.opener = _FakeOpener('client\ndev tun\n<ca>\nCERT\n</ca>\n')

    def call(self, route, payload=None, form=False):
        self.calls.append((route, payload))
        if route == 'inbounds/list':
            return list(self.rows)
        if route == 'inbounds/add':
            next_id = max((int(r.get('id') or 0) for r in self.rows), default=0) + 1
            row = dict(payload)
            row['id'] = next_id
            self.rows.append(row)
            return row
        raise AssertionError(f'unexpected route: {route}')


def _base_seven_inbounds():
    return [
        {'id': 1, 'tag': 'VLESS-REALITY-XHTTP-H2', 'protocol': 'vless', 'port': 8443},
        {'id': 2, 'tag': 'VLESS-TLS-XHTTP-H2', 'protocol': 'vless', 'port': 19441},
        {'id': 3, 'tag': 'VLESS-REALITY-VISION', 'protocol': 'vless', 'port': 9443},
        {'id': 4, 'tag': 'WIREGUARD', 'protocol': 'wireguard', 'port': 51820},
        {'id': 5, 'tag': 'AMNEZIAWG-3.1', 'protocol': 'amneziawg', 'port': 29177},
        {'id': 6, 'tag': 'HYSTERIA2', 'protocol': 'hysteria', 'port': 24443},
        {'id': 7, 'tag': 'XHTTP-REALITY-ENC-H2FLOW', 'protocol': 'vless', 'port': 10443},
    ]


class StarterOpenVPNProvisionTests(unittest.TestCase):
    def test_port_selection_avoids_conflicts_and_explicit_port_fails_closed(self):
        chosen = ovpn.select_free_udp_port(
            41194,
            explicit_port=False,
            used_ports={41194, 41195},
            probe_fn=lambda p: p != 41196,
        )
        self.assertEqual(chosen, 41197)

        with self.assertRaisesRegex(ovpn.OpenVPNProvisionError, 'already in use or reserved'):
            ovpn.select_free_udp_port(41194, explicit_port=True, used_ports={41194}, probe_fn=lambda _: True)

        with self.assertRaisesRegex(ovpn.OpenVPNProvisionError, 'collides with a reserved stack port'):
            ovpn.validate_port(51820)

    def test_provision_eighth_inbound_idempotent_and_exports_ovpn(self):
        with tempfile.TemporaryDirectory() as td:
            out_ovpn = Path(td) / 'starter-openvpn.ovpn'
            api = _FakePanelAPI(_base_seven_inbounds())
            seen_units = []

            def fake_run(args):
                seen_units.append(list(args))
                return subprocess.CompletedProcess(args, 0, stdout='active\n', stderr='')

            res = ovpn.provision_openvpn_inbound(
                api=api,
                port=41194,
                share_host='vpn.example.com',
                out_ovpn_path=out_ovpn,
                country_code='DE',
                probe_fn=lambda _: True,
                verify_systemd=True,
                run_cmd_fn=fake_run,
            )
            self.assertEqual(res['status'], 'CREATED')
            self.assertTrue(res['created'])
            self.assertEqual(res['inboundId'], 8)
            self.assertEqual(res['port'], 41194)
            self.assertIn('OpenVPN (Error-Free)', res['remark'])
            self.assertTrue(res['remark'].startswith('\U0001f1e9\U0001f1ea'))
            self.assertEqual(res['service'], 'x-ui-openvpn@8.service')
            self.assertEqual(res['serviceState'], 'active')
            self.assertEqual(len(api.rows), 8)
            self.assertTrue(out_ovpn.is_file())
            self.assertIn('<ca>', out_ovpn.read_text(encoding='utf-8'))
            self.assertEqual(seen_units, [['systemctl', 'is-active', 'x-ui-openvpn@8.service']])

            # Repeat call must be idempotent and never create inbound 9 or duplicate
            res2 = ovpn.provision_openvpn_inbound(
                api=api,
                port=41194,
                share_host='vpn.example.com',
                probe_fn=lambda _: True,
                verify_systemd=True,
                run_cmd_fn=fake_run,
            )
            self.assertEqual(res2['status'], 'ALREADY_EXISTS')
            self.assertFalse(res2['created'])
            self.assertEqual(len(api.rows), 8)

    def test_path_safety_and_cli_parser_for_create_openvpn(self):
        parser = work_sun_cli.build_parser()
        ns = parser.parse_args([
            'inbound', 'create-openvpn',
            '--port', '41194',
            '--server-host', 'vpn.example.com',
            '--json',
        ])
        self.assertEqual(ns.section, 'inbound')
        self.assertEqual(ns.action, 'create-openvpn')
        self.assertEqual(ns.port, 41194)

        rc = work_sun_cli.main([
            'inbound', 'create-openvpn',
            '--out-ovpn', '/etc/passwd',
            '--json',
        ])
        self.assertEqual(rc, 1)


if __name__ == '__main__':
    unittest.main()
