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

    def test_validate_port_rejects_mux443_loopback_port_for_external(self):
        with self.assertRaises(tt_mod.TrustTunnelProvisionError):
            tt_mod.validate_port(19445)

    def test_provision_trusttunnel_suite_four_tspu_profiles_and_idempotency(self):
        api = _FakePanelAPI()
        cmds = []

        class _FakeProc:
            def __init__(self, rc=0, stdout='', stderr=''):
                self.returncode = rc
                self.stdout = stdout
                self.stderr = stderr

        def fake_run(args):
            cmds.append(list(args))
            return _FakeProc(0, 'active\n', '')

        with tempfile.TemporaryDirectory() as tmp:
            stream_conf = Path(tmp) / '99-3xui-preview-stream.conf'
            stream_conf.write_text(
                '# Managed by 3xui-pro-fork preview; strict two-domain ingress.\n'
                'stream {\n'
                '    map $ssl_preread_server_name $preview_backend {\n'
                '        vpn.example.com 127.0.0.1:9443;\n'
                '        sub.example.com 127.0.0.1:18443;\n'
                '        default 127.0.0.1:18443;\n'
                '    }\n'
                '    server { listen 198.51.100.10:443; ssl_preread on; proxy_pass $preview_backend; }\n'
                '}\n',
                encoding='utf-8',
            )
            out_toml = Path(tmp) / 'starter-trusttunnel.toml'
            res1 = tt_mod.provision_trusttunnel_suite(
                api=api,
                share_host='vpn.example.com',
                out_toml_path=out_toml,
                flag='🇩🇪',
                probe_fn=lambda _: True,
                verify_systemd=False,
                configure_nginx_mux=True,
                nginx_stream_conf=stream_conf,
                run_cmd_fn=fake_run,
            )
            self.assertEqual(res1['status'], 'CREATED')
            self.assertEqual(res1['createdCount'], 4)
            self.assertEqual(res1['nginxMux443']['status'], 'UPDATED')
            self.assertTrue(out_toml.is_file())

            by_tag = {row['tag']: row for row in api.inbounds}
            self.assertEqual(
                set(by_tag.keys()),
                {'TT-H2-STEALTH', 'TT-QUIC-MOBILE', 'TT-DECOY-SNI', 'TT-MUX443-H2'},
            )

            # Profile 1: TT-H2-STEALTH
            p1 = json.loads(by_tag['TT-H2-STEALTH']['settings'])
            self.assertEqual(by_tag['TT-H2-STEALTH']['port'], 28443)
            self.assertEqual(p1['listenProtocolsMode'], 'http2_only')
            self.assertEqual(p1['upstreamProtocol'], 'http2')
            self.assertEqual(p1['tlsProfile'], 'chrome')
            self.assertTrue(p1['antiDpi'])
            self.assertEqual(p1['tlsAuthType'], 'client_random_auth_key')
            self.assertEqual(len(p1['clientRandomAuthKey']), 32)

            # Profile 2: TT-QUIC-MOBILE
            p2 = json.loads(by_tag['TT-QUIC-MOBILE']['settings'])
            self.assertEqual(by_tag['TT-QUIC-MOBILE']['port'], 28445)
            self.assertEqual(p2['upstreamProtocol'], 'http3')
            self.assertEqual(p2['tlsProfile'], 'okhttp')
            self.assertEqual(p2['quicUdpPayloadSize'], 1250)
            self.assertTrue(p2['quicEnableEarlyData'])
            self.assertTrue(p2['quicAllowActiveMigration'])
            self.assertEqual(p2['tlsAuthType'], 'client_random_auth_key')
            self.assertNotEqual(p1['clientRandomAuthKey'], p2['clientRandomAuthKey'])

            # Profile 3: TT-DECOY-SNI
            p3 = json.loads(by_tag['TT-DECOY-SNI']['settings'])
            self.assertEqual(by_tag['TT-DECOY-SNI']['port'], 28446)
            self.assertEqual(p3['listenProtocolsMode'], 'http2_only')
            self.assertEqual(p3['tlsProfile'], 'firefox')
            self.assertEqual(p3['tlsMode'], 'self-signed')
            self.assertEqual(p3['customSni'], 'cdn.vpn.example.com')
            self.assertEqual(p3['tlsAuthType'], 'client_random')
            self.assertTrue(p3['clientRandomPrefix'].endswith('/0f0f0f0f0f0f0f0f'))

            # Profile 4: TT-MUX443-H2 (loopback 127.0.0.1:19445, externalPort 443, Nginx ssl_preread)
            p4_row = by_tag['TT-MUX443-H2']
            p4 = json.loads(p4_row['settings'])
            self.assertEqual(p4_row['listen'], '127.0.0.1')
            self.assertEqual(p4_row['port'], 19445)
            self.assertEqual(p4_row['shareAddrStrategy'], 'custom')
            self.assertEqual(p4_row['shareAddr'], 'vpn.example.com')
            self.assertEqual(p4['externalPort'], 443)
            self.assertEqual(p4['tlsProfile'], 'safari')
            self.assertEqual(p4['tlsMode'], 'self-signed')
            self.assertEqual(p4['customSni'], 'tt.vpn.example.com')
            self.assertEqual(p4['tlsAuthType'], 'client_random_auth_key')

            # Shared subId across all 4 profiles
            sub_ids = {json.loads(r['settings'])['clients'][0]['subId'] for r in api.inbounds}
            self.assertEqual(len(sub_ids), 1)

            # Nginx stream conf updated with raw L4 ssl_preread route
            updated_nginx = stream_conf.read_text(encoding='utf-8')
            self.assertIn('tt.vpn.example.com 127.0.0.1:19445;', updated_nginx)
            self.assertIn(['nginx', '-t'], cmds)
            self.assertIn(['systemctl', 'reload', 'nginx'], cmds)

            # Second run must be completely idempotent
            res2 = tt_mod.provision_trusttunnel_suite(
                api=api,
                share_host='vpn.example.com',
                flag='🇩🇪',
                probe_fn=lambda _: True,
                verify_systemd=False,
                configure_nginx_mux=True,
                nginx_stream_conf=stream_conf,
                run_cmd_fn=fake_run,
            )
            self.assertEqual(res2['status'], 'ALREADY_EXISTS')
            self.assertEqual(res2['createdCount'], 0)
            self.assertEqual(res2['nginxMux443']['status'], 'UNCHANGED')
            self.assertEqual(len(api.inbounds), 4)

    def test_cli_parser_accepts_create_trusttunnel_suite(self):
        parser = work_sun_cli.build_parser()
        args = parser.parse_args([
            'inbound', 'create-trusttunnel-suite',
            '--port', '28443',
            '--decoy-sni', 'cdn.example.com',
            '--mux443-sni', 'tt.example.com',
            '--json',
        ])
        self.assertEqual(args.section, 'inbound')
        self.assertEqual(args.action, 'create-trusttunnel-suite')
        self.assertEqual(args.decoy_sni, 'cdn.example.com')
        self.assertEqual(args.mux443_sni, 'tt.example.com')


if __name__ == '__main__':
    unittest.main()
