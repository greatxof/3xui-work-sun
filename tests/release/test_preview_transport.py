from pathlib import Path
import socket
import sys
import unittest
from unittest import mock


sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'release'))
import preview_install as installer
import preview_transport as transport


class PreviewTransportContracts(unittest.TestCase):
    def test_sni_routes_to_distinct_backends_and_rejects_unknown_handshakes(self):
        stream = transport.stream_config('example.test').decode()
        self.assertIn('listen 127.0.0.1:443;', stream)
        self.assertIn('p0.example.test 127.0.0.1:19440;', stream)
        self.assertIn('p3.example.test 127.0.0.1:19443;', stream)
        self.assertIn('panel.example.test 127.0.0.1:18443;', stream)
        self.assertIn('default 127.0.0.1:18443;', stream)
        self.assertNotIn('proxy_protocol', stream)
        web = installer.nginx_config('example.test', 80, ('/cert', '/key'), transports=True).decode()
        self.assertIn('ssl_reject_handshake on;', web)
        self.assertIn('grpc_pass grpc://127.0.0.1:19441;', web)
        self.assertTrue(
            'listen 127.0.0.1:19444 ssl;' in web or 'listen 127.0.0.1:19444 ssl http2;' in web
        )
        self.assertIn('location ^~ /.well-known/acme-challenge/', web)
        self.assertIn('if ($ssl_server_name != panel.example.test) { return 421; }', web)

    def test_foreign_tcp_listener_is_refused_before_creating_any_file(self):
        ss_out = 'LISTEN 0 511 0.0.0.0:443 0.0.0.0:* users:(("nginx",pid=1,fd=6))\n'
        with mock.patch.object(transport, 'FILES', {}), \
                mock.patch.object(transport.subprocess, 'check_output', return_value=ss_out) as ss_cmd, \
                mock.patch.object(socket, 'socket') as probe:
            with self.assertRaisesRegex(RuntimeError, 'TCP 443 already has a listener'):
                transport.check_available()
            ss_cmd.assert_called_once_with(['ss', '-H', '-ltnp'], text=True)
            probe.assert_not_called()

    def test_invalid_port_in_layout_is_rejected_before_ss(self):
        bad_layout = {'p0_port': '8443;id', 'p3_port': 9443}
        with mock.patch.object(transport, 'FILES', {}), \
                mock.patch.object(transport.subprocess, 'check_output') as ss_cmd:
            with self.assertRaisesRegex(RuntimeError, 'invalid transport TCP port'):
                transport.check_available('198.51.100.10', bad_layout)
            ss_cmd.assert_not_called()

    def test_acme_http01_endpoint_formatting_and_url(self):
        import preview_acme as acme
        self.assertEqual(acme._format_probe_endpoint('198.51.100.10'), '198.51.100.10')
        self.assertEqual(acme._format_probe_endpoint('2001:db8::10', expect_ipv6=True), '[2001:db8::10]')
        self.assertEqual(
            acme._acme_http01_url('[2001:db8::10]', 'preview-check-token'),
            'http://[2001:db8::10]/.well-known/acme-challenge/preview-check-token',
        )
        with self.assertRaises(ValueError):
            acme._format_probe_endpoint('not-an-ip')
