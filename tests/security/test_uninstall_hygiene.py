"""Security and hygiene tests for uninstall.sh, ru_relay TrustTunnel L4 ports, and CLI cascade wiring."""
from __future__ import annotations

import io
import json
from contextlib import redirect_stdout
from pathlib import Path
import sys
import tempfile
import unittest

REPO_ROOT = Path(__file__).resolve().parents[2]
RELEASE_DIR = REPO_ROOT / 'release'
if str(RELEASE_DIR) not in sys.path:
    sys.path.insert(0, str(RELEASE_DIR))

import ru_relay  # noqa: E402
import work_sun_cli  # noqa: E402


class UninstallAndCascadeHygieneTests(unittest.TestCase):
    def test_uninstall_script_cleans_all_relay_units_nginx_and_nftables(self):
        script_path = REPO_ROOT / 'uninstall.sh'
        raw = script_path.read_bytes()
        self.assertNotIn(b'\r\n', raw, 'uninstall.sh must use LF line endings')
        text = raw.decode('utf-8')

        for expected in (
            '3xui-work-sun-hy2-udp443.service',
            '3xui-work-sun-tt-relay.service',
            'x-ui-openvpn@*.service',
            'x-ui-trusttunnel@*.service',
            '99-3xui-preview-stream.conf',
            '99-3xui-ru-relay-stream.conf',
            'nft delete table inet xui_work_sun_hy2',
            'nft delete table inet xui_trusttunnel',
            'nft delete table inet xui_trusttunnel_relay',
            'nft delete table ip6 xui_openvpn_nat',
            '/etc/3xui-work-sun',
            '/etc/x-ui/openvpn',
            '/etc/x-ui/trusttunnel',
        ):
            self.assertIn(expected, text, f'uninstall.sh missing cleanup for {expected}')

    def test_ru_relay_optional_trusttunnel_ports(self):
        base_cfg = ru_relay.render_stream_config(
            domain='relay.example.com',
            upstream='198.51.100.20:443',
            relay_trusttunnel=False,
        )
        self.assertNotIn('28443', base_cfg)
        self.assertNotIn('28445', base_cfg)

        tt_cfg = ru_relay.render_stream_config(
            domain='relay.example.com',
            upstream='198.51.100.20:443',
            relay_trusttunnel=True,
        )
        self.assertIn('listen 28443; proxy_pass 198.51.100.20:28443;', tt_cfg)
        self.assertIn('listen 28445; proxy_pass 198.51.100.20:28445;', tt_cfg)
        self.assertIn('listen 28445 udp; proxy_pass 198.51.100.20:28445; proxy_timeout 180s;', tt_cfg)
        self.assertIn('listen 28446; proxy_pass 198.51.100.20:28446;', tt_cfg)

    def test_work_sun_cli_cascade_status_standalone(self):
        with tempfile.TemporaryDirectory() as td:
            missing_state = Path(td) / 'cascade-exit.json'
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = work_sun_cli.main(['cascade', 'status', '--state-file', str(missing_state), '--json'])
            self.assertEqual(rc, 0)
            payload = json.loads(buf.getvalue())
            self.assertFalse(payload['enabled'])
            self.assertEqual(payload['mode'], 'standalone')


if __name__ == '__main__':
    unittest.main()
