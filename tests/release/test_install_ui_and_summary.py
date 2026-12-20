import json
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from contextlib import closing
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT / 'release') not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / 'release'))

import install_ui as ui


def _seed_full_stack_db(db_path: Path) -> None:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    with closing(sqlite3.connect(str(db_path))) as conn:
        conn.executescript(
            """
            CREATE TABLE settings (key TEXT PRIMARY KEY, value TEXT);
            CREATE TABLE users (id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT);
            CREATE TABLE inbounds (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                tag TEXT,
                remark TEXT,
                protocol TEXT,
                listen TEXT,
                port INTEGER,
                enable INTEGER DEFAULT 1,
                sub_sort_index INTEGER DEFAULT 0,
                settings TEXT
            );
            """
        )
        conn.execute("INSERT INTO users (username) VALUES ('admin_test')")
        settings = {
            'webDomain': 'example.com',
            'webBasePath': '/console-0123456789abcdef/',
            'webPort': '34567',
            'subDomain': 'sub.example.com',
            'subURI': 'https://sub.example.com/sub-a1b2c3d4e5f6/',
            'subJsonURI': 'https://sub.example.com/json-a1b2c3d4e5f6/',
            'subClashURI': 'https://sub.example.com/clash/',
        }
        for k, v in settings.items():
            conn.execute('INSERT INTO settings (key, value) VALUES (?, ?)', (k, v))

        inbounds = [
            (1, 'VLESS-TLS-XHTTP-H2', '🇩🇪 🚀 VLESS XHTTP TLS', 'vless', '127.0.0.1', 19441, 'starter-vless-xhttp-tls'),
            (2, 'XHTTP-REALITY-ENC-H2FLOW', '🇩🇪 🚀 VLESS XHTTP h2Flow', 'vless', '127.0.0.1', 10443, 'starter-vless-xhttp-h2flow'),
            (3, 'VLESS-REALITY-VISION', '🇩🇪 ⚡ VLESS REALITY Vision', 'vless', '127.0.0.1', 9443, 'starter-vless-reality-vision'),
            (4, 'HYSTERIA2', '🇩🇪 🌀 Hysteria2', 'hysteria', '', 24443, 'starter-hysteria2'),
            (5, 'AMNEZIAWG-3.1', '🇩🇪 🕶️ AmneziaWG 3.1', 'amneziawg', '', 29177, 'starter-amneziawg'),
            (6, 'VLESS-REALITY-XHTTP-H2', '🇩🇪 🚀 VLESS XHTTP REALITY', 'vless', '127.0.0.1', 8443, 'starter-vless-reality-xhttp'),
            (7, 'WIREGUARD', '🇩🇪 🔐 WireGuard', 'wireguard', '', 51820, 'starter-wireguard'),
            (8, 'OPENVPN', '🇩🇪 🛡️ OpenVPN (Error-Free)', 'openvpn', '', 41194, 'starter-openvpn'),
            (9, 'VLESS-REALITY-VISION-IPV6', '🇩🇪 ⚡ VLESS REALITY Vision [IPv6]', 'vless', '2001:db8::10', 20443, 'starter-vless-reality-vision-v6'),
            (10, 'VLESS-REALITY-XHTTP-H2-IPV6', '🇩🇪 🚀 VLESS XHTTP REALITY [IPv6]', 'vless', '2001:db8::10', 20444, 'starter-vless-reality-xhttp-v6'),
            (11, 'OPENVPN-UDP-IPV6', '🇩🇪 🛡️ OpenVPN [IPv6 UDP]', 'openvpn', '2001:db8::10', 21194, 'starter-openvpn-udp-v6'),
            (12, 'OPENVPN-TCP-IPV6', '🇩🇪 🛡️ OpenVPN [IPv6 TCP]', 'openvpn', '2001:db8::10', 21195, 'starter-openvpn-tcp-v6'),
            (13, 'TT-H2-STEALTH', '🇩🇪 🛡️ TrustTunnel H2 Stealth', 'trusttunnel', '', 28443, 'starter-tt-h2-stealth'),
            (14, 'TT-QUIC-MOBILE', '🇩🇪 🛡️ TrustTunnel QUIC Mobile', 'trusttunnel', '', 28445, 'starter-tt-quic-mobile'),
            (15, 'TT-DECOY-SNI', '🇩🇪 🛡️ TrustTunnel Decoy SNI', 'trusttunnel', '', 28446, 'starter-tt-decoy-sni'),
            (16, 'TT-MUX443-H2', '🇩🇪 🛡️ TrustTunnel Mux :443', 'trusttunnel', '127.0.0.1', 19445, 'starter-tt-mux443-h2'),
            (17, 'TRUSTTUNNEL-IPV6', '🇩🇪 🛡️ TrustTunnel [IPv6]', 'trusttunnel', '2001:db8::10', 28444, 'starter-trusttunnel-v6'),
        ]
        for idx, tag, remark, proto, listen, port, email in inbounds:
            settings_json = json.dumps({'clients': [{'email': email, 'subId': f'sub-{idx}'}]})
            conn.execute(
                'INSERT INTO inbounds (tag, remark, protocol, listen, port, enable, sub_sort_index, settings) VALUES (?, ?, ?, ?, ?, 1, ?, ?)',
                (tag, remark, proto, listen, port, idx, settings_json),
            )
        conn.commit()


class TestInstallUIAndSummary(unittest.TestCase):
    def test_collect_render_and_save_access_card(self):
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            data_dir = base / 'data'
            opt_dir = base / 'opt'
            opt_dir.mkdir(parents=True)
            _seed_full_stack_db(data_dir / 'x-ui.db')
            (data_dir / 'preview-panel.json').write_text(
                json.dumps({
                    'domain': 'example.com',
                    'api_token': 'tok-example-123456',
                    'layout': {
                        'panel_path': '/console-0123456789abcdef/',
                        'subscription_domain': 'sub.example.com',
                        'web_port': 34567,
                    },
                }),
                encoding='utf-8',
            )
            (data_dir / 'installed-release.json').write_text(
                json.dumps({'releaseTag': 'v1.12.0', 'version': '3.11.0-work-sun', 'activePlaceholder': 'xonix'}),
                encoding='utf-8',
            )
            (data_dir / 'dualstack-state.json').write_text(
                json.dumps({'ipv6_enabled': True, 'public_ipv6': '2001:db8::10'}),
                encoding='utf-8',
            )

            summary = ui.collect_full_summary(
                data_dir=data_dir,
                opt_dir=opt_dir,
                journal_fn=lambda: 'Username: admin_test Password: test_password_123\n',
                starter_files=(),
            )
            self.assertEqual(summary['panel_url'], 'https://example.com/console-0123456789abcdef/')
            self.assertEqual(summary['username'], 'admin_test')
            self.assertEqual(summary['password'], 'test_password_123')
            self.assertEqual(len(summary['inbounds']), 17)
            self.assertEqual(summary['inbounds'][0]['client'], 'starter-vless-xhttp-tls')
            self.assertEqual(summary['inbounds'][4]['client'], 'starter-amneziawg')

            # Render both colored and plain-text variants and verify exact box alignment
            colored = ui.render_summary_card(summary, use_color=True, mode='install')
            plain = ui.render_summary_card(summary, use_color=False, mode='install')
            self.assertIn('\x1b[', colored)
            self.assertNotIn('\x1b[', plain)
            self.assertEqual(ui.strip_ansi(colored), plain)

            box_lines = [ln for ln in plain.splitlines() if ln.startswith(('╭', '│', '├', '╰'))]
            self.assertGreater(len(box_lines), 25)
            widths = {ui.display_width(ln) for ln in box_lines}
            self.assertEqual(len(widths), 1, f'Inconsistent box line widths: {widths}')

            # Save plain-text access card
            card_path = base / '3xui-work-sun-access.txt'
            ui.save_access_card(summary, card_path, mode='install')
            saved = card_path.read_text(encoding='utf-8')
            self.assertNotIn('\x1b[', saved)
            self.assertIn('https://example.com/console-0123456789abcdef/', saved)
            self.assertIn('starter-vless-xhttp-tls', saved)
            self.assertIn('starter-trusttunnel-v6', saved)

    def test_cli_info_dispatch_json(self):
        with tempfile.TemporaryDirectory() as td:
            data_dir = Path(td) / 'data'
            opt_dir = Path(td) / 'opt'
            opt_dir.mkdir(parents=True)
            _seed_full_stack_db(data_dir / 'x-ui.db')
            res = subprocess.run(
                [
                    sys.executable,
                    str(REPO_ROOT / 'bin/3xui-work-sun'),
                    'info',
                    '--data-dir', str(data_dir),
                    '--opt-dir', str(opt_dir),
                    '--json',
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res.returncode, 0, res.stderr)
            payload = json.loads(res.stdout)
            self.assertEqual(len(payload['inbounds']), 17)
            self.assertEqual(payload['inbounds'][1]['client'], 'starter-vless-xhttp-h2flow')


if __name__ == '__main__':
    unittest.main()
