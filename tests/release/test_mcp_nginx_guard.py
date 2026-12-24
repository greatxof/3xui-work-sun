"""Regression tests for Nginx WAN 404 guard on /panel/api/mcp (fresh install and --upgrade)."""
from __future__ import annotations

import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'release'))

import host_migration
import preview_install
import preview_two_domain


class MCPNginxGuardTests(unittest.TestCase):
    def test_two_domain_nginx_blocks_mcp_and_normalizes_panel_path(self):
        # Deliberately pass panel_path without trailing slash to verify normalization
        spec = {
            'subscription_domain': 'sub.example.com',
            'panel_path': '/console-0123456789abcdef',
            'web_port': 2053,
        }
        cfg = preview_two_domain.nginx(
            'vpn.example.com',
            80,
            ('/tmp/cert.pem', '/tmp/key.pem'),
            {'port': 2096, 'paths': ['/sub/']},
            '198.51.100.10',
            spec,
        ).decode('utf-8')
        exact = 'location = /console-0123456789abcdef/panel/api/mcp { return 404; }'
        prefix = 'location ^~ /console-0123456789abcdef/panel/api/mcp/ { return 404; }'
        # Must appear in BOTH TLS blocks (18443 and Self-Steal 19444)
        self.assertEqual(cfg.count(exact), 2)
        self.assertEqual(cfg.count(prefix), 2)
        self.assertNotIn('/console-0123456789abcdefpanel/api/mcp', cfg)
        # Must appear before location ^~ /console-0123456789abcdef/
        self.assertLess(cfg.index(exact), cfg.index('location ^~ /console-0123456789abcdef/ {'))

    def test_single_domain_nginx_blocks_mcp(self):
        cfg = preview_install.nginx_config(
            'example.com',
            80,
            sandbox=('/tmp/cert.pem', '/tmp/key.pem'),
        ).decode('utf-8')
        self.assertIn('location = /panel/api/mcp { return 404; }', cfg)
        self.assertIn('location ^~ /panel/api/mcp/ { return 404; }', cfg)

    def test_upgrade_host_migration_injects_mcp_guard_idempotently(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            nginx_conf = root / '3xui-work-sun-preview.conf'
            panel_state = root / 'preview-panel.json'
            web_state = root / 'preview-web.json'
            panel_state.write_text(
                json.dumps({'layout': {'panel_path': '/console-0123456789abcdef/'}}),
                encoding='utf-8',
            )
            web_state.write_text(json.dumps({'nginx': {'sha256': 'old'}}), encoding='utf-8')
            legacy_cfg = (
                'server {\n'
                '    location = /console-0123456789abcdef { return 308 /console-0123456789abcdef/; }\n'
                '    location ^~ /console-0123456789abcdef/ {\n'
                '        proxy_pass http://127.0.0.1:2053;\n'
                '    }\n'
                '}\n'
                'server {\n'
                '    location = /console-0123456789abcdef { return 308 /console-0123456789abcdef/; }\n'
                '    location ^~ /console-0123456789abcdef/ {\n'
                '        proxy_pass http://127.0.0.1:2053;\n'
                '    }\n'
                '}\n'
            )
            nginx_conf.write_text(legacy_cfg, encoding='utf-8')
            cmds = []

            def fake_run(argv, check=False, timeout=30):
                cmds.append(list(argv))
                return subprocess.CompletedProcess(argv, 0, '', '')

            changed = host_migration._ensure_nginx_mcp_guard(
                nginx_conf,
                panel_state,
                web_state,
                run_cmd=fake_run,
                skip_service_ops=False,
            )
            self.assertTrue(changed)
            text = nginx_conf.read_text(encoding='utf-8')
            self.assertEqual(text.count('location = /console-0123456789abcdef/panel/api/mcp { return 404; }'), 2)
            self.assertEqual(text.count('location ^~ /console-0123456789abcdef/panel/api/mcp/ { return 404; }'), 2)
            self.assertIn(['nginx', '-t'], cmds)
            self.assertIn(['systemctl', 'reload', 'nginx'], cmds)

            # Second call is a strict no-op
            cmds.clear()
            changed2 = host_migration._ensure_nginx_mcp_guard(
                nginx_conf,
                panel_state,
                web_state,
                run_cmd=fake_run,
                skip_service_ops=False,
            )
            self.assertFalse(changed2)
            self.assertEqual(cmds, [])


if __name__ == '__main__':
    unittest.main()
