#!/usr/bin/env python3
"""Tests for unified persistent firewall (nftables + ufw), orphan tunnel reaper, and uninstall cleanup."""
import json
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import unittest

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / 'release'))

import firewall_sync
import net_dualstack as dualstack
import udp_443_redirect


class FirewallAndOrphanCleanupTests(unittest.TestCase):
    def test_ruleset_has_loopback_guard_and_cascade_slot_ports(self):
        ruleset = dualstack.build_nftables_ruleset(
            ipv6_enabled=True,
            udp_443_hysteria2=True,
            hy2_port=24443,
            wg_port=51820,
            awg_port=29177,
            openvpn_port=41194,
            extra_tcp_ports=(28443, 28445),
            extra_udp_ports=(24444, 29178),
            egress_v6_iface='eth0',
        )
        self.assertIn('iifname != "lo" udp dport 443 redirect to :24443', ruleset)
        self.assertIn('24444', ruleset)
        self.assertIn('29178', ruleset)
        self.assertIn('28443', ruleset)
        self.assertIn('iifname != "eth0" oifname "eth0" meta nfproto ipv6 masquerade', ruleset)
        self.assertEqual(ruleset.count('redirect to :24443'), 1)

    def test_udp_443_redirect_includes_loopback_guard(self):
        ruleset = udp_443_redirect.render_nft_ruleset(24443)
        self.assertIn('iifname != "lo" udp dport 443 redirect to :24443', ruleset)

    def test_orphan_reaper_cleans_dirs_files_units_and_firewall_rules(self):
        with tempfile.TemporaryDirectory() as tmp:
            tdir = Path(tmp)
            db_path = tdir / 'x-ui.db'
            tt_dir = tdir / 'trusttunnel'
            ovpn_dir = tdir / 'openvpn'
            tt_dir.mkdir()
            ovpn_dir.mkdir()

            # Active: tt id=10, ovpn id=11. Orphans: tt id=26, ovpn id=13.
            conn = sqlite3.connect(str(db_path))
            try:
                conn.execute('CREATE TABLE inbounds (id INTEGER PRIMARY KEY, protocol TEXT)')
                conn.execute("INSERT INTO inbounds (id, protocol) VALUES (10, 'trusttunnel')")
                conn.execute("INSERT INTO inbounds (id, protocol) VALUES (11, 'openvpn')")
                conn.commit()
            finally:
                conn.close()

            (tt_dir / 'instance-10').mkdir()
            (tt_dir / 'instance-26').mkdir()
            (tt_dir / 'instance-26' / 'vpn.toml').write_text('secret', encoding='utf-8')
            (ovpn_dir / 'server-11.conf').write_text('active', encoding='utf-8')
            (ovpn_dir / 'server-13.conf').write_text('orphan', encoding='utf-8')
            (ovpn_dir / 'ca-13.crt').write_text('orphan-ca', encoding='utf-8')

            calls = []

            def fake_run(argv, *, input_text=None, timeout=20):
                calls.append(list(argv))
                if argv[0] == 'systemctl' and argv[1] == 'list-units':
                    return subprocess.CompletedProcess(
                        argv, 0,
                        'x-ui-trusttunnel@10.service loaded active running\n'
                        'x-ui-trusttunnel@26.service loaded failed failed\n'
                        'x-ui-openvpn@13.service loaded inactive dead\n',
                        '',
                    )
                if argv[0] == 'nft' and argv[1] == '-a':
                    if argv[5] == 'xui_trusttunnel':
                        return subprocess.CompletedProcess(
                            argv, 0,
                            'table inet xui_trusttunnel { # handle 4\n'
                            '    chain input { # handle 1\n'
                            '        tcp dport 28443 accept comment "tt-10" # handle 5\n'
                            '        tcp dport 29443 accept comment "tt-26" # handle 9\n'
                            '    }\n'
                            '}\n',
                            '',
                        )
                    if argv[5] == 'xui_openvpn':
                        return subprocess.CompletedProcess(
                            argv, 0,
                            'table inet xui_openvpn { # handle 6\n'
                            '    chain input { # handle 1\n'
                            '        udp dport 41194 accept comment "ovpn-13" # handle 3800\n'
                            '    }\n'
                            '}\n',
                            '',
                        )
                    return subprocess.CompletedProcess(argv, 1, '', 'no such table')
                if argv[0] == 'ufw' and argv[1] == 'status':
                    return subprocess.CompletedProcess(
                        argv, 0,
                        'Status: active\n'
                        '[ 1] 28443/tcp ALLOW IN Anywhere # tt-10\n'
                        '[ 2] 29443/tcp ALLOW IN Anywhere # tt-26\n',
                        '',
                    )
                return subprocess.CompletedProcess(argv, 0, '', '')

            res = firewall_sync.cleanup_orphaned_tunnels(
                db_path=db_path,
                tt_dir=tt_dir,
                ovpn_dir=ovpn_dir,
                dry_run=False,
                run_fn=fake_run,
                which_fn=lambda name: name if name in ('systemctl', 'nft', 'ufw') else None,
            )
            self.assertEqual(res['status'], 'cleaned')
            self.assertTrue((tt_dir / 'instance-10').is_dir())
            self.assertFalse((tt_dir / 'instance-26').exists())
            self.assertTrue((ovpn_dir / 'server-11.conf').is_file())
            self.assertFalse((ovpn_dir / 'server-13.conf').exists())
            self.assertFalse((ovpn_dir / 'ca-13.crt').exists())
            self.assertIn(['nft', 'delete', 'rule', 'inet', 'xui_trusttunnel', 'input', 'handle', '9'], calls)
            self.assertIn(['nft', 'delete', 'rule', 'inet', 'xui_openvpn', 'input', 'handle', '3800'], calls)
            self.assertIn(['ufw', '--force', 'delete', '2'], calls)
            self.assertIn(['systemctl', 'disable', '--now', 'x-ui-trusttunnel@26.service'], calls)
            self.assertIn(['systemctl', 'disable', '--now', 'x-ui-openvpn@13.service'], calls)

    def test_uninstall_script_cleans_iptables_ufw_and_uses_sqlite_backup(self):
        script = (REPO_ROOT / 'uninstall.sh').read_text(encoding='utf-8')
        self.assertIn('3xui-work-sun-firewall.service', script)
        self.assertIn('for ipt_bin in iptables ip6tables; do', script)
        self.assertIn('ufw --force delete', script)
        self.assertIn('sqlite3 "$SRC_DB" ".backup', script)
        self.assertIn('/etc/3xui-work-sun/hy2-udp443.nft', script)


if __name__ == '__main__':
    unittest.main()
