"""Tests for dedicated IPv6 starter inbound provisioning, firewall rules, and idempotency."""
from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import unittest

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / 'release'))

import net_dualstack as dualstack  # noqa: E402
import preview_ipv6_inbounds as ipv6_mod  # noqa: E402
import sub_sort_order as sort_order  # noqa: E402
import vps_geo_remark as geo_remark  # noqa: E402


RFC_V6 = '2001:db8::10'
SCRIPT_PATH = REPO_ROOT / 'quick-install.sh'


def _find_bash() -> str:
    for cand in (
        shutil.which('bash'),
        r'C:\Program Files\Git\bin\bash.exe',
        r'C:\Program Files\Git\usr\bin\bash.exe',
    ):
        if cand and Path(cand).is_file():
            if os.name == 'nt' and cand.lower().endswith(r'\windows\system32\bash.exe'):
                continue
            return cand
    raise RuntimeError('GNU bash is required')


class FakePanelAPI:
    def __init__(self, inbounds=None, clients=None):
        self.inbounds = list(inbounds or [])
        self.clients = list(clients or [])
        self.calls = []
        self._next_id = max((int(i.get('id', 0)) for i in self.inbounds), default=0) + 1

    def call(self, route, payload=None):
        self.calls.append((route, payload))
        if route == 'inbounds/list':
            return list(self.inbounds)
        if route == 'clients/list':
            return list(self.clients)
        if route == 'inbounds/add':
            row = dict(payload)
            row['id'] = self._next_id
            self._next_id += 1
            self.inbounds.append(row)
            return dict(row)
        if route == 'clients/add':
            self.clients.append({'client': dict(payload['client']), 'inboundIds': list(payload['inboundIds'])})
            return {'ok': True}
        if route.endswith('/subSortIndex'):
            ib_id = int(route.split('/')[1])
            for row in self.inbounds:
                if row['id'] == ib_id:
                    row['subSortIndex'] = int(payload['subSortIndex'])
            return {'ok': True}
        raise AssertionError(f'unexpected API call: {route}')


def _base_inbounds():
    return [
        {
            'id': 1,
            'tag': 'VLESS-REALITY-XHTTP-H2',
            'port': 8443,
            'listen': '127.0.0.1',
            'protocol': 'vless',
            'streamSettings': {
                'network': 'xhttp',
                'security': 'reality',
                'xhttpSettings': {'path': '/xhttp-abc123/', 'mode': 'stream-up'},
                'realitySettings': {
                    'target': '127.0.0.1:19444',
                    'xver': 1,
                    'serverNames': ['example.com'],
                    'privateKey': 'existing-priv-key',
                    'settings': {'publicKey': 'existing-pub-key'},
                },
            },
        },
        {
            'id': 2,
            'tag': 'VLESS-TLS-XHTTP-H2',
            'port': 19441,
            'listen': '127.0.0.1',
            'protocol': 'vless',
        },
        {
            'id': 3,
            'tag': 'VLESS-REALITY-VISION',
            'port': 9443,
            'listen': '127.0.0.1',
            'protocol': 'vless',
            'streamSettings': {
                'network': 'tcp',
                'security': 'reality',
                'realitySettings': {
                    'target': '127.0.0.1:19444',
                    'xver': 1,
                    'serverNames': ['example.com'],
                    'privateKey': 'existing-priv-key',
                    'settings': {'publicKey': 'existing-pub-key'},
                },
            },
        },
        {'id': 4, 'tag': 'HYSTERIA2', 'port': 24443, 'listen': '::', 'protocol': 'hysteria'},
        {'id': 5, 'tag': 'AMNEZIAWG-3.1', 'port': 29177, 'listen': '203.0.113.10', 'protocol': 'amneziawg'},
        {'id': 6, 'tag': 'WIREGUARD', 'port': 51820, 'listen': '203.0.113.10', 'protocol': 'wireguard'},
        {'id': 7, 'tag': 'XHTTP-REALITY-ENC-H2FLOW', 'port': 10443, 'listen': '127.0.0.1', 'protocol': 'vless'},
        {'id': 8, 'tag': 'ovpn-41194', 'port': 41194, 'listen': '0.0.0.0', 'protocol': 'openvpn'},
    ]


def _fake_x25519(args, **kwargs):
    return subprocess.CompletedProcess(
        args, 0, stdout='PrivateKey: fresh-v6-priv\nPassword (PublicKey): fresh-v6-pub\n', stderr=''
    )


class DedicatedIPv6InboundsTests(unittest.TestCase):
    def test_provision_creates_two_isolated_ipv6_inbounds_and_is_idempotent(self):
        api = FakePanelAPI(
            inbounds=_base_inbounds(),
            clients=[
                {'client': {'email': 'preview-P3'}},
                {'client': {'email': 'preview-P0'}},
            ],
        )

        res1 = ipv6_mod.provision_ipv6_inbounds(
            api,
            address6=RFC_V6,
            domain='example.com',
            run_cmd_fn=_fake_x25519,
            vps_flag='🇩🇪',
            allow_documentation=True,
        )
        self.assertEqual(res1['status'], 'created')
        self.assertEqual(res1['address6'], RFC_V6)
        self.assertEqual(res1['ports'], [20443, 20444])
        self.assertEqual(len(res1['created']), 2)
        self.assertEqual(res1['preserved'], [])

        by_tag = {row['tag']: row for row in api.inbounds}
        vision = by_tag['VLESS-REALITY-VISION-IPV6']
        xhttp = by_tag['VLESS-REALITY-XHTTP-H2-IPV6']

        # Exact IPv6 listen and shareAddr (forces [2001:db8::10]:port in subscription URIs)
        self.assertEqual(vision['listen'], RFC_V6)
        self.assertEqual(vision['port'], 20443)
        self.assertEqual(vision['shareAddrStrategy'], 'custom')
        self.assertEqual(vision['shareAddr'], RFC_V6)
        self.assertIn('[IPv6]', vision['remark'])
        self.assertEqual(vision['subSortIndex'], 9)
        self.assertFalse(vision['disableFlow'])

        self.assertEqual(xhttp['listen'], RFC_V6)
        self.assertEqual(xhttp['port'], 20444)
        self.assertEqual(xhttp['shareAddrStrategy'], 'custom')
        self.assertEqual(xhttp['shareAddr'], RFC_V6)
        self.assertIn('[IPv6]', xhttp['remark'])
        self.assertEqual(xhttp['subSortIndex'], 10)
        self.assertTrue(xhttp['disableFlow'])
        self.assertEqual(xhttp['streamSettings']['network'], 'xhttp')
        self.assertEqual(xhttp['streamSettings']['xhttpSettings']['path'], '/xhttp-abc123-v6/')

        # Unique -v6 emails for DB client_traffics UNIQUE(email) isolation
        v6_clients = [c['client'] for c in api.clients if c['client']['email'].endswith('-v6')]
        self.assertEqual(len(v6_clients), 2)
        emails = {c['email'] for c in v6_clients}
        self.assertEqual(emails, {'starter-reality-vision-v6', 'starter-xhttp-reality-v6'})
        # Both share a subId so a single IPv6 starter subscription serves both protocols
        self.assertEqual(len({c['subId'] for c in v6_clients}), 1)

        # Idempotent re-run (--upgrade --ipv6 enable) must not duplicate
        calls_before = len(api.calls)
        res2 = ipv6_mod.provision_ipv6_inbounds(
            api,
            address6=RFC_V6,
            domain='example.com',
            run_cmd_fn=_fake_x25519,
            vps_flag='🇩🇪',
            allow_documentation=True,
        )
        self.assertEqual(res2['status'], 'unchanged')
        self.assertEqual(res2['created'], [])
        self.assertEqual(len(res2['preserved']), 2)
        new_routes = [r for r, _ in api.calls[calls_before:]]
        self.assertNotIn('inbounds/add', new_routes)
        self.assertNotIn('clients/add', new_routes)

    def test_port_and_email_collision_avoidance(self):
        inbounds = _base_inbounds() + [{'id': 99, 'tag': 'CUSTOM', 'port': 20443, 'listen': '0.0.0.0'}]
        api = FakePanelAPI(
            inbounds=inbounds,
            clients=[{'client': {'email': 'starter-reality-vision-v6'}}],
        )
        res = ipv6_mod.provision_ipv6_inbounds(
            api,
            address6=RFC_V6,
            domain='example.com',
            run_cmd_fn=_fake_x25519,
            vps_flag='🌐',
            allow_documentation=True,
        )
        self.assertEqual(res['status'], 'created')
        ports = {item['tag']: item['port'] for item in res['created']}
        self.assertNotEqual(ports['VLESS-REALITY-VISION-IPV6'], 20443)
        self.assertNotEqual(ports['VLESS-REALITY-VISION-IPV6'], ports['VLESS-REALITY-XHTTP-H2-IPV6'])
        emails = {item['tag']: item['email'] for item in res['created']}
        self.assertEqual(emails['VLESS-REALITY-VISION-IPV6'], 'starter-reality-vision-v6-2')
        self.assertEqual(emails['VLESS-REALITY-XHTTP-H2-IPV6'], 'starter-xhttp-reality-v6')

    def test_non_global_ipv6_rejected(self):
        api = FakePanelAPI(inbounds=_base_inbounds())
        for bad in ('::1', 'fe80::1', '192.0.2.1', ''):
            with self.assertRaises(ipv6_mod.Ipv6InboundError):
                ipv6_mod.provision_ipv6_inbounds(api, address6=bad, domain='example.com')

    def test_nftables_rules_for_ipv6_tcp_ports_only_when_enabled(self):
        v6_rules = dualstack.build_nftables_ruleset(
            ipv6_enabled=True,
            ipv6_tcp_ports=(20443, 20444),
        )
        self.assertIn('meta nfproto ipv6 tcp dport { 20443, 20444 } accept', v6_rules)

        v4_rules = dualstack.build_nftables_ruleset(
            ipv6_enabled=False,
            ipv6_tcp_ports=(20443, 20444),
        )
        self.assertNotIn('20443', v4_rules)
        self.assertNotIn('20444', v4_rules)

    def test_sub_sort_order_and_remarks_for_ipv6_tags(self):
        rows = [
            {'id': 10, 'tag': 'VLESS-REALITY-VISION-IPV6', 'subSortIndex': 0},
            {'id': 11, 'tag': 'VLESS-REALITY-XHTTP-H2-IPV6', 'subSortIndex': 0},
        ]
        self.assertEqual(dict(sort_order.plan_order(rows)), {10: 9, 11: 10})
        self.assertIn('[IPv6]', geo_remark.format_inbound_remark('VLESS-REALITY-VISION-IPV6', flag='🌐'))
        self.assertIn('[IPv6]', geo_remark.format_inbound_remark('VLESS-REALITY-XHTTP-H2-IPV6', flag='🌐'))

    def test_quick_install_dry_run_ipv4_vs_ipv6_enable_and_upgrade(self):
        bash_bin = _find_bash()
        env = dict(os.environ)

        # IPv4-only (--ipv6 disable): no dedicated IPv6 inbounds
        r_v4 = subprocess.run(
            [
                bash_bin, str(SCRIPT_PATH),
                '--domain', 'example.com', '--sub-domain', 'sub.example.com',
                '--ipv6', 'disable', '--dry-run',
            ],
            capture_output=True, text=True, env=env,
        )
        self.assertEqual(r_v4.returncode, 0, r_v4.stderr)
        p_v4 = json.loads(r_v4.stdout)
        self.assertFalse(p_v4['dedicatedIpv6Inbounds'])
        self.assertEqual(p_v4['starterInboundCount'], 8)
        self.assertFalse(any('create-ipv6' in a for a in p_v4['actions']))

        # --ipv6 enable clean install: 8 + 2 = 10 starter inbounds and create-ipv6 action
        r_v6 = subprocess.run(
            [
                bash_bin, str(SCRIPT_PATH),
                '--domain', 'example.com', '--sub-domain', 'sub.example.com',
                '--ipv6', 'enable', '--dry-run',
            ],
            capture_output=True, text=True, env=env,
        )
        self.assertEqual(r_v6.returncode, 0, r_v6.stderr)
        p_v6 = json.loads(r_v6.stdout)
        self.assertTrue(p_v6['dedicatedIpv6Inbounds'])
        self.assertEqual(p_v6['ipv6Mode'], 'enable')
        self.assertEqual(p_v6['starterInboundCount'], 10)
        self.assertTrue(any('create-ipv6' in a for a in p_v6['actions']))

        # --upgrade --ipv6 enable: includes idempotent create-ipv6 action
        r_upg = subprocess.run(
            [bash_bin, str(SCRIPT_PATH), '--upgrade', '--ipv6', 'enable', '--dry-run'],
            capture_output=True, text=True, env=env,
        )
        self.assertEqual(r_upg.returncode, 0, r_upg.stderr)
        p_upg = json.loads(r_upg.stdout)
        self.assertEqual(p_upg['mode'], 'upgrade')
        self.assertTrue(p_upg['dedicatedIpv6Inbounds'])
        self.assertTrue(any('create-ipv6' in a for a in p_upg['actions']))


if __name__ == '__main__':
    unittest.main()
