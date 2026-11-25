"""TOCTOU and ABA safety tests for release/veth_guard.py."""
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest

RELEASE_DIR = Path(__file__).resolve().parents[2] / 'release'
if str(RELEASE_DIR) not in sys.path:
    sys.path.insert(0, str(RELEASE_DIR))

from recovery_journal import RecoveryRequiredError
import veth_guard as vg


def _fake_runner(state):
    calls = []

    def run(cmd):
        calls.append(list(cmd))
        if cmd[:5] == ['ip', '-j', '-d', 'link', 'show']:
            dev = cmd[6]
            if dev not in state:
                raise RuntimeError(f'Device "{dev}" does not exist.')
            return json.dumps([state[dev]])
        if cmd[:4] == ['ip', 'link', 'del', 'dev']:
            dev = cmd[4]
            state.pop(dev, None)
            return ''
        raise AssertionError(f'unexpected command: {cmd}')

    return run, calls


def _base_veth(ifname='veth-test0', ifindex=12, peer_name='veth-test1', peer_ifindex=13,
               address='02:42:ac:11:00:02', master=None, slave_kind=None, link_netnsid=None):
    linkinfo = {'info_kind': 'veth'}
    if slave_kind:
        linkinfo['info_slave_kind'] = slave_kind
    entry = {
        'ifindex': ifindex,
        'ifname': ifname,
        'link': peer_name,
        'address': address,
        'linkinfo': linkinfo,
    }
    if master is not None:
        entry['master'] = master
    if link_netnsid is not None:
        entry['link_netnsid'] = link_netnsid
        entry['link_index'] = peer_ifindex
        entry.pop('link', None)
    return {
        ifname: entry,
        peer_name: {
            'ifindex': peer_ifindex,
            'ifname': peer_name,
            'link': ifname,
            'address': '02:42:ac:11:00:03',
            'linkinfo': {'info_kind': 'veth'},
        },
    }


class VethGuardTests(unittest.TestCase):
    def test_record_verify_and_safe_remove_happy_path(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            if os.name == 'posix':
                root.chmod(0o700)
            netns = root / 'netns'
            netns.write_text('ns', encoding='utf-8')
            rec_path = root / 'veth-test0.json'
            state = _base_veth()
            run_cmd, calls = _fake_runner(state)

            rec = vg.record_veth_ownership(rec_path, 'veth-test0', run_cmd=run_cmd, netns_path=str(netns))
            self.assertEqual(rec['ifindex'], 12)
            self.assertEqual(rec['peer_ifindex'], 13)
            self.assertEqual(rec['link_kind'], 'veth')

            res = vg.safe_remove_veth(rec_path, 'veth-test0', run_cmd=run_cmd, netns_path=str(netns))
            self.assertTrue(res['removed'])
            self.assertIn(['ip', 'link', 'del', 'dev', 'veth-test0'], calls)
            self.assertNotIn('veth-test0', state)
            self.assertFalse(rec_path.exists())

    def test_aba_recreated_ifindex_refused_with_zero_deletes(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            if os.name == 'posix':
                root.chmod(0o700)
            netns = root / 'netns'
            netns.write_text('ns', encoding='utf-8')
            rec_path = root / 'veth-test0.json'
            state = _base_veth(ifindex=12, peer_ifindex=13)
            run_cmd, calls = _fake_runner(state)
            vg.record_veth_ownership(rec_path, 'veth-test0', run_cmd=run_cmd, netns_path=str(netns))

            # Simulate ABA: veth deleted and a different veth created with same name & new ifindex
            state.clear()
            state.update(_base_veth(ifindex=99, peer_ifindex=13))
            calls.clear()

            with self.assertRaisesRegex(RecoveryRequiredError, 'RECOVERY_REQUIRED:.*ifindex'):
                vg.safe_remove_veth(rec_path, 'veth-test0', run_cmd=run_cmd, netns_path=str(netns))
            self.assertFalse(any(c[:3] == ['ip', 'link', 'del'] for c in calls))
            self.assertIn('veth-test0', state)

    def test_mac_peer_netns_kind_and_bridge_mismatches_refuse_delete(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            if os.name == 'posix':
                root.chmod(0o700)
            netns1 = root / 'netns1'
            netns1.write_text('ns1', encoding='utf-8')
            netns2 = root / 'netns2'
            netns2.write_text('ns2', encoding='utf-8')
            rec_path = root / 'veth-test0.json'

            base = _base_veth()
            run_cmd, calls = _fake_runner(base)
            vg.record_veth_ownership(rec_path, 'veth-test0', run_cmd=run_cmd, netns_path=str(netns1))

            scenarios = (
                ('mac', _base_veth(address='aa:bb:cc:dd:ee:ff'), str(netns1), 'address'),
                ('peer', _base_veth(peer_ifindex=777), str(netns1), 'peer_ifindex'),
                ('bridge', _base_veth(master='docker0', slave_kind='bridge'), str(netns1), 'master='),
                ('foreign_netnsid', _base_veth(link_netnsid=2), str(netns1), 'link_netnsid'),
                ('netns_inode', _base_veth(), str(netns2), 'netns_inode'),
            )
            for label, mutated, ns_path, regex in scenarios:
                with self.subTest(label=label):
                    calls.clear()
                    mut_run, mut_calls = _fake_runner(mutated)
                    with self.assertRaisesRegex(RecoveryRequiredError, regex):
                        vg.safe_remove_veth(rec_path, 'veth-test0', run_cmd=mut_run, netns_path=ns_path)
                    self.assertFalse(any(c[:3] == ['ip', 'link', 'del'] for c in mut_calls))

            # Non-veth interface kind (e.g. wireguard/dummy)
            non_veth = {
                'veth-test0': {
                    'ifindex': 12,
                    'ifname': 'veth-test0',
                    'address': '02:42:ac:11:00:02',
                    'linkinfo': {'info_kind': 'dummy'},
                }
            }
            nv_run, nv_calls = _fake_runner(non_veth)
            with self.assertRaisesRegex(RecoveryRequiredError, 'non-veth'):
                vg.safe_remove_veth(rec_path, 'veth-test0', run_cmd=nv_run, netns_path=str(netns1))
            self.assertFalse(any(c[:3] == ['ip', 'link', 'del'] for c in nv_calls))

    def test_missing_or_corrupt_record_refuses_delete(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            if os.name == 'posix':
                root.chmod(0o700)
            netns = root / 'netns'
            netns.write_text('ns', encoding='utf-8')
            state = _base_veth()
            run_cmd, calls = _fake_runner(state)

            missing = root / 'missing.json'
            with self.assertRaisesRegex(RecoveryRequiredError, 'missing state file'):
                vg.safe_remove_veth(missing, 'veth-test0', run_cmd=run_cmd, netns_path=str(netns))
            self.assertEqual(calls, [])

            corrupt = root / 'corrupt.json'
            corrupt.write_text('{bad json', encoding='utf-8')
            if os.name == 'posix':
                corrupt.chmod(0o600)
            with self.assertRaisesRegex(RecoveryRequiredError, 'RECOVERY_REQUIRED:'):
                vg.safe_remove_veth(corrupt, 'veth-test0', run_cmd=run_cmd, netns_path=str(netns))
            self.assertEqual(calls, [])

    def test_real_kernel_veth_aba_when_cap_net_admin_available(self):
        if os.name != 'posix' or os.geteuid() != 0 or not Path('/proc/self/status').is_file():
            self.skipTest('requires Linux root with /proc/self/status')
        status = dict(line.split(':', 1) for line in Path('/proc/self/status').read_text().splitlines() if ':' in line)
        if not (int(status['CapEff'].strip(), 16) & (1 << 12)):
            self.skipTest('requires CAP_NET_ADMIN')
        import shutil
        import subprocess
        if not shutil.which('ip'):
            self.skipTest('requires iproute2')

        a, b = 'vethga0', 'vethgb0'
        for dev in (a, b):
            subprocess.run(['ip', 'link', 'del', 'dev', dev], stderr=subprocess.DEVNULL)
        try:
            subprocess.run(['ip', 'link', 'add', a, 'type', 'veth', 'peer', 'name', b], check=True)
            with tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                root.chmod(0o700)
                rec = root / 'vethga0.json'
                vg.record_veth_ownership(rec, a)
                # Real ABA: delete and recreate same name -> new ifindex + MAC
                subprocess.run(['ip', 'link', 'del', 'dev', a], check=True)
                subprocess.run(['ip', 'link', 'add', a, 'type', 'veth', 'peer', 'name', b], check=True)
                with self.assertRaisesRegex(RecoveryRequiredError, 'RECOVERY_REQUIRED:'):
                    vg.safe_remove_veth(rec, a)
                # Verify original interface was NOT deleted on mismatch (still exists!)
                check = subprocess.run(['ip', 'link', 'show', 'dev', a], capture_output=True)
                self.assertEqual(check.returncode, 0)
        finally:
            subprocess.run(['ip', 'link', 'del', 'dev', a], stderr=subprocess.DEVNULL)


if __name__ == '__main__':
    unittest.main()
