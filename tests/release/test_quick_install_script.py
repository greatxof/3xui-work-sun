"""Tests for public one-line bootstrapper quick-install.sh."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import unittest

REPO_ROOT = Path(__file__).resolve().parents[2]
SCRIPT_PATH = REPO_ROOT / 'quick-install.sh'


def _find_bash() -> str:
    for cand in (
        shutil.which('bash'),
        r'C:\Program Files\Git\bin\bash.exe',
        r'C:\Program Files\Git\usr\bin\bash.exe',
    ):
        if cand and Path(cand).is_file():
            # Avoid Windows WSL shim if no WSL distro bash is configured
            if os.name == 'nt' and cand.lower().endswith(r'\windows\system32\bash.exe'):
                continue
            return cand
    raise RuntimeError('GNU bash is required to test quick-install.sh')


def _clean_env() -> dict[str, str]:
    env = dict(os.environ)
    env.pop('GH_TOKEN', None)
    env.pop('GITHUB_TOKEN', None)
    return env


class QuickInstallScriptTests(unittest.TestCase):
    def test_script_hygiene_and_bash_syntax(self):
        self.assertTrue(SCRIPT_PATH.is_file(), 'quick-install.sh must exist at repo root')
        raw = SCRIPT_PATH.read_bytes()
        self.assertNotIn(b'\r\n', raw, 'quick-install.sh must use LF line endings')
        text = raw.decode('utf-8')
        self.assertTrue(text.startswith('#!/usr/bin/env bash\n'))
        self.assertIn('set -euo pipefail', text)
        self.assertIn('mktemp -d', text)
        self.assertIn('trap cleanup EXIT', text)
        self.assertNotIn('eval ', text)
        self.assertNotIn('/' + 'tmp/', text)

        bash_bin = _find_bash()
        res = subprocess.run([bash_bin, '-n', str(SCRIPT_PATH)], capture_output=True, text=True)
        self.assertEqual(res.returncode, 0, res.stderr)

    def test_help_and_dry_run_modes_work_without_github_token(self):
        bash_bin = _find_bash()
        env = _clean_env()

        help_res = subprocess.run(
            [bash_bin, str(SCRIPT_PATH), '--help'],
            capture_output=True, text=True, env=env,
        )
        self.assertEqual(help_res.returncode, 0, help_res.stderr)
        for flag in (
            '--core', '--with-h2flow-inbound', '--no-h2flow-inbound',
            '--no-openvpn', '--ensure-openvpn', '--openvpn-port', '--no-starter-inbounds',
            '--reality-mode', '--upgrade', '--rollback', '--list-backups', '--version', '--branch', '--dry-run',
            '--detach', '--foreground', '--no-detach', '--attach', '--no-attach', '--status',
        ):
            self.assertIn(flag, help_res.stdout)

        # Clean install dry-run enables full 12-inbound IPv4 stack out of the box (6 base + h2Flow + OpenVPN + 4 TrustTunnel suite)
        dr_clean = subprocess.run(
            [bash_bin, str(SCRIPT_PATH), '--domain', 'vpn.example.com', '--sub-domain', 'sub.example.com', '--dry-run'],
            capture_output=True, text=True, env=env,
        )
        self.assertEqual(dr_clean.returncode, 0, dr_clean.stderr)
        payload1 = json.loads(dr_clean.stdout)
        self.assertEqual(payload1['status'], 'DRY_RUN_OK')
        self.assertFalse(payload1['githubTokenRequired'])
        self.assertEqual(payload1['mode'], 'install')
        self.assertEqual(payload1['coreProfile'], 'jolymmiles-h2flow')
        self.assertTrue(payload1['withH2FlowInbound'])
        self.assertTrue(payload1['withOpenVPNInbound'])
        self.assertEqual(payload1['openVPNPort'], 41194)
        self.assertEqual(payload1['starterInboundCount'], 12)
        self.assertTrue(any('create-openvpn' in a for a in payload1['actions']))

        # --no-openvpn skips OpenVPN while keeping 11 inbounds (6 base + h2Flow + 4 TrustTunnel suite)
        dr_no_ovpn = subprocess.run(
            [bash_bin, str(SCRIPT_PATH), '--domain', 'vpn.example.com', '--sub-domain', 'sub.example.com', '--no-openvpn', '--dry-run'],
            capture_output=True, text=True, env=env,
        )
        self.assertEqual(dr_no_ovpn.returncode, 0, dr_no_ovpn.stderr)
        payload_no_ovpn = json.loads(dr_no_ovpn.stdout)
        self.assertFalse(payload_no_ovpn['withOpenVPNInbound'])
        self.assertTrue(payload_no_ovpn['withH2FlowInbound'])
        self.assertEqual(payload_no_ovpn['starterInboundCount'], 11)

        # --no-starter-inbounds keeps only 6 base inbounds
        dr_base6 = subprocess.run(
            [bash_bin, str(SCRIPT_PATH), '--domain', 'vpn.example.com', '--sub-domain', 'sub.example.com', '--no-starter-inbounds', '--dry-run'],
            capture_output=True, text=True, env=env,
        )
        self.assertEqual(dr_base6.returncode, 0, dr_base6.stderr)
        payload_base6 = json.loads(dr_base6.stdout)
        self.assertFalse(payload_base6['withH2FlowInbound'])
        self.assertFalse(payload_base6['withOpenVPNInbound'])
        self.assertTrue(payload_base6['noStarterInbounds'])
        self.assertEqual(payload_base6['starterInboundCount'], 6)

        # Clean install with explicit version tag + custom OpenVPN port dry-run
        dr_h2 = subprocess.run(
            [
                bash_bin, str(SCRIPT_PATH),
                '--domain', 'vpn.example.com',
                '--sub-domain', 'sub.example.com',
                '--version', 'v1.3.1',
                '--core', 'jolymmiles-h2flow',
                '--with-h2flow-inbound',
                '--openvpn-port', '42194',
                '--reality-mode', 'auto',
                '--dry-run',
            ],
            capture_output=True, text=True, env=env,
        )
        self.assertEqual(dr_h2.returncode, 0, dr_h2.stderr)
        payload2 = json.loads(dr_h2.stdout)
        self.assertEqual(payload2['targetVersion'], 'v1.3.1')
        self.assertEqual(payload2['coreProfile'], 'jolymmiles-h2flow')
        self.assertTrue(payload2['withH2FlowInbound'])
        self.assertTrue(payload2['withOpenVPNInbound'])
        self.assertEqual(payload2['openVPNPort'], 42194)
        self.assertEqual(payload2['realityMode'], 'auto')

        # Upgrade dry-run is idempotent (preserves existing inbounds without auto-recreating)
        env_with_ver = dict(env)
        env_with_ver['XUI_VERSION'] = 'v1.3.0'
        dr_upg = subprocess.run(
            [bash_bin, str(SCRIPT_PATH), '--upgrade', '--core', 'jolymmiles-h2flow', '--dry-run'],
            capture_output=True, text=True, env=env_with_ver,
        )
        self.assertEqual(dr_upg.returncode, 0, dr_upg.stderr)
        payload3 = json.loads(dr_upg.stdout)
        self.assertEqual(payload3['mode'], 'upgrade')
        self.assertEqual(payload3['targetVersion'], 'v1.3.0')
        self.assertFalse(payload3['withH2FlowInbound'])
        self.assertFalse(payload3['withOpenVPNInbound'])
        self.assertTrue(any('verify-h2flow' in a for a in payload3['actions']))
        self.assertTrue(any('preserve any existing OpenVPN' in a for a in payload3['actions']))

        # --upgrade --ensure-openvpn turns on idempotent OpenVPN check
        dr_upg_ovpn = subprocess.run(
            [bash_bin, str(SCRIPT_PATH), '--upgrade', '--ensure-openvpn', '--dry-run'],
            capture_output=True, text=True, env=env,
        )
        self.assertEqual(dr_upg_ovpn.returncode, 0, dr_upg_ovpn.stderr)
        payload_upg_ovpn = json.loads(dr_upg_ovpn.stdout)
        self.assertTrue(payload_upg_ovpn['withOpenVPNInbound'])

    def test_invalid_arguments_rejected(self):
        bash_bin = _find_bash()
        env = _clean_env()
        for bad_args in (
            ['--core', 'unknown-core', '--dry-run'],
            ['--reality-mode', 'invalid', '--dry-run'],
            ['--branch', '../escape', '--dry-run'],
            ['--version', '../bad', '--dry-run'],
            ['--h2flow-port', '99999', '--dry-run'],
            ['--openvpn-port', '99999', '--dry-run'],
            ['--openvpn-port', '80', '--dry-run'],
        ):
            res = subprocess.run(
                [bash_bin, str(SCRIPT_PATH), *bad_args],
                capture_output=True, text=True, env=env,
            )
            self.assertNotEqual(res.returncode, 0, f'expected failure for {bad_args}')


if __name__ == '__main__':
    unittest.main()
