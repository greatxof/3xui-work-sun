import json
import pathlib
import shutil
import subprocess
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]
RELEASE_DIR = ROOT / 'release'
if str(RELEASE_DIR) not in sys.path:
    sys.path.insert(0, str(RELEASE_DIR))

import work_sun_cli


class UninstallAndVersionPinTests(unittest.TestCase):
    def test_uninstall_script_covers_all_managed_artifacts_and_preserves_acme_by_default(self):
        text = (ROOT / 'uninstall.sh').read_text(encoding='utf-8')
        for expected in (
            '/usr/local/sbin/openvpn-errorfree',
            '/usr/local/sbin/trusttunnel-endpoint',
            '/etc/sysctl.d/99-3xui-work-sun-ipv6.conf',
            '/etc/nftables.d/3xui-work-sun.nft',
            '/root/h2flow-client-bundle.json',
            '/root/starter-openvpn.ovpn',
            '/root/starter-trusttunnel.toml',
            '/root/cascade-trusttunnel',
            '--purge-backups',
            '--purge-acme',
        ):
            self.assertIn(expected, text)

    def test_quick_install_copies_uninstall_sh_and_enforces_strict_version_pinning(self):
        text = (ROOT / 'quick-install.sh').read_text(encoding='utf-8')
        self.assertIn('cp -f "${src_repo}/uninstall.sh" "${OPT_WORK_SUN}/uninstall.sh"', text)
        self.assertIn('check_downgrade_guard', text)
        self.assertIn('DOWNGRADE_REFUSED', text)
        self.assertIn('UNINSTALL_REFUSED: non-interactive --uninstall requires --yes', text)
        self.assertIn('refs/tags/${TARGET_VERSION}.tar.gz', text)
        self.assertIn("if status != 'RELEASED':", text)
        self.assertIn('Signed releaseFiles verification failed', text)

    def test_cli_uninstall_dry_run_and_fail_closed_guards(self):
        # Missing --full fails closed
        rc = work_sun_cli.main(['uninstall', '--dry-run', '--json'])
        self.assertEqual(rc, 1)

        # --full --dry-run --json succeeds and preserves ACME & backups by default
        import io
        from contextlib import redirect_stdout

        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = work_sun_cli.main([
                'uninstall',
                '--full',
                '--dry-run',
                '--json',
                '--script-path',
                str(ROOT / 'uninstall.sh'),
            ])
        self.assertEqual(rc, 0)
        payload = json.loads(buf.getvalue())
        self.assertEqual(payload['status'], 'DRY_RUN_OK')
        self.assertFalse(payload['purgeAcme'])
        self.assertFalse(payload['purgeBackups'])
        self.assertIn('--confirm-uninstall', payload['args'])
        self.assertIn('--purge-data', payload['args'])
        self.assertIn('--confirm-purge-data', payload['args'])
        self.assertNotIn('--purge-acme', payload['args'])

    def test_quick_install_bash_dry_run_for_version_pin_and_uninstall(self):
        bash = shutil.which('bash')
        if not bash or sys.platform == 'win32':
            self.skipTest('POSIX bash dry-run test runs on Linux/macOS')

        # Syntax check
        for script in ('quick-install.sh', 'uninstall.sh'):
            res = subprocess.run([bash, '-n', str(ROOT / script)], capture_output=True, text=True)
            self.assertEqual(res.returncode, 0, f'{script} syntax error: {res.stderr}')

        # --version pins branch strictly to tag (no split-brain)
        res = subprocess.run(
            [bash, str(ROOT / 'quick-install.sh'), '--upgrade', '--version', 'v1.9.0', '--allow-downgrade', '--dry-run'],
            capture_output=True,
            text=True,
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        plan = json.loads(res.stdout)
        self.assertEqual(plan['mode'], 'upgrade')
        self.assertEqual(plan['targetVersion'], 'v1.9.0')
        self.assertEqual(plan['branch'], 'v1.9.0')
        self.assertTrue(plan['allowDowngrade'])

        # --uninstall --dry-run preserves ACME by default
        res_u = subprocess.run(
            [bash, str(ROOT / 'quick-install.sh'), '--uninstall', '--yes', '--dry-run'],
            capture_output=True,
            text=True,
        )
        self.assertEqual(res_u.returncode, 0, res_u.stderr)
        plan_u = json.loads(res_u.stdout)
        self.assertEqual(plan_u['mode'], 'uninstall')
        self.assertFalse(plan_u['purgeAcme'])
        self.assertFalse(plan_u['purgeBackups'])


if __name__ == '__main__':
    unittest.main()
