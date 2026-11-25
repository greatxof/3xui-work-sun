"""Safety guard tests for 3xui-work-sun universal entrypoints."""
from pathlib import Path
import shutil
import subprocess
import unittest


REPO = Path(__file__).resolve().parents[2]


class EntrypointSafetyTests(unittest.TestCase):
    def test_install_upgrade_uninstall_scripts_exist_with_lf_and_fail_closed_guards(self):
        sh = shutil.which('sh')
        self.assertIsNotNone(sh, 'POSIX sh is required')
        for script_name in ('install.sh', 'upgrade.sh', 'uninstall.sh'):
            path = REPO / script_name
            self.assertTrue(path.is_file(), f'missing entrypoint: {script_name}')
            raw = path.read_bytes()
            self.assertNotIn(b'\r\n', raw, f'CRLF found in {script_name}')
            res = subprocess.run([sh, '-n', str(path)], capture_output=True, text=True, check=False)
            self.assertEqual(res.returncode, 0, f'sh -n failed for {script_name}: {res.stderr}')

        # uninstall.sh must fail closed without explicit --confirm-uninstall
        un = subprocess.run([sh, str(REPO / 'uninstall.sh')], capture_output=True, text=True, check=False)
        self.assertNotEqual(un.returncode, 0)
        res_list = subprocess.run(
            [sh, str(REPO / 'install.sh'), '--list-placeholders'],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(res_list.returncode, 0, res_list.stderr)
        self.assertIn('xonix', res_list.stdout)


if __name__ == '__main__':
    unittest.main()
