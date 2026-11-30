"""Regression tests for path/argument hardening and v1.1.0 defaults in universal_installer."""
import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[2]
RELEASE_DIR = REPO_ROOT / 'release'
if str(RELEASE_DIR) not in sys.path:
    sys.path.insert(0, str(RELEASE_DIR))

import universal_installer as ui


def _fake_elf64():
    return b'\x7fELF\x02\x01' + (b'\x00' * 12) + b'\x3e\x00' + (b'\x00' * 100)


class UniversalInstallerSecurityTests(unittest.TestCase):
    def test_defaults_and_non_literal_subnets(self):
        self.assertEqual(ui.DEFAULT_RELEASE_TAG, 'v1.2.0')
        self.assertEqual(ui.DEFAULT_AWG_SUBNET, '10.88.32.0/24')
        self.assertEqual(ui.DEFAULT_WG_SUBNET, '10.89.8.0/24')

    def test_expected_work_sun_panel_sha_rejects_outside_and_symlinks(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            manifest = root / 'release-manifest.json'
            expected = 'a' * 64
            manifest.write_text(
                json.dumps({'artifactFiles': {'panel/x-ui': expected}}),
                encoding='utf-8',
            )
            self.assertEqual(ui._expected_work_sun_panel_sha(manifest, repo_root=root), expected)

            if os.name == 'posix':
                link = root / 'link-manifest.json'
                link.symlink_to('/etc/passwd')
                with self.assertRaisesRegex(ValueError, 'outside allowed directories'):
                    ui._expected_work_sun_panel_sha(link, repo_root=root)

        outside = Path('/etc/passwd') if os.name == 'posix' else Path('C:/Windows/System32/drivers/etc/hosts')
        with self.assertRaisesRegex(ValueError, 'outside allowed directories'):
            ui._expected_work_sun_panel_sha(outside)

    def test_obtain_work_sun_panel_binary_validates_inputs_and_paths(self):
        fake_elf = _fake_elf64()
        sha = hashlib.sha256(fake_elf).hexdigest()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src = root / 'custom-x-ui'
            src.write_bytes(fake_elf)
            dest = root / 'staged-x-ui'

            with self.assertRaisesRegex(ValueError, 'unsafe release tag'):
                ui.obtain_work_sun_panel_binary(root, sha, dest, release_tag='--bad-flag')
            with self.assertRaisesRegex(ValueError, 'unsafe release tag'):
                ui.obtain_work_sun_panel_binary(root, sha, dest, release_tag='v1.1.0/../v1.0.0')
            with self.assertRaisesRegex(ValueError, 'unsafe GitHub repository'):
                ui.obtain_work_sun_panel_binary(root, sha, dest, github_repo='bad repo/name')

            outside_dest = Path('/etc/x-ui-illegal') if os.name == 'posix' else Path('C:/Windows/Temp/illegal-x-ui')
            with self.assertRaisesRegex(ValueError, 'outside allowed directories'):
                ui.obtain_work_sun_panel_binary(root, sha, outside_dest, panel_binary=src)

            src_mode = ui.obtain_work_sun_panel_binary(root, sha, dest, panel_binary=src)
            self.assertEqual(src_mode, 'explicit')
            self.assertEqual(hashlib.sha256(dest.read_bytes()).hexdigest(), sha)

    def test_run_web_cli_validates_subcommands_and_flags(self):
        with self.assertRaisesRegex(ValueError, 'unsupported web subcommand'):
            ui._run_web_cli(REPO_ROOT, ['--help'])
        with self.assertRaisesRegex(ValueError, 'unsafe web CLI argument'):
            ui._run_web_cli(REPO_ROOT, ['set', '--arbitrary-flag'])
        with mock.patch.object(ui.subprocess, 'run') as run_mock:
            run_mock.return_value = mock.MagicMock(returncode=0)
            ui._run_web_cli(REPO_ROOT, ['set', 'screenlab-v2', '--reload-nginx'], check=False)
            run_mock.assert_called_once()

    def test_write_installed_release_record_confines_paths(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            manifest = root / 'release-manifest.json'
            manifest.write_text(json.dumps({'version': '3.11.0-work-sun'}), encoding='utf-8')
            state_dir = root / 'state'
            out = ui.write_installed_release_record(
                manifest_path=manifest,
                state_dir=state_dir,
                active_site='xonix',
                panel_version='3.11.0-work-sun',
            )
            self.assertTrue(out.is_file())

            outside = Path('/etc/illegal-manifest.json') if os.name == 'posix' else Path('C:/Windows/win.ini')
            with self.assertRaisesRegex(ValueError, 'outside allowed directories'):
                ui.write_installed_release_record(manifest_path=outside, state_dir=state_dir)


if __name__ == '__main__':
    unittest.main()
