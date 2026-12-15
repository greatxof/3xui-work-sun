"""Security regression tests for canonical path confinement and Xray binary validation."""
from pathlib import Path
import sys
import tempfile
import unittest

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from release import path_safety  # noqa: E402


class PathSafetyTests(unittest.TestCase):
    def test_safe_confined_path_allows_temp_and_rejects_escape(self):
        with tempfile.TemporaryDirectory(prefix='path-safety-') as tmp:
            root = Path(tmp)
            good = path_safety.safe_confined_path(root / 'sub' / 'cfg.json', allowed_roots=(root,))
            self.assertTrue(str(good).endswith('cfg.json'))

            with self.assertRaises(ValueError):
                path_safety.safe_confined_path(root / '..' / 'outside.json', allowed_roots=(root,))

            with self.assertRaises(ValueError):
                path_safety.safe_confined_path('/etc/shadow', allowed_roots=(root,))

            with self.assertRaises(ValueError):
                path_safety.safe_confined_path('cfg\x00.json', allowed_roots=(root,))

    def test_safe_socket_or_file_path_allows_nginx_and_runtime_sockets(self):
        nginx_conf = path_safety.safe_socket_or_file_path('/etc/nginx/conf.d/3xui-pro-fork-preview.conf')
        self.assertTrue(str(nginx_conf).endswith('3xui-pro-fork-preview.conf'))
        sock_path = path_safety.safe_socket_or_file_path('/run/nginx/decoy.sock')
        self.assertTrue(str(sock_path).endswith('decoy.sock'))
        with self.assertRaises(ValueError):
            path_safety.safe_socket_or_file_path('/etc/nginx/../../etc/shadow')

    def test_safe_confined_path_allows_dualstack_and_system_install_targets(self):
        for target in (
            '/etc/sysctl.d/99-3xui-work-sun-ipv6.conf',
            '/etc/nftables.d/3xui-work-sun.nft',
            '/etc/3xui-work-sun/hy2-udp443.nft',
            '/etc/systemd/system/3xui-work-sun-hy2-udp443.service',
            '/var/lib/3xui-work-sun/dualstack-state.json',
            '/var/lib/3xui-preview-acme/renew-deploy',
            '/var/www/3xui-work-sun/current/index.html',
            '/root/starter-openvpn.ovpn',
            '/root/starter-trusttunnel.toml',
            '/root/h2flow-client-bundle.json',
        ):
            resolved = path_safety.safe_confined_path(target)
            self.assertTrue(str(resolved).endswith(Path(target).name), target)

    def test_safe_confined_path_rejects_sensitive_files_and_traversal_from_allowlisted_dirs(self):
        for forbidden in (
            '/etc/shadow',
            '/etc/passwd',
            '/etc/sysctl.d/../passwd',
            '/etc/sysctl.d/../../etc/shadow',
            '/etc/nftables.d/../shadow',
            '/etc/systemd/system/../../shadow',
            '/root/../etc/passwd',
        ):
            with self.assertRaises(ValueError, msg=f'expected rejection for {forbidden}'):
                path_safety.safe_confined_path(forbidden)

    def test_safe_xray_binary_path_enforces_filename_allowlist(self):
        with tempfile.TemporaryDirectory(prefix='bin-safety-') as tmp:
            root = Path(tmp)
            ok_bin = root / 'xray-linux-amd64'
            ok_bin.write_bytes(b'\x7fELF')
            resolved = path_safety.safe_xray_binary_path(ok_bin, allowed_roots=(root,))
            self.assertEqual(resolved.name, 'xray-linux-amd64')

            bad_bin = root / 'sh'
            bad_bin.write_bytes(b'#!/bin/sh\n')
            with self.assertRaises(ValueError):
                path_safety.safe_xray_binary_path(bad_bin, allowed_roots=(root,))


if __name__ == '__main__':
    unittest.main()
