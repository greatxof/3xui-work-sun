"""Integration contracts for universal_installer, Nginx web root, and uninstall guards."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

REPO_ROOT = Path(__file__).resolve().parents[2]
RELEASE_DIR = REPO_ROOT / 'release'
if str(RELEASE_DIR) not in sys.path:
    sys.path.insert(0, str(RELEASE_DIR))

import preview_install as preview_install
import preview_two_domain as two
import universal_installer as ui

SPEC = {
    'subscription_domain': 'sub.example.com',
    'p0_port': 8443,
    'p3_port': 9443,
    'subscription_port': 2096,
    'panel_path': '/console-0123456789abcdef/',
}


class InstallerAndNginxContractTests(unittest.TestCase):
    def test_nginx_uses_work_sun_active_root_and_preserves_routes(self):
        cfg = two.nginx(
            'example.com',
            80,
            ('/etc/ssl/cert.pem', '/etc/ssl/key.pem'),
            {'port': 2096, 'paths': ['/sub/', '/json/', '/clash/']},
            '203.0.113.10',
            SPEC,
            use_work_sun_web=True,
        ).decode('utf-8')
        self.assertIn('location = / { root /var/www/3xui-work-sun/active; try_files /index.html =404;', cfg)
        self.assertIn('location ^~ /assets/ { root /var/www/3xui-work-sun/active; try_files $uri =404;', cfg)
        self.assertIn('location = /favicon.ico { return 204; access_log off; log_not_found off; }', cfg)
        self.assertIn('Cache-Control "no-cache, must-revalidate"', cfg)
        self.assertIn('X-Content-Type-Options "nosniff"', cfg)
        self.assertIn('Referrer-Policy "no-referrer"', cfg)
        # ACME challenge stays in legacy directory
        self.assertIn('location ^~ /.well-known/acme-challenge/ { root /var/www/3xui-pro-fork/decoy;', cfg)
        self.assertIn('location ^~ /xhttp/', cfg)
        self.assertIn('location ^~ /console-0123456789abcdef/', cfg)
        self.assertIn('location ~ (^|/)\\. { return 404; }', cfg)

        single_cfg = preview_install.nginx_config(
            'example.com',
            80,
            ('/etc/ssl/cert.pem', '/etc/ssl/key.pem'),
            transports=True,
            use_work_sun_web=True,
        ).decode('utf-8')
        self.assertIn('location = / { root /var/www/3xui-work-sun/active; try_files /index.html =404;', single_cfg)
        self.assertIn('location ^~ /assets/ { root /var/www/3xui-work-sun/active; try_files $uri =404;', single_cfg)
        self.assertIn('location = /favicon.ico { return 204; access_log off; log_not_found off; }', single_cfg)

    def test_deploy_work_sun_tree_and_wrapper_cli(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            opt_root = root / 'opt' / '3xui-work-sun'
            wrapper = root / 'usr' / 'local' / 'bin' / '3xui-work-sun'
            web_root = root / 'var' / 'www' / '3xui-work-sun'
            state_dir = root / 'var' / 'lib' / '3xui-work-sun'

            active_site = ui.deploy_work_sun_tree(
                REPO_ROOT,
                opt_root=opt_root,
                wrapper_bin=wrapper,
                install_all_placeholders=True,
                selected_site='xonix',
                web_root=web_root,
                state_dir=state_dir,
            )
            self.assertEqual(active_site, 'xonix')
            self.assertTrue((opt_root / 'web' / 'manager' / 'cli.py').is_file())
            self.assertTrue((opt_root / 'web' / 'placeholders' / 'registry.json').is_file())
            self.assertTrue((web_root / 'active').is_symlink())
            self.assertTrue((web_root / 'active' / 'index.html').is_file())
            self.assertIn('releases', str((web_root / 'active').resolve()))

            # Check systemd templates copy cleanly
            sys_dir = root / 'systemd'
            sys_dir.mkdir(parents=True)
            copied = ui.install_systemd_templates(REPO_ROOT, systemd_dir=sys_dir)
            self.assertEqual({p.name for p in copied}, {'3xui-work-sun.service', '3xui-work-sun-awg.service'})
            unit_text = (sys_dir / '3xui-work-sun.service').read_text(encoding='utf-8')
            self.assertIn('UMask=0077', unit_text)
            self.assertIn('NoNewPrivileges=true', unit_text)

            if os.name == 'posix':
                out = subprocess.check_output(
                    [str(wrapper), 'web', 'status', '--web-root', str(web_root), '--state-file', str(state_dir / 'web-state.json'), '--json'],
                    text=True,
                )
                status = json.loads(out)
                self.assertEqual(status['activeSite'], 'xonix')

    def test_uninstall_script_requires_explicit_confirmations(self):
        sh = shutil.which('sh')
        if not sh:
            self.skipTest('requires POSIX sh')
        res1 = subprocess.run([sh, str(REPO_ROOT / 'uninstall.sh')], capture_output=True, text=True)
        self.assertNotEqual(res1.returncode, 0)
        if os.name == 'posix' and os.geteuid() == 0:
            self.assertIn('--confirm-uninstall', res1.stderr)
            res2 = subprocess.run(
                [sh, str(REPO_ROOT / 'uninstall.sh'), '--confirm-uninstall', '--purge-data'],
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(res2.returncode, 0)
            self.assertIn('--confirm-purge-data', res2.stderr)


if __name__ == '__main__':
    unittest.main()
