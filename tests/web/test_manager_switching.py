"""End-to-end filesystem & CLI tests for atomic switching, rollback, repair, and Mode 2 domain mapping."""
from io import BytesIO
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock
import urllib.parse

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from web.manager import (
    DeployError,
    SiteValidationError,
    deploy_site,
    load_registry,
    load_state,
    map_domain,
    preview_site,
    repair_site,
    reset_site,
    rollback_site,
    status_report,
    unmap_domain,
    verify_active,
)

SEQUENCE = (
    'xonix',
    'screenlab-v2',
    'ekranlab-offline',
    'lode-runner',
    'lode-runner-mac1984',
    'xonix',
)


class _FakeHTTPResp:
    def __init__(self, status: int, body: bytes):
        self.status = status
        self._body = body

    def read(self):
        return self._body

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False


class WebManagerSwitchingTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.web_root = self.root / 'www'
        self.state_file = self.root / 'state' / 'web-state.json'
        self.nginx_conf = self.root / 'nginx' / '3xui-pro-fork-preview.conf'
        self.reg = load_registry()
        self.commands = []

    def tearDown(self):
        self._tmp.cleanup()

    def _ok_runner(self, cmd):
        self.commands.append(list(cmd))
        return subprocess.CompletedProcess(cmd, 0, stdout='ok', stderr='')

    def _opener_for_active(self, leak_private=False):
        def _open(req, timeout=3.0):
            path = urllib.parse.urlsplit(req.full_url).path
            active_html = (self.web_root / 'active' / 'index.html').read_bytes()
            if path == '/':
                return _FakeHTTPResp(200, active_html)
            if leak_private and path == '/sub/':
                return _FakeHTTPResp(200, active_html)
            return _FakeHTTPResp(404, b'not found')

        class _Opener:
            def open(self, req, timeout=3.0):
                return _open(req, timeout=timeout)

        return _Opener()

    def test_full_six_step_atomic_sequence_and_state_persistence(self):
        prev_site = None
        for site_id in SEQUENCE:
            res = deploy_site(
                site_id,
                web_root=self.web_root,
                state_file=self.state_file,
                reload_nginx=True,
                verify_url='https://example.com/',
                runner=self._ok_runner,
                opener=self._opener_for_active(),
            )
            self.assertEqual(res['status'], 'OK')
            self.assertEqual(res['activeSite'], site_id)
            self.assertEqual(res['previousSite'], prev_site)

            active_link = self.web_root / 'active'
            self.assertTrue(active_link.is_symlink())
            resolved = active_link.resolve()
            self.assertTrue(resolved.is_relative_to((self.web_root / 'releases').resolve()))

            reloaded = load_state(self.state_file)
            self.assertEqual(reloaded['activeSite'], site_id)
            self.assertEqual(reloaded['previousSite'], prev_site)
            self.assertEqual(Path(reloaded['activeRelease']).resolve(), resolved)
            prev_site = site_id

        # Never executes any Xray restart command.
        self.assertFalse(any('xray' in ' '.join(c).lower() for c in self.commands))
        self.assertGreaterEqual(len(load_state(self.state_file)['history']), 6)

    def test_private_route_leak_fails_verification_and_reverts(self):
        deploy_site('xonix', web_root=self.web_root, state_file=self.state_file)
        with self.assertRaisesRegex(DeployError, 'leaked placeholder page'):
            deploy_site(
                'screenlab-v2',
                web_root=self.web_root,
                state_file=self.state_file,
                verify_url='https://example.com/',
                opener=self._opener_for_active(leak_private=True),
            )
        self.assertEqual(load_state(self.state_file)['activeSite'], 'xonix')

    def test_disk_full_rejected_without_corrupting_active_site(self):
        deploy_site('xonix', web_root=self.web_root, state_file=self.state_file)
        before = load_state(self.state_file)
        low_disk = shutil._ntuple_diskusage(10_000_000, 9_999_000, 1024)
        with mock.patch('web.manager.validator.shutil.disk_usage', return_value=low_disk):
            with self.assertRaisesRegex(DeployError, 'insufficient free disk space'):
                deploy_site('screenlab-v2', web_root=self.web_root, state_file=self.state_file)
        after = load_state(self.state_file)
        self.assertEqual(after['activeSite'], 'xonix')
        self.assertEqual(after['activeRelease'], before['activeRelease'])

    def test_nginx_test_failure_auto_reverts_symlink_and_state(self):
        first = deploy_site('xonix', web_root=self.web_root, state_file=self.state_file)
        calls = []

        def failing_nginx(cmd):
            calls.append(cmd)
            if cmd == ['nginx', '-t'] and len(calls) == 1:
                return subprocess.CompletedProcess(cmd, 1, stdout='', stderr='syntax error')
            return subprocess.CompletedProcess(cmd, 0, stdout='', stderr='')

        with self.assertRaisesRegex(DeployError, 'reverted cleanly'):
            deploy_site(
                'lode-runner',
                web_root=self.web_root,
                state_file=self.state_file,
                reload_nginx=True,
                runner=failing_nginx,
            )

        state = load_state(self.state_file)
        self.assertEqual(state['activeSite'], 'xonix')
        self.assertEqual(Path(state['activeRelease']).resolve(), Path(first['activeRelease']).resolve())
        self.assertEqual((self.web_root / 'active').resolve(), Path(first['activeRelease']).resolve())

    def test_rollback_reset_and_interrupted_swap_repair(self):
        r1 = deploy_site('xonix', web_root=self.web_root, state_file=self.state_file)
        r2 = deploy_site('lode-runner', web_root=self.web_root, state_file=self.state_file)
        self.assertEqual(load_state(self.state_file)['activeSite'], 'lode-runner')

        rb = rollback_site(web_root=self.web_root, state_file=self.state_file)
        self.assertEqual(rb['activeSite'], 'xonix')
        self.assertEqual(Path(rb['activeRelease']).resolve(), Path(r1['activeRelease']).resolve())

        # Switch again, then reset to defaultSite (xonix)
        deploy_site('ekranlab-offline', web_root=self.web_root, state_file=self.state_file)
        rst = reset_site(web_root=self.web_root, state_file=self.state_file)
        self.assertEqual(rst['activeSite'], 'xonix')

        # Simulate interrupted swap: dangling symlink + stale temp artifacts
        active_link = self.web_root / 'active'
        active_link.unlink()
        os.symlink(str(self.web_root / 'releases' / 'missing-rel'), str(active_link), target_is_directory=True)
        (self.web_root / '.active.tmp.leftover').write_text('stale', encoding='utf-8')
        stale_stage = self.web_root / 'releases' / '.staging-leftover'
        stale_stage.mkdir()

        rep = repair_site(web_root=self.web_root, state_file=self.state_file)
        self.assertEqual(rep['status'], 'OK')
        self.assertEqual(rep['activeSite'], 'xonix')
        self.assertFalse((self.web_root / '.active.tmp.leftover').exists())
        self.assertFalse(stale_stage.exists())
        self.assertEqual(verify_active(web_root=self.web_root, state_file=self.state_file)['activeSite'], 'xonix')
        self.assertTrue(status_report(web_root=self.web_root, state_file=self.state_file)['symlinkValid'])
        del r2

    def test_mode2_domain_mapping_validation_and_revert(self):
        cert = self.root / 'cert.pem'
        key = self.root / 'key.pem'
        cert.write_text('CERT', encoding='utf-8')
        key.write_text('KEY', encoding='utf-8')

        # Invalid hostname rejected
        with self.assertRaises(SiteValidationError):
            map_domain(
                'bad;host',
                'xonix',
                cert_path=cert,
                key_path=key,
                web_root=self.web_root,
                state_file=self.state_file,
                nginx_conf=self.nginx_conf,
                strict_key_perms=False,
            )

        # Missing cert rejected
        with self.assertRaises(DeployError):
            map_domain(
                'edge1.example.com',
                'xonix',
                cert_path=self.root / 'absent.pem',
                key_path=key,
                web_root=self.web_root,
                state_file=self.state_file,
                nginx_conf=self.nginx_conf,
                strict_key_perms=False,
            )

        res = map_domain(
            'edge1.example.com',
            'screenlab-v2',
            cert_path=cert,
            key_path=key,
            web_root=self.web_root,
            state_file=self.state_file,
            nginx_conf=self.nginx_conf,
            runner=self._ok_runner,
            strict_key_perms=False,
        )
        self.assertEqual(res['status'], 'OK')
        conf_text = self.nginx_conf.read_text(encoding='utf-8')
        self.assertIn('server_name edge1.example.com;', conf_text)
        self.assertNotIn('/xhttp/', conf_text)
        self.assertNotIn('/sub/', conf_text)

        # Failing nginx -t on second mapping reverts nginx conf & domainMap cleanly
        def fail_second(cmd):
            if cmd == ['nginx', '-t'] and 'edge2.example.com' in self.nginx_conf.read_text(encoding='utf-8'):
                return subprocess.CompletedProcess(cmd, 1, stdout='', stderr='bad conf')
            return subprocess.CompletedProcess(cmd, 0, stdout='', stderr='')

        with self.assertRaisesRegex(DeployError, 'reverted cleanly'):
            map_domain(
                'edge2.example.com',
                'lode-runner',
                cert_path=cert,
                key_path=key,
                web_root=self.web_root,
                state_file=self.state_file,
                nginx_conf=self.nginx_conf,
                runner=fail_second,
                strict_key_perms=False,
            )
        self.assertEqual(self.nginx_conf.read_text(encoding='utf-8'), conf_text)
        self.assertNotIn('edge2.example.com', load_state(self.state_file)['domainMap'])

        unmap = unmap_domain(
            'edge1.example.com',
            web_root=self.web_root,
            state_file=self.state_file,
            nginx_conf=self.nginx_conf,
            runner=self._ok_runner,
        )
        self.assertEqual(unmap['mode'], 'single')
        self.assertEqual(unmap['domainMap'], {})

    def test_local_preview_check_and_cli_dispatcher(self):
        pv = preview_site('lode-runner-mac1984', check=True)
        self.assertEqual(pv['status'], 'OK')
        self.assertEqual(pv['httpStatus'], 200)
        self.assertEqual(pv['title'], 'Lode Runner — Macintosh 1984')

        cli_bin = REPO_ROOT / 'bin' / '3xui-work-sun'
        proc = subprocess.run(
            [
                sys.executable,
                str(cli_bin),
                'web',
                'set',
                'screenlab-v2',
                '--web-root',
                str(self.web_root),
                '--state-file',
                str(self.state_file),
                '--json',
            ],
            capture_output=True,
            text=True,
            check=True,
        )
        out = json.loads(proc.stdout)
        self.assertEqual(out['activeSite'], 'screenlab-v2')

    def test_scoped_preview_handler_favicon_204_and_404_isolation(self):
        import http.client
        import threading
        from web.manager.deployer import _LocalPreviewServer, _make_scoped_handler
        from web.manager.nginx_integrator import render_multi_domain_nginx_config

        site_dir = self.reg['placeholders_dir'] / self.reg['by_id']['screenlab-v2']['directory']
        server = _LocalPreviewServer(('127.0.0.1', 0), _make_scoped_handler(site_dir))
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            port = server.server_address[1]
            for path, expected_status in (('/', 200), ('/favicon.ico', 204), ('/.env', 404), ('/nonexistent', 404)):
                conn = http.client.HTTPConnection('127.0.0.1', port, timeout=3)
                try:
                    conn.request('GET', path)
                    resp = conn.getresponse()
                    resp.read()
                    self.assertEqual(resp.status, expected_status, f'unexpected status for {path}')
                finally:
                    conn.close()
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)

        multi = render_multi_domain_nginx_config({
            'edge1.example.com': {
                'release': '/var/www/3xui-work-sun/releases/rel-1',
                'cert': '/etc/ssl/cert.pem',
                'key': '/etc/ssl/key.pem',
            }
        })
        self.assertIn('location = /favicon.ico { return 204; access_log off; log_not_found off; }', multi)
        self.assertIn('location ^~ /assets/ { root /var/www/3xui-work-sun/releases/rel-1; try_files $uri =404;', multi)

    def test_umask_077_creates_traversable_web_ancestors(self):
        nested_parent = self.root / 'var_root' / 'www'
        nested_web = nested_parent / '3xui-work-sun'
        old_umask = os.umask(0o077)
        try:
            res = deploy_site('xonix', web_root=nested_web, state_file=self.state_file)
        finally:
            os.umask(old_umask)
        self.assertEqual(res['activeSite'], 'xonix')
        if os.name == 'posix':
            self.assertEqual((self.root / 'var_root').stat().st_mode & 0o777, 0o755)
            self.assertEqual(nested_parent.stat().st_mode & 0o777, 0o755)
            self.assertEqual(nested_web.stat().st_mode & 0o777, 0o755)
            self.assertEqual((nested_web / 'releases').stat().st_mode & 0o777, 0o755)


if __name__ == '__main__':
    unittest.main()
