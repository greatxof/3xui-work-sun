"""Tests for loopback Admin Web UI/API (web/manager/admin_web.py)."""
import io
import json
from pathlib import Path
import re
import sys
import threading
import unittest
import urllib.error
import urllib.request

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from release import inbound_h2flow as h2flow_real  # noqa: E402
from web.manager import admin_web  # noqa: E402
from web.manager.cli import main as web_cli_main  # noqa: E402
from web.manager.validator import WebManagerError  # noqa: E402


class _FakeCoreMgr:
    def __init__(self):
        self.active = 'upstream'
        self.switched = []
        self.rolled_back = 0

    def list_core_profiles(self):
        return [
            {'profile_id': 'upstream', 'repo': 'XTLS/Xray-core', 'features': {'h2Flow': False}},
            {'profile_id': 'jolymmiles-h2flow', 'repo': 'Jolymmiles/Xray-core', 'features': {'h2Flow': True, 'h2mux': True}},
        ]

    def get_active_core_status(self, **kwargs):
        return {
            'activeProfile': self.active,
            'version': '26.11.10-1249' if self.active == 'jolymmiles-h2flow' else '26.11.9',
            'h2flowSupported': self.active == 'jolymmiles-h2flow',
            'features': {'h2Flow': self.active == 'jolymmiles-h2flow'},
        }

    def switch_core(self, profile_id, **kwargs):
        self.active = profile_id
        self.switched.append(profile_id)
        return {'status': 'SWITCHED', 'activeProfile': profile_id}

    def rollback_core(self, **kwargs):
        self.active = 'upstream'
        self.rolled_back += 1
        return {'status': 'ROLLED_BACK', 'activeProfile': 'upstream'}


class _FakePreflight:
    def select_reality_target(self, target, fallbacks, server_name=None):
        sel = {'target': target, 'host': target.split(':')[0], 'port': 443, 'ok': True, 'tlsVersion': 'TLSv1.3', 'alpn': 'h2'}
        return sel, [sel]


class _FakeH2Flow:
    DEFAULT_PRIMARY_TARGET = h2flow_real.DEFAULT_PRIMARY_TARGET
    DEFAULT_FALLBACK_TARGETS = h2flow_real.DEFAULT_FALLBACK_TARGETS
    DEFAULT_TAG = h2flow_real.DEFAULT_TAG

    def __init__(self):
        self.verify_calls = []
        self.create_calls = []

    def build_h2flow_inbound(self, **kwargs):
        self.create_calls.append(kwargs)
        exports = h2flow_real.export_client_configs(
            server_host=kwargs['server_host'],
            port=kwargs['port'],
            client_uuid='11111111-2222-4333-8444-555555555555',
            client_encryption='mlkem768x25519plus.native.0rtt.fake',
            public_key='fake-pbk',
            short_id='0123456789abcdef',
            sni='www.microsoft.com',
        )
        return {
            'preset': h2flow_real.PRESET_NAME,
            'xrayInbound': {'port': kwargs['port'], 'protocol': 'vless', 'settings': {'clients': [{'flow': ''}]}},
            'clientExports': exports,
        }

    def verify_h2flow_drift(self, **kwargs):
        self.verify_calls.append(kwargs)
        return {'status': 'REPAIRED' if kwargs.get('repair') else 'OK', 'issues': [], 'repaired': bool(kwargs.get('repair'))}


class AdminWebApiTests(unittest.TestCase):
    def test_refuses_non_loopback_bind(self):
        with self.assertRaises(WebManagerError):
            admin_web.create_admin_server(host='0.0.0.0', port=0)

    def test_admin_ui_security_headers_csrf_and_endpoints(self):
        fake_core = _FakeCoreMgr()
        fake_h2 = _FakeH2Flow()
        fake_pf = _FakePreflight()
        server, token = admin_web.create_admin_server(
            host='127.0.0.1',
            port=0,
            core_mgr_mod=fake_core,
            h2flow_mod=fake_h2,
            preflight_mod=fake_pf,
        )
        port = server.server_address[1]
        th = threading.Thread(target=server.serve_forever, daemon=True)
        th.start()
        try:
            base = f'http://127.0.0.1:{port}'
            with urllib.request.urlopen(f'{base}/', timeout=5) as resp:
                self.assertEqual(resp.status, 200)
                self.assertEqual(resp.headers.get('X-Frame-Options'), 'DENY')
                self.assertEqual(resp.headers.get('X-Content-Type-Options'), 'nosniff')
                self.assertEqual(resp.headers.get('Cache-Control'), 'no-store')
                self.assertIn("object-src 'none'", resp.headers.get('Content-Security-Policy', ''))
                html = resp.read().decode('utf-8')
                self.assertIn('xhttp-reality-encryption-xtls-h2Flow', html)
                self.assertIn('ib-reality-mode', html)
                self.assertNotIn('innerHTML', html)
                self.assertIsNone(re.search(r'https?://', html))

            with urllib.request.urlopen(f'{base}/api/core/profiles', timeout=5) as resp:
                self.assertEqual(resp.status, 200)

            # 404 must not reflect arbitrary request path back (Reflected XSS prevention)
            with self.assertRaises(urllib.error.HTTPError) as ctx_404:
                urllib.request.urlopen(f'{base}/%3Cscript%3Ealert(1)%3C/script%3E', timeout=5)
            self.assertEqual(ctx_404.exception.code, 404)
            err_body = ctx_404.exception.read().decode('utf-8')
            self.assertNotIn('<script>', err_body)
            self.assertEqual(json.loads(err_body), {'status': 'ERROR', 'error': 'not found'})

            # POST without CSRF token must return 403
            req_no_csrf = urllib.request.Request(
                f'{base}/api/core/switch',
                data=json.dumps({'profile_id': 'jolymmiles-h2flow'}).encode('utf-8'),
                headers={'Content-Type': 'application/json'},
                method='POST',
            )
            with self.assertRaises(urllib.error.HTTPError) as ctx:
                urllib.request.urlopen(req_no_csrf, timeout=5)
            self.assertEqual(ctx.exception.code, 403)

            def post_json(path, body):
                req = urllib.request.Request(
                    f'{base}{path}',
                    data=json.dumps(body).encode('utf-8'),
                    headers={'Content-Type': 'application/json', 'X-Work-Sun-Token': token},
                    method='POST',
                )
                with urllib.request.urlopen(req, timeout=5) as r:
                    return r.status, json.loads(r.read().decode('utf-8'))

            st_code, switch_res = post_json('/api/core/switch', {'profile_id': 'jolymmiles-h2flow'})
            self.assertEqual((st_code, switch_res['status']), (200, 'SWITCHED'))
            self.assertEqual(fake_core.switched, ['jolymmiles-h2flow'])

            st_code, rb_res = post_json('/api/core/rollback', {})
            self.assertEqual((st_code, rb_res['status']), (200, 'ROLLED_BACK'))
            self.assertEqual(fake_core.rolled_back, 1)

            st_code, probe_res = post_json('/api/inbound/probe-reality', {'target': 'www.microsoft.com:443'})
            self.assertEqual((st_code, probe_res['selected']['alpn']), (200, 'h2'))

            st_code, create_res = post_json('/api/inbound/create-h2flow', {
                'port': 10443,
                'server_host': 'vpn.example.com',
                'reality_mode': 'self-steal',
                'self_steal_dest': '127.0.0.1:19444',
                'self_steal_sni': 'vpn.example.com',
                'self_steal_xver': 0,
            })
            self.assertEqual(st_code, 200)
            self.assertEqual(fake_h2.create_calls[-1]['reality_mode'], 'self-steal')
            self.assertEqual(
                set(create_res['clientExports']),
                {'vlessUri', 'xrayJolymmilesClient', 'xrayOfficialClient', 'singboxOutbound', 'mihomoProxy'},
            )

            st_code, vfy_res = post_json('/api/inbound/verify-h2flow', {'repair': True})
            self.assertEqual((st_code, vfy_res['status']), (200, 'REPAIRED'))
            self.assertTrue(fake_h2.verify_calls[0]['repair'])
        finally:
            server.shutdown()
            server.server_close()
            th.join(timeout=3)

    def test_cli_web_admin_check_json(self):
        buf = io.StringIO()
        old_stdout = sys.stdout
        sys.stdout = buf
        try:
            rc = web_cli_main(['web', 'admin', '--port', '0', '--check', '--json'])
        finally:
            sys.stdout = old_stdout
        self.assertEqual(rc, 0)
        payload = json.loads(buf.getvalue())
        self.assertEqual(payload['status'], 'OK')
        self.assertEqual(payload['htmlStatus'], 200)
        self.assertEqual(payload['apiStatus'], 200)
        self.assertTrue(payload['cspHeader'])
        self.assertTrue(payload['hasH2FlowUi'])


if __name__ == '__main__':
    unittest.main()
