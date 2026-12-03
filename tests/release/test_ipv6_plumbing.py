"""--ipv6 / --public-bind-ipv6 plumbing through the installer chain."""
import argparse
from pathlib import Path
import sys
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'release'))

import net_dualstack as dualstack  # noqa: E402
import preview_install as installer  # noqa: E402
import preview_transport as transport  # noqa: E402
import preview_two_domain as two  # noqa: E402
import universal_installer as universal  # noqa: E402

V6 = '2001:db8::2'
SPEC = {'subscription_domain': 'sub.example.com', 'p0_port': 8443, 'p3_port': 9443,
        'subscription_port': 2096, 'panel_path': '/console-0123456789abcdef/'}


def uni_args(**kw):
    base = dict(domain='vpn.example.com', subscription_domain='sub.example.com',
                web_site=None, migrate_panel_inbounds=False, panel_inbounds=True,
                awg_subnet=None, vless_only=False, public_bind='203.0.113.10',
                acme_email='ops@example.com', ipv6='auto', public_bind_ipv6=None)
    base.update(kw)
    return argparse.Namespace(**base)


def build(args):
    with mock.patch.object(universal, 'resolve_placeholder_site', return_value='site'):
        return universal.build_preview_install_cmd(ROOT, args, [])[1]


def inst_args(**kw):
    base = dict(domain='vpn.example.com', subscription_domain='sub.example.com',
                public_bind='203.0.113.10', ipv6='auto', public_bind_ipv6=None)
    base.update(kw)
    return argparse.Namespace(**base)


class UniversalInstallerForwarding(unittest.TestCase):
    def test_flags_are_forwarded(self):
        cmd = build(uni_args(ipv6='enable', public_bind_ipv6=V6))
        self.assertEqual(cmd[cmd.index('--ipv6') + 1], 'enable')
        self.assertEqual(cmd[cmd.index('--public-bind-ipv6') + 1], V6)

    def test_default_auto_adds_no_flags(self):
        cmd = build(uni_args())
        self.assertNotIn('--ipv6', cmd)
        self.assertNotIn('--public-bind-ipv6', cmd)

    def test_disable_with_explicit_bind_is_refused(self):
        with self.assertRaises(ValueError):
            build(uni_args(ipv6='disable', public_bind_ipv6=V6))


class ResolveAddress6(unittest.TestCase):
    def decision(self, enabled, mode='auto'):
        return dualstack.DualStackDecision(mode, enabled, V6 if enabled else None)

    def test_disable_never_resolves(self):
        with mock.patch.object(dualstack, 'resolve_ipv6_mode') as resolve:
            self.assertIsNone(installer.resolve_address6(inst_args(ipv6='disable')))
        resolve.assert_not_called()

    def test_sandbox_without_public_bind_is_ipv4_only(self):
        with mock.patch.object(dualstack, 'resolve_ipv6_mode') as resolve:
            self.assertIsNone(installer.resolve_address6(inst_args(public_bind=None)))
        resolve.assert_not_called()

    def test_enabled_returns_address_and_passes_explicit_bind(self):
        with mock.patch.object(dualstack, 'resolve_ipv6_mode', return_value=self.decision(True)) as resolve:
            got = installer.resolve_address6(inst_args(public_bind_ipv6=V6))
        self.assertEqual(got, V6)
        self.assertEqual(resolve.call_args.args[3], V6)

    def test_auto_fallback_returns_none(self):
        with mock.patch.object(dualstack, 'resolve_ipv6_mode', return_value=self.decision(False)):
            self.assertIsNone(installer.resolve_address6(inst_args()))

    def test_enable_fails_closed(self):
        with mock.patch.object(dualstack, 'resolve_ipv6_mode', side_effect=dualstack.DualStackError('x')):
            with self.assertRaises(dualstack.DualStackError):
                installer.resolve_address6(inst_args(ipv6='enable'))


class RenderedConfig(unittest.TestCase):
    def test_stream_config_gets_exact_ipv6_listener(self):
        text = transport.stream_config('vpn.example.com', '203.0.113.10', SPEC, address6=V6).decode()
        self.assertIn(f'listen [{V6}]:443;', text)
        self.assertNotIn('[::]:443', text)

    def test_stream_config_ipv4_only_without_address6(self):
        text = transport.stream_config('vpn.example.com', '203.0.113.10', SPEC).decode()
        self.assertNotIn('listen [', text)

    def test_nginx_config_toggles_ipv6_http_listener(self):
        on = installer.nginx_config('vpn.example.com', 80, public_address='203.0.113.10',
                                    layout=SPEC, address6=V6).decode()
        off = installer.nginx_config('vpn.example.com', 80, public_address='203.0.113.10',
                                     layout=SPEC).decode()
        self.assertIn('listen [::]:80;', on)
        self.assertNotIn('listen [::]:80;', off)

    def test_new_files_threads_address6_to_stream_config(self):
        with mock.patch.object(transport, 'stream_config', side_effect=RuntimeError('stop')) as stream, \
                mock.patch.object(transport.subprocess, 'run'), \
                mock.patch.object(transport.subprocess, 'check_output',
                                  return_value='PrivateKey: a\nPassword (PublicKey): b\n'):
            with self.assertRaises(RuntimeError):
                transport.new_files('vpn.example.com', ('/c', '/k'), '203.0.113.10', None, SPEC,
                                    address6=V6)
        self.assertEqual(stream.call_args.kwargs.get('address6'), V6)


class QuickInstallScript(unittest.TestCase):
    def test_script_forwards_flags_to_installer(self):
        text = (ROOT / 'quick-install.sh').read_text(encoding='utf-8')
        self.assertIn('inst_args+=(--ipv6 "${IPV6_MODE}")', text)
        self.assertIn('inst_args+=(--public-bind-ipv6 "${PUBLIC_BIND_IPV6}")', text)


if __name__ == '__main__':
    unittest.main()
