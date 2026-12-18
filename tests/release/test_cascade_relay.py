"""Unit and lifecycle tests for release/cascade_relay.py, preview_transport, and warp_presets ordering."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import unittest

REPO_ROOT = Path(__file__).resolve().parents[2]
RELEASE_DIR = REPO_ROOT / 'release'
TOOLS_TT_DIR = REPO_ROOT / 'tools' / 'trusttunnel-import'
for _p in (str(RELEASE_DIR), str(TOOLS_TT_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import cascade_relay  # noqa: E402
import import_toml_to_tt as tt_import  # noqa: E402
import preview_transport  # noqa: E402
import warp_presets  # noqa: E402


SAMPLE_CERT_PEM = (
    '-----BEGIN CERTIFICATE-----\n'
    'MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAtesttesttesttesttest\n'
    '-----END CERTIFICATE-----'
)


def _sample_bundle(*, de_v4: str = '198.51.100.20', de_v6: str | None = '2001:db8::20') -> dict:
    return {
        'schemaVersion': 'cascade-bundle-v1',
        'generatedAt': '2026-12-16T08:40:00Z',
        'exitNode': {
            'domain': 'de.example.com',
            'subscriptionDomain': 'sub-de.example.com',
            'ipv4': de_v4,
            'ipv6': de_v6,
        },
        'xrayTrunks': [
            {
                'id': 'xhttp-primary',
                'kind': 'vless-reality-xhttp',
                'priority': 10,
                'port': 10443,
                'uuid': '11111111-2222-3333-4444-555555555555',
                'encryption': 'none',
                'flow': '',
                'serverName': 'de.example.com',
                'publicKey': 'EXAMPLE_PUBLIC_KEY_XHTTP_0001',
                'shortId': 'a1b2c3d4',
                'fingerprint': 'chrome',
                'xhttpSettings': {
                    'path': '/assets/stream-012345abcdef/',
                    'host': 'de.example.com',
                    'mode': 'auto',
                },
            },
            {
                'id': 'vision-fallback',
                'kind': 'vless-reality-vision',
                'priority': 20,
                'port': 443,
                'uuid': '66666666-7777-8888-9999-aaaaaaaaaaaa',
                'encryption': 'none',
                'flow': 'xtls-rprx-vision',
                'serverName': 'de.example.com',
                'publicKey': 'EXAMPLE_PUBLIC_KEY_VISION_0002',
                'shortId': 'deadbeef',
                'fingerprint': 'chrome',
            },
        ],
        'trustTunnelSuite': [
            {
                'tag': 'TT-H2-STEALTH',
                'remark': 'DE TT-H2-STEALTH',
                'listenPort': 28443,
                'externalPort': 0,
                'isMux443': False,
                'ipv6Only': False,
                'listenProtocolsMode': 'http2_only',
                'hostname': 'de.example.com',
                'customSni': '',
                'hasIpv6': True,
                'username': 'starter-tt-h2',
                'password': 'example-password-h2-only-test',
                'certificatePem': '',
                'upstreamProtocol': 'http2',
                'antiDpi': True,
                'tlsProfile': 'chrome',
                'clientRandomPrefix': '',
                'clientRandomAuthKey': '0123456789abcdef0123456789abcdef',
                'dnsUpstreams': list(cascade_relay.DEFAULT_DNS_UPSTREAMS),
            },
            {
                'tag': 'TT-QUIC-MOBILE',
                'remark': 'DE TT-QUIC-MOBILE',
                'listenPort': 28445,
                'externalPort': 0,
                'isMux443': False,
                'ipv6Only': False,
                'listenProtocolsMode': 'both',
                'hostname': 'de.example.com',
                'customSni': '',
                'hasIpv6': True,
                'username': 'starter-tt-quic',
                'password': 'example-password-quic-test',
                'certificatePem': '',
                'upstreamProtocol': 'http3',
                'antiDpi': True,
                'tlsProfile': 'okhttp',
                'clientRandomPrefix': '',
                'clientRandomAuthKey': 'fedcba9876543210fedcba9876543210',
                'dnsUpstreams': list(cascade_relay.DEFAULT_DNS_UPSTREAMS),
            },
            {
                'tag': 'TT-DECOY-SNI',
                'remark': 'DE TT-DECOY-SNI',
                'listenPort': 28446,
                'externalPort': 0,
                'isMux443': False,
                'ipv6Only': False,
                'listenProtocolsMode': 'http2_only',
                'hostname': 'de.example.com',
                'customSni': 'cdn.de.example.com',
                'hasIpv6': True,
                'username': 'starter-tt-decoy',
                'password': 'example-password-decoy-test',
                'certificatePem': '',
                'upstreamProtocol': 'http2',
                'antiDpi': True,
                'tlsProfile': 'firefox',
                'clientRandomPrefix': 'aabbccdd11223344/0f0f0f0f0f0f0f0f',
                'clientRandomAuthKey': '',
                'dnsUpstreams': list(cascade_relay.DEFAULT_DNS_UPSTREAMS),
            },
            {
                'tag': 'TT-MUX443-H2',
                'remark': 'DE TT-MUX443-H2',
                'listenPort': 19445,
                'externalPort': 443,
                'isMux443': True,
                'ipv6Only': False,
                'listenProtocolsMode': 'http2_only',
                'hostname': 'de.example.com',
                'customSni': 'tt.de.example.com',
                'hasIpv6': True,
                'username': 'starter-tt-mux443',
                'password': 'example-password-mux443-test',
                'certificatePem': '',
                'upstreamProtocol': 'http2',
                'antiDpi': True,
                'tlsProfile': 'safari',
                'clientRandomPrefix': '',
                'clientRandomAuthKey': '00112233445566778899aabbccddeeff',
                'dnsUpstreams': list(cascade_relay.DEFAULT_DNS_UPSTREAMS),
            },
            {
                'tag': 'TRUSTTUNNEL-IPV6',
                'remark': 'DE TRUSTTUNNEL-IPV6',
                'listenPort': 28444,
                'externalPort': 0,
                'isMux443': False,
                'ipv6Only': True,
                'listenProtocolsMode': 'both',
                'hostname': 'de.example.com',
                'customSni': '',
                'hasIpv6': True,
                'username': 'starter-tt-v6',
                'password': 'example-password-v6-test',
                'certificatePem': '',
                'upstreamProtocol': 'http2',
                'antiDpi': True,
                'tlsProfile': 'chrome',
                'clientRandomPrefix': '',
                'clientRandomAuthKey': 'aabbccddeeff00112233445566778899',
                'dnsUpstreams': list(cascade_relay.DEFAULT_DNS_UPSTREAMS),
            },
        ],
    }


def _fake_ok_run(argv, *, input_text=None, timeout=20):
    return subprocess.CompletedProcess(argv, 0, stdout='[]', stderr='')


def _init_mock_db(db_path: Path) -> None:
    conn = sqlite3.connect(str(db_path))
    conn.execute('CREATE TABLE settings (id INTEGER PRIMARY KEY, key TEXT UNIQUE, value TEXT)')
    conn.execute(
        'CREATE TABLE inbounds (id INTEGER PRIMARY KEY, protocol TEXT, tag TEXT, enable INTEGER, sniffing TEXT, node_id INTEGER)'
    )
    base_tpl = {
        'outbounds': [
            {'tag': 'direct', 'protocol': 'freedom'},
            {'tag': 'blocked', 'protocol': 'blackhole'},
            {'tag': 'warp-masque', 'protocol': 'masque'},
        ],
        'routing': {
            'domainStrategy': 'AsIs',
            'rules': [
                {'type': 'field', 'inboundTag': ['api'], 'outboundTag': 'api'},
            ],
        },
    }
    conn.execute('INSERT INTO settings (key, value) VALUES (?, ?)', ('xrayTemplateConfig', json.dumps(base_tpl)))
    conn.execute(
        'INSERT INTO inbounds (id, protocol, tag, enable, sniffing, node_id) VALUES (?, ?, ?, ?, ?, NULL)',
        (1, 'vless', 'P3-VISION', 1, '{"enabled":false}'),
    )
    conn.execute(
        'INSERT INTO inbounds (id, protocol, tag, enable, sniffing, node_id) VALUES (?, ?, ?, ?, ?, NULL)',
        (2, 'wireguard', 'WIREGUARD', 1, '{"enabled":false}'),
    )
    conn.execute(
        'INSERT INTO inbounds (id, protocol, tag, enable, sniffing, node_id) VALUES (?, ?, ?, ?, ?, NULL)',
        (3, 'trusttunnel', 'TT-H2-STEALTH', 1, '{}'),
    )
    conn.execute(
        'INSERT INTO inbounds (id, protocol, tag, enable, sniffing, node_id) VALUES (?, ?, ?, ?, ?, NULL)',
        (4, 'openvpn', 'ovpn-41194-udp', 1, '{}'),
    )
    conn.execute(
        'INSERT INTO inbounds (id, protocol, tag, enable, sniffing, node_id) VALUES (?, ?, ?, ?, ?, NULL)',
        (5, 'hysteria', 'HYSTERIA2', 1, '{"enabled":false}'),
    )
    conn.commit()
    conn.close()


class CascadeRelayTests(unittest.TestCase):
    def test_rejects_non_global_ips_by_default(self):
        for bad_v4 in ('127.0.0.1', '10.0.0.5', '192.168.1.10', '169.254.1.2'):
            with self.assertRaises(cascade_relay.CascadeRelayError):
                cascade_relay.validate_bundle(_sample_bundle(de_v4=bad_v4, de_v6=None))
        for bad_v6 in ('::1', 'fe80::1', 'fd00::1'):
            with self.assertRaises(cascade_relay.CascadeRelayError):
                cascade_relay.validate_bundle(_sample_bundle(de_v4=None, de_v6=bad_v6))

    def test_anti_hairpin_rejects_same_ip_domain_or_resolved_ip(self):
        bundle = cascade_relay.validate_bundle(_sample_bundle(), allow_private_ips=True)
        with self.assertRaises(cascade_relay.CascadeRelayError):
            cascade_relay.check_anti_hairpin(
                bundle,
                ru_ips={'198.51.100.20'},
                ru_domains={'ru.example.com'},
                resolver=None,
            )
        with self.assertRaises(cascade_relay.CascadeRelayError):
            cascade_relay.check_anti_hairpin(
                bundle,
                ru_ips={'198.51.100.10'},
                ru_domains={'tt.de.example.com'},
                resolver=None,
            )
        with self.assertRaises(cascade_relay.CascadeRelayError):
            cascade_relay.check_anti_hairpin(
                bundle,
                ru_ips={'198.51.100.10'},
                ru_domains={'ru.example.com'},
                resolver=lambda host, port: [(2, 1, 6, '', ('198.51.100.10', 0))],
            )

    def test_select_exit_ip_families(self):
        bundle = cascade_relay.validate_bundle(_sample_bundle(), allow_private_ips=True)
        self.assertEqual(cascade_relay.select_exit_ip(bundle, 'ipv4'), '198.51.100.20')
        self.assertEqual(cascade_relay.select_exit_ip(bundle, 'ipv6'), '2001:db8::20')
        self.assertEqual(cascade_relay.select_exit_ip(bundle, 'auto'), '198.51.100.20')

        v4_only = cascade_relay.validate_bundle(_sample_bundle(de_v6=None), allow_private_ips=True)
        with self.assertRaises(cascade_relay.CascadeRelayError):
            cascade_relay.select_exit_ip(v4_only, 'ipv6')

    def test_xray_fail_closed_routing_and_warp_preset_ordering(self):
        bundle = cascade_relay.validate_bundle(_sample_bundle(), allow_private_ips=True)
        base_cfg = {
            'outbounds': [
                {'tag': 'direct', 'protocol': 'freedom'},
                {'tag': 'blocked', 'protocol': 'blackhole'},
                {'tag': 'warp-masque', 'protocol': 'masque'},
            ],
            'routing': {
                'domainStrategy': 'IPIfNonMatch',
                'rules': [
                    {'type': 'field', 'inboundTag': ['api'], 'outboundTag': 'api'},
                ],
            },
        }
        cascaded = cascade_relay.apply_cascade_to_xray_config(
            base_cfg, bundle, exit_ip='198.51.100.20', mode='cascade', routing_preset='ru-direct'
        )
        self.assertEqual(cascaded['routing']['domainStrategy'], 'AsIs')
        balancers = cascaded['routing']['balancers']
        self.assertEqual(len(balancers), 1)
        self.assertEqual(balancers[0]['tag'], 'exit-balancer')
        self.assertNotIn('fallbackTag', balancers[0])
        self.assertIn('burstObservatory', cascaded)
        ping_cfg = cascaded['burstObservatory']['pingConfig']
        self.assertEqual(ping_cfg['connectivity'], '')
        self.assertEqual(ping_cfg['destination'], cascade_relay.CASCADE_OBSERVATORY_DESTINATION)
        self.assertEqual(ping_cfg['interval'], '3m')
        self.assertEqual(ping_cfg['sampling'], 2)
        self.assertEqual(ping_cfg['timeout'], '8s')

        # Applying warp-masque preset afterwards MUST keep warp-masque rules BEFORE cascade catch-all.
        with_warp = warp_presets.apply_presets_to_config(cascaded, 'ai')
        comments = [r.get('comment', r.get('outboundTag')) for r in with_warp['routing']['rules']]
        warp_idx = comments.index('3xui-work-sun:warp-preset:ai')
        ru_dom_idx = comments.index(cascade_relay.CASCADE_RULE_RU_DOMAIN)
        catchall_idx = comments.index(cascade_relay.CASCADE_RULE_EXIT_CATCHALL)
        self.assertLess(warp_idx, ru_dom_idx)
        self.assertLess(ru_dom_idx, catchall_idx)

    def test_unified_nginx_stream_and_preview_web_digest_sync(self):
        bundle = cascade_relay.validate_bundle(_sample_bundle(), allow_private_ips=True)
        spec = cascade_relay.build_cascade_stream_spec(
            bundle, ru_ipv4='198.51.100.10', ru_ipv6='2001:db8::10', exit_ip_family='ipv4'
        )
        layout = {'subscription_domain': 'sub-ru.example.com', 'p0_port': 8443, 'p3_port': 9443, 'subscription_port': 2096}
        rendered = preview_transport.stream_config(
            'ru.example.com',
            address='198.51.100.10',
            layout=layout,
            address6='2001:db8::10',
            expose_legacy_ports=False,
            cascade_stream_spec=spec,
        ).decode('utf-8')
        self.assertEqual(rendered.count('stream {'), 1)
        self.assertIn('tt.de.example.com 198.51.100.20:443;', rendered)
        self.assertIn('listen 198.51.100.10:28443; proxy_pass 198.51.100.20:28443;', rendered)
        self.assertIn('listen 198.51.100.10:28445 udp; proxy_pass 198.51.100.20:28445; proxy_timeout 180s;', rendered)
        self.assertIn('listen [2001:db8::10]:28444 udp; proxy_pass [2001:db8::20]:28444; proxy_timeout 180s;', rendered)

        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            stream_p = td_p / '99-3xui-preview-stream.conf'
            web_p = td_p / 'preview-web.json'
            lock_p = td_p / 'preview-web.lock'
            web_p.write_text(json.dumps({'phase': 'READY', 'transport': {'stream': 'oldhash'}}), encoding='utf-8')

            res = preview_transport.update_managed_stream_config(
                rendered.encode('utf-8'),
                stream_path=stream_p,
                state_path=web_p,
                lock_path=lock_p,
                run_cmd_fn=_fake_ok_run,
            )
            self.assertEqual(res['status'], 'UPDATED')
            self.assertTrue(res['stateUpdated'])
            saved = json.loads(web_p.read_text(encoding='utf-8'))
            self.assertEqual(saved['transport']['stream'], hashlib.sha256(rendered.encode('utf-8')).hexdigest())

    def test_full_ru_lifecycle_set_exit_mode_status_and_disable(self):
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            bundle_p = td_p / 'de-cascade-bundle.json'
            bundle_p.write_text(json.dumps(_sample_bundle()), encoding='utf-8')

            db_p = td_p / 'x-ui.db'
            _init_mock_db(db_p)
            cfg_p = td_p / 'config.json'
            cfg_p.write_text(
                json.dumps({'outbounds': [{'tag': 'direct', 'protocol': 'freedom'}], 'routing': {'rules': []}}),
                encoding='utf-8',
            )
            web_p = td_p / 'preview-web.json'
            web_p.write_text(
                json.dumps({
                    'phase': 'READY',
                    'domain': 'ru.example.com',
                    'public_address': '198.51.100.10',
                    'layout': {
                        'subscription_domain': 'sub-ru.example.com',
                        'p0_port': 8443,
                        'p3_port': 9443,
                        'subscription_port': 2096,
                    },
                    'transport': {'stream': 'initial'},
                }),
                encoding='utf-8',
            )
            ds_p = td_p / 'dualstack-state.json'
            ds_p.write_text(json.dumps({'ipv6_enabled': True, 'public_ipv6': '2001:db8::10'}), encoding='utf-8')

            state_p = td_p / 'cascade-exit.json'
            stream_p = td_p / '99-3xui-preview-stream.conf'
            http_p = td_p / '3xui-pro-fork-preview.conf'
            lock_p = td_p / 'preview-web.lock'
            nft_p = td_p / 'tt-relay.nft'
            unit_p = td_p / '3xui-work-sun-tt-relay.service'
            out_dir = td_p / 'cascade-tt'

            applied = cascade_relay.set_exit(
                bundle_path=bundle_p,
                ip_family='ipv4',
                tt_preset='ru-direct',
                routing_preset='ru-direct',
                enable_trusttunnel=True,
                enable_hysteria2=True,
                enable_amneziawg=True,
                out_dir=out_dir,
                state_file=state_p,
                db_path=db_p,
                config_path=cfg_p,
                xray_bin=None,
                web_state_file=web_p,
                web_lock_file=lock_p,
                dualstack_state_file=ds_p,
                stream_conf_path=stream_p,
                http_conf_path=http_p,
                nft_conf_path=nft_p,
                nft_unit_path=unit_p,
                restart=False,
                allow_private_ips=True,
                run_cmd_fn=_fake_ok_run,
                which_fn=lambda name: f'/usr/sbin/{name}',
                resolver=lambda host, port: [(2, 1, 6, '', ('198.51.100.20', 0))],
            )
            self.assertEqual(applied['status'], 'APPLIED')
            self.assertEqual(applied['routingPreset'], 'ru-direct')

            # Verify redacted status never leaks secrets.
            status = cascade_relay.get_cascade_status(
                state_file=state_p,
                web_state_file=web_p,
                stream_conf_path=stream_p,
                db_path=db_p,
                run_cmd_fn=_fake_ok_run,
                which_fn=lambda name: f'/usr/sbin/{name}',
            )
            status_dump = json.dumps(status)
            self.assertNotIn('11111111-2222-3333-4444-555555555555', status_dump)
            self.assertNotIn('example-password-mux443-test', status_dump)
            self.assertNotIn('00112233445566778899aabbccddeeff', status_dump)
            self.assertTrue(status['nginxStreamSynced'])

            # ADR-022: local TrustTunnel & OpenVPN MUST remain enabled (enable = 1) untouched!
            conn = sqlite3.connect(str(db_p))
            tt_en = conn.execute('SELECT enable FROM inbounds WHERE id = 3').fetchone()[0]
            ovpn_en = conn.execute('SELECT enable FROM inbounds WHERE id = 4').fetchone()[0]
            conn.close()
            self.assertEqual(tt_en, 1)
            self.assertEqual(ovpn_en, 1)

            # Switch to direct and back.
            sw = cascade_relay.switch_cascade_mode(
                'direct',
                state_file=state_p,
                db_path=db_p,
                config_path=cfg_p,
                xray_bin=None,
                restart=False,
                run_cmd_fn=_fake_ok_run,
            )
            self.assertEqual(sw['mode'], 'direct')
            live_after_direct = json.loads(cfg_p.read_text(encoding='utf-8'))
            catchall_direct = [
                r for r in live_after_direct['routing']['rules']
                if str(r.get('comment') or '').endswith(':exit-catchall')
            ][0]
            self.assertEqual(catchall_direct['outboundTag'], 'direct')

            # Resync recovers Nginx stream drift cleanly.
            stream_p.write_text('# external drift\n', encoding='utf-8')
            drifted = cascade_relay.get_cascade_status(
                state_file=state_p,
                web_state_file=web_p,
                stream_conf_path=stream_p,
                db_path=db_p,
                run_cmd_fn=_fake_ok_run,
                which_fn=lambda name: f'/usr/sbin/{name}',
            )
            self.assertFalse(drifted['nginxStreamSynced'])
            self.assertTrue(drifted['canResync'])
            resynced = cascade_relay.resync_cascade(
                state_file=state_p,
                db_path=db_p,
                config_path=cfg_p,
                xray_bin=None,
                web_state_file=web_p,
                web_lock_file=lock_p,
                dualstack_state_file=ds_p,
                stream_conf_path=stream_p,
                restart=False,
                run_cmd_fn=_fake_ok_run,
                which_fn=lambda name: f'/usr/sbin/{name}',
            )
            self.assertEqual(resynced['status'], 'RESYNCED')
            after_resync = cascade_relay.get_cascade_status(
                state_file=state_p,
                web_state_file=web_p,
                stream_conf_path=stream_p,
                db_path=db_p,
                run_cmd_fn=_fake_ok_run,
                which_fn=lambda name: f'/usr/sbin/{name}',
            )
            self.assertTrue(after_resync['nginxStreamSynced'])

            # Delete cascade completely and verify standalone cleanup.
            deleted = cascade_relay.delete_cascade(
                state_file=state_p,
                db_path=db_p,
                config_path=cfg_p,
                web_state_file=web_p,
                web_lock_file=lock_p,
                dualstack_state_file=ds_p,
                stream_conf_path=stream_p,
                nft_conf_path=nft_p,
                nft_unit_path=unit_p,
                restart=False,
                run_cmd_fn=_fake_ok_run,
                which_fn=lambda name: f'/usr/sbin/{name}',
            )
            self.assertEqual(deleted['status'], 'DELETED')
            self.assertFalse(state_p.exists())
            live_after_del = json.loads(cfg_p.read_text(encoding='utf-8'))
            self.assertFalse(any(ob.get('tag', '').startswith('exit-') for ob in live_after_del.get('outbounds', [])))

    def test_cascade_transaction_rolls_back_on_nginx_failure_preserving_local_services(self):
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            bundle_p = td_p / 'exit-cascade-bundle.json'
            bundle_p.write_text(json.dumps(_sample_bundle()), encoding='utf-8')

            db_p = td_p / 'x-ui.db'
            with sqlite3.connect(str(db_p)) as conn:
                conn.execute(
                    'CREATE TABLE settings (id INTEGER PRIMARY KEY, key TEXT UNIQUE, value TEXT)'
                )
                conn.execute(
                    'CREATE TABLE inbounds ('
                    'id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER, up INTEGER, down INTEGER, '
                    'total INTEGER, remark TEXT, enable INTEGER, expiry_time INTEGER, listen TEXT, '
                    'port INTEGER, protocol TEXT, settings TEXT, stream_settings TEXT, tag TEXT UNIQUE, '
                    'sniffing TEXT, node_id INTEGER, sub_sort_index INTEGER, exclude_from_sub INTEGER, '
                    'share_addr_strategy TEXT, share_addr TEXT, disable_flow INTEGER)'
                )
                conn.execute(
                    "INSERT INTO inbounds (id, user_id, remark, enable, listen, port, protocol, settings, stream_settings, tag, sniffing, node_id) "
                    "VALUES (3, 1, 'TT-H2', 1, '', 28443, 'trusttunnel', '{}', '', 'TT-H2-STEALTH', '{}', NULL)"
                )
                conn.execute(
                    "INSERT INTO inbounds (id, user_id, remark, enable, listen, port, protocol, settings, stream_settings, tag, sniffing, node_id) "
                    "VALUES (4, 1, 'OVPN', 1, '', 41194, 'openvpn', '{}', '', 'ovpn-41194', '{}', NULL)"
                )
                conn.execute(
                    "INSERT INTO settings (key, value) VALUES ('xrayTemplateConfig', ?)",
                    (json.dumps({'outbounds': [{'tag': 'direct', 'protocol': 'freedom'}], 'routing': {'rules': []}}),),
                )
                conn.commit()
            conn.close()

            cfg_p = td_p / 'config.json'
            orig_cfg = json.dumps({'outbounds': [{'tag': 'direct', 'protocol': 'freedom'}], 'routing': {'rules': []}})
            cfg_p.write_text(orig_cfg, encoding='utf-8')
            stream_p = td_p / '99-3xui-preview-stream.conf'
            stream_p.write_text('# original stream\n', encoding='utf-8')
            web_p = td_p / 'preview-web.json'
            orig_web = json.dumps({
                'phase': 'READY',
                'domain': 'entry.example.com',
                'public_address': '198.51.100.10',
                'layout': {
                    'subscription_domain': 'sub.example.com',
                    'p0_port': 8443,
                    'p3_port': 9443,
                    'subscription_port': 2096,
                },
                'transport': {'stream': hashlib.sha256(b'# original stream\n').hexdigest()},
            })
            web_p.write_text(orig_web, encoding='utf-8')
            state_p = td_p / 'cascade-exit.json'

            def _failing_nginx(argv, *, input_text=None, timeout=20):
                if argv and argv[0] == 'nginx' and '-t' in argv:
                    return subprocess.CompletedProcess(argv, 1, '', 'nginx: simulated syntax error')
                return subprocess.CompletedProcess(argv, 0, '', '')

            with self.assertRaises(RuntimeError):
                cascade_relay.set_exit(
                    bundle_path=bundle_p,
                    ip_family='ipv4',
                    routing_preset='full',
                    enable_trusttunnel=True,
                    state_file=state_p,
                    db_path=db_p,
                    config_path=cfg_p,
                    xray_bin=None,
                    web_state_file=web_p,
                    web_lock_file=td_p / 'preview-web.lock',
                    dualstack_state_file=td_p / 'dualstack-state.json',
                    stream_conf_path=stream_p,
                    http_conf_path=td_p / 'missing-http.conf',
                    nft_conf_path=td_p / 'tt-relay.nft',
                    nft_unit_path=td_p / 'tt-relay.service',
                    restart=False,
                    allow_private_ips=True,
                    run_cmd_fn=_failing_nginx,
                    which_fn=lambda name: f'/usr/sbin/{name}',
                    resolver=lambda host, port: [(2, 1, 6, '', ('198.51.100.20', 0))],
                )

            # Full all-or-nothing rollback verified: 0 CASCADE-* rows, local TT/OVPN enabled, original stream & state!
            conn = sqlite3.connect(str(db_p))
            tags = [r[0] for r in conn.execute('SELECT tag FROM inbounds ORDER BY id').fetchall()]
            enables = dict(conn.execute('SELECT id, enable FROM inbounds').fetchall())
            conn.close()
            self.assertEqual(tags, ['TT-H2-STEALTH', 'ovpn-41194'])
            self.assertEqual(enables[3], 1)
            self.assertEqual(enables[4], 1)
            self.assertEqual(stream_p.read_text(encoding='utf-8'), '# original stream\n')
            self.assertFalse(state_p.exists())
            self.assertEqual(cfg_p.read_text(encoding='utf-8'), orig_cfg)

    def test_sanitize_template_inbounds_keeps_only_api(self):
        raw = {
            'inbounds': [
                {'tag': 'api', 'protocol': 'dokodemo-door'},
                {'tag': 'VLESS-REALITY-XHTTP-H2', 'protocol': 'vless'},
                {'tag': 'WIREGUARD', 'protocol': 'wireguard'},
            ],
            'outbounds': [{'tag': 'direct', 'protocol': 'freedom'}],
        }
        cleaned = cascade_relay._sanitize_template_inbounds(raw)
        self.assertEqual([i['tag'] for i in cleaned['inbounds']], ['api'])

    def test_cli_entrypoints_route_cascade_and_manifest_tracks_files(self):
        res_bin = subprocess.run(
            [sys.executable, str(REPO_ROOT / 'bin' / '3xui-work-sun'), 'cascade', '--help'],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(res_bin.returncode, 0, res_bin.stderr)
        self.assertIn('export-bundle', res_bin.stdout)

        res_web = subprocess.run(
            [sys.executable, '-m', 'web.manager.cli', 'cascade', '--help'],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(res_web.returncode, 0, res_web.stderr)
        self.assertIn('set-exit', res_web.stdout)

        scripts_dir = str(REPO_ROOT / 'scripts')
        if scripts_dir not in sys.path:
            sys.path.insert(0, scripts_dir)
        import generate_release_manifest as gen_manifest

        files = gen_manifest.collect_release_files(REPO_ROOT)
        for rel in (
            'release/cascade_relay.py',
            'release/preview_transport.py',
            'release/preview_install.py',
            'release/warp_presets.py',
            'release/work_sun_cli.py',
            'bin/3xui-work-sun',
            'web/manager/cli.py',
            'tools/trusttunnel-import/import-tt.html',
            'uninstall.sh',
            'quick-install.sh',
        ):
            self.assertIn(rel, files, f'missing {rel} in releaseFiles')

    def test_tt_preset_alias_and_stdin_bundle_cli(self):
        self.assertEqual(cascade_relay.normalize_tt_preset('all-tunnel'), 'full')
        self.assertEqual(cascade_relay.normalize_tt_preset('full'), 'full')
        self.assertEqual(cascade_relay.normalize_tt_preset('ru-direct'), 'ru-direct')
        with self.assertRaises(cascade_relay.CascadeRelayError):
            cascade_relay.normalize_tt_preset('unknown')

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            web_p = root / 'preview-web.json'
            web_p.write_text(json.dumps({
                'domain': 'ru.example.com',
                'public_address': '198.51.100.10',
                'layout': {
                    'subscription_domain': 'sub.ru.example.com',
                    'p0_port': 8443,
                    'p3_port': 9443,
                },
            }), encoding='utf-8')
            bundle_json = json.dumps(_sample_bundle())
            res = subprocess.run(
                [
                    sys.executable,
                    str(REPO_ROOT / 'bin' / '3xui-work-sun'),
                    'cascade', 'set-exit',
                    '--bundle', '-',
                    '--tt-preset', 'all-tunnel',
                    '--web-state-file', str(web_p),
                    '--db-path', str(root / 'missing.db'),
                    '--config-path', str(root / 'missing-cfg.json'),
                    '--dualstack-state-file', str(root / 'missing-ds.json'),
                    '--allow-private-ips',
                    '--dry-run', '--no-restart', '--json',
                ],
                input=bundle_json,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            payload = json.loads(res.stdout)
            self.assertEqual(payload['status'], 'DRY_RUN_OK')
            self.assertEqual(payload['ttPreset'], 'full')
            # Never leak secrets in dry-run JSON output.
            self.assertNotIn('super-secret-password', res.stdout)
            self.assertNotIn('11111111-2222-3333-4444-555555555555', res.stdout)

            # Oversized stdin (> 256 KiB) must be rejected cleanly.
            oversized = ' ' * (cascade_relay.MAX_BUNDLE_STDIN_BYTES + 16)
            res_big = subprocess.run(
                [
                    sys.executable,
                    str(REPO_ROOT / 'bin' / '3xui-work-sun'),
                    'cascade', 'set-exit', '--bundle', '-', '--dry-run', '--json',
                ],
                input=oversized,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(res_big.returncode, 0)
            err_payload = json.loads(res_big.stdout)
            self.assertIn('256 KiB', err_payload['error'])

    def test_status_live_health_and_secret_redaction(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            stream_p = root / '99-3xui-preview-stream.conf'
            stream_bytes = b'stream { server { listen 198.51.100.10:443; } }\n'
            stream_p.write_bytes(stream_bytes)
            import hashlib
            digest = hashlib.sha256(stream_bytes).hexdigest()
            web_p = root / 'preview-web.json'
            web_p.write_text(json.dumps({
                'domain': 'ru.example.com',
                'public_address': '198.51.100.10',
                'transport': {'stream': digest},
            }), encoding='utf-8')
            state_p = root / 'cascade-exit.json'
            bundle = _sample_bundle()
            state_p.write_text(json.dumps({
                'enabled': True,
                'mode': 'cascade',
                'ipFamily': 'ipv4',
                'resolvedExitAddress': '203.0.113.20',
                'ttPreset': 'ru-direct',
                'bundle': bundle,
            }), encoding='utf-8')

            def fake_run(argv, **_kw):
                return subprocess.CompletedProcess(argv, 0, '', '')

            st = cascade_relay.get_cascade_status(
                state_file=state_p,
                web_state_file=web_p,
                stream_conf_path=stream_p,
                db_path=root / 'none.db',
                run_cmd_fn=fake_run,
                which_fn=lambda name: f'/usr/bin/{name}',
            )
            self.assertTrue(st['enabled'])
            self.assertTrue(st['nginxActive'])
            self.assertTrue(st['nginxStreamSynced'])
            self.assertTrue(st['nftablesActive'])
            self.assertTrue(st['canExportDeBundle'])
            self.assertTrue(st['exportRequiresEntryConfirm'])
            self.assertIn('ru', st['ruDirectDomains'])
            self.assertTrue(len(st['ruDirectCidrs']) >= 4)
            dumped = json.dumps(st)
            for secret in (
                bundle['xrayTrunks'][0]['uuid'],
                bundle['trustTunnelSuite'][0]['password'],
                bundle['trustTunnelSuite'][0]['clientRandomAuthKey'],
            ):
                self.assertNotIn(secret, dumped)

    def test_export_variant_1a_vless_tls_xhttp_and_anti_transit_filter(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            web_p = root / 'preview-web.json'
            out_p = root / 'bundle.json'
            state_p = root / 'cascade-exit.json'
            web_p.write_text(json.dumps({
                'domain': 'de119.example.com',
                'public_address': '198.51.100.10',
                'layout': {'subscription_domain': 'sub.de119.example.com'},
            }), encoding='utf-8')

            added_calls = []

            class FakeAPI:
                def call(self, endpoint, payload=None):
                    if endpoint == 'inbounds/list':
                        return [
                            {
                                'id': 1, 'tag': 'VLESS-REALITY-XHTTP-H2', 'protocol': 'vless',
                                'listen': '127.0.0.1', 'port': 8443, 'enable': True, 'subSortIndex': 6,
                                'settings': json.dumps({'clients': [{'id': '11111111-1111-1111-1111-111111111111', 'email': 'starter'}]}),
                                'streamSettings': json.dumps({
                                    'network': 'xhttp', 'security': 'reality',
                                    'realitySettings': {'serverNames': ['de119.example.com'], 'shortIds': ['deadbeef'], 'settings': {'publicKey': 'pk1'}},
                                    'xhttpSettings': {'path': '/xhttp-p0/', 'mode': 'stream-up'},
                                }),
                            },
                            {
                                'id': 2, 'tag': 'VLESS-TLS-XHTTP-H2', 'protocol': 'vless',
                                'listen': '127.0.0.1', 'port': 19441, 'enable': True, 'subSortIndex': 1,
                                'settings': json.dumps({'clients': []}),
                                'streamSettings': json.dumps({
                                    'network': 'xhttp', 'security': 'none',
                                    'xhttpSettings': {'path': '/assets/stream-a1b2c3d4e5f6/', 'mode': 'stream-up', 'host': 'de119.example.com'},
                                    'externalProxy': [{'forceTls': 'tls', 'dest': 'de119.example.com', 'port': 443}],
                                }),
                            },
                            {
                                'id': 3, 'tag': 'VLESS-REALITY-VISION', 'protocol': 'vless',
                                'listen': '127.0.0.1', 'port': 9443, 'enable': True, 'subSortIndex': 3,
                                'settings': json.dumps({'clients': [{'id': '22222222-2222-2222-2222-222222222222', 'email': 'cascade-entry-trunk-vision'}]}),
                                'streamSettings': json.dumps({
                                    'network': 'tcp', 'security': 'reality',
                                    'realitySettings': {'serverNames': ['de119.example.com'], 'shortIds': ['cafebabe'], 'settings': {'publicKey': 'pk3'}},
                                }),
                            },
                            {
                                'id': 20, 'tag': 'CASCADE-NL2-TRUSTTUNNEL', 'remark': 'Cascade [NL2] TrustTunnel',
                                'protocol': 'trusttunnel', 'listen': '', 'port': 29443, 'enable': True, 'subSortIndex': 20,
                                'settings': json.dumps({'forwardMode': 'socks5', 'clients': [{'username': 'u', 'password': 'p', 'enable': True}]}),
                            },
                        ]
                    if endpoint == 'clients/add':
                        added_calls.append(payload)
                        return {'ok': True}
                    return []

            res = cascade_relay.export_de_bundle(
                out_path=out_p,
                trunk_email='cascade-entry-trunk',
                api=FakeAPI(),
                web_state_file=web_p,
                dualstack_state_file=root / 'ds.json',
                state_file=state_p,
                lock_file=None,
                allow_private_ips=True,
            )
            self.assertEqual(res['xrayTrunkKinds'], ['vless-tls-xhttp', 'vless-reality-vision'])
            self.assertEqual(res['trustTunnelCount'], 0)
            self.assertEqual(len(added_calls), 1)
            self.assertEqual(added_calls[0]['inboundIds'], [2])
            exported = json.loads(out_p.read_text(encoding='utf-8'))
            self.assertEqual(exported['xrayTrunks'][0]['kind'], 'vless-tls-xhttp')
            self.assertEqual(exported['xrayTrunks'][0]['port'], 443)
            self.assertEqual(exported['xrayTrunks'][0]['alpn'], ['h2'])

            # Active Entry refuses export without allow_on_entry=True, allows with allow_on_entry=True.
            state_p.write_text(json.dumps({
                'schemaVersion': 'cascade-state-v3',
                'exits': [{'exitId': 'nl2', 'enabled': True, 'bundle': exported}],
            }), encoding='utf-8')
            with self.assertRaises(cascade_relay.CascadeRelayError):
                cascade_relay.export_de_bundle(
                    out_path=out_p, api=FakeAPI(), web_state_file=web_p,
                    dualstack_state_file=root / 'ds.json', state_file=state_p,
                    lock_file=None, allow_private_ips=True, allow_on_entry=False,
                )
            res_entry = cascade_relay.export_de_bundle(
                out_path=out_p, api=FakeAPI(), web_state_file=web_p,
                dualstack_state_file=root / 'ds.json', state_file=state_p,
                lock_file=None, allow_private_ips=True, allow_on_entry=True,
            )
            self.assertTrue(res_entry['exportedOnActiveEntry'])

    def test_legacy_v110_sni443_collision_excluded_with_warning(self):
        bundle = _sample_bundle(de_v4='198.51.100.10')
        bundle['exitNode']['domain'] = 'de119.example.com'
        bundle['xrayTrunks'][0]['port'] = 443
        bundle['xrayTrunks'][0]['serverName'] = 'de119.example.com'
        bundle['xrayTrunks'][1]['port'] = 443
        bundle['xrayTrunks'][1]['serverName'] = 'de119.example.com'
        active, warnings, skipped = cascade_relay.filter_active_trunks(bundle['xrayTrunks'])
        self.assertEqual(len(active), 1)
        self.assertEqual(active[0]['kind'], 'vless-reality-vision')
        self.assertIn('xhttp-primary', skipped)
        self.assertTrue(any('LEGACY_V110_XHTTP_REALITY_443_COLLISION' in w for w in warnings))

        cfg = cascade_relay.apply_exits_to_xray_config(
            {'outbounds': [], 'routing': {'rules': []}},
            [{
                'exitId': 'de119',
                'slot': 0,
                'enabled': True,
                'mode': 'cascade',
                'routingPreset': 'full',
                'resolvedExitAddress': '198.51.100.10',
                'inboundTags': ['CASCADE-DE119-VLESS-XHTTP-TLS'],
                'bundle': bundle,
            }],
        )
        ob_tags = [o['tag'] for o in cfg['outbounds']]
        self.assertNotIn('exit-de119-xhttp', ob_tags)
        self.assertIn('exit-de119-vision', ob_tags)
        self.assertNotIn('balancers', cfg['routing'])

    def test_multi_exit_slots_update_without_bundle_and_isolated_delete(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            db_p = root / 'x-ui.db'
            cfg_p = root / 'config.json'
            state_p = root / 'cascade-exit.json'
            web_p = root / 'preview-web.json'
            lock_p = root / 'preview-web.lock'
            ds_p = root / 'dualstack-state.json'
            stream_p = root / '99-3xui-preview-stream.conf'
            http_p = root / '3xui-pro-fork-preview.conf'

            conn = sqlite3.connect(str(db_p))
            try:
                conn.execute('CREATE TABLE settings (id INTEGER PRIMARY KEY, key TEXT, value TEXT)')
                conn.execute(
                    'CREATE TABLE inbounds (id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER, up INTEGER, '
                    'down INTEGER, total INTEGER, remark TEXT, enable INTEGER, expiry_time INTEGER, '
                    'traffic_reset TEXT, traffic_reset_day INTEGER, last_traffic_reset_time INTEGER, '
                    'listen TEXT, port INTEGER, protocol TEXT, settings TEXT, stream_settings TEXT, '
                    'tag TEXT, sniffing TEXT, sub_sort_index INTEGER, exclude_from_sub INTEGER, '
                    'share_addr_strategy TEXT, share_addr TEXT, disable_flow INTEGER, node_id INTEGER)'
                )
                conn.execute(
                    'CREATE TABLE clients (id INTEGER PRIMARY KEY AUTOINCREMENT, email TEXT UNIQUE, sub_id TEXT, '
                    'uuid TEXT, password TEXT, auth TEXT, flow TEXT, security TEXT, wg_private_key TEXT, '
                    'wg_public_key TEXT, wg_allowed_ips TEXT, enable INTEGER, total_gb INTEGER, '
                    'expiry_time INTEGER, limit_ip INTEGER, traffic_reset TEXT, traffic_reset_day INTEGER, '
                    'created_at INTEGER, updated_at INTEGER)'
                )
                conn.execute(
                    'CREATE TABLE client_inbounds (client_id INTEGER, inbound_id INTEGER, flow_override TEXT, created_at INTEGER)'
                )
                conn.execute(
                    'CREATE TABLE client_traffics (id INTEGER PRIMARY KEY AUTOINCREMENT, inbound_id INTEGER, '
                    'enable INTEGER, email TEXT, up INTEGER, down INTEGER, all_time INTEGER, expiry_time INTEGER, '
                    'total INTEGER, reset INTEGER, last_online INTEGER, last_sub_fetch INTEGER)'
                )
                conn.execute(
                    'CREATE TABLE hosts (id INTEGER PRIMARY KEY AUTOINCREMENT, inbound_id INTEGER, sort_order INTEGER, '
                    'remark TEXT, is_disabled INTEGER, is_hidden INTEGER, address TEXT, port INTEGER, security TEXT, '
                    'sni TEXT, host_header TEXT, path TEXT, alpn TEXT, fingerprint TEXT)'
                )
                conn.execute('INSERT INTO settings (key, value) VALUES (?, ?)', ('xrayTemplateConfig', json.dumps({'outbounds': [], 'routing': {'rules': []}})))
                conn.commit()
            finally:
                conn.close()

            cfg_p.write_text(json.dumps({'outbounds': [], 'routing': {'rules': []}}), encoding='utf-8')
            layout = {'subscription_domain': 'sub.entry.example.com', 'p0_port': 8443, 'p3_port': 9443, 'subscription_port': 2096, 'panel_path': '/console-0123456789abcdef/', 'xhttp_path': '/assets/stream-0123456789ab/'}
            web_p.write_text(json.dumps({'domain': 'entry.example.com', 'public_address': '203.0.113.10', 'port': 80, 'layout': layout, 'sandbox': ['/tmp/c.pem', '/tmp/k.pem'], 'transport': {'stream': 'old'}, 'nginx': 'old'}), encoding='utf-8')
            http_p.write_text('ssl_certificate /tmp/c.pem;\nssl_certificate_key /tmp/k.pem;\n', encoding='utf-8')

            def _make_v111_bundle(domain: str, ip: str) -> dict:
                b = _sample_bundle(de_v4=ip)
                b['exitNode']['domain'] = domain
                b['exitNode']['subscriptionDomain'] = f'sub.{domain}'
                b['xrayTrunks'][1]['serverName'] = domain
                b['xrayTrunks'][0] = {
                    'id': 'xhttp-primary',
                    'kind': 'vless-tls-xhttp',
                    'priority': 10,
                    'port': 443,
                    'uuid': 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa',
                    'encryption': 'none',
                    'flow': '',
                    'serverName': domain,
                    'fingerprint': 'chrome',
                    'alpn': ['h2'],
                    'xhttpSettings': {'path': '/assets/stream-111111111111/', 'mode': 'stream-up', 'host': domain},
                }
                return b

            def fake_ok(argv, **_kw):
                return subprocess.CompletedProcess(argv, 0, '', '')

            b1 = _make_v111_bundle('de119.example.com', '198.51.100.10')
            b2 = _make_v111_bundle('nl2.example.com', '198.51.100.20')

            res1 = cascade_relay.set_exit(
                bundle_data=b1, exit_id='de119', label='DE-119', routing_preset='ru-direct',
                state_file=state_p, db_path=db_p, config_path=cfg_p, xray_bin=None,
                web_state_file=web_p, web_lock_file=lock_p, lock_file=None, dualstack_state_file=ds_p,
                stream_conf_path=stream_p, http_conf_path=http_p,
                nft_conf_path=root / 'tt.nft', nft_unit_path=root / 'tt.service',
                restart=False, allow_private_ips=True, run_cmd_fn=fake_ok, which_fn=lambda _n: None, resolver=None,
            )
            res2 = cascade_relay.set_exit(
                bundle_data=b2, exit_id='nl2', label='NL-2', routing_preset='full',
                enable_amneziawg=True,
                state_file=state_p, db_path=db_p, config_path=cfg_p, xray_bin=None,
                web_state_file=web_p, web_lock_file=lock_p, lock_file=None, dualstack_state_file=ds_p,
                stream_conf_path=stream_p, http_conf_path=http_p,
                nft_conf_path=root / 'tt.nft', nft_unit_path=root / 'tt.service',
                restart=False, allow_private_ips=True, run_cmd_fn=fake_ok, which_fn=lambda _n: None, resolver=None,
            )
            self.assertEqual(res1['slot'], 0)
            self.assertEqual(res2['slot'], 1)
            self.assertNotEqual(res1['allocatedPorts']['xhttp'], res2['allocatedPorts']['xhttp'])
            self.assertNotEqual(res1['allocatedPorts']['vision'], res2['allocatedPorts']['vision'])
            self.assertNotEqual(res1['awgSubnet'], res2['awgSubnet'])

            # Verify 4-table sync + canonical AmneziaWG JSON schema.
            conn = sqlite3.connect(str(db_p))
            try:
                self.assertGreaterEqual(conn.execute('SELECT COUNT(*) FROM clients').fetchone()[0], 7)
                self.assertGreaterEqual(conn.execute('SELECT COUNT(*) FROM client_inbounds').fetchone()[0], 7)
                self.assertGreaterEqual(conn.execute('SELECT COUNT(*) FROM hosts').fetchone()[0], 2)
                awg_raw = conn.execute("SELECT settings FROM inbounds WHERE tag = 'CASCADE-NL2-AMNEZIAWG-3.1'").fetchone()[0]
                awg_obj = json.loads(awg_raw)
                self.assertIsInstance(awg_obj.get('server'), dict)
                self.assertIn('headerProtectionKey', awg_obj['server'])
                self.assertEqual(len(awg_obj.get('clients') or []), 1)
            finally:
                conn.close()

            # Verify both Nginx cascade XHTTP routes rendered.
            http_text = http_p.read_text(encoding='utf-8')
            self.assertIn(res1['cascadeXhttpPath'], http_text)
            self.assertIn(res2['cascadeXhttpPath'], http_text)

            # Update exit 1 settings WITHOUT re-uploading bundle (enable Hysteria2 + change label).
            upd = cascade_relay.update_exit(
                exit_id='de119', label='DE-MAIN', routing_preset='full', enable_hysteria2=True,
                state_file=state_p, db_path=db_p, config_path=cfg_p, xray_bin=None,
                web_state_file=web_p, web_lock_file=lock_p, lock_file=None, dualstack_state_file=ds_p,
                stream_conf_path=stream_p, http_conf_path=http_p,
                nft_conf_path=root / 'tt.nft', nft_unit_path=root / 'tt.service',
                restart=False, allow_private_ips=True, run_cmd_fn=fake_ok, which_fn=lambda _n: None, resolver=None,
            )
            self.assertEqual(upd['label'], 'DE-MAIN')
            self.assertIn('CASCADE-DE119-HYSTERIA2', upd['plannedCascadeTags'])

            # Strip comment from live config.json (simulating Go stripDisabledRules) and delete ONLY de119.
            live_before = json.loads(cfg_p.read_text(encoding='utf-8'))
            for r in live_before['routing']['rules']:
                r.pop('comment', None)
            cfg_p.write_text(json.dumps(live_before), encoding='utf-8')

            del_one = cascade_relay.delete_cascade(
                exit_id='de119',
                state_file=state_p, db_path=db_p, config_path=cfg_p, xray_bin=None,
                web_state_file=web_p, web_lock_file=lock_p, lock_file=None, dualstack_state_file=ds_p,
                stream_conf_path=stream_p, http_conf_path=http_p,
                nft_conf_path=root / 'tt.nft', nft_unit_path=root / 'tt.service',
                restart=False, run_cmd_fn=fake_ok, which_fn=lambda _n: None,
            )
            self.assertEqual(del_one['exitId'], 'de119')
            self.assertEqual(del_one['remainingExitCount'], 1)
            live_after = json.loads(cfg_p.read_text(encoding='utf-8'))
            ob_tags_after = [o['tag'] for o in live_after['outbounds']]
            self.assertNotIn('exit-de119-xhttp', ob_tags_after)
            self.assertIn('exit-nl2-xhttp', ob_tags_after)
            self.assertIn('exit-nl2-vision', ob_tags_after)
            # Ensure no stale de119 inboundTag rules leaked after comment stripping.
            for r in live_after['routing']['rules']:
                for tag in (r.get('inboundTag') or []):
                    self.assertFalse(tag.startswith('CASCADE-DE119-'))


if __name__ == '__main__':
    unittest.main()
