"""Unit and integration tests for Reverse Tunnel subsystem (ADR-030, v1.16.0)."""
from __future__ import annotations

from contextlib import closing
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import unittest

REPO_ROOT = Path(__file__).resolve().parents[2]
for _p in (str(REPO_ROOT), str(REPO_ROOT / 'release')):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import cascade_relay  # noqa: E402
import firewall_sync  # noqa: E402
import panel_gate  # noqa: E402
import panel_rollback  # noqa: E402
import recovery_journal  # noqa: E402
import reverse_tunnel as rev  # noqa: E402
import sub_sort_order  # noqa: E402
import warp_presets  # noqa: E402
import work_sun_cli  # noqa: E402


def _init_fixture_host(root: Path, *, two_domain: bool = True) -> dict[str, Path]:
    data_dir = root / 'var' / 'lib' / '3xui-work-sun'
    etc_dir = root / 'etc' / '3xui-work-sun'
    nginx_dir = root / 'etc' / 'nginx' / 'conf.d'
    stream_dir = root / 'etc' / 'nginx' / 'modules-enabled'
    opt_bin = root / 'opt' / '3xui-work-sun' / 'panel' / 'bin'
    for d in (data_dir, etc_dir, nginx_dir, stream_dir, opt_bin):
        d.mkdir(mode=0o700, parents=True, exist_ok=True)

    db_path = data_dir / 'x-ui.db'
    with closing(sqlite3.connect(str(db_path))) as conn:
        conn.executescript(
            """
            CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT, password TEXT);
            INSERT INTO users (id, username, password) VALUES (1, 'admin', 'hash');
            CREATE TABLE settings (id INTEGER PRIMARY KEY, key TEXT, value TEXT);
            CREATE TABLE inbounds (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER,
                up INTEGER DEFAULT 0,
                down INTEGER DEFAULT 0,
                total INTEGER DEFAULT 0,
                remark TEXT,
                enable INTEGER DEFAULT 1,
                expiry_time INTEGER DEFAULT 0,
                listen TEXT,
                port INTEGER,
                protocol TEXT,
                settings TEXT,
                stream_settings TEXT,
                tag TEXT,
                sniffing TEXT,
                exclude_from_sub INTEGER DEFAULT 0,
                sub_sort_index INTEGER DEFAULT 0,
                share_addr_strategy TEXT DEFAULT '',
                share_addr TEXT DEFAULT ''
            );
            CREATE TABLE clients (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                email TEXT,
                sub_id TEXT,
                uuid TEXT,
                password TEXT,
                flow TEXT,
                reverse TEXT,
                enable INTEGER DEFAULT 1,
                total_gb INTEGER DEFAULT 0,
                expiry_time INTEGER DEFAULT 0,
                limit_ip INTEGER DEFAULT 0,
                traffic_reset TEXT DEFAULT 'never',
                traffic_reset_day INTEGER DEFAULT 1,
                created_at INTEGER DEFAULT 0,
                updated_at INTEGER DEFAULT 0
            );
            CREATE TABLE client_inbounds (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                client_id INTEGER,
                inbound_id INTEGER,
                flow_override TEXT DEFAULT '',
                created_at INTEGER DEFAULT 0
            );
            CREATE TABLE client_traffics (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                inbound_id INTEGER,
                enable INTEGER DEFAULT 1,
                email TEXT,
                up INTEGER DEFAULT 0,
                down INTEGER DEFAULT 0,
                all_time INTEGER DEFAULT 0,
                expiry_time INTEGER DEFAULT 0,
                total INTEGER DEFAULT 0,
                reset INTEGER DEFAULT 0,
                last_online INTEGER DEFAULT 0,
                last_sub_fetch INTEGER DEFAULT 0
            );
            CREATE TABLE hosts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                inbound_id INTEGER,
                sort_order INTEGER DEFAULT 0,
                remark TEXT DEFAULT '',
                is_disabled INTEGER DEFAULT 0,
                is_hidden INTEGER DEFAULT 0,
                address TEXT DEFAULT '',
                port INTEGER DEFAULT 443,
                security TEXT DEFAULT '',
                sni TEXT DEFAULT '',
                host_header TEXT DEFAULT '',
                path TEXT DEFAULT '',
                alpn TEXT DEFAULT '',
                fingerprint TEXT DEFAULT ''
            );
            """
        )
        base_tpl = {
            'outbounds': [
                {'tag': 'direct', 'protocol': 'freedom', 'settings': {}},
                {'tag': 'blocked', 'protocol': 'blackhole', 'settings': {}},
            ],
            'routing': {
                'domainStrategy': 'AsIs',
                'rules': [
                    {'type': 'field', 'inboundTag': ['api'], 'outboundTag': 'api'},
                    {'type': 'field', 'ip': ['geoip:private'], 'outboundTag': 'blocked'},
                ],
            },
        }
        conn.executemany(
            'INSERT INTO settings (key, value) VALUES (?, ?)',
            [
                ('webDomain', 'example.com'),
                ('subDomain', 'sub.example.com' if two_domain else ''),
                ('webBasePath', '/console-0123456789abcdef/' if two_domain else '/'),
                ('xrayTemplateConfig', json.dumps(base_tpl)),
            ],
        )
        conn.commit()

    cfg_path = opt_bin / 'config.json'
    cfg_path.write_text(json.dumps(base_tpl, indent=2) + '\n', encoding='utf-8')

    web_state_file = data_dir / 'preview-web.json'
    layout = (
        {
            'subscription_domain': 'sub.example.com',
            'p0_port': 8443,
            'p3_port': 9443,
            'subscription_port': 2096,
            'panel_path': '/console-0123456789abcdef/',
            'xhttp_path': '/assets/stream-012345abcdef/',
        }
        if two_domain
        else None
    )
    web_payload = {
        'phase': 'READY',
        'domain': 'example.com',
        'port': 80,
        'public_address': '198.51.100.10',
        'expose_legacy_ports': False,
        'transport': {'stream': ''},
    }
    if layout:
        web_payload['layout'] = layout
    web_state_file.write_text(json.dumps(web_payload) + '\n', encoding='utf-8')
    if os.name == 'posix':
        os.chmod(web_state_file, 0o600)

    panel_gate.ensure_install_gate(
        'example.com',
        '/console-0123456789abcdef/' if two_domain else '/',
        enabled=True,
        data_dir=data_dir,
        etc_dir=etc_dir,
    )

    http_conf = nginx_dir / '3xui-work-sun-preview.conf'
    if two_domain:
        # Simulate a pre-v1.16.0 Nginx conf to verify seamless upgrade wiring too.
        http_conf.write_text(
            '# Managed by 3xui-work-sun; strict two-domain mode.\n'
            "map $http_upgrade $preview_connection_upgrade { default upgrade; '' close; }\n"
            f'include {(etc_dir / "panel-gate-http.conf").as_posix()};\n'
            'server {\n'
            '    listen 127.0.0.1:18443 ssl;\n'
            '    server_name example.com;\n'
            '    location ~ (^|/)\\. { return 404; }\n'
            '    location / { return 404; }\n'
            '}\n'
            'server { listen 127.0.0.1:18443 ssl; http2 on; server_name sub.example.com;\n'
            '    location ^~ /sub/ { proxy_pass http://127.0.0.1:2096; }\n'
            '    location ~ (^|/)\\. { return 404; } location / { return 404; } }\n'
            'server {\n'
            '    listen 127.0.0.1:19444 ssl proxy_protocol;\n'
            '    server_name example.com;\n'
            '    location ~ (^|/)\\. { return 404; }\n'
            '    location / { return 404; }\n'
            '}\n',
            encoding='utf-8',
        )
    else:
        http_conf.write_text(
            'server {\n'
            '    listen 127.0.0.1:18443 ssl;\n'
            '    server_name example.com;\n'
            '    location ~ (^|/)\\. { return 404; }\n'
            '    location / { return 404; }\n'
            '}\n',
            encoding='utf-8',
        )

    stream_conf = stream_dir / '99-3xui-preview-stream.conf'
    stream_conf.write_text(
        '# Managed by 3xui-work-sun; strict two-domain ingress.\n'
        'stream {\n'
        '    map $ssl_preread_server_name $preview_backend {\n'
        '        example.com 127.0.0.1:9443;\n'
        '        sub.example.com 127.0.0.1:18443;\n'
        '        default 127.0.0.1:18443;\n'
        '    }\n'
        '    server { listen 198.51.100.10:443; ssl_preread on; proxy_pass $preview_backend; }\n'
        '}\n',
        encoding='utf-8',
    )

    return {
        'data_dir': data_dir,
        'etc_dir': etc_dir,
        'db_path': db_path,
        'config_path': cfg_path,
        'state_file': data_dir / 'reverse-tunnel.json',
        'web_state_file': web_state_file,
        'web_lock_file': data_dir / 'preview-web.lock',
        'panel_gate_file': data_dir / 'panel-gate.json',
        'dualstack_state_file': data_dir / 'dualstack-state.json',
        'cascade_state_file': etc_dir / 'cascade-exit.json',
        'stream_conf': stream_conf,
        'http_conf': http_conf,
        'lock_file': data_dir / 'reverse.lock',
        'cascade_lock_file': data_dir / 'cascade.lock',
    }


def _ok_run(argv, **_kw):
    return subprocess.CompletedProcess(list(argv), 0, stdout='', stderr='')


class ReverseTunnelTests(unittest.TestCase):
    def test_slug_validation_and_route_collision_guards(self):
        self.assertEqual(
            rev.validate_tunnel_slug(
                'home-exit',
                panel_path='/console-0123456789abcdef/',
                knock_path='/auth/login',
            ),
            'home-exit',
        )
        for bad in (
            '',
            'a',
            '-home',
            'home-',
            'home--exit',
            'bad_slug',
            'bad/slug',
            'assets',
            'sub',
            'json',
            'clash',
            'mcp',
            'panel',
            'all',
            'auth',
            'console-0123456789abcdef',
        ):
            with self.subTest(bad=bad), self.assertRaises(rev.ReverseTunnelError):
                rev.validate_tunnel_slug(
                    bad,
                    panel_path='/console-0123456789abcdef/',
                    knock_path='/auth/login',
                )

    def test_l4_publish_port_range_strictly_below_linux_ephemeral_ports(self):
        self.assertEqual(rev.validate_l4_publish_port(30000), 30000)
        self.assertEqual(rev.validate_l4_publish_port(32767), 32767)
        for invalid in (29999, 32768, 39999, 443, 65535, True):
            with self.subTest(invalid=invalid), self.assertRaises(rev.ReverseTunnelError):
                rev.validate_l4_publish_port(invalid)  # type: ignore[arg-type]
        with self.assertRaisesRegex(rev.ReverseTunnelError, 'already in use'):
            rev.validate_l4_publish_port(30100, used_ports={30100})

    def test_zero_mode_stream_and_vision_mux_activation_and_cleanup(self):
        with tempfile.TemporaryDirectory() as tmp:
            fx = _init_fixture_host(Path(tmp), two_domain=True)

            # 0 tunnels (upgrade wiring): stream stays in zero-mode (127.0.0.1:18443), HTTP conf gets reverse-server.conf + mirrored 19444 sub_domain
            up_res = rev.ensure_upgrade_reverse_wiring(
                data_dir=fx['data_dir'],
                etc_dir=fx['etc_dir'],
                nginx_conf=fx['http_conf'],
                run_cmd=_ok_run,
                skip_service_ops=True,
            )
            self.assertEqual(up_res['status'], 'WIRED')
            http_text = fx['http_conf'].read_text(encoding='utf-8')
            self.assertEqual(http_text.count('reverse-server.conf;'), 2)
            self.assertEqual(http_text.count('listen 127.0.0.1:19444 ssl proxy_protocol;'), 2)
            # Mirrored sub.example.com block on 19444 must NOT contain panel-gate or reverse-server.conf
            mirrored_sub = http_text.split('server_name sub.example.com;')[-1]
            self.assertNotIn('panel-gate', mirrored_sub)
            self.assertNotIn('reverse-server.conf', mirrored_sub)
            self.assertNotIn('reverse_sub_vision_backend', fx['stream_conf'].read_text(encoding='utf-8'))

            # Add Reverse Exit #1 -> activates Vision mux (19447 + backup 18443)
            res = rev.add_exit(
                tunnel_id='home-exit',
                label='Home Exit',
                routing_mode='both',
                preset='ai',
                state_file=fx['state_file'],
                etc_dir=fx['etc_dir'],
                db_path=fx['db_path'],
                config_path=fx['config_path'],
                xray_bin=None,
                web_state_file=fx['web_state_file'],
                web_lock_file=fx['web_lock_file'],
                panel_gate_file=fx['panel_gate_file'],
                dualstack_state_file=fx['dualstack_state_file'],
                cascade_state_file=fx['cascade_state_file'],
                stream_conf_path=fx['stream_conf'],
                http_conf_path=fx['http_conf'],
                lock_file=fx['lock_file'],
                cascade_lock_file=fx['cascade_lock_file'],
                restart=False,
                run_cmd_fn=_ok_run,
                which_fn=lambda _: None,
            )
            self.assertEqual(res['status'], 'APPLIED')
            self.assertTrue(res['visionMuxActive'])

            stream_text = fx['stream_conf'].read_text(encoding='utf-8')
            self.assertIn('upstream reverse_sub_vision_backend {', stream_text)
            self.assertIn('server 127.0.0.1:19447 max_fails=1 fail_timeout=2s;', stream_text)
            self.assertIn('server 127.0.0.1:18443 backup;', stream_text)
            self.assertIn('sub.example.com reverse_sub_vision_backend;', stream_text)
            self.assertNotIn('proxy_protocol', stream_text)

            # Verify integrity-protected reverse-tunnel.json
            verified_state = recovery_journal.read_verified_json(
                fx['state_file'], require_private=True, require_integrity=True
            )
            self.assertEqual(verified_state['schemaVersion'], 'reverse-state-v1')

            # Verify DB rows & Xray config anti-ingress rules
            with closing(sqlite3.connect(str(fx['db_path']))) as conn:
                rows = conn.execute(
                    'SELECT tag, exclude_from_sub, sub_sort_index, stream_settings FROM inbounds ORDER BY tag'
                ).fetchall()
            by_tag = {r[0]: r for r in rows}
            self.assertIn('REVERSE-PORTAL-VISION-MUX', by_tag)
            self.assertEqual(by_tag['REVERSE-PORTAL-VISION-MUX'][1], 1)
            mux_ss = json.loads(by_tag['REVERSE-PORTAL-VISION-MUX'][3])
            self.assertEqual(mux_ss['realitySettings']['xver'], 1)
            self.assertEqual(mux_ss['realitySettings']['dest'], '127.0.0.1:19444')
            self.assertEqual(mux_ss['realitySettings']['serverNames'], ['sub.example.com'])

            self.assertIn('REVERSE-PORTAL-HOME-EXIT-XHTTP', by_tag)
            self.assertEqual(by_tag['REVERSE-PORTAL-HOME-EXIT-XHTTP'][1], 1)
            self.assertIn('REVERSE-HOME-EXIT-VLESS-XHTTP-TLS', by_tag)
            self.assertEqual(by_tag['REVERSE-HOME-EXIT-VLESS-XHTTP-TLS'][1], 0)
            self.assertEqual(by_tag['REVERSE-HOME-EXIT-VLESS-XHTTP-TLS'][2], 58)

            live_cfg = json.loads(fx['config_path'].read_text(encoding='utf-8'))
            ingress_block = next(
                r for r in live_cfg['routing']['rules']
                if r.get('comment') == '3xui-work-sun:reverse:portal-ingress-block'
            )
            self.assertEqual(ingress_block['outboundTag'], 'blocked')
            self.assertIn('REVERSE-PORTAL-VISION-MUX', ingress_block['inboundTag'])
            self.assertIn('REVERSE-PORTAL-HOME-EXIT-XHTTP', ingress_block['inboundTag'])
            # Fail-closed balancer has NO fallbackTag="direct"
            bal = next(b for b in live_cfg['routing']['balancers'] if b['tag'] == 'rev-home-exit-balancer')
            self.assertNotIn('fallbackTag', bal)

            # Disable tunnel -> stream returns to zero-mode (127.0.0.1:18443 directly)
            dis = rev.set_tunnel_enabled(
                'home-exit',
                enabled=False,
                state_file=fx['state_file'],
                etc_dir=fx['etc_dir'],
                db_path=fx['db_path'],
                config_path=fx['config_path'],
                xray_bin=None,
                web_state_file=fx['web_state_file'],
                web_lock_file=fx['web_lock_file'],
                panel_gate_file=fx['panel_gate_file'],
                dualstack_state_file=fx['dualstack_state_file'],
                cascade_state_file=fx['cascade_state_file'],
                stream_conf_path=fx['stream_conf'],
                http_conf_path=fx['http_conf'],
                lock_file=fx['lock_file'],
                cascade_lock_file=fx['cascade_lock_file'],
                restart=False,
                run_cmd_fn=_ok_run,
                which_fn=lambda _: None,
            )
            self.assertFalse(dis['visionMuxActive'])
            self.assertNotIn('reverse_sub_vision_backend', fx['stream_conf'].read_text(encoding='utf-8'))
            self.assertIn('sub.example.com 127.0.0.1:18443;', fx['stream_conf'].read_text(encoding='utf-8'))

            # Delete all -> zero orphaned rows in SQLite
            rev.delete_tunnel(
                'all',
                state_file=fx['state_file'],
                etc_dir=fx['etc_dir'],
                db_path=fx['db_path'],
                config_path=fx['config_path'],
                xray_bin=None,
                web_state_file=fx['web_state_file'],
                web_lock_file=fx['web_lock_file'],
                panel_gate_file=fx['panel_gate_file'],
                dualstack_state_file=fx['dualstack_state_file'],
                cascade_state_file=fx['cascade_state_file'],
                stream_conf_path=fx['stream_conf'],
                http_conf_path=fx['http_conf'],
                lock_file=fx['lock_file'],
                cascade_lock_file=fx['cascade_lock_file'],
                restart=False,
                run_cmd_fn=_ok_run,
                which_fn=lambda _: None,
            )
            with closing(sqlite3.connect(str(fx['db_path']))) as conn:
                for tbl in ('inbounds', 'clients', 'client_inbounds', 'client_traffics', 'hosts'):
                    cnt = conn.execute(f'SELECT COUNT(*) FROM {tbl}').fetchone()[0]
                    self.assertEqual(cnt, 0, f'expected 0 rows in {tbl}')

    def test_single_domain_mode_falls_back_to_xhttp_only(self):
        with tempfile.TemporaryDirectory() as tmp:
            fx = _init_fixture_host(Path(tmp), two_domain=False)
            with self.assertRaisesRegex(rev.ReverseTunnelError, 'two-domain mode'):
                rev.add_exit(
                    tunnel_id='only-vis',
                    routing_mode='rules',
                    preset='ai',
                    enable_xhttp=False,
                    enable_vision=True,
                    state_file=fx['state_file'],
                    etc_dir=fx['etc_dir'],
                    db_path=fx['db_path'],
                    config_path=fx['config_path'],
                    xray_bin=None,
                    web_state_file=fx['web_state_file'],
                    web_lock_file=fx['web_lock_file'],
                    panel_gate_file=fx['panel_gate_file'],
                    dualstack_state_file=fx['dualstack_state_file'],
                    cascade_state_file=fx['cascade_state_file'],
                    stream_conf_path=fx['stream_conf'],
                    http_conf_path=fx['http_conf'],
                    lock_file=fx['lock_file'],
                    cascade_lock_file=fx['cascade_lock_file'],
                    restart=False,
                    run_cmd_fn=_ok_run,
                    which_fn=lambda _: None,
                )

            res = rev.add_exit(
                tunnel_id='single-xhttp',
                routing_mode='rules',
                preset='ai',
                enable_xhttp=True,
                enable_vision=True,
                state_file=fx['state_file'],
                etc_dir=fx['etc_dir'],
                db_path=fx['db_path'],
                config_path=fx['config_path'],
                xray_bin=None,
                web_state_file=fx['web_state_file'],
                web_lock_file=fx['web_lock_file'],
                panel_gate_file=fx['panel_gate_file'],
                dualstack_state_file=fx['dualstack_state_file'],
                cascade_state_file=fx['cascade_state_file'],
                stream_conf_path=fx['stream_conf'],
                http_conf_path=fx['http_conf'],
                lock_file=fx['lock_file'],
                cascade_lock_file=fx['cascade_lock_file'],
                restart=False,
                run_cmd_fn=_ok_run,
                which_fn=lambda _: None,
            )
            self.assertIn(rev.SINGLE_DOMAIN_WARNING_CODE, res['warnings'])
            self.assertFalse(res['enableVision'])
            self.assertFalse(res['visionMuxActive'])

    def test_reverse_publish_https_l4_firewall_and_bridge_export_finalrules(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            fx = _init_fixture_host(root, two_domain=True)

            p_https = rev.add_publish(
                tunnel_id='app1',
                publish_mode='https',
                target='127.0.0.1:8080',
                upstream_host='app.internal:8080',
                state_file=fx['state_file'],
                etc_dir=fx['etc_dir'],
                db_path=fx['db_path'],
                config_path=fx['config_path'],
                xray_bin=None,
                web_state_file=fx['web_state_file'],
                web_lock_file=fx['web_lock_file'],
                panel_gate_file=fx['panel_gate_file'],
                dualstack_state_file=fx['dualstack_state_file'],
                cascade_state_file=fx['cascade_state_file'],
                stream_conf_path=fx['stream_conf'],
                http_conf_path=fx['http_conf'],
                lock_file=fx['lock_file'],
                cascade_lock_file=fx['cascade_lock_file'],
                restart=False,
                run_cmd_fn=_ok_run,
                which_fn=lambda _: None,
            )
            self.assertEqual(p_https['publicEndpoint'], 'https://example.com/pub-app1/')
            snip = (fx['etc_dir'] / 'reverse-server.conf').read_text(encoding='utf-8')
            self.assertIn('location ^~ /pub-app1/ {', snip)
            self.assertIn('access_log off;', snip)
            self.assertIn('proxy_set_header Host app.internal:8080;', snip)
            self.assertIn('proxy_set_header X-Forwarded-Proto https;', snip)
            self.assertIn('proxy_set_header Upgrade $http_upgrade;', snip)
            self.assertIn('proxy_set_header Connection $preview_connection_upgrade;', snip)

            rev.add_publish(
                tunnel_id='game-udp',
                publish_mode='l4',
                target='192.168.1.50:27015',
                listen_port=30120,
                network='tcp,udp',
                state_file=fx['state_file'],
                etc_dir=fx['etc_dir'],
                db_path=fx['db_path'],
                config_path=fx['config_path'],
                xray_bin=None,
                web_state_file=fx['web_state_file'],
                web_lock_file=fx['web_lock_file'],
                panel_gate_file=fx['panel_gate_file'],
                dualstack_state_file=fx['dualstack_state_file'],
                cascade_state_file=fx['cascade_state_file'],
                stream_conf_path=fx['stream_conf'],
                http_conf_path=fx['http_conf'],
                lock_file=fx['lock_file'],
                cascade_lock_file=fx['cascade_lock_file'],
                restart=False,
                run_cmd_fn=_ok_run,
                which_fn=lambda _: None,
            )
            fw_ports = firewall_sync.collect_active_ports_from_host(
                db_path=fx['db_path'],
                web_state_path=fx['web_state_file'],
                cascade_state_path=fx['cascade_state_file'],
                reverse_state_path=fx['state_file'],
            )
            self.assertIn(30120, fw_ports['extra_tcp_ports'])
            self.assertIn(30120, fw_ports['extra_udp_ports'])

            kit_pub = rev.export_bridge_artifacts(
                tunnel_id='game-udp',
                out_dir=root / 'kit-pub',
                state_file=fx['state_file'],
                web_state_file=fx['web_state_file'],
                db_path=fx['db_path'],
                panel_gate_file=fx['panel_gate_file'],
                lock_file=fx['lock_file'],
            )
            pub_cfg = json.loads(Path(kit_pub['xrayBridgeConfig']).read_text(encoding='utf-8'))
            d_ob = next(o for o in pub_cfg['outbounds'] if o['tag'] == 'direct-publish-game-udp')
            self.assertEqual(d_ob['settings']['redirect'], '192.168.1.50:27015')
            self.assertEqual(
                d_ob['settings']['finalRules'],
                [{'action': 'allow', 'network': 'tcp,udp', 'port': '27015', 'ip': ['192.168.1.50/32']}],
            )

            # Exit allow-lan-cidr forbids loopback & metadata link-local, allows private RFC1918
            rev.add_exit(
                tunnel_id='office-lan',
                routing_mode='rules',
                domains=['domain:corp.example.com'],
                state_file=fx['state_file'],
                etc_dir=fx['etc_dir'],
                db_path=fx['db_path'],
                config_path=fx['config_path'],
                xray_bin=None,
                web_state_file=fx['web_state_file'],
                web_lock_file=fx['web_lock_file'],
                panel_gate_file=fx['panel_gate_file'],
                dualstack_state_file=fx['dualstack_state_file'],
                cascade_state_file=fx['cascade_state_file'],
                stream_conf_path=fx['stream_conf'],
                http_conf_path=fx['http_conf'],
                lock_file=fx['lock_file'],
                cascade_lock_file=fx['cascade_lock_file'],
                restart=False,
                run_cmd_fn=_ok_run,
                which_fn=lambda _: None,
            )
            for forbidden in ('127.0.0.1/32', '169.254.169.254/32', '::1/128', '0.0.0.0/0'):
                with self.subTest(forbidden=forbidden), self.assertRaises(rev.ReverseTunnelError):
                    rev.export_bridge_artifacts(
                        tunnel_id='office-lan',
                        out_dir=root / 'kit-bad',
                        allow_lan_cidrs=[forbidden],
                        state_file=fx['state_file'],
                        web_state_file=fx['web_state_file'],
                        db_path=fx['db_path'],
                        panel_gate_file=fx['panel_gate_file'],
                        lock_file=fx['lock_file'],
                    )
            kit_exit = rev.export_bridge_artifacts(
                tunnel_id='office-lan',
                out_dir=root / 'kit-office',
                allow_lan_cidrs=['192.168.50.0/24'],
                state_file=fx['state_file'],
                web_state_file=fx['web_state_file'],
                db_path=fx['db_path'],
                panel_gate_file=fx['panel_gate_file'],
                lock_file=fx['lock_file'],
            )
            exit_cfg = json.loads(Path(kit_exit['xrayBridgeConfig']).read_text(encoding='utf-8'))
            exit_ob = next(o for o in exit_cfg['outbounds'] if o['tag'] == 'direct-exit')
            self.assertEqual(exit_ob['settings']['finalRules'][0]['action'], 'block')
            self.assertIn('127.0.0.0/8', exit_ob['settings']['finalRules'][0]['ip'])
            self.assertEqual(exit_ob['settings']['finalRules'][1], {'action': 'allow', 'ip': ['192.168.50.0/24']})

            # CLI status & doctor never leak UUIDs/shortIds/privateKeys
            rc_doc = work_sun_cli.main([
                'reverse', 'doctor',
                '--state-file', str(fx['state_file']),
                '--etc-dir', str(fx['etc_dir']),
                '--db-path', str(fx['db_path']),
                '--config-path', str(fx['config_path']),
                '--web-state-file', str(fx['web_state_file']),
                '--panel-gate-file', str(fx['panel_gate_file']),
                '--stream-conf', str(fx['stream_conf']),
                '--json',
            ])
            self.assertEqual(rc_doc, 0)
            st_obj = rev.get_reverse_status(
                state_file=fx['state_file'],
                etc_dir=fx['etc_dir'],
                web_state_file=fx['web_state_file'],
                db_path=fx['db_path'],
                panel_gate_file=fx['panel_gate_file'],
                stream_conf_path=fx['stream_conf'],
            )
            st_dump = json.dumps(st_obj)
            raw_state = rev.load_reverse_state(fx['state_file'])
            for t in raw_state['tunnels']:
                self.assertNotIn(t['xhttpBridgeUuid'], st_dump)
                self.assertNotIn(t['visionShortId'], st_dump)
            self.assertNotIn(raw_state['visionMux']['privateKey'], st_dump)

    def test_additive_burst_observatory_warp_presets_sub_sort_and_rollback(self):
        sample_bundle = {
            'schemaVersion': 'cascade-bundle-v1',
            'exitNode': {'domain': 'exit1.example.com', 'ipv4': '198.51.100.20'},
            'xrayTrunks': [
                {
                    'id': 'xhttp-1',
                    'kind': 'vless-tls-xhttp',
                    'priority': 1,
                    'port': 443,
                    'uuid': '11111111-2222-4333-8444-555555555555',
                    'encryption': 'none',
                    'flow': '',
                    'serverName': 'exit1.example.com',
                    'fingerprint': 'chrome',
                    'alpn': ['h2'],
                    'xhttpSettings': {'path': '/assets/stream-012345abcdef/', 'mode': 'auto'},
                },
                {
                    'id': 'vision-1',
                    'kind': 'vless-reality-vision',
                    'priority': 2,
                    'port': 443,
                    'uuid': '22222222-3333-4444-8555-666666666666',
                    'encryption': 'none',
                    'flow': 'xtls-rprx-vision',
                    'serverName': 'exit1.example.com',
                    'publicKey': 'PUBKEY_PLACEHOLDER',
                    'shortId': '0123456789abcdef',
                    'fingerprint': 'chrome',
                },
            ],
            'trustTunnelSuite': [],
        }
        base_cfg = {
            'outbounds': [
                {'tag': 'direct', 'protocol': 'freedom', 'settings': {}},
                {'tag': 'warp-masque', 'protocol': 'socks', 'settings': {}},
                {'tag': 'blocked', 'protocol': 'blackhole', 'settings': {}},
            ],
            'routing': {'domainStrategy': 'AsIs', 'rules': []},
        }
        cas_exits = [{
            'exitId': 'de1',
            'slot': 0,
            'enabled': True,
            'mode': 'cascade',
            'routingPreset': 'full',
            'resolvedExitAddress': '198.51.100.20',
            'inboundTags': ['CASCADE-DE1-VLESS-XHTTP-TLS'],
            'bundle': sample_bundle,
        }]
        rev_tunnels = [{
            'id': 'home',
            'slot': 0,
            'kind': 'exit',
            'enabled': True,
            'routingMode': 'rules',
            'domains': ['domain:home.example.com'],
            'enableXhttp': True,
            'enableVision': True,
            'onDisconnect': 'block',
        }]

        combined = cascade_relay.apply_exits_to_xray_config(base_cfg, cas_exits)
        combined = rev.apply_reverse_to_xray_config(combined, rev_tunnels, sub_domain='sub.example.com')
        self.assertEqual(combined['burstObservatory']['subjectSelector'], ['exit-', 'rev-out-'])

        # Re-applying cascade must preserve 'rev-out-' in subjectSelector
        combined2 = cascade_relay.apply_exits_to_xray_config(combined, cas_exits)
        self.assertEqual(combined2['burstObservatory']['subjectSelector'], ['exit-', 'rev-out-'])

        # Applying warp_presets keeps portal-ingress-block ahead of presets and reverse rules ahead of cascade
        with_warp = warp_presets.apply_presets_to_config(combined2, 'ai')
        comments = [r.get('comment', '') for r in with_warp['routing']['rules']]
        idx_block = comments.index('3xui-work-sun:reverse:portal-ingress-block')
        idx_warp = comments.index('3xui-work-sun:warp-preset:ai')
        idx_rev = comments.index('3xui-work-sun:reverse:home:domains')
        idx_cas = comments.index('3xui-work-sun:cascade:de1:exit-catchall')
        self.assertLess(idx_block, idx_warp)
        self.assertLess(idx_warp, idx_rev)
        self.assertLess(idx_rev, idx_cas)

        # Stripping cascade preserves 'rev-out-'
        no_cas = cascade_relay.apply_exits_to_xray_config(with_warp, [])
        self.assertEqual(no_cas['burstObservatory']['subjectSelector'], ['rev-out-'])

        # SubSortIndex & cascade bundle exclusion
        self.assertIsNone(sub_sort_order.rank_for({'tag': 'REVERSE-PORTAL-VISION-MUX', 'subSortIndex': 0}))
        self.assertIsNone(sub_sort_order.rank_for({'tag': 'REVERSE-PUB-APP1-HTTPS', 'subSortIndex': 0}))
        self.assertEqual(sub_sort_order.rank_for({'tag': 'REVERSE-HOME-VLESS-XHTTP-TLS', 'subSortIndex': 0}), 58)
        self.assertEqual(sub_sort_order.rank_for({'tag': 'REVERSE-SLOT7-AMNEZIAWG-3.1', 'subSortIndex': 97}), 97)
        self.assertTrue(cascade_relay._is_cascade_managed_inbound_row({'tag': 'REVERSE-HOME-VLESS-XHTTP-TLS'}))

        # Snapshot backup captures reverse-tunnel.json
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            fx = _init_fixture_host(root, two_domain=True)
            rev.save_reverse_state({'visionMux': None, 'tunnels': rev_tunnels}, fx['state_file'])
            snap = panel_rollback.create_backup_snapshot(
                version='v1.16.0',
                backup_root=root / 'backups',
                opt_panel=root / 'opt' / '3xui-work-sun',
                opt_work_sun=root / 'opt' / '3xui-work-sun',
                data_dir=fx['data_dir'],
                state_dir=fx['data_dir'],
                arch='amd64',
            )
            self.assertIn('reverse-tunnel.json', snap['files'])


if __name__ == '__main__':
    unittest.main()
