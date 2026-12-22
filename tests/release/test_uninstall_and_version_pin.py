import io
import json
import os
import pathlib
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from contextlib import closing, redirect_stdout

ROOT = pathlib.Path(__file__).resolve().parents[2]
RELEASE_DIR = ROOT / 'release'
for _p in (str(ROOT), str(RELEASE_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import work_sun_cli
from web.manager import cli as web_cli


def _write_exec(path: pathlib.Path, content: str) -> None:
    path.write_text(content, encoding='utf-8', newline='\n')
    path.chmod(0o755)


class UninstallAndVersionPinTests(unittest.TestCase):
    def test_uninstall_script_covers_all_managed_artifacts_and_preserves_acme_by_default(self):
        text = (ROOT / 'uninstall.sh').read_text(encoding='utf-8')
        for expected in (
            '/usr/local/sbin/openvpn-errorfree',
            '/usr/local/sbin/trusttunnel-endpoint',
            '/etc/sysctl.d/99-3xui-work-sun-ipv6.conf',
            '/etc/nftables.d/3xui-work-sun.nft',
            'nft delete table inet xui_work_sun',
            'nft delete table inet xui_openvpn',
            'nft delete table ip xui_openvpn_nat',
            'nft delete table ip6 xui_openvpn_nat',
            'xui_awg',
            'xui-awg',
            'systemctl list-units --plain',
            'systemctl reset-failed',
            '3xui-work-sun-preview.conf',
            'UNINSTALL_WARN: nginx -t failed',
            '/etc/x-ui',
            '/var/log/x-ui',
            '/root/h2flow-client-bundle.json',
            '/root/starter-openvpn.ovpn',
            '/root/starter-trusttunnel.toml',
            '/root/cascade-trusttunnel',
            '/root/exit-cascade-bundle.json',
            '/root/de-cascade-bundle.json',
            '/var/backups/3xui-work-sun',
            '--purge-backups',
            '--purge-acme',
            '--dry-run',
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

    def test_top_level_cli_dispatchers_route_uninstall_section(self):
        # 1. bin/3xui-work-sun wrapper
        res = subprocess.run(
            [
                sys.executable,
                str(ROOT / 'bin' / '3xui-work-sun'),
                'uninstall',
                '--full',
                '--dry-run',
                '--json',
                '--script-path',
                str(ROOT / 'uninstall.sh'),
            ],
            capture_output=True,
            text=True,
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        payload = json.loads(res.stdout)
        self.assertEqual(payload['status'], 'DRY_RUN_OK')
        self.assertFalse(payload['purgeAcme'])

        help_res = subprocess.run(
            [sys.executable, str(ROOT / 'bin' / '3xui-work-sun'), '--help'],
            capture_output=True,
            text=True,
        )
        self.assertEqual(help_res.returncode, 0, help_res.stderr)
        self.assertIn('uninstall', help_res.stdout)
        self.assertNotIn('RU -> DE', help_res.stdout)

        # 2. web.manager.cli top-level dispatcher
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = web_cli.main([
                'uninstall',
                '--full',
                '--dry-run',
                '--json',
                '--script-path',
                str(ROOT / 'uninstall.sh'),
            ])
        self.assertEqual(rc, 0)
        payload_web = json.loads(buf.getvalue())
        self.assertEqual(payload_web['status'], 'DRY_RUN_OK')

    def test_quick_install_bash_dry_run_for_version_pin_uninstall_and_cascade(self):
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

        # --cascade-bundle preserves local OpenVPN & TrustTunnel in v1.11.1+
        res_c = subprocess.run(
            [
                bash,
                str(ROOT / 'quick-install.sh'),
                '--domain', 'entry.example.com',
                '--sub-domain', 'sub.example.com',
                '--cascade-bundle', '/root/exit-cascade-bundle.json',
                '--dry-run',
            ],
            capture_output=True,
            text=True,
        )
        self.assertEqual(res_c.returncode, 0, res_c.stderr)
        plan_c = json.loads(res_c.stdout)
        self.assertTrue(plan_c['withOpenVPNInbound'])
        self.assertEqual(plan_c['starterInboundCount'], 12)
        self.assertTrue(any('create-trusttunnel-suite' in a for a in plan_c['actions']))
        self.assertTrue(any('cascade set-exit' in a for a in plan_c['actions']))

    def test_uninstall_sh_mock_rootfs_multi_exit_cleanup_and_idempotency(self):
        sh_bin = shutil.which('sh')
        if not sh_bin or sys.platform == 'win32':
            self.skipTest('POSIX mock-rootfs uninstall.sh test runs on Linux/macOS')

        with tempfile.TemporaryDirectory(prefix='xui-uninstall-mock-') as td:
            base = pathlib.Path(td)
            rootfs = base / 'rootfs'
            mock_bin = base / 'mock-bin'
            log_file = base / 'calls.log'
            mock_bin.mkdir(parents=True)

            # Seed realistic v1.11.x Multi-Exit filesystem artifacts
            for rel in (
                'etc/systemd/system/multi-user.target.wants',
                'etc/systemd/system/timers.target.wants',
                'etc/nftables.d',
                'etc/sysctl.d',
                'etc/nginx/conf.d',
                'etc/nginx/modules-enabled',
                'etc/3xui-work-sun',
                'etc/x-ui/openvpn',
                'etc/x-ui/trusttunnel/instance-14',
                'var/lib/3xui-pro-fork',
                'var/lib/3xui-work-sun',
                'var/lib/3xui-preview-acme/live/example.com',
                'var/log/3xui-work-sun',
                'var/log/3xui-pro-fork',
                'var/log/x-ui',
                'var/backups/3xui-pro-fork',
                'var/backups/3xui-work-sun/snap1',
                'root/backups/3xui-work-sun/snap1',
                'root/cascade-trusttunnel',
                'usr/local/bin',
                'usr/local/sbin',
                'opt/3xui-work-sun',
                'opt/3xui-pro-fork',
                'var/www/3xui-work-sun',
                'var/www/3xui-pro-fork',
            ):
                (rootfs / rel).mkdir(parents=True, exist_ok=True)

            # Real SQLite WAL database + sidecars
            db_path = rootfs / 'var/lib/3xui-pro-fork/x-ui.db'
            with closing(sqlite3.connect(str(db_path))) as conn:
                conn.execute('PRAGMA journal_mode=WAL')
                conn.execute('CREATE TABLE settings (id INTEGER PRIMARY KEY, key TEXT, value TEXT)')
                conn.execute("INSERT INTO settings(key, value) VALUES ('test', 'ok')")
                conn.commit()
            (rootfs / 'var/lib/3xui-pro-fork/x-ui.db-wal').write_bytes(b'')
            (rootfs / 'var/lib/3xui-pro-fork/x-ui.db-shm').write_bytes(b'')

            # Managed files + unrelated nginx site (must survive)
            for frel, data in (
                ('etc/systemd/system/3xui-pro-fork.service', '[Unit]\n'),
                ('etc/systemd/system/x-ui-trusttunnel@.service', '[Unit]\n'),
                ('etc/systemd/system/x-ui-openvpn@.service', '[Unit]\n'),
                ('etc/nftables.d/3xui-work-sun.nft', 'table inet xui_work_sun {}\n'),
                ('etc/sysctl.d/99-3xui-work-sun-ipv6.conf', 'net.ipv4.ip_forward = 1\n'),
                ('etc/nginx/conf.d/3xui-pro-fork-preview.conf', '# managed\n'),
                ('etc/nginx/conf.d/3xui-work-sun-preview.conf', '# managed\n'),
                ('etc/nginx/conf.d/unrelated-site.conf', '# keep\n'),
                ('etc/nginx/modules-enabled/99-3xui-preview-stream.conf', '# stream\n'),
                ('etc/3xui-work-sun/cascade-exit.json', '{"schemaVersion":"cascade-state-v3"}\n'),
                ('etc/x-ui/node_token_key.json', '{"key":"placeholder"}\n'),
                ('etc/x-ui/trusttunnel/instance-14/vpn.toml', '# dummy\n'),
                ('var/log/x-ui/panel.log', 'log\n'),
                ('var/lib/3xui-preview-acme/live/example.com/fullchain.pem', 'CERT\n'),
                ('root/exit-cascade-bundle.json', '{}\n'),
                ('root/de-cascade-bundle.json', '{}\n'),
                ('root/starter-trusttunnel.toml', '# dummy\n'),
                ('root/cascade-trusttunnel/slot0.toml', '# dummy\n'),
                ('usr/local/bin/3xui-work-sun', '#!/bin/sh\n'),
                ('usr/local/sbin/openvpn-errorfree', 'bin\n'),
                ('usr/local/sbin/trusttunnel-endpoint', 'bin\n'),
            ):
                (rootfs / frel).write_text(data, encoding='utf-8', newline='\n')

            # Enabled template symlink for a failed/stopped Multi-Exit slot
            wants_tt = rootfs / 'etc/systemd/system/multi-user.target.wants/x-ui-trusttunnel@14.service'
            wants_tt.symlink_to(rootfs / 'etc/systemd/system/x-ui-trusttunnel@.service')
            wants_ovpn = rootfs / 'etc/systemd/system/multi-user.target.wants/x-ui-openvpn@11.service'
            wants_ovpn.symlink_to(rootfs / 'etc/systemd/system/x-ui-openvpn@.service')

            # Mock system binaries
            _write_exec(mock_bin / 'id', '#!/bin/sh\necho 0\n')
            _write_exec(
                mock_bin / 'systemctl',
                f"""#!/bin/sh
echo "systemctl $*" >> "{log_file}"
if [ "$1" = "list-units" ]; then
    has_plain=0
    for a in "$@"; do
        [ "$a" = "--plain" ] && has_plain=1
    done
    case "$*" in
        *x-ui-trusttunnel@*)
            if [ "$has_plain" -eq 1 ]; then
                echo "x-ui-trusttunnel@14.service loaded failed failed TrustTunnel"
            else
                echo "● x-ui-trusttunnel@14.service loaded failed failed TrustTunnel"
            fi
            ;;
        *x-ui-openvpn@*)
            echo "x-ui-openvpn@11.service loaded active running OpenVPN"
            ;;
    esac
    exit 0
fi
if [ "$1" = "is-active" ]; then
    exit 0
fi
exit 0
""",
            )
            _write_exec(
                mock_bin / 'nft',
                f"""#!/bin/sh
echo "nft $*" >> "{log_file}"
if [ "$1" = "list" ] && [ "$2" = "tables" ]; then
    echo "table inet xui_work_sun"
    echo "table inet xui_openvpn"
    echo "table ip xui_openvpn_nat"
    echo "table ip6 xui_openvpn_nat"
    echo "table inet xui_awg7"
    echo "table inet unrelated_fw"
fi
exit 0
""",
            )
            _write_exec(
                mock_bin / 'ip',
                f"""#!/bin/sh
echo "ip $*" >> "{log_file}"
if [ "$1" = "-o" ] && [ "$2" = "link" ]; then
    echo "1: lo: <LOOPBACK,UP> mtu 65536"
    echo "42: xui-awg7@NONE: <POINTOPOINT,NOARP,UP> mtu 1420"
fi
exit 0
""",
            )
            _write_exec(
                mock_bin / 'nginx',
                f"""#!/bin/sh
echo "nginx $*" >> "{log_file}"
if [ "${{MOCK_NGINX_TEST_FAIL:-0}}" = "1" ] && [ "$1" = "-t" ]; then
    exit 1
fi
exit 0
""",
            )

            env = dict(os.environ)
            env['PATH'] = f"{mock_bin}:{env.get('PATH', '')}"
            env['XUI_UNINSTALL_ROOT'] = str(rootfs)

            # 1. --dry-run makes zero mutations
            r_dry = subprocess.run(
                [sh_bin, str(ROOT / 'uninstall.sh'), '--confirm-uninstall', '--purge-data', '--confirm-purge-data', '--dry-run'],
                capture_output=True, text=True, env=env,
            )
            self.assertEqual(r_dry.returncode, 0, r_dry.stderr)
            self.assertIn('UNINSTALL_DRY_RUN:', r_dry.stdout)
            self.assertTrue((rootfs / 'etc/x-ui/node_token_key.json').is_file())
            self.assertTrue(db_path.is_file())

            # 2. Full uninstall preserves ACME & unrelated nginx site, writes final SQLite backup, cleans all nftables/systemd/files
            r_run = subprocess.run(
                [sh_bin, str(ROOT / 'uninstall.sh'), '--confirm-uninstall', '--purge-data', '--confirm-purge-data'],
                capture_output=True, text=True, env=env,
            )
            self.assertEqual(r_run.returncode, 0, r_run.stderr)
            self.assertIn('UNINSTALL_COMPLETE:', r_run.stdout)

            # Preserved artifacts
            self.assertTrue((rootfs / 'var/lib/3xui-preview-acme/live/example.com/fullchain.pem').is_file())
            self.assertTrue((rootfs / 'etc/nginx/conf.d/unrelated-site.conf').is_file())
            backups = list((rootfs / 'var/backups/3xui-work-sun').glob('uninstall-final-*'))
            self.assertEqual(len(backups), 1)
            with closing(sqlite3.connect(str(backups[0] / 'x-ui.db'))) as chk:
                self.assertEqual(chk.execute('PRAGMA integrity_check').fetchall(), [('ok',)])

            # Removed artifacts
            for gone in (
                'etc/x-ui',
                'etc/3xui-work-sun',
                'var/lib/3xui-pro-fork',
                'var/lib/3xui-work-sun',
                'var/log/x-ui',
                'root/exit-cascade-bundle.json',
                'root/de-cascade-bundle.json',
                'etc/nginx/conf.d/3xui-pro-fork-preview.conf',
                'etc/nginx/conf.d/3xui-work-sun-preview.conf',
                'etc/nginx/modules-enabled/99-3xui-preview-stream.conf',
                'etc/systemd/system/multi-user.target.wants/x-ui-trusttunnel@14.service',
                'etc/systemd/system/multi-user.target.wants/x-ui-openvpn@11.service',
            ):
                self.assertFalse((rootfs / gone).exists(), f'expected removed: {gone}')

            calls = log_file.read_text(encoding='utf-8')
            for expected_call in (
                'systemctl disable --now x-ui-trusttunnel@14.service',
                'systemctl disable --now x-ui-openvpn@11.service',
                'systemctl reset-failed',
                'nft delete table inet xui_work_sun',
                'nft delete table inet xui_openvpn',
                'nft delete table ip xui_openvpn_nat',
                'nft delete table ip6 xui_openvpn_nat',
                'nft delete table inet xui_awg7',
                'ip link delete dev xui-awg7',
                'systemctl reload nginx',
            ):
                self.assertIn(expected_call, calls)
            self.assertNotIn('nft delete table inet unrelated_fw', calls)

            # 3. Idempotent second run + nginx -t failure warning + --purge-acme --purge-backups
            env_warn = dict(env)
            env_warn['MOCK_NGINX_TEST_FAIL'] = '1'
            r_idem = subprocess.run(
                [
                    sh_bin, str(ROOT / 'uninstall.sh'),
                    '--confirm-uninstall', '--purge-data', '--confirm-purge-data',
                    '--purge-acme', '--purge-backups',
                ],
                capture_output=True, text=True, env=env_warn,
            )
            self.assertEqual(r_idem.returncode, 0, r_idem.stderr)
            self.assertIn('UNINSTALL_WARN: nginx -t failed', r_idem.stderr)
            self.assertFalse((rootfs / 'var/lib/3xui-preview-acme').exists())
            self.assertFalse((rootfs / 'var/backups/3xui-pro-fork').exists())
            self.assertFalse((rootfs / 'var/backups/3xui-work-sun').exists())
            self.assertFalse((rootfs / 'root/backups/3xui-work-sun').exists())

    def test_uninstall_iptables_awk_filter_is_mawk_compatible(self):
        awk_bin = shutil.which('mawk') or shutil.which('awk')
        if not awk_bin:
            self.skipTest('mawk/awk not available')
        text = (ROOT / 'uninstall.sh').read_text(encoding='utf-8')
        import re as _re
        match = _re.search(r'"\$ipt_bin" -t "\$tbl" -S 2>/dev/null \| awk \'([^\']+)\'', text)
        self.assertIsNotNone(match, 'iptables awk filter not found in uninstall.sh')
        awk_prog = match.group(1)
        self.assertNotIn('\n', awk_prog, 'iptables awk filter must stay single-line for mawk compatibility')

        sample_rules = '\n'.join([
            '-P INPUT ACCEPT',
            '-A INPUT -p udp --dport 41194 -m comment --comment "ovpn-10" -j ACCEPT',
            '-A INPUT -p tcp --dport 28443 -m comment --comment "tt-12" -j ACCEPT',
            '-A INPUT -p udp --dport 51820 -m comment --comment "3xui-work-sun" -j ACCEPT',
            '-A PREROUTING -p udp --dport 443 -j REDIRECT --to-ports 24443',
            '-A INPUT -p tcp --dport 22 -m comment --comment "ssh-keep" -j ACCEPT',
        ]) + '\n'
        res = subprocess.run(
            [awk_bin, awk_prog],
            input=sample_rules,
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual(res.stderr.strip(), '')
        out_lines = [l for l in res.stdout.splitlines() if l.strip()]
        self.assertEqual(len(out_lines), 4)
        self.assertTrue(all('ssh-keep' not in l for l in out_lines))


if __name__ == '__main__':
    unittest.main()
