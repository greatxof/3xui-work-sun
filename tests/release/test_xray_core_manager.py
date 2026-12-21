"""Unit tests for release/xray_core_manager.py."""
import hashlib
import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
import zipfile

REPO_ROOT = Path(__file__).resolve().parents[2]
RELEASE_DIR = REPO_ROOT / 'release'
if str(RELEASE_DIR) not in sys.path:
    sys.path.insert(0, str(RELEASE_DIR))

import xray_core_manager as mgr  # noqa: E402


def _make_fake_elf(e_machine: int = 0x3E, payload: bytes = b'xray-test-bin') -> bytes:
    header = bytearray(64)
    header[0:6] = b'\x7fELF\x02\x01'
    header[18:20] = e_machine.to_bytes(2, 'little')
    return bytes(header) + payload


def _make_xray_zip(elf_bytes: bytes, entry_name: str = 'xray') -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, 'w', compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(entry_name, elf_bytes)
    return buf.getvalue()


class _FakeResponse:
    def __init__(self, data: bytes):
        self._stream = io.BytesIO(data)

    def read(self, size: int = -1) -> bytes:
        return self._stream.read(size)

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False


class _FakeOpener:
    def __init__(self, mapping: dict[str, bytes]):
        self.mapping = mapping

    def open(self, req, timeout=30):
        url = req.full_url if hasattr(req, 'full_url') else str(req)
        if url not in self.mapping:
            raise OSError(f'unexpected URL {url}')
        return _FakeResponse(self.mapping[url])


class _CmdResult:
    def __init__(self, stdout='', stderr=''):
        self.stdout = stdout
        self.stderr = stderr


class XrayCoreManagerTests(unittest.TestCase):
    def test_registry_contains_upstream_and_jolymmiles_and_allows_extension(self):
        profiles = {p['profile_id']: p for p in mgr.list_core_profiles()}
        self.assertIn('upstream', profiles)
        self.assertIn('jolymmiles-h2flow', profiles)
        self.assertFalse(profiles['upstream']['features']['h2Flow'])
        self.assertTrue(profiles['jolymmiles-h2flow']['features']['h2Flow'])
        self.assertTrue(profiles['jolymmiles-h2flow']['features']['h2mux'])

        custom = mgr.CoreProfile(
            profile_id='custom-test-fork',
            repo='example/Xray-fork',
            display_name='Custom Fork',
            description='Test extensible registry',
            features={'h2Flow': True},
        )
        try:
            mgr.register_core_profile(custom)
            self.assertEqual(mgr.get_core_profile('custom-test-fork').repo, 'example/Xray-fork')
        finally:
            mgr.CORE_PROFILES.pop('custom-test-fork', None)

    def test_detect_arch_and_dgst_parser(self):
        self.assertEqual(mgr.detect_arch('x86_64'), ('amd64', 'Xray-linux-64.zip', 0x3E))
        self.assertEqual(mgr.detect_arch('aarch64'), ('arm64', 'Xray-linux-arm64-v8a.zip', 0xB7))
        with self.assertRaises(mgr.CoreManagerError):
            mgr.detect_arch('mips64')

        dgst = (
            'MD5=0123456789abcdef0123456789abcdef\n'
            'SHA2-256=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n'
            'SHA2-512=' + 'b' * 128 + '\n'
        )
        parsed = mgr.parse_dgst_checksums(dgst)
        self.assertEqual(parsed['sha256'], 'a' * 64)
        self.assertEqual(parsed['sha512'], 'b' * 128)

    def test_download_and_verify_release_rejects_bad_checksum_and_traversal(self):
        elf = _make_fake_elf(0x3E, b'jolymmiles')
        good_zip = _make_xray_zip(elf)
        sha256 = hashlib.sha256(good_zip).hexdigest()
        release_json = json.dumps({
            'tag_name': 'v26.11.10-1249',
            'assets': [
                {'name': 'Xray-linux-64.zip', 'browser_download_url': 'https://example.invalid/Xray-linux-64.zip'},
                {'name': 'Xray-linux-64.zip.dgst', 'browser_download_url': 'https://example.invalid/Xray-linux-64.zip.dgst'},
            ],
        }).encode('utf-8')

        bad_opener = _FakeOpener({
            'https://api.github.com/repos/Jolymmiles/Xray-core/releases/latest': release_json,
            'https://example.invalid/Xray-linux-64.zip': good_zip,
            'https://example.invalid/Xray-linux-64.zip.dgst': f'SHA256={"0"*64}\n'.encode('utf-8'),
        })
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaisesRegex(mgr.CoreManagerError, 'SHA256 mismatch'):
                mgr.download_and_verify_release(
                    mgr.get_core_profile('jolymmiles-h2flow'),
                    Path(tmp),
                    machine='x86_64',
                    opener=bad_opener,
                )

        evil_zip = _make_xray_zip(elf, entry_name='../xray')
        evil_sha = hashlib.sha256(evil_zip).hexdigest()
        evil_opener = _FakeOpener({
            'https://api.github.com/repos/Jolymmiles/Xray-core/releases/latest': release_json,
            'https://example.invalid/Xray-linux-64.zip': evil_zip,
            'https://example.invalid/Xray-linux-64.zip.dgst': f'SHA256={evil_sha}\n'.encode('utf-8'),
        })
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaisesRegex(mgr.CoreManagerError, 'unsafe zip entry'):
                mgr.download_and_verify_release(
                    mgr.get_core_profile('jolymmiles-h2flow'),
                    Path(tmp),
                    machine='x86_64',
                    opener=evil_opener,
                )

        good_opener = _FakeOpener({
            'https://api.github.com/repos/Jolymmiles/Xray-core/releases/latest': release_json,
            'https://example.invalid/Xray-linux-64.zip': good_zip,
            'https://example.invalid/Xray-linux-64.zip.dgst': f'SHA256={sha256}\n'.encode('utf-8'),
        })
        with tempfile.TemporaryDirectory() as tmp:
            res = mgr.download_and_verify_release(
                mgr.get_core_profile('jolymmiles-h2flow'),
                Path(tmp),
                machine='x86_64',
                opener=good_opener,
            )
            self.assertEqual(res['tag'], 'v26.11.10-1249')
            self.assertTrue(res['dgst_verified'])
            self.assertEqual(res['binary_sha256'], hashlib.sha256(elf).hexdigest())

    def test_switch_and_rollback_cycle_and_auto_rollback_on_restart_failure(self):
        old_elf = _make_fake_elf(0x3E, b'upstream-26.11.9')
        new_elf = _make_fake_elf(0x3E, b'jolymmiles-26.11.10')
        new_zip = _make_xray_zip(new_elf)
        new_sha = hashlib.sha256(new_zip).hexdigest()
        release_json = json.dumps({
            'tag_name': 'v26.11.10-1249',
            'assets': [
                {'name': 'Xray-linux-64.zip', 'browser_download_url': 'https://example.invalid/Xray-linux-64.zip'},
                {'name': 'Xray-linux-64.zip.dgst', 'browser_download_url': 'https://example.invalid/Xray-linux-64.zip.dgst'},
            ],
        }).encode('utf-8')
        opener = _FakeOpener({
            'https://api.github.com/repos/Jolymmiles/Xray-core/releases/latest': release_json,
            'https://example.invalid/Xray-linux-64.zip': new_zip,
            'https://example.invalid/Xray-linux-64.zip.dgst': f'SHA256={new_sha}\n'.encode('utf-8'),
        })

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bin_path = root / 'panel' / 'bin' / 'xray-linux-amd64'
            bin_path.parent.mkdir(parents=True)
            bin_path.write_bytes(old_elf)
            cfg_path = root / 'panel' / 'bin' / 'config.json'
            cfg_path.write_text(json.dumps({'inbounds': [], 'outbounds': [{'protocol': 'freedom'}]}), encoding='utf-8')
            state_file = root / 'state' / 'xray-core-state.json'
            backup_root = root / 'backups'

            def runner(args, timeout=30):
                exe = Path(args[0])
                if args[1] == 'version':
                    is_new = exe.exists() and exe.read_bytes() == new_elf
                    return _CmdResult('Xray 26.11.10-1249' if is_new else 'Xray 26.11.9')
                if args[1:3] == ['run', '-test']:
                    cfg_txt = Path(args[4]).read_text(encoding='utf-8')
                    is_new = exe.read_bytes() == new_elf
                    if 'h2Flow' in cfg_txt and not is_new:
                        raise subprocess.CalledProcessError(1, args, stderr='unknown field h2Flow')
                    if '"maxStreamReceiveWindow": 1000' in cfg_txt and is_new:
                        raise subprocess.CalledProcessError(1, args, stderr='"h2Flow": "maxStreamReceiveWindow" must be between 65535 and 1073741824')
                    return _CmdResult('Configuration OK.')
                if args[0] == 'systemctl':
                    return _CmdResult('')
                raise AssertionError(f'unexpected cmd {args}')

            res = mgr.switch_core(
                'jolymmiles-h2flow',
                bin_path=bin_path,
                config_path=cfg_path,
                service='3xui-pro-fork.service',
                state_file=state_file,
                backup_root=backup_root,
                machine='x86_64',
                token='',
                opener=opener,
                run_cmd_fn=runner,
            )
            self.assertEqual(res['status'], 'SWITCHED')
            self.assertEqual(res['activeProfile'], 'jolymmiles-h2flow')
            self.assertTrue(res['features']['h2Flow'])
            self.assertEqual(bin_path.read_bytes(), new_elf)

            # Fail-closed rollback if active config now uses h2Flow incompatible with upstream
            cfg_path.write_text(
                json.dumps({
                    'inbounds': [{'streamSettings': {'network': 'xhttp', 'xhttpSettings': {'h2Flow': {'enabled': True}}}}],
                    'outbounds': [{'protocol': 'freedom'}],
                }),
                encoding='utf-8',
            )
            with self.assertRaisesRegex(mgr.CoreManagerError, 'rejected active config'):
                mgr.rollback_core(
                    bin_path=bin_path,
                    config_path=cfg_path,
                    service='3xui-pro-fork.service',
                    state_file=state_file,
                    backup_root=backup_root,
                    run_cmd_fn=runner,
                )
            self.assertEqual(bin_path.read_bytes(), new_elf)

            # Restore compatible config and test clean rollback
            cfg_path.write_text(json.dumps({'inbounds': [], 'outbounds': [{'protocol': 'freedom'}]}), encoding='utf-8')
            rb = mgr.rollback_core(
                bin_path=bin_path,
                config_path=cfg_path,
                service='3xui-pro-fork.service',
                state_file=state_file,
                backup_root=backup_root,
                run_cmd_fn=runner,
            )
            self.assertEqual(rb['status'], 'ROLLED_BACK')
            self.assertEqual(rb['activeProfile'], 'upstream')
            self.assertEqual(bin_path.read_bytes(), old_elf)

            # Auto-rollback if systemd fails to restart after swap
            def failing_restart_runner(args, timeout=30):
                if args[:2] == ['systemctl', 'restart'] and bin_path.read_bytes() == new_elf:
                    raise subprocess.CalledProcessError(1, args, stderr='systemd unit failed to start')
                return runner(args, timeout=timeout)

            with self.assertRaises(mgr.CoreSwitchRollbackError):
                mgr.switch_core(
                    'jolymmiles-h2flow',
                    bin_path=bin_path,
                    config_path=cfg_path,
                    service='3xui-pro-fork.service',
                    state_file=state_file,
                    backup_root=backup_root,
                    machine='x86_64',
                    token='',
                    opener=opener,
                    run_cmd_fn=failing_restart_runner,
                )
            self.assertEqual(bin_path.read_bytes(), old_elf)

    def test_post_restart_health_retries_transient_panel_api_errors(self):
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            bpath = t / 'xray-linux-amd64'
            bpath.write_bytes(_make_fake_elf(0x3E, b'jolymmiles'))
            cpath = t / 'config.json'
            cpath.write_text(
                json.dumps({
                    'inbounds': [
                        {
                            'tag': 'XHTTP-REALITY-ENC-H2FLOW',
                            'streamSettings': {'xhttpSettings': {'h2Flow': {'enabled': True}}},
                        }
                    ]
                }),
                encoding='utf-8',
            )

            calls = {'n': 0}
            slept: list[float] = []

            def flaky_verify(**kwargs):
                calls['n'] += 1
                if calls['n'] == 1:
                    raise RuntimeError('panel API request failed; response withheld')
                if calls['n'] == 2:
                    raise ConnectionRefusedError('Connection refused')
                return {'status': 'OK', 'inboundId': 12}

            info = mgr._verify_post_restart_health(
                bpath,
                cpath,
                '3xui-work-sun.service',
                run_cmd_fn=lambda *a, **k: None,
                verify_h2flow_fn=flaky_verify,
                retry_timeout_sec=5.0,
                retry_interval_sec=0.1,
                sleep_fn=slept.append,
            )
            self.assertEqual(info['h2flowStatus'], 'OK')
            self.assertEqual(info['h2flowAttempts'], 3)
            self.assertEqual(len(slept), 2)

            # Non-transient error must fail immediately without retrying
            non_transient_calls = {'n': 0}

            def fatal_verify(**kwargs):
                non_transient_calls['n'] += 1
                raise ValueError('corrupt inbound schema')

            with self.assertRaisesRegex(mgr.CoreManagerError, 'corrupt inbound schema'):
                mgr._verify_post_restart_health(
                    bpath,
                    cpath,
                    '3xui-work-sun.service',
                    run_cmd_fn=lambda *a, **k: None,
                    verify_h2flow_fn=fatal_verify,
                    retry_timeout_sec=5.0,
                    retry_interval_sec=0.1,
                    sleep_fn=slept.append,
                )
            self.assertEqual(non_transient_calls['n'], 1)


if __name__ == '__main__':
    unittest.main()
