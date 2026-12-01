"""Comprehensive unit tests for `3xui-work-sun core update` fail-closed safety and rollback."""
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
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))
if str(RELEASE_DIR) not in sys.path:
    sys.path.insert(0, str(RELEASE_DIR))

import work_sun_cli  # noqa: E402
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


class XrayCoreUpdateTests(unittest.TestCase):
    def _seed_live(self, root: Path, current_elf: bytes, *, tag: str = 'v26.11.10-1249', arch: str = 'amd64'):
        bin_name = 'xray-linux-amd64' if arch == 'amd64' else 'xray-linux-arm64'
        bin_path = root / 'panel' / 'bin' / bin_name
        bin_path.parent.mkdir(parents=True, exist_ok=True)
        bin_path.write_bytes(current_elf)

        cfg_path = root / 'panel' / 'bin' / 'config.json'
        cfg_path.write_text(
            json.dumps({
                'log': {'loglevel': 'warning'},
                'inbounds': [{'tag': 'in-1', 'port': 10443, 'protocol': 'vless'}],
                'outbounds': [{'protocol': 'freedom', 'tag': 'direct'}],
            }),
            encoding='utf-8',
        )

        state_file = root / 'state' / 'xray-core-state.json'
        state_file.parent.mkdir(parents=True, exist_ok=True)
        state_file.write_text(
            json.dumps({
                'schemaVersion': 1,
                'activeProfile': 'jolymmiles-h2flow',
                'repo': 'Jolymmiles/Xray-core',
                'tag': tag,
                'sha256': hashlib.sha256(current_elf).hexdigest(),
            }),
            encoding='utf-8',
        )
        return bin_path, cfg_path, state_file, root / 'backups'

    def test_update_core_full_success_cycle_and_dry_run(self):
        old_elf = _make_fake_elf(0x3E, b'xray-26.11.10-1249')
        new_elf = _make_fake_elf(0x3E, b'xray-26.11.10-1255')
        new_zip = _make_xray_zip(new_elf)
        new_sha = hashlib.sha256(new_zip).hexdigest()

        release_json = json.dumps({
            'tag_name': 'v26.11.10-1255',
            'assets': [
                {
                    'name': 'Xray-linux-64.zip',
                    'browser_download_url': 'https://example.invalid/Xray-linux-64.zip',
                    'digest': f'sha256:{new_sha}',
                },
                {
                    'name': 'Xray-linux-64.zip.dgst',
                    'browser_download_url': 'https://example.invalid/Xray-linux-64.zip.dgst',
                },
            ],
        }).encode('utf-8')

        opener = _FakeOpener({
            'https://api.github.com/repos/Jolymmiles/Xray-core/releases/latest': release_json,
            'https://api.github.com/repos/Jolymmiles/Xray-core/releases/tags/v26.11.10-1255': release_json,
            'https://example.invalid/Xray-linux-64.zip': new_zip,
            'https://example.invalid/Xray-linux-64.zip.dgst': f'SHA2-256={new_sha}\n'.encode('utf-8'),
        })

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            bin_path, cfg_path, state_file, bkp_root = self._seed_live(root, old_elf)

            def runner(args, timeout=30):
                exe = Path(args[0])
                if args[1] == 'version':
                    is_new = exe.exists() and exe.read_bytes() == new_elf
                    return _CmdResult('Xray 26.11.10-1255' if is_new else 'Xray 26.11.10-1249')
                if args[1:3] == ['run', '-test']:
                    cfg_txt = Path(args[4]).read_text(encoding='utf-8')
                    if '"maxStreamReceiveWindow": 1000' in cfg_txt:
                        raise subprocess.CalledProcessError(1, args, stderr='bad window')
                    return _CmdResult('Configuration OK.')
                if args[0] == 'systemctl':
                    return _CmdResult('')
                raise AssertionError(f'unexpected cmd {args}')

            dry = mgr.update_core(
                bin_path=bin_path,
                config_path=cfg_path,
                service='3xui-pro-fork.service',
                state_file=state_file,
                backup_root=bkp_root,
                machine='x86_64',
                token='',
                opener=opener,
                dry_run=True,
                run_cmd_fn=runner,
            )
            self.assertEqual(dry['status'], 'DRY_RUN_OK')
            self.assertEqual(dry['targetTag'], 'v26.11.10-1255')
            self.assertTrue(dry['liveConfigTested'])
            self.assertEqual(bin_path.read_bytes(), old_elf)

            health_called = []
            res = mgr.update_core(
                bin_path=bin_path,
                config_path=cfg_path,
                service='3xui-pro-fork.service',
                state_file=state_file,
                backup_root=bkp_root,
                machine='x86_64',
                token='',
                opener=opener,
                run_cmd_fn=runner,
                post_restart_check_fn=lambda b, c, s: health_called.append((b, c, s)) or {'verified': True},
            )
            self.assertEqual(res['status'], 'SWITCHED')
            self.assertEqual(res['tag'], 'v26.11.10-1255')
            self.assertEqual(bin_path.read_bytes(), new_elf)
            self.assertEqual(len(health_called), 1)
            self.assertTrue(res['postHealth']['verified'])

    def test_rejects_tampered_and_missing_checksum_and_failed_run_test(self):
        old_elf = _make_fake_elf(0x3E, b'xray-old')
        new_elf = _make_fake_elf(0x3E, b'xray-new')
        new_zip = _make_xray_zip(new_elf)
        good_sha = hashlib.sha256(new_zip).hexdigest()

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            bin_path, cfg_path, state_file, bkp_root = self._seed_live(root, old_elf)

            def runner(args, timeout=30):
                if args[1] == 'version':
                    return _CmdResult('Xray 26.11.10-1249')
                if args[1:3] == ['run', '-test']:
                    return _CmdResult('Configuration OK.')
                return _CmdResult('')

            # 1. Missing checksum -> fail-closed
            no_sum_json = json.dumps({
                'tag_name': 'v26.11.10-1255',
                'assets': [
                    {'name': 'Xray-linux-64.zip', 'browser_download_url': 'https://example.invalid/Xray-linux-64.zip'},
                ],
            }).encode('utf-8')
            opener_no_sum = _FakeOpener({
                'https://api.github.com/repos/Jolymmiles/Xray-core/releases/latest': no_sum_json,
                'https://api.github.com/repos/Jolymmiles/Xray-core/releases/tags/v26.11.10-1255': no_sum_json,
                'https://example.invalid/Xray-linux-64.zip': new_zip,
            })
            with self.assertRaisesRegex(mgr.CoreManagerError, 'missing SHA256'):
                mgr.update_core(
                    bin_path=bin_path, config_path=cfg_path, service='3xui-pro-fork.service',
                    state_file=state_file, backup_root=bkp_root, machine='x86_64', token='',
                    opener=opener_no_sum, run_cmd_fn=runner,
                )
            self.assertEqual(bin_path.read_bytes(), old_elf)

            # 2. Tampered digest -> fail-closed
            bad_sum_json = json.dumps({
                'tag_name': 'v26.11.10-1255',
                'assets': [
                    {'name': 'Xray-linux-64.zip', 'browser_download_url': 'https://example.invalid/Xray-linux-64.zip', 'digest': 'sha256:' + 'f' * 64},
                ],
            }).encode('utf-8')
            opener_bad_sum = _FakeOpener({
                'https://api.github.com/repos/Jolymmiles/Xray-core/releases/latest': bad_sum_json,
                'https://api.github.com/repos/Jolymmiles/Xray-core/releases/tags/v26.11.10-1255': bad_sum_json,
                'https://example.invalid/Xray-linux-64.zip': new_zip,
            })
            with self.assertRaisesRegex(mgr.CoreManagerError, 'SHA256 mismatch'):
                mgr.update_core(
                    bin_path=bin_path, config_path=cfg_path, service='3xui-pro-fork.service',
                    state_file=state_file, backup_root=bkp_root, machine='x86_64', token='',
                    opener=opener_bad_sum, run_cmd_fn=runner,
                )
            self.assertEqual(bin_path.read_bytes(), old_elf)

            # 3. Staged xray run -test failure -> abort without touching live binary
            good_json = json.dumps({
                'tag_name': 'v26.11.10-1255',
                'assets': [
                    {'name': 'Xray-linux-64.zip', 'browser_download_url': 'https://example.invalid/Xray-linux-64.zip', 'digest': f'sha256:{good_sha}'},
                ],
            }).encode('utf-8')
            opener_good = _FakeOpener({
                'https://api.github.com/repos/Jolymmiles/Xray-core/releases/latest': good_json,
                'https://api.github.com/repos/Jolymmiles/Xray-core/releases/tags/v26.11.10-1255': good_json,
                'https://example.invalid/Xray-linux-64.zip': new_zip,
            })

            def failing_live_test_runner(args, timeout=30):
                if args[1] == 'version':
                    return _CmdResult('Xray 26.11.10-1255')
                if args[1:3] == ['run', '-test'] and args[4] == str(cfg_path):
                    raise subprocess.CalledProcessError(1, args, stderr='live config rejected')
                if args[1:3] == ['run', '-test']:
                    cfg_txt = Path(args[4]).read_text(encoding='utf-8')
                    if '"maxStreamReceiveWindow": 1000' in cfg_txt:
                        raise subprocess.CalledProcessError(1, args, stderr='bad window')
                    return _CmdResult('Configuration OK.')
                return _CmdResult('')

            with self.assertRaisesRegex(mgr.CoreManagerError, 'rejected active config'):
                mgr.update_core(
                    bin_path=bin_path, config_path=cfg_path, service='3xui-pro-fork.service',
                    state_file=state_file, backup_root=bkp_root, machine='x86_64', token='',
                    opener=opener_good, run_cmd_fn=failing_live_test_runner,
                )
            self.assertEqual(bin_path.read_bytes(), old_elf)

    def test_auto_rollback_on_healthcheck_failure_and_arm64_selection(self):
        old_elf = _make_fake_elf(0xB7, b'xray-arm64-old')
        new_elf = _make_fake_elf(0xB7, b'xray-arm64-new')
        new_zip = _make_xray_zip(new_elf)
        new_sha = hashlib.sha256(new_zip).hexdigest()

        release_json = json.dumps({
            'tag_name': 'v26.11.10-1255',
            'assets': [
                {
                    'name': 'Xray-linux-arm64-v8a.zip',
                    'browser_download_url': 'https://example.invalid/Xray-linux-arm64-v8a.zip',
                },
                {
                    'name': 'Xray-linux-arm64-v8a.zip.dgst',
                    'browser_download_url': 'https://example.invalid/Xray-linux-arm64-v8a.zip.dgst',
                },
            ],
        }).encode('utf-8')
        opener = _FakeOpener({
            'https://api.github.com/repos/Jolymmiles/Xray-core/releases/latest': release_json,
            'https://api.github.com/repos/Jolymmiles/Xray-core/releases/tags/v26.11.10-1255': release_json,
            'https://example.invalid/Xray-linux-arm64-v8a.zip': new_zip,
            'https://example.invalid/Xray-linux-arm64-v8a.zip.dgst': f'SHA256={new_sha}\n'.encode('utf-8'),
        })

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            bin_path, cfg_path, state_file, bkp_root = self._seed_live(root, old_elf, arch='arm64')

            def runner(args, timeout=30):
                exe = Path(args[0])
                if args[1] == 'version':
                    is_new = exe.exists() and exe.read_bytes() == new_elf
                    return _CmdResult('Xray 26.11.10-1255' if is_new else 'Xray 26.11.10-1249')
                if args[1:3] == ['run', '-test']:
                    cfg_txt = Path(args[4]).read_text(encoding='utf-8')
                    if '"maxStreamReceiveWindow": 1000' in cfg_txt:
                        raise subprocess.CalledProcessError(1, args, stderr='bad window')
                    return _CmdResult('Configuration OK.')
                return _CmdResult('')

            def failing_health(_b, _c, _s):
                raise mgr.CoreManagerError('inbound verify-h2flow failed after restart')

            with self.assertRaises(mgr.CoreSwitchRollbackError):
                mgr.update_core(
                    bin_path=bin_path, config_path=cfg_path, service='3xui-pro-fork.service',
                    state_file=state_file, backup_root=bkp_root, machine='aarch64', token='',
                    opener=opener, run_cmd_fn=runner, post_restart_check_fn=failing_health,
                )
            self.assertEqual(bin_path.read_bytes(), old_elf)

            parser = work_sun_cli.build_parser()
            args = parser.parse_args(['core', 'update', '--version', 'v26.11.10-1255', '--dry-run', '--force', '--json'])
            self.assertEqual((args.section, args.action, args.tag, args.dry_run, args.force, args.json), ('core', 'update', 'v26.11.10-1255', True, True, True))


if __name__ == '__main__':
    unittest.main()
