"""Unit tests for lightweight `--role reverse-bridge` and H05 Xray-core verifier (ADR-030)."""
from __future__ import annotations

import hashlib
import io
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest import mock
import zipfile

REPO_ROOT = Path(__file__).resolve().parents[2]
for _p in (str(REPO_ROOT), str(REPO_ROOT / 'release')):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import recovery_journal  # noqa: E402
import reverse_bridge_node as rbn  # noqa: E402


def _synthetic_elf64(arch: str) -> bytes:
    """Construct a minimal valid 64-byte ELF64 little-endian header for amd64 (62) or arm64 (183)."""
    e_machine = 62 if arch == 'amd64' else 183
    ident = b'\x7fELF\x02\x01\x01' + (b'\x00' * 9)
    rest = struct.pack('<HHIQQQIHHHHHH', 2, e_machine, 1, 0, 64, 0, 0, 64, 56, 0, 64, 0, 0)
    return ident + rest + b'synthetic-xray-v26.11.9-' + arch.encode('ascii')


def _build_synthetic_xray_zip(elf_bytes: bytes, *, symlink_member: bool = False) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, 'w', compression=zipfile.ZIP_DEFLATED) as zf:
        zinfo = zipfile.ZipInfo('xray')
        if symlink_member:
            zinfo.external_attr = (0o120777 & 0xFFFF) << 16
        else:
            zinfo.external_attr = (0o100755 & 0xFFFF) << 16
        zf.writestr(zinfo, elf_bytes)
        zf.writestr('geoip.dat', b'geoip-stub')
        zf.writestr('geosite.dat', b'geosite-stub')
    return buf.getvalue()


def _sample_publish_bundle(*, network: str = 'tcp,udp') -> dict:
    return {
        'schemaVersion': rbn.BRIDGE_BUNDLE_SCHEMA,
        'tunnelId': 'game-srv',
        'kind': 'publish',
        'portal': {'domain': 'example.com', 'subDomain': 'sub.example.com'},
        'xrayConfig': {
            'log': {'loglevel': 'warning', 'access': 'none'},
            'inbounds': [],
            'outbounds': [
                {
                    'tag': 'bridge-game-srv-xhttp',
                    'protocol': 'vless',
                    'settings': {
                        'address': 'example.com',
                        'port': 443,
                        'id': '11111111-2222-4333-8444-555555555555',
                        'encryption': 'none',
                        'reverse': {'tag': 'rev-pub-in-game-srv'},
                    },
                    'streamSettings': {
                        'network': 'xhttp',
                        'security': 'tls',
                        'tlsSettings': {'serverName': 'example.com', 'alpn': ['h2']},
                        'xhttpSettings': {'path': '/assets/rx-game-srv-012345abcdef/', 'mode': 'stream-up'},
                    },
                },
                {
                    'tag': 'direct-publish-game-srv',
                    'protocol': 'freedom',
                    'settings': {
                        'redirect': '192.168.1.50:27015',
                        'finalRules': [
                            {
                                'action': 'allow',
                                'network': network,
                                'port': '27015',
                                'ip': ['192.168.1.50/32'],
                            }
                        ],
                    },
                },
            ],
            'routing': {'domainStrategy': 'AsIs', 'rules': []},
        },
    }


class ReverseBridgeRoleTests(unittest.TestCase):
    def test_validate_bridge_bundle_enforces_zero_trust_final_rules(self):
        for net in ('tcp', 'udp', 'tcp,udp'):
            rbn.validate_bridge_bundle(_sample_publish_bundle(network=net))

        # Reject insecure plaintext VLESS bridge outbound
        bad_plain = _sample_publish_bundle()
        bad_plain['xrayConfig']['outbounds'][0]['streamSettings']['security'] = 'none'
        with self.assertRaisesRegex(rbn.ReverseBridgeError, 'tls or reality'):
            rbn.validate_bridge_bundle(bad_plain)

        # Reject publish freedom outbound with port/IP mismatch in finalRules
        bad_port = _sample_publish_bundle()
        bad_port['xrayConfig']['outbounds'][1]['settings']['finalRules'][0]['port'] = '1-65535'
        with self.assertRaisesRegex(rbn.ReverseBridgeError, 'must match redirect port'):
            rbn.validate_bridge_bundle(bad_port)

        # Reject exit freedom outbound without loopback + metadata link-local block first
        bad_exit = _sample_publish_bundle()
        bad_exit['kind'] = 'exit'
        bad_exit['xrayConfig']['outbounds'][1] = {
            'tag': 'direct-exit',
            'protocol': 'freedom',
            'settings': {'finalRules': [{'action': 'allow'}]},
        }
        with self.assertRaisesRegex(rbn.ReverseBridgeError, 'loopback and link-local'):
            rbn.validate_bridge_bundle(bad_exit)

    def test_stage_verified_xray_binary_amd64_arm64_and_tamper_rejection(self):
        for arch in ('amd64', 'arm64'):
            with self.subTest(arch=arch), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                elf = _synthetic_elf64(arch)
                zbytes = _build_synthetic_xray_zip(elf)
                zsha = hashlib.sha256(zbytes).hexdigest()
                bsha = hashlib.sha256(elf).hexdigest()
                archive_file = root / f'Xray-linux-{arch}.zip'
                archive_file.write_bytes(zbytes)

                with mock.patch.dict(rbn.PINNED_XRAY_ARCHIVE_SHA256, {arch: zsha}), \
                     mock.patch.dict(rbn.PINNED_XRAY_BINARY_SHA256, {arch: bsha}):
                    staged = rbn.stage_verified_xray_binary(
                        root / 'bin',
                        arch=arch,
                        xray_archive=archive_file,
                        existing_xray_bin=root / 'nonexistent',
                    )
                    self.assertEqual(staged['arch'], arch)
                    self.assertEqual(staged['binarySha256'], bsha)
                    self.assertTrue((root / 'bin' / 'xray').is_file())
                    self.assertTrue((root / 'bin' / 'geoip.dat').is_file())

                    # Tampered archive SHA-256 must fail closed
                    tampered = root / 'tampered.zip'
                    tampered.write_bytes(zbytes + b'x')
                    with self.assertRaisesRegex(rbn.ReverseBridgeError, 'archive SHA-256 mismatch'):
                        rbn.stage_verified_xray_binary(
                            root / 'bin2',
                            arch=arch,
                            xray_archive=tampered,
                            existing_xray_bin=root / 'nonexistent',
                        )

                    # Symlink member inside archive must fail closed
                    sym_zip_bytes = _build_synthetic_xray_zip(elf, symlink_member=True)
                    sym_zip = root / 'sym.zip'
                    sym_zip.write_bytes(sym_zip_bytes)
                    with mock.patch.dict(rbn.PINNED_XRAY_ARCHIVE_SHA256, {arch: hashlib.sha256(sym_zip_bytes).hexdigest()}):
                        with self.assertRaisesRegex(rbn.ReverseBridgeError, 'symlink member'):
                            rbn.stage_verified_xray_binary(
                                root / 'bin3',
                                arch=arch,
                                xray_archive=sym_zip,
                                existing_xray_bin=root / 'nonexistent',
                            )

    def test_install_reverse_bridge_dry_run_apply_and_rollback_on_test_failure(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bundle = _sample_publish_bundle()
            bundle_path = root / 'bridge-bundle.json'
            bundle_path.write_text(json.dumps(bundle), encoding='utf-8')

            dry = rbn.install_reverse_bridge(
                bundle_arg=bundle_path,
                arch='amd64',
                config_path=root / 'etc' / 'reverse-bridge.json',
                state_file=root / 'var' / 'reverse-bridge-state.json',
                unit_dst=root / 'systemd' / '3xui-work-sun-reverse-bridge.service',
                dry_run=True,
            )
            self.assertEqual(dry['status'], 'DRY_RUN_OK')
            self.assertFalse((root / 'etc' / 'reverse-bridge.json').exists())

            elf = _synthetic_elf64('amd64')
            zbytes = _build_synthetic_xray_zip(elf)
            zsha = hashlib.sha256(zbytes).hexdigest()
            bsha = hashlib.sha256(elf).hexdigest()
            archive_file = root / 'xray.zip'
            archive_file.write_bytes(zbytes)

            cmds: list[list[str]] = []

            def fake_run(argv, **_kw):
                cmds.append(list(argv))
                return subprocess.CompletedProcess(list(argv), 0, stdout='ok', stderr='')

            with mock.patch.dict(rbn.PINNED_XRAY_ARCHIVE_SHA256, {'amd64': zsha}), \
                 mock.patch.dict(rbn.PINNED_XRAY_BINARY_SHA256, {'amd64': bsha}):
                installed = rbn.install_reverse_bridge(
                    bundle_arg=bundle_path,
                    arch='amd64',
                    xray_archive=archive_file,
                    existing_xray_bin=root / 'absent',
                    dest_bin_dir=root / 'opt' / 'bin',
                    config_path=root / 'etc' / 'reverse-bridge.json',
                    state_file=root / 'var' / 'reverse-bridge-state.json',
                    unit_dst=root / 'systemd' / '3xui-work-sun-reverse-bridge.service',
                    run_fn=fake_run,
                    which_fn=lambda name: '/bin/systemctl' if name == 'systemctl' else None,
                )
                self.assertEqual(installed['status'], 'INSTALLED')
                state = recovery_journal.read_verified_json(
                    root / 'var' / 'reverse-bridge-state.json',
                    require_private=True,
                    require_integrity=True,
                )
                self.assertEqual(state['tunnelId'], 'game-srv')
                self.assertEqual(state['xrayBinarySha256'], bsha)
                self.assertTrue(any('daemon-reload' in c for c in cmds))

                # Simulated `xray run -test` failure restores previous config atomically
                prev_cfg_bytes = (root / 'etc' / 'reverse-bridge.json').read_bytes()
                bundle2 = _sample_publish_bundle(network='udp')
                bundle2['tunnelId'] = 'broken-update'
                b2_path = root / 'bundle2.json'
                b2_path.write_text(json.dumps(bundle2), encoding='utf-8')

                def fail_xray_test(argv, **_kw):
                    if 'run' in argv and '-test' in argv:
                        return subprocess.CompletedProcess(list(argv), 1, stdout='', stderr='bad config')
                    return subprocess.CompletedProcess(list(argv), 0, stdout='', stderr='')

                with self.assertRaisesRegex(rbn.ReverseBridgeError, 'xray run -test failed'):
                    rbn.install_reverse_bridge(
                        bundle_arg=b2_path,
                        arch='amd64',
                        xray_archive=archive_file,
                        existing_xray_bin=root / 'absent',
                        dest_bin_dir=root / 'opt' / 'bin',
                        config_path=root / 'etc' / 'reverse-bridge.json',
                        state_file=root / 'var' / 'reverse-bridge-state.json',
                        unit_dst=root / 'systemd' / '3xui-work-sun-reverse-bridge.service',
                        run_fn=fail_xray_test,
                        which_fn=lambda _: None,
                    )
                self.assertEqual((root / 'etc' / 'reverse-bridge.json').read_bytes(), prev_cfg_bytes)


if __name__ == '__main__':
    unittest.main()
