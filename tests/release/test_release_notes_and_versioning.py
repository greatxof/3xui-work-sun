"""Unit tests for release notes generation, --version selection, and Xray fork updates."""
import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[2]
RELEASE_DIR = REPO_ROOT / 'release'
SCRIPTS_DIR = REPO_ROOT / 'scripts'
for p in (RELEASE_DIR, SCRIPTS_DIR):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

import generate_release_manifest as gen_manifest
import generate_release_notes as rel_notes
import release_contract as contract
import safe_updater as su
import universal_installer as ui
import work_sun_cli
import xray_core_manager as xcm


def _fake_elf64_amd64(tag: bytes) -> bytes:
    header = bytearray(64)
    header[0:6] = b'\x7fELF\x02\x01'
    header[6] = 1
    header[16:18] = b'\x02\x00'
    header[18:20] = b'\x3e\x00'
    return bytes(header) + tag


def _generate_signing_pair(tmp_dir: Path) -> tuple[Path, Path]:
    priv = tmp_dir / 'priv.pem'
    pub = tmp_dir / 'pub.pem'
    ssl_exe = contract.find_openssl_binary()
    if ssl_exe:
        subprocess.run([ssl_exe, 'genpkey', '-algorithm', 'Ed25519', '-out', str(priv)], check=True, capture_output=True)
        subprocess.run([ssl_exe, 'pkey', '-in', str(priv), '-pubout', '-out', str(pub)], check=True, capture_output=True)
        return priv, pub

    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    key = Ed25519PrivateKey.generate()
    priv.write_bytes(
        key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    )
    pub.write_bytes(
        key.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    )
    return priv, pub


def _sign_bytes(payload: bytes, priv_path: Path) -> bytes:
    ssl_exe = contract.find_openssl_binary()
    if ssl_exe:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / 'payload.json'
            sig = Path(td) / 'payload.sig'
            p.write_bytes(payload)
            subprocess.run(
                [ssl_exe, 'pkeyutl', '-sign', '-inkey', str(priv_path), '-rawin', '-in', str(p), '-out', str(sig)],
                check=True,
                capture_output=True,
            )
            return sig.read_bytes()

    from cryptography.hazmat.primitives import serialization

    key = serialization.load_pem_private_key(priv_path.read_bytes(), password=None)
    return key.sign(payload)


class _MockResponse(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        self.close()
        return False


class _MappingOpener:
    def __init__(self, url_map: dict[str, bytes]):
        self._url_map = url_map

    def open(self, req, timeout=30):
        url = req.full_url if hasattr(req, 'full_url') else str(req)
        if url not in self._url_map:
            raise FileNotFoundError(f'unexpected URL in mock opener: {url}')
        return _MockResponse(self._url_map[url])


class ReleaseNotesTests(unittest.TestCase):
    def test_render_release_notes_sections_and_version_examples(self):
        body = rel_notes.render_release_notes(
            'v1.3.0',
            previous_tag='v1.2.0',
            commits=['- feat: dynamic version (abc1234)'],
            repo='greatxof/3xui-work-sun',
        )
        for required in (
            '# 🚀 Релиз v1.3.0 (`greatxof/3xui-work-sun`)',
            '## 📋 Изменения (CHANGELOG)',
            '- feat: dynamic version (abc1234)',
            'https://github.com/greatxof/3xui-work-sun/compare/v1.2.0...v1.3.0',
            '## ⚡ Установка с нуля',
            '## 🔄 Обновление существующего сервера',
            '## 📌 Установка конкретной версии',
            '--version v1.3.0',
            'XUI_VERSION=v1.3.0',
        ):
            self.assertIn(required, body)

    def test_cli_generates_output_file(self):
        with self.assertRaises(ValueError):
            rel_notes.sanitize_git_ref('--exec=bad')
        with self.assertRaises(ValueError):
            rel_notes.sanitize_git_ref('v1.2.0..v1.3.0')
        with tempfile.TemporaryDirectory() as td:
            out_path = Path(td) / 'notes.md'
            rc = rel_notes.main(['--tag', 'v1.2.0', '--out', str(out_path)])
            self.assertEqual(rc, 0)
            content = out_path.read_text(encoding='utf-8')
            self.assertIn('# 🚀 Релиз v1.2.0', content)
            self.assertIn('## 📌 Установка конкретной версии', content)


class VersionSelectionTests(unittest.TestCase):
    def _build_signed_manifest_assets(self, tmp: Path, tag_label: bytes):
        priv, pub = _generate_signing_pair(tmp)
        panel_bytes = _fake_elf64_amd64(tag_label)
        ovpn_bytes = _fake_elf64_amd64(b'ovpn-' + tag_label)

        panel_path = tmp / f'x-ui-{tag_label.decode()}'
        ovpn_path = tmp / f'ovpn-{tag_label.decode()}'
        panel_path.write_bytes(panel_bytes)
        ovpn_path.write_bytes(ovpn_bytes)

        manifest = gen_manifest.build_manifest(
            repo_root=REPO_ROOT,
            panel_binary=panel_path,
            openvpn_binary=ovpn_path,
            openvpn_version='2.6.14-errorfree',
            release_status='RELEASED',
        )
        raw_manifest = (json.dumps(manifest, indent=2, sort_keys=True) + '\n').encode('utf-8')
        sig_bytes = _sign_bytes(raw_manifest, priv)
        return pub, raw_manifest, sig_bytes, panel_bytes, ovpn_bytes

    def test_universal_installer_version_resolution_and_signature_verification(self):
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            pub, raw_manifest, sig_bytes, _, _ = self._build_signed_manifest_assets(tmp, b'v1.1.0')
            opener = _MappingOpener({
                'https://api.github.com/repos/greatxof/3xui-work-sun/releases/latest': b'{"tag_name": "v1.2.0"}',
                'https://github.com/greatxof/3xui-work-sun/releases/download/v1.1.0/release-manifest.json': raw_manifest,
                'https://github.com/greatxof/3xui-work-sun/releases/download/v1.1.0/release-manifest.json.sig': sig_bytes,
            })

            self.assertEqual(
                ui.resolve_release_version('latest', opener=opener),
                'v1.2.0',
            )
            self.assertEqual(
                ui.resolve_release_version('v1.1.0', opener=opener),
                'v1.1.0',
            )
            with self.assertRaises(ValueError):
                ui.resolve_release_version('../bad')

            mpath, spath, parsed = ui.fetch_signed_release_manifest(
                'greatxof/3xui-work-sun',
                'v1.1.0',
                tmp / 'dl',
                pubkey_path=pub,
                opener=opener,
            )
            self.assertTrue(mpath.is_file())
            self.assertTrue(spath.is_file())
            self.assertEqual(parsed['project'], '3xui-work-sun')

            bad_opener = _MappingOpener({
                'https://github.com/greatxof/3xui-work-sun/releases/download/v1.1.0/release-manifest.json': raw_manifest + b' ',
                'https://github.com/greatxof/3xui-work-sun/releases/download/v1.1.0/release-manifest.json.sig': sig_bytes,
            })
            with self.assertRaises(contract.SignatureVerificationError):
                ui.fetch_signed_release_manifest(
                    'greatxof/3xui-work-sun',
                    'v1.1.0',
                    tmp / 'dl-bad',
                    pubkey_path=pub,
                    opener=bad_opener,
                )

    def test_safe_updater_download_verified_release_bundle_supports_pinned_version(self):
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            pub, raw_manifest, sig_bytes, panel_bytes, ovpn_bytes = self._build_signed_manifest_assets(tmp, b'v1.1.0')
            base = 'https://github.com/greatxof/3xui-work-sun/releases/download/v1.1.0'
            opener = _MappingOpener({
                f'{base}/release-manifest.json': raw_manifest,
                f'{base}/release-manifest.json.sig': sig_bytes,
                f'{base}/x-ui-linux-amd64': panel_bytes,
                f'{base}/openvpn-errorfree-linux-amd64': ovpn_bytes,
            })

            res = su.download_verified_release_bundle(
                'v1.1.0',
                tmp / 'bundle',
                pubkey_path=pub,
                existing_prefix=tmp / 'nonexistent',
                fallback_prefixes=(),
                opener=opener,
            )
            self.assertEqual(res['tag'], 'v1.1.0')
            self.assertTrue((Path(res['bundle_dir']) / 'panel' / 'x-ui').is_file())
            self.assertTrue((Path(res['bundle_dir']) / 'openvpn-errorfree-linux-amd64').is_file())

            tampered_opener = _MappingOpener({
                f'{base}/release-manifest.json': raw_manifest,
                f'{base}/release-manifest.json.sig': sig_bytes,
                f'{base}/x-ui-linux-amd64': _fake_elf64_amd64(b'tampered'),
                f'{base}/openvpn-errorfree-linux-amd64': ovpn_bytes,
            })
            with self.assertRaises(contract.ManifestValidationError):
                su.download_verified_release_bundle(
                    'v1.1.0',
                    tmp / 'bundle-bad',
                    pubkey_path=pub,
                    existing_prefix=tmp / 'nonexistent',
                    fallback_prefixes=(),
                    opener=tampered_opener,
                )


class XrayForkUpdateTests(unittest.TestCase):
    def test_parse_and_compare_xray_tags(self):
        self.assertEqual(xcm.parse_xray_tag('v26.11.10-1249'), (26, 11, 10, 1249))
        self.assertIsNone(xcm.parse_xray_tag('not-a-version'))
        self.assertTrue(xcm.is_newer_xray_tag('v26.11.10-1249', 'v26.11.1-1424'))
        self.assertTrue(xcm.is_newer_xray_tag('v26.11.10-1250', 'v26.11.10-1249'))
        self.assertFalse(xcm.is_newer_xray_tag('v26.11.10-1249', 'v26.11.10-1249'))

    def test_check_core_update_and_update_core(self):
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            bin_path = tmp / 'xray'
            bin_path.write_bytes(_fake_elf64_amd64(b'xray-binary'))
            sha = contract.sha256_file(bin_path)
            state_path = tmp / 'xray-core-state.json'
            state_path.write_text(
                json.dumps({
                    'activeProfile': 'jolymmiles-h2flow',
                    'repo': 'Jolymmiles/Xray-core',
                    'tag': 'v26.11.1-1424',
                    'sha256': sha,
                }),
                encoding='utf-8',
            )

            def fake_run_cmd(args, **_kwargs):
                cmd = list(args)
                if len(cmd) >= 2 and cmd[1] == 'version':
                    return subprocess.CompletedProcess(cmd, 0, stdout='Xray 26.11.1 (Jolymmiles)', stderr='')
                return subprocess.CompletedProcess(cmd, 0, stdout='', stderr='')

            latest_url = 'https://api.github.com/repos/Jolymmiles/Xray-core/releases/latest'
            opener_new = _MappingOpener({latest_url: b'{"tag_name": "v26.11.10-1249", "assets": []}'})
            info = xcm.check_core_update(
                bin_path=bin_path,
                state_file=state_path,
                token='',
                opener=opener_new,
                run_cmd_fn=fake_run_cmd,
            )
            self.assertEqual(info['repo'], 'Jolymmiles/Xray-core')
            self.assertEqual(info['currentTag'], 'v26.11.1-1424')
            self.assertEqual(info['latestTag'], 'v26.11.10-1249')
            self.assertTrue(info['updateAvailable'])

            with mock.patch.object(xcm, 'switch_core', return_value={'status': 'SWITCHED', 'tag': 'v26.11.10-1249'}) as sw_mock:
                res = xcm.update_core(
                    bin_path=bin_path,
                    state_file=state_path,
                    backup_root=tmp / 'backups',
                    token='',
                    opener=opener_new,
                    run_cmd_fn=fake_run_cmd,
                )
            self.assertEqual(res['status'], 'SWITCHED')
            sw_mock.assert_called_once()
            self.assertEqual(sw_mock.call_args.args[0], 'jolymmiles-h2flow')
            self.assertEqual(sw_mock.call_args.kwargs['tag'], 'v26.11.10-1249')

            opener_same = _MappingOpener({latest_url: b'{"tag_name": "v26.11.1-1424", "assets": []}'})
            with mock.patch.object(xcm, 'switch_core') as sw_skip:
                res_same = xcm.update_core(
                    bin_path=bin_path,
                    state_file=state_path,
                    backup_root=tmp / 'backups',
                    token='',
                    opener=opener_same,
                    run_cmd_fn=fake_run_cmd,
                )
            self.assertEqual(res_same['status'], 'UP_TO_DATE')
            sw_skip.assert_not_called()

    def test_cli_parses_check_update_and_update(self):
        parser = work_sun_cli.build_parser()
        args_chk = parser.parse_args(['core', 'check-update', '--json'])
        self.assertEqual((args_chk.section, args_chk.action, args_chk.json), ('core', 'check-update', True))
        args_upd = parser.parse_args(['core', 'update', '--tag', 'v26.11.10-1249', '--dry-run', '--force'])
        self.assertEqual(
            (args_upd.section, args_upd.action, args_upd.tag, args_upd.dry_run, args_upd.force),
            ('core', 'update', 'v26.11.10-1249', True, True),
        )


if __name__ == '__main__':
    unittest.main()
