"""Tests for H05 release manifest generation, Ed25519 sign/verify, hygiene, and parity."""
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
RELEASE_DIR = REPO_ROOT / 'release'
SCRIPTS_DIR = REPO_ROOT / 'scripts'
for p in (RELEASE_DIR, SCRIPTS_DIR):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

import generate_release_manifest as gen_manifest
import recovery_journal as rj
import release_contract as contract
import verify_release_consistency as vrc


def _make_elf64_payload(body):
    header = bytearray(64)
    header[0:6] = b'\x7fELF\x02\x01'
    header[6] = 1
    header[16:18] = b'\x02\x00'
    header[18:20] = b'\x3e\x00'
    return bytes(header) + body


def _gen_ed25519_keypair(outside_dir):
    ssl_exe = contract.find_openssl_binary()
    priv = outside_dir / 'priv.pem'
    pub = outside_dir / 'pub.pem'
    if ssl_exe:
        subprocess.run([ssl_exe, 'genpkey', '-algorithm', 'Ed25519', '-out', str(priv)], check=True, capture_output=True)
        subprocess.run([ssl_exe, 'pkey', '-in', str(priv), '-pubout', '-out', str(pub)], check=True, capture_output=True)
    else:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from cryptography.hazmat.primitives import serialization
        key = Ed25519PrivateKey.generate()
        priv.write_bytes(key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
        ))
        pub.write_bytes(key.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        ))
    return priv, pub


class ReleaseConsistencyTests(unittest.TestCase):
    def test_local_repository_consistency_hygiene_and_db_schema_match(self):
        result = vrc.verify_local(REPO_ROOT)
        self.assertEqual(result['status'], 'CONSISTENT')
        self.assertEqual(
            result['placeholders'],
            ['ekranlab-offline', 'lode-runner', 'lode-runner-mac1984', 'screenlab-v2', 'xonix'],
        )
        self.assertGreater(result['checked_files'], 10)

    def test_generate_manifest_sign_verify_and_refuse_in_repo_key(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            priv, pub = _gen_ed25519_keypair(root)
            manifest = gen_manifest.build_manifest(
                REPO_ROOT,
                version='3.11.0-work-sun.1',
                release_status='CANDIDATE',
                generated_at_utc='2026-11-24T10:00:00Z',
            )
            self.assertEqual(manifest['databaseSchema']['tableCount'], 25)
            self.assertEqual(len(manifest['databaseSchema']['appTables']), 24)
            self.assertEqual(manifest['components']['xray']['version'], '26.11.9')
            self.assertEqual(manifest['components']['amneziawg-go']['version'], '3.1.20260828')
            self.assertEqual(manifest['components']['awg']['version'], '3.1.20260812')

            out_m = root / 'release-manifest.json'
            out_s = root / 'release-manifest.json.sig'
            gen_manifest.write_and_sign_manifest(
                manifest,
                out_m,
                sign_key=priv,
                sig_output=out_s,
                repo_root=REPO_ROOT,
            )
            res = vrc.verify_local(
                REPO_ROOT,
                manifest_path=out_m,
                sig_path=out_s,
                pubkey_path=pub,
                require_signature=True,
            )
            self.assertTrue(res['manifest_checked'])
            self.assertTrue(res['signature_verified'])

            # Private key inside repo must be refused
            in_repo_key = REPO_ROOT / 'configs' / 'release' / 'release-signing-pub.pem'
            with self.assertRaisesRegex(contract.SignatureVerificationError, 'inside repository'):
                contract.sign_ed25519(b'data', in_repo_key, repo_root=REPO_ROOT)

            # Tampered signature rejected
            out_s.write_bytes(b'\x00' * 64)
            with self.assertRaises(contract.SignatureVerificationError):
                vrc.verify_local(
                    REPO_ROOT,
                    manifest_path=out_m,
                    sig_path=out_s,
                    pubkey_path=pub,
                    require_signature=True,
                )

    def test_artifact_dir_and_installed_parity_checks(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            if os.name == 'posix':
                root.chmod(0o700)
            priv, pub = _gen_ed25519_keypair(root)
            adir = root / 'artifacts'
            prefix = root / 'opt' / '3xui-work-sun'
            data_dir = root / 'var' / 'lib' / '3xui-pro-fork'
            ws_dir = root / 'var' / 'lib' / '3xui-work-sun'
            web_root = root / 'var' / 'www' / '3xui-work-sun'
            for d in (adir, prefix, data_dir, ws_dir, web_root / 'releases' / 'xonix-1'):
                d.mkdir(mode=0o700, parents=True, exist_ok=True)

            # Populate artifactFiles matching manifest
            manifest = gen_manifest.build_manifest(REPO_ROOT, version='3.11.0-work-sun.1')
            files_map = {}
            for rel in manifest['artifactFiles']:
                is_elf = rel in ('panel/x-ui', 'panel/bin/xray-linux-amd64', 'awg/awg', 'awg/amneziawg-go')
                raw = _make_elf64_payload(rel.encode()) if is_elf else (b'DAT-' + rel.encode())
                for base in (adir, prefix):
                    dst = base / rel
                    dst.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
                    dst.write_bytes(raw)
                    dst.chmod(0o700 if is_elf else 0o644)
                files_map[rel] = contract.sha256_bytes(raw)
            manifest['artifactFiles'] = files_map
            manifest['components']['x-ui']['sha256'] = files_map['panel/x-ui']
            manifest['components']['xray']['sha256'] = files_map['panel/bin/xray-linux-amd64']
            manifest['components']['awg']['sha256'] = files_map['awg/awg']
            manifest['components']['amneziawg-go']['sha256'] = files_map['awg/amneziawg-go']

            mpath = root / 'release-manifest.json'
            spath = root / 'release-manifest.json.sig'
            gen_manifest.write_and_sign_manifest(manifest, mpath, sign_key=priv, sig_output=spath, repo_root=REPO_ROOT)

            art_res = vrc.verify_artifact_dir(adir, manifest_path=mpath, sig_path=spath, pubkey_path=pub)
            self.assertEqual(art_res['status'], 'CONSISTENT')

            # Create 25-table SQLite database & active placeholder symlink
            db_path = data_dir / 'x-ui.db'
            with closing(sqlite3.connect(db_path)) as db:
                for idx, tbl in enumerate(contract.EXPECTED_APP_TABLES):
                    if idx == 0:
                        db.execute(f'CREATE TABLE "{tbl}" (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT)')
                        db.execute(f'INSERT INTO "{tbl}" (name) VALUES (?)', ('seed',))
                    else:
                        db.execute(f'CREATE TABLE "{tbl}" (id INTEGER PRIMARY KEY)')
                db.commit()

            xonix_src = REPO_ROOT / 'web' / 'placeholders' / 'xonix' / 'index.html'
            (web_root / 'releases' / 'xonix-1' / 'index.html').write_bytes(xonix_src.read_bytes())
            (web_root / 'active').symlink_to(web_root / 'releases' / 'xonix-1')

            installed_json = ws_dir / 'installed-release.json'
            rj.atomic_write_json(
                installed_json,
                {
                    'schemaVersion': 1,
                    'project': contract.PROJECT_NAME,
                    'version': manifest['version'],
                    'manifestSha256': contract.sha256_file(mpath),
                },
                mode=0o600,
                embed_integrity=True,
            )

            inst_res = vrc.verify_installed(
                manifest_path=mpath,
                sig_path=spath,
                pubkey_path=pub,
                installed_json=installed_json,
                prefix=prefix,
                data_dir=data_dir,
                web_active=web_root / 'active',
                require_signature=True,
                skip_systemd=True,
            )
            self.assertEqual(inst_res['status'], 'CONSISTENT')
            self.assertEqual(inst_res['active_placeholder'], 'xonix')
            self.assertEqual(inst_res['sqlite_tables'], 25)

            # Tamper artifact dir -> fails
            (adir / 'panel/x-ui').write_bytes(b'NOT-ELF')
            with self.assertRaisesRegex(vrc.ConsistencyError, 'SHA256 mismatch'):
                vrc.verify_artifact_dir(adir, manifest_path=mpath, sig_path=spath, pubkey_path=pub)

    def test_anonymization_scanner_rejects_leaks(self):
        fake_priv = '-----BEGIN ' + 'PRIVATE KEY-----\nABC\n'
        fake_win = 'C:\\Us' + 'ers\\demo\\secret.txt'
        self.assertTrue(contract.scan_text_for_forbidden_identifiers(fake_priv, 'x.py'))
        self.assertTrue(contract.scan_text_for_forbidden_identifiers(fake_win, 'x.py'))
        self.assertEqual(contract.scan_text_for_forbidden_identifiers('https://example.com/sub\n', 'x.py'), [])


if __name__ == '__main__':
    unittest.main()
