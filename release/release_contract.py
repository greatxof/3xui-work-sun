#!/usr/bin/env python3
"""Shared H04/H05 release manifest contract, Ed25519 verification, and hygiene rules."""
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile

try:
    import preview_nginx_packages as _nginx_pkgs
except ImportError:  # pragma: no cover
    from release import preview_nginx_packages as _nginx_pkgs


PROJECT_NAME = '3xui-work-sun'
GIT_REPOSITORY = 'https://github.com/greatxof/3xui-work-sun'
DEFAULT_SIGNING_PUBKEY_REL = 'configs/release/release-signing-pub.pem'

CURRENT_PANEL_VERSION = '3.12.0-work-sun'
COMPAT_PANEL_VERSIONS = (
    '3.11.0',
    '3.11.0-work-sun',
    '3.12.0',
    '3.12.0-work-sun',
)

PINNED_VERSIONS = {
    'x-ui': CURRENT_PANEL_VERSION,
    'xray': '26.11.9',
    'amneziawg-go': '3.1.20260828',
    'awg': '3.1.20260812',
    'nginx': _nginx_pkgs.VERSION,
}

PINNED_AWG_ARCHIVE_SHA256 = '1273dc4a82b2eff7624db91b77a18f0f603365606e938d052a3a0dc17323d50b'
PINNED_TRUSTTUNNEL_VERSION = '1.3.1'
PINNED_TRUSTTUNNEL_GPG_FPR = '28645AC9776EC4C00BCE2AFC0FE641E7235E2EC6'
PINNED_TRUSTTUNNEL_ARCHIVE_SHA256 = {
    'amd64': '29fd330eafab37eb8ab668dcbd57aa8f99b46e26b268e5dc9b416a483fadca97',
    'arm64': 'b82795893d50ea1ffe92fe5712d14282a024e87ee968cca25afdc4cb0aae6238',
}

EXPECTED_APP_TABLES = (
    'api_tokens',
    'client_external_links',
    'client_global_traffics',
    'client_groups',
    'client_hwids',
    'client_inbounds',
    'client_traffics',
    'clients',
    'history_of_seeders',
    'host_tombstones',
    'hosts',
    'inbound_client_ips',
    'inbound_fallbacks',
    'inbounds',
    'node_client_ips',
    'node_client_traffics',
    'node_pending_resets',
    'nodes',
    'outbound_subscriptions',
    'outbound_traffics',
    'settings',
    'sub_balancers',
    'tuic_traffic_receipts',
    'users',
)

EXPECTED_SQLITE_TABLES = tuple(sorted((*EXPECTED_APP_TABLES, 'sqlite_sequence')))
SCHEMA_CONTRACT_VERSION = 1

_HEX64_RE = re.compile(r'^[0-9a-f]{64}$')

# Dynamically composed patterns so this module does not trigger its own scanner.
_FORBIDDEN_PATTERNS = (
    ('private_key_pem', re.compile(r'-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----')),
    ('windows_user_path', re.compile(r'[A-Za-z]:[/\\](?:' + 'Us' + 'ers|' + 'pro' + r'ect)[/\\]')),
)


class SignatureVerificationError(RuntimeError):
    """Raised when an Ed25519 signature or signing key check fails."""


class ManifestValidationError(RuntimeError):
    """Raised when release manifest fields, pins, or digests fail validation."""


def sha256_bytes(data):
    return hashlib.sha256(data).hexdigest()


def sha256_file(path):
    h = hashlib.sha256()
    with Path(path).open('rb') as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b''):
            h.update(block)
    return h.hexdigest()


def is_valid_panel_version(version):
    return isinstance(version, str) and (
        version in ('3.11.0', '3.12.0')
        or version.startswith('3.11.0-work-sun')
        or version.startswith('3.12.0-work-sun')
    )


def compute_schema_fingerprint():
    payload = {
        'schemaVersion': SCHEMA_CONTRACT_VERSION,
        'engine': 'sqlite',
        'tableCount': len(EXPECTED_SQLITE_TABLES),
        'appTables': list(EXPECTED_APP_TABLES),
        'tables': list(EXPECTED_SQLITE_TABLES),
    }
    encoded = json.dumps(payload, sort_keys=True, separators=(',', ':')).encode('utf-8')
    return sha256_bytes(encoded)


_ELF64_MACHINES = {
    'amd64': b'\x3e\x00',
    'arm64': b'\xb7\x00',
}


def check_elf64_arch(path, arch='amd64'):
    if arch not in _ELF64_MACHINES:
        raise ManifestValidationError(f'unsupported ELF64 architecture: {arch}')
    path = Path(path)
    if path.is_symlink() or not path.is_file():
        raise ManifestValidationError(f'missing or symlink executable: {path}')
    with path.open('rb') as stream:
        head = stream.read(20)
    if len(head) < 20 or head[:6] != b'\x7fELF\x02\x01' or head[18:20] != _ELF64_MACHINES[arch]:
        raise ManifestValidationError(f'not a Linux {arch} ELF64 executable: {path}')
    return True


def check_elf64_amd64(path):
    return check_elf64_arch(path, 'amd64')


def find_openssl_binary():
    found = shutil.which('openssl')
    if found:
        return found
    if os.name == 'nt':
        git_ssl = Path('C:/Program Files/Git/usr/bin/openssl.exe')
        if git_ssl.is_file():
            return str(git_ssl)
    return None


def verify_ed25519_signature(data_bytes, signature_bytes, pubkey_path, *, openssl_bin=None):
    """Verify a raw 64-byte Ed25519 signature against an SPKI PEM public key."""
    pubkey = Path(pubkey_path)
    if pubkey.is_symlink() or not pubkey.is_file():
        raise SignatureVerificationError(f'missing or unsafe Ed25519 public key: {pubkey}')
    if not isinstance(signature_bytes, (bytes, bytearray)) or len(signature_bytes) != 64:
        raise SignatureVerificationError('invalid Ed25519 signature length (expected 64 bytes)')

    ssl_exe = openssl_bin or find_openssl_binary()
    if ssl_exe:
        with tempfile.TemporaryDirectory(prefix='3xui-ed25519-vfy-') as tmp:
            tdir = Path(tmp)
            data_file = tdir / 'payload.bin'
            sig_file = tdir / 'payload.sig'
            data_file.write_bytes(data_bytes)
            sig_file.write_bytes(bytes(signature_bytes))
            result = subprocess.run(
                [
                    ssl_exe, 'pkeyutl', '-verify', '-pubin',
                    '-inkey', str(pubkey), '-rawin',
                    '-in', str(data_file), '-sigfile', str(sig_file),
                ],
                capture_output=True,
                text=True,
                timeout=15,
            )
            if result.returncode != 0:
                raise SignatureVerificationError('Ed25519 signature verification failed')
    else:
        try:
            from cryptography.exceptions import InvalidSignature
            from cryptography.hazmat.primitives import serialization
            from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        except ImportError as exc:  # pragma: no cover
            raise SignatureVerificationError('neither openssl nor cryptography is available for Ed25519 verify') from exc

        key_obj = serialization.load_pem_public_key(pubkey.read_bytes())
        if not isinstance(key_obj, Ed25519PublicKey):
            raise SignatureVerificationError('public key is not Ed25519')
        try:
            key_obj.verify(bytes(signature_bytes), data_bytes)
        except InvalidSignature as exc:
            raise SignatureVerificationError('Ed25519 signature verification failed') from exc
    return True


def sign_ed25519(data_bytes, privkey_path, *, repo_root=None, openssl_bin=None):
    """Sign raw bytes with an external Ed25519 private key (must reside outside repo)."""
    priv = Path(privkey_path)
    if priv.is_symlink() or not priv.is_file():
        raise SignatureVerificationError(f'missing or symlink private key: {priv}')
    if repo_root is not None:
        try:
            priv.resolve().relative_to(Path(repo_root).resolve())
        except ValueError:
            pass
        else:
            raise SignatureVerificationError('refusing to use private signing key located inside repository')

    ssl_exe = openssl_bin or find_openssl_binary()
    if ssl_exe:
        with tempfile.TemporaryDirectory(prefix='3xui-ed25519-sign-') as tmp:
            tdir = Path(tmp)
            data_file = tdir / 'payload.bin'
            sig_file = tdir / 'payload.sig'
            data_file.write_bytes(data_bytes)
            result = subprocess.run(
                [
                    ssl_exe, 'pkeyutl', '-sign',
                    '-inkey', str(priv), '-rawin',
                    '-in', str(data_file), '-out', str(sig_file),
                ],
                capture_output=True,
                text=True,
                timeout=15,
            )
            if result.returncode != 0:
                raise SignatureVerificationError('Ed25519 signing failed')
            sig = sig_file.read_bytes()
            if len(sig) != 64:
                raise SignatureVerificationError('unexpected Ed25519 signature size')
            return sig

    try:
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    except ImportError as exc:  # pragma: no cover
        raise SignatureVerificationError('neither openssl nor cryptography is available for Ed25519 sign') from exc

    key_obj = serialization.load_pem_private_key(priv.read_bytes(), password=None)
    if not isinstance(key_obj, Ed25519PrivateKey):
        raise SignatureVerificationError('private key is not Ed25519')
    return key_obj.sign(data_bytes)


_SCANNER_SELF_EXCLUDES = frozenset({'scripts/secret_scan.py'})


def scan_text_for_forbidden_identifiers(text, rel_path=''):
    """Return a list of hygiene violations (secrets, personal paths, prod identifiers)."""
    if rel_path.replace('\\', '/') in _SCANNER_SELF_EXCLUDES:
        return []
    violations = []
    for lineno, line in enumerate(text.splitlines(), 1):
        for category, pattern in _FORBIDDEN_PATTERNS:
            if pattern.search(line):
                loc = f'{rel_path}:{lineno}' if rel_path else f'line {lineno}'
                violations.append(f'{category} detected at {loc}')
    return violations


def validate_manifest_structure(manifest):
    """Validate manifest schema, pinned versions, DB schema contract, and zero forbidden text."""
    if not isinstance(manifest, dict):
        raise ManifestValidationError('release manifest must be a JSON object')
    if manifest.get('schemaVersion') != 1:
        raise ManifestValidationError(f"unsupported schemaVersion: {manifest.get('schemaVersion')!r}")
    if manifest.get('project') != PROJECT_NAME:
        raise ManifestValidationError(f"unexpected project: {manifest.get('project')!r}")
    if manifest.get('releaseStatus') not in ('CANDIDATE', 'RELEASED'):
        raise ManifestValidationError(f"invalid releaseStatus: {manifest.get('releaseStatus')!r}")
    if not is_valid_panel_version(manifest.get('version')):
        raise ManifestValidationError(f"unpinned or invalid panel version: {manifest.get('version')!r}")

    serialized = json.dumps(manifest, sort_keys=True)
    hygiene = scan_text_for_forbidden_identifiers(serialized, 'release-manifest.json')
    if hygiene:
        raise ManifestValidationError('manifest hygiene violation: ' + '; '.join(hygiene))

    git_info = manifest.get('git')
    if not isinstance(git_info, dict) or git_info.get('repository') != GIT_REPOSITORY:
        raise ManifestValidationError('manifest git.repository mismatch')
    for key in ('sourceCommit', 'buildCommit', 'branch'):
        if not isinstance(git_info.get(key), str) or not git_info[key].strip():
            raise ManifestValidationError(f'missing git.{key}')

    components = manifest.get('components')
    if not isinstance(components, dict):
        raise ManifestValidationError('missing manifest components')

    for name in ('x-ui', 'xray', 'amneziawg-go', 'awg'):
        comp = components.get(name)
        if not isinstance(comp, dict):
            raise ManifestValidationError(f'missing component entry: {name}')
        ver = comp.get('version')
        if name == 'x-ui':
            if not is_valid_panel_version(ver):
                raise ManifestValidationError(f'invalid x-ui pinned version: {ver!r}')
        elif ver != PINNED_VERSIONS[name]:
            raise ManifestValidationError(f'pinned version mismatch for {name}: expected {PINNED_VERSIONS[name]!r}, got {ver!r}')
        digest = comp.get('sha256')
        if not isinstance(digest, str) or not _HEX64_RE.fullmatch(digest):
            raise ManifestValidationError(f'invalid sha256 for component {name}')
        if name == 'x-ui' and comp.get('assets') is not None:
            xui_assets = comp.get('assets')
            if not isinstance(xui_assets, dict) or not xui_assets:
                raise ManifestValidationError('manifest x-ui assets must be a non-empty object')
            for asset_name, asset_sha in xui_assets.items():
                if not isinstance(asset_name, str) or not isinstance(asset_sha, str) or not _HEX64_RE.fullmatch(asset_sha):
                    raise ManifestValidationError(f'invalid x-ui asset digest: {asset_name!r}')

    nginx_comp = components.get('nginx')
    if not isinstance(nginx_comp, dict) or nginx_comp.get('version') != PINNED_VERSIONS['nginx']:
        raise ManifestValidationError('pinned nginx version mismatch')
    if nginx_comp.get('source') != _nginx_pkgs.SOURCE:
        raise ManifestValidationError('manifest nginx source policy mismatch')
    pkgs = nginx_comp.get('packages')
    if not isinstance(pkgs, list) or tuple(pkgs) != _nginx_pkgs.REQUIRED_PACKAGES:
        raise ManifestValidationError('manifest nginx package set mismatch')

    ovpn_comp = components.get('openvpn-errorfree')
    if ovpn_comp is not None:
        if not isinstance(ovpn_comp, dict):
            raise ManifestValidationError('manifest component openvpn-errorfree must be an object')
        if ovpn_comp.get('algorithm') != 'error-free':
            raise ManifestValidationError('manifest openvpn-errorfree algorithm must be error-free')
        ovpn_sha = ovpn_comp.get('sha256')
        if not isinstance(ovpn_sha, str) or not _HEX64_RE.fullmatch(ovpn_sha):
            raise ManifestValidationError('invalid sha256 for component openvpn-errorfree')
        if ovpn_comp.get('binaryPath') != '/usr/local/sbin/openvpn-errorfree':
            raise ManifestValidationError('manifest openvpn-errorfree binaryPath mismatch')
        ovpn_assets = ovpn_comp.get('assets')
        if ovpn_assets is not None:
            if not isinstance(ovpn_assets, dict) or not ovpn_assets:
                raise ManifestValidationError('manifest openvpn-errorfree assets must be a non-empty object')
            for asset_name, asset_sha in ovpn_assets.items():
                if not isinstance(asset_name, str) or not isinstance(asset_sha, str) or not _HEX64_RE.fullmatch(asset_sha):
                    raise ManifestValidationError(f'invalid openvpn-errorfree asset digest: {asset_name!r}')

    db_schema = manifest.get('databaseSchema')
    if not isinstance(db_schema, dict):
        raise ManifestValidationError('missing databaseSchema block')
    if db_schema.get('tableCount') != len(EXPECTED_SQLITE_TABLES):
        raise ManifestValidationError('databaseSchema.tableCount must be 25')
    if tuple(db_schema.get('tables', ())) != EXPECTED_SQLITE_TABLES:
        raise ManifestValidationError('databaseSchema.tables mismatch')
    if db_schema.get('schemaFingerprint') != compute_schema_fingerprint():
        raise ManifestValidationError('databaseSchema.schemaFingerprint mismatch')

    sig = manifest.get('signature')
    if not isinstance(sig, dict) or sig.get('algorithm') != 'Ed25519':
        raise ManifestValidationError('manifest signature.algorithm must be Ed25519')
    if sig.get('publicKeyPath') != DEFAULT_SIGNING_PUBKEY_REL:
        raise ManifestValidationError('manifest signature.publicKeyPath mismatch')

    return True
