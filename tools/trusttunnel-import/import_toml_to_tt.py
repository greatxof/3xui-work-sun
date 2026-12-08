#!/usr/bin/env python3
"""Convert TrustTunnel client .toml profiles into tt://? TLV v2 deep-links and import them."""
from __future__ import annotations

import argparse
import base64
from dataclasses import dataclass, field
import os
from pathlib import Path
import re
import struct
import sys
import time
import tomllib
from typing import Any

DEEP_LINK_PREFIX = 'tt://?'
DEEP_LINK_VERSION = 2
DEEP_LINK_MAX_VERSION = 2

TAG_VERSION = 0x00
TAG_HOSTNAME = 0x01
TAG_ADDRESSES = 0x02
TAG_CUSTOM_SNI = 0x03
TAG_HAS_IPV6 = 0x04
TAG_USERNAME = 0x05
TAG_PASSWORD = 0x06
TAG_SKIP_VERIFICATION = 0x07
TAG_CERTIFICATE = 0x08
TAG_UPSTREAM_PROTOCOL = 0x09
TAG_ANTI_DPI = 0x0A
TAG_CLIENT_RANDOM_PREFIX = 0x0B
TAG_NAME = 0x0C
TAG_DNS_UPSTREAMS = 0x0D
TAG_SUBSCRIPTION_URL = 0x0E
TAG_CLIENT_RANDOM_AUTH_KEY = 0x0F
TAG_TLS_PROFILE = 0x10

UPSTREAM_PROTO_HTTP2 = 0x01
UPSTREAM_PROTO_HTTP3 = 0x02

TLS_PROFILE_TO_BYTE: dict[str, int] = {
    'chrome': 0x00,
    'chrome_canary': 0x01,
    'safari': 0x02,
    'firefox': 0x03,
    'okhttp': 0x04,
    'openssl': 0x05,
    'boringssl': 0x06,
}
BYTE_TO_TLS_PROFILE: dict[int, str] = {v: k for k, v in TLS_PROFILE_TO_BYTE.items()}

_BASE64URL_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_'
_BASE64URL_INDEX = {ch: idx for idx, ch in enumerate(_BASE64URL_ALPHABET)}
_PEM_BEGIN_MARKER = '-----BEGIN CERTIFICATE-----'
_PEM_END_MARKER = '-----END CERTIFICATE-----'
_HEX_RE = re.compile(r'^[0-9a-fA-F]+$')


class TrustTunnelImportError(ValueError):
    """Raised when a TrustTunnel TOML profile or deep-link is invalid."""


@dataclass
class DeepLinkProfile:
    """Normalized representation of a TrustTunnel client deep-link v2 payload."""

    version: int = DEEP_LINK_VERSION
    hostname: str = ''
    addresses: list[str] = field(default_factory=list)
    custom_sni: str = ''
    has_ipv6: bool = True
    username: str = ''
    password: str = ''
    skip_verification: bool = False
    certificate_der: bytes = b''
    upstream_protocol: str = 'http2'
    anti_dpi: bool = False
    client_random_prefix: str = ''
    name: str = ''
    dns_upstreams: list[str] = field(default_factory=list)
    subscription_url: str = ''
    client_random_auth_key: str = ''
    tls_profile: str = ''


def encode_varint(value: int) -> bytes:
    """Encode an unsigned integer using RFC 9000 Section 16 variable-length encoding."""
    if value < 0:
        raise TrustTunnelImportError(f'negative varint: {value}')
    if value <= 63:
        return bytes((value,))
    if value <= 16383:
        return struct.pack('>H', value | 0x4000)
    if value <= 1073741823:
        return struct.pack('>I', value | 0x80000000)
    if value <= 4611686018427387903:
        return struct.pack('>Q', value | 0xC000000000000000)
    raise TrustTunnelImportError(f'varint overflow: {value}')


def decode_varint(buf: bytes | memoryview, offset: int = 0) -> tuple[int, int]:
    """Decode an RFC 9000 Section 16 varint from buf[offset:], returning (value, length)."""
    remaining = len(buf) - offset
    if remaining <= 0:
        raise TrustTunnelImportError('unexpected EOF reading varint')
    first = buf[offset]
    size = 1 << (first >> 6)
    if remaining < size:
        raise TrustTunnelImportError(f'truncated varint (need {size} bytes, have {remaining})')
    chunk = bytes(buf[offset : offset + size])
    if size == 1:
        return first & 0x3F, 1
    if size == 2:
        return struct.unpack('>H', chunk)[0] & 0x3FFF, 2
    if size == 4:
        return struct.unpack('>I', chunk)[0] & 0x3FFFFFFF, 4
    return struct.unpack('>Q', chunk)[0] & 0x3FFFFFFFFFFFFFFF, 8


def _append_tlv(dst: bytearray, tag: int, value: bytes, tags_out: list[int]) -> None:
    dst.extend(encode_varint(tag))
    dst.extend(encode_varint(len(value)))
    dst.extend(value)
    if tag not in tags_out:
        tags_out.append(tag)


def normalize_upstream_protocol(raw: str) -> str:
    """Normalize upstream protocol identifier to canonical 'http2' or 'http3'."""
    val = raw.strip().lower()
    if val in ('', 'http2', 'h2'):
        return 'http2'
    if val in ('http3', 'quic', 'h3'):
        return 'http3'
    raise TrustTunnelImportError(f'unsupported upstream_protocol: {raw!r}')


def validate_client_random_sequences(raw: str) -> str:
    """Validate comma-separated hex prefix or prefix/mask sequences (2..64 even hex chars)."""
    trimmed = raw.strip()
    if not trimmed:
        return ''
    normalized: list[str] = []
    for item in trimmed.split(','):
        entry = item.strip()
        if not entry:
            continue
        segments = entry.split('/')
        if len(segments) > 2:
            raise TrustTunnelImportError(f'invalid client_random_prefix {entry!r}: too many "/" separators')
        prefix = segments[0].strip()
        if not prefix or len(prefix) > 64 or len(prefix) % 2 != 0 or not _HEX_RE.match(prefix):
            raise TrustTunnelImportError(f'invalid client_random_prefix {entry!r}: prefix must be 2..64 even hex chars')
        if len(segments) == 2:
            mask = segments[1].strip()
            if len(mask) != len(prefix) or not _HEX_RE.match(mask):
                raise TrustTunnelImportError(
                    f'invalid client_random_prefix {entry!r}: mask must match prefix hex length'
                )
            normalized.append(f'{prefix.lower()}/{mask.lower()}')
        else:
            normalized.append(prefix.lower())
    if not normalized:
        raise TrustTunnelImportError('client_random_prefix contains no valid hex sequences')
    return ', '.join(normalized) if len(normalized) > 1 and ', ' in trimmed else ','.join(normalized)


def validate_client_random_auth_key(raw: str) -> str:
    """Validate an even-length hex client_random_auth_key (2..64 hex chars)."""
    trimmed = raw.strip()
    if not trimmed:
        return ''
    if len(trimmed) > 64 or len(trimmed) % 2 != 0 or not _HEX_RE.match(trimmed):
        raise TrustTunnelImportError('client_random_auth_key must be 2..64 even hex chars')
    return trimmed.lower()


def _extract_pem_cert_bodies(trimmed: str) -> list[str]:
    bodies: list[str] = []
    cursor = 0
    while cursor < len(trimmed):
        start_idx = trimmed.find(_PEM_BEGIN_MARKER, cursor)
        if start_idx == -1:
            break
        body_start = start_idx + len(_PEM_BEGIN_MARKER)
        end_idx = trimmed.find(_PEM_END_MARKER, body_start)
        if end_idx == -1:
            raise TrustTunnelImportError('unclosed PEM CERTIFICATE block')
        bodies.append(trimmed[body_start:end_idx])
        cursor = end_idx + len(_PEM_END_MARKER)
    return bodies


def pem_chain_to_der(pem_source: str | list[str]) -> bytes:
    """Convert one or more PEM CERTIFICATE blocks into concatenated DER bytes."""
    if isinstance(pem_source, list):
        combined = '\n'.join(str(part) for part in pem_source if str(part).strip())
    else:
        combined = str(pem_source)
    trimmed = combined.strip()
    if not trimmed:
        return b''
    matches = _extract_pem_cert_bodies(trimmed)
    if not matches:
        raise TrustTunnelImportError('certificate field contains no PEM CERTIFICATE blocks')
    out = bytearray()
    for b64_body in matches:
        compact = ''.join(b64_body.split())
        try:
            der = base64.b64decode(compact, validate=True)
        except Exception as exc:
            raise TrustTunnelImportError(f'invalid base64 inside CERTIFICATE PEM block: {exc}') from exc
        if not der:
            raise TrustTunnelImportError('empty CERTIFICATE PEM block')
        out.extend(der)
    return bytes(out)


def validate_base64url_payload(payload: str) -> bytes:
    """Strictly validate and decode unpadded base64url, rejecting truncated 6-bit remainders."""
    if not payload:
        raise TrustTunnelImportError('empty base64url payload after tt://?')
    if '=' in payload:
        raise TrustTunnelImportError('base64url payload must not include "=" padding')
    for ch in payload:
        if ch not in _BASE64URL_INDEX:
            raise TrustTunnelImportError(f'invalid character {ch!r} in base64url payload')
    rem = len(payload) % 4
    if rem == 1:
        raise TrustTunnelImportError('truncated base64url link (invalid 6-bit remainder, length mod 4 == 1)')
    if rem == 2 and (_BASE64URL_INDEX[payload[-1]] & 0x0F) != 0:
        raise TrustTunnelImportError('corrupted or truncated base64url link (non-zero trailing 4 bits)')
    if rem == 3 and (_BASE64URL_INDEX[payload[-1]] & 0x03) != 0:
        raise TrustTunnelImportError('corrupted or truncated base64url link (non-zero trailing 2 bits)')
    padded = payload + ('=' * ((4 - rem) % 4))
    return base64.urlsafe_b64decode(padded)


def _extract_field(root: dict[str, Any], endpoint: dict[str, Any], key: str, default: Any = None) -> Any:
    if key in endpoint:
        return endpoint[key]
    return root.get(key, default)


def _as_string_list(raw: Any, field_name: str) -> list[str]:
    if raw is None:
        return []
    if isinstance(raw, str):
        items = [raw]
    elif isinstance(raw, list) and all(isinstance(x, str) for x in raw):
        items = raw
    else:
        raise TrustTunnelImportError(f'{field_name} must be a list of strings')
    return [item.strip() for item in items if item.strip()]


def _as_bool(raw: Any, field_name: str) -> bool:
    if isinstance(raw, bool):
        return raw
    raise TrustTunnelImportError(f'{field_name} must be a boolean')


def toml_dict_to_profile(data: dict[str, Any]) -> DeepLinkProfile:
    """Convert a parsed TOML dictionary (flat or [endpoint]-based) into DeepLinkProfile."""
    endpoint = data.get('endpoint') if isinstance(data.get('endpoint'), dict) else {}
    hostname = str(_extract_field(data, endpoint, 'hostname', '') or '').strip()
    addresses = _as_string_list(_extract_field(data, endpoint, 'addresses', None), 'addresses')
    custom_sni = str(_extract_field(data, endpoint, 'custom_sni', '') or '').strip()
    has_ipv6 = _as_bool(_extract_field(data, endpoint, 'has_ipv6', True), 'has_ipv6')
    username = str(_extract_field(data, endpoint, 'username', '') or '').strip()
    password = str(_extract_field(data, endpoint, 'password', '') or '')
    skip_verification = _as_bool(_extract_field(data, endpoint, 'skip_verification', False), 'skip_verification')

    raw_cert = _extract_field(data, endpoint, 'certificate', '')
    if raw_cert and not isinstance(raw_cert, (str, list)):
        raise TrustTunnelImportError('certificate must be a PEM string or list of PEM strings')
    cert_der = pem_chain_to_der(raw_cert) if raw_cert else b''

    raw_proto = str(_extract_field(data, endpoint, 'upstream_protocol', 'http2') or 'http2')
    upstream_protocol = normalize_upstream_protocol(raw_proto)
    anti_dpi = _as_bool(_extract_field(data, endpoint, 'anti_dpi', False), 'anti_dpi')

    raw_auth_key = str(_extract_field(data, endpoint, 'client_random_auth_key', '') or '').strip()
    raw_prefix = str(_extract_field(data, endpoint, 'client_random_prefix', '') or '').strip()
    auth_key = validate_client_random_auth_key(raw_auth_key)
    # Tag 0x0F (client_random_auth_key) takes strict precedence over Tag 0x0B (client_random_prefix).
    random_prefix = '' if auth_key else validate_client_random_sequences(raw_prefix)

    name = str(_extract_field(data, endpoint, 'name', '') or '').strip()
    dns_upstreams = _as_string_list(_extract_field(data, endpoint, 'dns_upstreams', None), 'dns_upstreams')
    subscription_url = str(_extract_field(data, endpoint, 'subscription_url', '') or '').strip()
    tls_profile = str(_extract_field(data, endpoint, 'tls_profile', '') or '').strip().lower()
    if tls_profile and tls_profile not in TLS_PROFILE_TO_BYTE:
        raise TrustTunnelImportError(f'unknown tls_profile: {tls_profile!r}')

    return DeepLinkProfile(
        version=DEEP_LINK_VERSION,
        hostname=hostname,
        addresses=addresses,
        custom_sni=custom_sni,
        has_ipv6=has_ipv6,
        username=username,
        password=password,
        skip_verification=skip_verification,
        certificate_der=cert_der,
        upstream_protocol=upstream_protocol,
        anti_dpi=anti_dpi,
        client_random_prefix=random_prefix,
        name=name,
        dns_upstreams=dns_upstreams,
        subscription_url=subscription_url,
        client_random_auth_key=auth_key,
        tls_profile=tls_profile,
    )


def parse_toml_profile(toml_text: str) -> DeepLinkProfile:
    """Parse a TrustTunnel client .toml text into a validated DeepLinkProfile."""
    try:
        parsed = tomllib.loads(toml_text)
    except tomllib.TOMLDecodeError as exc:
        raise TrustTunnelImportError(f'TOML syntax error: {exc}') from exc
    return toml_dict_to_profile(parsed)


def _validate_profile_for_encoding(cfg: DeepLinkProfile) -> int:
    has_sub = bool(cfg.subscription_url.strip())
    if has_sub and not cfg.subscription_url.startswith('https://'):
        raise TrustTunnelImportError('subscription_url must start with https://')
    if not has_sub:
        if not cfg.hostname.strip() or not cfg.addresses or not cfg.username.strip() or not cfg.password:
            raise TrustTunnelImportError('hostname, addresses, username, and password are required')
    version = cfg.version or DEEP_LINK_VERSION
    if version < 1 or version > DEEP_LINK_MAX_VERSION:
        raise TrustTunnelImportError(f'unsupported deep link version: {version}')
    return version


def _encode_dns_list(dns_upstreams: list[str]) -> bytes:
    buf = bytearray()
    for entry in dns_upstreams:
        trimmed = entry.strip()
        if not trimmed:
            continue
        raw = trimmed.encode('utf-8')
        buf.extend(encode_varint(len(raw)))
        buf.extend(raw)
    return bytes(buf)


def encode_deeplink(cfg: DeepLinkProfile) -> tuple[str, list[int]]:
    """Encode DeepLinkProfile into ('tt://?...', emitted_tag_ids) byte-identical to Go panel."""
    version = _validate_profile_for_encoding(cfg)
    buf = bytearray()
    tags: list[int] = []

    _append_tlv(buf, TAG_VERSION, encode_varint(version), tags)
    if cfg.hostname:
        _append_tlv(buf, TAG_HOSTNAME, cfg.hostname.encode('utf-8'), tags)
    for addr in cfg.addresses:
        trimmed = addr.strip()
        if trimmed:
            _append_tlv(buf, TAG_ADDRESSES, trimmed.encode('utf-8'), tags)
    if cfg.custom_sni:
        _append_tlv(buf, TAG_CUSTOM_SNI, cfg.custom_sni.encode('utf-8'), tags)

    _append_tlv(buf, TAG_HAS_IPV6, b'\x01' if cfg.has_ipv6 else b'\x00', tags)

    if cfg.username:
        _append_tlv(buf, TAG_USERNAME, cfg.username.encode('utf-8'), tags)
    if cfg.password:
        _append_tlv(buf, TAG_PASSWORD, cfg.password.encode('utf-8'), tags)
    if cfg.skip_verification:
        _append_tlv(buf, TAG_SKIP_VERIFICATION, b'\x01', tags)
    if cfg.certificate_der:
        _append_tlv(buf, TAG_CERTIFICATE, cfg.certificate_der, tags)

    proto_byte = UPSTREAM_PROTO_HTTP3 if normalize_upstream_protocol(cfg.upstream_protocol) == 'http3' else UPSTREAM_PROTO_HTTP2
    _append_tlv(buf, TAG_UPSTREAM_PROTOCOL, bytes((proto_byte,)), tags)

    if cfg.anti_dpi:
        _append_tlv(buf, TAG_ANTI_DPI, b'\x01', tags)
    if cfg.client_random_prefix and not cfg.client_random_auth_key:
        _append_tlv(buf, TAG_CLIENT_RANDOM_PREFIX, cfg.client_random_prefix.encode('utf-8'), tags)
    if cfg.name:
        _append_tlv(buf, TAG_NAME, cfg.name.encode('utf-8'), tags)

    dns_payload = _encode_dns_list(cfg.dns_upstreams)
    if dns_payload:
        _append_tlv(buf, TAG_DNS_UPSTREAMS, dns_payload, tags)

    if cfg.subscription_url.strip():
        _append_tlv(buf, TAG_SUBSCRIPTION_URL, cfg.subscription_url.strip().encode('utf-8'), tags)
    if cfg.client_random_auth_key:
        _append_tlv(buf, TAG_CLIENT_RANDOM_AUTH_KEY, cfg.client_random_auth_key.encode('utf-8'), tags)
    if cfg.tls_profile.strip():
        key = cfg.tls_profile.strip().lower()
        if key not in TLS_PROFILE_TO_BYTE:
            raise TrustTunnelImportError(f'unknown tls_profile: {cfg.tls_profile!r}')
        _append_tlv(buf, TAG_TLS_PROFILE, bytes((TLS_PROFILE_TO_BYTE[key],)), tags)

    encoded = base64.urlsafe_b64encode(bytes(buf)).decode('ascii').rstrip('=')
    return DEEP_LINK_PREFIX + encoded, tags


def _decode_bool_byte(val: bytes, field_name: str) -> bool:
    if len(val) != 1 or val[0] not in (0, 1):
        raise TrustTunnelImportError(f'invalid boolean tag {field_name}')
    return val[0] == 1


def _decode_string_array(val: bytes) -> list[str]:
    items: list[str] = []
    pos = 0
    while pos < len(val):
        length, n = decode_varint(val, pos)
        pos += n
        if length > len(val) - pos:
            raise TrustTunnelImportError('truncated string[] element')
        items.append(val[pos : pos + length].decode('utf-8'))
        pos += length
    return items


def _apply_decoded_tag(cfg: DeepLinkProfile, tag: int, val: bytes) -> None:
    if tag == TAG_VERSION:
        ver, used = decode_varint(val, 0)
        if used != len(val):
            raise TrustTunnelImportError('invalid version tag')
        cfg.version = ver
    elif tag == TAG_HOSTNAME:
        cfg.hostname = val.decode('utf-8')
    elif tag == TAG_ADDRESSES:
        cfg.addresses.append(val.decode('utf-8'))
    elif tag == TAG_CUSTOM_SNI:
        cfg.custom_sni = val.decode('utf-8')
    elif tag == TAG_HAS_IPV6:
        cfg.has_ipv6 = _decode_bool_byte(val, 'has_ipv6')
    elif tag == TAG_USERNAME:
        cfg.username = val.decode('utf-8')
    elif tag == TAG_PASSWORD:
        cfg.password = val.decode('utf-8')
    elif tag == TAG_SKIP_VERIFICATION:
        cfg.skip_verification = _decode_bool_byte(val, 'skip_verification')
    elif tag == TAG_CERTIFICATE:
        cfg.certificate_der = bytes(val)
    elif tag == TAG_UPSTREAM_PROTOCOL:
        if len(val) != 1 or val[0] not in (UPSTREAM_PROTO_HTTP2, UPSTREAM_PROTO_HTTP3):
            raise TrustTunnelImportError('invalid upstream_protocol tag')
        cfg.upstream_protocol = 'http3' if val[0] == UPSTREAM_PROTO_HTTP3 else 'http2'
    elif tag == TAG_ANTI_DPI:
        cfg.anti_dpi = _decode_bool_byte(val, 'anti_dpi')
    elif tag == TAG_CLIENT_RANDOM_PREFIX:
        cfg.client_random_prefix = val.decode('utf-8')
    elif tag == TAG_NAME:
        cfg.name = val.decode('utf-8')
    elif tag == TAG_DNS_UPSTREAMS:
        cfg.dns_upstreams = _decode_string_array(val)
    elif tag == TAG_SUBSCRIPTION_URL:
        cfg.subscription_url = val.decode('utf-8')
    elif tag == TAG_CLIENT_RANDOM_AUTH_KEY:
        cfg.client_random_auth_key = val.decode('utf-8')
    elif tag == TAG_TLS_PROFILE:
        if len(val) != 1 or val[0] not in BYTE_TO_TLS_PROFILE:
            raise TrustTunnelImportError('invalid tls_profile tag')
        cfg.tls_profile = BYTE_TO_TLS_PROFILE[val[0]]


def decode_deeplink(uri: str) -> tuple[DeepLinkProfile, list[int]]:
    """Validate and decode a tt://?... deep-link into (DeepLinkProfile, seen_tag_ids)."""
    trimmed = uri.strip()
    if not trimmed.startswith(DEEP_LINK_PREFIX):
        raise TrustTunnelImportError(f'deep link must start with {DEEP_LINK_PREFIX}')
    raw = validate_base64url_payload(trimmed[len(DEEP_LINK_PREFIX) :])

    cfg = DeepLinkProfile(
        version=0,
        has_ipv6=True,
        upstream_protocol='http2',
        tls_profile='chrome',
    )
    tags: list[int] = []
    pos = 0
    while pos < len(raw):
        tag, n_tag = decode_varint(raw, pos)
        pos += n_tag
        length, n_len = decode_varint(raw, pos)
        pos += n_len
        if length > len(raw) - pos:
            raise TrustTunnelImportError(f'truncated TLV value for tag 0x{tag:02X}')
        val = raw[pos : pos + length]
        pos += length
        if tag not in tags:
            tags.append(tag)
        _apply_decoded_tag(cfg, tag, val)

    if cfg.version > DEEP_LINK_MAX_VERSION:
        raise TrustTunnelImportError(f'unsupported deep link version: {cfg.version}')
    if cfg.subscription_url:
        if not cfg.subscription_url.startswith('https://'):
            raise TrustTunnelImportError('subscription_url must start with https://')
    elif not cfg.hostname or not cfg.addresses or not cfg.username or not cfg.password:
        raise TrustTunnelImportError('missing required deep link fields')
    return cfg, tags


def format_tag_list(tags: list[int]) -> str:
    """Format TLV tag integers as uppercase hex tokens (e.g. '0x00, 0x01, 0x08, 0x0F')."""
    return ', '.join(f'0x{tag:02X}' for tag in tags)


def open_deeplink_in_os(uri: str) -> None:
    """Invoke the registered OS URI handler for tt:// on Windows via os.startfile."""
    opener = getattr(os, 'startfile', None)
    if opener is None:
        raise TrustTunnelImportError('os.startfile is only available on Windows; use --print-only on this OS')
    opener(uri)


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description='Convert TrustTunnel .toml client configs into tt://? v2 deep-links and import them.'
    )
    parser.add_argument(
        '--dir',
        type=Path,
        default=Path('.'),
        help='Directory containing .toml client profiles (default: current working directory ".")',
    )
    parser.add_argument(
        '--glob',
        default='*.toml',
        help='Filename glob pattern inside --dir (default: "*.toml")',
    )
    parser.add_argument(
        '--auto',
        action='store_true',
        help='Send profiles sequentially with --delay pause instead of waiting for Enter',
    )
    parser.add_argument(
        '--delay',
        type=float,
        default=2.0,
        help='Pause in seconds between profiles in --auto mode (default: 2.0)',
    )
    parser.add_argument(
        '--print-only',
        action='store_true',
        help='Only print profile metadata, TLV tags, and tt://? URI to stdout without os.startfile',
    )
    return parser


def _load_batch_items(target_dir: Path, pattern: str) -> list[tuple[Path, DeepLinkProfile, str, list[int]]]:
    if not target_dir.is_dir():
        raise TrustTunnelImportError(f'directory not found: {target_dir}')
    files = sorted(p for p in target_dir.glob(pattern) if p.is_file() and not p.is_symlink())
    if not files:
        raise TrustTunnelImportError(f'no files matching {pattern!r} found in {target_dir}')
    batch: list[tuple[Path, DeepLinkProfile, str, list[int]]] = []
    for path in files:
        text = path.read_text(encoding='utf-8')
        profile = parse_toml_profile(text)
        uri, tags = encode_deeplink(profile)
        batch.append((path, profile, uri, tags))
    return batch


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)
    if args.delay < 0:
        parser.error('--delay must be >= 0')

    try:
        batch = _load_batch_items(args.dir.resolve(), args.glob)
    except (OSError, UnicodeDecodeError, TrustTunnelImportError) as exc:
        print(f'ERROR: {exc}', file=sys.stderr)
        return 1

    total = len(batch)
    for idx, (path, profile, uri, tags) in enumerate(batch, 1):
        label = profile.name or profile.hostname or path.stem
        tag_str = format_tag_list(tags)
        if args.print_only:
            print(f'# [{idx}/{total}] {label} ({path.name}) | tags: {tag_str}')
            print(uri)
            continue

        print(f'[{idx}/{total}] {label} ({path.name}) | proto={profile.upstream_protocol} | tags: {tag_str}')
        if not args.auto:
            input('Press Enter to open profile in TrustTunnel (Ctrl+C to abort)... ')
        try:
            open_deeplink_in_os(uri)
        except (OSError, TrustTunnelImportError) as exc:
            print(f'ERROR: failed to launch tt:// handler for {path.name}: {exc}', file=sys.stderr)
            return 1
        if args.auto and idx < total and args.delay > 0:
            time.sleep(args.delay)

    return 0


if __name__ == '__main__':
    raise SystemExit(main())
