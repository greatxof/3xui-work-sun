"""Anti-16KB XHTTP hardening defaults and endpoint-path helpers (pure, no I/O)."""
from __future__ import annotations

import copy
import re
import secrets

DEFAULT_LEGACY_XHTTP_PATH = '/xhttp/'
XHTTP_PATH_RE = re.compile(r'^/[A-Za-z0-9/_-]+/$')
RANDOM_XHTTP_PATH_RE = re.compile(r'^/assets/stream-[0-9a-f]{12}/$')

# Server-side padding/keep-alive knobs that break fixed-size (16 KB) traffic signatures.
ANTI_16KB_SERVER = {
    'xPaddingBytes': '100-1000',
    'scStreamUpServerSecs': '20-80',
}
# Multiplexing knobs: randomized ranges (Xray picks a value per connection).
ANTI_16KB_XMUX = {
    'maxConcurrency': '16-32',
    'hMaxRequestTimes': '600-900',
    'hMaxReusableSecs': '1800-3000',
}

XHTTP_MODES = ('auto', 'packet-up', 'stream-up', 'stream-one')
# Modes validated behind the managed Nginx grpc_pass location.
NGINX_COMPATIBLE_MODES = ('auto', 'packet-up', 'stream-up')
MIN_NGINX_TIMEOUT_SECS = 300


class XhttpHardeningError(ValueError):
    """Raised for an invalid XHTTP path/mode or an Nginx location that cannot carry XHTTP."""


def generate_xhttp_path() -> str:
    """Return a random endpoint such as /assets/stream-<12hex>/."""
    return f'/assets/stream-{secrets.token_hex(6)}/'


def validate_xhttp_path(path: str) -> str:
    if not isinstance(path, str) or not XHTTP_PATH_RE.fullmatch(path):
        raise XhttpHardeningError(f'invalid XHTTP path: {path!r}')
    return path


def is_legacy_path(path: str) -> bool:
    return path == DEFAULT_LEGACY_XHTTP_PATH


def check_nginx_mode(mode: str | None) -> str:
    """Return the effective mode if it can run behind the managed Nginx vhost."""
    eff = mode or 'auto'
    if eff not in XHTTP_MODES:
        raise XhttpHardeningError(f'unknown XHTTP mode: {eff!r}')
    if eff not in NGINX_COMPATIBLE_MODES:
        raise XhttpHardeningError(f'XHTTP mode {eff!r} is not validated behind Nginx')
    return eff


def apply_anti_16kb(xhttp: dict | None, mode: str | None = None) -> dict:
    """Return a copy of xhttpSettings with anti-16KB defaults filled in.

    Operator-provided values always win; only missing keys are populated.
    ``scStreamUpServerSecs`` only matters for stream-up/auto, so it is skipped
    for packet-up.
    """
    out = copy.deepcopy(xhttp) if isinstance(xhttp, dict) else {}
    eff_mode = check_nginx_mode(mode or out.get('mode'))
    out.setdefault('mode', eff_mode)
    for key, value in ANTI_16KB_SERVER.items():
        if key == 'scStreamUpServerSecs' and eff_mode == 'packet-up':
            continue
        out.setdefault(key, value)
    xmux = out.get('xmux')
    merged = dict(ANTI_16KB_XMUX)
    if isinstance(xmux, dict):
        merged.update(xmux)
    out['xmux'] = merged
    return out


def nginx_location_carries_xhttp(config_text: str, path: str) -> bool:
    """True when a managed Nginx location for ``path`` is a long-lived unbuffered gRPC pass."""
    validate_xhttp_path(path)
    match = re.search(r'location\s+\^~\s+' + re.escape(path) + r'\s*\{(?P<body>[^}]*)\}', config_text)
    if not match:
        return False
    body = match.group('body')
    if 'grpc_pass' not in body or not re.search(r'client_max_body_size\s+0\s*;', body):
        return False
    for directive in ('grpc_read_timeout', 'grpc_send_timeout'):
        found = re.search(directive + r'\s+(\d+)s\s*;', body)
        if not found or int(found.group(1)) < MIN_NGINX_TIMEOUT_SECS:
            return False
    return True
