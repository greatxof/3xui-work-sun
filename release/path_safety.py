#!/usr/bin/env python3
"""Canonical path and executable sanitization helpers to prevent path/command injection."""
import os
from pathlib import Path
import tempfile


ALLOWED_XRAY_BIN_NAMES = frozenset({
    'xray',
    'xray-linux-amd64',
    'xray-linux-arm64',
    'xray.exe',
    'xray-test-bin',
})

_STATIC_ALLOWED_ROOTS = (
    '/opt/3xui-pro-fork',
    '/opt/3xui-work-sun',
    '/usr/local/x-ui',
    '/etc/x-ui',
    '/etc/nginx',
    '/etc/sysctl.d',
    '/etc/nftables.d',
    '/etc/3xui-work-sun',
    '/etc/systemd/system',
    '/var/lib/3xui-work-sun',
    '/var/lib/3xui-pro-fork',
    '/var/lib/3xui-preview-acme',
    '/var/log/3xui-work-sun',
    '/var/www/3xui-work-sun',
    '/var/backups/3xui-pro-fork',
    '/var/backups/3xui-work-sun',
    '/run',
    '/var/run',
    '/root',
)


def default_allowed_roots() -> tuple[str, ...]:
    """Return canonicalized allowlisted base directories for runtime and test paths."""
    raw_roots = list(_STATIC_ALLOWED_ROOTS) + [tempfile.gettempdir(), os.getcwd()]
    seen: list[str] = []
    for item in raw_roots:
        real = os.path.realpath(item)
        if real not in seen:
            seen.append(real)
    return tuple(seen)


def safe_confined_path(
    path: Path | str,
    *,
    allowed_roots: tuple[Path | str, ...] | None = None,
) -> Path:
    """Canonicalize path via realpath and verify containment inside an allowlisted directory."""
    raw = os.fspath(path)
    if not raw or '\x00' in raw:
        raise ValueError(f'unsafe empty or NUL path: {raw!r}')
    resolved = os.path.realpath(raw)
    roots = (
        tuple(os.path.realpath(os.fspath(r)) for r in allowed_roots)
        if allowed_roots is not None
        else default_allowed_roots()
    )
    res_cmp = os.path.normcase(resolved) if os.name == 'nt' else resolved
    for base_dir in roots:
        base_cmp = os.path.normcase(base_dir) if os.name == 'nt' else base_dir
        prefix = base_cmp if base_cmp.endswith(os.sep) else (base_cmp + os.sep)
        if res_cmp == base_cmp or res_cmp.startswith(prefix):
            return Path(resolved)
    raise ValueError(f'path {raw!r} is outside allowed directories')


def safe_socket_or_file_path(
    path: Path | str,
    *,
    allowed_roots: tuple[Path | str, ...] | None = None,
) -> Path:
    """Confine a Unix domain socket or regular config file path under allowlisted roots."""
    return safe_confined_path(path, allowed_roots=allowed_roots)


def safe_xray_binary_path(
    path: Path | str,
    *,
    allowed_roots: tuple[Path | str, ...] | None = None,
) -> Path:
    """Validate canonical Xray binary path confinement, non-symlink status, and filename allowlist."""
    resolved = safe_confined_path(path, allowed_roots=allowed_roots)
    if resolved.name not in ALLOWED_XRAY_BIN_NAMES:
        raise ValueError(f'unsupported Xray binary filename: {resolved.name!r}')
    if resolved.is_symlink():
        raise ValueError(f'refusing symlink Xray binary path: {resolved!r}')
    return resolved
