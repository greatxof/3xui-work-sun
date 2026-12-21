#!/usr/bin/env python3
"""Canonical OS and CPU architecture contract for 3xui-work-sun.

Supported platforms:
  - Debian 13 (trixie) — amd64 (x86_64), arm64 (aarch64)
  - Ubuntu 24.04 LTS (noble) — amd64 (x86_64), arm64 (aarch64)
  - Ubuntu 26.04 LTS (resolute) — amd64 (x86_64), arm64 (aarch64)
"""
from dataclasses import dataclass
from pathlib import Path
import platform


SUPPORTED_OS: dict[tuple[str, str], str] = {
    ('debian', '13'): 'Debian 13 (trixie)',
    ('ubuntu', '24.04'): 'Ubuntu 24.04 LTS (noble)',
    ('ubuntu', '26.04'): 'Ubuntu 26.04 LTS (resolute)',
}

_MACHINE_TO_ARCH: dict[str, str] = {
    'x86_64': 'amd64',
    'amd64': 'amd64',
    'aarch64': 'arm64',
    'arm64': 'arm64',
}

_ARCH_ELF_MACHINE: dict[str, bytes] = {
    'amd64': b'\x3e\x00',
    'arm64': b'\xb7\x00',
}

_ARCH_XRAY_ARCHIVE: dict[str, str] = {
    'amd64': 'Xray-linux-64.zip',
    'arm64': 'Xray-linux-arm64-v8a.zip',
}


@dataclass(frozen=True)
class HostPlatform:
    os_id: str
    version_id: str
    codename: str
    pretty_name: str
    arch: str
    machine: str

    @property
    def is_debian(self) -> bool:
        return self.os_id == 'debian'

    @property
    def is_ubuntu(self) -> bool:
        return self.os_id == 'ubuntu'

    @property
    def xray_binary_name(self) -> str:
        return xray_binary_name(self.arch)

    @property
    def xray_archive_name(self) -> str:
        return xray_archive_name(self.arch)


def normalize_arch(machine: str | None = None) -> str:
    raw = (machine if machine is not None else platform.machine()).strip().lower()
    arch = _MACHINE_TO_ARCH.get(raw)
    if not arch:
        raise RuntimeError(
            f'unsupported CPU architecture {raw!r} (supported: x86_64/amd64, aarch64/arm64)'
        )
    return arch


def elf64_machine_bytes(arch: str) -> bytes:
    norm = normalize_arch(arch)
    return _ARCH_ELF_MACHINE[norm]


def xray_binary_name(arch: str | None = None) -> str:
    norm = normalize_arch(arch)
    return f'xray-linux-{norm}'


def xray_archive_name(arch: str | None = None) -> str:
    norm = normalize_arch(arch)
    return _ARCH_XRAY_ARCHIVE[norm]


def parse_os_release(text: str) -> dict[str, str]:
    info: dict[str, str] = {}
    for raw_line in (text or '').splitlines():
        line = raw_line.strip()
        if not line or line.startswith('#') or '=' not in line:
            continue
        key, val = line.split('=', 1)
        val = val.strip()
        if len(val) >= 2 and val[0] == val[-1] and val[0] in ('"', "'"):
            val = val[1:-1]
        info[key.strip()] = val
    return info


def read_os_release(path: Path = Path('/etc/os-release')) -> dict[str, str]:
    p = Path(path)
    if not p.is_file():
        raise RuntimeError(f'missing {p}')
    return parse_os_release(p.read_text(encoding='utf-8'))


def is_supported_os(os_id: str, version_id: str) -> bool:
    return (str(os_id or '').strip().lower(), str(version_id or '').strip()) in SUPPORTED_OS


def supported_os_description() -> str:
    return ', '.join(SUPPORTED_OS.values())


def validate_supported_host(
    *,
    os_release_path: Path = Path('/etc/os-release'),
    os_release_text: str | None = None,
    machine: str | None = None,
) -> HostPlatform:
    arch = normalize_arch(machine)
    raw_machine = (machine if machine is not None else platform.machine()).strip()
    info = (
        parse_os_release(os_release_text)
        if os_release_text is not None
        else read_os_release(os_release_path)
    )
    os_id = info.get('ID', '').strip().lower()
    version_id = info.get('VERSION_ID', '').strip()
    if not is_supported_os(os_id, version_id):
        raise RuntimeError(
            f'unsupported OS {os_id or "unknown"} {version_id or "unknown"}; '
            f'supported: {supported_os_description()}'
        )
    codename = info.get('VERSION_CODENAME', '').strip().lower()
    pretty = SUPPORTED_OS[(os_id, version_id)]
    return HostPlatform(
        os_id=os_id,
        version_id=version_id,
        codename=codename,
        pretty_name=pretty,
        arch=arch,
        machine=raw_machine,
    )
