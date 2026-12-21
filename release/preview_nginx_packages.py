"""Verify APT-signed Nginx packages for Debian 13 and Ubuntu 24.04/26.04 LTS."""
from functools import lru_cache
from pathlib import Path
import re
import shutil
import subprocess

try:
    import host_platform
except ImportError:  # pragma: no cover
    from release import host_platform


MIN_VERSION = '1.26.3-3+deb13u11'
VERSION = f'{MIN_VERSION}+'
SOURCE = 'debian13-apt-signed'
REQUIRED_PACKAGES = (
    'nginx',
    'nginx-common',
    'libnginx-mod-stream',
)
_DEBIAN13_NGINX_RE = re.compile(
    r'^1\.26\.(\d+)-(\d+)(?:\+deb13u(\d+))?(?:\+b\d+)?$'
)
_UBUNTU24_NGINX_RE = re.compile(
    r'^1\.24\.(\d+)-(\d+)ubuntu(\d+(?:\.\d+)*)$'
)
_UBUNTU26_NGINX_RE = re.compile(
    r'^1\.(2[6-9]|[3-9]\d)\.(\d+)-(\d+)ubuntu(\d+(?:\.\d+)*)$'
)
_NGINX_VER_RE = re.compile(r'nginx/(\d+)\.(\d+)\.(\d+)')


def _detect_os_tuple(os_release_path: Path = Path('/etc/os-release')) -> tuple[str, str]:
    try:
        info = host_platform.read_os_release(os_release_path)
        return info.get('ID', '').strip().lower(), info.get('VERSION_ID', '').strip()
    except RuntimeError:
        return ('debian', '13')


def is_supported_version(version, *, os_id: str | None = None, version_id: str | None = None):
    """Return True if *version* satisfies the APT security floor for the target OS."""
    if not isinstance(version, str):
        return False
    ver = version.strip()
    if os_id is None or version_id is None:
        det_os, det_ver = _detect_os_tuple()
        os_id = os_id or det_os
        version_id = version_id or det_ver

    os_key = (str(os_id).strip().lower(), str(version_id).strip())
    if os_key == ('ubuntu', '24.04'):
        return bool(_UBUNTU24_NGINX_RE.fullmatch(ver))
    if os_key == ('ubuntu', '26.04'):
        return bool(_UBUNTU26_NGINX_RE.fullmatch(ver))

    # Default / Debian 13 (trixie) security floor.
    match = _DEBIAN13_NGINX_RE.fullmatch(ver)
    if not match:
        return False
    patch = int(match.group(1))
    debian_rev = int(match.group(2))
    deb13_update = int(match.group(3)) if match.group(3) is not None else -1
    if patch > 3:
        return deb13_update >= 0 or debian_rev >= 1
    if patch < 3:
        return False
    if debian_rev > 3:
        return True
    if debian_rev < 3:
        return False
    return deb13_update >= 11


def parse_nginx_version(version_output: str) -> tuple[int, int, int] | None:
    """Parse `(major, minor, patch)` from `nginx -v` output."""
    match = _NGINX_VER_RE.search(version_output or '')
    if not match:
        return None
    return (int(match.group(1)), int(match.group(2)), int(match.group(3)))


@lru_cache(maxsize=1)
def detect_nginx_version() -> tuple[int, int, int] | None:
    """Probe local `nginx -v` and return `(major, minor, patch)` or None if unavailable."""
    nginx_bin = shutil.which('nginx') or ('/usr/sbin/nginx' if Path('/usr/sbin/nginx').is_file() else None)
    if not nginx_bin:
        return None
    try:
        res = subprocess.run(
            [nginx_bin, '-v'],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    return parse_nginx_version((res.stderr or '') + '\n' + (res.stdout or ''))


def supports_http2_directive(version: tuple[int, int, int] | None = None) -> bool:
    """Return True if Nginx supports standalone `http2 on;` (>= 1.25.1).

    Defaults to True when Nginx is not yet installed on the host (e.g. unit tests
    on non-Linux dev machines or Debian 13 / Ubuntu 26.04).
    """
    ver = version if version is not None else detect_nginx_version()
    if ver is None:
        return True
    return ver >= (1, 25, 1)


def missing(*, os_id: str | None = None, version_id: str | None = None):
    """Return list of missing required Nginx packages; fail closed on unsupported versions."""
    absent = []
    if os_id is None or version_id is None:
        det_os, det_ver = _detect_os_tuple()
        os_id = os_id or det_os
        version_id = version_id or det_ver
    for name in REQUIRED_PACKAGES:
        result = subprocess.run(
            ['dpkg-query', '-W', '-f=${db:Status-Status}\t${Version}', name],
            capture_output=True,
            text=True,
            timeout=10,
        )
        status, _, version = result.stdout.partition('\t')
        if result.returncode == 1 and not status:
            absent.append(name)
        elif result.returncode or status != 'installed' or not is_supported_version(
            version, os_id=os_id, version_id=version_id
        ):
            raise RuntimeError(
                f'{name}: unsupported Nginx package version for {os_id} {version_id} '
                f'(got {version or status!r}); no automatic replacement'
            )
    return absent
