"""Verify Debian 13 APT-signed Nginx packages used by the public candidate."""
import re
import subprocess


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


def is_supported_version(version):
    """Return True if *version* is a Debian 13 Nginx 1.26.x security build >= MIN_VERSION."""
    if not isinstance(version, str):
        return False
    match = _DEBIAN13_NGINX_RE.fullmatch(version.strip())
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


def missing():
    """Return list of missing required Nginx packages; fail closed on unsupported versions."""
    absent = []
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
        elif result.returncode or status != 'installed' or not is_supported_version(version):
            raise RuntimeError(
                f'{name}: expected installed Debian 13 package >= {MIN_VERSION} '
                f'(got {version or status!r}); no automatic replacement'
            )
    return absent
