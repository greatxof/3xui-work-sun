#!/bin/sh
set -eu

SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"

if [ "$(id -u)" -ne 0 ]; then
    echo "INSTALL_FAILED: root privileges required" >&2
    exit 1
fi

ARCH="$(uname -m)"
if [ "${ARCH}" != "x86_64" ] && [ "${ARCH}" != "aarch64" ]; then
    echo "INSTALL_FAILED: unsupported architecture '${ARCH}' (x86_64 or aarch64 required)" >&2
    exit 1
fi

if [ ! -f /etc/os-release ]; then
    echo "INSTALL_FAILED: missing /etc/os-release" >&2
    exit 1
fi

# Verify Debian 13 or Ubuntu 24.04/26.04 LTS explicitly without sourcing arbitrary shell code.
OS_SUPPORTED=0
if grep -Eq '^ID=debian$' /etc/os-release && grep -Eq '^VERSION_ID="?13"?$' /etc/os-release; then
    OS_SUPPORTED=1
elif grep -Eq '^ID=ubuntu$' /etc/os-release && grep -Eq '^VERSION_ID="?(24\.04|26\.04)"?$' /etc/os-release; then
    OS_SUPPORTED=1
fi
if [ "${OS_SUPPORTED}" -ne 1 ]; then
    echo "INSTALL_FAILED: Debian 13 (trixie), Ubuntu 24.04 LTS (noble), or Ubuntu 26.04 LTS (resolute) is required" >&2
    exit 1
fi

if ! command -v python3 >/dev/null 2>&1; then
    echo "INSTALL_FAILED: python3 is required" >&2
    exit 1
fi

exec python3 "${SCRIPT_DIR}/release/universal_installer.py" --repo-root "${SCRIPT_DIR}" "$@"
