#!/bin/sh
set -eu

SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"

if [ "$(id -u)" -ne 0 ]; then
    echo "INSTALL_FAILED: root privileges required" >&2
    exit 1
fi

if [ "$(uname -m)" != "x86_64" ]; then
    echo "INSTALL_FAILED: Debian 13 amd64 (x86_64) required" >&2
    exit 1
fi

if [ ! -f /etc/os-release ]; then
    echo "INSTALL_FAILED: missing /etc/os-release" >&2
    exit 1
fi

# Verify Debian 13 explicitly without sourcing arbitrary shell code.
if ! grep -Eq '^ID=debian$' /etc/os-release || ! grep -Eq '^VERSION_ID="?13"?$' /etc/os-release; then
    echo "INSTALL_FAILED: Debian 13 (trixie) is required" >&2
    exit 1
fi

if ! command -v python3 >/dev/null 2>&1; then
    echo "INSTALL_FAILED: python3 is required" >&2
    exit 1
fi

exec python3 "${SCRIPT_DIR}/release/universal_installer.py" --repo-root "${SCRIPT_DIR}" "$@"
