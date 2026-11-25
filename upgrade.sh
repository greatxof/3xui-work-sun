#!/bin/sh
set -eu

SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"

if [ "$(id -u)" -ne 0 ]; then
    echo "SAFE_UPDATE_ABORTED: root privileges required" >&2
    exit 1
fi

if ! command -v python3 >/dev/null 2>&1; then
    echo "SAFE_UPDATE_ABORTED: python3 is required" >&2
    exit 1
fi

exec python3 "${SCRIPT_DIR}/release/safe_updater.py" "$@"
