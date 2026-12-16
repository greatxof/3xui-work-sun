#!/bin/sh
set -eu

CONFIRM_UNINSTALL=0
PURGE_DATA=0
CONFIRM_PURGE=0
PURGE_ACME=0
PURGE_BACKUPS=0

for arg in "$@"; do
    case "$arg" in
        --confirm-uninstall)
            CONFIRM_UNINSTALL=1
            ;;
        --purge-data)
            PURGE_DATA=1
            ;;
        --confirm-purge-data)
            CONFIRM_PURGE=1
            ;;
        --purge-acme)
            PURGE_ACME=1
            ;;
        --purge-backups)
            PURGE_BACKUPS=1
            ;;
        -h|--help)
            cat <<'EOF'
Usage: uninstall.sh --confirm-uninstall [--purge-data --confirm-purge-data [--purge-acme] [--purge-backups]]

Safe uninstall of 3xui-work-sun components and managed routes.
Data directories (/var/lib/3xui-pro-fork, /var/lib/3xui-work-sun) are preserved
unless BOTH --purge-data and --confirm-purge-data are supplied, and a final backup
is written under /var/backups/3xui-pro-fork before purge (unless --purge-backups is set).
ACME lineage (/var/lib/3xui-preview-acme) is preserved by default for clean reinstall
on the same domain; pass --purge-acme together with --purge-data to remove it too.
EOF
            exit 0
            ;;
        *)
            echo "UNINSTALL_REFUSED: unknown argument: $arg" >&2
            exit 1
            ;;
    esac
done

if [ "$(id -u)" -ne 0 ]; then
    echo "UNINSTALL_REFUSED: root privileges required" >&2
    exit 1
fi

if [ "$CONFIRM_UNINSTALL" -ne 1 ]; then
    echo "UNINSTALL_REFUSED: pass --confirm-uninstall to proceed safely" >&2
    exit 1
fi

if [ "$PURGE_DATA" -eq 1 ] && [ "$CONFIRM_PURGE" -ne 1 ]; then
    echo "UNINSTALL_REFUSED: --purge-data requires explicit --confirm-purge-data" >&2
    exit 1
fi

if [ "$PURGE_ACME" -eq 1 ] && { [ "$PURGE_DATA" -ne 1 ] || [ "$CONFIRM_PURGE" -ne 1 ]; }; then
    echo "UNINSTALL_REFUSED: --purge-acme requires --purge-data --confirm-purge-data" >&2
    exit 1
fi

if [ "$PURGE_BACKUPS" -eq 1 ] && { [ "$PURGE_DATA" -ne 1 ] || [ "$CONFIRM_PURGE" -ne 1 ]; }; then
    echo "UNINSTALL_REFUSED: --purge-backups requires --purge-data --confirm-purge-data" >&2
    exit 1
fi

for unit in \
    3xui-work-sun.service \
    3xui-work-sun-awg.service \
    3xui-work-sun-hy2-udp443.service \
    3xui-work-sun-tt-relay.service \
    3xui-pro-fork.service \
    3xui-pro-fork-awg.service \
    3xui-preview-xray.service \
    3xui-preview-renew.timer \
    3xui-preview-renew.service; do
    if command -v systemctl >/dev/null 2>&1; then
        systemctl disable --now "$unit" >/dev/null 2>&1 || true
    fi
    rm -f "/etc/systemd/system/${unit}"
done

if command -v systemctl >/dev/null 2>&1; then
    for tmpl in 'x-ui-openvpn@*.service' 'x-ui-trusttunnel@*.service'; do
        for inst in $(systemctl list-units --type=service --all "$tmpl" --no-legend 2>/dev/null | awk '{print $1}'); do
            systemctl disable --now "$inst" >/dev/null 2>&1 || true
        done
    done
fi
rm -f /etc/systemd/system/x-ui-openvpn@.service /etc/systemd/system/x-ui-trusttunnel@.service

if command -v nft >/dev/null 2>&1; then
    nft delete table inet xui_work_sun_hy2 >/dev/null 2>&1 || true
    nft delete table inet xui_trusttunnel >/dev/null 2>&1 || true
    nft delete table inet xui_trusttunnel_relay >/dev/null 2>&1 || true
    nft delete table ip6 xui_openvpn_nat >/dev/null 2>&1 || true
fi
rm -f /etc/nftables.d/3xui-work-sun.nft
rm -f /etc/sysctl.d/99-3xui-work-sun-ipv6.conf

if command -v systemctl >/dev/null 2>&1; then
    systemctl daemon-reload || true
fi

# Remove only our owned Nginx drop-in files without touching unrelated sites or stopping nginx.
rm -f /etc/nginx/conf.d/3xui-pro-fork-preview.conf
rm -f /etc/nginx/modules-enabled/99-3xui-preview-stream.conf
rm -f /etc/nginx/modules-enabled/99-3xui-ru-relay-stream.conf
if command -v nginx >/dev/null 2>&1 && command -v systemctl >/dev/null 2>&1; then
    if systemctl is-active --quiet nginx && nginx -t >/dev/null 2>&1; then
        systemctl reload nginx || true
    fi
fi

# Create final backup snapshot if purging data (unless --purge-backups).
if [ "$PURGE_DATA" -eq 1 ]; then
    FINAL_BACKUP=""
    if [ "$PURGE_BACKUPS" -ne 1 ]; then
        STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
        FINAL_BACKUP="/var/backups/3xui-pro-fork/uninstall-final-${STAMP}"
        mkdir -p -m 0700 "$FINAL_BACKUP"
        if [ -f /var/lib/3xui-pro-fork/x-ui.db ]; then
            if command -v python3 >/dev/null 2>&1; then
                python3 - <<'PY' /var/lib/3xui-pro-fork/x-ui.db "${FINAL_BACKUP}/x-ui.db"
import sqlite3, sys
from contextlib import closing
src_p, dst_p = sys.argv[1], sys.argv[2]
with closing(sqlite3.connect(f'file:{src_p}?mode=ro', uri=True)) as src, closing(sqlite3.connect(dst_p)) as dst:
    src.backup(dst)
    if dst.execute('PRAGMA integrity_check').fetchall() != [('ok',)]:
        raise SystemExit('final backup SQLite integrity check failed')
PY
            else
                cp -p /var/lib/3xui-pro-fork/x-ui.db "${FINAL_BACKUP}/x-ui.db"
            fi
            chmod 0600 "${FINAL_BACKUP}/x-ui.db"
        fi
        if [ -d /var/lib/3xui-work-sun ]; then
            cp -rp /var/lib/3xui-work-sun "${FINAL_BACKUP}/3xui-work-sun" || true
        fi
        if [ -d /etc/3xui-work-sun ]; then
            cp -rp /etc/3xui-work-sun "${FINAL_BACKUP}/etc-3xui-work-sun" || true
        fi
    fi
    rm -rf \
        /var/lib/3xui-pro-fork \
        /var/lib/3xui-work-sun \
        /var/log/3xui-work-sun \
        /var/log/3xui-pro-fork \
        /etc/3xui-work-sun \
        /etc/x-ui/openvpn \
        /etc/x-ui/trusttunnel \
        /root/h2flow-client-bundle.json \
        /root/starter-openvpn.ovpn \
        /root/starter-trusttunnel.toml \
        /root/cascade-trusttunnel
    if [ "$PURGE_BACKUPS" -eq 1 ]; then
        rm -rf /var/backups/3xui-pro-fork /root/backups/3xui-work-sun
    fi
    if [ "$PURGE_ACME" -eq 1 ]; then
        rm -rf /var/lib/3xui-preview-acme
        if [ "$PURGE_BACKUPS" -eq 1 ]; then
            echo "UNINSTALL_PURGED: all data, backups, and ACME lineage removed"
        else
            echo "UNINSTALL_PURGED: final backup saved at ${FINAL_BACKUP} (ACME lineage removed)"
        fi
    else
        if [ "$PURGE_BACKUPS" -eq 1 ]; then
            echo "UNINSTALL_PURGED: all data and backups removed (ACME lineage preserved)"
        else
            echo "UNINSTALL_PURGED: final backup saved at ${FINAL_BACKUP}"
        fi
    fi
fi

rm -f /usr/local/bin/3xui-work-sun /usr/local/sbin/openvpn-errorfree /usr/local/sbin/trusttunnel-endpoint
rm -rf /opt/3xui-work-sun /opt/3xui-pro-fork /var/www/3xui-work-sun /var/www/3xui-pro-fork

echo "UNINSTALL_COMPLETE: owned 3xui-work-sun units and runtime paths removed cleanly"
