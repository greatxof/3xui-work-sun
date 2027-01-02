#!/bin/sh
set -eu

CONFIRM_UNINSTALL=0
PURGE_DATA=0
CONFIRM_PURGE=0
PURGE_ACME=0
PURGE_BACKUPS=0
DRY_RUN=0

ROOT_PREFIX="${XUI_UNINSTALL_ROOT:-}"
if [ -n "$ROOT_PREFIX" ]; then
    case "$ROOT_PREFIX" in
        *..*)
            echo "UNINSTALL_REFUSED: unsafe XUI_UNINSTALL_ROOT path traversal" >&2
            exit 1
            ;;
    esac
    ROOT_PREFIX="${ROOT_PREFIX%/}"
fi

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
        --dry-run)
            DRY_RUN=1
            ;;
        -h|--help)
            cat <<'EOF'
Usage: uninstall.sh --confirm-uninstall [--purge-data --confirm-purge-data [--purge-acme] [--purge-backups]] [--dry-run]

Safe uninstall of 3xui-work-sun components, nftables tables, and managed routes.
Data directories (/var/lib/3xui-work-sun, /etc/x-ui) are preserved
unless BOTH --purge-data and --confirm-purge-data are supplied, and a final backup
is written under /var/backups/3xui-work-sun before purge (unless --purge-backups is set).
ACME lineage (/var/lib/3xui-preview-acme) is preserved by default for clean reinstall
on the same domain; pass --purge-acme together with --purge-data to remove it too.
Pass --dry-run to inspect the validated uninstall plan without mutating the host.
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

if [ "$DRY_RUN" -eq 1 ]; then
    echo "UNINSTALL_DRY_RUN: validated arguments (purge_data=${PURGE_DATA}, purge_acme=${PURGE_ACME}, purge_backups=${PURGE_BACKUPS})"
    echo "UNINSTALL_DRY_RUN: would disable and remove managed systemd units, x-ui-openvpn@*.service, and x-ui-trusttunnel@*.service instances"
    echo "UNINSTALL_DRY_RUN: would delete nftables tables inet xui_work_sun, inet xui_work_sun_hy2, inet xui_trusttunnel, inet xui_trusttunnel_relay, inet xui_openvpn, ip/ip6 xui_openvpn_nat, dynamic inet xui_awg*, and kernel links xui-awg*"
    echo "UNINSTALL_DRY_RUN: would remove managed Nginx drop-ins and reload nginx if active"
    if [ "$PURGE_DATA" -eq 1 ]; then
        if [ "$PURGE_BACKUPS" -eq 1 ]; then
            echo "UNINSTALL_DRY_RUN: would purge data directories, /etc/x-ui, cascade bundles, and all backup roots"
        else
            echo "UNINSTALL_DRY_RUN: would write final SQLite backup under /var/backups/3xui-work-sun and purge data directories, /etc/x-ui, access card, and cascade bundles"
        fi
        if [ "$PURGE_ACME" -eq 1 ]; then
            echo "UNINSTALL_DRY_RUN: would remove /var/lib/3xui-preview-acme (--purge-acme)"
        else
            echo "UNINSTALL_DRY_RUN: would preserve /var/lib/3xui-preview-acme"
        fi
    else
        echo "UNINSTALL_DRY_RUN: would preserve data directories and /var/lib/3xui-preview-acme"
    fi
    echo "UNINSTALL_DRY_RUN: would remove binaries and runtime trees under /opt/3xui-work-sun, /opt/3xui-pro-fork, /var/www/3xui-work-sun, /var/www/3xui-pro-fork"
    exit 0
fi

for unit in \
    3xui-work-sun.service \
    3xui-work-sun-awg.service \
    3xui-work-sun-hy2-udp443.service \
    3xui-work-sun-tt-relay.service \
    3xui-work-sun-reverse-bridge.service \
    3xui-pro-fork.service \
    3xui-pro-fork-awg.service \
    3xui-preview-xray.service \
    3xui-preview-renew.timer \
    3xui-preview-renew.service; do
    if command -v systemctl >/dev/null 2>&1; then
        systemctl disable --now "$unit" >/dev/null 2>&1 || true
    fi
    rm -f \
        "${ROOT_PREFIX}/etc/systemd/system/${unit}" \
        "${ROOT_PREFIX}/etc/systemd/system/multi-user.target.wants/${unit}" \
        "${ROOT_PREFIX}/etc/systemd/system/timers.target.wants/${unit}"
done

if command -v systemctl >/dev/null 2>&1; then
    for tmpl in 'x-ui-openvpn@*.service' 'x-ui-trusttunnel@*.service'; do
        for inst in $(systemctl list-units --plain --type=service --all "$tmpl" --no-legend 2>/dev/null | awk '{print $1}'); do
            case "$inst" in
                x-ui-openvpn@*.service|x-ui-trusttunnel@*.service)
                    systemctl disable --now "$inst" >/dev/null 2>&1 || true
                    ;;
            esac
        done
    done
fi

for wants_link in \
    "${ROOT_PREFIX}"/etc/systemd/system/multi-user.target.wants/x-ui-openvpn@*.service \
    "${ROOT_PREFIX}"/etc/systemd/system/multi-user.target.wants/x-ui-trusttunnel@*.service; do
    if [ -e "$wants_link" ] || [ -L "$wants_link" ]; then
        inst_name="$(basename "$wants_link")"
        if command -v systemctl >/dev/null 2>&1; then
            systemctl disable --now "$inst_name" >/dev/null 2>&1 || true
        fi
        rm -f "$wants_link"
    fi
done
rm -f "${ROOT_PREFIX}/etc/systemd/system/x-ui-openvpn@.service" \
      "${ROOT_PREFIX}/etc/systemd/system/x-ui-trusttunnel@.service" \
      "${ROOT_PREFIX}/etc/systemd/system/3xui-work-sun-firewall.service" \
      "${ROOT_PREFIX}/etc/systemd/system/3xui-work-sun-hy2-udp443.service"
if command -v systemctl >/dev/null 2>&1; then
    systemctl disable --now 3xui-work-sun-firewall.service 3xui-work-sun-hy2-udp443.service >/dev/null 2>&1 || true
fi

if command -v nft >/dev/null 2>&1; then
    nft delete table inet xui_work_sun >/dev/null 2>&1 || true
    nft delete table inet xui_work_sun_hy2 >/dev/null 2>&1 || true
    nft delete table inet xui_trusttunnel >/dev/null 2>&1 || true
    nft delete table inet xui_trusttunnel_relay >/dev/null 2>&1 || true
    nft delete table inet xui_openvpn >/dev/null 2>&1 || true
    nft delete table ip xui_openvpn_nat >/dev/null 2>&1 || true
    nft delete table ip6 xui_openvpn_nat >/dev/null 2>&1 || true
    for awg_tbl in $(nft list tables 2>/dev/null | awk '$1 == "table" && $2 == "inet" && $3 ~ /^xui_awg[0-9]+$/ {print $3}'); do
        nft delete table inet "$awg_tbl" >/dev/null 2>&1 || true
    done
fi

for ipt_bin in iptables ip6tables; do
    if command -v "$ipt_bin" >/dev/null 2>&1; then
        for tbl in filter nat; do
            "$ipt_bin" -t "$tbl" -S 2>/dev/null | awk '/^-A / && (/--comment "?(3xui-work-sun|ovpn-[0-9]+|tt-[0-9]+)"?/ || (/--dport 443/ && /REDIRECT/ && /--to-ports 24443/)) { print }' | while IFS= read -r rule_line; do
                del_line="${rule_line#-A }"
                # shellcheck disable=SC2086
                "$ipt_bin" -t "$tbl" -D $del_line >/dev/null 2>&1 || true
            done
        done
    fi
done

if command -v ufw >/dev/null 2>&1; then
    if ufw status 2>/dev/null | grep -q 'Status: active'; then
        ufw status numbered 2>/dev/null | awk '
            /^\[[[:space:]]*[0-9]+\]/ && /# (3xui-work-sun|ovpn-[0-9]+|tt-[0-9]+)/ {
                gsub(/^\[[[:space:]]*/, "", $0);
                sub(/\].*$/, "", $0);
                print $0;
            }
        ' | sort -rn | while IFS= read -r rule_num; do
            ufw --force delete "$rule_num" >/dev/null 2>&1 || true
        done
    fi
fi

if command -v ip >/dev/null 2>&1; then
    for awg_if in $(ip -o link show 2>/dev/null | awk -F': ' '{print $2}' | awk -F'@' '{print $1}' | grep -E '^(xui-awg|tun-ovpn-)[0-9]+$' || true); do
        ip link delete dev "$awg_if" >/dev/null 2>&1 || true
    done
fi

rm -f "${ROOT_PREFIX}/etc/nftables.d/3xui-work-sun.nft"
rm -f "${ROOT_PREFIX}/etc/3xui-work-sun/hy2-udp443.nft"
rm -f "${ROOT_PREFIX}/etc/sysctl.d/99-3xui-work-sun-ipv6.conf"
rm -f "${ROOT_PREFIX}/etc/sysctl.d/90-3xui-work-sun.conf"

if command -v systemctl >/dev/null 2>&1; then
    systemctl daemon-reload >/dev/null 2>&1 || true
    systemctl reset-failed >/dev/null 2>&1 || true
fi

# Remove only our owned Nginx drop-in files without touching unrelated sites or stopping nginx.
rm -f "${ROOT_PREFIX}/etc/nginx/conf.d/3xui-pro-fork-preview.conf"
rm -f "${ROOT_PREFIX}/etc/nginx/conf.d/3xui-work-sun-preview.conf"
rm -f "${ROOT_PREFIX}/etc/nginx/modules-enabled/99-3xui-preview-stream.conf"
rm -f "${ROOT_PREFIX}/etc/nginx/modules-enabled/99-3xui-ru-relay-stream.conf"
if command -v nginx >/dev/null 2>&1 && command -v systemctl >/dev/null 2>&1; then
    if systemctl is-active --quiet nginx; then
        if nginx -t >/dev/null 2>&1; then
            systemctl reload nginx || true
        else
            echo "UNINSTALL_WARN: nginx -t failed after drop-in removal; inspect unrelated nginx configs" >&2
        fi
    fi
fi

# Create final backup snapshot if purging data (unless --purge-backups).
if [ "$PURGE_DATA" -eq 1 ]; then
    FINAL_BACKUP=""
    if [ "$PURGE_BACKUPS" -ne 1 ]; then
        STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
        FINAL_BACKUP="${ROOT_PREFIX}/var/backups/3xui-work-sun/uninstall-final-${STAMP}"
        mkdir -p "$FINAL_BACKUP"
        chmod 0700 "$FINAL_BACKUP"
        SRC_DB=""
        if [ -f "${ROOT_PREFIX}/var/lib/3xui-work-sun/x-ui.db" ]; then
            SRC_DB="${ROOT_PREFIX}/var/lib/3xui-work-sun/x-ui.db"
        elif [ -f "${ROOT_PREFIX}/var/lib/3xui-pro-fork/x-ui.db" ]; then
            SRC_DB="${ROOT_PREFIX}/var/lib/3xui-pro-fork/x-ui.db"
        fi
        if [ -n "$SRC_DB" ]; then
            if command -v python3 >/dev/null 2>&1; then
                python3 - "$SRC_DB" "${FINAL_BACKUP}/x-ui.db" <<'PY'
import sqlite3, sys
from contextlib import closing
src_p, dst_p = sys.argv[1], sys.argv[2]
with closing(sqlite3.connect(f'file:{src_p}?mode=ro', uri=True)) as src, closing(sqlite3.connect(dst_p)) as dst:
    src.backup(dst)
    if dst.execute('PRAGMA integrity_check').fetchall() != [('ok',)]:
        raise SystemExit('final backup SQLite integrity check failed')
PY
            elif command -v sqlite3 >/dev/null 2>&1; then
                sqlite3 "$SRC_DB" ".backup '${FINAL_BACKUP}/x-ui.db'"
            else
                cp -p "$SRC_DB" "${FINAL_BACKUP}/x-ui.db"
            fi
            chmod 0600 "${FINAL_BACKUP}/x-ui.db"
        fi
        if [ -d "${ROOT_PREFIX}/var/lib/3xui-work-sun" ]; then
            cp -rp "${ROOT_PREFIX}/var/lib/3xui-work-sun" "${FINAL_BACKUP}/3xui-work-sun" || true
            rm -f "${FINAL_BACKUP}/3xui-work-sun/x-ui.db-wal" "${FINAL_BACKUP}/3xui-work-sun/x-ui.db-shm"
            if [ -f "${FINAL_BACKUP}/x-ui.db" ]; then
                cp -p "${FINAL_BACKUP}/x-ui.db" "${FINAL_BACKUP}/3xui-work-sun/x-ui.db" || true
            fi
        fi
        if [ -d "${ROOT_PREFIX}/etc/3xui-work-sun" ]; then
            cp -rp "${ROOT_PREFIX}/etc/3xui-work-sun" "${FINAL_BACKUP}/etc-3xui-work-sun" || true
        fi
    fi
    rm -rf \
        "${ROOT_PREFIX}/var/lib/3xui-pro-fork" \
        "${ROOT_PREFIX}/var/lib/3xui-work-sun" \
        "${ROOT_PREFIX}/var/log/3xui-work-sun" \
        "${ROOT_PREFIX}/var/log/3xui-pro-fork" \
        "${ROOT_PREFIX}/var/log/x-ui" \
        "${ROOT_PREFIX}/etc/3xui-work-sun" \
        "${ROOT_PREFIX}/etc/x-ui/openvpn" \
        "${ROOT_PREFIX}/etc/x-ui/trusttunnel" \
        "${ROOT_PREFIX}/etc/x-ui" \
        "${ROOT_PREFIX}/root/3xui-work-sun-access.txt" \
        "${ROOT_PREFIX}/root/h2flow-client-bundle.json" \
        "${ROOT_PREFIX}/root/starter-openvpn.ovpn" \
        "${ROOT_PREFIX}/root/starter-trusttunnel.toml" \
        "${ROOT_PREFIX}/root/cascade-trusttunnel" \
        "${ROOT_PREFIX}/root/exit-cascade-bundle.json" \
        "${ROOT_PREFIX}/root/de-cascade-bundle.json"
    for rev_kit in "${ROOT_PREFIX}"/root/reverse-bridge-*; do
        if [ -e "$rev_kit" ] && [ ! -L "$rev_kit" ]; then
            rm -rf "$rev_kit"
        fi
    done
    if [ "$PURGE_BACKUPS" -eq 1 ]; then
        rm -rf \
            "${ROOT_PREFIX}/var/backups/3xui-pro-fork" \
            "${ROOT_PREFIX}/var/backups/3xui-work-sun" \
            "${ROOT_PREFIX}/root/backups/3xui-work-sun"
    fi
    if [ "$PURGE_ACME" -eq 1 ]; then
        rm -rf "${ROOT_PREFIX}/var/lib/3xui-preview-acme"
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

rm -f \
    "${ROOT_PREFIX}/usr/local/bin/3xui-work-sun" \
    "${ROOT_PREFIX}/usr/local/sbin/openvpn-errorfree" \
    "${ROOT_PREFIX}/usr/local/sbin/trusttunnel-endpoint"
rm -rf \
    "${ROOT_PREFIX}/opt/3xui-work-sun" \
    "${ROOT_PREFIX}/opt/3xui-pro-fork" \
    "${ROOT_PREFIX}/var/www/3xui-work-sun" \
    "${ROOT_PREFIX}/var/www/3xui-pro-fork"

echo "UNINSTALL_COMPLETE: owned 3xui-work-sun units and runtime paths removed cleanly"
