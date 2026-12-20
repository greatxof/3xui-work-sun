#!/usr/bin/env bash
# Public one-line bootstrap installer and in-place upgrader for 3xui-work-sun.
set -euo pipefail

REPO_OWNER="greatxof"
REPO_NAME="3xui-work-sun"
REPO_URL="https://github.com/${REPO_OWNER}/${REPO_NAME}.git"
ARCHIVE_BASE="https://github.com/${REPO_OWNER}/${REPO_NAME}/archive"

OPT_WORK_SUN="/opt/3xui-work-sun"
DATA_DIR="/var/lib/3xui-work-sun"
LOG_DIR="/var/log/3xui-work-sun"
INSTALL_LOG="${LOG_DIR}/install.log"
ACCESS_CARD_OUT="/root/3xui-work-sun-access.txt"
WRAPPER_BIN="/usr/local/bin/3xui-work-sun"
OVPN_BIN="/usr/local/sbin/openvpn-errorfree"
OVPN_DIR="/etc/x-ui/openvpn"
TT_BIN="/usr/local/sbin/trusttunnel-endpoint"
TT_DIR="/etc/x-ui/trusttunnel"
SYSTEMD_DIR="/etc/systemd/system"
DEFAULT_H2FLOW_PORT="10443"
DEFAULT_OPENVPN_PORT="41194"
DEFAULT_TRUSTTUNNEL_PORT="28443"
DEFAULT_WEB_SITE="xonix"
DEFAULT_BUNDLE_OUT="/root/h2flow-client-bundle.json"
DEFAULT_OVPN_OUT="/root/starter-openvpn.ovpn"
DEFAULT_TT_OUT="/root/starter-trusttunnel.toml"

MODE="install"
CORE_PROFILE="jolymmiles-h2flow"
CORE_EXPLICIT=0
WITH_H2FLOW=1
H2FLOW_EXPLICIT=0
WITH_OPENVPN=1
OPENVPN_EXPLICIT=0
ENSURE_OPENVPN=0
WITH_TRUSTTUNNEL=1
TRUSTTUNNEL_EXPLICIT=0
ENSURE_TRUSTTUNNEL=0
NO_STARTER_INBOUNDS=0
REALITY_MODE="auto"
H2FLOW_PORT="${DEFAULT_H2FLOW_PORT}"
OPENVPN_PORT="${DEFAULT_OPENVPN_PORT}"
OPENVPN_PORT_EXPLICIT=0
TRUSTTUNNEL_PORT="${DEFAULT_TRUSTTUNNEL_PORT}"
TRUSTTUNNEL_PORT_EXPLICIT=0
TRUSTTUNNEL_PROFILE="suite"
TRUSTTUNNEL_DECOY_SNI=""
TRUSTTUNNEL_MUX443_SNI=""
BRANCH="main"
BRANCH_EXPLICIT=0
TARGET_VERSION="${XUI_VERSION:-latest}"
RESOLVED_RELEASE_TAG=""
ROLLBACK_TARGET=""
ASSUME_YES=0
ALLOW_DOWNGRADE=0
PURGE_ACME=0
PURGE_BACKUPS=0
DRY_RUN=0
VERBOSE=0
INSTALL_STARTED_EPOCH="$(date +%s 2>/dev/null || echo 0)"
UI_IS_TTY=0
if [[ -t 1 && -z "${NO_COLOR:-}" ]]; then
  UI_IS_TTY=1
fi

DOMAIN=""
SUB_DOMAIN=""
ACME_EMAIL=""
WEB_PLACEHOLDER="${DEFAULT_WEB_SITE}"
PUBLIC_BIND=""
SELF_STEAL_DEST=""
SELF_STEAL_SNI=""
SELF_STEAL_XVER=""
EXTERNAL_TARGET=""
EXTERNAL_SNI=""
OUT_FILE="${DEFAULT_BUNDLE_OUT}"
OPENVPN_OUT_FILE="${DEFAULT_OVPN_OUT}"
TRUSTTUNNEL_OUT_FILE="${DEFAULT_TT_OUT}"
PUBLIC_BIND_IPV6=""
IPV6_MODE="auto"
FINALMASK_PRESET="none"
UDPHOP_RANGE=""
UDP_443_HY2=1
EXPOSE_LEGACY_PORTS=0
ROLE="server"
UPSTREAM=""
RELAY_TRUSTTUNNEL=0
CASCADE_BUNDLE=""
CASCADE_IP_FAMILY="ipv4"
CASCADE_TT_PRESET="ru-direct"
EXTRA_ARGS=()
WORKDIR=""

usage() {
  cat <<'EOF'
3xui-work-sun — public one-line installer & in-place upgrader

Usage:
  curl -fsSL https://raw.githubusercontent.com/greatxof/3xui-work-sun/main/quick-install.sh | sudo bash
  curl -fsSL https://raw.githubusercontent.com/greatxof/3xui-work-sun/main/quick-install.sh | sudo bash -s -- [OPTIONS]

Core modes:
  --upgrade                        Upgrade modules/CLI/panel in-place over an existing host (preserves DB, PKI, and all inbounds)
  --uninstall, --purge-all         Full stack uninstall via unified uninstall.sh (preserves ACME by default; non-interactive requires --yes)
  --purge-acme                     With --uninstall: also delete /var/lib/3xui-preview-acme certificate lineage
  --purge-backups                  With --uninstall: also delete /var/backups/3xui-work-sun and /root/backups/3xui-work-sun
  --rollback [backup-id]           Safely roll back panel binary and SQLite DB to latest (or specified) backup
  --list-backups                   List discovered backups under /root/backups/3xui-work-sun and legacy paths
  --version <tag|latest>           Pin exact signed GitHub Release tag to install/upgrade/downgrade (default: XUI_VERSION or latest)
  --allow-downgrade                Allow --upgrade --version <older-tag> after pre-downgrade backup and compatibility checks
  --yes, -y                        Skip interactive confirmation prompts (required for non-interactive --uninstall / --rollback)
  --core <upstream|jolymmiles-h2flow>
                                   Select Xray core profile (clean install default: jolymmiles-h2flow; --upgrade preserves current unless set)
  --with-h2flow-inbound            Provision xhttp-reality-encryption-xtls-h2Flow inbound (enabled by default on clean install)
  --no-h2flow-inbound              Skip starter h2Flow inbound on clean install
  --reality-mode <auto|self-steal|external>
                                   REALITY camouflage mode for h2Flow inbound (default: auto)
  --h2flow-port <port>             TCP port for the h2Flow inbound (default: 10443)
  --openvpn-port <port>            UDP port for starter OpenVPN (Error-Free) inbound (default: 41194)
  --openvpn-out-file <path>        Output path for starter client .ovpn profile (default: /root/starter-openvpn.ovpn)
  --no-openvpn                     Skip starter OpenVPN (Error-Free) inbound provisioning
  --ensure-openvpn                 On --upgrade, idempotently create OpenVPN (Error-Free) inbound only if missing
  --trusttunnel-profile <suite|single>
                                   TrustTunnel provisioning mode: 4-profile TSPU suite (default) or single inbound
  --trusttunnel-port <port>        Base TCP/UDP port for TrustTunnel inbound (default: 28443)
  --trusttunnel-decoy-sni <fqdn>   Custom cover SNI for TT-DECOY-SNI profile (default: cdn.<domain>)
  --trusttunnel-mux443-sni <fqdn>  Custom SNI routed via Nginx :443 ssl_preread to TT-MUX443-H2 (default: tt.<domain>)
  --trusttunnel-out-file <path>    Output path for starter client .toml profile (default: /root/starter-trusttunnel.toml)
  --no-trusttunnel                 Skip starter TrustTunnel inbound provisioning
  --ensure-trusttunnel             On --upgrade, idempotently create TrustTunnel inbound(s) only if missing
  --no-starter-inbounds            Skip starter h2Flow, OpenVPN, and TrustTunnel inbounds on clean install (6 base inbounds only)
  --branch <ref>                   Git branch or tag to fetch (default: main)

Clean-install & domain flags (passed to install.sh):
  --domain <fqdn>                  Primary decoy/panel domain
  --sub-domain <fqdn>              Dedicated subscription domain
  --acme-email <email>             ACME email for Let's Encrypt SAN certificate
  --web-placeholder <id>           Decoy web placeholder ID (default: xonix)
  --public-bind <ipv4>             Explicit public IPv4 listener (optional)
  --public-bind-ipv6 <ipv6>        Explicit public IPv6 listener (optional; auto-detected otherwise)
  --ipv6 <auto|enable|disable>     IPv6 mode (default: auto = Dual-Stack when host IPv6 and AAAA match, else IPv4-only)
  --finalmask-preset <none|tlshello-6-98|tlshello-0-len>
  --udphop-range <start-end>       Hysteria2 UDP port-hopping range
  --udp-443-hysteria2 | --no-udp-443-hysteria2
  --expose-legacy-ports | --hide-legacy-ports
  --role <server|ru-relay>         Node role (default: server)
  --upstream <host[:port]>         Upstream server for --role ru-relay (e.g. vpn.example.com:443)
  --relay-trusttunnel              In --role ru-relay, also relay TrustTunnel L4 ports (28443/28445/28446)
  --cascade-bundle <path>          Configure Entry cascade exit from an Exit pairing bundle (preserves local OpenVPN & TrustTunnel unless --no-openvpn/--no-trusttunnel is passed)
  --cascade-ip-family <ipv4|ipv6|auto>
                                   Entry -> Exit trunk IP family (default: ipv4)
  --cascade-tt-preset <ru-direct|full>
                                   Client .toml split-routing preset for cascade TrustTunnel (default: ru-direct)

REALITY / bundle overrides:
  --self-steal-dest <dest>         Override Self-Steal target (loopback host:port or Unix socket)
  --self-steal-sni <sni>           Override Self-Steal TLS certificate SNI domain
  --self-steal-xver <0|1|2>        Override Self-Steal PROXY protocol version (0, 1, or 2)
  --external-target <host:port>    Explicit external REALITY target
  --external-sni <sni>             Explicit external REALITY SNI domain
  --out-file <path>                Output path for h2Flow client bundle JSON (default: /root/h2flow-client-bundle.json)

Diagnostics:
  --dry-run                        Print validated execution plan without mutating the host
  --verbose                        Stream full technical command output to stdout instead of compact TUI progress
  -h, --help                       Show this help message and exit

Optional environment variables:
  XUI_VERSION                      Target release tag or "latest" (overridden by --version)
  GH_TOKEN / GITHUB_TOKEN          Not required (public repository). Optional only to raise GitHub API rate limits.
EOF
}

die() {
  if (( UI_IS_TTY == 1 )); then
    printf '\033[1;31m✖ QUICK_INSTALL_ERROR:\033[0m %s\n' "$*" >&2
  else
    printf 'QUICK_INSTALL_ERROR: %s\n' "$*" >&2
  fi
  exit 1
}

log_info() {
  if (( VERBOSE == 1 )); then
    printf '[3xui-work-sun] %s\n' "$*"
  elif [[ -n "${INSTALL_LOG:-}" && -w "$(dirname "${INSTALL_LOG}")" ]]; then
    printf '[%s] [3xui-work-sun] %s\n' "$(date -u +%H:%M:%S 2>/dev/null || echo 00:00:00)" "$*" >> "${INSTALL_LOG}" 2>/dev/null || true
  fi
}

ui_init_log() {
  install -d -m 0700 "${LOG_DIR}" 2>/dev/null || true
  : > "${INSTALL_LOG}" 2>/dev/null || INSTALL_LOG="${WORKDIR}/install.log"
  chmod 0600 "${INSTALL_LOG}" 2>/dev/null || true
}

ui_banner() {
  local mode_label="$1"
  local subtitle="$2"
  if (( UI_IS_TTY == 1 )); then
    printf '\n\033[1;36m╭──────────────────────────────────────────────────────────────────────────────╮\033[0m\n'
    printf '\033[1;36m│\033[0m  \033[1;97m3XUI-WORK-SUN\033[0m  \033[1;32m%-60s\033[0m \033[1;36m│\033[0m\n' "${mode_label}"
    printf '\033[1;36m│\033[0m  \033[2m%-75s\033[0m \033[1;36m│\033[0m\n' "${subtitle}"
    printf '\033[1;36m╰──────────────────────────────────────────────────────────────────────────────╯\033[0m\n\n'
  else
    printf '\n=== 3XUI-WORK-SUN: %s (%s) ===\n' "${mode_label}" "${subtitle}"
  fi
}

ui_render_bar() {
  local pct="$1"
  local width=24
  local filled=$(( pct * width / 100 ))
  local empty=$(( width - filled ))
  local bar_f="" bar_e=""
  (( filled > 0 )) && bar_f="$(printf '%*s' "${filled}" '' | tr ' ' '#')"
  (( empty > 0 )) && bar_e="$(printf '%*s' "${empty}" '' | tr ' ' '.')"
  if (( UI_IS_TTY == 1 )); then
    bar_f="${bar_f//#/█}"
    bar_e="${bar_e//./░}"
    printf '\033[1;36m[\033[1;32m%s\033[2;37m%s\033[1;36m]\033[0m \033[1;97m%3d%%\033[0m' "${bar_f}" "${bar_e}" "${pct}"
  else
    printf '[%s%s] %3d%%' "${bar_f}" "${bar_e}" "${pct}"
  fi
}

ui_run_step() {
  local step_idx="$1"
  local total_steps="$2"
  local title="$3"
  shift 3

  local start_ts
  start_ts="$(date +%s 2>/dev/null || echo 0)"
  local pct_done=$(( step_idx * 100 / total_steps ))
  local pct_start=$(( (step_idx - 1) * 100 / total_steps ))

  if (( VERBOSE == 1 )); then
    printf '\n[%d/%d] %s...\n' "${step_idx}" "${total_steps}" "${title}"
    "$@"
    return $?
  fi

  local step_log="${WORKDIR}/step-${step_idx}.log"
  : > "${step_log}"
  chmod 0600 "${step_log}" 2>/dev/null || true

  if (( UI_IS_TTY == 1 )); then
    local frames=('⠋' '⠙' '⠹' '⠸' '⠼' '⠴' '⠦' '⠧' '⠇' '⠏')
    local fi=0
    "$@" >> "${step_log}" 2>&1 &
    local pid=$!
    while kill -0 "${pid}" 2>/dev/null; do
      local bar_str
      bar_str="$(ui_render_bar "${pct_start}")"
      printf '\r\033[K  \033[1;33m%s\033[0m %s  \033[2m[%d/%d]\033[0m %s...' "${frames[${fi}]}" "${bar_str}" "${step_idx}" "${total_steps}" "${title}"
      fi=$(( (fi + 1) % 10 ))
      sleep 0.12
    done
    local rc=0
    wait "${pid}" || rc=$?
    cat "${step_log}" >> "${INSTALL_LOG}" 2>/dev/null || true
    local elapsed=$(( $(date +%s 2>/dev/null || echo 0) - start_ts ))
    local bar_end
    bar_end="$(ui_render_bar "${pct_done}")"
    if (( rc == 0 )); then
      printf '\r\033[K  \033[1;32m✔\033[0m %s  \033[2m[%d/%d]\033[0m %s \033[2m(%ds)\033[0m\n' "${bar_end}" "${step_idx}" "${total_steps}" "${title}" "${elapsed}"
      return 0
    else
      printf '\r\033[K  \033[1;31m✖\033[0m %s  \033[1;31m[%d/%d] %s (ошибка, код %d)\033[0m\n' "${bar_end}" "${step_idx}" "${total_steps}" "${title}" "${rc}" >&2
      printf '\033[2m--- Последние строки лога (%s) ---\033[0m\n' "${INSTALL_LOG}" >&2
      tail -n 25 "${step_log}" >&2 || true
      return "${rc}"
    fi
  else
    local rc=0
    "$@" >> "${step_log}" 2>&1 || rc=$?
    cat "${step_log}" >> "${INSTALL_LOG}" 2>/dev/null || true
    local elapsed=$(( $(date +%s 2>/dev/null || echo 0) - start_ts ))
    local bar_end
    bar_end="$(ui_render_bar "${pct_done}")"
    if (( rc == 0 )); then
      printf '  [OK] %s [%d/%d] %s (%ds)\n' "${bar_end}" "${step_idx}" "${total_steps}" "${title}" "${elapsed}"
      return 0
    else
      printf '  [FAIL] %s [%d/%d] %s (exit=%d)\n' "${bar_end}" "${step_idx}" "${total_steps}" "${title}" "${rc}" >&2
      tail -n 25 "${step_log}" >&2 || true
      return "${rc}"
    fi
  fi
}

cleanup() {
  if [[ -n "${WORKDIR}" && -d "${WORKDIR}" ]]; then
    rm -rf -- "${WORKDIR}"
  fi
}

validate_branch_ref() {
  local ref="$1"
  if [[ -z "${ref}" || "${ref}" == -* || "${ref}" == *".."* ]]; then
    die "Invalid --branch reference: ${ref}"
  fi
  if [[ ! "${ref}" =~ ^[A-Za-z0-9._/-]+$ ]]; then
    die "Unsupported characters in --branch: ${ref}"
  fi
}

validate_version_tag() {
  local ver="$1"
  if [[ "${ver}" == "latest" ]]; then
    return 0
  fi
  if [[ -z "${ver}" || "${ver}" == -* || "${ver}" == *".."* ]]; then
    die "Invalid --version tag: ${ver}"
  fi
  if [[ ! "${ver}" =~ ^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$ ]]; then
    die "Unsupported characters in --version: ${ver}"
  fi
}

validate_port() {
  local p="$1"
  if [[ ! "${p}" =~ ^[0-9]+$ ]] || (( p < 1 || p > 65535 )); then
    die "Invalid TCP port: ${p}"
  fi
}

validate_udp_port() {
  local p="$1"
  if [[ ! "${p}" =~ ^[0-9]+$ ]] || (( p < 1024 || p > 65535 )); then
    die "Invalid OpenVPN UDP port '${p}' (expected 1024..65535)"
  fi
}

parse_args() {
  while (( $# > 0 )); do
    case "$1" in
      --upgrade)
        MODE="upgrade"
        shift
        ;;
      --uninstall|--purge-all)
        MODE="uninstall"
        shift
        ;;
      --purge-acme)
        PURGE_ACME=1
        shift
        ;;
      --purge-backups)
        PURGE_BACKUPS=1
        shift
        ;;
      --allow-downgrade)
        ALLOW_DOWNGRADE=1
        shift
        ;;
      --rollback)
        MODE="rollback"
        if (( $# >= 2 )) && [[ "$2" != -* ]]; then
          validate_version_tag "$2"
          ROLLBACK_TARGET="$2"
          shift 2
        else
          shift
        fi
        ;;
      --list-backups)
        MODE="list-backups"
        shift
        ;;
      --yes|-y)
        ASSUME_YES=1
        shift
        ;;
      --version)
        (( $# >= 2 )) || die "--version requires a release tag or latest"
        validate_version_tag "$2"
        TARGET_VERSION="$2"
        shift 2
        ;;
      --core)
        (( $# >= 2 )) || die "--core requires an argument"
        case "$2" in
          upstream|jolymmiles-h2flow) CORE_PROFILE="$2"; CORE_EXPLICIT=1 ;;
          *) die "Invalid --core value '$2' (expected upstream or jolymmiles-h2flow)" ;;
        esac
        shift 2
        ;;
      --with-h2flow-inbound)
        WITH_H2FLOW=1
        H2FLOW_EXPLICIT=1
        shift
        ;;
      --no-h2flow-inbound)
        WITH_H2FLOW=0
        H2FLOW_EXPLICIT=1
        shift
        ;;
      --no-openvpn)
        WITH_OPENVPN=0
        OPENVPN_EXPLICIT=1
        shift
        ;;
      --ensure-openvpn)
        ENSURE_OPENVPN=1
        shift
        ;;
      --openvpn-port)
        (( $# >= 2 )) || die "--openvpn-port requires a port"
        validate_udp_port "$2"
        OPENVPN_PORT="$2"
        OPENVPN_PORT_EXPLICIT=1
        shift 2
        ;;
      --openvpn-out-file)
        (( $# >= 2 )) || die "--openvpn-out-file requires a path"
        OPENVPN_OUT_FILE="$2"
        shift 2
        ;;
      --no-trusttunnel)
        WITH_TRUSTTUNNEL=0
        TRUSTTUNNEL_EXPLICIT=1
        shift
        ;;
      --ensure-trusttunnel)
        ENSURE_TRUSTTUNNEL=1
        shift
        ;;
      --trusttunnel-profile)
        (( $# >= 2 )) || die "--trusttunnel-profile requires suite or single"
        case "$2" in
          suite|single) TRUSTTUNNEL_PROFILE="$2" ;;
          *) die "Invalid --trusttunnel-profile value '$2' (expected suite or single)" ;;
        esac
        shift 2
        ;;
      --trusttunnel-decoy-sni)
        (( $# >= 2 )) || die "--trusttunnel-decoy-sni requires a hostname"
        TRUSTTUNNEL_DECOY_SNI="$2"
        shift 2
        ;;
      --trusttunnel-mux443-sni)
        (( $# >= 2 )) || die "--trusttunnel-mux443-sni requires a hostname"
        TRUSTTUNNEL_MUX443_SNI="$2"
        shift 2
        ;;
      --trusttunnel-port)
        (( $# >= 2 )) || die "--trusttunnel-port requires a port"
        validate_udp_port "$2"
        TRUSTTUNNEL_PORT="$2"
        TRUSTTUNNEL_PORT_EXPLICIT=1
        shift 2
        ;;
      --trusttunnel-out-file)
        (( $# >= 2 )) || die "--trusttunnel-out-file requires a path"
        TRUSTTUNNEL_OUT_FILE="$2"
        shift 2
        ;;
      --no-starter-inbounds)
        NO_STARTER_INBOUNDS=1
        WITH_H2FLOW=0
        WITH_OPENVPN=0
        WITH_TRUSTTUNNEL=0
        H2FLOW_EXPLICIT=1
        OPENVPN_EXPLICIT=1
        TRUSTTUNNEL_EXPLICIT=1
        shift
        ;;
      --reality-mode)
        (( $# >= 2 )) || die "--reality-mode requires an argument"
        case "$2" in
          auto|self-steal|external) REALITY_MODE="$2" ;;
          *) die "Invalid --reality-mode value '$2' (expected auto, self-steal, or external)" ;;
        esac
        shift 2
        ;;
      --h2flow-port)
        (( $# >= 2 )) || die "--h2flow-port requires a port"
        validate_port "$2"
        H2FLOW_PORT="$2"
        shift 2
        ;;
      --branch)
        (( $# >= 2 )) || die "--branch requires a branch or tag"
        validate_branch_ref "$2"
        BRANCH="$2"
        BRANCH_EXPLICIT=1
        shift 2
        ;;
      --domain)
        (( $# >= 2 )) || die "--domain requires a value"
        DOMAIN="$2"
        shift 2
        ;;
      --sub-domain|--subscription-domain)
        (( $# >= 2 )) || die "$1 requires a value"
        SUB_DOMAIN="$2"
        shift 2
        ;;
      --acme-email)
        (( $# >= 2 )) || die "--acme-email requires a value"
        ACME_EMAIL="$2"
        shift 2
        ;;
      --web-placeholder)
        (( $# >= 2 )) || die "--web-placeholder requires a value"
        WEB_PLACEHOLDER="$2"
        shift 2
        ;;
      --public-bind)
        (( $# >= 2 )) || die "--public-bind requires an IPv4 address"
        PUBLIC_BIND="$2"
        shift 2
        ;;
      --public-bind-ipv6)
        (( $# >= 2 )) || die "--public-bind-ipv6 requires an IPv6 address"
        PUBLIC_BIND_IPV6="$2"
        shift 2
        ;;
      --ipv6)
        (( $# >= 2 )) || die "--ipv6 requires auto, enable, or disable"
        case "$2" in
          auto|enable|disable) IPV6_MODE="$2" ;;
          *) die "Invalid --ipv6 value '$2' (expected auto, enable, or disable)" ;;
        esac
        shift 2
        ;;
      --finalmask-preset)
        (( $# >= 2 )) || die "--finalmask-preset requires an argument"
        case "$2" in
          none|tlshello-6-98|tlshello-0-len) FINALMASK_PRESET="$2" ;;
          *) die "Invalid --finalmask-preset '$2' (expected none, tlshello-6-98, or tlshello-0-len)" ;;
        esac
        shift 2
        ;;
      --udphop-range)
        (( $# >= 2 )) || die "--udphop-range requires <start-end>"
        [[ "$2" =~ ^[0-9]{1,5}-[0-9]{1,5}$ ]] || die "Invalid --udphop-range '$2' (expected start-end)"
        UDPHOP_RANGE="$2"
        shift 2
        ;;
      --udp-443-hysteria2) UDP_443_HY2=1; shift ;;
      --no-udp-443-hysteria2) UDP_443_HY2=0; shift ;;
      --expose-legacy-ports) EXPOSE_LEGACY_PORTS=1; shift ;;
      --hide-legacy-ports) EXPOSE_LEGACY_PORTS=0; shift ;;
      --role)
        (( $# >= 2 )) || die "--role requires server or ru-relay"
        case "$2" in
          server|ru-relay) ROLE="$2" ;;
          *) die "Invalid --role value '$2' (expected server or ru-relay)" ;;
        esac
        shift 2
        ;;
      --upstream)
        (( $# >= 2 )) || die "--upstream requires <host[:port]>"
        UPSTREAM="$2"
        shift 2
        ;;
      --relay-trusttunnel)
        RELAY_TRUSTTUNNEL=1
        shift
        ;;
      --cascade-bundle)
        (( $# >= 2 )) || die "--cascade-bundle requires a bundle file path"
        CASCADE_BUNDLE="$2"
        shift 2
        ;;
      --cascade-ip-family)
        (( $# >= 2 )) || die "--cascade-ip-family requires ipv4, ipv6, or auto"
        case "$2" in
          ipv4|ipv6|auto) CASCADE_IP_FAMILY="$2" ;;
          *) die "Invalid --cascade-ip-family value '$2' (expected ipv4, ipv6, or auto)" ;;
        esac
        shift 2
        ;;
      --cascade-tt-preset)
        (( $# >= 2 )) || die "--cascade-tt-preset requires ru-direct or full"
        case "$2" in
          ru-direct|full) CASCADE_TT_PRESET="$2" ;;
          *) die "Invalid --cascade-tt-preset value '$2' (expected ru-direct or full)" ;;
        esac
        shift 2
        ;;
      --self-steal-dest)
        (( $# >= 2 )) || die "--self-steal-dest requires a value"
        SELF_STEAL_DEST="$2"
        shift 2
        ;;
      --self-steal-sni)
        (( $# >= 2 )) || die "--self-steal-sni requires a value"
        SELF_STEAL_SNI="$2"
        shift 2
        ;;
      --self-steal-xver)
        (( $# >= 2 )) || die "--self-steal-xver requires 0, 1, or 2"
        case "$2" in
          0|1|2) SELF_STEAL_XVER="$2" ;;
          *) die "Invalid --self-steal-xver '$2' (expected 0, 1, or 2)" ;;
        esac
        shift 2
        ;;
      --external-target)
        (( $# >= 2 )) || die "--external-target requires a value"
        EXTERNAL_TARGET="$2"
        shift 2
        ;;
      --external-sni)
        (( $# >= 2 )) || die "--external-sni requires a value"
        EXTERNAL_SNI="$2"
        shift 2
        ;;
      --out-file)
        (( $# >= 2 )) || die "--out-file requires a path"
        OUT_FILE="$2"
        shift 2
        ;;
      --dry-run)
        DRY_RUN=1
        shift
        ;;
      --verbose)
        VERBOSE=1
        shift
        ;;
      -h|--help)
        usage
        exit 0
        ;;
      *)
        EXTRA_ARGS+=("$1")
        shift
        ;;
    esac
  done

  if [[ "${TARGET_VERSION}" != "latest" && "${BRANCH_EXPLICIT}" -eq 0 ]]; then
    BRANCH="${TARGET_VERSION}"
  fi

  if [[ "${MODE}" == "upgrade" ]]; then
    if (( H2FLOW_EXPLICIT == 0 )); then
      WITH_H2FLOW=0
    fi
    if (( ENSURE_OPENVPN == 1 && OPENVPN_EXPLICIT == 0 && NO_STARTER_INBOUNDS == 0 )); then
      WITH_OPENVPN=1
    else
      WITH_OPENVPN=0
    fi
    if (( ENSURE_TRUSTTUNNEL == 1 && TRUSTTUNNEL_EXPLICIT == 0 && NO_STARTER_INBOUNDS == 0 )); then
      WITH_TRUSTTUNNEL=1
    else
      WITH_TRUSTTUNNEL=0
    fi
  elif (( NO_STARTER_INBOUNDS == 1 )); then
    WITH_H2FLOW=0
    WITH_OPENVPN=0
    WITH_TRUSTTUNNEL=0
  fi
}

check_host_prereqs() {
  if [[ "$(id -u)" -ne 0 ]]; then
    die "Root privileges are required (run with sudo)."
  fi
  if [[ ! -f /etc/os-release ]]; then
    die "Missing /etc/os-release; Debian 13 (or Debian/Ubuntu for --upgrade) required."
  fi
  if ! grep -Eq '^ID=(debian|ubuntu)$' /etc/os-release; then
    die "Unsupported OS; Debian 13 (amd64) or Debian/Ubuntu is required."
  fi
  local arch
  arch="$(uname -m)"
  if [[ "${arch}" != "x86_64" && "${arch}" != "aarch64" ]]; then
    die "Unsupported CPU architecture '${arch}' (expected x86_64 or aarch64)."
  fi
  if [[ "${MODE}" == "install" && "${arch}" != "x86_64" ]]; then
    die "Full 6-inbound clean install requires Debian 13 x86_64 (amd64); detected '${arch}'."
  fi
  if [[ "${MODE}" == "install" ]]; then
    if ! grep -Eq '^ID=debian$' /etc/os-release || ! grep -Eq '^VERSION_ID="?13"?$' /etc/os-release; then
      die "Clean install requires Debian 13 (trixie) amd64."
    fi
  fi
}

ensure_base_tools() {
  local missing=()
  local tool
  for tool in curl python3 tar gzip openssl sqlite3; do
    if ! command -v "${tool}" >/dev/null 2>&1; then
      missing+=("${tool}")
    fi
  done
  if (( ${#missing[@]} > 0 )); then
    if ! command -v apt-get >/dev/null 2>&1; then
      die "Missing required tools (${missing[*]}) and apt-get is unavailable."
    fi
    log_info "Installing missing base tools via apt-get: ${missing[*]}"
    DEBIAN_FRONTEND=noninteractive apt-get update -qq
    DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      ca-certificates curl git python3 sqlite3 openssl tar gzip
  fi
}

fetch_public_repo() {
  local dest_dir="$1"
  local auth_token="${GH_TOKEN:-${GITHUB_TOKEN:-}}"
  local strict_tag=0
  if [[ "${TARGET_VERSION}" != "latest" && "${BRANCH_EXPLICIT}" -eq 0 ]]; then
    strict_tag=1
  fi

  if (( strict_tag == 0 )) && command -v git >/dev/null 2>&1; then
    if GIT_TERMINAL_PROMPT=0 git clone --depth 1 --branch "${BRANCH}" "${REPO_URL}" "${dest_dir}" >/dev/null 2>&1; then
      return 0
    fi
  fi

  local archive_tgz="${WORKDIR}/repo.tar.gz"
  local curl_args=(--proto '=https' --tlsv1.2 -fsSL)
  local curl_cfg=""
  if [[ -n "${auth_token}" ]]; then
    curl_cfg="${WORKDIR}/curl-auth.cfg"
    umask 077
    printf 'header = "Authorization: Bearer %s"\n' "${auth_token}" > "${curl_cfg}"
    curl_args+=(-K "${curl_cfg}")
  fi

  local downloaded=0
  local ref_url
  if (( strict_tag == 1 )); then
    if curl "${curl_args[@]}" "${ARCHIVE_BASE}/refs/tags/${TARGET_VERSION}.tar.gz" -o "${archive_tgz}" 2>/dev/null; then
      downloaded=1
    fi
  else
    for ref_url in \
      "${ARCHIVE_BASE}/refs/heads/${BRANCH}.tar.gz" \
      "${ARCHIVE_BASE}/refs/tags/${BRANCH}.tar.gz"; do
      if curl "${curl_args[@]}" "${ref_url}" -o "${archive_tgz}" 2>/dev/null; then
        downloaded=1
        break
      fi
    done
  fi

  if (( downloaded == 0 )); then
    if (( strict_tag == 1 )); then
      die "Requested release tag '${TARGET_VERSION}' was not found in '${REPO_OWNER}/${REPO_NAME}' (fail-closed)."
    fi
    die "Failed to fetch public repository '${REPO_OWNER}/${REPO_NAME}' at ref '${BRANCH}'."
  fi

  mkdir -p "${dest_dir}"
  tar -xzf "${archive_tgz}" -C "${dest_dir}" --strip-components=1
}

sync_runtime_modules() {
  local src_repo="$1"
  install -d -m 0755 "${OPT_WORK_SUN}/release" "${OPT_WORK_SUN}/web/manager" "${OPT_WORK_SUN}/bin" "${OPT_WORK_SUN}/scripts" "${OPT_WORK_SUN}/configs/release" "${OPT_WORK_SUN}/configs/systemd"
  cp -f "${src_repo}/release/"*.py "${OPT_WORK_SUN}/release/"
  cp -f "${src_repo}/web/manager/"*.py "${OPT_WORK_SUN}/web/manager/"
  cp -f "${src_repo}/bin/3xui-work-sun" "${OPT_WORK_SUN}/bin/3xui-work-sun"
  if [[ -f "${src_repo}/uninstall.sh" ]]; then
    cp -f "${src_repo}/uninstall.sh" "${OPT_WORK_SUN}/uninstall.sh"
    chmod 0755 "${OPT_WORK_SUN}/uninstall.sh"
  fi
  if [[ -f "${src_repo}/scripts/verify_release_consistency.py" ]]; then
    cp -f "${src_repo}/scripts/verify_release_consistency.py" "${OPT_WORK_SUN}/scripts/verify_release_consistency.py"
    chmod 0755 "${OPT_WORK_SUN}/scripts/verify_release_consistency.py"
  fi
  if [[ -f "${src_repo}/configs/release/release-signing-pub.pem" ]]; then
    cp -f "${src_repo}/configs/release/release-signing-pub.pem" "${OPT_WORK_SUN}/configs/release/release-signing-pub.pem"
    chmod 0644 "${OPT_WORK_SUN}/configs/release/release-signing-pub.pem"
  fi
  if [[ -f "${src_repo}/configs/systemd/x-ui-openvpn@.service" ]]; then
    cp -f "${src_repo}/configs/systemd/x-ui-openvpn@.service" "${OPT_WORK_SUN}/configs/systemd/x-ui-openvpn@.service"
    chmod 0644 "${OPT_WORK_SUN}/configs/systemd/x-ui-openvpn@.service"
  fi
  if [[ -f "${src_repo}/configs/systemd/x-ui-trusttunnel@.service" ]]; then
    cp -f "${src_repo}/configs/systemd/x-ui-trusttunnel@.service" "${OPT_WORK_SUN}/configs/systemd/x-ui-trusttunnel@.service"
    chmod 0644 "${OPT_WORK_SUN}/configs/systemd/x-ui-trusttunnel@.service"
  fi
  local mf
  for mf in release-manifest.json release-manifest.json.sig; do
    if [[ -f "${src_repo}/${mf}" ]]; then
      cp -f "${src_repo}/${mf}" "${OPT_WORK_SUN}/${mf}"
      chmod 0644 "${OPT_WORK_SUN}/${mf}"
    fi
  done
  chmod 0644 "${OPT_WORK_SUN}/release/"*.py "${OPT_WORK_SUN}/web/manager/"*.py 2>/dev/null || true
  chmod 0755 "${OPT_WORK_SUN}/bin/3xui-work-sun" "${OPT_WORK_SUN}/release/work_sun_cli.py"
  ln -sfn "${OPT_WORK_SUN}/bin/3xui-work-sun" "${WRAPPER_BIN}"
}

verify_manifest_files() {
  local src_repo="$1"
  local mf="$2"
  local sig="$3"
  local pub="${src_repo}/configs/release/release-signing-pub.pem"
  [[ -f "${mf}" && -f "${sig}" && -f "${pub}" ]] || die "Missing signed release manifest or public key"
  PYTHONPATH="${src_repo}/release" python3 - "${mf}" "${sig}" "${pub}" <<'PY'
import json, pathlib, sys
import release_contract as contract
raw = pathlib.Path(sys.argv[1]).read_bytes()
sig = pathlib.Path(sys.argv[2]).read_bytes()
contract.verify_ed25519_signature(raw, sig, sys.argv[3])
contract.validate_manifest_structure(json.loads(raw.decode('utf-8')))
PY
}

resolve_release_tag() {
  local src_repo="$1"
  validate_version_tag "${TARGET_VERSION}"
  if [[ "${TARGET_VERSION}" != "latest" ]]; then
    RESOLVED_RELEASE_TAG="${TARGET_VERSION}"
    return 0
  fi

  local api_url="https://api.github.com/repos/${REPO_OWNER}/${REPO_NAME}/releases/latest"
  local rel_json="${WORKDIR}/latest-release.json"
  if curl --proto '=https' --tlsv1.2 -fsSL -H "Accept: application/vnd.github+json" "${api_url}" -o "${rel_json}" 2>/dev/null; then
    local parsed_tag
    parsed_tag="$(python3 - "${rel_json}" <<'PY' 2>/dev/null || true
import json, pathlib, sys
data = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding='utf-8'))
tag = str(data.get('tag_name') or '').strip()
if tag:
    print(tag)
PY
)"
    if [[ -n "${parsed_tag}" ]]; then
      validate_version_tag "${parsed_tag}"
      RESOLVED_RELEASE_TAG="${parsed_tag}"
      return 0
    fi
  fi

  RESOLVED_RELEASE_TAG="$(python3 - "${src_repo}/release-manifest.json" <<'PY' 2>/dev/null || echo v1.4.3
import json, pathlib, sys
m = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding='utf-8'))
print((m.get('git') or {}).get('releaseTag') or 'v1.4.3')
PY
)"
  validate_version_tag "${RESOLVED_RELEASE_TAG}"
}

prepare_verified_tag_manifest() {
  local src_repo="$1"
  local meta_dir="${WORKDIR}/release-meta"
  mkdir -p "${meta_dir}"
  resolve_release_tag "${src_repo}"

  local dl_base="https://github.com/${REPO_OWNER}/${REPO_NAME}/releases/download/${RESOLVED_RELEASE_TAG}"
  local mf="${meta_dir}/release-manifest.json"
  local sig="${meta_dir}/release-manifest.json.sig"

  log_info "Fetching signed release manifest for ${RESOLVED_RELEASE_TAG}..."
  if curl --proto '=https' --tlsv1.2 -fsSL "${dl_base}/release-manifest.json" -o "${mf}" 2>/dev/null \
     && curl --proto '=https' --tlsv1.2 -fsSL "${dl_base}/release-manifest.json.sig" -o "${sig}" 2>/dev/null; then
    verify_manifest_files "${src_repo}" "${mf}" "${sig}"
  elif [[ "${TARGET_VERSION}" != "latest" ]]; then
    die "Failed to fetch signed release-manifest.json (.sig) for requested version '${RESOLVED_RELEASE_TAG}'."
  else
    cp -f "${src_repo}/release-manifest.json" "${mf}"
    cp -f "${src_repo}/release-manifest.json.sig" "${sig}"
    verify_manifest_files "${src_repo}" "${mf}" "${sig}"
  fi

  if [[ "${TARGET_VERSION}" != "latest" ]]; then
    PYTHONPATH="${src_repo}/release" python3 - "${mf}" "${src_repo}" "${RESOLVED_RELEASE_TAG}" "${BRANCH_EXPLICIT}" <<'PY'
import json, pathlib, sys
import release_contract as contract

mf_path = pathlib.Path(sys.argv[1])
repo_root = pathlib.Path(sys.argv[2])
expected_tag = sys.argv[3]
branch_explicit = int(sys.argv[4])

manifest = json.loads(mf_path.read_text(encoding='utf-8'))
actual_tag = str((manifest.get('git') or {}).get('releaseTag') or '')
status = str(manifest.get('releaseStatus') or '')
if actual_tag != expected_tag:
    raise SystemExit(f"Manifest releaseTag mismatch: expected '{expected_tag}', got '{actual_tag}'")
if status != 'RELEASED':
    raise SystemExit(f"Refusing non-RELEASED manifest status '{status}' for explicit --version '{expected_tag}'")

if branch_explicit == 0:
    release_files = manifest.get('releaseFiles') or {}
    mismatches = []
    for rel, expected_sha in release_files.items():
        fp = repo_root / rel
        if not fp.is_file():
            mismatches.append(f'missing:{rel}')
            continue
        actual_sha = contract.sha256_file(fp)
        if actual_sha != expected_sha:
            mismatches.append(f'sha256:{rel}')
    if mismatches:
        raise SystemExit('Signed releaseFiles verification failed: ' + ', '.join(mismatches[:8]))
PY
  fi
}

check_downgrade_guard() {
  local src_repo="$1"
  local target_mf="${WORKDIR}/release-meta/release-manifest.json"
  local installed_json="/var/lib/3xui-work-sun/installed-release.json"
  local installed_mf="${OPT_WORK_SUN}/release-manifest.json"

  python3 - "${installed_json}" "${installed_mf}" "${target_mf}" "${RESOLVED_RELEASE_TAG}" "${ALLOW_DOWNGRADE}" "${DATA_DIR}/x-ui.db" <<'PY'
import json, pathlib, re, sqlite3, sys
from contextlib import closing

inst_json, inst_mf, target_mf, target_tag, allow_dg, db_file = sys.argv[1:7]
allow_downgrade = bool(int(allow_dg))

def parse_semver(tag: str):
    m = re.match(r'^v?(\d+)\.(\d+)\.(\d+)', str(tag or '').strip())
    if not m:
        return None
    return tuple(int(x) for x in m.groups())

current_tag = ''
if pathlib.Path(inst_json).is_file():
    try:
        current_tag = str(json.loads(pathlib.Path(inst_json).read_text(encoding='utf-8')).get('releaseTag') or '')
    except Exception:
        current_tag = ''
if not current_tag and pathlib.Path(inst_mf).is_file():
    try:
        current_tag = str((json.loads(pathlib.Path(inst_mf).read_text(encoding='utf-8')).get('git') or {}).get('releaseTag') or '')
    except Exception:
        current_tag = ''

cur_v = parse_semver(current_tag)
tgt_v = parse_semver(target_tag)
if not cur_v or not tgt_v or tgt_v >= cur_v:
    sys.exit(0)

if not allow_downgrade:
    raise SystemExit(
        f"DOWNGRADE_REFUSED: installed version {current_tag} is newer than requested {target_tag}. "
        "Re-run with --allow-downgrade to proceed after pre-downgrade backup and compatibility checks."
    )

# Check schema contract compatibility
if pathlib.Path(inst_mf).is_file() and pathlib.Path(target_mf).is_file():
    cur_m = json.loads(pathlib.Path(inst_mf).read_text(encoding='utf-8'))
    tgt_m = json.loads(pathlib.Path(target_mf).read_text(encoding='utf-8'))
    cur_schema = cur_m.get('schemaContractVersion') or cur_m.get('schemaVersion')
    tgt_schema = tgt_m.get('schemaContractVersion') or tgt_m.get('schemaVersion')
    if cur_schema and tgt_schema and str(cur_schema) != str(tgt_schema):
        raise SystemExit(
            f"DOWNGRADE_REFUSED: incompatible schema contract ({cur_schema} -> {tgt_schema})"
        )

# Check active features incompatible with target version
if pathlib.Path(db_file).is_file():
    with closing(sqlite3.connect(f'file:{db_file}?mode=ro', uri=True)) as conn:
        rows = conn.execute('SELECT tag, protocol, enable FROM inbounds').fetchall()
    if tgt_v < (1, 10, 0):
        has_cascade_v2 = any(str(tag or '').startswith('CASCADE-') for tag, _, _ in rows)
        if has_cascade_v2 or pathlib.Path('/etc/3xui-work-sun/cascade-exit.json').is_file():
            raise SystemExit(
                f"DOWNGRADE_REFUSED: active cascade v2 configuration is incompatible with {target_tag}. "
                "Run '3xui-work-sun cascade delete' first."
            )
    if tgt_v < (1, 6, 0):
        has_tt = any(str(proto or '').lower() == 'trusttunnel' for _, proto, _ in rows)
        if has_tt:
            raise SystemExit(
                f"DOWNGRADE_REFUSED: active TrustTunnel inbounds are incompatible with {target_tag}."
            )
PY
}

install_openvpn_errorfree() {
  local src_repo="$1"
  local meta_dir="${WORKDIR}/release-meta"
  local mf="${meta_dir}/release-manifest.json"
  local sig="${meta_dir}/release-manifest.json.sig"
  local arch="amd64"
  if [[ "$(uname -m)" == "aarch64" ]]; then
    arch="arm64"
  fi
  verify_manifest_files "${src_repo}" "${mf}" "${sig}"
  local meta
  meta="$(python3 - "${mf}" "${arch}" "${RESOLVED_RELEASE_TAG}" <<'PY'
import json, pathlib, sys
m = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding='utf-8'))
arch = sys.argv[2]
tag = sys.argv[3] or (m.get('git') or {}).get('releaseTag') or 'v1.4.3'
asset_name = f'openvpn-errorfree-linux-{arch}'
comp = m.get('components', {}).get('openvpn-errorfree')
if not isinstance(comp, dict):
    print('')
    sys.exit(0)
sha = comp.get('assets', {}).get(asset_name) or (comp.get('sha256') if arch == 'amd64' else '')
print(f'{tag}|{asset_name}|{sha}')
PY
)"
  if [[ -z "${meta}" ]]; then
    log_info "Manifest for ${RESOLVED_RELEASE_TAG} has no openvpn-errorfree entry; skipping binary download."
    return 0
  fi
  local release_tag asset_name expected_sha
  IFS='|' read -r release_tag asset_name expected_sha <<< "${meta}"
  [[ -n "${expected_sha}" ]] || die "No SHA-256 digest in signed manifest for ${asset_name}"

  local need_dl=1
  if [[ -x "${OVPN_BIN}" ]] && [[ "$(sha256sum "${OVPN_BIN}" | awk '{print $1}')" == "${expected_sha}" ]]; then
    log_info "${OVPN_BIN} already matches signed ${release_tag} SHA-256."
    need_dl=0
  fi
  if (( need_dl == 1 )); then
    local dl_url="https://github.com/${REPO_OWNER}/${REPO_NAME}/releases/download/${release_tag}/${asset_name}"
    local tmp_bin="${WORKDIR}/${asset_name}"
    log_info "Downloading ${asset_name} (${release_tag})..."
    curl --proto '=https' --tlsv1.2 -fsSL "${dl_url}" -o "${tmp_bin}" || die "Failed to download ${dl_url}"
    local actual_sha
    actual_sha="$(sha256sum "${tmp_bin}" | awk '{print $1}')"
    [[ "${actual_sha}" == "${expected_sha}" ]] || die "SHA-256 mismatch for ${asset_name}: expected ${expected_sha}, got ${actual_sha}"
    install -d -m 0755 /usr/local/sbin
    install -m 0755 "${tmp_bin}" "${OVPN_BIN}.tmp.$$"
    mv -f "${OVPN_BIN}.tmp.$$" "${OVPN_BIN}"
    log_info "Installed verified openvpn-errorfree to ${OVPN_BIN}."
  fi

  install -d -m 0755 "${OVPN_DIR}"
  if [[ -f "${src_repo}/configs/systemd/x-ui-openvpn@.service" ]]; then
    install -m 0644 "${src_repo}/configs/systemd/x-ui-openvpn@.service" "${SYSTEMD_DIR}/x-ui-openvpn@.service"
  fi
  if command -v systemctl >/dev/null 2>&1; then
    systemctl daemon-reload
  fi
}

install_trusttunnel_endpoint() {
  local src_repo="$1"
  local meta_dir="${WORKDIR}/release-meta"
  local mf="${meta_dir}/release-manifest.json"
  local sig="${meta_dir}/release-manifest.json.sig"
  local arch="amd64"
  if [[ "$(uname -m)" == "aarch64" ]]; then
    arch="arm64"
  fi
  verify_manifest_files "${src_repo}" "${mf}" "${sig}"
  local meta
  meta="$(python3 - "${mf}" "${arch}" "${RESOLVED_RELEASE_TAG}" <<'PY'
import json, pathlib, sys
m = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding='utf-8'))
arch = sys.argv[2]
tag = sys.argv[3] or (m.get('git') or {}).get('releaseTag') or 'v1.6.0'
asset_name = f'trusttunnel-endpoint-linux-{arch}'
comp = m.get('components', {}).get('trusttunnel-endpoint')
if not isinstance(comp, dict):
    print('')
    sys.exit(0)
sha = comp.get('assets', {}).get(asset_name) or (comp.get('sha256') if arch == 'amd64' else '')
print(f'{tag}|{asset_name}|{sha}')
PY
)"
  if [[ -n "${meta}" ]]; then
    local release_tag asset_name expected_sha
    IFS='|' read -r release_tag asset_name expected_sha <<< "${meta}"
    [[ -n "${expected_sha}" ]] || die "No SHA-256 digest in signed manifest for ${asset_name}"
    local need_dl=1
    if [[ -x "${TT_BIN}" ]] && [[ "$(sha256sum "${TT_BIN}" | awk '{print $1}')" == "${expected_sha}" ]]; then
      log_info "${TT_BIN} already matches signed ${release_tag} SHA-256."
      need_dl=0
    fi
    if (( need_dl == 1 )); then
      local dl_url="https://github.com/${REPO_OWNER}/${REPO_NAME}/releases/download/${release_tag}/${asset_name}"
      local tmp_bin="${WORKDIR}/${asset_name}"
      log_info "Downloading ${asset_name} (${release_tag})..."
      curl --proto '=https' --tlsv1.2 -fsSL "${dl_url}" -o "${tmp_bin}" || die "Failed to download ${dl_url}"
      local actual_sha
      actual_sha="$(sha256sum "${tmp_bin}" | awk '{print $1}')"
      [[ "${actual_sha}" == "${expected_sha}" ]] || die "SHA-256 mismatch for ${asset_name}: expected ${expected_sha}, got ${actual_sha}"
      install -d -m 0755 /usr/local/sbin
      install -m 0755 "${tmp_bin}" "${TT_BIN}.tmp.$$"
      mv -f "${TT_BIN}.tmp.$$" "${TT_BIN}"
      log_info "Installed verified trusttunnel-endpoint to ${TT_BIN}."
    fi
  else
    log_info "Manifest for ${RESOLVED_RELEASE_TAG} has no trusttunnel-endpoint entry; skipping binary download."
  fi

  install -d -m 0700 "${TT_DIR}"
  if [[ -f "${src_repo}/configs/systemd/x-ui-trusttunnel@.service" ]]; then
    install -m 0644 "${src_repo}/configs/systemd/x-ui-trusttunnel@.service" "${SYSTEMD_DIR}/x-ui-trusttunnel@.service"
  fi
  if command -v systemctl >/dev/null 2>&1; then
    systemctl daemon-reload
  fi
}

upgrade_panel_binary_if_needed() {
  local src_repo="$1"
  local meta_dir="${WORKDIR}/release-meta"
  local mf="${meta_dir}/release-manifest.json"
  local sig="${meta_dir}/release-manifest.json.sig"
  local arch="amd64"
  if [[ "$(uname -m)" == "aarch64" ]]; then
    arch="arm64"
  fi
  verify_manifest_files "${src_repo}" "${mf}" "${sig}"
  local meta
  meta="$(python3 - "${mf}" "${arch}" "${RESOLVED_RELEASE_TAG}" <<'PY'
import json, pathlib, sys
m = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding='utf-8'))
arch = sys.argv[2]
tag = sys.argv[3] or (m.get('git') or {}).get('releaseTag') or 'v1.4.3'
asset_name = f'x-ui-linux-{arch}'
xui_comp = (m.get('components') or {}).get('x-ui') or {}
sha = (xui_comp.get('assets') or {}).get(asset_name)
if not sha and arch == 'amd64':
    sha = (m.get('artifactFiles') or {}).get('panel/x-ui', '')
print(f'{tag}|{asset_name}|{sha or ""}')
PY
)"
  local release_tag asset_name expected_sha
  IFS='|' read -r release_tag asset_name expected_sha <<< "${meta}"
  if [[ -z "${expected_sha}" ]]; then
    if [[ "${TARGET_VERSION}" != "latest" ]]; then
      die "No SHA-256 digest in signed manifest for ${asset_name} (${release_tag}); refusing fail-open binary skip."
    fi
    return 0
  fi

  local targets=()
  local candidate
  for candidate in "${OPT_WORK_SUN}/panel/x-ui"; do
    if [[ -f "${candidate}" ]]; then
      targets+=("${candidate}")
    fi
  done
  (( ${#targets[@]} > 0 )) || return 0

  local needs_update=0
  for candidate in "${targets[@]}"; do
    if [[ "$(sha256sum "${candidate}" | awk '{print $1}')" != "${expected_sha}" ]]; then
      needs_update=1
      break
    fi
  done
  (( needs_update == 1 )) || return 0

  local dl_url="https://github.com/${REPO_OWNER}/${REPO_NAME}/releases/download/${release_tag}/${asset_name}"
  local tmp_panel="${WORKDIR}/${asset_name}"
  log_info "Downloading ${asset_name} (${release_tag})..."
  curl --proto '=https' --tlsv1.2 -fsSL "${dl_url}" -o "${tmp_panel}" || die "Failed to download ${dl_url}"
  PYTHONPATH="${src_repo}/release" python3 - "${tmp_panel}" "${expected_sha}" "${arch}" <<'PY'
import sys, release_contract as contract
contract.check_elf64_arch(sys.argv[1], sys.argv[3])
actual = contract.sha256_file(sys.argv[1])
if actual != sys.argv[2]:
    raise SystemExit(f'SHA-256 mismatch for x-ui binary: expected {sys.argv[2]}, got {actual}')
PY
  for candidate in "${targets[@]}"; do
    install -m 0755 "${tmp_panel}" "${candidate}.tmp.$$"
    mv -f "${candidate}.tmp.$$" "${candidate}"
  done
  if [[ -f "${SYSTEMD_DIR}/3xui-work-sun.service" && -f "${src_repo}/configs/systemd/3xui-work-sun.service" ]]; then
    install -m 0644 "${src_repo}/configs/systemd/3xui-work-sun.service" "${SYSTEMD_DIR}/3xui-work-sun.service"
  fi
  if command -v systemctl >/dev/null 2>&1; then
    systemctl daemon-reload
    local svc
    for svc in 3xui-work-sun.service; do
      if systemctl is-active --quiet "${svc}" 2>/dev/null; then
        systemctl restart "${svc}"
      fi
    done
  fi
}

detect_server_host() {
  if [[ -n "${DOMAIN}" ]]; then
    printf '%s\n' "${DOMAIN}"
    return 0
  fi
  if [[ -f "${DATA_DIR}/preview-panel.json" ]]; then
    python3 - "${DATA_DIR}/preview-panel.json" <<'PY' 2>/dev/null || true
import json, pathlib, sys
data = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding='utf-8'))
host = data.get('domain') or data.get('decoyDomain') or ''
if host:
    print(host)
PY
    return 0
  fi
  hostname -f 2>/dev/null || hostname
}

provision_h2flow_inbound() {
  local server_host
  server_host="$(detect_server_host)"
  if [[ -z "${server_host}" ]]; then
    die "Unable to determine --server-host for h2Flow inbound; pass --domain <fqdn>."
  fi

  local cmd=(
    "${WRAPPER_BIN}" inbound create-h2flow
    --port "${H2FLOW_PORT}"
    --server-host "${server_host}"
    --reality-mode "${REALITY_MODE}"
    --apply-panel
    --out-file "${OUT_FILE}"
    --json
  )
  if (( EXPOSE_LEGACY_PORTS == 0 )); then
    cmd+=(--listen "127.0.0.1")
  elif [[ -n "${PUBLIC_BIND}" ]]; then
    cmd+=(--listen "${PUBLIC_BIND}")
  fi
  if [[ -n "${SELF_STEAL_DEST}" ]]; then
    cmd+=(--self-steal-dest "${SELF_STEAL_DEST}")
  fi
  if [[ -n "${SELF_STEAL_SNI}" ]]; then
    cmd+=(--self-steal-sni "${SELF_STEAL_SNI}")
  fi
  if [[ -n "${SELF_STEAL_XVER}" ]]; then
    cmd+=(--self-steal-xver "${SELF_STEAL_XVER}")
  fi
  if [[ -n "${EXTERNAL_TARGET}" ]]; then
    cmd+=(--external-target "${EXTERNAL_TARGET}")
  fi
  if [[ -n "${EXTERNAL_SNI}" ]]; then
    cmd+=(--external-sni "${EXTERNAL_SNI}")
  fi
  if [[ "${CORE_PROFILE}" == "upstream" && "${WITH_H2FLOW}" -eq 1 ]]; then
    cmd+=(--fallback-upstream)
  fi

  log_info "Creating xhttp-reality-encryption-xtls-h2Flow inbound on port ${H2FLOW_PORT} (reality-mode=${REALITY_MODE})..."
  "${cmd[@]}" >/dev/null
  chmod 0600 "${OUT_FILE}" 2>/dev/null || true
}

provision_openvpn_inbound() {
  local server_host
  server_host="$(detect_server_host)"
  if [[ -z "${server_host}" ]]; then
    die "Unable to determine --server-host for OpenVPN inbound; pass --domain <fqdn>."
  fi

  local cmd=(
    "${WRAPPER_BIN}" inbound create-openvpn
    --port "${OPENVPN_PORT}"
    --server-host "${server_host}"
    --out-ovpn "${OPENVPN_OUT_FILE}"
    --json
  )
  if (( OPENVPN_PORT_EXPLICIT == 1 )); then
    cmd+=(--explicit-port)
  fi

  log_info "Provisioning OpenVPN (Error-Free) inbound (preferred UDP ${OPENVPN_PORT})..."
  "${cmd[@]}" >/dev/null
  chmod 0600 "${OPENVPN_OUT_FILE}" 2>/dev/null || true
}

provision_trusttunnel_inbound() {
  local server_host
  server_host="$(detect_server_host)"
  if [[ -z "${server_host}" ]]; then
    die "Unable to determine --server-host for TrustTunnel inbound; pass --domain <fqdn>."
  fi

  local cmd=()
  if [[ "${TRUSTTUNNEL_PROFILE}" == "suite" ]]; then
    cmd=(
      "${WRAPPER_BIN}" inbound create-trusttunnel-suite
      --port "${TRUSTTUNNEL_PORT}"
      --server-host "${server_host}"
      --out-toml "${TRUSTTUNNEL_OUT_FILE}"
      --json
    )
    if [[ -n "${TRUSTTUNNEL_DECOY_SNI}" ]]; then
      cmd+=(--decoy-sni "${TRUSTTUNNEL_DECOY_SNI}")
    fi
    if [[ -n "${TRUSTTUNNEL_MUX443_SNI}" ]]; then
      cmd+=(--mux443-sni "${TRUSTTUNNEL_MUX443_SNI}")
    fi
    log_info "Provisioning TrustTunnel 4-profile TSPU suite (base port ${TRUSTTUNNEL_PORT}, mux443 127.0.0.1:19445)..."
  else
    cmd=(
      "${WRAPPER_BIN}" inbound create-trusttunnel
      --port "${TRUSTTUNNEL_PORT}"
      --server-host "${server_host}"
      --out-toml "${TRUSTTUNNEL_OUT_FILE}"
      --json
    )
    if (( TRUSTTUNNEL_PORT_EXPLICIT == 1 )); then
      cmd+=(--explicit-port)
    fi
    log_info "Provisioning TrustTunnel inbound (preferred TCP+UDP ${TRUSTTUNNEL_PORT})..."
  fi

  "${cmd[@]}" >/dev/null
  chmod 0600 "${TRUSTTUNNEL_OUT_FILE}" 2>/dev/null || true
}

provision_ipv6_inbounds() {
  local cmd=(
    "${WRAPPER_BIN}" inbound create-ipv6
    --json
  )
  if [[ -n "${PUBLIC_BIND_IPV6}" ]]; then
    cmd+=(--public-bind-ipv6 "${PUBLIC_BIND_IPV6}")
  fi
  if [[ -n "${DOMAIN}" ]]; then
    cmd+=(--domain "${DOMAIN}")
  fi
  if [[ -n "${SUB_DOMAIN}" ]]; then
    cmd+=(--sub-domain "${SUB_DOMAIN}")
  fi
  if (( EXPOSE_LEGACY_PORTS == 1 )); then
    cmd+=(--expose-legacy-ports)
  fi
  if (( UDP_443_HY2 == 0 )); then
    cmd+=(--no-udp-443-hysteria2)
  fi
  log_info "Ensuring dedicated IPv6 starter inbounds (VLESS-REALITY-VISION-IPV6 :20443, VLESS-REALITY-XHTTP-H2-IPV6 :20444, OPENVPN-UDP-IPV6 :21194, OPENVPN-TCP-IPV6 :21195, TRUSTTUNNEL-IPV6 :28444)..."
  "${cmd[@]}" >/dev/null
}

apply_default_sub_sort_order() {
  if [[ -f "${DATA_DIR}/preview-panel.json" && -f "${OPT_WORK_SUN}/release/sub_sort_order.py" ]]; then
    PYTHONPATH="${OPT_WORK_SUN}/release" python3 - <<'PY' >/dev/null 2>&1 || true
import preview_panel_inbounds as native
import sub_sort_order
sub_sort_order.apply_default_order(native.api_client())
PY
  fi
}

backup_existing_host() {
  local src_repo="${1:-}"
  if [[ -n "${src_repo}" && -f "${src_repo}/release/panel_rollback.py" ]]; then
    local snap_path
    snap_path="$(PYTHONPATH="${src_repo}/release" python3 - <<'PY'
import json
import panel_rollback as pr
res = pr.create_backup_snapshot(kind='upgrade')
print(res['path'])
PY
)"
    log_info "Pre-upgrade standardized backup saved to ${snap_path}"
    return 0
  fi

  local ts
  ts="$(date -u +%Y%m%dT%H%M%SZ)"
  local bdir="/root/backups/3xui-work-sun/${ts}-preupgrade"
  install -d -m 0700 "${bdir}"
  if [[ -f "${DATA_DIR}/x-ui.db" ]]; then
    python3 - "${DATA_DIR}/x-ui.db" "${bdir}/x-ui.db" <<'PY'
import os, sqlite3, sys
with sqlite3.connect(f'file:{sys.argv[1]}?mode=ro', uri=True) as src, sqlite3.connect(sys.argv[2]) as dst:
    src.backup(dst)
os.chmod(sys.argv[2], 0o600)
with sqlite3.connect(f'file:{sys.argv[2]}?mode=ro', uri=True) as chk:
    row = chk.execute('PRAGMA integrity_check').fetchone()
    if row != ('ok',):
        raise SystemExit(f'SQLite backup integrity_check failed: {row}')
PY
  fi
  local cfg
  for cfg in "${OPT_WORK_SUN}/panel/bin/config.json"; do
    if [[ -f "${cfg}" ]]; then
      cp -a "${cfg}" "${bdir}/config.json"
      chmod 0600 "${bdir}/config.json"
      break
    fi
  done
  local pbin
  for pbin in "${OPT_WORK_SUN}/panel/x-ui"; do
    if [[ -f "${pbin}" ]]; then
      install -d -m 0700 "${bdir}/panel"
      cp -a "${pbin}" "${bdir}/panel/x-ui"
      chmod 0700 "${bdir}/panel/x-ui"
      break
    fi
  done
  log_info "Pre-upgrade backup saved to ${bdir}"
}

resolve_live_config() {
  local p
  for p in "${OPT_WORK_SUN}/panel/bin/config.json" "/usr/local/x-ui/bin/config.json"; do
    if [[ -f "${p}" ]]; then
      printf '%s\n' "${p}"
      return 0
    fi
  done
  return 1
}

run_clean_install() {
  local repo_dir="$1"
  if [[ "${ROLE}" == "ru-relay" ]]; then
    if [[ -z "${DOMAIN}" || -z "${UPSTREAM}" ]]; then
      die "--role ru-relay requires --domain <fqdn> and --upstream <host[:port]>."
    fi
    local relay_args=(
      --role ru-relay
      --domain "${DOMAIN}"
      --upstream "${UPSTREAM}"
    )
    if [[ -n "${SUB_DOMAIN}" ]]; then
      relay_args+=(--sub-domain "${SUB_DOMAIN}")
    fi
    if [[ -n "${PUBLIC_BIND}" ]]; then
      relay_args+=(--public-bind "${PUBLIC_BIND}")
    fi
    if [[ -n "${PUBLIC_BIND_IPV6}" ]]; then
      relay_args+=(--public-bind-ipv6 "${PUBLIC_BIND_IPV6}")
    fi
    if (( UDP_443_HY2 == 0 )); then
      relay_args+=(--no-udp-443-hysteria2)
    fi
    if (( RELAY_TRUSTTUNNEL == 1 )); then
      relay_args+=(--relay-trusttunnel)
    fi
    log_info "Configuring lightweight --role ru-relay (domain=${DOMAIN}, upstream=${UPSTREAM})..."
    bash "${repo_dir}/install.sh" "${relay_args[@]}"
    return 0
  fi

  if [[ -z "${DOMAIN}" || -z "${SUB_DOMAIN}" ]]; then
    die "Clean install requires --domain <fqdn> and --sub-domain <fqdn> (or use --upgrade for an existing host)."
  fi

  prepare_verified_tag_manifest "${repo_dir}"
  ui_banner "ЧИСТАЯ УСТАНОВКА (${RESOLVED_RELEASE_TAG})" "Домен: ${DOMAIN} | Подписки: ${SUB_DOMAIN} | Заглушка: ${WEB_PLACEHOLDER}"

  local inst_args=(
    --domain "${DOMAIN}"
    --sub-domain "${SUB_DOMAIN}"
    --web-placeholder "${WEB_PLACEHOLDER}"
    --version "${RESOLVED_RELEASE_TAG}"
    --manifest "${WORKDIR}/release-meta/release-manifest.json"
    --no-print-credentials
  )
  if [[ -n "${ACME_EMAIL}" ]]; then
    inst_args+=(--acme-email "${ACME_EMAIL}")
  fi
  if [[ -n "${PUBLIC_BIND}" ]]; then
    inst_args+=(--public-bind "${PUBLIC_BIND}")
  fi
  inst_args+=(--ipv6 "${IPV6_MODE}")
  if [[ -n "${PUBLIC_BIND_IPV6}" ]]; then
    inst_args+=(--public-bind-ipv6 "${PUBLIC_BIND_IPV6}")
  fi
  if (( EXPOSE_LEGACY_PORTS == 1 )); then
    inst_args+=(--expose-legacy-ports)
  else
    inst_args+=(--hide-legacy-ports)
  fi
  if (( UDP_443_HY2 == 1 )); then
    inst_args+=(--udp-443-hysteria2)
  else
    inst_args+=(--no-udp-443-hysteria2)
  fi
  if [[ "${FINALMASK_PRESET}" != "none" ]]; then
    inst_args+=(--finalmask-preset "${FINALMASK_PRESET}")
  fi
  if [[ -n "${UDPHOP_RANGE}" ]]; then
    inst_args+=(--udphop-range "${UDPHOP_RANGE}")
  fi
  if (( ${#EXTRA_ARGS[@]} > 0 )); then
    inst_args+=("${EXTRA_ARGS[@]}")
  fi

  local total_steps=5
  [[ "${CORE_PROFILE}" == "jolymmiles-h2flow" ]] && total_steps=$(( total_steps + 1 ))
  (( WITH_H2FLOW == 1 )) && total_steps=$(( total_steps + 1 ))
  (( WITH_OPENVPN == 1 )) && total_steps=$(( total_steps + 1 ))
  (( WITH_TRUSTTUNNEL == 1 )) && total_steps=$(( total_steps + 1 ))
  [[ "${IPV6_MODE}" == "enable" ]] && total_steps=$(( total_steps + 1 ))
  [[ -n "${CASCADE_BUNDLE}" ]] && total_steps=$(( total_steps + 1 ))
  local cur_step=0

  cur_step=$(( cur_step + 1 ))
  ui_run_step "${cur_step}" "${total_steps}" "Установка панели x-ui, ACME TLS, Nginx и 6 базовых протоколов" bash "${repo_dir}/install.sh" "${inst_args[@]}"

  cur_step=$(( cur_step + 1 ))
  ui_run_step "${cur_step}" "${total_steps}" "Синхронизация модулей оркестратора и подписанного манифеста" sync_runtime_modules "${repo_dir}"
  cp -f "${WORKDIR}/release-meta/release-manifest.json" "${OPT_WORK_SUN}/release-manifest.json"
  cp -f "${WORKDIR}/release-meta/release-manifest.json.sig" "${OPT_WORK_SUN}/release-manifest.json.sig"
  chmod 0644 "${OPT_WORK_SUN}/release-manifest.json" "${OPT_WORK_SUN}/release-manifest.json.sig"

  cur_step=$(( cur_step + 1 ))
  ui_run_step "${cur_step}" "${total_steps}" "Установка верифицированного OpenVPN (Error-Free)" install_openvpn_errorfree "${repo_dir}"

  cur_step=$(( cur_step + 1 ))
  ui_run_step "${cur_step}" "${total_steps}" "Установка верифицированного TrustTunnel Endpoint" install_trusttunnel_endpoint "${repo_dir}"

  if [[ "${CORE_PROFILE}" == "jolymmiles-h2flow" ]]; then
    cur_step=$(( cur_step + 1 ))
    ui_run_step "${cur_step}" "${total_steps}" "Переключение ядра Xray на jolymmiles-h2flow" "${WRAPPER_BIN}" core switch jolymmiles-h2flow --json
  fi

  if (( WITH_H2FLOW == 1 )); then
    cur_step=$(( cur_step + 1 ))
    ui_run_step "${cur_step}" "${total_steps}" "Настройка протокола VLESS XHTTP h2Flow" provision_h2flow_inbound
  fi

  if (( WITH_OPENVPN == 1 )); then
    cur_step=$(( cur_step + 1 ))
    ui_run_step "${cur_step}" "${total_steps}" "Настройка инбаунда OpenVPN (Error-Free) и PKI" provision_openvpn_inbound
  fi

  if (( WITH_TRUSTTUNNEL == 1 )); then
    cur_step=$(( cur_step + 1 ))
    ui_run_step "${cur_step}" "${total_steps}" "Настройка TrustTunnel (${TRUSTTUNNEL_PROFILE})" provision_trusttunnel_inbound
  fi

  if [[ "${IPV6_MODE}" == "enable" ]]; then
    cur_step=$(( cur_step + 1 ))
    ui_run_step "${cur_step}" "${total_steps}" "Настройка 5 выделенных IPv6-инбаундов и NAT66" provision_ipv6_inbounds
  fi

  if [[ -n "${CASCADE_BUNDLE}" ]]; then
    cur_step=$(( cur_step + 1 ))
    ui_run_step "${cur_step}" "${total_steps}" "Настройка Multi-Exit каскада Entry -> Exit" \
      "${WRAPPER_BIN}" cascade set-exit \
        --bundle "${CASCADE_BUNDLE}" \
        --ip-family "${CASCADE_IP_FAMILY}" \
        --tt-preset "${CASCADE_TT_PRESET}" \
        --json
  fi

  cur_step=$(( cur_step + 1 ))
  ui_run_step "${cur_step}" "${total_steps}" "Применение порядка подписок и финальная проверка конфигурации" _finalize_clean_install_checks
}

_finalize_clean_install_checks() {
  apply_default_sub_sort_order
  local live_cfg
  if live_cfg="$(resolve_live_config)"; then
    "${WRAPPER_BIN}" preflight check-config --config "${live_cfg}" --json >/dev/null
  fi
}

run_host_migration_step() {
  local src_repo="$1"
  PYTHONPATH="${src_repo}/release" python3 "${src_repo}/release/host_migration.py" --json
}

run_upgrade() {
  local repo_dir="$1"
  if [[ ! -d "/opt/3xui-pro-fork" && ! -d "${OPT_WORK_SUN}" && ! -f "${DATA_DIR}/x-ui.db" && ! -f "/var/lib/3xui-pro-fork/x-ui.db" ]]; then
    die "No existing 3xui-work-sun installation detected; run without --upgrade for clean install."
  fi

  prepare_verified_tag_manifest "${repo_dir}"
  ui_banner "ОБНОВЛЕНИЕ (${RESOLVED_RELEASE_TAG})" "Идемпотентное обновление модулей, бинарников и авто-миграция"

  local total_steps=7
  (( CORE_EXPLICIT == 1 )) && total_steps=$(( total_steps + 1 ))
  (( WITH_H2FLOW == 1 )) && total_steps=$(( total_steps + 1 ))
  (( WITH_OPENVPN == 1 )) && total_steps=$(( total_steps + 1 ))
  (( WITH_TRUSTTUNNEL == 1 )) && total_steps=$(( total_steps + 1 ))
  [[ "${IPV6_MODE}" == "enable" ]] && total_steps=$(( total_steps + 1 ))
  [[ -n "${CASCADE_BUNDLE}" ]] && total_steps=$(( total_steps + 1 ))
  local cur_step=0

  cur_step=$(( cur_step + 1 ))
  ui_run_step "${cur_step}" "${total_steps}" "Проверка совместимости версии и защита от даунгрейда" check_downgrade_guard "${repo_dir}"

  cur_step=$(( cur_step + 1 ))
  ui_run_step "${cur_step}" "${total_steps}" "Создание резервного снапшота панели и SQLite" backup_existing_host "${repo_dir}"

  cur_step=$(( cur_step + 1 ))
  ui_run_step "${cur_step}" "${total_steps}" "Синхронизация модулей и подписанного манифеста" sync_runtime_modules "${repo_dir}"
  cp -f "${WORKDIR}/release-meta/release-manifest.json" "${OPT_WORK_SUN}/release-manifest.json"
  cp -f "${WORKDIR}/release-meta/release-manifest.json.sig" "${OPT_WORK_SUN}/release-manifest.json.sig"
  chmod 0644 "${OPT_WORK_SUN}/release-manifest.json" "${OPT_WORK_SUN}/release-manifest.json.sig"

  cur_step=$(( cur_step + 1 ))
  ui_run_step "${cur_step}" "${total_steps}" "Миграция legacy-путей 3xui-pro-fork и унификация имён клиентов" run_host_migration_step "${repo_dir}"

  cur_step=$(( cur_step + 1 ))
  ui_run_step "${cur_step}" "${total_steps}" "Обновление OpenVPN (Error-Free) и TrustTunnel Endpoint" _upgrade_sidecar_binaries "${repo_dir}"

  cur_step=$(( cur_step + 1 ))
  ui_run_step "${cur_step}" "${total_steps}" "Обновление бинарника панели x-ui и фиксация релиза" _upgrade_panel_and_record "${repo_dir}"

  if (( CORE_EXPLICIT == 1 )); then
    cur_step=$(( cur_step + 1 ))
    ui_run_step "${cur_step}" "${total_steps}" "Переключение ядра Xray на ${CORE_PROFILE}" "${WRAPPER_BIN}" core switch "${CORE_PROFILE}" --json
  fi

  if (( WITH_H2FLOW == 1 )); then
    cur_step=$(( cur_step + 1 ))
    ui_run_step "${cur_step}" "${total_steps}" "Проверка / создание инбаунда VLESS XHTTP h2Flow" _upgrade_h2flow_step
  elif "${WRAPPER_BIN}" inbound verify-h2flow --json >/dev/null 2>&1; then
    "${WRAPPER_BIN}" inbound verify-h2flow --repair --json >/dev/null || true
  fi

  if (( WITH_OPENVPN == 1 )); then
    cur_step=$(( cur_step + 1 ))
    ui_run_step "${cur_step}" "${total_steps}" "Проверка / создание инбаунда OpenVPN (Error-Free)" provision_openvpn_inbound
  fi

  if (( WITH_TRUSTTUNNEL == 1 )); then
    cur_step=$(( cur_step + 1 ))
    ui_run_step "${cur_step}" "${total_steps}" "Проверка / создание TrustTunnel (${TRUSTTUNNEL_PROFILE})" provision_trusttunnel_inbound
  fi

  if [[ "${IPV6_MODE}" == "enable" ]]; then
    cur_step=$(( cur_step + 1 ))
    ui_run_step "${cur_step}" "${total_steps}" "Проверка / создание 5 выделенных IPv6-инбаундов" provision_ipv6_inbounds
  fi

  if [[ -n "${CASCADE_BUNDLE}" ]]; then
    cur_step=$(( cur_step + 1 ))
    ui_run_step "${cur_step}" "${total_steps}" "Применение конфигурации Multi-Exit каскада" \
      "${WRAPPER_BIN}" cascade set-exit \
        --bundle "${CASCADE_BUNDLE}" \
        --ip-family "${CASCADE_IP_FAMILY}" \
        --tt-preset "${CASCADE_TT_PRESET}" \
        --json
  fi

  cur_step=$(( cur_step + 1 ))
  ui_run_step "${cur_step}" "${total_steps}" "Preflight-проверка Xray и синхронизация порядка подписок" _finalize_upgrade_checks
}

_upgrade_sidecar_binaries() {
  local repo_dir="$1"
  install_openvpn_errorfree "${repo_dir}"
  install_trusttunnel_endpoint "${repo_dir}"
}

_upgrade_panel_and_record() {
  local repo_dir="$1"
  upgrade_panel_binary_if_needed "${repo_dir}"
  PYTHONPATH="${OPT_WORK_SUN}/release" python3 - "${OPT_WORK_SUN}/release-manifest.json" <<'PY'
import json, pathlib, sys
import universal_installer as ui
inst_path = ui.WORK_SUN_DATA / 'installed-release.json'
active_site = 'xonix'
if inst_path.is_file():
    try:
        active_site = json.loads(inst_path.read_text(encoding='utf-8')).get('activePlaceholder') or 'xonix'
    except (OSError, json.JSONDecodeError):
        active_site = 'xonix'
ui.write_installed_release_record(
    manifest_path=sys.argv[1],
    state_dir=ui.WORK_SUN_DATA,
    active_site=active_site,
)
PY
}

_upgrade_h2flow_step() {
  if "${WRAPPER_BIN}" inbound verify-h2flow --repair --json >/dev/null 2>&1; then
    log_info "Existing h2Flow inbound verified and preserved."
  else
    provision_h2flow_inbound
  fi
}

_finalize_upgrade_checks() {
  local live_cfg=""
  if live_cfg="$(resolve_live_config)"; then
    "${WRAPPER_BIN}" preflight check-config --config "${live_cfg}" --auto-fix-freedom --json >/dev/null
  fi
  apply_default_sub_sort_order
}

run_list_backups() {
  local cli_root="${OPT_WORK_SUN}"
  if [[ ! -f "${cli_root}/release/panel_rollback.py" ]]; then
    WORKDIR="$(mktemp -d)"
    cli_root="${WORKDIR}/${REPO_NAME}"
    fetch_public_repo "${cli_root}"
  fi
  PYTHONPATH="${cli_root}:${cli_root}/release" python3 "${cli_root}/release/work_sun_cli.py" rollback --list --json
}

run_rollback() {
  local cli_root="${OPT_WORK_SUN}"
  if [[ ! -f "${cli_root}/release/panel_rollback.py" ]]; then
    WORKDIR="$(mktemp -d)"
    cli_root="${WORKDIR}/${REPO_NAME}"
    fetch_public_repo "${cli_root}"
  fi
  local cmd=(python3 "${cli_root}/release/work_sun_cli.py" rollback --json)
  if [[ -n "${ROLLBACK_TARGET}" ]]; then
    cmd+=(--to "${ROLLBACK_TARGET}")
  fi
  if (( ASSUME_YES == 1 )); then
    cmd+=(--yes)
  fi
  PYTHONPATH="${cli_root}:${cli_root}/release" "${cmd[@]}"
}

run_uninstall() {
  if (( ASSUME_YES != 1 )); then
    if [[ ! -t 0 ]]; then
      die "UNINSTALL_REFUSED: non-interactive --uninstall requires --yes"
    fi
    local reply=""
    printf "Type 'UNINSTALL' to confirm full removal of 3xui-work-sun: "
    read -r reply
    if [[ "${reply}" != "UNINSTALL" ]]; then
      die "UNINSTALL_REFUSED: confirmation mismatch"
    fi
  fi

  WORKDIR="$(mktemp -d)"
  local src_script=""
  if [[ -f "${OPT_WORK_SUN}/uninstall.sh" ]]; then
    src_script="${OPT_WORK_SUN}/uninstall.sh"
  else
    local repo_dir="${WORKDIR}/${REPO_NAME}"
    log_info "Fetching uninstall.sh from ${REPO_URL} (ref=${BRANCH})..."
    fetch_public_repo "${repo_dir}"
    src_script="${repo_dir}/uninstall.sh"
  fi
  [[ -f "${src_script}" ]] || die "UNINSTALL_REFUSED: uninstall.sh not found"

  local tmp_script="${WORKDIR}/uninstall-run.sh"
  cp -f "${src_script}" "${tmp_script}"
  chmod 0700 "${tmp_script}"

  local u_args=(--confirm-uninstall --purge-data --confirm-purge-data)
  if (( PURGE_ACME == 1 )); then
    u_args+=(--purge-acme)
  fi
  if (( PURGE_BACKUPS == 1 )); then
    u_args+=(--purge-backups)
  fi

  local rc=0
  /bin/sh "${tmp_script}" "${u_args[@]}" || rc=$?
  rm -f "${tmp_script}"
  return "${rc}"
}

print_dry_run_plan() {
  local actions=()
  local starter_count=0
  if [[ "${MODE}" == "list-backups" ]]; then
    actions+=("discover backups in /root/backups/3xui-work-sun and legacy backup paths")
  elif [[ "${MODE}" == "rollback" ]]; then
    actions+=("validate backup integrity (PRAGMA integrity_check + ELF64) for ${ROLLBACK_TARGET:-latest}")
    actions+=("create pre-rollback snapshot in /root/backups/3xui-work-sun/pre-rollback-<UTC>")
    actions+=("stop panel service, restore panel/x-ui and x-ui.db atomically, restart and verify")
  elif [[ "${MODE}" == "uninstall" ]]; then
    if (( ASSUME_YES == 1 )); then
      actions+=("run unified uninstall.sh --confirm-uninstall --purge-data --confirm-purge-data (non-interactive confirmed)")
    else
      actions+=("require interactive confirmation ('UNINSTALL') or --yes before running uninstall.sh")
    fi
    if (( PURGE_ACME == 1 )); then
      actions+=("remove /var/lib/3xui-preview-acme (--purge-acme requested)")
    else
      actions+=("preserve /var/lib/3xui-preview-acme certificate lineage")
    fi
    if (( PURGE_BACKUPS == 1 )); then
      actions+=("remove /var/backups/3xui-work-sun and /root/backups/3xui-work-sun (--purge-backups requested)")
    else
      actions+=("write final SQLite backup under /var/backups/3xui-work-sun/")
    fi
  else
    actions+=("fetch public repo ${REPO_URL} (ref: ${BRANCH}, version: ${TARGET_VERSION})")
    if [[ "${MODE}" == "install" ]]; then
      actions+=("run install.sh (--version ${TARGET_VERSION} --domain ${DOMAIN:-<required>} --sub-domain ${SUB_DOMAIN:-<required>} --web-placeholder ${WEB_PLACEHOLDER}) [6 base inbounds]")
      local tt_count=0
      if (( WITH_TRUSTTUNNEL == 1 )); then
        if [[ "${TRUSTTUNNEL_PROFILE}" == "suite" ]]; then
          tt_count=4
        else
          tt_count=1
        fi
      fi
      starter_count=$(( 6 + WITH_H2FLOW + WITH_OPENVPN + tt_count ))
      if [[ "${IPV6_MODE}" == "enable" ]]; then
        starter_count=$(( starter_count + 5 ))
      fi
      if [[ "${CORE_PROFILE}" == "jolymmiles-h2flow" ]]; then
        actions+=("run 3xui-work-sun core switch jolymmiles-h2flow")
      fi
    else
      actions+=("create SQLite + panel/x-ui + config.json backup under /root/backups/3xui-work-sun/")
      actions+=("verify Ed25519 manifest and upgrade binaries for version ${TARGET_VERSION} (idempotent: existing inbounds preserved)")
      actions+=("run 3xui-work-sun preflight check-config --auto-fix-freedom")
      if (( CORE_EXPLICIT == 1 )); then
        actions+=("run 3xui-work-sun core switch ${CORE_PROFILE}")
      fi
    fi
    if (( WITH_H2FLOW == 1 )); then
      actions+=("run 3xui-work-sun inbound create-h2flow --port ${H2FLOW_PORT} --reality-mode ${REALITY_MODE} --apply-panel")
    elif [[ "${MODE}" == "upgrade" ]]; then
      actions+=("if h2Flow inbound exists: run 3xui-work-sun inbound verify-h2flow --repair")
    fi
    if (( WITH_OPENVPN == 1 )); then
      actions+=("run 3xui-work-sun inbound create-openvpn --port ${OPENVPN_PORT} --out-ovpn ${OPENVPN_OUT_FILE}")
    elif [[ "${MODE}" == "upgrade" ]]; then
      actions+=("preserve any existing OpenVPN (Error-Free) inbound and PKI untouched")
    fi
    if (( WITH_TRUSTTUNNEL == 1 )); then
      if [[ "${TRUSTTUNNEL_PROFILE}" == "suite" ]]; then
        actions+=("run 3xui-work-sun inbound create-trusttunnel-suite --port ${TRUSTTUNNEL_PORT} --out-toml ${TRUSTTUNNEL_OUT_FILE}")
      else
        actions+=("run 3xui-work-sun inbound create-trusttunnel --port ${TRUSTTUNNEL_PORT} --out-toml ${TRUSTTUNNEL_OUT_FILE}")
      fi
    elif [[ "${MODE}" == "upgrade" ]]; then
      actions+=("preserve any existing TrustTunnel inbound and certs untouched")
    fi
    if [[ "${IPV6_MODE}" == "enable" ]]; then
      actions+=("run 3xui-work-sun inbound create-ipv6 (idempotent: VLESS-REALITY-VISION-IPV6 :20443, VLESS-REALITY-XHTTP-H2-IPV6 :20444, OPENVPN-UDP-IPV6 :21194, OPENVPN-TCP-IPV6 :21195, TRUSTTUNNEL-IPV6 :28444)")
    fi
    if [[ -n "${CASCADE_BUNDLE}" ]]; then
      actions+=("run 3xui-work-sun cascade set-exit --bundle ${CASCADE_BUNDLE} --ip-family ${CASCADE_IP_FAMILY} --tt-preset ${CASCADE_TT_PRESET}")
    fi
  fi

  local with_ipv6_inbounds=0
  if [[ "${IPV6_MODE}" == "enable" ]]; then
    with_ipv6_inbounds=1
  fi

  python3 - "${MODE}" "${BRANCH}" "${TARGET_VERSION}" "${CORE_PROFILE}" "${WITH_H2FLOW}" "${WITH_OPENVPN}" "${NO_STARTER_INBOUNDS}" "${REALITY_MODE}" "${H2FLOW_PORT}" "${OPENVPN_PORT}" "${starter_count}" "${ROLLBACK_TARGET}" "${IPV6_MODE}" "${with_ipv6_inbounds}" "${ALLOW_DOWNGRADE}" "${PURGE_ACME}" "${PURGE_BACKUPS}" "${actions[@]}" <<'PY'
import json, sys
mode, branch, target_ver, core_p, with_h2, with_ovpn, no_starter, r_mode, h2_port, ovpn_port, s_count, rb_target, ipv6_mode, with_v6_ib, allow_dg, purge_acme, purge_bkp = sys.argv[1:18]
plan = sys.argv[18:]
payload = {
    'status': 'DRY_RUN_OK',
    'publicRepo': 'https://github.com/greatxof/3xui-work-sun',
    'githubTokenRequired': False,
    'mode': mode,
    'branch': branch,
    'targetVersion': target_ver,
    'allowDowngrade': bool(int(allow_dg)),
    'purgeAcme': bool(int(purge_acme)),
    'purgeBackups': bool(int(purge_bkp)),
    'coreProfile': core_p,
    'withH2FlowInbound': bool(int(with_h2)),
    'withOpenVPNInbound': bool(int(with_ovpn)),
    'noStarterInbounds': bool(int(no_starter)),
    'ipv6Mode': ipv6_mode,
    'dedicatedIpv6Inbounds': bool(int(with_v6_ib)),
    'realityMode': r_mode,
    'h2FlowPort': int(h2_port),
    'openVPNPort': int(ovpn_port),
    'starterInboundCount': int(s_count),
    'actions': plan,
}
if rb_target:
    payload['rollbackTarget'] = rb_target
print(json.dumps(payload, indent=2))
PY
}

print_post_summary() {
  local ui_script="${OPT_WORK_SUN}/release/install_ui.py"
  if [[ -f "${ui_script}" ]] && command -v python3 >/dev/null 2>&1; then
    local ui_mode="info"
    if [[ "${MODE}" == "install" ]]; then
      ui_mode="install"
    elif [[ "${MODE}" == "upgrade" ]]; then
      ui_mode="upgrade"
    fi
    local ui_args=(
      --mode "${ui_mode}"
      --data-dir "${DATA_DIR}"
      --opt-dir "${OPT_WORK_SUN}"
      --save-card "${ACCESS_CARD_OUT}"
    )
    if [[ "${MODE}" == "install" && "${INSTALL_STARTED_EPOCH}" != "0" ]]; then
      ui_args+=(--since-epoch "${INSTALL_STARTED_EPOCH}")
    fi
    PYTHONPATH="${OPT_WORK_SUN}/release" python3 "${ui_script}" "${ui_args[@]}" || true
    return 0
  fi
  log_info "Installation / upgrade completed. Run 'sudo 3xui-work-sun info' for server summary."
}

main() {
  parse_args "$@"
  validate_version_tag "${TARGET_VERSION}"
  if (( DRY_RUN == 1 )); then
    print_dry_run_plan
    exit 0
  fi

  check_host_prereqs
  ensure_base_tools

  trap cleanup EXIT
  if [[ "${MODE}" == "list-backups" ]]; then
    run_list_backups
    exit 0
  fi
  if [[ "${MODE}" == "rollback" ]]; then
    run_rollback
    print_post_summary
    exit 0
  fi
  if [[ "${MODE}" == "uninstall" ]]; then
    run_uninstall
    exit 0
  fi

  WORKDIR="$(mktemp -d)"
  ui_init_log
  local repo_dir="${WORKDIR}/${REPO_NAME}"

  log_info "Fetching public repository ${REPO_URL} (ref=${BRANCH}, no GitHub token required)..."
  fetch_public_repo "${repo_dir}"

  if [[ "${MODE}" == "upgrade" ]]; then
    run_upgrade "${repo_dir}"
  else
    run_clean_install "${repo_dir}"
  fi

  print_post_summary
}

main "$@"
