# 🚀 3XUI-WORK-SUN

[![Release](https://img.shields.io/github/v/release/greatxof/3xui-work-sun?color=blue)](https://github.com/greatxof/3xui-work-sun/releases/latest)
[![Core CI](https://github.com/greatxof/3xui-work-sun/actions/workflows/core-ci.yml/badge.svg)](https://github.com/greatxof/3xui-work-sun/actions/workflows/core-ci.yml)
[![Quality Gate Status](https://sonarcloud.io/api/project_badges/measure?project=greatxof_3xui-work-sun&metric=alert_status)](https://sonarcloud.io/summary/new_code?id=greatxof_3xui-work-sun)
![Go Pure-Go SQLite](https://img.shields.io/badge/Go-CGO__ENABLED%3D0%20Pure--Go%20SQLite-00ADD8)
![Arch](https://img.shields.io/badge/arch-linux%2Famd64%20%7C%20linux%2Farm64-brightgreen)

Standalone, production-hardened Debian 13 (`systemd`) stack combining a Pure-Go SQLite `3x-ui` panel (`CGO_ENABLED=0`, static `linux/amd64` & `linux/arm64` binaries without `glibc`), `Jolymmiles/Xray-core` / `upstream`, strict two-domain `Nginx` + ACME TLS, five offline HTML5 web decoys, VPS country-flag inbound remarks, and **all 9 starter inbounds out of the box** — including `VLESS XHTTP h2Flow`, `OpenVPN (Error-Free)`, and `TrustTunnel`.

Repository: `https://github.com/greatxof/3xui-work-sun` (public standalone repository, no `GH_TOKEN` or SSH keys required).

## ⚡ One-Command Quickstart (`v1.6.0` / TrustTunnel TSPU Suite)

Clean installs provision the base stack plus the **4-profile TrustTunnel anti-DPI suite** (`--trusttunnel-profile suite|single`, default `suite`: `TT-H2-STEALTH` `:28443`, `TT-QUIC-MOBILE` `:28445` with PMTU `1250` & active migration, `TT-DECOY-SNI` `:28446` with self-signed SAN pinning & bitmask, and `TT-MUX443-H2` on `127.0.0.1:19445` multiplexed on external `TCP :443` via `Nginx stream ssl_preread` with `externalPort: 443`) and **5 dedicated IPv6 inbounds** when `--ipv6 enable` is passed (`TRUSTTUNNEL-IPV6` `:28444` with `antiDpi` + `client_random_auth_key`).

```bash
# 1) Clean install (IPv4-only):
curl -fsSL https://raw.githubusercontent.com/greatxof/3xui-work-sun/main/quick-install.sh | sudo bash

# 2) Clean install with full IPv6 (Dual-Stack: Xray VLESS-REALITY Vision/XHTTP + OpenVPN UDP/TCP + NAT66):
curl -fsSL https://raw.githubusercontent.com/greatxof/3xui-work-sun/main/quick-install.sh | sudo bash -s -- --ipv6 enable

# 3) Idempotent in-place upgrade to the latest release (preserves DB/PKI/clients and provisions IPv6):
curl -fsSL https://raw.githubusercontent.com/greatxof/3xui-work-sun/main/quick-install.sh | sudo bash -s -- --upgrade --ipv6 enable

# Non-interactive example (RFC placeholders: 198.51.100.10 / 2001:db8::10 for example.com & sub.example.com):
curl -fsSL https://raw.githubusercontent.com/greatxof/3xui-work-sun/main/quick-install.sh | sudo bash -s -- \
  --domain example.com --sub-domain sub.example.com --acme-email admin@example.com --ipv6 enable --web-placeholder xonix

# Roll back:
curl -fsSL https://raw.githubusercontent.com/greatxof/3xui-work-sun/main/quick-install.sh | sudo bash -s -- --rollback --yes
```

### What to Do Next (Post-Install)

1. **Open the panel & retrieve credentials:** copy the randomized panel URL (`https://example.com/<panel_path>/`) and generated credentials printed at the end of `quick-install.sh` (or inspect `sudo cat /var/lib/3xui-pro-fork/preview-panel.json`, mode `0600`).
2. **Connect clients:**
   - **Subscriptions (VLESS REALITY Vision/XHTTP IPv4 & IPv6, Hysteria2, AWG, WG):** copy `https://sub.example.com/<subPath>/<subId>` from the client card and import into `Happ`, `Incy`, `v2rayN`, `v2rayNG`, `Mihomo`, or `sing-box`.
   - **OpenVPN `.ovpn` profiles (IPv4, IPv6 UDP, IPv6 TCP):** the starter IPv4 profile is saved to `/root/starter-openvpn.ovpn`; download IPv4 (`:41194`), IPv6 UDP (`:21194`), and IPv6 TCP (`:21195`) `.ovpn` files from the panel client card or `https://sub.example.com/<subPath>/ovpn/<subId>.ovpn`.
3. **Verify services & firewall on the VPS:**
   ```bash
   systemctl status 3xui-pro-fork.service nginx.service 'x-ui-openvpn@*' --no-pager
   ss -tulnp | grep -E "443|20443|20444|21194|21195|24443|29177|41194|51820"
   nft list ruleset
   3xui-work-sun inbound create-ipv6
   ```

## 🧩 8 Pre-Installed Inbounds

1. `VLESS-REALITY-XHTTP-H2` (TCP `8443`, Xray)
2. `VLESS-TLS-XHTTP-H2` (TCP `443` via Nginx TLS → `127.0.0.1:19441`, Xray)
3. `VLESS-REALITY-VISION` (TCP `9443`, Raw TCP + `xtls-rprx-vision`, Xray)
4. `WIREGUARD` (UDP `51820`, `10.89.8.0/24`, `noKernelTun: true`, MTU `1420`, Xray)
5. `AMNEZIAWG-3.1` (UDP `29177`, `10.88.32.0/24`, embedded `amneziawgnet 3.1.20260828`, `HeaderProtectionKey`, zero-downtime H01 reconcile)
6. `HYSTERIA2` (UDP `24443`, QUIC/TLS ALPN `h3`, Xray)
7. `XHTTP-REALITY-ENC-H2FLOW` (TCP `10443`, XHTTP + REALITY Self-Steal + `VLESS Encryption` + `h2Flow`/`h2mux`)
8. `OpenVPN (Error-Free)` (UDP `41194`, patched `openvpn-errorfree` managed via `x-ui-openvpn@<id>.service`, ECDSA P-256 PKI, `tls-crypt`, `.ovpn` endpoint `panel/api/inbounds/<id>/ovpn/<email>`)
9. `TrustTunnel` (TCP+UDP `28443`, verified `trusttunnel-endpoint` `v1.3.1` managed via `x-ui-trusttunnel@<id>.service`, HTTP/1.1+2+3 QUIC, `tt://?` Deep Link QR and `.toml` export via `panel/api/inbounds/<id>/trusttunnel/<email>`)

### Dedicated IPv6 Inbounds (`--ipv6 enable`, `v1.5.2`)

When installing or upgrading with `--ipv6 enable` on a host with a global IPv6 address (e.g., IPv4 `198.51.100.10` + IPv6 `2001:db8::10` with AAAA records for `example.com` and `sub.example.com`), four dedicated IPv6 inbounds (2 VLESS REALITY + 2 OpenVPN for UDP and TCP separately) are idempotently provisioned in addition to the base stack. **In IPv4-only mode (without `--ipv6 enable`), these inbounds are not created.**

| # | Protocol / Transport | Tag (`SubSortIndex`) | Port / `listen` | Starter Client (`email`) | Subscription / Profile |
|---|---|---|---|---|---|
| 9 | `<FLAG> ⚡ VLESS REALITY Vision [IPv6]` (`VLESS + TCP Vision + REALITY`) | `VLESS-REALITY-VISION-IPV6` (`9`) | TCP `20443` / `2001:db8::10` | `starter-reality-vision-v6` | `vless://<uuid>@[2001:db8::10]:20443?...` |
| 10 | `<FLAG> 🚀 VLESS XHTTP REALITY [IPv6]` (`VLESS + XHTTP stream-up + REALITY`) | `VLESS-REALITY-XHTTP-H2-IPV6` (`10`) | TCP `20444` / `2001:db8::10` | `starter-xhttp-reality-v6` | `vless://<uuid>@[2001:db8::10]:20444?...` |
| 11 | `<FLAG> 🛡️ OpenVPN [IPv6 UDP]` (`openvpn-errorfree`, `proto udp6`, `fd00:10:8:11::/64`) | `OPENVPN-UDP-IPV6` (`11`) | UDP `21194` / `2001:db8::10` | `starter-openvpn-udp-v6` | `.ovpn` (`proto udp6`, `remote 2001:db8::10 21194`) |
| 12 | `<FLAG> 🛡️ OpenVPN [IPv6 TCP]` (`openvpn-errorfree`, `proto tcp6-server`, `fd00:10:8:12::/64`) | `OPENVPN-TCP-IPV6` (`12`) | TCP `21195` / `2001:db8::10` | `starter-openvpn-tcp-v6` | `.ovpn` (`proto tcp6-client`, `remote 2001:db8::10 21195`) |

- **Socket isolation & firewall:** `listen` binds to the server's exact global IPv6 address (preventing socket conflicts with IPv4 inbounds, Nginx, and Hysteria2), and firewall rules are applied automatically (`nftables` `table inet xui_work_sun`: `meta nfproto ipv6 tcp dport { 20443, 20444, 21195 } accept` and `meta nfproto ipv6 udp dport { 21194 } accept`, plus `table inet xui_openvpn` / `table ip6 xui_openvpn_nat` NAT66 and `net.ipv6.conf.all.forwarding=1`, as well as `ufw` / `ip6tables` support).
- **Separate OpenVPN IPv6 UDP & TCP:** each inbound gets its own `tun-ovpn-<id>`, isolated IPv4 subnet (`10.8.11.0/24` / `10.8.12.0/24`), unique ULA IPv6 `/64` subnet (`fd00:10:8:11::/64` / `fd00:10:8:12::/64`), `server-ipv6`, `push "route-ipv6 2000::/3"`, `push "redirect-gateway def1 ipv6 bypass-dhcp"`, and IPv6 DNS (`push "dhcp-option DNS6 ..."`).
- **Zero DB collisions & explicit IPv6 endpoints:** unique `-v6` client emails and `subId`s avoid `UNIQUE(email)` / `UNIQUE(sub_id)` collisions (preserving separate traffic & live speed stats); VLESS links use bracketed IPv6 hosts (`[2001:db8::10]:port`), and `.ovpn` exports emit `proto udp6` / `proto tcp6-client` with `remote 2001:db8::10 <port>`.

```bash
# Clean install with dedicated IPv6 inbounds:
curl -fsSL https://raw.githubusercontent.com/greatxof/3xui-work-sun/main/quick-install.sh | sudo bash -s -- --ipv6 enable

# Idempotent upgrade to v1.5.2 with dedicated IPv6 inbounds:
curl -fsSL https://raw.githubusercontent.com/greatxof/3xui-work-sun/main/quick-install.sh | sudo bash -s -- --upgrade --version v1.5.2 --ipv6 enable

# Manual / idempotent re-run via CLI:
3xui-work-sun inbound create-ipv6

# Server verification (listening sockets and nftables rules):
ss -tulnp | grep -E "20443|20444|21194|21195"
nft list table inet xui_work_sun
nft list table ip6 xui_openvpn_nat
```

## Documentation

- Primary overview (Russian): [README.md](README.md)
- Installation & Flags: [docs/INSTALLATION.md](docs/INSTALLATION.md)
- Operations & Diagnostics: [docs/OPERATIONS.md](docs/OPERATIONS.md)
- Upgrade & Rollback: [docs/UPGRADE_AND_ROLLBACK.md](docs/UPGRADE_AND_ROLLBACK.md)
- Architecture & Recovery: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md), [docs/DECISIONS.md](docs/DECISIONS.md), [docs/RECOVERY.md](docs/RECOVERY.md)
- H2Flow Guide & Protocols: [docs/GUIDE_XRAY_CORE_AND_H2FLOW.md](docs/GUIDE_XRAY_CORE_AND_H2FLOW.md), [docs/protocols/README.md](docs/protocols/README.md)
- Hardening (`H01–H05`): [H01](docs/hardening01/H01_AWG_ZERO_DOWNTIME.md) … [H05](docs/hardening01/H05_RELEASE_CONSISTENCY.md)
