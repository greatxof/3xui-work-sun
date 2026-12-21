# 🚀 3XUI-WORK-SUN

[![Release](https://img.shields.io/github/v/release/greatxof/3xui-work-sun?color=blue)](https://github.com/greatxof/3xui-work-sun/releases/latest)
[![Core CI](https://github.com/greatxof/3xui-work-sun/actions/workflows/core-ci.yml/badge.svg)](https://github.com/greatxof/3xui-work-sun/actions/workflows/core-ci.yml)
[![Release Verify](https://github.com/greatxof/3xui-work-sun/actions/workflows/release-verify.yml/badge.svg)](https://github.com/greatxof/3xui-work-sun/actions/workflows/release-verify.yml)
[![Quality Gate Status](https://sonarcloud.io/api/project_badges/measure?project=greatxof_3xui-work-sun&metric=alert_status)](https://sonarcloud.io/summary/new_code?id=greatxof_3xui-work-sun)
![Go Pure-Go SQLite](https://img.shields.io/badge/Go-CGO__ENABLED%3D0%20Pure--Go%20SQLite-00ADD8)
![Arch](https://img.shields.io/badge/arch-linux%2Famd64%20%7C%20linux%2Farm64-brightgreen)

Standalone, production-hardened **Debian 13 (`trixie`)**, **Ubuntu 24.04 LTS (`noble`)**, and **Ubuntu 26.04 LTS (`resolute`)** (`systemd`, `linux/amd64` & `linux/arm64`) stack combining a Pure-Go SQLite `3x-ui` panel (`CGO_ENABLED=0`, static binaries without `glibc`), `Jolymmiles/Xray-core` / `upstream`, strict two-domain `Nginx` + ACME TLS (adaptive HTTP/2 for Nginx 1.24–1.28), unified persistent firewall (`nftables + ufw`), five offline HTML5 web decoys, **9 starter protocols out of the box** (12 IPv4 inbounds with the 4-profile TrustTunnel anti-DPI suite + 5 dedicated IPv6 inbounds), and a native **Multi-Exit Cascade (`1 Entry → up to 8 Exits`)**.

Repository: `https://github.com/greatxof/3xui-work-sun` (public standalone repository, no `GH_TOKEN` or SSH keys required).

## ⚡ One-Command Quickstart (`v1.13.0` / Debian 13 + Ubuntu 24.04/26.04 LTS + `arm64` + Multi-Exit Cascade)

```bash
# 1) Clean install (IPv4-only, 12 starter inbounds with 4-profile TrustTunnel suite; explicit --domain & --sub-domain required):
curl -fsSL https://raw.githubusercontent.com/greatxof/3xui-work-sun/main/quick-install.sh | sudo bash -s -- \
  --domain example.com --sub-domain sub.example.com --acme-email admin@example.com

# 2) Clean install with Dual-Stack IPv6 (12 IPv4 + 5 dedicated IPv6 inbounds + NAT66 = 17):
curl -fsSL https://raw.githubusercontent.com/greatxof/3xui-work-sun/main/quick-install.sh | sudo bash -s -- \
  --domain example.com --sub-domain sub.example.com --acme-email admin@example.com --ipv6 enable --web-placeholder xonix

# 3) Idempotent in-place upgrade (SSH-resilient detached worker; for cascade setups, always upgrade Exit nodes first, then Entry):
curl -fsSL https://raw.githubusercontent.com/greatxof/3xui-work-sun/main/quick-install.sh | sudo bash -s -- --upgrade --ipv6 enable

# 4) Fail-closed version pinning, worker status/attach & controlled downgrade:
curl -fsSL https://raw.githubusercontent.com/greatxof/3xui-work-sun/main/quick-install.sh | sudo bash -s -- --upgrade --version v1.13.0
curl -fsSL https://raw.githubusercontent.com/greatxof/3xui-work-sun/main/quick-install.sh | sudo bash -s -- --upgrade --version v1.12.2 --allow-downgrade
sudo bash quick-install.sh --status
sudo bash quick-install.sh --attach

# 5) Rollback & safe full uninstall (ACME /var/lib/3xui-preview-acme is preserved by default):
curl -fsSL https://raw.githubusercontent.com/greatxof/3xui-work-sun/main/quick-install.sh | sudo bash -s -- --rollback --yes
curl -fsSL https://raw.githubusercontent.com/greatxof/3xui-work-sun/main/quick-install.sh | sudo bash -s -- --uninstall --yes --dry-run
curl -fsSL https://raw.githubusercontent.com/greatxof/3xui-work-sun/main/quick-install.sh | sudo bash -s -- --uninstall --yes
```

### What to Do Next (Post-Install)

1. **Open the panel & retrieve credentials:** copy the full Unicode summary table printed at the end of `quick-install.sh` (also saved to `/root/3xui-work-sun-access.txt`, mode `0600`, and available anytime via `sudo 3xui-work-sun info` or `/var/lib/3xui-work-sun/preview-panel.json`).
2. **Connect clients:**
   - **Subscriptions (VLESS REALITY Vision/XHTTP IPv4 & IPv6, Hysteria2, AWG, WG):** copy `https://sub.example.com/<subPath>/<subId>` from the client card and import into `Happ`, `Incy`, `v2rayN`, `v2rayNG`, `Mihomo`, or `sing-box`.
   - **OpenVPN `.ovpn` profiles (IPv4, IPv6 UDP, IPv6 TCP):** starter IPv4 profile is saved to `/root/starter-openvpn.ovpn`; download IPv4 (`:41194`), IPv6 UDP (`:21194`), and IPv6 TCP (`:21195`) `.ovpn` files from the panel client card or `https://sub.example.com/<subPath>/ovpn/<subId>.ovpn`.
   - **TrustTunnel (`tt://?` & `.toml`):** starter `.toml` profiles are saved under `/root/starter-trusttunnel*.toml`; download QR/links from the panel or `https://sub.example.com/<subPath>/trusttunnel/<subId>.toml`. For offline Android & Windows batch import, use [`tools/trusttunnel-import/`](tools/trusttunnel-import/README.md).
3. **Verify services & CLI on the VPS:**
   ```bash
   systemctl status 3xui-work-sun.service nginx.service 'x-ui-openvpn@*' 'x-ui-trusttunnel@*' --no-pager
   ss -tulnp | grep -E "443|19445|20443|20444|21194|21195|24443|28443|28444|28445|28446|29177|41194|51820"
   nft list ruleset
   3xui-work-sun cascade status --json
   3xui-work-sun uninstall --full --dry-run --json
   ```

## 🌐 Multi-Exit Cascade (`v1.11.0`–`v1.11.1`, `1 Entry → up to 8 Exits`)

- **Variant 1A paired `:443` trunks:** `xhttp-primary` (`vless-tls-xhttp` behind Nginx HTTP/2 TLS 1.3 → `127.0.0.1:19441`, service email `<trunk-email>-xhttp-tls`, default `cascade-entry-trunk-xhttp-tls`) + `vision-fallback` (`vless-reality-vision` via Nginx stream → `127.0.0.1:9443`) run simultaneously without SNI collision; legacy `v1.10.0` collisions are auto-excluded (`LEGACY_V110_XHTTP_REALITY_443_COLLISION`).
- **Dedicated `CASCADE-<SLUG>-*` inbounds (slots `0..7`, `cascade-state-v3`):** local inbounds (including local OpenVPN & TrustTunnel) are never disabled. Each exit allocates isolated ports (`19446+slot` XHTTP behind Nginx `cascade_xhttp_routes` `/cx-<slug>-<rand>/`, `20445+slot` Vision, `29443+slot` native `CASCADE-*-TRUSTTUNNEL` via TT-B `[forward_protocol.socks5]` → `127.0.0.1:(62900+id)` `auth=password`, optional `24444+slot` Hysteria2, optional `29178+slot` AmneziaWG 3.1 `10.88.(33+slot).0/24`) and `SubSortIndex` `18+slot*5..22+slot*5`.
- **Web UI (`/panel/cascade`) & CLI:** `3xui-work-sun cascade {export-bundle [--allow-on-entry]|set-exit|update-exit|status|mode|resync|disable|delete}` with all-or-nothing `CascadeTransaction` (SQLite WAL online backup + Nginx/Xray rollback).

## 🧩 9 Starter Protocols (12 IPv4 Inbounds by Default)

1. `VLESS-REALITY-XHTTP-H2` (TCP `8443`, loopback behind `:443`, Xray)
2. `VLESS-TLS-XHTTP-H2` (TCP `443` via Nginx TLS → `127.0.0.1:19441`, Xray)
3. `VLESS-REALITY-VISION` (TCP `9443`, loopback behind `:443`, Raw TCP + `xtls-rprx-vision`, Xray)
4. `WIREGUARD` (UDP `51820`, `10.89.8.0/24`, `noKernelTun: true`, MTU `1420`, Xray)
5. `AMNEZIAWG-3.1` (UDP `29177`, `10.88.32.0/24`, embedded `amneziawgnet 3.1.20260828`, zero-downtime H01 reconcile)
6. `HYSTERIA2` (UDP `443` → `24443` via `nftables`, QUIC/TLS ALPN `h3`, Xray)
7. `XHTTP-REALITY-ENC-H2FLOW` (TCP `10443`, loopback behind `:443`, XHTTP + REALITY Self-Steal + `VLESS Encryption` + `h2Flow`/`h2mux`)
8. `OpenVPN (Error-Free)` (UDP `41194`, patched `openvpn-errorfree` via `x-ui-openvpn@<id>.service`, ECDSA P-256 PKI, `tls-crypt`)
9. `TrustTunnel` 4-profile anti-DPI suite (`--trusttunnel-profile suite|single`, default `suite`, `x-ui-trusttunnel@<id>.service`): `TT-H2-STEALTH` (`:28443`), `TT-QUIC-MOBILE` (`:28445`), `TT-DECOY-SNI` (`:28446`), and `TT-MUX443-H2` (`:443` via Nginx `ssl_preread` → `127.0.0.1:19445`)

### 5 Dedicated IPv6 Inbounds (`--ipv6 enable`)

| # | Protocol / Transport | Tag (`SubSortIndex`) | Port / `listen` | Starter Client (`email`) | Subscription / Profile |
|---|---|---|---|---|---|
| 1 | `VLESS REALITY Vision [IPv6]` | `VLESS-REALITY-VISION-IPV6` (`9`) | TCP `20443` / `2001:db8::10` | `starter-vless-reality-vision-v6` | `vless://<uuid>@[2001:db8::10]:20443?...` |
| 2 | `VLESS XHTTP REALITY [IPv6]` | `VLESS-REALITY-XHTTP-H2-IPV6` (`10`) | TCP `20444` / `2001:db8::10` | `starter-vless-reality-xhttp-v6` | `vless://<uuid>@[2001:db8::10]:20444?...` |
| 3 | `OpenVPN [IPv6 UDP]` (`fd00:10:8:11::/64`) | `OPENVPN-UDP-IPV6` (`11`) | UDP `21194` / `2001:db8::10` | `starter-openvpn-udp-v6` | `.ovpn` (`proto udp6`) |
| 4 | `OpenVPN [IPv6 TCP]` (`fd00:10:8:12::/64`) | `OPENVPN-TCP-IPV6` (`12`) | TCP `21195` / `2001:db8::10` | `starter-openvpn-tcp-v6` | `.ovpn` (`proto tcp6-client`) |
| 5 | `TrustTunnel [IPv6]` (`antiDpi`, `0x0F`) | `TRUSTTUNNEL-IPV6` (`17`) | TCP+UDP `28444` / `2001:db8::10` | `starter-trusttunnel-v6` | `tt://?` / `.toml` (`[2001:db8::10]:28444`) |

## Documentation

- Primary overview (Russian): [README.md](README.md)
- Installation & Flags: [docs/INSTALLATION.md](docs/INSTALLATION.md)
- Operations & Diagnostics: [docs/OPERATIONS.md](docs/OPERATIONS.md)
- Upgrade, Rollback & Uninstall: [docs/UPGRADE_AND_ROLLBACK.md](docs/UPGRADE_AND_ROLLBACK.md)
- Architecture, ADR & Recovery: [ARCHITECTURE.md](ARCHITECTURE.md), [DECISIONS.md](DECISIONS.md), [docs/RECOVERY.md](docs/RECOVERY.md)
- H2Flow Guide & Protocols: [docs/GUIDE_XRAY_CORE_AND_H2FLOW.md](docs/GUIDE_XRAY_CORE_AND_H2FLOW.md), [docs/protocols/README.md](docs/protocols/README.md)
- Hardening (`H01–H05`): [H01](docs/hardening01/H01_AWG_ZERO_DOWNTIME.md) … [H05](docs/hardening01/H05_RELEASE_CONSISTENCY.md)
- TrustTunnel Client Importers: [tools/trusttunnel-import/README.md](tools/trusttunnel-import/README.md)
