# 🚀 3XUI-WORK-SUN

[![Release](https://img.shields.io/github/v/release/greatxof/3xui-work-sun?color=blue)](https://github.com/greatxof/3xui-work-sun/releases/latest)
[![Core CI](https://github.com/greatxof/3xui-work-sun/actions/workflows/core-ci.yml/badge.svg)](https://github.com/greatxof/3xui-work-sun/actions/workflows/core-ci.yml)
[![Quality Gate Status](https://sonarcloud.io/api/project_badges/measure?project=greatxof_3xui-work-sun&metric=alert_status)](https://sonarcloud.io/summary/new_code?id=greatxof_3xui-work-sun)
![Go Pure-Go SQLite](https://img.shields.io/badge/Go-CGO__ENABLED%3D0%20Pure--Go%20SQLite-00ADD8)
![Arch](https://img.shields.io/badge/arch-linux%2Famd64%20%7C%20linux%2Farm64-brightgreen)

Standalone, production-hardened Debian 13 (`systemd`) stack combining a Pure-Go SQLite `3x-ui` panel (`CGO_ENABLED=0`, static `linux/amd64` & `linux/arm64` binaries without `glibc`), `Jolymmiles/Xray-core` / `upstream`, strict two-domain `Nginx` + ACME TLS, five offline HTML5 web decoys, VPS country-flag inbound remarks, and **all 8 starter inbounds out of the box** — including `VLESS XHTTP h2Flow` and `OpenVPN (Error-Free)`.

Repository: `https://github.com/greatxof/3xui-work-sun` (public standalone repository, no `GH_TOKEN` or SSH keys required).

## ⚡ One-Command Install & Upgrade (`v1.5.0`)

```bash
# 1) Clean install without IPv6 (IPv4-only; requires DNS A records for example.com and sub.example.com):
curl -fsSL https://raw.githubusercontent.com/greatxof/3xui-work-sun/main/quick-install.sh | sudo bash -s -- --domain example.com --sub-domain sub.example.com --acme-email admin@example.com --ipv6 disable --web-placeholder xonix

# 2) Clean install with IPv6 (Dual-Stack IPv4+IPv6; requires DNS A and AAAA records for example.com and sub.example.com):
curl -fsSL https://raw.githubusercontent.com/greatxof/3xui-work-sun/main/quick-install.sh | sudo bash -s -- --domain example.com --sub-domain sub.example.com --acme-email admin@example.com --ipv6 enable --web-placeholder xonix

# 3) Idempotent in-place upgrade (v1.4.3 -> v1.5.0; creates backup snapshot, preserves DB/PKI/clients):
curl -fsSL https://raw.githubusercontent.com/greatxof/3xui-work-sun/main/quick-install.sh | sudo bash -s -- --upgrade

# 4) Lightweight transit relay (--role ru-relay, transparent TCP/UDP :443 relay without panel DB):
curl -fsSL https://raw.githubusercontent.com/greatxof/3xui-work-sun/main/quick-install.sh | sudo bash -s -- --role ru-relay --domain relay.example.com --upstream example.com:443

# Roll back:
curl -fsSL https://raw.githubusercontent.com/greatxof/3xui-work-sun/main/quick-install.sh | sudo bash -s -- --rollback --yes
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

## Documentation

- Primary overview (Russian): [README.md](README.md)
- Installation & Flags: [docs/INSTALLATION.md](docs/INSTALLATION.md)
- Operations & Diagnostics: [docs/OPERATIONS.md](docs/OPERATIONS.md)
- Upgrade & Rollback: [docs/UPGRADE_AND_ROLLBACK.md](docs/UPGRADE_AND_ROLLBACK.md)
- Architecture & Recovery: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md), [docs/DECISIONS.md](docs/DECISIONS.md), [docs/RECOVERY.md](docs/RECOVERY.md)
- H2Flow Guide & Protocols: [docs/GUIDE_XRAY_CORE_AND_H2FLOW.md](docs/GUIDE_XRAY_CORE_AND_H2FLOW.md), [docs/protocols/README.md](docs/protocols/README.md)
- Hardening (`H01–H05`): [H01](docs/hardening01/H01_AWG_ZERO_DOWNTIME.md) … [H05](docs/hardening01/H05_RELEASE_CONSISTENCY.md)
