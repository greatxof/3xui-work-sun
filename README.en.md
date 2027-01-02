# 🚀 3XUI-WORK-SUN

[![Release](https://img.shields.io/github/v/release/greatxof/3xui-work-sun?color=blue)](https://github.com/greatxof/3xui-work-sun/releases/latest)
[![Core CI](https://github.com/greatxof/3xui-work-sun/actions/workflows/core-ci.yml/badge.svg)](https://github.com/greatxof/3xui-work-sun/actions/workflows/core-ci.yml)
[![Release Verify](https://github.com/greatxof/3xui-work-sun/actions/workflows/release-verify.yml/badge.svg)](https://github.com/greatxof/3xui-work-sun/actions/workflows/release-verify.yml)
[![Quality Gate Status](https://sonarcloud.io/api/project_badges/measure?project=greatxof_3xui-work-sun&metric=alert_status)](https://sonarcloud.io/summary/new_code?id=greatxof_3xui-work-sun)
![Go Pure-Go SQLite](https://img.shields.io/badge/Go%201.27.5-CGO__ENABLED%3D0%20Pure--Go%20SQLite-00ADD8)
![Arch](https://img.shields.io/badge/arch-linux%2Famd64%20%7C%20linux%2Farm64-brightgreen)
[![License](https://img.shields.io/github/license/greatxof/3xui-work-sun)](LICENSE)

> 🇷🇺 **Русская документация:** [README.md](README.md) · 🔁 **Reverse Tunnel Guide (`ADR-030`):** [docs/REVERSE_TUNNEL.en.md](docs/REVERSE_TUNNEL.en.md) ([RU](docs/REVERSE_TUNNEL.md)) · 🤖 **MCP Server Guide (`/panel/api/mcp`):** [docs/MCP.en.md](docs/MCP.en.md) ([RU](docs/MCP.md))

Standalone, production-hardened VPN/Proxy server stack **v1.16.0** (panel contract **`3.12.0-work-sun`**) for **Debian 13 (`trixie`)**, **Ubuntu 24.04 LTS (`noble`)**, and **Ubuntu 26.04 LTS (`resolute`)** (`systemd`, **`linux/amd64` & `linux/arm64`**).

Deployed with a single command (`quick-install.sh`), `3xui-work-sun` integrates:
- a customized `3x-ui` panel built with **Go `1.27.5`** (`CGO_ENABLED=0`, Pure-Go SQLite `modernc.org/sqlite` — fully static `ELF64` binaries with zero `glibc` runtime coupling);
- pinned **`xray-core v26.11.9`** (`upstream` and `Jolymmiles/Xray-core` profile with `h2Flow` / `h2mux`);
- strict two-domain **`Nginx`** (adaptive HTTP/2 for Nginx `1.24–1.28`) + Let's Encrypt SAN TLS + L4 `stream ssl_preread` `:443` multiplexer + live `Self-Steal` decoy, **5 offline single-file HTML5 web placeholders**, and **Stealth Panel Gate (`ADR-029`)** — stock Nginx knock-cookie access (`/auth/login?<K>=<V>` → `HttpOnly; Secure; SameSite=Lax` cookie, strict `404` for unauthenticated external requests);
- unified persistent firewall service `3xui-work-sun-firewall.service` (`nftables + ufw`);
- **9 starter protocols out of the box** (12 IPv4 inbounds including the 4-profile `TrustTunnel v1.3.1` anti-DPI suite + **5 dedicated IPv6 inbounds** when `--ipv6 enable` is active);
- native **Multi-Exit Cascade** (`1 Entry → up to 8 Exits`, `/panel/cascade`), native **Reverse Tunnel (`ADR-030`)** (`Reverse Exit` via NAT/CGNAT bridges + `Reverse Publish` HTTPS/WebSocket/L4 + standalone `--role reverse-bridge`), and a lightweight stateless transit relay (`--role ru-relay`);
- **`Ed25519 + SHA-256`** signed release manifests (`H05` contract) and an opt-in loopback-isolated **MCP server** (`/panel/api/mcp`).

Repository: `https://github.com/greatxof/3xui-work-sun` (independent public repository stripped of upstream sponsor banners and telemetry; no `GH_TOKEN` or SSH keys required to install).

---

## ⚡ Operational Cheat Sheet (`v1.16.0`)

*(All examples use reserved RFC placeholders: `example.com`, `sub.example.com`, `198.51.100.10`, `2001:db8::10`).*

### 1. Clean Install

```bash
# 1) Clean install (IPv4-only, 12 starter inbounds with 4-profile TrustTunnel suite; explicit domains required):
curl -fsSL https://raw.githubusercontent.com/greatxof/3xui-work-sun/main/quick-install.sh | sudo bash -s -- \
  --domain example.com --sub-domain sub.example.com --acme-email admin@example.com

# 2) Clean install with full Dual-Stack IPv6 (12 IPv4 + 5 dedicated IPv6 inbounds + NAT66 = 17):
curl -fsSL https://raw.githubusercontent.com/greatxof/3xui-work-sun/main/quick-install.sh | sudo bash -s -- \
  --domain example.com --sub-domain sub.example.com --acme-email admin@example.com --ipv6 enable --web-placeholder xonix

# 3) Non-mutating dry-run plan before provisioning:
curl -fsSLO https://raw.githubusercontent.com/greatxof/3xui-work-sun/main/quick-install.sh
bash quick-install.sh --domain example.com --sub-domain sub.example.com --dry-run
```

### 2. Upgrade to `v1.16.0` (`--upgrade`)

> [!IMPORTANT]
> For cascade topologies (**Entry → Exit**), always upgrade **Exit nodes first**, then the **Entry node**. Upgrades run inside an SSH-resilient detached worker with pre-flight `Ed25519 + SHA-256` verification, an online SQLite `VACUUM INTO` backup, and idempotent migrations (preserving zero-mode `<sub_domain>:443 → 18443` when 0 reverse tunnels exist). On existing `<= v1.14.0` hosts, Stealth Panel Gate is initialized in pass-through mode (`enabled: false`) during `--upgrade` so existing access is preserved; enable it anytime with `sudo 3xui-work-sun security panel-gate enable`.

```bash
# Idempotent fail-closed upgrade pinned to v1.16.0:
curl -fsSL https://raw.githubusercontent.com/greatxof/3xui-work-sun/main/quick-install.sh | sudo bash -s -- \
  --upgrade --version v1.16.0

# Manage Stealth Panel Gate (Knock-Cookie Access, ADR-029):
sudo 3xui-work-sun security panel-gate status
sudo 3xui-work-sun security panel-gate show
sudo 3xui-work-sun security panel-gate enable --ttl-days 30
sudo 3xui-work-sun security panel-gate rotate
sudo 3xui-work-sun security panel-gate disable

# Upgrade to latest release and ensure dedicated IPv6 inbounds:
curl -fsSL https://raw.githubusercontent.com/greatxof/3xui-work-sun/main/quick-install.sh | sudo bash -s -- \
  --upgrade --ipv6 enable

# Inspect or re-attach to the background installer/updater worker:
sudo bash quick-install.sh --status
sudo bash quick-install.sh --attach
```

### 3. Safe Rollback & Controlled Downgrade (`--allow-downgrade`)

```bash
# List standardized snapshots (/root/backups/3xui-work-sun/<UTC_STAMP>-<VERSION>/) and roll back in one step:
sudo 3xui-work-sun rollback --list
sudo 3xui-work-sun rollback --dry-run
sudo 3xui-work-sun rollback --yes
# (or via quick-install.sh: curl -fsSL https://raw.githubusercontent.com/greatxof/3xui-work-sun/main/quick-install.sh | sudo bash -s -- --rollback --yes)

# Controlled downgrade to an earlier signed tag (blocked fail-closed unless --allow-downgrade is specified):
curl -fsSL https://raw.githubusercontent.com/greatxof/3xui-work-sun/main/quick-install.sh | sudo bash -s -- \
  --upgrade --version v1.13.3 --allow-downgrade
```

### 4. Post-Deploy Integrity (`H05`) & Config Verification

```bash
# Verify Ed25519 signature, SHA-256 checksums of all installed files/placeholders, 25 SQLite tables, and systemd state:
sudo python3 /opt/3xui-work-sun/scripts/verify_release_consistency.py --installed --require-signature

# Validate generated Xray v26.11.9 config.json against active core capabilities:
sudo 3xui-work-sun preflight check-config --config /opt/3xui-work-sun/panel/bin/config.json --json

# Print full server summary card (panel URL, domains, subscription paths, and active inbounds):
sudo 3xui-work-sun info
```

### 5. Clean Uninstall (`--uninstall`)

```bash
# Preview every service, firewall table, and path scheduled for removal (--dry-run):
sudo 3xui-work-sun uninstall --full --dry-run --json

# Full uninstall of services, binaries, nftables/ufw rules, configs, and SQLite DB (ACME certificates are preserved!):
sudo 3xui-work-sun uninstall --full --yes
# (or via quick-install.sh: curl -fsSL https://raw.githubusercontent.com/greatxof/3xui-work-sun/main/quick-install.sh | sudo bash -s -- --uninstall --yes)
```

> [!WARNING]
> **Be careful with `--purge-acme`:** by default, uninstallation **preserves** Let's Encrypt certificates under `/var/lib/3xui-preview-acme` so reinstalling on the same domains will not hit Let's Encrypt weekly rate limits. Pass `--purge-acme` (and `--purge-backups`) **only** when permanently decommissioning the VPS.

---

## 📦 Pinned Stack & Supported Platforms (`v1.16.0`)

| Component / Layer | Version / Contract | Details |
|---|---|---|
| **Supported OS & Arch** | Debian 13 (`trixie`), Ubuntu 24.04 LTS (`noble`), Ubuntu 26.04 LTS (`resolute`) | `systemd`, native **`linux/amd64`** (`x86_64`) and **`linux/arm64`** (`aarch64`) support |
| **`panel/x-ui`** | `v1.14.0` (`3.12.0-work-sun`, backward-compatible with `3.11.0-work-sun`) | **Go `1.27.5`**, `CGO_ENABLED=0`, Pure-Go `modernc.org/sqlite` (WAL, 24 app tables + `sqlite_sequence`), static `ELF64` binaries, React 19 + Ant Design 6 + Vite 8, opt-in MCP `/panel/api/mcp` (`go-sdk v1.8.0`) |
| **`xray-core`** | Strictly pinned to **`v26.11.9`** (`upstream` / `Jolymmiles/Xray-core`) | Default profile `jolymmiles-h2flow` (`h2Flow` / `h2mux` + `VLESS Encryption`), managed via `3xui-work-sun core` |
| **`amneziawg-go` + `awg`** | `3.1.20260828` + `3.1.20260812` | Embedded `AMNEZIAWG-3.1` + `HeaderProtectionKey` inside `x-ui` MainPID, `< 1 s` zero-downtime hot gRPC reconcile (`H01`) |
| **`openvpn-errorfree`** | `2.6-errorfree` (`linux/amd64` & `linux/arm64`) | AntiZapret `Error-Free` UDP patch, portable ABI (`OPENSSL_3.0.0` / `GLIBC_2.38`), `x-ui-openvpn@<id>.service`, ECDSA P-256 PKI + `tls-crypt`, IPv4 + IPv6 UDP6/TCP6 + NAT66 |
| **`trusttunnel-endpoint`** | `1.3.1` (`linux/amd64` & `linux/arm64`) | AdGuard GPG + SHA-256 verified, `x-ui-trusttunnel@<id>.service`, 4-profile anti-DPI suite + `TRUSTTUNNEL-IPV6` + TT-B `socks5` cascade bridge |
| **`nginx`** | `1.24.0`..`1.28.x` (signed distro APT packages) | Two-domain SAN TLS isolation, adaptive HTTP/2, L4 `stream ssl_preread` `:443` mux, `Self-Steal` decoy (`:19444`), **Stealth Panel Gate** (`404` without cookie, `0600` snippets), and WAN `404` guard for `/panel/api/mcp` |

---

## 🧩 Protocols, Subscriptions & Network Architecture

### 1. Nine Starter Protocols (12 IPv4 Inbounds + 5 Dedicated IPv6 Inbounds)

1. **`VLESS XHTTP REALITY` (`P0`, TCP `8443` loopback behind `:443`):** XHTTP H2 + REALITY (`Self-Steal` `:19444`), anti-16KB hardening.
2. **`VLESS XHTTP TLS` (`P1`, TCP `443` → `127.0.0.1:19441`):** XHTTP H2 (`stream-up`) behind Nginx SAN TLS 1.3.
3. **`VLESS REALITY Vision` (`P3`, TCP `9443` loopback behind `:443`):** Raw TCP + `xtls-rprx-vision` REALITY, crash-free live client updates with `testseed`.
4. **`WireGuard` (UDP `51820`):** Pure RFC 7748 (`10.89.8.0/24`, `noKernelTun: true`, MTU `1420`) with **hitless per-peer live updates** by `publicKey` (no Xray restart or handshake drop for unaffected peers), `.conf` / JSON (`finalmask`) / `MikroTik .rsc` export.
5. **`AmneziaWG 3.1` (UDP `29177`):** embedded `amneziawgnet 3.1.20260828` + `HeaderProtectionKey` (`10.88.32.0/24`, MTU `1420`) with `< 1 s` hot gRPC reconcile (`H01`).
6. **`Hysteria2` (UDP `443` → `24443`):** QUIC / TLS ALPN `h3` with atomic IPv4+IPv6 `nftables` DNAT (`UDP 443 -> 24443`).
7. **`VLESS XHTTP h2Flow` (TCP `10443` loopback behind `:443`):** XHTTP + REALITY Self-Steal + `VLESS Encryption` + `h2Flow`/`h2mux` (`flow=""`).
8. **`OpenVPN (Error-Free)` (UDP `41194`):** patched `openvpn-errorfree` via `x-ui-openvpn@<id>.service`, ECDSA P-256 PKI, `tls-crypt`.
9. **`TrustTunnel v1.3.1` 4-Profile Anti-DPI Suite (`x-ui-trusttunnel@<id>.service`):**
   - `TT-H2-STEALTH` (`:28443/tcp`, `http2_only`, `chrome`, ACME/auto TLS, `antiDpi`, `0x0F` `client_random_auth_key`);
   - `TT-QUIC-MOBILE` (`:28445/tcp+udp`, `http3` QUIC, `okhttp`, PMTU `1250`, active migration, `0x0F`);
   - `TT-DECOY-SNI` (`:28446/tcp`, `http2_only`, `firefox`, self-signed `CA:TRUE` DER pinning `0x08` + `0x0B` bitmask);
   - `TT-MUX443-H2` (`:443/tcp` via `Nginx stream ssl_preread` → `127.0.0.1:19445`, raw L4 TLS passthrough, `safari`, `0x0F`);
   - Offline Android & Windows client importers (`TLV v2` `tt://?`): [`tools/trusttunnel-import/`](tools/trusttunnel-import/README.md).

**Dedicated Dual-Stack IPv6 Inbounds (`--ipv6 enable`):** binds explicitly to the host global IPv6 (`2001:db8::10`) with isolated `*-v6` starter clients and `subId`s:
- `VLESS-REALITY-VISION-IPV6` (`:20443/tcp`, `SubSortIndex: 9`) & `VLESS-REALITY-XHTTP-H2-IPV6` (`:20444/tcp`, `SubSortIndex: 10`);
- `OPENVPN-UDP-IPV6` (`:21194/udp`, `fd00:10:8:11::/64`, `SubSortIndex: 11`) & `OPENVPN-TCP-IPV6` (`:21195/tcp`, `fd00:10:8:12::/64` + NAT66, `SubSortIndex: 12`);
- `TRUSTTUNNEL-IPV6` (`:28444/tcp+udp`, `antiDpi` + `0x0F`, `SubSortIndex: 17`).

### 2. Multi-Exit Cascade (`cascade_relay`) & Stateless RU-Relay (`ru_relay`)

- **Multi-Exit Cascade (`release/cascade_relay.py`, UI `/panel/cascade`, `1 Entry → up to 8 Exits`):** pairs up to 8 independent Exit servers (`cascade-state-v3`, `slot 0..7`) without disabling local inbounds. Uses simultaneous SNI-collision-free `:443` trunks (`vless-tls-xhttp` + `vless-reality-vision` under fail-closed `burstObservatory`), dedicated `CASCADE-<SLUG>-*` inbounds (including native `CASCADE-<SLUG>-TRUSTTUNNEL` via TT-B `[forward_protocol.socks5]` → Xray loopback `127.0.0.1:(62900+id)` `auth=password`), `Entry + Exit` loop prevention (`--allow-on-entry`), bundle-free `cascade update-exit`, and all-or-nothing `CascadeTransaction`.
- **Stateless RU-Relay (`--role ru-relay`, `release/ru_relay.py`):** lightweight L4 `Nginx stream` TCP/UDP `:443` (plus optional `--relay-trusttunnel` for `28443/28445/28446`) forwarder to `--upstream 198.51.100.10:443` with zero panel, DB, or ACME footprint.
- **Reverse Tunnel (`release/reverse_tunnel.py`, `--role reverse-bridge`, `ADR-030`, [docs/REVERSE_TUNNEL.en.md](docs/REVERSE_TUNNEL.en.md)):** native `xray-core v26.11.9` VLESS Simple Reverse Proxy (`up to 8 slots`, `slot 0..7`) over paired `:443` transports (`VLESS-XHTTP-TLS` `/assets/rx-<slug>-<12hex>/` → `127.0.0.1:(19500+slot)` + `VLESS-REALITY-VISION` on `<sub_domain>:443` via `127.0.0.1:19447` with zero-mode stream bypass when 0 tunnels exist): outbound internet routing via NAT/CGNAT nodes (`Reverse Exit`: `--routing-mode {rules,inbounds,both}`, `--preset {ru-local,ai,streaming,antibot,google,youtube-antibot,all}`, and dedicated `REVERSE-<SLUG>-VLESS-XHTTP-TLS` client inbound at `SubSortIndex = 58 + slot*5`), local service exposure (`Reverse Publish`: `https://<main_domain>/pub-<slug>/` with WebSocket or L4 `30000..32767` `tcp`/`udp`/`tcp,udp` locked to a literal `--target <IP:port>`), two-way Zero-Trust (`portal-ingress-block` + `freedom.finalRules`), and one-command bridge deployment via `quick-install.sh --role reverse-bridge --bundle <file|->`.

### 3. Opt-In WARP (`warp_presets`), JSON Subscriptions (`udphop`, `xdns`, Balancers) & Two-Domain Nginx

- **Selective Opt-In WARP (`release/warp_presets.py`):** domain/category routing presets (`ai`, `streaming`, `antibot`, `google`, `youtube-antibot`, `all`) are never auto-enabled during install/upgrade; manage explicitly via `3xui-work-sun routing warp-preset`.
- **JSON Subscriptions (`v1.14.0`):**
  - **`udphop` (`intervalRemote` / `remotePorts`):** `release/finalmask_presets.py` emits Xray `v26.11.9`-valid `{"mode": "intervalRemote", "remotePorts": "...", "interval": "30-60"}`, propagates `finalmask` into WireGuard JSON outbounds, preserves `h2Params`, and transparently normalizes legacy `udp[].settings.port` via `migrate_legacy_udphop_finalmask()` and Go `maskcompat.UpgradeLegacyUDPHop`.
  - **Client Balancers (`sub_balancers`), DNS (`xdns` / `subJsonDns`), and `roscomvpn-routing`:** supports client-side `burstObservatory` balancers and custom DNS blocks in JSON subscriptions, enforces an `8 MiB` response budget per subscription render, and runs an atomic 6-hour background sync of 36 `roscomvpn-routing` rulesets (`Happ`, `Incy`, `Mihomo`).
- **Two-Domain Nginx + `Self-Steal` + 5 Offline HTML5 Placeholders:** separates the primary decoy/panel/XHTTP domain (`example.com`, live `Self-Steal` `:19444` with `Alt-Svc: h3=":443"; ma=86400`, atomic symlink switcher across `xonix`, `screenlab-v2`, `ekranlab-offline`, `lode-runner`, `lode-runner-mac1984`) from the dedicated subscription domain (`sub.example.com`, `no-referrer`, `no-store`, `421 Misdirected Request` on SNI/Host mismatch).

---

## 🛡️ Supply-Chain Integrity (`H05`) & Panel Hardening (`v1.14.0`)

- **`Ed25519 + SHA-256` Release Manifests (`H05`):** every release ships [`release-manifest.json`](release-manifest.json) + detached [`release-manifest.json.sig`](release-manifest.json.sig) verified against [`configs/release/release-signing-pub.pem`](configs/release/release-signing-pub.pem) before any mutation in `quick-install.sh` and the 9-stage `SafeUpdater` (`H04`).
- **Panel `3.12.0-work-sun` Hardening (`ADR-028`):** one-time `SessionSecretRotation`, `s.Clear()` on login, transactional `LOGIN_EPOCH` increment + 2FA reset, TOTP secret normalization, IP-wide + `inFlight` login rate-limiter (`16 KiB` body / `256 B` username caps), proxy-aware WebSocket `Origin` check (`X-Forwarded-Proto: https`), `NewLimitListener(2048, 256)` (loopback exempt), `GzipStatic` pooling, geodata download budgets (`128 MiB` / `60s` idle / mode `0600`), `8 MiB` subscription cap, and `netsafe` SSRF protection (legacy IPv4 normalization, redirect validation, JSON depth `16`, no HTTPS → HTTP downgrade).

---

## 🤖 Built-In Opt-In MCP Server (`/panel/api/mcp`)

Starting in `v1.14.0`, the panel includes a stateless **Streamable HTTP MCP server** (`Model Context Protocol`, `go-sdk v1.8.0`, 44 tools across `inbounds`, `clients`, `server`, and `panel`) for AI-assisted diagnostics and operations (**Cursor**, **Claude Code / Desktop**, **Codex CLI**, **Gemini CLI**).

**Three-Layer Defense Model:**
1. **Disabled by default (`mcpEnable = "false"` → HTTP `404`):** hidden until explicitly enabled in **`Panel Settings → Security → API Token`**.
2. **Hard WAN block in Nginx (`HTTP 404`):** `location = /<panel_path>/panel/api/mcp { return 404; }` and `location ^~ /<panel_path>/panel/api/mcp/ { return 404; }` block external `:443` access even when `mcpEnable` is turned on.
3. **Loopback-only SSH tunnel + Bearer Token + H05 guard:** reachable only on `127.0.0.1:<web_port>` with `Authorization: Bearer <API_TOKEN>`, prompt-injection fencing (`<untrusted-log-data>`) on `get_logs`, and a hard `H05` block preventing binary installation or panel self-updates via MCP.

```bash
# Forward a local SSH tunnel to the panel's loopback port (<web_port> from `sudo 3xui-work-sun info`):
ssh -N -L 127.0.0.1:2053:127.0.0.1:<web_port> root@198.51.100.10
# Local MCP client endpoint: http://127.0.0.1:2053/<panel_path>/panel/api/mcp
```

👉 **Full step-by-step guide, Cursor / Claude / Codex / Gemini CLI configs, token scope matrix, 44-tool reference, and `curl` checks:** **[docs/MCP.en.md](docs/MCP.en.md)** (Russian: **[docs/MCP.md](docs/MCP.md)**).

---

## 📚 Documentation Index

- **Reverse Tunnel Guide (`ADR-030`)**: **[docs/REVERSE_TUNNEL.en.md](docs/REVERSE_TUNNEL.en.md)** (Russian: **[docs/REVERSE_TUNNEL.md](docs/REVERSE_TUNNEL.md)**)
- **MCP Server Guide (`/panel/api/mcp`)**: **[docs/MCP.en.md](docs/MCP.en.md)** (Russian: **[docs/MCP.md](docs/MCP.md)**)
- **Russian Overview & Full CLI Reference**: [README.md](README.md)
- **Architecture, ADR, Deploy & Security**: [ARCHITECTURE.md](ARCHITECTURE.md), [DECISIONS.md](DECISIONS.md), [DEPLOY.md](DEPLOY.md), [SECURITY.md](SECURITY.md), [TESTING.md](TESTING.md), [SETUP.md](SETUP.md)
- **Installation, Operations & Upgrades**: [docs/INSTALLATION.md](docs/INSTALLATION.md), [docs/OPERATIONS.md](docs/OPERATIONS.md), [docs/UPGRADE_AND_ROLLBACK.md](docs/UPGRADE_AND_ROLLBACK.md), [docs/RECOVERY.md](docs/RECOVERY.md)
- **H2Flow Guide & Protocols**: [docs/GUIDE_XRAY_CORE_AND_H2FLOW.md](docs/GUIDE_XRAY_CORE_AND_H2FLOW.md), [docs/protocols/README.md](docs/protocols/README.md)
- **Production Hardening (`H01–H05`)**: [H01](docs/hardening01/H01_AWG_ZERO_DOWNTIME.md) … [H05](docs/hardening01/H05_RELEASE_CONSISTENCY.md)
- **TrustTunnel Offline Client Importers**: [tools/trusttunnel-import/README.md](tools/trusttunnel-import/README.md)
- **Contributing & Changelog**: [CONTRIBUTING.md](CONTRIBUTING.md), [CHANGELOG.md](CHANGELOG.md)
