# Stage 0 Audit Report: `3xui-work-sun`, `Jolymmiles/Xray-core` (`h2Flow` / `h2mux`), and `MHSanaei/3x-ui v3.11.0–v3.12.0`

> [!NOTE]
> **Архивный отчёт (снимок состояния на 2026-11-30, коммит `f8e2a01`).** Содержит исторические результаты аудита этапа Stage 0. Актуальное состояние проекта (`v1.11.1`), архитектура и инструкции приведены в [GEMINI.md](GEMINI.md), [ARCHITECTURE.md](ARCHITECTURE.md) и [README.md](README.md).

**Target Repository:** `greatxof/3xui-work-sun`  
**Audit Date:** 2026-11-30  
**Base Commit Audited:** `f8e2a01` (`main`)  
**Upstream Panel Reference:** `MHSanaei/3x-ui` (`v3.11.0` -> `v3.12.0`)  
**Custom Core Reference:** `Jolymmiles/Xray-core` (`main`, latest release `v26.11.10-1249`)

---

## 1. Architecture Audit of `greatxof/3xui-work-sun`

`3xui-work-sun` is a standalone, hardened Debian 13 (amd64, `systemd`) deployment and lifecycle stack combining:
- **Panel (`panel-src/` -> `panel/x-ui`):** Forked `3x-ui` (`3.11.0-work-sun`, Go 1.27 + React/Vite/TypeScript frontend) with SQLite persistence (`25` tables including `sqlite_sequence`) and embedded `amneziawgnet` (`H01` zero-downtime hot gRPC reconcile via loopback SOCKS5 bridge).
- **Xray Core (`panel/bin/xray-linux-amd64`):** Currently pinned to upstream `XTLS/Xray-core v26.11.9` (`e87bce586acdb9136aa5b1f1d9c8db9f1ea1d145b6d86368c7f6f662f9f6a66d`), launched as a child process of `x-ui`.
- **Six Native Managed Inbounds:**
  1. `VLESS-REALITY-XHTTP-H2` (P0, TCP `8443`, `xhttp` `stream-up` + `reality`)
  2. `VLESS-TLS-XHTTP-H2` (P1, loopback TCP `19441` behind public Nginx TCP `443` + `grpc_pass` + SAN TLS)
  3. `VLESS-REALITY-VISION` (P3, TCP `9443`, `tcp` + `xtls-rprx-vision` + `reality`)
  4. `WIREGUARD` (UDP `51820`, `10.89.8.0/24`, `noKernelTun: true`, MTU `1420`, Xray child)
  5. `AMNEZIAWG-3.1` (UDP `29177`, `10.88.32.0/24`, `kernelMode: false`, MTU `1420`, embedded `amneziawgnet` in `x-ui`)
  6. `HYSTERIA2` (UDP `24443`, QUIC/TLS ALPN `h3`, Xray child)
- **Installer & Hardening Orchestration (`install.sh`, `upgrade.sh`, `release/*.py`):**
  - `release/universal_installer.py`: single-command installer, GitHub release downloader with HTTPS-only redirect guard, public IPv4 validation, and credential output.
  - `release/safe_updater.py`: 9-stage Ed25519-signed updater (`CHECK -> VERIFY -> BACKUP -> DRY_RUN -> STAGING -> TEST -> DEPLOY -> VERIFY_POST -> COMPLETE`) with `O_CREAT|O_EXCL|O_NOFOLLOW` atomic writes and `RECOVERY_REQUIRED` fail-closed journals (`release/recovery_journal.py`).
  - `release/release_contract.py` & `scripts/verify_release_consistency.py`: strict Ed25519 manifest contract pinning `x-ui`, `xray`, `amneziawg-go`, `awg`, `nginx` Debian packages, 25 SQLite tables, and 5 web placeholders.
  - `release/preview_panel_api.py` & `release/preview_panel_inbounds.py`: loopback-only `PanelAPI` client (`127.0.0.1:2053`) with Bearer token auth and no-redirect enforcement.
- **CLI (`bin/3xui-work-sun` -> `web/manager/cli.py`):** Currently exposes only the `web` subcommand tree (`list`, `status`, `preview`, `select`, `set`, `verify`, `rollback`, `reset`, `repair`, `map-domain`, `unmap-domain`). There is **no** `core`, `inbound`, or `preflight` CLI yet, and **no** mechanism to switch Xray cores or manage `h2Flow` presets.
- **CI & Hygiene (`scripts/secret_scan.py`, `.github/workflows/*.yml`):** Enforces LF line endings on `.sh/.py/.go/.yml`, zero secrets/PEM private keys/SQLite binaries/personal paths, and signed manifest parity.

### Key Architectural Constraints Identified
1. **No Xray Core Switcher:** `release/release_contract.py` and `release/safe_updater.py` hard-pin `xray` to `26.11.9`. Switching between `XTLS/Xray-core` and `Jolymmiles/Xray-core` requires a dedicated core manager that tracks active core metadata and capabilities without breaking `release-manifest.json` offline parity.
2. **Web UI Form Stripping Risk (`panel-src/frontend`):** `panel-src/frontend/src/schemas/protocols/stream/xhttp.ts` defines a strict Zod schema (`XHttpStreamSettingsSchema`) without `.passthrough()`. Re-saving an inbound in the 3x-ui React web form strips custom `xhttpSettings` keys (`h2Flow`, `muxKeepAliveSecs`, `muxKeepAliveBytes`), whereas the Go backend (`xray.InboundConfig.StreamSettings` as `json_util.RawMessage`) and `/panel/api/inbounds/{add,update}` preserve them verbatim.
3. **`flow` and `XHTTP` Restriction:** `xtls-rprx-vision` is designed for raw/TCP and is incompatible with XHTTP transport in standard Xray-core configs. In `xhttp-reality-encryption-xtls-h2Flow`, `clients[].flow` **must** remain `""` (empty) and `disableFlow: true` should be set on the panel inbound so `x-ui` does not auto-restore `xtls-rprx-vision`.

---

## 2. Deep-Dive Analysis of `Jolymmiles/Xray-core`

Audited from `Jolymmiles/Xray-core` (`main`, release `v26.11.10-1249` based on upstream `XTLS/Xray-core v26.11.9`, built with Go `1.27.3` and `-tags http2legacy`).

### Release Asset Layout (`linux/amd64` & `linux/arm64`)
- Release API: `https://api.github.com/repos/Jolymmiles/Xray-core/releases/latest` (or `/tags/<tag>`)
- `linux/amd64`: `Xray-linux-64.zip` + `Xray-linux-64.zip.dgst`
- `linux/arm64`: `Xray-linux-arm64-v8a.zip` + `Xray-linux-arm64-v8a.zip.dgst`
- Note: Matches upstream `XTLS/Xray-core` naming (`Xray-linux-64.zip`, `Xray-linux-arm64-v8a.zip`, `.dgst` digest files), enabling a unified downloader and verifier.

### Verified JSON Schema & Fields (from `infra/conf/transport_method.go`, `infra/conf/xray.go`, `transport/internet/splithttp/config.proto`, `docs/FORK.md`)

1. **XHTTP `h2Flow` Governor (`streamSettings.xhttpSettings.h2Flow`, protobuf field `102`):**
   - `enabled` (`bool`): `true` enables the HTTP/2 flow-control governor (`mode=1`), `false` disables it (`mode=2`).
   - `maxStreamReceiveWindow` (`int32`): `0` (default 6 MiB) or `65535..1073741824` (1 GiB).
   - `maxConnectionReceiveWindow` (`int32`): `0` (default 6 MiB) or `65535..1073741824`.
   - `maxConnectionSendWindow` (`int32`): `0` (default 4 MiB), `-1` (lift limit), or `65535..1073741824`.
   - `queueCuts` (`bool`): default `true`; `false` sets `NoQueueCuts=true`.
   - Can appear directly under `xhttpSettings.h2Flow` (canonical in `SplitHTTPConfig`) or inside `extra.h2Flow`.

2. **XHTTP Mux.Cool KeepAlive (`xhttpSettings.muxKeepAliveSecs` / `muxKeepAliveBytes`, fields `100` & `101`):**
   - Type: `Int32Range` string (e.g., `"25-45"`, `"64-256"`).
   - Active in `stream-up` and `packet-up` modes (never `stream-one`). Pokes idle Mux.Cool TCP downlinks over XHTTP.

3. **`h2mux` / `sing-mux` (`common/singmux/H2MUX_DESIGN.md`, `infra/conf/xray.go`):**
   - **Server-side:** Every VLESS inbound automatically detects `sing-mux` carriers on destination `sp.mux.sing-box.arpa:444` (protocol byte `0` = `smux`, protocol byte `2` = `h2mux`). No mandatory top-level `"smux"` block is needed on inbound; optional `InboundDetourConfig.smux` supports `"h2muxMaxReadFrameSize"` (`int64`, `0` = 1 MiB default, or `H2MuxFrameSizeMin..H2MuxFrameSizeMax`) and `"brutal-opts"`.
   - **Client-side (`OutboundDetourConfig.smux`):**
     - `enabled` (`bool`), `protocol` (`"smux"` | `"h2mux"`), `maxConnections` (`int32`), `minStreams` (`int32`), `maxStreams` (`int32`, mutually exclusive with `maxConnections`/`minStreams`), `padding` (`bool`), `onlyTcp` (`bool`), `logicalHalfClose` (`"off"` | `"auto"` | `"require"`, `"off"` required when `protocol == "h2mux"`), `brutal-opts`.
   - **Mux.Cool (`OutboundDetourConfig.mux`):** `maxReuseTimes` (`int32`, `0..60000`, default 1024 in v26.11.9+), `concurrency` (`0..128` -> `128`).

4. **REALITY Fork Deviations:**
   - `realitySettings.requireMlkem` (`bool`, default `false`, field `100`): accepts both X25519MLKEM768 and X25519-only clients (such as `sing-box` and `Mihomo`).
   - `realitySettings.browser` (`"auto"` optional): enables browser-aligned target probes and ticket behavior.
   - `minClientVer` / `maxClientVer`: no implicit `26.3.27` floor when omitted.
   - Malformed REALITY private keys / shortIds are rejected cleanly at inbound build time instead of panicking.

---

## 3. Gap Analysis: `3xui-work-sun` (`3.11.0-work-sun`) vs `MHSanaei/3x-ui v3.11.0–v3.12.0`

| Area | `MHSanaei/3x-ui v3.11.0–v3.12.0` | `3xui-work-sun` (`f8e2a01`) | Gap & Target Action |
|---|---|---|---|
| **Unencrypted Outbound Guard (`v26.10.29+`)** | Save-time refusal of unencrypted VLESS/Trojan outbounds pointing to `100.64.0.0/10`, `198.18.0.0/15`, non-RFC1918 or public destinations | Present inside Go `panel-src` (`ValidateOutboundConfig`), absent in Python deployment/config tooling | **Implement** in `release/xray_preflight.py` for offline/CLI preflight before applying configs |
| **Scheduled `geodata` Validation** | Refuses non-`.dat`, >100 assets, invalid cron, `@every < 1m` | Go `infra/conf/geodata.go` validates at runtime only; no Python preflight | **Implement** full `geodata` preflight check in `release/xray_preflight.py` |
| **Freedom `finalRules` Migration** | Rewrites `blockDelay` -> `delay`; strips `delay`/`logLevel` on non-`block` rules; validates `logLevel` | Runtime staging config uses `finalRules` without `blockDelay`, but Python tooling lacks validator/migrator | **Implement** validator + optional `auto_fix_freedom` normalizer in `release/xray_preflight.py` |
| **Safer Config Apply** | Rejects unbindable ports/addresses and failed `xray -test` before replacing active config | `safe_updater.py` protects binary updates, but no standalone Xray `config.json` atomic apply + port-bind check | **Implement** `safer_apply_xray_config` (preflight + port check + `xray run -test` + backup + atomic swap + auto-rollback) |
| **REALITY Target Resilience** | Automatic probe and fallback to spare REALITY target | Static single `target` in `preview_profiles.py` / `preview_transport.py` | **Implement** `probe_reality_target` & `select_reality_target` TLS 1.3 ALPN `h2` prober with fallback list |
| **Core Upgrade Safety** | Keeps old Xray serving until new core is downloaded & tested | `fetch_preview_components.py` only fetches pinned `v26.11.9` at build time | **Implement** `release/xray_core_manager.py` with `.dgst` verification, `xray run -test` pre-swap check, auto-rollback & `rollback` command |
| **Security Hardening (Auth, Sessions, Bounds)** | Session key rotation, fresh login session, WS origin check, listener conn caps, `Cache-Control: no-store` on sub routes, AWG/TUIC bounds | Inherits `v3.11.0` base + Nginx strict two-domain isolation + loopback API (`127.0.0.1:2053`) | **Documented**; loopback-only panel exposure behind Nginx mitigates unauthenticated listener exposure; future `panel-src` rebase to `v3.12.0` recommended separately |
| **Built-in MCP (`/panel/api/mcp`)** | Optional token-scoped MCP server (off by default) | Not present in `3.11.0-work-sun` | **Deferred** (out of scope for Python/CLI integration; noted for future Go rebase) |
| **Cipher Suites (`cs`) & `finalmask` / SNI Pools** | Present in `v3.11.0–v3.12.0` (`panel-src` already has `finalmask` validators) | Partially present in `panel-src`; not exposed in Python CLI presets | **Compatible**; preset generator leaves clean extension points |
| **Kernel AmneziaWG / Multi-device WG** | `3x-ui v3.12.0` adds `install-awg-kernel` & multi-device WG | `3xui-work-sun` **explicitly mandates** `kernelMode: false` (`amneziawgnet` + `H01` zero-downtime) & strict WG/AWG isolation | **Not Applicable (By Design)** — preserved `H01` embedded `amneziawgnet` invariant |

---

## 4. Read-Only Baseline Audit of Staging VPS

Performed read-only over SSH prior to any changes:
- **OS & Kernel:** Debian GNU/Linux 13 (`trixie`), `6.12.85+deb13-amd64`, `x86_64` (`amd64`).
- **Active Panel Service:** `3xui-pro-fork.service` (`active (running)`), `WorkingDirectory=/opt/3xui-pro-fork/panel`, `XUI_DB_FOLDER=/var/lib/3xui-pro-fork`, `XUI_BIN_FOLDER=/opt/3xui-pro-fork/panel/bin`.
- **Installed Versions:**
  - `x-ui`: `3.11.0` (`3.11.0-work-sun`, verified in `/var/lib/3xui-work-sun/installed-release.json`)
  - `xray-linux-amd64`: `Xray 26.11.9` (`676eaf6`, `go1.27.3 linux/amd64`), SHA256 `e87bce586acdb9136aa5b1f1d9c8db9f1ea1d145b6d86368c7f6f662f9f6a66d`
  - Auxiliary stack directory: `/opt/3xui-work-sun` (with `/usr/local/bin/3xui-work-sun` symlink/wrapper)
- **Active Inbounds (`x-ui.db` & `ss`):**
  - `1`: `VLESS-REALITY-XHTTP-H2` (`vless`, TCP `8443`, `xhttp`, `reality`)
  - `2`: `VLESS-TLS-XHTTP-H2` (`vless`, TCP `127.0.0.1:19441` behind Nginx `443`, `xhttp`, `none`)
  - `3`: `VLESS-REALITY-VISION` (`vless`, TCP `9443`, `tcp`, `reality`)
  - `4`: `WIREGUARD` (`wireguard`, UDP `51820`)
  - `5`: `AMNEZIAWG-3.1` (`amneziawg`, UDP `29177`, Xray internal SOCKS5 bridge `127.0.0.1:65105`)
  - `6`: `HYSTERIA2` (`hysteria`, UDP `24443`, `hysteria`, `tls`)
- **Xray `outbounds` (`config.json`):** `direct` (`freedom` with `finalRules`: block `geoip:private`, allow rest — already compliant with `v26.11.9` syntax), `blocked` (`blackhole`). No `geodata` section present.
- **Free Port Availability:** TCP `10443` is unused and safe for live verification of `xhttp-reality-encryption-xtls-h2Flow` without affecting ports `22`, `80`, `443`, `2053`, `2096`, `8443`, `9443`, `51820`, `29177`, `24443`.
