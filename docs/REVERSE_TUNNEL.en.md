# 🔁 Reverse Tunnel Guide (`ADR-030` / `v1.16.0`)

> 🇷🇺 **Русская версия:** [REVERSE_TUNNEL.md](REVERSE_TUNNEL.md)

Starting in **`v1.16.0`** (`ADR-030`), `3xui-work-sun` provides a native **Reverse Tunnel** subsystem powered by **`VLESS Simple Reverse Proxy`** (`xray-core v26.11.9`) with **zero external binaries** (`0` new H05 assets) and **zero SQLite schema changes** (`24` application tables, `SCHEMA_CONTRACT_VERSION = 1`).

A remote node (**Bridge**) behind NAT, CGNAT, a residential ISP, or a restrictive firewall initiates an **outbound connection to TCP `:443`** on your public `3xui-work-sun` server (**Portal**), allowing the Portal to route client traffic or published services back across the established tunnel.

*(All examples below exclusively use reserved RFC placeholders: `example.com`, `sub.example.com`, `198.51.100.10`, `2001:db8::10`).*

---

## 0. Upgrading an Existing Portal to `v1.16.0` & Verifying Zero-Mode

Right after upgrading from `v1.15.1`, the stack stays in **zero-mode** (`0` active tunnels: `127.0.0.1:19447` is not opened and `sub.example.com:443` in `Nginx stream` continues routing directly to `127.0.0.1:18443`):

```bash
# 1. Idempotent Portal upgrade pinned to signed tag v1.16.0 (without --purge-acme):
curl -fsSL https://raw.githubusercontent.com/greatxof/3xui-work-sun/main/quick-install.sh | sudo bash -s -- \
  --upgrade --version v1.16.0

# 2. Verify H05 Ed25519 signature (107 files) and Reverse Tunnel zero-mode:
sudo python3 /opt/3xui-work-sun/scripts/verify_release_consistency.py --installed --require-signature
sudo 3xui-work-sun reverse status --json
sudo 3xui-work-sun reverse doctor --json
# Expected: {"ok": true, "tunnelCount": 0, "visionMuxActive": false, "issues": []}
```

---

## 1. Architecture & Paired `:443` Transports

Each reverse tunnel (`up to 8 slots`, `slot 0..7`) establishes **two simultaneous reverse trunks over TCP `:443`** supervised by `burstObservatory` (`leastPing`):

1. **Primary — `VLESS-XHTTP-TLS` (`example.com:443`):**
   - Blends into standard HTTP/2 traffic behind stock `Nginx` SAN TLS under a unique high-entropy path `/assets/rx-<slug>-<12hex>/` → `127.0.0.1:(19500+slot)` (`REVERSE-PORTAL-<SLUG>-XHTTP`, `access_log off;`).
2. **Fallback — `VLESS-REALITY-VISION` (`sub.example.com:443`):**
   - When `>= 1` active tunnel uses Vision, `Nginx stream` (`ssl_preread`) switches `sub.example.com:443` to `upstream reverse_sub_vision_backend` (`127.0.0.1:19447 max_fails=1 fail_timeout=2s;` + `127.0.0.1:18443 backup;`, without `proxy_protocol` on `stream`).
   - The dedicated `REVERSE-PORTAL-VISION-MUX` (`127.0.0.1:19447`) authenticates Bridge connections via per-tunnel `(UUID, shortId)` credentials and forwards regular HTTPS subscription requests with `xver: 1` to the mirrored `sub.example.com` block on `127.0.0.1:19444` (strictly isolated from `panel-gate`, panel console routes, and `/pub-*`).
   - **Zero-mode (`0` active tunnels):** when no reverse tunnels are active (including right after `--upgrade` from `v1.15.1`), `Nginx stream` routes `sub.example.com:443` directly to `127.0.0.1:18443`. On single-domain setups (no `sub_domain`), reverse tunnels automatically operate in `XHTTP-only` mode (`SINGLE_DOMAIN_XHTTP_ONLY`).

---

## 2. Use Case A — `Reverse Exit` (Outbound Egress via a Node Behind NAT)

Route Portal VPN clients out to the Internet through a residential/home IP or a NATed remote host:

- `--routing-mode rules` — selective routing by domain presets `--preset` (`ru-local`, `ai`, `streaming`, `antibot`, `google`, `youtube-antibot`, `all`), `--domains`, and/or `--ips` (optionally scoped by `--source-inbounds`);
- `--routing-mode inbounds` — provisions a dedicated client inbound `REVERSE-<SLUG>-VLESS-XHTTP-TLS` (`SubSortIndex = 58 + slot*5`, range `58..97`);
- `--routing-mode both` — enables both the dedicated client inbound and selective routing rules;
- `--on-disconnect block` *(default, fail-closed)* — prevents silent traffic leaks through the Portal VPS IP if the Bridge disconnects (`--on-disconnect direct` opts into Portal direct fallback).

```bash
sudo 3xui-work-sun reverse add-exit \
  --id home-exit \
  --label "Home Residential" \
  --routing-mode both \
  --preset ru-local \
  --on-disconnect block \
  --json

sudo 3xui-work-sun reverse export-bridge \
  --id home-exit \
  --out-dir /root/reverse-bridge-home-exit \
  --json
```

To explicitly allow access to a specific private RFC1918/ULA subnet behind a `Reverse Exit` Bridge (for example `192.168.50.0/24`), pass `--allow-lan-cidr 192.168.50.0/24` to `export-bridge` (`127.0.0.0/8`, `::1/128`, and cloud metadata `169.254.0.0/16` remain permanently blocked).

---

## 3. Use Case B — `Reverse Publish` (NAT Traversal Service Publishing)

> [!IMPORTANT]
> **Literal `IP:port` requirement for `--target`:** `--target` must be a **numeric IPv4 or IPv6 literal and port** (e.g. `127.0.0.1:8080`, `192.168.1.50:27015`, or `[::1]:8080`). DNS hostnames in `--target` are rejected fail-closed so Bridge-side `freedom.finalRules` strictly pins `/32` (or `/128`) against DNS-rebinding. Pass virtual `Host` headers separately via `--upstream-host app.example.com:8080`.

### Mode 1: HTTPS Publishing Behind Stock Nginx `:443` (`https://example.com/pub-<slug>/`)

Exposes a private HTTP/WebSocket service behind NAT over `:443` without opening extra firewall ports:
- strict `<slug>` validation (`^[a-z0-9][a-z0-9-]{1,30}$`, forbidding collisions with `Stealth Panel Gate`, `WAN MCP 404 Guard`, `/assets/`, `/sub/`, and reserved paths);
- `access_log off;`, clean `Host` (or `--upstream-host`), `X-Real-IP`, `X-Forwarded-For`, `X-Forwarded-Proto: https`, and WebSocket (`Upgrade` / `Connection`) forwarding.

```bash
sudo 3xui-work-sun reverse add-publish \
  --id app1 \
  --mode https \
  --target 127.0.0.1:8080 \
  --upstream-host app.internal:8080 \
  --json

sudo 3xui-work-sun reverse export-bridge --id app1 --json
```

### Mode 2: L4 TCP/UDP Publishing (`30000..32767`)

Publishes an arbitrary TCP, UDP, or TCP+UDP port via `dokodemo-door` in the dedicated range **`30000..32767`** (strictly below the Linux ephemeral port range `32768..60999`) with automatic `nftables` / `ufw` sync:

```bash
sudo 3xui-work-sun reverse add-publish \
  --id game1 \
  --mode l4 \
  --target 192.168.1.50:27015 \
  --listen-port 30120 \
  --network tcp,udp \
  --json

sudo 3xui-work-sun reverse export-bridge --id game1 --json
```

---

## 4. Deploying the Remote `Bridge` Node

`export-bridge` writes a `0700` directory containing three `0600` artifacts:
1. `bridge-bundle.json` (`reverse-bridge-bundle-v1`) for automated deployment on Linux (`Debian 13`, `Ubuntu 24.04 LTS`, `Ubuntu 26.04 LTS`, `amd64` / `arm64`);
2. `xray-bridge.json` — standalone config for `xray run -c xray-bridge.json`;
3. `router-xkeen-openwrt.json` — ready-to-merge `outbounds + routing` snippet for routers (`XKeen`, `OpenWrt`).

### Option 1: One-Line `--role reverse-bridge` Deployment (Linux `systemd`)

```bash
# Non-mutating dry-run on the remote NATed Linux host:
sudo bash quick-install.sh --role reverse-bridge --bundle /root/bridge-bundle.json --version v1.16.0 --dry-run

# Option A — install from a 0600 file (Ed25519 manifest + Xray v26.11.9 SHA-256 & ELF64 check):
curl -fsSL https://raw.githubusercontent.com/greatxof/3xui-work-sun/main/quick-install.sh | sudo bash -s -- \
  --role reverse-bridge --bundle /root/bridge-bundle.json --version v1.16.0
sudo shred -u /root/bridge-bundle.json

# Option B — stream bundle over stdin without saving the bundle file on the Bridge disk:
cat bridge-bundle.json | sudo bash quick-install.sh --role reverse-bridge --bundle - --version v1.16.0
```

`3xui-work-sun-reverse-bridge.service` stages the verified binary at `/opt/3xui-work-sun/reverse-bridge/bin/xray`, the active config at `/etc/3xui-work-sun/reverse-bridge.json` (`0600`), and state metadata at `/var/lib/3xui-work-sun/reverse-bridge-state.json` (`0600` + `.integrity.json`), hardened with `UMask=0077`, `NoNewPrivileges=true`, `CapabilityBoundingSet=`, `ProtectSystem=strict`, `ProtectHome=true`, `PrivateTmp=true`, and `PrivateDevices=true` (zero panel, Nginx, SQLite, or ACME footprint).

### Option 2: Standalone `xray-bridge.json`

```bash
xray run -test -c /path/to/xray-bridge.json
xray run -c /path/to/xray-bridge.json
```

### Option 3: Router Integration (`OpenWrt` / `Keenetic + Entware XKeen`)

Merge `router-xkeen-openwrt.json` into your router's Xray configuration:
- **Keenetic (`XKeen`):** append `outbounds` into `/opt/etc/xray/configs/04_outbounds.json` (ensure a `{"tag": "blocked", "protocol": "blackhole"}` outbound exists), insert `routing.rules` **at the very top** of `rules` in `/opt/etc/xray/configs/05_routing.json`, and run `xkeen -restart`.
- **OpenWrt (`/etc/xray/config.json`):** merge `outbounds`, place `routing.rules` first in `routing.rules`, and run `/etc/init.d/xray restart`.

---

## 5. Zero-Trust Security Model (Anti-SSRF & Lateral-Movement Prevention)

1. **No Forward-Proxy Ingress from `Bridge` to `Portal`:**
   - `xray-core v26.11.9` rejects standard forward-proxy commands on VLESS accounts with `reverse != nil`, and the defense-in-depth `3xui-work-sun:reverse:portal-ingress-block` rule routes any direct ingress from `REVERSE-PORTAL-*` (including `REVERSE-PORTAL-VISION-MUX`) to `blackhole` (`blocked`), protecting `127.0.0.1:<web_port>` (panel & MCP), `127.0.0.1:2096` (subscriptions), and `169.254.169.254`.
2. **Split `freedom` Outbounds on `Bridge`:**
   - `direct-exit` enforces post-DNS `freedom.finalRules` blocking `127.0.0.0/8`, `169.254.0.0/16`, `100.64.0.0/10`, `geoip:private`, `::1/128`, `fc00::/7`, and `fe80::/10`.
   - `direct-publish-<slug>` sets `redirect: "<target_ip>:<target_port>"` with a **single** whitelist `finalRule` (`action: "allow"`, exact `network` `tcp`/`udp`/`tcp,udp`, exact `port`, and `<target_ip>/32` or `/128`); all other ports and hosts on the Bridge are denied by default.
3. **Subscription & Secret Isolation:**
   - Service inbounds (`REVERSE-PORTAL-*`, `REVERSE-PUB-*`) and `reverse.tag` accounts are excluded from user subscriptions (`raw`, `json`, `clash`, `mihomo`) and locked against tag mutation in `UpdateInbound`.
   - `/var/lib/3xui-work-sun/reverse-tunnel.json` (`.integrity.json`) and `/etc/3xui-work-sun/reverse-server.conf` are mode `0600`; `status` and `doctor` redact all UUIDs, `shortId`s, and private keys.

---

## 6. Diagnostics, Lifecycle & Clean Uninstall

```bash
sudo 3xui-work-sun reverse status --json
sudo 3xui-work-sun reverse test --id home-exit --json
sudo 3xui-work-sun reverse doctor --json

sudo 3xui-work-sun reverse disable --id home-exit --json
sudo 3xui-work-sun reverse enable --id home-exit --json
sudo 3xui-work-sun reverse resync --json
sudo 3xui-work-sun reverse delete --id all --json
```

### Full Credential & Secret XHTTP Path Rotation

Re-running `add-exit` or `add-publish` with the same `--id` updates routing settings in place while **preserving** existing `UUID`s, `shortId`, and `portalXhttpPath` so active bridges stay connected. To rotate all tunnel credentials:

```bash
# 1. On Portal (`delete --id all` also regenerates the shared visionMux x25519 keypair):
sudo 3xui-work-sun reverse delete --id home-exit --json
sudo 3xui-work-sun reverse add-exit --id home-exit --label "Home Residential" --routing-mode both --preset ru-local --json
sudo 3xui-work-sun reverse export-bridge --id home-exit --out-dir /root/reverse-bridge-home-exit --json

# 2. On Bridge — apply the rotated bundle over the existing service:
sudo bash quick-install.sh --role reverse-bridge --bundle /root/bridge-bundle.json --version v1.16.0
```

### Rollback (`panel_rollback.py`), `< v1.16.0` Downgrade Guard & Bridge Uninstall

- **Snapshot rollback (`sudo 3xui-work-sun rollback --yes`):** restores `reverse-tunnel.json` and `/etc/3xui-work-sun/reverse-server.conf` (or clears `reverse-tunnel.json` and writes a valid empty `0600` `reverse-server.conf` when rolling back to a `<= v1.15.1` snapshot so `nginx -t` stays green).
- **Controlled downgrade `< v1.16.0` (`--allow-downgrade`):** blocked fail-closed (`DOWNGRADE_REFUSED`) whenever any reverse tunnel exists. Run `sudo 3xui-work-sun reverse delete --id all --json` before downgrading to `<= v1.15.1`.
- **Clean removal on a `--role reverse-bridge` host:**

```bash
sudo /opt/3xui-work-sun/uninstall.sh --confirm-uninstall --purge-data --confirm-purge-data --dry-run
sudo /opt/3xui-work-sun/uninstall.sh --confirm-uninstall --purge-data --confirm-purge-data
```
