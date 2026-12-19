# Live Verification Report — `staging-vps`

> [!NOTE]
> **Архивный отчёт (снимок состояния на 2026-11-30).** Содержит исторический протокол живой проверки раннего этапа интеграции `Jolymmiles/Xray-core` (`h2Flow`). Актуальные процедуры тестирования и состояние релизов см. в [TESTING.md](TESTING.md) и [CHANGELOG.md](CHANGELOG.md).

**Date (UTC):** 2026-11-30  
**Host OS & Arch:** Debian GNU/Linux 13 (`trixie`), kernel `6.12.85+deb13-amd64`, `x86_64` (`amd64`)  
**Panel Service:** `3xui-pro-fork.service` (`3x-ui 3.11.0-work-sun`)  
**Pre-Change Backup:** `/root/backups/3xui-work-sun-20261130T034212Z` (online SQLite `PRAGMA integrity_check`: `ok`, binary, `config.json`, systemd unit, `preview-panel.json`, CLI wrapper)

---

## 1. Xray Core Switch & Rollback Verification (`Jolymmiles/Xray-core`)

1. **Initial Baseline:**
   - Binary: `/opt/3xui-pro-fork/panel/bin/xray-linux-amd64`
   - Version: `Xray 26.11.9 (Xray, Penetrates Everything.) 676eaf6 (go1.27.3 linux/amd64)`
   - SHA256: `e87bce586acdb9136aa5b1f1d9c8db9f1ea1d145b6d86368c7f6f662f9f6a66d`
   - `3xui-work-sun core status --json`: `activeProfile = "upstream"`, `h2flowSupported = false`

2. **Switch to `jolymmiles-h2flow` (`3xui-work-sun core switch jolymmiles-h2flow --json`):**
   - Downloaded `Xray-linux-64.zip` + `Xray-linux-64.zip.dgst` (`dgstVerified: true`)
   - Installed version: `Xray 26.11.10-1249 (Xray, Penetrates Everything.(Jolymmiles)) v26.11.10-1249 (go1.27.3 linux/amd64)`
   - Binary SHA256: `ece0cc805e063729a9a0fd3ee5e65b4a00c8e803daf5d1aed3fba7ea44d31ed3`
   - Detected capabilities: `h2Flow: true`, `h2mux: true`, `smux: true`, `muxKeepAlive: true`, `vlessEncryption: true`, `xhttp: true`, `realityMlkemOptional: true`
   - `xray run -test -c /opt/3xui-pro-fork/panel/bin/config.json`: `Configuration OK.`
   - `systemctl is-active 3xui-pro-fork.service`: `active`

3. **Rollback Cycle (`3xui-work-sun core rollback --json` -> `core switch jolymmiles-h2flow --json`):**
   - Rollback restored `Xray 26.11.9` (`e87bce586acdb9136aa5b1f1d9c8db9f1ea1d145b6d86368c7f6f662f9f6a66d`), `activeProfile = "upstream"`, service remained `active`.
   - Re-switched back to `jolymmiles-h2flow` (`v26.11.10-1249`, `ece0cc805e063729a9a0fd3ee5e65b4a00c8e803daf5d1aed3fba7ea44d31ed3`), service `active`, all 6 pre-existing inbounds (`VLESS-REALITY-XHTTP-H2`, `VLESS-TLS-XHTTP-H2`, `VLESS-REALITY-VISION`, `WIREGUARD`, `HYSTERIA2`, `AMNEZIAWG-3.1`) verified via `xray api lsi`.

---

## 2. Live `xhttp-reality-encryption-xtls-h2Flow` Inbound, Drift Guard & Web Admin Verification

- **REALITY Target Probe (`3xui-work-sun inbound probe-reality --json`):**
  - Selected target: `<SNI_TARGET>:443` (`www.microsoft.com:443`, `ok: true`, `tlsVersion: "TLSv1.3"`, `alpn: "h2"`, `latencyMs: 11.11`)
- **Inbound Provisioning (`id=7`, TCP port `10443`):**
  - Tag: `XHTTP-REALITY-ENC-H2FLOW`, `protocol: vless`, `disable_flow: 1`, `clients[0].flow: ""`
  - VLESS Encryption: `mlkem768x25519plus.native.600s.<REDACTED>` (server `decryption`) / `mlkem768x25519plus.native.0rtt.<REDACTED>` (client `encryption`)
  - `xhttpSettings` persisted verbatim in `x-ui.db` and `/opt/3xui-pro-fork/panel/bin/config.json` across `systemctl restart 3xui-pro-fork.service`
- **`xray run -test -c /opt/3xui-pro-fork/panel/bin/config.json`:**
  - Output: `Xray 26.11.10-1249 ... Configuration OK.`
- **Drift Guard (`3xui-work-sun inbound verify-h2flow --json`):**
  - Output: `{"status": "OK", "inboundId": 7, "tag": "XHTTP-REALITY-ENC-H2FLOW", "issues": [], "repaired": false, "configApplied": null}`
- **Loopback Web Admin (`3xui-work-sun web admin --port 0 --check --json`):**
  - Output: `{"status": "OK", "host": "127.0.0.1", "htmlStatus": 200, "apiStatus": 200, "profileCount": 2, "cspHeader": true, "xFrameOptions": "DENY", "tokenIssued": true, "hasH2FlowUi": true}`
- **Runtime Listeners & API (`ss -H -ltnp`, `ss -H -lunp`, `xray api lsi`):**
  - TCP `10443` listening (`xray-linux-amd64`), alongside all 6 original inbounds (`8443`, `19441` behind `443`, `9443`, `51820/udp`, `29177/udp`, `24443/udp`) and `api`.
- **Live TLS 1.3 / REALITY Handshake Probe (`openssl s_client -connect <VPS_IP>:10443 -servername <SNI_TARGET> -tls1_3 -alpn h2`):**
  - `CONNECTED(00000003)`
  - `New, TLSv1.3, Cipher is TLS_AES_256_GCM_SHA384`
  - `Protocol: TLSv1.3`, `ALPN protocol: h2`, `Verify return code: 0 (ok)`

---

## 3. Live End-to-End Tunnel Verification (`<VPS_IP>:10443` -> Internet)

Both official upstream and Jolymmiles clients passed end-to-end SOCKS5 traffic verification through `XHTTP-REALITY-ENC-H2FLOW` (`10443/tcp`):

| Variant | Client Core | Transport / Mux | Egress IP Match (`https://api.ipify.org`) | Parallel HTTPS Burst (`1.1.1.1/cdn-cgi/trace`) | Latency (`min / avg / max`) |
|---|---|---|---|---|---|
| **Variant A** | `Jolymmiles/Xray-core v26.11.10-1249` | `xhttp` (`stream-up`) + `h2Flow` + `muxKeepAlive` + `h2mux` + `vlessenc` + `REALITY` | `True` (`HTTP 200`) | `6/6 HTTP 200` | `327.9 / 350.1 / 368.4 ms` |
| **Variant B** | `XTLS/Xray-core v26.11.9` (fallback, Windows WAN) | `xhttp` (`stream-up`) + `xmux` + `vlessenc` + `REALITY` | `True` (`HTTP 200`) | `6/6 HTTP 200` | `720.1 / 803.2 / 831.4 ms` |

- **Server-Side VLESS/XHTTP Authorization Proof (`xray api statsquery`):**
  - Before E2E: `inbound>>>XHTTP-REALITY-ENC-H2FLOW` and `user>>>h2flow-client` counters = `0` bytes.
  - After E2E:
    - `inbound>>>XHTTP-REALITY-ENC-H2FLOW>>>traffic>>>uplink`: `52,800` bytes
    - `inbound>>>XHTTP-REALITY-ENC-H2FLOW>>>traffic>>>downlink`: `78,333` bytes
    - `user>>>h2flow-client>>>traffic>>>uplink`: `16,102` bytes
    - `user>>>h2flow-client>>>traffic>>>downlink`: `55,724` bytes
  - Confirms real authenticated VLESS/XHTTP/vlessenc tunnel forwarding (not cover-site fallback).

---

## 4. Verified Sanitized Inbound Template (Server `config.json`)

```json
{
  "listen": "<VPS_IP>",
  "port": 10443,
  "protocol": "vless",
  "tag": "XHTTP-REALITY-ENC-H2FLOW",
  "settings": {
    "clients": [
      {
        "id": "<REDACTED_UUID>",
        "email": "h2flow-client",
        "flow": ""
      }
    ],
    "decryption": "mlkem768x25519plus.native.600s.<REDACTED_SERVER_DECRYPTION>"
  },
  "streamSettings": {
    "network": "xhttp",
    "security": "reality",
    "realitySettings": {
      "show": false,
      "xver": 0,
      "target": "<SNI_TARGET>:443",
      "serverNames": ["<SNI_TARGET>"],
      "privateKey": "<REDACTED_REALITY_PRIVATE_KEY>",
      "shortIds": ["<REDACTED_SHORT_ID>"]
    },
    "xhttpSettings": {
      "host": "",
      "path": "/xhttp-h2f/",
      "mode": "stream-up",
      "muxKeepAliveSecs": "25-45",
      "muxKeepAliveBytes": "64-256",
      "h2Flow": {
        "enabled": true,
        "maxStreamReceiveWindow": 6291456,
        "maxConnectionReceiveWindow": 16777216,
        "maxConnectionSendWindow": 4194304,
        "queueCuts": true
      }
    }
  },
  "sniffing": {
    "enabled": true,
    "destOverride": ["http", "tls", "quic"]
  }
}
```

> **Note on `clients[].flow`:** `xtls-rprx-vision` is restricted to `raw`/`tcp` and is incompatible with `xhttp`. `flow` must remain `""` (`disableFlow: true` in `x-ui`). Do not re-save this inbound via the `3x-ui` React web form because its strict Zod schema strips `h2Flow`, `muxKeepAliveSecs`, and `muxKeepAliveBytes`. Use `3xui-work-sun inbound verify-h2flow --repair` if drift occurs.

---

## 5. Sanitized Client Templates

### VLESS Share URI
```text
vless://<REDACTED_UUID>@<REDACTED_DOMAIN>:10443?type=xhttp&security=reality&encryption=mlkem768x25519plus.native.0rtt.<REDACTED_CLIENT_ENCRYPTION>&pbk=<REDACTED_REALITY_PUBLIC_KEY>&fp=chrome&sni=<SNI_TARGET>&sid=<REDACTED_SHORT_ID>&spx=%2F&path=%2Fxhttp-h2f%2F&mode=stream-up&extra=%7B%22xmux%22%3A%7B%22maxConcurrency%22%3A%2216-32%22%2C%22hMaxRequestTimes%22%3A%22600-900%22%2C%22hMaxReusableSecs%22%3A%221800-3000%22%2C%22hKeepAlivePeriod%22%3A0%7D%2C%22h2Flow%22%3A%7B%22enabled%22%3Atrue%2C%22maxStreamReceiveWindow%22%3A6291456%2C%22maxConnectionReceiveWindow%22%3A16777216%2C%22maxConnectionSendWindow%22%3A4194304%2C%22queueCuts%22%3Atrue%7D%7D#XHTTP-REALITY-ENC-H2FLOW
```

### Jolymmiles `Xray-core` Client JSON (`h2Flow` + `h2mux`)
```json
{
  "log": {"loglevel": "warning"},
  "inbounds": [
    {
      "listen": "127.0.0.1",
      "port": 10808,
      "protocol": "socks",
      "settings": {"auth": "noauth", "udp": true}
    }
  ],
  "outbounds": [
    {
      "protocol": "vless",
      "tag": "proxy",
      "settings": {
        "vnext": [
          {
            "address": "<REDACTED_DOMAIN>",
            "port": 10443,
            "users": [
              {
                "id": "<REDACTED_UUID>",
                "encryption": "mlkem768x25519plus.native.0rtt.<REDACTED_CLIENT_ENCRYPTION>",
                "flow": ""
              }
            ]
          }
        ]
      },
      "streamSettings": {
        "network": "xhttp",
        "security": "reality",
        "realitySettings": {
          "serverName": "<SNI_TARGET>",
          "fingerprint": "chrome",
          "publicKey": "<REDACTED_REALITY_PUBLIC_KEY>",
          "shortId": "<REDACTED_SHORT_ID>",
          "spiderX": "/"
        },
        "xhttpSettings": {
          "host": "",
          "path": "/xhttp-h2f/",
          "mode": "stream-up",
          "xmux": {
            "maxConcurrency": "16-32",
            "hMaxRequestTimes": "600-900",
            "hMaxReusableSecs": "1800-3000",
            "hKeepAlivePeriod": 0
          },
          "h2Flow": {
            "enabled": true,
            "maxStreamReceiveWindow": 6291456,
            "maxConnectionReceiveWindow": 16777216,
            "maxConnectionSendWindow": 4194304,
            "queueCuts": true
          },
          "muxKeepAliveSecs": "25-45",
          "muxKeepAliveBytes": "64-256"
        }
      },
      "smux": {
        "enabled": true,
        "protocol": "h2mux",
        "maxConnections": 4,
        "minStreams": 4,
        "padding": true
      }
    },
    {"protocol": "freedom", "tag": "direct"}
  ]
}
```

---

## 6. Self-Steal Migration, Key Rotation & Live Re-Verification (`ID 7`, `10443/tcp`)

1. **Pre-Change Snapshot:**
   - Online SQLite snapshot created under `/root/backups/3xui-work-sun-selfsteal-20261130T054655Z` (`PRAGMA integrity_check`: `ok`), plus `config.json` and `preview-panel.json`.
2. **Self-Steal Alignment & REALITY Key Rotation (`ID 7`):**
   - `realitySettings` migrated from external cover host to the same local Self-Steal backend used by native REALITY inbounds `ID 1` / `ID 3` (`target: 127.0.0.1:19444`, `serverNames: ["<SNI_SELF_STEAL>"]`, `xver: 0`, `fingerprint: "chrome"`, `spiderX: "/"`).
   - Generated fresh X25519 key pair (`privateKey`/`publicKey`) and fresh 16-hex `shortId` (replaced previous keypair & `shortId`). Preserved client UUID, `decryption` (`vlessenc`), `disable_flow=1`, `clients[].flow=""`, `xhttpSettings.h2Flow`, `muxKeepAliveSecs`, and `muxKeepAliveBytes`.
   - Service restart + checks: `systemctl is-active 3xui-pro-fork.service` = `active`, `xray run -test` = `Configuration OK.`, `3xui-work-sun inbound verify-h2flow --json` = `OK` (`issues: []`), all 7 inbounds (`VLESS-REALITY-XHTTP-H2`, `VLESS-TLS-XHTTP-H2`, `VLESS-REALITY-VISION`, `WIREGUARD`, `AMNEZIAWG-3.1`, `HYSTERIA2`, `XHTTP-REALITY-ENC-H2FLOW`) confirmed active via `xray api lsi`.
3. **Self-Steal TLS 1.3 Probe (`openssl s_client -connect <VPS_IP>:10443 -servername <SNI_SELF_STEAL> -tls1_3 -alpn h2`):**
   - `CONNECTED(00000003)`, `subject=CN=<SNI_SELF_STEAL>`, `Cipher is TLS_AES_256_GCM_SHA384`, `Protocol: TLSv1.3`, `ALPN protocol: h2`, `Verify return code: 0 (ok)`.
4. **Live End-to-End Tunnel Tests (Self-Steal + Rotated Keys, `<VPS_IP>:10443`):**
   - **Variant A (`Jolymmiles/Xray-core v26.11.10-1249`, `h2Flow` + `muxKeepAlive` + `h2mux` + `vlessenc`):** Egress IP match = `True`, Parallel burst = `6/6 HTTP 200`, latency `469.4 / 515.0 / 569.2 ms`.
   - **Variant B (`XTLS/Xray-core v26.11.9` fallback, `xhttp` + `xmux` + `vlessenc`):** Egress IP match = `True`, Parallel burst = `6/6 HTTP 200`, latency `543.1 / 556.9 / 572.3 ms`.
   - **Server `xray api statsquery` Proof:**
     - `inbound>>>XHTTP-REALITY-ENC-H2FLOW>>>traffic>>>uplink`: `+39,147` bytes (`0` → `39,147`)
     - `inbound>>>XHTTP-REALITY-ENC-H2FLOW>>>traffic>>>downlink`: `+71,602` bytes (`0` → `71,602`)
     - `user>>>h2flow-client>>>traffic>>>uplink`: `+5,966` bytes (`0` → `5,966`)
     - `user>>>h2flow-client>>>traffic>>>downlink`: `+45,977` bytes (`0` → `45,977`)
   - **Auto-Discovery CLI Check (`3xui-work-sun inbound probe-reality --reality-mode auto --json`):**
     - Automatically selected `"realityMode": "self-steal"` matching `127.0.0.1:19444`, `"serverNames": ["<SNI_SELF_STEAL>"]`, `"xver": 0`, TLS 1.3 + ALPN `h2`.

