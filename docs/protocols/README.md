# Протоколы и изоляция Inbounds (`3XUI-WORK-SUN`)

В стеке поддерживаются **9 базовых стартовых протоколов** (по умолчанию **12 IPv4 инбаундов** при `--trusttunnel-profile suite`, или 9 при `single`), **5 выделенных IPv6-инбаундов** при `--ipv6 enable` (`SubSortIndex 1..17`) и до **8 слотов Multi-Exit каскада** (`CASCADE-<SLUG>-*`, `SubSortIndex 18..57`):

| Профиль / Tag | Протокол | Порт (по умолчанию) | Transport / Security | Подробнее |
|---|---|---|---|---|
| `VLESS-REALITY-XHTTP-H2` (P0) | VLESS | `127.0.0.1:8443` за Nginx `:443` | XHTTP H2 + REALITY (`--hide-legacy-ports`) | [vless.md](vless.md) |
| `VLESS-TLS-XHTTP-H2` (P1) | VLESS | TCP `443` → `127.0.0.1:19441` | XHTTP H2 за Nginx TLS (`/assets/stream-<12hex>/`) | [vless.md](vless.md) |
| `VLESS-REALITY-VISION` (P3) | VLESS | `127.0.0.1:9443` за Nginx `:443` | Raw TCP + `xtls-rprx-vision` REALITY | [vless.md](vless.md) |
| `WIREGUARD` | WireGuard | UDP `51820` | Pure RFC 7748, `10.89.8.0/24`, MTU `1420`, `PersistentKeepalive = 25`, `.rsc` | [wireguard.md](wireguard.md) |
| `AMNEZIAWG-3.1` | AmneziaWG 3.1 | UDP `29177` | Embedded `amneziawgnet 3.1.20260828`, `10.88.32.0/24`, MTU `1420`, `HeaderProtectionKey` | [amneziawg31.md](amneziawg31.md) |
| `HYSTERIA2` | Hysteria2 v2 | UDP `443` → `24443` | QUIC / TLS ALPN `h3`, строгий CA, `udphop`, `finalmask` | [hysteria2.md](hysteria2.md) |
| `XHTTP-REALITY-ENC-H2FLOW` | VLESS | `127.0.0.1:10443` за Nginx `:443` | XHTTP + REALITY + `VLESS Encryption` + `h2Flow`/`h2mux` (`flow=""`) | [../GUIDE_XRAY_CORE_AND_H2FLOW.md](../GUIDE_XRAY_CORE_AND_H2FLOW.md) |
| `OpenVPN (Error-Free)` | OpenVPN | UDP `41194` | Патченный `openvpn-errorfree` (`x-ui-openvpn@<id>.service`), ECDSA P-256 PKI, `tls-crypt`, `.ovpn` | [../ARCHITECTURE.md](../ARCHITECTURE.md) |
| `TrustTunnel` (`suite`: 4 профиля) | TrustTunnel | `:28443`, `:28445`, `:28446`, `:443→19445` | `trusttunnel-endpoint v1.3.1` (`x-ui-trusttunnel@<id>.service`), HTTP/2, QUIC/HTTP3, `antiDpi`, `tt://?` / `.toml` | [../../tools/trusttunnel-import/README.md](../../tools/trusttunnel-import/README.md) |
| IPv6 Dual-Stack (`--ipv6 enable`, 5 шт.) | VLESS / OpenVPN / TrustTunnel | `20443`, `20444`, `21194`, `21195`, `28444` | Явная привязка `listen` к глобальному IPv6 хоста (`SubSortIndex 9..12, 17`) | [../INSTALLATION.md](../INSTALLATION.md) |
| Multi-Exit Каскад (`CASCADE-<SLUG>-*`) | VLESS / TrustTunnel / Hy2 / AWG | `slot 0..7` (`SubSortIndex 18..57`) |Entry → до 8 Exit-узлов (Вариант 1A: `vless-tls-xhttp` + `vless-reality-vision` на `:443`) | [../../ARCHITECTURE.md](../../ARCHITECTURE.md) |

## Ключевые правила изоляции

1. `WIREGUARD` и `AMNEZIAWG-3.1` имеют разные сокеты, ключи, подсети и тесты.
2. Не допускается добавление AWG-обфускационных полей в конфигурацию WireGuard.
3. Не допускается деградация `AMNEZIAWG-3.1` до профилей 1.x/2.x, plain WireGuard или `kernelMode: true`.
4. `OpenVPN (Error-Free)` работает как независимый системный TUN-сервис `x-ui-openvpn@<id>.service`, поэтому Xray-маршрутизация на него не распространяется.
5. `TrustTunnel` работает как независимый системный сервис `x-ui-trusttunnel@<id>.service`; каскадный `CASCADE-<SLUG>-TRUSTTUNNEL` использует server-side `[forward_protocol.socks5]` → локальный Xray SOCKS5 loopback (`127.0.0.1:(62900+id)`).
6. Подписки обслуживаются через выделенный домен с рандомизированными путями (`/sub-<12hex>/`, `/json-<12hex>/`, `/clash/`, `/mihomo/`, `/ovpn/`, `/trusttunnel/`, `<subPath>roscomvpn/`) за TLS-терминацией Nginx с заголовками `Referrer-Policy: no-referrer` и `Cache-Control: no-store`.
