# Протоколы и изоляция Inbounds (`3XUI-WORK-SUN`)

В стеке поддерживаются **восемь стартовых инбаундов (шесть базовых + `VLESS XHTTP h2Flow` и `OpenVPN (Error-Free)`)**:

| Профиль / Tag | Протокол | Порт | Transport / Security | Подробнее |
|---|---|---|---|---|
| `VLESS-REALITY-XHTTP-H2` (P0) | VLESS | TCP `8443` | XHTTP H2 + REALITY | [vless.md](vless.md) |
| `VLESS-TLS-XHTTP-H2` (P1) | VLESS | TCP `443` → `127.0.0.1:19441` | XHTTP H2 за Nginx TLS | [vless.md](vless.md) |
| `VLESS-REALITY-VISION` (P3) | VLESS | TCP `9443` | Raw TCP + `xtls-rprx-vision` REALITY | [vless.md](vless.md) |
| `WIREGUARD` | WireGuard | UDP `51820` | Pure RFC 7748, `10.89.8.0/24`, MTU `1420`, клиентский `PersistentKeepalive = 25` | [wireguard.md](wireguard.md) |
| `AMNEZIAWG-3.1` | AmneziaWG 3.1 | UDP `29177` | Embedded `amneziawgnet 3.1.20260828`, `10.88.32.0/24`, MTU `1420`, `HeaderProtectionKey` | [amneziawg31.md](amneziawg31.md) |
| `HYSTERIA2` | Hysteria2 v2 | UDP `24443` | QUIC / TLS ALPN `h3`, строгий CA | [hysteria2.md](hysteria2.md) |
| `XHTTP-REALITY-ENC-H2FLOW` | VLESS | TCP `10443` | XHTTP + REALITY + `VLESS Encryption` + `h2Flow`/`h2mux` (`flow=""`) | [../GUIDE_XRAY_CORE_AND_H2FLOW.md](../GUIDE_XRAY_CORE_AND_H2FLOW.md) |
| `OpenVPN (Error-Free)` | OpenVPN | UDP `41194` | Патченный `openvpn-errorfree` (`x-ui-openvpn@<id>.service`), ECDSA P-256 PKI, `tls-crypt`, `.ovpn` | [../ARCHITECTURE.md](../ARCHITECTURE.md) |

## Ключевые правила изоляции

1. `WIREGUARD` и `AMNEZIAWG-3.1` имеют разные сокеты, ключи, подсети и тесты.
2. Не допускается добавление AWG-обфускационных полей в конфигурацию WireGuard.
3. Не допускается деградация `AMNEZIAWG-3.1` до профилей 1.x/2.x, plain WireGuard или `kernelMode: true`.
4. `OpenVPN (Error-Free)` работает как независимый системный TUN-сервис `x-ui-openvpn@<id>.service`, поэтому Xray-маршрутизация на него не распространяется.
5. Подписки обслуживаются через выделенный домен `/sub/`, `/json/`, `/clash/`, `/mihomo/` (за TLS-терминацией Nginx) с заголовками `Referrer-Policy: no-referrer` и `Cache-Control: no-store`, а `.ovpn` — по эндпоинту `panel/api/inbounds/<id>/ovpn/<email>`.
