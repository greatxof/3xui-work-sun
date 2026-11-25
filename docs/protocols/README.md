# Протоколы и изоляция Inbounds (`3XUI-WORK-SUN`)

В стеке нативно развёрнуты и независимо поддерживаются **шесть протокольных профилей**:

| Профиль / Tag | Протокол | Порт | Transport / Security | Подробнее |
|---|---|---|---|---|
| `VLESS-REALITY-XHTTP-H2` (P0) | VLESS | TCP `8443` | XHTTP H2 + REALITY | [vless.md](vless.md) |
| `VLESS-TLS-XHTTP-H2` (P1) | VLESS | TCP `443` → `127.0.0.1:19441` | XHTTP H2 за Nginx TLS | [vless.md](vless.md) |
| `VLESS-REALITY-VISION` (P3) | VLESS | TCP `9443` | Raw TCP + `xtls-rprx-vision` REALITY | [vless.md](vless.md) |
| `WIREGUARD` | WireGuard | UDP `51820` | Pure RFC 7748, `10.89.8.0/24`, MTU `1420` | [wireguard.md](wireguard.md) |
| `AMNEZIAWG-3.1` | AmneziaWG 3.1 | UDP `29177` | Embedded `amneziawgnet 3.1.20260828`, `10.88.32.0/24`, MTU `1420` | [amneziawg31.md](amneziawg31.md) |
| `HYSTERIA2` | Hysteria2 v2 | UDP `24443` | QUIC / TLS ALPN `h3`, строгий CA | [hysteria2.md](hysteria2.md) |

## Ключевые правила изоляции

1. `WIREGUARD` и `AMNEZIAWG-3.1` имеют разные сокеты, ключи, подсети и тесты.
2. Не допускается добавление AWG-обфускационных полей в конфигурацию WireGuard.
3. Не допускается деградация `AMNEZIAWG-3.1` до профилей 1.x/2.x, plain WireGuard или `kernelMode: true`.
4. Подписки обслуживаются через выделенный домен `/sub/`, `/json/`, `/clash/` с заголовками `Referrer-Policy: no-referrer` и `Cache-Control: no-store`.
