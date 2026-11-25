# H03 — Матрица PMTUD, инкапсуляции и PQ TLSv1.3 (`X25519MLKEM768`)

Инструмент: `scripts/mtu_pqtls_matrix.py`
Тесты: `tests/protocols/test_mtu_pqtls.py`

## 1. Математическая модель инкапсуляции

| Протокол | IPv4 + UDP + WG + AEAD | AWG S4 (default `12`) | Фиксированный overhead | Padding (до кратности 16 B) | Worst-case |
|---|---|---|---|---|---|
| `WIREGUARD` (`--wg-only`) | `20 + 8 + 16 + 16 = 60 B` | `0 B` | **`60 B`** | `0..15 B` | `75 B` |
| `AMNEZIAWG-3.1` (`--awg-only`) | `20 + 8 + 16 + 16 = 60 B` | `12 B` | **`72 B`** | `0..15 B` | `87 B` |

Постквантовый `TLSv1.3 ClientHello` (`X25519MLKEM768`) имеет размер порядка **`1568 B`**. На узких WAN/WSL2/ISP-путях крупный внутренний пакет при высоком MTU туннеля может превышать внешний PMTU.
- **Серверный инвариант**: MTU на интерфейсах WireGuard и AWG 3.1 **неизменно остаётся `1420`**.
- **Клиентский профиль**: при проблемах PQ TLS на узких каналах применяется клиентский `MTU = 1280` (`TCP MSS = 1240`), гарантированно проходящий через минимальные IPv6/IPv4 WAN-трассы.

## 2. Матрица в Debian 13 Lab VM (`Path MTU = 1440 B`)
- WireGuard (`raw TUN MTU 1380`, `padded 1376`, PQ TLS rec `1280`) и AmneziaWG 3.1 (`raw TUN MTU 1368`, `padded 1360`, PQ TLS rec `1280`) прогнаны раздельно across `1420..1280`: handshake, HTTP, классический HTTPS, `X25519MLKEM768` и 256 KiB payload — `true`.
- *Честное ограничение стенда*: локальный тестовый `dnsmasq` слушал на порту `8053`, поэтому столбец `udp_dns` для порта `53` в lab-выводе равен `false`.

## 3. Реальная WAN-матрица в Production (`Path MTU = 1443 B`)

Внешним клиентом Debian 13 (`OpenSSL 3.5.7`, `curl 8.14.1`) против production проверены **все 6 ступеней клиентского MTU** раздельно для `--wg-only` и `--awg-only` (серверный MTU сохранён равным `1420`):

| Client MTU | TCP MSS | WG Handshake / HTTP / TLS / PQ TLS / DNS 53 / 256 KiB | AWG 3.1 Handshake / HTTP / TLS / PQ TLS / DNS 53 / 256 KiB | Согласованная группа PQ TLS |
|---|---|---|---|---|
| `1420` | `1380` | PASS / PASS / PASS / PASS / PASS / `262144 B` | PASS / PASS / PASS / PASS / PASS / `262144 B` | `X25519MLKEM768` |
| `1400` | `1360` | PASS / PASS / PASS / PASS / PASS / `262144 B` | PASS / PASS / PASS / PASS / PASS / `262144 B` | `X25519MLKEM768` |
| `1380` | `1340` | PASS / PASS / PASS / PASS / PASS / `262144 B` | PASS / PASS / PASS / PASS / PASS / `262144 B` | `X25519MLKEM768` |
| `1368` | `1328` | PASS / PASS / PASS / PASS / PASS / `262144 B` | PASS / PASS / PASS / PASS / PASS / `262144 B` | `X25519MLKEM768` |
| `1320` | `1280` | PASS / PASS / PASS / PASS / PASS / `262144 B` | PASS / PASS / PASS / PASS / PASS / `262144 B` | `X25519MLKEM768` |
| `1280` | `1240` | PASS / PASS / PASS / PASS / PASS / `262144 B` | PASS / PASS / PASS / PASS / PASS / `262144 B` | `X25519MLKEM768` |

Рекомендуемое практическое правило сохраняется: при обрывах `ClientHello` на транзитных провайдерах клиента снижайте только **клиентский** MTU до `1280` (или `1360`/`1368` при стабильном PMTU >= `1440`), не изменяя глобальный серверный `MTU = 1420`.
