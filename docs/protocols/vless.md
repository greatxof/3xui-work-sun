# Профили VLESS (`P0`, `P1`, `P3`, `h2Flow`, IPv6, Multi-Exit Каскад)

В системе поддерживаются независимые VLESS-профили под управлением ядра Xray (`jolymmiles-h2flow` / `upstream`):

## 1. `VLESS-REALITY-XHTTP-H2` (P0)
- **Транспорт**: `xhttp` поверх H2 + REALITY.
- **Порт**: по умолчанию `127.0.0.1:8443` за `Nginx stream ssl_preread :443` (`--hide-legacy-ports`); при `--expose-legacy-ports` — внешний TCP `8443`.
- **Назначение**: основной высокоустойчивый XHTTP/REALITY профиль с REALITY public key и shortIds.

## 2. `VLESS-TLS-XHTTP-H2` (P1)
- **Транспорт**: `xhttp` H2 поверх публичного `Nginx` TLS (`TCP 443` → gRPC `127.0.0.1:19441`).
- **Назначение**: профиль за проверенным SAN-сертификатом Let's Encrypt с поддержкой `externalProxy` (`443`).
- **Изоляция маршрута**: Nginx проксирует только рандомизированный путь `location ^~ /assets/stream-<12hex>/` с `client_max_body_size 0` и `grpc_read_timeout 120s`, не пересекаясь с decoy-сайтом `/`.

## 3. `VLESS-REALITY-VISION` (P3)
- **Транспорт**: `raw` (`tcp`) + REALITY + `flow: xtls-rprx-vision`.
- **Порт**: по умолчанию `127.0.0.1:9443` за `Nginx stream :443` (`--hide-legacy-ports`); при `--expose-legacy-ports` — внешний TCP `9443`.
- **Назначение**: классический высокопроизводительный Vision-канал без промежуточного HTTP-транспорта.

## 4. `XHTTP-REALITY-ENC-H2FLOW`
- **Транспорт**: `xhttp` + REALITY + `VLESS Encryption` + `h2Flow` / `h2mux` (`flow=""`).
- **Порт**: `127.0.0.1:10443` за `:443` (или внешний `10443` при `--expose-legacy-ports`).
- **Подробнее**: [../GUIDE_XRAY_CORE_AND_H2FLOW.md](../GUIDE_XRAY_CORE_AND_H2FLOW.md).

## 5. Выделенные IPv6-инбаунды (`--ipv6 enable`)
- `VLESS-REALITY-VISION-IPV6` (TCP `20443`, `SubSortIndex 9`) и `VLESS-REALITY-XHTTP-H2-IPV6` (TCP `20444`, `SubSortIndex 10`) с явной привязкой `listen` к глобальному IPv6-адресу хоста и отдельными клиентами `*-v6`.

## 6. Multi-Exit Каскад (`CASCADE-<SLUG>-*`, `v1.11.0+`)
- На Entry-узле для каждого из до 8 Exit-выходов (`slot 0..7`) создаются:
  - `CASCADE-<SLUG>-VLESS-TLS-XHTTP` (`127.0.0.1:(19446+slot)` за Nginx `:443` через индивидуальный маршрут `cascade_xhttp_routes` `/cx-<slug>-<rand>/`);
  - `CASCADE-<SLUG>-VLESS-REALITY-VISION` (внешний TCP `20445+slot`).
- Межсерверные транки Entry → Exit (Вариант 1A, `ADR-023`): `xhttp-primary` использует `vless-tls-xhttp` на `:443` (email `<trunk-email>-xhttp-tls`), `vision-fallback` — `vless-reality-vision` на `:443` (email `<trunk-email>-vision`), обеспечивая одновременную доступность обоих транков в `Observatory`.

## Верификация (Lab + Production)
- Во всех профилях подтверждены генерация `/sub-<12hex>/`, `/json-<12hex>/`, `/clash/`, `/mihomo/`, заголовки `no-referrer` / `no-store`, положительный учёт uplink/downlink и реальный исходящий трафик через внешний клиент Xray (`amd64`/`arm64`).
