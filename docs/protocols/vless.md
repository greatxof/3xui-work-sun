# Профили VLESS (`P0`, `P1`, `P3`)

В системе поддерживаются три независимых VLESS-профиля под управлением Xray `26.11.9`:

## 1. `VLESS-REALITY-XHTTP-H2` (P0)
- **Транспорт**: `xhttp` поверх H2 + REALITY.
- **Порт**: TCP `8443` (прямой слушатель `xray-linux-amd64`).
- **Назначение**: основной высокоустойчивый XHTTP/REALITY профиль с REALITY public key и shortIds.

## 2. `VLESS-TLS-XHTTP-H2` (P1)
- **Транспорт**: `xhttp` H2 поверх публичного `Nginx` TLS (`TCP 443` → gRPC `127.0.0.1:19441`).
- **Назначение**: профили за проверенным SAN-сертификатом Let's Encrypt с поддержкой `externalProxy` (`443`).
- **Изоляция маршрута**: Nginx проксирует только `location ^~ /xhttp/` с `client_max_body_size 0` и `grpc_read_timeout 120s`, не пересекаясь с decoy-сайтом `/`.

## 3. `VLESS-REALITY-VISION` (P3)
- **Транспорт**: `raw` (`tcp`) + REALITY + `flow: xtls-rprx-vision`.
- **Порт**: TCP `9443`.
- **Назначение**: классический высокопроизводительный Vision-канал без промежуточного HTTP-транспорта.

## Верификация (Lab + Production)
- Во всех профилях подтверждены генерация `/sub/`, `/json/`, `/clash/`, заголовки `no-referrer` / `no-store`, положительный учёт uplink/downlink и реальный исходящий трафик через внешний Debian 13 клиент (`xray-linux-amd64`).
