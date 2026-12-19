# Независимый WireGuard Inbound (`WIREGUARD`)

Модуль управления: `release/preview_wireguard.py`
Тесты: `tests/protocols/wireguard/` (`test_config.py`, `test_clients.py`, `test_runtime.py`, `test_e2e.py`)

## Параметры и инварианты
- **Tag**: `WIREGUARD`, **Protocol**: `wireguard`.
- **Порт**: UDP `51820` (владелец — процесс `xray-linux-amd64`).
- **Режим**: `noKernelTun: true`.
- **Подсеть**: `10.89.8.0/24` (строго изолирована от AWG `10.88.32.0/24`).
- **Криптография**: pure-Python Curve25519 (RFC 7748) X25519 без каких-либо параметров AmneziaWG (`Jc`, `S4`, `H1..H4`, `HeaderProtectionKey` отклоняются на уровне валидации).
- **Серверный MTU**: `1420` (неизменный инвариант).

## Клиентский формат и API
- Экспортирует стандартные `.conf`, `wireguard://`, скрипт конфигурации роутеров **MikroTik RouterOS (`.rsc`)** (`panel/api/inbounds/<id>/mikrotik/<email>`) и подписки `/sub-<12hex>/`, `/json-<12hex>/`, `/clash/`, `/mihomo/`.
- Note по API: `clients/get` и `clients/list` возвращают `allowedIPs` как CSV-строку, а `inbounds/list` — как список; добавление/обновление ожидает массив `[]string`.

## Верификация
- Подтверждён внешним клиентом Linux kernel WireGuard (`wg` + `ip link type wireguard`): рукопожатие, HTTP/HTTPS, UDP DNS порт 53, ротация ключей с отказом старому ключу, disable/re-enable, и полная 6-ступенчатая матрица MTU (`1420..1280`) + PQ TLSv1.3 `X25519MLKEM768` на production WAN.
