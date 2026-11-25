# Независимый AmneziaWG 3.1 Inbound (`AMNEZIAWG-3.1`)

Модуль управления: `release/preview_amneziawg31.py`
Тесты: `tests/protocols/amneziawg31/` и `tests/protocols/test_awg_zero_downtime_contract.py`

## Параметры и инварианты
- **Tag**: `AMNEZIAWG-3.1`, **Protocol**: `amneziawg`.
- **Версия**: строго `3.1` (`amneziawg-go 3.1.20260828`, `awg 3.1.20260812`).
- **Порт**: UDP `29177` (слушает `x-ui` MainPID через embedded `amneziawgnet`, проксируя клиентский трафик через локальный SOCKS5 loopback relay в `xray-linux-amd64`).
- **Подсеть**: `10.88.32.0/24` (отдельные ключи, клиенты и сокет от WireGuard).
- **Обязательные поля 3.1**: `HeaderProtectionKey` (32 байта base64), `S4` (`12..32`, по умолчанию `12`), `kernelMode: false` (Примечание: при Go JSON-сериализации `omitempty` опускает поле `"kernelMode": false`), серверный `MTU = 1420`.
- **Профили**: генерация `.conf`, `setconf` (без `Address`/`DNS`/`MTU`) и зашифрованных `vpn://` URI через `awg` tools.

## Zero-Downtime H01 & Негативная изоляция
- Все CRUD-операции над пирами AWG 3.1 (`add`, `update`, `rotate`, `disable`, `enable`, `delete`) выполняются за `< 1 с` без перезапуска `xray-linux-amd64` и без потери пакетов на действующих пирах.
- Попытка подключения обычного WireGuard-клиента к UDP `29177` отклоняется (подтверждено в lab VM и production).
- *Ограничение совместимости*: устаревшие standalone `/30`-профили (`10.88.31.0/30` прежнего `3xui-pro-fork-awg.service`) не поддерживаются в embedded-конфигурации `/24`; архив `/var/lib/3xui-pro-fork/awg/` сохраняется для справки.
