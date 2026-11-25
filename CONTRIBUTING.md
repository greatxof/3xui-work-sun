# Руководство для участников (`CONTRIBUTING.md`)

## Правила разработки

1. **Изоляция протоколов**:
   - `WIREGUARD` (`release/preview_wireguard.py`, `tests/protocols/wireguard/`) и `AMNEZIAWG-3.1` (`release/preview_amneziawg31.py`, `tests/protocols/amneziawg31/`) развиваются и тестируются независимо.
   - Запрещено добавлять AWG-поля в WireGuard или подменять AWG 3.1 обычным WireGuard.
2. **Неизменяемые инварианты**:
   - Целевой набор протоколов: ровно 6 нативных inbounds (`P0`, `P1`, `P3`, `WIREGUARD`, `AMNEZIAWG-3.1`, `HYSTERIA2`).
   - Глобальный серверный MTU для WG и AWG 3.1 остаётся `1420`.
   - `AMNEZIAWG-3.1` работает в embedded-режиме (`kernelMode: false`) с обязательным `HeaderProtectionKey`.
   - Исходные `web/placeholders/*/index.html` остаются автономными однофайловыми HTML5-ресурсами с 0 внешними сетевыми запросами и подтверждёнными SHA256 в `web/placeholders/registry.json`.
3. **Кодировка, переводы строк и права**:
   - Все текстовые файлы — UTF-8 без BOM с переводами строк `LF` (`\n`).
   - Исполняемые скрипты (`install.sh`, `upgrade.sh`, `uninstall.sh`, `bin/3xui-work-sun`, `scripts/*.sh`) должны иметь режим `100755` в Git-индексе.
4. **Анонимизация и безопасность**:
   - Запрещено коммитить реальные IP-адреса, домены, SSH-алиасы, пути панели, ключи, SQLite-базы и резервные копии.

## Обязательные проверки перед PR / коммитом

```bash
# 1. Сканирование секретов, CRLF и запрещённых идентификаторов
python3 scripts/secret_scan.py --root .

# 2. Юнит- и контрактные тесты (offline)
python3 -m unittest discover -s tests/web -p "test_*.py" -v
python3 -m unittest discover -s tests/recovery -p "test_*.py" -v
python3 -m unittest discover -s tests/security -p "test_*.py" -v
python3 -m unittest discover -s tests/protocols -p "test_*.py" -v
python3 -m unittest discover -s tests/release -p "test_*.py" -v

# 3. Проверка целостности локального релиза и подписи манифеста
python3 scripts/verify_release_consistency.py --local --require-signature

# 4. Проверка Go-модулей (если менялся panel-src/)
cd panel-src && go test -count=1 ./internal/amneziawgnet/...
```
