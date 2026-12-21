# 🚀 3XUI-WORK-SUN

[![Release](https://img.shields.io/github/v/release/greatxof/3xui-work-sun?color=blue)](https://github.com/greatxof/3xui-work-sun/releases/latest)
[![Core CI](https://github.com/greatxof/3xui-work-sun/actions/workflows/core-ci.yml/badge.svg)](https://github.com/greatxof/3xui-work-sun/actions/workflows/core-ci.yml)
[![Release Verify](https://github.com/greatxof/3xui-work-sun/actions/workflows/release-verify.yml/badge.svg)](https://github.com/greatxof/3xui-work-sun/actions/workflows/release-verify.yml)
[![Quality Gate Status](https://sonarcloud.io/api/project_badges/measure?project=greatxof_3xui-work-sun&metric=alert_status)](https://sonarcloud.io/summary/new_code?id=greatxof_3xui-work-sun)
![Go Pure-Go SQLite](https://img.shields.io/badge/Go-CGO__ENABLED%3D0%20Pure--Go%20SQLite-00ADD8)
![Arch](https://img.shields.io/badge/arch-linux%2Famd64%20%7C%20linux%2Farm64-brightgreen)
[![License](https://img.shields.io/github/license/greatxof/3xui-work-sun)](LICENSE)

Автономный, защищённый (production-hardened) серверный стек для **Debian 13 (`trixie`)**, **Ubuntu 24.04 LTS (`noble`)** и **Ubuntu 26.04 LTS (`resolute`)** (`systemd`, **`linux/amd64` и `linux/arm64`**), объединяющий модифицированную панель `3x-ui` (Pure-Go SQLite `modernc.org/sqlite`, `CGO_ENABLED=0`, статические ELF64-бинарники без `glibc`), ядро `Jolymmiles/Xray-core` / `upstream`, строгий двухдоменный `Nginx` + ACME TLS, систему пяти автономных HTML5 веб-заглушек, единый персистентный фаервол (`nftables + ufw`), автоопределение флага страны VPS в названиях инбаундов и **все 9 стартовых протоколов «из коробки»** — включая `VLESS XHTTP h2Flow`, системный `OpenVPN (Error-Free)` и `TrustTunnel`.

Репозиторий: `https://github.com/greatxof/3xui-work-sun` (публичный независимый репозиторий, `GH_TOKEN` и SSH-ключи не требуются).

---

## ⚡ Запуск одной командой (`v1.13.0` / Debian 13 + Ubuntu 24.04/26.04 LTS + `arm64` + Multi-Exit Cascade)

При чистом запуске `quick-install.sh` автоматически разворачивает панель, `Nginx` + ACME SAN TLS + `stream ssl_preread`, веб-заглушку, единый персистентный фаервол `3xui-work-sun-firewall.service` (`nftables + ufw`), ядро `Jolymmiles/Xray-core`, **9 базовых протоколов** (12 стартовых IPv4-инбаундов при `--trusttunnel-profile suite`, 9 при `single`), **5 выделенных IPv6-инбаундов** при `--ipv6 enable` (`SubSortIndex 1..17`) и поддерживает **Multi-Exit каскад (`1 Entry → до 8 Exits`)**, проверяя Ed25519-подпись + SHA-256 всех бинарников (в примере используются RFC-заглушки `example.com` / `sub.example.com`):

```bash
# 1) Чистая установка (IPv4-only, 12 стартовых инбаундов с 4-профильным TrustTunnel suite; домены передаются явно):
curl -fsSL https://raw.githubusercontent.com/greatxof/3xui-work-sun/main/quick-install.sh | sudo bash -s -- \
  --domain example.com --sub-domain sub.example.com --acme-email admin@example.com

# 2) Чистая установка с полным IPv6 (Dual-Stack: 12 IPv4 + 5 IPv6: VLESS-REALITY Vision/XHTTP + OpenVPN UDP/TCP + TrustTunnel IPv6 + NAT66):
curl -fsSL https://raw.githubusercontent.com/greatxof/3xui-work-sun/main/quick-install.sh | sudo bash -s -- \
  --domain example.com --sub-domain sub.example.com --acme-email admin@example.com --ipv6 enable --web-placeholder xonix

# 3) Обновление существующего сервера до последней версии (устойчивый к обрыву SSH detached-воркер, авто-миграция, бэкап):
#    ВАЖНО для каскадных пар: сначала обновляйте Exit-узлы, затем Entry-узел!
curl -fsSL https://raw.githubusercontent.com/greatxof/3xui-work-sun/main/quick-install.sh | sudo bash -s -- --upgrade --ipv6 enable

# 4) Фиксация версии (fail-closed) / проверка статуса / повторное подключение к фоновому воркеру:
curl -fsSL https://raw.githubusercontent.com/greatxof/3xui-work-sun/main/quick-install.sh | sudo bash -s -- --upgrade --version v1.13.0
sudo bash quick-install.sh --status
sudo bash quick-install.sh --attach
```

### Что делать дальше (после установки)

1. **Открыть панель управления и получить учётные данные:**
   - В финальном выводе `quick-install.sh` печатается полная таблица в рамке (URL панели `https://example.com/<panel_path>/`, логин, пароль, API-токен, подписки и все 12/17+ активных протоколов), а её текстовая копия сохраняется в `/root/3xui-work-sun-access.txt` (`chmod 0600`).
   - Повторно вывести сводную таблицу сервера можно в любой момент командой `sudo 3xui-work-sun info` (конфигурация панели хранится в `/var/lib/3xui-work-sun/preview-panel.json`, права `0600`).
2. **Подключить клиентов:**
   - **Подписка Xray / VLESS / Hysteria2 / AWG / WG:** скопируйте ссылку подписки `https://sub.example.com/<subPath>/<subId>` из карточки клиента в панели и импортируйте в клиент (`Happ`, `Incy`, `v2rayN`, `v2rayNG`, `Mihomo`, `sing-box`). При `--ipv6 enable` в подписке автоматически доступны `VLESS-REALITY-VISION-IPV6` (`[2001:db8::10]:20443`) и `VLESS-REALITY-XHTTP-H2-IPV6` (`[2001:db8::10]:20444`).
   - **OpenVPN `.ovpn`-профили (IPv4, IPv6 UDP и IPv6 TCP):** стартовый IPv4-профиль сохраняется в `/root/starter-openvpn.ovpn`; профили всех OpenVPN-инбаундов (`OpenVPN (Error-Free)` IPv4 `:41194`, `OPENVPN-UDP-IPV6` `:21194`, `OPENVPN-TCP-IPV6` `:21195`) скачиваются прямо из карточки клиента в панели или по URL `https://sub.example.com/<subPath>/ovpn/<subId>.ovpn`.
   - **TrustTunnel (`tt://?` Deep Link и `.toml` профили, 4-профильная IPv4 ТСПУ-матрица и IPv6 `:28444`):** стартовые `.toml`-профили сохраняются в `/root/starter-trusttunnel*.toml`, а QR-коды `tt://?` и `.toml`-файлы доступны в карточках клиентов панели и на странице подписки `https://sub.example.com/<subPath>/trusttunnel/<subId>.toml`. Для пакетного импорта `.toml` в GUI-клиенты на Android и Windows используйте автономные утилиты из [`tools/trusttunnel-import/`](tools/trusttunnel-import/README.md).
3. **Базовая проверка работы на VPS и основные команды CLI `3xui-work-sun`:**
   ```bash
   # Статус панели, Nginx, OpenVPN и TrustTunnel-инстансов:
   systemctl status 3xui-work-sun.service nginx.service 'x-ui-openvpn@*' 'x-ui-trusttunnel@*' --no-pager

   # Слушающие сокеты (443, 19445, 20443, 20444, 21194, 21195, 24443, 28443..28446, 29177, 41194, 51820) и правила фаервола:
   ss -tulnp | grep -E "443|19445|20443|20444|21194|21195|24443|28443|28444|28445|28446|29177|41194|51820"
   nft list ruleset

   # Основные команды CLI 3xui-work-sun (каскадом также можно управлять из браузера в разделе «Каскад» /panel/cascade):
   3xui-work-sun inbound create-trusttunnel-suite                          # идемпотентно создать/восстановить 4 ТСПУ-профиля TrustTunnel
   3xui-work-sun inbound create-ipv6                                       # идемпотентно создать/проверить 5 IPv6-инбаундов и фаервол
   3xui-work-sun cascade export-bundle --out /root/exit-cascade-bundle.json # выгрузить 0600 бандл Exit (на Entry: --allow-on-entry)
   3xui-work-sun cascade set-exit --bundle /root/exit-cascade-bundle.json --exit-id eu1 --label "EU-1" --dry-run --json
   3xui-work-sun cascade update-exit --exit-id eu1 --with-hysteria2 --json # изменить настройки/протоколы выхода без перевыгрузки бандла
   3xui-work-sun cascade status --json                                     # статус Multi-Exit каскада (без вывода секретов)
   3xui-work-sun cascade mode direct --exit-id eu1                         # переключить конкретный выход или all в direct (обратно: cascade)
   3xui-work-sun cascade resync                                            # восстановить синхронизацию Nginx stream/http и состояния каскада
   3xui-work-sun cascade delete --exit-id eu1                              # удалить один выход (или --exit-id all для полного возврата в standalone)
   3xui-work-sun uninstall --full --yes                                    # полностью удалить стек панели (ACME сохраняется по умолчанию)
   3xui-work-sun core status                                               # статус ядра Xray (jolymmiles-h2flow / upstream)
   3xui-work-sun rollback --list                                           # список бэкапов для отката
   ```

### Варианты установки, обновления, отката и удаления

```bash
# Установка конкретной подписанной версии (--version или переменная XUI_VERSION, fail-closed):
curl -fsSL https://raw.githubusercontent.com/greatxof/3xui-work-sun/main/quick-install.sh | sudo bash -s -- \
  --version v1.11.1 --domain example.com --sub-domain sub.example.com --acme-email admin@example.com

# Контролируемый даунгрейд с предварительным SQLite-бэкапом и проверкой совместимости схемы:
curl -fsSL https://raw.githubusercontent.com/greatxof/3xui-work-sun/main/quick-install.sh | sudo bash -s -- \
  --upgrade --version v1.11.0 --allow-downgrade

# Установка без OpenVPN (11 инбаундов) или только 6 базовых инбаундов (--no-starter-inbounds пропускает h2Flow, OpenVPN и TrustTunnel):
curl -fsSL https://raw.githubusercontent.com/greatxof/3xui-work-sun/main/quick-install.sh | sudo bash -s -- \
  --domain example.com --sub-domain sub.example.com --no-openvpn

# Просмотр бэкапов и откат в один клик (без повторного скачивания при наличии локального CLI):
curl -fsSL https://raw.githubusercontent.com/greatxof/3xui-work-sun/main/quick-install.sh | sudo bash -s -- --list-backups
curl -fsSL https://raw.githubusercontent.com/greatxof/3xui-work-sun/main/quick-install.sh | sudo bash -s -- --rollback --yes

# Безопасное полное удаление стека (ACME /var/lib/3xui-preview-acme сохраняется по умолчанию; предпросмотр через --dry-run):
curl -fsSL https://raw.githubusercontent.com/greatxof/3xui-work-sun/main/quick-install.sh | sudo bash -s -- --uninstall --yes --dry-run
curl -fsSL https://raw.githubusercontent.com/greatxof/3xui-work-sun/main/quick-install.sh | sudo bash -s -- --uninstall --yes

# Безопасный dry-run перед боевым запуском (без root и без мутаций):
curl -fsSLO https://raw.githubusercontent.com/greatxof/3xui-work-sun/main/quick-install.sh
bash quick-install.sh --domain example.com --sub-domain sub.example.com --dry-run
```

> [!NOTE]
> Переменная `GH_TOKEN` (или `GITHUB_TOKEN`) не обязательна — она нужна лишь при исчерпании анонимного rate-limit GitHub API с IP хостинга.

### Основные флаги `quick-install.sh`

| Флаг | По умолчанию | Назначение |
|---|---|---|
| `--domain` / `--sub-domain` | — | Основной домен (decoy/P1/панель) и домен подписок (обязательны для clean install) |
| `--acme-email` / `--web-placeholder` | `—` / `xonix` | Email для SAN-сертификата Let's Encrypt и стартовая HTML5-заглушка |
| `--version <tag\|latest>` / `--allow-downgrade` | `latest` / выкл | Строгий fail-closed пиннинг подписанного тега (`refs/tags/<tag>.tar.gz`, Ed25519 + SHA-256 всех `releaseFiles`); даунгрейд разрешается только с `--allow-downgrade` |
| `--core <profile>` | `jolymmiles-h2flow` *(clean)* | Профиль ядра Xray (`jolymmiles-h2flow` или `upstream`; на `--upgrade` сохраняется текущий) |
| `--with-h2flow-inbound` / `--no-h2flow-inbound` | вкл *(clean)* | Управление созданием стартового `VLESS XHTTP h2Flow` инбаунда (`--h2flow-port 10443`) |
| `--reality-mode <auto\|self-steal\|external>` | `auto` | Режим REALITY для `h2Flow` (локальный Self-Steal с fallback на внешний SNI) |
| `--openvpn-port <port>` | `41194` | UDP-порт стартового `OpenVPN (Error-Free)` (автоподбор свободного при конфликте) |
| `--openvpn-out-file <path>` | `/root/starter-openvpn.ovpn` | Путь сохранения готового стартового `.ovpn`-профиля (`chmod 0600`) |
| `--no-openvpn` / `--ensure-openvpn` | выкл | Пропустить `OpenVPN` при установке / идемпотентно досоздать при `--upgrade` |
| `--trusttunnel-profile <suite\|single>` | `suite` | Пакет из 4 ТСПУ-профилей TrustTunnel (`suite`) или одиночный инбаунд `:28443` (`single`) |
| `--no-trusttunnel` / `--ensure-trusttunnel` | выкл | Пропустить `TrustTunnel` при установке / идемпотентно досоздать при `--upgrade` |
| `--cascade-bundle <path>` | — | Настройка входного узла (Entry / Relay) из `0600` бандла Exit-узла с выделенными инбаундами `CASCADE-*` без отключения локальных сервисов (`--cascade-ip-family ipv4\|ipv6\|auto`, `--cascade-tt-preset ru-direct\|full`) |
| `--relay-trusttunnel` | выкл | Для лёгкой роли `--role ru-relay`: дополнительно пробрасывать L4 порты `TrustTunnel` (`28443/28445/28446`) |
| `--no-starter-inbounds` | выкл | Пропустить дополнительные стартовые инбаунды (`h2Flow` + `OpenVPN` + `TrustTunnel`) |
| `--upgrade` | выкл | Идемпотентное обновление без дублирования инбаундов и без сброса ключей/PKI/UUID |
| `--ipv6 <auto\|enable\|disable>` / `--public-bind-ipv6` | `auto` | Режим Dual-Stack IPv4+IPv6 (автоопределение AAAA+локального IPv6 или строгий fail-closed) |
| `--expose-legacy-ports` / `--hide-legacy-ports` | скрыты | Скрытие не-443 TCP-портов REALITY (`8443`/`9443`/`10443`) за единым контуром `:443` |
| `--udp-443-hysteria2` / `--no-udp-443-hysteria2` | вкл | Атомарный IPv4+IPv6 `nftables` редирект `UDP 443 -> 24443` для Hysteria2 |
| `--finalmask-preset` / `--udphop-range` | `none` | Клиентские пресеты `subJsonFinalMask` (`tlshello-6-98`, `tlshello-0-len`) и UDP hopping |
| `--role <server\|ru-relay>` / `--upstream` | `server` | Полный сервер или лёгкий прозрачный TCP/UDP `:443` ретранслятор |
| `--rollback [id]` / `--list-backups` | выкл | Безопасный откат бинарника `panel/x-ui` и SQLite БД / список бэкапов (`--yes` без запроса) |
| `--uninstall` (`--purge-all`) / `--yes` (`-y`) | выкл | Полное удаление стека через `uninstall.sh` (`--yes` обязателен в non-interactive shell; ACME сохраняется по умолчанию) |
| `--purge-acme` / `--purge-backups` | выкл | С `--uninstall`: также удалить `/var/lib/3xui-preview-acme` и/или все каталоги бэкапов (`/var/backups/3xui-{pro-fork,work-sun}`, `/root/backups/3xui-work-sun`) |
| `--dry-run` / `--help` (`-h`) | выкл | Показать JSON-план действий / справку без изменения хоста |

---

## 🌐 Нативный Multi-Exit Каскад (`v1.11.0`–`v1.11.1`, `ADR-022` / `ADR-023` / `ADR-024`)

Начиная с `v1.10.0`–`v1.11.1` один входной сервер (**Entry / Relay**) поддерживает подключение **до 8 независимых выходных серверов (Exits)** без отключения локальных инбаундов (`TrustTunnel`, `OpenVPN`, `VLESS`, `Hysteria2`, `AWG`, `WG`):

1. **Парные транки `:443` без коллизии SNI (Вариант 1A):**
   - `xhttp-primary` экспортируется как `vless-tls-xhttp` (`:443` за Nginx HTTP/2 TLS 1.3 → `127.0.0.1:19441`, сервисный email `<trunk-email>-xhttp-tls`, по умолчанию `cascade-entry-trunk-xhttp-tls`) рядом с `vision-fallback` (`vless-reality-vision`, `:443` через Nginx stream → `127.0.0.1:9443`). Оба транка одновременно работают в `alive: true` под контролем `burstObservatory` (`leastPing`, строго fail-closed).
   - Для старых бандлов `v1.10.0` с коллизией `SNI:443` выдаётся предупреждение `LEGACY_V110_XHTTP_REALITY_443_COLLISION`, а мёртвый дубликат автоматически исключается из балансировщика (`skippedTrunks`).
2. **Детерминированный аллокатор 8 слотов (`cascade-state-v3`, `slot 0..7`):**
   - Каждый выход получает уникальный `exitId` (`[a-z0-9-]{2,16}`) и изолированные ресурсы (с проверкой `x-ui.db`, `RESERVED_PORTS`, `ss` и `ip route`):
     - `CASCADE-<SLUG>-VLESS-XHTTP-TLS`: loopback `127.0.0.1:(19446 + slot)` + уникальный Nginx HTTP/2 маршрут `cascade_xhttp_routes` `/cx-<slug>-<rand>/` (`SubSortIndex = 18 + slot*5`);
     - `CASCADE-<SLUG>-VLESS-REALITY-VISION`: `20445 + slot` TCP (`SubSortIndex = 19 + slot*5`);
     - `CASCADE-<SLUG>-TRUSTTUNNEL` (схема **TT-B**): `29443 + slot` TCP+UDP, `[forward_protocol.socks5]` → Xray loopback `127.0.0.1:(62900 + id)` с `auth: "password"`, `udp: true` и `sniffing.routeOnly: true` (`SubSortIndex = 20 + slot*5`);
     - `CASCADE-<SLUG>-HYSTERIA2` *(опционально `--with-hysteria2`)*: `24444 + slot` UDP (`SubSortIndex = 21 + slot*5`);
     - `CASCADE-<SLUG>-AMNEZIAWG-3.1` *(опционально `--with-amneziawg`)*: `29178 + slot` UDP + подсеть `10.88.(33 + slot + offset).0/24` (`SubSortIndex = 22 + slot*5`).
3. **Одновременная роль `Entry + Exit`, редактирование без бандла и транзакционный откат:**
   - `cascade update-exit --exit-id <slug>` (и `POST /panel/api/cascade/update-exit` в `/panel/cascade`) меняет `label`, `ipFamily`, `routingPreset` (`full` / `ru-direct` Bypass РФ) и набор протоколов без повторной загрузки бандла.
   - `cascade export-bundle --allow-on-entry` (в UI: `confirmActiveEntry: true`) разрешает экспорт локальных direct-инбаундов на активном Entry-узле со строгим исключением всех `CASCADE-*` и `socks5`-инбаундов (транзитные петли исключены).
   - Все мутации защищены `CascadeTransaction` (онлайн-снимок SQLite WAL через Backup API + конфиги Nginx/Xray + `cascade.lock`), а `cascade resync` устраняет любой дрейф `Nginx stream/http`.
   - **Порядок обновления каскадной пары:** всегда обновляйте **сначала Exit-узлы**, а затем **Entry-узел**.

---

## 🆕 Дополнительно: TrustTunnel `v1.3.1` TSPU Suite (`v1.7.0+`)

Релиз `v1.7.0` раскрывает полный потенциал **TrustTunnel `v1.3.1`** против глубокой фильтрации трафика (ТСПУ) и активного зондирования:

1. **4-профильная IPv4 ТСПУ-матрица + выделенный `TRUSTTUNNEL-IPV6`:**
   - При чистой установке (`--trusttunnel-profile suite`, по умолчанию) или команде `3xui-work-sun inbound create-trusttunnel-suite` идемпотентно разворачиваются 4 специализированных профиля с единым `subId`:
     - **`TT-H2-STEALTH`** (`TCP :28443`, `http2_only`, `chrome`, ACME/auto TLS, `antiDpi`, `client_random_auth_key`, `SubSortIndex: 13`);
     - **`TT-QUIC-MOBILE`** (`TCP+UDP :28445`, `http3`, `okhttp`, `quicUdpPayloadSize: 1250`, `quicAllowActiveMigration: true`, `client_random_auth_key`, `SubSortIndex: 14`);
     - **`TT-DECOY-SNI`** (`TCP :28446`, `http2_only`, `firefox`, `self-signed` + `customSni`, битовая маска `client_random` `<16hex>/0f0f0f0f0f0f0f0f`, `SubSortIndex: 15`);
     - **`TT-MUX443-H2`** (`127.0.0.1:19445`, `externalPort: 443`, `safari`, `self-signed` + выделенный SNI, `client_random_auth_key`, `SubSortIndex: 16`);
   - В режиме Dual-Stack (`--ipv6 enable`) выделенный инбаунд **`TRUSTTUNNEL-IPV6`** (`[2001:db8::10]:28444`, `SubSortIndex: 17`) также получает `antiDpi = true` и автогенерируемый `client_random_auth_key`.
2. **L4-мультиплексирование `Nginx stream ssl_preread` на едином порту `:443`:**
   - Внешний `TCP :443` одновременно обслуживает HTTPS-сайт прикрытия (`Self-Steal` decoy + панель + `VLESS XHTTP TLS`), инбаунды Xray REALITY и профиль `TT-MUX443-H2` (`127.0.0.1:19445`).
   - Nginx маршрутизирует соединения по SNI на уровне сырого TCP (L4) **без терминации клиентского TLS**, благодаря чему до `trusttunnel-endpoint` в неизменном виде доходят отпечаток `TLSProfile` (`safari`) и авторизация в поле `client_random`.
3. **Криптографическая авторизация в TLS Handshake (`0x0F` и `0x0B`):**
   - Реализована модель `tlsAuthType`: `client_random_auth_key` (TLV-тег `0x0F`, имеет приоритет при экспорте) и `client_random_prefix` с поддержкой битовых масок `prefix/mask` (TLV-тег `0x0B`), наследование клиентами настроек инбаунда, индивидуальные клиентские оверрайды в UI и детерминированное правило `[[rule]] action = "deny"` в `rules.toml` для отсечения чужих TLS-зондов.
4. **Self-Signed сертификаты `CA:TRUE` + `KeyUsageCertSign` и автосинхронизация с БД:**
   - Самоподписанные сертификаты ECDSA P-256 выпускаются с `BasicConstraintsValid: true`, `IsCA: true` (`CA:TRUE`), `KeyUsageCertSign` и полным набором SAN (`hostname` + `customSni` + адрес узла).
   - Официальные клиенты TrustTunnel (OpenSSL `X509_STORE`) проверяют сервер строго по закреплённому DER-сертификату (`TagCertificate = 0x08`) **при `skip_verification = false`** (без небезопасного отключения проверки TLS). Устаревшие `CA:FALSE` сертификаты автоматически перевыпускаются и синхронизируются с SQLite БД панели; дополнительно поддерживается ручной импорт `tlsMode = "custom-pem"` (`tls.X509KeyPair`, права `0600`).
5. **Селективные правила фаервола `nftables` (`table inet xui_trusttunnel`):**
   - В зависимости от `listenProtocolsMode` (`both` / `http2_only` / `quic_only`, при сохранении `[listen_protocols.http1]` для `trusttunnel-endpoint v1.3.1`) в `nftables` (`table inet xui_trusttunnel`, а также fallback `ufw`/`iptables`) открываются только реально задействованные протоколы (`tcp`, `udp` или `tcp+udp`).
   - Loopback-слушатели (`127.0.0.1:19445`) никогда не открываются во внешнем фаерволе, а при удалении инбаунда правила гарантированно очищаются.

---

## 🧰 Клиентские утилиты импорта профилей TrustTunnel (`Android` & `Windows`)

Официальные графические клиенты TrustTunnel v1.3 принимают профили через бинарные ссылки `tt://?...` (`TLV v2`), а не через прямое открытие `.toml`-файлов. Для удобного офлайн-импорта выгруженных `.toml`-конфигов и проверки целостности ссылок `tt://?` в репозиторий включён набор [`tools/trusttunnel-import/`](tools/trusttunnel-import/README.md):

- 📱 **Автономный веб-импортер для Android и браузеров** — [`tools/trusttunnel-import/import-tt.html`](tools/trusttunnel-import/import-tt.html): одиночный HTML-файл без внешних CDN и сетевых запросов (`100% офлайн`), пакетно конвертирующий `.toml` → `tt://?` и проверяющий ссылки `tt://?` (включая защиту от обрезанных ссылок с остатком 6 бит) с прямой кнопкой **«Открыть в TrustTunnel»** (системный Android Intent).
- 🐍 **Конвертер и пакетный импортер для Windows (Python 3.11+ stdlib)** — [`tools/trusttunnel-import/import_toml_to_tt.py`](tools/trusttunnel-import/import_toml_to_tt.py): пошаговый, автоматический (`--auto --delay`) и кроссплатформенный (`--print-only`) режимы кодирования всех тегов `0x00`..`0x10` без вывода паролей и ключей в консоль.
- 💻 **Обёртка для PowerShell 7+ на Windows** — [`tools/trusttunnel-import/import-tt.ps1`](tools/trusttunnel-import/import-tt.ps1): пакетный импорт как `.toml`-профилей, так и текстовых файлов с готовыми ссылками `tt://?...` (`*.txt`, `*.uri`, `*.link`).
- 📖 **Подробное руководство по импорту (Android / Windows / Bypass / Wintun):** [`tools/trusttunnel-import/README.md`](tools/trusttunnel-import/README.md).

---

## 🧩 Девять стартовых протоколов и матрица инбаундов (`IPv4` + `IPv6`)

При чистой установке названия инбаундов автоматически формируются с эмодзи-флагом страны VPS (`release/vps_geo_remark.py`, fallback `🌐`):

| № | Протокол / Название | Порт / Bind | Транспорт и обфускация | Владелец runtime | Клиентский профиль |
|---|---|---|---|---|---|
| 1 | `<FLAG> 🚀 VLESS XHTTP REALITY` (`P0`) | TCP `8443` *(loopback за `:443`)* | XHTTP H2 + REALITY | Xray child | VLESS URI / Xray / Clash / Mihomo |
| 2 | `<FLAG> 🚀 VLESS XHTTP TLS` (`P1`) | TCP `443` → `127.0.0.1:19441` | XHTTP H2 за Nginx SAN TLS | Nginx + Xray child | VLESS URI / Xray / Clash / Mihomo |
| 3 | `<FLAG> ⚡ VLESS REALITY Vision` (`P3`) | TCP `9443` *(loopback за `:443`)* | Raw TCP + `xtls-rprx-vision` REALITY | Xray child | VLESS URI / Xray / Clash / Mihomo |
| 4 | `<FLAG> 🔐 WireGuard` | UDP `51820` | Pure RFC 7748 (`10.89.8.0/24`, `noKernelTun: true`, MTU `1420`) | Xray child | `.conf` / `wireguard://` / `MikroTik .rsc` |
| 5 | `<FLAG> 🕶️ AmneziaWG 3.1` | UDP `29177` | `amneziawg-go 3.1.20260828` + `HeaderProtectionKey` (`10.88.32.0/24`, MTU `1420`) | Embedded в `x-ui` MainPID | `.conf` / `vpn://` (`Jc/Jmin/Jmax/S1..S4/H1..H4`) |
| 6 | `<FLAG> 🌀 Hysteria2` | UDP `443` → `24443` | Hysteria v2 QUIC / TLS ALPN `h3` | Xray child | `hysteria2://` / Clash / Mihomo |
| 7 | `<FLAG> 🚀 VLESS XHTTP h2Flow` | TCP `10443` *(loopback за `:443`)* | XHTTP + REALITY Self-Steal + `VLESS Encryption` + `h2Flow`/`h2mux` (`flow=""`) | Xray child | VLESS URI / Jolymmiles JSON / sing-box / Mihomo |
| 8 | `<FLAG> 🛡️ OpenVPN (Error-Free)` | UDP `41194` | Патченный `openvpn-errorfree` (`Error-Free` UDP), ECDSA P-256 PKI, `tls-crypt` | `x-ui-openvpn@<id>.service` | `.ovpn` (`/root/starter-openvpn.ovpn`) |
| 9a | `<FLAG> 🚇 TT-H2-STEALTH` *(suite #1)* | TCP `28443` | TrustTunnel HTTP/2 (`http2_only`), `chrome`, ACME/auto TLS, `antiDpi`, `0x0F` auth key | `x-ui-trusttunnel@<id>.service` | `tt://?` / `.toml` (`SubSortIndex: 13`) |
| 9b | `<FLAG> 🚇 TT-QUIC-MOBILE` *(suite #2)* | TCP+UDP `28445` | TrustTunnel HTTP/3 QUIC, `okhttp`, PMTU `1250`, active migration, `0x0F` auth key | `x-ui-trusttunnel@<id>.service` | `tt://?` / `.toml` (`SubSortIndex: 14`) |
| 9c | `<FLAG> 🚇 TT-DECOY-SNI` *(suite #3)* | TCP `28446` | TrustTunnel HTTP/2 (`http2_only`), `firefox`, self-signed `CA:TRUE` + `customSni`, `0x0B` mask | `x-ui-trusttunnel@<id>.service` | `tt://?` / `.toml` (`SubSortIndex: 15`) |
| 9d | `<FLAG> 🚇 TT-MUX443-H2` *(suite #4)* | TCP `443` → `127.0.0.1:19445` | TrustTunnel HTTP/2 за `Nginx stream ssl_preread`, `safari`, self-signed `CA:TRUE`, `0x0F` auth key | Nginx stream + `x-ui-trusttunnel@<id>.service` | `tt://?` / `.toml` (`externalPort: 443`, `SubSortIndex: 16`) |

#### Выделенные IPv6-инбаунды при `--ipv6 enable` (`v1.5.2`–`v1.13.0`)

При установке или обновлении (`--upgrade --ipv6 enable`) на сервере с глобальным IPv6-адресом (например, IPv4 `198.51.100.10` + IPv6 `2001:db8::10`, домены `example.com` и `sub.example.com`) дополнительно идемпотентно создаются **пять** отдельных IPv6-инбаундов (2 VLESS REALITY + 2 OpenVPN раздельно для UDP и TCP + 1 TrustTunnel IPv6). **В IPv4-only режиме (без `--ipv6 enable`) эти инбаунды не создаются** — поведение установки полностью сохраняется.

| № | Протокол / транспорт | Тег / `SubSortIndex` | Порт / `listen` | Стартовый клиент (`email`) | Ссылка / профиль |
|---|---|---|---|---|---|
| 10 | `<FLAG> ⚡ VLESS REALITY Vision [IPv6]` (`VLESS + TCP Vision + REALITY`) | `VLESS-REALITY-VISION-IPV6` (`9`) | TCP `20443` / `2001:db8::10` | `starter-vless-reality-vision-v6` | `vless://<uuid>@[2001:db8::10]:20443?...` |
| 11 | `<FLAG> 🚀 VLESS XHTTP REALITY [IPv6]` (`VLESS + XHTTP stream-up + REALITY`) | `VLESS-REALITY-XHTTP-H2-IPV6` (`10`) | TCP `20444` / `2001:db8::10` | `starter-vless-reality-xhttp-v6` | `vless://<uuid>@[2001:db8::10]:20444?...` |
| 12 | `<FLAG> 🛡️ OpenVPN [IPv6 UDP]` (`openvpn-errorfree`, `proto udp6`, `fd00:10:8:11::/64`) | `OPENVPN-UDP-IPV6` (`11`) | UDP `21194` / `2001:db8::10` | `starter-openvpn-udp-v6` | `.ovpn` (`proto udp6`, `remote 2001:db8::10 21194`) |
| 13 | `<FLAG> 🛡️ OpenVPN [IPv6 TCP]` (`openvpn-errorfree`, `proto tcp6-server`, `fd00:10:8:12::/64`) | `OPENVPN-TCP-IPV6` (`12`) | TCP `21195` / `2001:db8::10` | `starter-openvpn-tcp-v6` | `.ovpn` (`proto tcp6-client`, `remote 2001:db8::10 21195`) |
| 14 | `<FLAG> 🚇 TrustTunnel [IPv6]` (`trusttunnel-endpoint v1.3.1`, `antiDpi`, `0x0F` auth key) | `TRUSTTUNNEL-IPV6` (`17`) | TCP+UDP `28444` / `2001:db8::10` | `starter-trusttunnel-v6` | `tt://?` / `.toml` (`[2001:db8::10]:28444`) |

- **Изоляция сокетов и фаервол:** `listen` привязывается к конкретному глобальному IPv6-адресу сервера (исключая конфликт сокетов с IPv4-инбаундами, Nginx и Hysteria2), а правила фаервола (`nftables` `table inet xui_work_sun`: `meta nfproto ipv6 tcp dport { 20443, 20444, 21195 } accept` и `meta nfproto ipv6 udp dport { 21194 } accept`, плюс `table inet xui_trusttunnel` для `28444/tcp+udp`, `table inet xui_openvpn` / `table ip6 xui_openvpn_nat` для NAT66 и `net.ipv6.conf.all.forwarding=1`, а также `ufw` и `ip6tables`) настраиваются автоматически.
- **OpenVPN IPv6 (раздельно UDP и TCP):** каждый инбаунд получает собственный `tun-ovpn-<id>`, изолированную IPv4-подсеть (`10.8.11.0/24` / `10.8.12.0/24`) и уникальную ULA IPv6-подсеть `/64` (`fd00:10:8:11::/64` / `fd00:10:8:12::/64`), директивы `server-ipv6`, `push "route-ipv6 2000::/3"`, `push "redirect-gateway def1 ipv6 bypass-dhcp"` и IPv6 DNS (`push "dhcp-option DNS6 ..."`).
- **Нет коллизий в БД и честный IPv6 в подписках:** стартовые клиенты получают уникальные `email` с суффиксом `-v6` и отдельные `subId` (исключая конфликт `UNIQUE(email)` / `UNIQUE(sub_id)` с раздельным учётом трафика и live speed); в VLESS-ссылках подставляется `[2001:db8::10]:port`, а в `.ovpn` — `proto udp6` / `proto tcp6-client` с `remote 2001:db8::10 <port>`.

```bash
# Чистая установка с отдельными IPv6-инбаундами:
curl -fsSL https://raw.githubusercontent.com/greatxof/3xui-work-sun/main/quick-install.sh | sudo bash -s -- \
  --domain example.com --sub-domain sub.example.com --acme-email admin@example.com --ipv6 enable

# Идемпотентное обновление существующего сервера до v1.13.0 с созданием IPv6-инбаундов:
curl -fsSL https://raw.githubusercontent.com/greatxof/3xui-work-sun/main/quick-install.sh | sudo bash -s -- --upgrade --version v1.13.0 --ipv6 enable

# Ручное / повторное (идемпотентное) создание через CLI:
3xui-work-sun inbound create-ipv6

# Проверка сокетов и правил фаервола на сервере:
ss -tulnp | grep -E "20443|20444|21194|21195|28444"
nft list table inet xui_work_sun
nft list table ip6 xui_openvpn_nat
```

---

## ✨ Ключевые возможности платформы (`v1.13.0`)

- **🌐 Нативный Multi-Exit Каскад (`1 Entry → до 8 Exits`, `/panel/cascade`):** парные транки `:443` (`vless-tls-xhttp` + `vless-reality-vision`), выделенные `CASCADE-<SLUG>-*` инбаунды с мостом TT-B `socks5` (`auth=password`, `udp=true`), сохранение локальных сервисов, роль `Entry + Exit` (`--allow-on-entry`), редактирование выхода без бандла (`update-exit`), `CascadeTransaction` и `resync`.

- **🚇 TrustTunnel `v1.3.1` + 4-профильная ТСПУ-матрица:** HTTP/2 + HTTP/3 (QUIC) с маскировкой браузерных TLS-стеков (`chrome`, `safari`, `firefox`, `okhttp`), авторизацией в TLS `client_random` (`0x0F` / `0x0B`), пинингом `CA:TRUE` сертификатов (`0x08`), L4-мультиплексированием `TT-MUX443-H2` на внешнем `TCP :443`, селективным `nftables` (`table inet xui_trusttunnel`) и клиентскими импортерами [`tools/trusttunnel-import/`](tools/trusttunnel-import/README.md).
- **🌐 Dual-Stack IPv4+IPv6, единый внешний контур `:443`, Self-Steal & Alt-Svc и UDP `:443` Hysteria2:** сквозная поддержка IPv6 (`--ipv6 auto|enable|disable`), скрытие не-443 портов REALITY за `:443`, живой Self-Steal decoy с заголовком `Alt-Svc: h3=":443"; ma=86400`, атомарный `nftables` редирект `UDP 443 -> 24443` для Hysteria2, anti-16KB XHTTP hardening, приоритетный `SubSortIndex` (`1..17`), CLI `security finalmask` и роль транзитного узла `--role ru-relay`.
- **🧱 Pure-Go SQLite (`CGO_ENABLED=0`) для `linux/amd64` и `linux/arm64`:** панель `panel/x-ui` полностью переведена на чистый Go-драйвер `modernc.org/sqlite` без `mattn/go-sqlite3` и `glibc` (`statically linked` ELF64), с параметризованными `VACUUM INTO ?` онлайн-бэкапами, точным версионированием `-ldflags` (`x-ui -v`, API и HTML-шапка) и подтверждённым качеством кода (SonarQube Reliability A / Security A / Maintainability A).
- **🧩 9 стартовых протоколов «из коробки»:** `VLESS REALITY XHTTP`, `VLESS TLS XHTTP`, `VLESS REALITY Vision`, `WireGuard`, `AmneziaWG 3.1` (zero-downtime hot reconcile), `Hysteria2`, `VLESS XHTTP h2Flow`, `OpenVPN (Error-Free)` (`x-ui-openvpn@.service` + ECDSA P-256 PKI) и `TrustTunnel` (`x-ui-trusttunnel@.service`).
- **🧭 Чистые Full-экспорты `OpenVPN (.ovpn)` и `MikroTik RouterOS 7 (.rsc)`:** единые Full-профили без `split`-режима и лишних переключателей (в карточках клиентов и `3xui-work-sun router export`).
- **🔄 6-часовой автосинк `roscomvpn-routing` и динамические подписки (`Happ` / `Incy` / `Mihomo`):** выделенный фоновый планировщик с атомарным сохранением кеша (36 файлов) при сбоях GitHub, телеметрией `lastSyncedAt` в UI, `Profile-Update-Interval: 12`, `interval: 43200` для `rule-providers` и динамической пересборкой `happ://routing/onadd/...` на текущий рандомизированный `subPath`.
- **🛡️ `warp-masque` строго opt-in и харденинг эндпоинтов:** пресеты `ai` / `google` / `streaming` / `antibot` не подключаются без явного выбора, при установке рандомизируются `webPort`, `subPath` (`/sub-<12hex>/`) и `subJsonPath` (`/json-<12hex>/`), а для существующих узлов доступна команда `3xui-work-sun security harden-endpoints`.
- **🔐 Криптографическая верификация релизов (`Ed25519 + SHA-256`):** `release-manifest.json` + `.sig` подписываются оффлайн-ключом и проверяются публичным ключом [configs/release/release-signing-pub.pem](configs/release/release-signing-pub.pem) при каждом обновлении и сверке `scripts/verify_release_consistency.py`.
- **💾 Стандартизированные бэкапы, откат в один клик и апдейтер `Xray-core`:** снимки `/root/backups/3xui-work-sun/<UTC_STAMP>-<VERSION>/` (`3xui-work-sun rollback`), безопасный апдейтер `Jolymmiles/Xray-core` (`3xui-work-sun core update`), Multi-VPS агрегатор (`sub-agg`), Production Hardening (`H01–H05`) и 5 автономных HTML5 веб-заглушек.

---

## 🛠️ Справочник CLI (`3xui-work-sun`)

```bash
# Ядро Xray (upstream / Jolymmiles h2Flow)
3xui-work-sun core list --json
3xui-work-sun core status --json
3xui-work-sun core check-update --json
sudo 3xui-work-sun core update --json
sudo 3xui-work-sun core switch jolymmiles-h2flow --json
sudo 3xui-work-sun core rollback --json

# Инбаунды h2Flow, OpenVPN (Error-Free), TrustTunnel и IPv6
3xui-work-sun inbound probe-reality --reality-mode auto --json
sudo 3xui-work-sun inbound create-h2flow --port 10443 --server-host vpn.example.com --apply-panel --out-file /root/h2flow-client-bundle.json --json
sudo 3xui-work-sun inbound verify-h2flow --repair --json
sudo 3xui-work-sun inbound create-openvpn --port 41194 --server-host vpn.example.com --out-ovpn /root/starter-openvpn.ovpn --json
sudo 3xui-work-sun inbound create-trusttunnel-suite --server-host vpn.example.com --json
sudo 3xui-work-sun inbound create-ipv6 --json

# Preflight и безопасное применение config.json
3xui-work-sun preflight check-config --config /opt/3xui-work-sun/panel/bin/config.json --auto-fix-freedom --json
sudo 3xui-work-sun preflight apply-config --candidate /var/lib/3xui-work-sun/candidate.json --config /opt/3xui-work-sun/panel/bin/config.json --bin-path /opt/3xui-work-sun/panel/bin/xray-linux-amd64 --json

# Стандартизированные бэкапы и откат панели
sudo 3xui-work-sun rollback --list --json
sudo 3xui-work-sun rollback --dry-run --json
sudo 3xui-work-sun rollback --yes --json

# Веб-заглушки и локальная админка (SSH-туннель 127.0.0.1:18090)
3xui-work-sun web list
3xui-work-sun web status --json
sudo 3xui-work-sun web set screenlab-v2 --reload-nginx
sudo 3xui-work-sun web verify --url https://vpn.example.com/
sudo 3xui-work-sun web rollback --reload-nginx
3xui-work-sun web admin --port 18090

# Multi-Exit Каскад (Entry -> до 8 Exits; все операции также доступны в /panel/cascade и /panel/api/cascade/*)
sudo 3xui-work-sun cascade export-bundle --out /root/exit-cascade-bundle.json [--allow-on-entry] --json
sudo 3xui-work-sun cascade set-exit --bundle /root/exit-cascade-bundle.json --exit-id eu1 --label "EU-1" --ip-family ipv4 --routing-preset ru-direct --dry-run --json
sudo 3xui-work-sun cascade update-exit --exit-id eu1 --with-hysteria2 --with-amneziawg --json
3xui-work-sun cascade status --json
sudo 3xui-work-sun cascade mode direct --exit-id eu1 --json
sudo 3xui-work-sun cascade resync --json
sudo 3xui-work-sun cascade disable --exit-id eu1 --json
sudo 3xui-work-sun cascade delete --exit-id eu1 --json

# Пресеты warp-masque (opt-in) и кеш roscomvpn-routing
3xui-work-sun routing warp-preset list --json
3xui-work-sun routing warp-preset status --json
sudo 3xui-work-sun routing warp-preset apply all --json
sudo 3xui-work-sun routing warp-preset clear --json
3xui-work-sun routing roscomvpn status --json
sudo 3xui-work-sun routing roscomvpn sync --json

# Экспорт WireGuard для MikroTik RouterOS 7 (.rsc) и Multi-VPS агрегация подписок
sudo 3xui-work-sun router export --inbound 4 --out /root/mikrotik-wg.rsc
3xui-work-sun sub-agg list --json
sudo 3xui-work-sun sub-agg add --name "EU-2" --url "https://sub2.example.com/sub-abc/token" --country DE --json
3xui-work-sun sub-agg render --format raw --json

# Харденинг эндпоинтов и клиентский finalmask
sudo 3xui-work-sun security harden-endpoints --dry-run --json
sudo 3xui-work-sun security harden-endpoints --json
3xui-work-sun security finalmask status --json
sudo 3xui-work-sun security finalmask apply tlshello-6-98 --udphop-range 20000-20100 --json

# Полное безопасное удаление стека (ACME сохраняется по умолчанию; предпросмотр через --dry-run)
sudo 3xui-work-sun uninstall --full --dry-run --json
sudo 3xui-work-sun uninstall --full --yes
sudo /opt/3xui-work-sun/uninstall.sh --confirm-uninstall --purge-data --confirm-purge-data --dry-run
```

---

## 🏗️ Краткая архитектура

```text
Internet / WAN
   ├── TCP 80/443 ──► nginx (stream ssl_preread L4 mux + SAN TLS Let's Encrypt, HTTP->HTTPS 308, веб-заглушка)
   │                    ├── ssl_preread (REALITY SNI)  -> 127.0.0.1:8443 / 9443 / 10443 (P0 / P3 / h2Flow + Self-Steal :19444)
   │                    ├── ssl_preread (mux443 SNI)   -> 127.0.0.1:19445 (TrustTunnel TT-MUX443-H2, raw L4 TLS passthrough)
   │                    ├── https://vpn.example.com/assets/stream-<hex>/ -> 127.0.0.1:19441 (P1 VLESS XHTTP TLS)
   │                    ├── https://vpn.example.com/cx-<slug>-<rand>/    -> 127.0.0.1:(19446+slot) (CASCADE-*-VLESS-XHTTP-TLS)
   │                    ├── https://vpn.example.com/<PANEL_PATH>/        -> http://127.0.0.1:<WEB_PORT> (3x-ui Web/API)
   │                    └── https://sub.example.com/{sub-<hex>,json-<hex>,clash,mihomo,ovpn,trusttunnel}/ -> 127.0.0.1:2096
   ├── UDP 443 -> 24443 / 51820 ──► xray (Hysteria2 через nftables DNAT / WireGuard noKernelTun)
   ├── UDP 29177                ──► x-ui MainPID (embedded amneziawgnet 3.1 -> Xray loopback)
   ├── UDP 41194 (+ IPv6 21194/21195) ──► openvpn-errorfree (x-ui-openvpn@<id>.service, ECDSA PKI + NAT/NAT66)
   ├── TCP/UDP 28443, 28445, 28446 (+ IPv6 28444) ──► trusttunnel-endpoint (x-ui-trusttunnel@<id>.service, inet xui_trusttunnel)
   └── Multi-Exit CASCADE-<SLUG>-* (slot 0..7) ──► Vision 20445+s / TT-B 29443+s -> socks5 127.0.0.1:(62900+id) / Hy2 24444+s / AWG 29178+s -> exit-<slug>-balancer (:443 TLS+REALITY)
```

- **Почему поля сертификата подписок в UI панели остаются пустыми:** публичный TLS на `443/tcp` завершается на `Nginx`, который проксирует запросы на внутренний HTTP-слушатель `127.0.0.1:2096`. Это предотвращает двойной TLS и конфликт порта `443`.
- **Почему `OpenVPN (Error-Free)` и `TrustTunnel` работают как отдельные сервисы `x-ui-openvpn@.service` / `x-ui-trusttunnel@.service`:** системные бинарники `/usr/local/sbin/openvpn-errorfree` и `/usr/local/sbin/trusttunnel-endpoint` управляются из Go-модулей панели (`internal/openvpn/` и `internal/trusttunnel/`) через `systemd`, изолированные каталоги PKI/конфигов (`0700`/`0600`) и собственные таблицы `nftables` (`xui_openvpn` / `xui_trusttunnel`).

---

## 📦 Закреплённый стек (`v1.11.1`)

| Компонент | Версия / Режим | Детали |
|---|---|---|
| `panel/x-ui` | `v1.11.1` (`3.11.0-work-sun`) | Pure-Go `CGO_ENABLED=0`, `modernc.org/sqlite`, статические `linux/amd64` и `linux/arm64` |
| `trusttunnel-endpoint` | `1.3.1` (`linux/amd64` и `arm64`) | Верифицирован по GPG AdGuard + SHA-256, `x-ui-trusttunnel@.service`, 4-профильная ТСПУ-матрица + TT-B `socks5` каскад |
| `openvpn-errorfree` | `2.6-errorfree` (`linux/amd64` и `arm64`) | AntiZapret `Error-Free` UDP + `x-ui-openvpn@.service` + IPv6 UDP6/TCP6 NAT66 |
| `xray-linux-*` | `26.11.9` (`upstream`) / `Jolymmiles/Xray-core` | Автообновление/переключение через `3xui-work-sun core` |
| `awg/amneziawg-go` + `awg` | `3.1.20260828` + `3.1.20260812` | Embedded `AMNEZIAWG-3.1` + `HeaderProtectionKey` (`< 1 с` hot reconcile) |
| `nginx` (Debian 13 Security) | `1.26.3-3+deb13u11+` (`debian13-apt-signed`) | Двухдоменная SAN TLS изоляция + L4 `stream ssl_preread` мультиплексор `:443` |

---

## 📚 Навигация по документации

- **Установка и флаги**: [docs/INSTALLATION.md](docs/INSTALLATION.md)
- **Эксплуатация и диагностика**: [docs/OPERATIONS.md](docs/OPERATIONS.md)
- **Обновление и откат**: [docs/UPGRADE_AND_ROLLBACK.md](docs/UPGRADE_AND_ROLLBACK.md)
- **Архитектура и ADR**: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md), [docs/DECISIONS.md](docs/DECISIONS.md), [docs/RECOVERY.md](docs/RECOVERY.md)
- **Руководство `Jolymmiles/Xray-core` и `h2Flow`**: [docs/GUIDE_XRAY_CORE_AND_H2FLOW.md](docs/GUIDE_XRAY_CORE_AND_H2FLOW.md)
- **Протоколы**: [docs/protocols/README.md](docs/protocols/README.md) (`vless`, `wireguard`, `amneziawg31`, `hysteria2`)
- **Production Hardening (`H01–H05`)**: [H01](docs/hardening01/H01_AWG_ZERO_DOWNTIME.md), [H02](docs/hardening01/H02_CRASH_RECOVERY.md), [H03](docs/hardening01/H03_MTU_PQTLS_MATRIX.md), [H04](docs/hardening01/H04_SAFE_UPDATER.md), [H05](docs/hardening01/H05_RELEASE_CONSISTENCY.md)
- **Веб-заглушки**: [docs/web/WEB_PLACEHOLDERS_SYSTEM.md](docs/web/WEB_PLACEHOLDERS_SYSTEM.md), [docs/web/NGINX_INTEGRATION.md](docs/web/NGINX_INTEGRATION.md), [docs/web/BROWSER_QA_REPORT.md](docs/web/BROWSER_QA_REPORT.md)
- **Тестирование и отчёты**: [docs/TESTING.md](docs/TESTING.md), [docs/FINAL_PROJECT_MIGRATION_REPORT.md](docs/FINAL_PROJECT_MIGRATION_REPORT.md), [AUDIT_REPORT.md](AUDIT_REPORT.md), [VERIFICATION_REPORT.md](VERIFICATION_REPORT.md)
- **Клиентский импорт TrustTunnel (`Android` & `Windows`)**: [tools/trusttunnel-import/README.md](tools/trusttunnel-import/README.md) ([import-tt.html](tools/trusttunnel-import/import-tt.html), [import_toml_to_tt.py](tools/trusttunnel-import/import_toml_to_tt.py), [import-tt.ps1](tools/trusttunnel-import/import-tt.ps1))
- **Безопасность, вклад и изменения**: [SECURITY.md](SECURITY.md), [CONTRIBUTING.md](CONTRIBUTING.md), [CHANGELOG.md](CHANGELOG.md), [README.en.md](README.en.md)
