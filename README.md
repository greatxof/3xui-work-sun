# 🚀 3XUI-WORK-SUN

Самостоятельный, защищённый (production-hardened) серверный стек на базе Debian 13 (amd64, `systemd`), объединяющий модифицированную панель `3x-ui` (с динамической версией из тега сборки), ядро `Xray` (`upstream` или форк `Jolymmiles/Xray-core`), строгий двухдоменный `Nginx` + ACME TLS, систему управляемых автономных веб-сайтов-заглушек, автоопределение флага страны VPS в названиях инбаундов и **семь независимых нативных/host-управляемых транспортов и протоколов**:

- **⚡ VLESS REALITY Vision** (`VLESS-REALITY-VISION`, P3, TCP `9443`)
- **🚀 VLESS XHTTP REALITY / TLS / h2Flow** (`VLESS-REALITY-XHTTP-H2` P0 TCP `8443`, `VLESS-TLS-XHTTP-H2` P1 за Nginx TLS `443`, `XHTTP-REALITY-ENC-H2FLOW` TCP `10443`)
- **🔐 WireGuard** (`WIREGUARD`, UDP `51820`, `noKernelTun: true`, чистый RFC1918, Xray)
- **🕶️ AmneziaWG 3.1** (`AMNEZIAWG-3.1`, UDP `29177`, `amneziawg-go 3.1.20260828` + `awg 3.1.20260812` + `HeaderProtectionKey`)
- **🌀 Hysteria2** (`HYSTERIA2`, UDP `24443`, QUIC/TLS ALPN `h3`)
- **🛡️ OpenVPN (Error-Free)** (`openvpn`, патченный `openvpn-errorfree` + ECDSA P-256 PKI + `.ovpn`-профили в подписке)

Репозиторий: `https://github.com/greatxof/3xui-work-sun` (публичный независимый репозиторий, без обязательного `GH_TOKEN` и SSH-ключей).

## ⚡ Быстрая установка и обновление в одну команду

Репозиторий публичный — для установки, обновления и скачивания релизов **не требуются** `GH_TOKEN`, Personal Access Token (PAT) или SSH-ключи.

> [!NOTE]
> Переменная окружения `GH_TOKEN` (или `GITHUB_TOKEN`) полностью **опциональна**: она может понадобиться только в редких случаях, если IP-адрес хостинг-провайдера упёрся в анонимный rate-limit GitHub Releases API (60 запросов/час).

### Вариант 1 — Стандартная установка с нуля (6 нативных Inbounds)

```bash
curl -fsSL https://raw.githubusercontent.com/greatxof/3xui-work-sun/main/quick-install.sh | sudo bash -s -- \
  --domain vpn.example.com \
  --sub-domain sub.example.com \
  --acme-email admin@example.com \
  --web-placeholder xonix
```

*(Короткий вызов без дополнительных аргументов: `curl -fsSL https://raw.githubusercontent.com/greatxof/3xui-work-sun/main/quick-install.sh | sudo bash` — выведет подсказку, если обязательные `--domain` / `--sub-domain` для clean install не переданы.)*

### Вариант 2 — Установка с нуля с `Jolymmiles/Xray-core` (`h2Flow`/`h2mux`) и готовым `h2Flow` Inbound

```bash
# Режим REALITY auto (по умолчанию: автопоиск локального Self-Steal с fallback на внешний SNI):
curl -fsSL https://raw.githubusercontent.com/greatxof/3xui-work-sun/main/quick-install.sh | sudo bash -s -- \
  --domain vpn.example.com \
  --sub-domain sub.example.com \
  --acme-email admin@example.com \
  --web-placeholder xonix \
  --core jolymmiles-h2flow \
  --with-h2flow-inbound \
  --reality-mode auto
```

Явный выбор режима маскировки REALITY при необходимости:
```bash
# Строго локальный Self-Steal (при недоступности заглушки завершится с диагностикой):
curl -fsSL https://raw.githubusercontent.com/greatxof/3xui-work-sun/main/quick-install.sh | sudo bash -s -- \
  --domain vpn.example.com --sub-domain sub.example.com \
  --core jolymmiles-h2flow --with-h2flow-inbound --reality-mode self-steal

# Принудительно внешний SNI (с проверкой TLS 1.3 + ALPN h2 и запасными целями):
curl -fsSL https://raw.githubusercontent.com/greatxof/3xui-work-sun/main/quick-install.sh | sudo bash -s -- \
  --domain vpn.example.com --sub-domain sub.example.com \
  --core jolymmiles-h2flow --with-h2flow-inbound --reality-mode external
```

### 🔄 Вариант 3 — Обновление или выбор конкретной версии (`--version`)

```bash
# Безопасное обновление модулей, CLI, openvpn-errorfree и веб-админки на latest с бэкапом (БД и клиенты сохраняются):
curl -fsSL https://raw.githubusercontent.com/greatxof/3xui-work-sun/main/quick-install.sh | sudo bash -s -- --upgrade

# Установка / обновление / откат конкретной подписанной версии с проверкой Ed25519 + SHA-256:
curl -fsSL https://raw.githubusercontent.com/greatxof/3xui-work-sun/main/quick-install.sh | sudo bash -s -- --upgrade --version v1.2.1

# Обновление с одновременным переключением ядра на Jolymmiles/Xray-core и проверкой дрейфа h2Flow:
curl -fsSL https://raw.githubusercontent.com/greatxof/3xui-work-sun/main/quick-install.sh | sudo bash -s -- \
  --upgrade --core jolymmiles-h2flow
```

### Вариант 4 — Безопасный запуск с предварительным просмотром (без слепого pipe в `bash`)

```bash
curl -fsSLO https://raw.githubusercontent.com/greatxof/3xui-work-sun/main/quick-install.sh
less quick-install.sh

# Сначала dry-run (без root и без изменений в системе):
bash quick-install.sh --domain vpn.example.com --sub-domain sub.example.com --core jolymmiles-h2flow --with-h2flow-inbound --dry-run

# Затем боевой запуск:
sudo bash quick-install.sh --domain vpn.example.com --sub-domain sub.example.com --acme-email admin@example.com --core jolymmiles-h2flow --with-h2flow-inbound
```

### Флаги `quick-install.sh`

| Флаг | По умолчанию | Назначение |
|---|---|---|
| `--core <profile>` | `upstream` | Профиль ядра Xray: `upstream` (`XTLS/Xray-core`) или `jolymmiles-h2flow` (`h2Flow`/`h2mux`) |
| `--with-h2flow-inbound` | выкл | Автоматически создать и применить в Panel API инбаунд `xhttp-reality-encryption-xtls-h2Flow` |
| `--reality-mode <mode>` | `auto` | Режим REALITY: `auto` (Self-Steal → fallback `external`), `self-steal` или `external` |
| `--h2flow-port <port>` | `10443` | TCP-порт для `h2Flow`-инбаунда |
| `--version <tag>` | `latest` | Конкретный тег релиза (например `v1.2.1`), поддержка установки, обновления и отката; или `XUI_VERSION` |
| `--upgrade` | выкл | Безопасное обновление поверх установленного узла (бэкап SQLite/конфигов + обновление CLI + `preflight` + `verify-h2flow --repair`) |
| `--branch <ref>` | `main` | Ветка или тег публичного репозитория |
| `--domain` / `--sub-domain` | — | Основной домен (decoy/P1/панель) и домен подписок (для clean install) |
| `--acme-email` / `--web-placeholder` | `—` / `xonix` | Email для SAN-сертификата Let's Encrypt и стартовая HTML5-заглушка |
| `--self-steal-dest` / `--self-steal-sni` / `--self-steal-xver` | авто | Переопределение цели, SNI и версии PROXY protocol (`0..2`) для Self-Steal |
| `--external-target` / `--external-sni` | `www.microsoft.com:443` | Явная внешняя цель REALITY и SNI |
| `--out-file <path>` | `/root/h2flow-client-bundle.json` | Путь сохранения экспорта клиентских профилей (`chmod 0600`) |
| `--dry-run` / `--help` | выкл | Проверка параметров и вывод плана действий / справки без изменений системы |

### Что происходит под капотом

1. **Зависимости и среда:** проверяет права `root`, Debian 13 (`amd64` для clean install; `amd64`/`arm64` Debian/Ubuntu для `--upgrade`), наличие `curl`, `python3`, `tar`, `openssl`, `sqlite3` (при нехватке ставит через `apt-get`), и клонирует публичный репозиторий без токена во временный каталог `mktemp -d` с автоочисткой через `trap`.
2. **Установка панели и CLI (`clean install`) / бэкап (`--upgrade`):** при установке с нуля запускает подписанный Ed25519 инсталлятор `install.sh` и синхронизирует CLI `3xui-work-sun`; при `--upgrade` снимает онлайн-бэкап SQLite (`PRAGMA integrity_check`), `config.json` и Xray-бинарника в `/root/backups/`, обновляя только модули/CLI без потери пользователей и UUID.
3. **Переключение ядра (при `--core jolymmiles-h2flow`):** скачивает `.zip` и `.dgst`, проверяет SHA256/SHA512 и ELF64, выполняет двухэтапную проверку `h2Flow` на совместимость с текущим `config.json`, атомарно обновляет бинарник и проверяет службу.
4. **Создание Inbound (при `--with-h2flow-inbound`):** через `3xui-work-sun inbound create-h2flow` выбирает Self-Steal или внешний SNI согласно `--reality-mode`, генерирует ключи (`x25519`, `vlessenc`, `UUID`, `shortId`), сохраняет `flow=""` (`disableFlow=true`) и записывает клиентские экспорты в `--out-file`.
5. **`preflight` и итоговая сводка:** прогоняет `3xui-work-sun preflight check-config`, при `--upgrade` проверяет дрейф `verify-h2flow --repair`, выводит активное ядро, статус службы `systemd`, список активных инбаундов и команду запуска `web admin`.

### Проверка после установки и откат

```bash
3xui-work-sun preflight check-config --config /opt/3xui-pro-fork/panel/bin/config.json --json
3xui-work-sun core status --json
sudo 3xui-work-sun inbound verify-h2flow --json
3xui-work-sun web admin --port 18090

# Откат ядра Xray на предыдущий сохранённый бинарник (при необходимости):
sudo 3xui-work-sun core rollback --json
```

## ✨ Ключевые особенности

- **Шесть независимых нативных Inbounds + host-инбаунд `OpenVPN (Error-Free)`** с автоопределением флага страны VPS (`🌐` по умолчанию при недоступности гео-API):
  - ⚡ `VLESS-REALITY-VISION` (P3, TCP `9443`, raw/`tcp` + `xtls-rprx-vision`, Xray)
  - 🚀 `VLESS-REALITY-XHTTP-H2` (P0, TCP `8443`, Xray)
  - 🚀 `VLESS-TLS-XHTTP-H2` (P1, публичный TCP `443` за Nginx TLS → `127.0.0.1:19441`, Xray)
  - 🔐 `WIREGUARD` (UDP `51820`, `10.89.8.0/24`, `noKernelTun: true`, MTU `1420`, чистый WireGuard без AWG-полей, Xray)
  - 🕶️ `AMNEZIAWG-3.1` (UDP `29177`, `10.88.32.0/24`, встроенный `amneziawgnet` + `amneziawg-go 3.1.20260828` + `awg 3.1.20260812` + `HeaderProtectionKey`, `kernelMode: false`, MTU `1420`)
  - 🌀 `HYSTERIA2` (UDP `24443`, Hysteria v2 QUIC/TLS ALPN `h3`, строгая проверка сертификата CA, Xray)
  - 🛡️ `OpenVPN (Error-Free)` (host-сервис `x-ui-openvpn@.service`, обфускация UDP AntiZapret `Error-Free`, ECDSA P-256 PKI, `.ovpn` в подписке)
- **🔒 Строгая изоляция WireGuard и AmneziaWG 3.1**: отдельные runtime-владельцы, UDP-порты, ключи, подсети, клиенты и наборы тестов.
- **🏷️ Автоверсия панели & проверка форка Xray**: версия панели задаётся при сборке через `-ldflags` от тега релиза; UI и CLI умеют проверять обновления и безопасно обновлять `Jolymmiles/Xray-core` с проверкой `.dgst` и автоматическим откатом.
- **Пять направлений Production Hardening (`H01–H05`)**:
  - **H01**: Zero-downtime CRUD пиров `AMNEZIAWG-3.1` (hot gRPC reconcile, `0` перезапусков Xray, `0` обрывов действующих подключений, сходимость `< 1 с`).
  - **H02**: Crash-safe атомарные JSON-журналы (`O_CREAT|O_EXCL|O_NOFOLLOW`, `fsync` + directory `fsync` + sidecar SHA256), fail-closed `RECOVERY_REQUIRED`, проверка `SQLite PRAGMA integrity_check`, `veth` TOCTOU/ABA guard (`CAP_NET_ADMIN`) и подтверждённое восстановление после жёсткого отключения питания.
  - **H03**: Независимая матрица PMTUD, инкапсуляции и PQ TLSv1.3 (`X25519MLKEM768`) по клиентским MTU `1420/1400/1380/1368/1320/1280` для WireGuard и AmneziaWG 3.1 при неизменном серверном инварианте MTU `1420`.
  - **H04**: 9-этапный безопасный обновлятор (`CHECK → VERIFY → BACKUP → DRY_RUN → STAGING → TEST → DEPLOY → VERIFY_POST → COMPLETE`) с проверкой Ed25519-подписи манифеста, SHA256-хэшей, ELF64 amd64 и автоматическим откатом.
  - **H05**: Подписанный Ed25519 `release-manifest.json` + `.sig` и верификатор паритета `scripts/verify_release_consistency.py` (`--local`, `--artifact-dir`, `--installed`).

## Закреплённый стек компонентов (`v1.1.0` / `3.11.0-work-sun`)

| Компонент | Версия | SHA256 |
|---|---|---|
| `panel/x-ui` | `3.11.0-work-sun` (`v1.1.0`) | `661a47a75bae7a661b53e574565718cb4f325dca721f74b87e45da9f64f7a4dc` |
| `panel/bin/xray-linux-amd64` | `26.11.9` | `e87bce586acdb9136aa5b1f1d9c8db9f1ea1d145b6d86368c7f6f662f9f6a66d` |
| `panel/bin/geoip.dat` | pinned | `a6271d3c96361d96156e6d3f7cf1550ef21b00d2f951deb772f464db91e89ac5` |
| `panel/bin/geosite.dat` | pinned | `e16ee9af893247f9c8b15c5259e5c0a6ae491b85ee351c22f1954e696ebb8997` |
| `awg/amneziawg-go` | `3.1.20260828` | `fdfee29667271d584be54459a100c53e91772ca55585d3f214d173d98ef13b59` |
| `awg/awg` | `3.1.20260812` | `a604430b4b85e1cfb2e5a9fbd3ca0219e5cd1a0a0173243c0a4201332b522d28` |
| `release/distribution/awg-linux-amd64.tar.gz` | pinned | `1273dc4a82b2eff7624db91b77a18f0f603365606e938d052a3a0dc17323d50b` |
| `nginx` (Debian 13 Security) | `1.26.3-3+deb13u11` | См. `release/preview_nginx_packages.py` |

## Быстрый старт (Debian 13 amd64)

```bash
# Полная установка одной командой: 6 Inbounds, H01-бинарник, SAN-TLS, заглушка,
# проверка Ed25519-консистентности и вывод готовых учётных данных панели
sudo ./install.sh \
  --domain example.com \
  --sub-domain sub.example.com \
  --acme-email admin@example.com \
  --web-placeholder xonix

# Безопасное обновление с предварительным dry-run (при необходимости)
sudo ./upgrade.sh --bundle-dir /path/to/verified-bundle --dry-run
sudo ./upgrade.sh --bundle-dir /path/to/verified-bundle
```

Подробности: [Установка](docs/INSTALLATION.md), [Установка из GitHub](docs/INSTALLATION.md#установка-из-github), [Обновление и откат](docs/UPGRADE_AND_ROLLBACK.md), [Аварийное восстановление](docs/RECOVERY.md).

## 🌐 Веб-сайты-заглушки

Система управления статическими веб-заглушками (`web/manager/`, CLI `3xui-work-sun web`) поддерживает пять полностью автономных однофайловых HTML5-сайтов без внешних сетевых зависимостей, с атомарным переключением через symlink `/var/www/3xui-work-sun/active` и без перезапуска `Xray` или разрыва VPN-сессий.

| ID | Название | Тип | Размер | SHA256 (`index.html`) | Статус Browser QA |
|---|---|---|---|---|---|
| `xonix` | XONIX — Neon Frontier *(по умолчанию)* | HTML5 Canvas игра | 25 222 B | `cd8cbef1d1d80ad2eacb441467cef9d93aec216b378775b39409b84bffffa325` | Desktop + Mobile PASS (8 сценариев) |
| `screenlab-v2` | ScreenLab Offline v2 | Диагностика дисплеев | 97 503 B | `49da6cbd2b679f461c95bea1a12292081ef0260bec66cad8802cb9ad1be58444` | Desktop + Mobile PASS (15 сценариев) |
| `ekranlab-offline` | ЭкранЛаб | Проверка монитора | 98 268 B | `5385371cd34f2ab1b6238c65d3455babe650feedf37faaa8647d46d7b7a0c2ef` | Desktop PASS (8 сценариев); узкий mobile `320×568`: `overflowX=28px` (исходный HTML не изменялся) |
| `lode-runner` | Lode Runner • Золотые шахты | HTML5 Canvas игра | 28 367 B | `909be78cd83041ce2450a53532c030a0ffffda8a4578dc07e533842ed7fa4b65` | Desktop + Mobile PASS (9 сценариев) |
| `lode-runner-mac1984` | Lode Runner — Macintosh 1984 | Ретро 1-bit Canvas игра | 26 413 B | `db4a79002b01c4b3caa1a11b4881bbca18dc303b80ea4c74916e95cc7f2a944d` | Desktop + Mobile PASS (10 сценариев) |

### Основные команды управления заглушками

```bash
3xui-work-sun web list
3xui-work-sun web status --json
3xui-work-sun web set screenlab-v2 --reload-nginx
3xui-work-sun web verify
3xui-work-sun web rollback --reload-nginx
3xui-work-sun web reset --reload-nginx
```

Nginx обслуживает только `location = /`, `location ^~ /assets/` и `location = /favicon.ico` (`204 No Content`), не затрагивая ACME-валидацию, `/xhttp/`, `/sub/`, `/json/`, `/clash/` и закрытый путь панели. На домене подписок `/` строго возвращает `404`. Подробности: [docs/web/README.md](docs/web/README.md), [docs/web/NGINX_INTEGRATION.md](docs/web/NGINX_INTEGRATION.md), [docs/web/BROWSER_QA_REPORT.md](docs/web/BROWSER_QA_REPORT.md).

## 🔧 Менеджер ядер Xray (`upstream` и `Jolymmiles/Xray-core`)

CLI `3xui-work-sun core` управляет переключением, проверкой обновлений и откатом бинарника Xray без нарушения работы панели:

- **`upstream`** (`XTLS/Xray-core`): официальное стабильное ядро (`v26.11.9+`).
- **`jolymmiles-h2flow`** (`Jolymmiles/Xray-core`): форк с поддержкой `xhttpSettings.h2Flow` (HTTP/2 flow-control governor), `muxKeepAliveSecs` / `muxKeepAliveBytes`, `h2mux` / `sing-mux` и опциональным `requireMlkem: false` для REALITY.

```bash
# Список профилей, статус и проверка доступных обновлений Xray-форка
3xui-work-sun core list
3xui-work-sun core status --json
3xui-work-sun core check-update --json
3xui-work-sun core verify --expect-h2flow

# Безопасное обновление активного форка или переключение на Jolymmiles/Xray-core
# (авто-определение amd64/arm64, проверка .dgst, pre-swap прогон xray run -test, бэкап и автооткат)
sudo 3xui-work-sun core update --json
sudo 3xui-work-sun core switch jolymmiles-h2flow

# Быстрый откат к предыдущему бинарнику (fail-closed, если config.json использует h2Flow)
sudo 3xui-work-sun core rollback
```

## Пресет `xhttp-reality-encryption-xtls-h2Flow` и Preflight-проверки

Команда `3xui-work-sun inbound create-h2flow` генерирует ключи (`xray x25519`, `xray vlessenc` ML-KEM-768, `UUID`, `shortId`), проверяет доступность REALITY `target` по TLS 1.3 (`ALPN h2`) с автоматическим fallback на резервную цель и экспортирует клиентские конфиги (`VLESS URI`, Jolymmiles `h2Flow` + `h2mux` JSON, fallback JSON для официального Xray, `sing-box` и `Mihomo`).

> [!IMPORTANT]
> **`clients[].flow` в пресете `xhttp-reality-encryption-xtls-h2Flow` обязательно остаётся пустым (`""`, `disableFlow: true`)**: поток `xtls-rprx-vision` работает только поверх `raw`/`tcp` и несовместим с транспортом `xhttp`. Защиту от DPI и мультиплексирование обеспечивают `xhttp` + `REALITY` + `VLESS Encryption` (`mlkem768x25519plus`) + `h2Flow` + серверный `h2mux` / `Mux.Cool`.
>
> При управлении таким инбаундом используйте CLI (`3xui-work-sun inbound`) или Panel API: стандартная веб-форма `3x-ui v3.11.0` использует строгую Zod-схему и при пересохранении через браузер удаляет нестандартные поля `h2Flow`, `muxKeepAliveSecs` и `muxKeepAliveBytes`.

```bash
# Проверка REALITY-режима (`auto` предпочитает локальный Self-Steal и откатывается на внешний SNI с резервом)
3xui-work-sun inbound probe-reality --reality-mode auto --json

# Создание инбаунда на свободном порту (режим --reality-mode auto|self-steal|external)
sudo 3xui-work-sun inbound create-h2flow \
  --port 10443 \
  --server-host vpn.example.com \
  --reality-mode auto \
  --apply-panel \
  --out-file /root/h2flow-client-bundle.json

# Защита от дрейфа параметров (если форму пересохранили в веб-панели 3x-ui; сохраняет и REALITY target/serverNames/xver)
sudo 3xui-work-sun inbound verify-h2flow --repair --json

# Preflight-валидация шаблонов по стандартам Xray v26.11.9+ и безопасное применение конфига
3xui-work-sun preflight check-config --config /opt/3xui-pro-fork/panel/bin/config.json --json

# Loopback Admin Web UI / API (127.0.0.1:18090, переключение ядер + экспорт h2Flow)
3xui-work-sun web admin --port 18090
```

## Установка с нуля и обновление с предыдущей версии

Подробное пошаговое руководство с примерами выводов вынесено в [docs/GUIDE_XRAY_CORE_AND_H2FLOW.md](docs/GUIDE_XRAY_CORE_AND_H2FLOW.md).

### Установка новой версии с нуля (`Clean Install`)
1. Подготовьте Debian 13 (`amd64`, `systemd`; для `core switch` поддерживаются `amd64`/`arm64`) с открытыми портами `80/tcp`, `443/tcp`, `8443/tcp`, `9443/tcp`, `10443/tcp`, `24443/udp`, `29177/udp`, `51820/udp`.
2. Выполните `sudo ./install.sh --domain vpn.example.com --sub-domain sub.example.com --acme-email admin@example.com --web-placeholder xonix` и проверьте `3xui-work-sun --help`.
3. Переключите ядро на кастомное `Jolymmiles/Xray-core`: `sudo 3xui-work-sun core switch jolymmiles-h2flow --json` (активирует `h2Flow`, `h2mux`/`sing-mux`, `Mux.Cool` KeepAlive, проверяет `.dgst` и валидирует `h2Flow`).
4. Проверьте REALITY-цель (`3xui-work-sun inbound probe-reality`) и создайте пресет `xhttp-reality-encryption-xtls-h2Flow` (`sudo 3xui-work-sun inbound create-h2flow --port 10443 --server-host vpn.example.com --apply-panel --out-file /root/h2flow-client-bundle.json`).
5. Проверьте здоровье (`preflight check-config`, `xray run -test`, `inbound verify-h2flow`, `systemctl is-active 3xui-pro-fork.service`) и экспортируйте клиентские профили (`VLESS URI`, Jolymmiles JSON, официальный Xray JSON, `sing-box`, `Mihomo`).

### Обновление с предыдущей версии (`In-Place Upgrade`)
1. Сделайте обязательный бэкап: онлайн-снапшот `/var/lib/3xui-pro-fork/x-ui.db` (`PRAGMA integrity_check`), бинарник `xray-linux-amd64`, `config.json`, unit `3xui-pro-fork.service`, `preview-panel.json`.
2. Обновите репозиторий (`git pull --ff-only origin main`) и скопируйте обновлённые модули `release/` и `web/manager/` + `bin/3xui-work-sun` в `/opt/3xui-work-sun/` без изменения БД и существующих пользователей.
3. Прогоните `3xui-work-sun preflight check-config --config /opt/3xui-pro-fork/panel/bin/config.json --auto-fix-freedom --json` (проверка незашифрованных outbound в `100.64.0.0/10` и `198.18.0.0/15`, секции `geodata` и `freedom` `blockDelay` → `delay`).
4. Переключите ядро (`sudo 3xui-work-sun core switch jolymmiles-h2flow --json`) и убедитесь через `xray api lsi`, что все существующие инбаунды активны.
5. Добавьте `xhttp-reality-encryption-xtls-h2Flow` на свободный порт и проверяйте отсутствие дрейфа командой `sudo 3xui-work-sun inbound verify-h2flow --repair --json` (для отката ядра используйте `sudo 3xui-work-sun core rollback`).

## 📚 Навигация по документации

- **Руководство (Clean Install, In-Place Upgrade, Jolymmiles h2Flow/h2mux)**: [docs/GUIDE_XRAY_CORE_AND_H2FLOW.md](docs/GUIDE_XRAY_CORE_AND_H2FLOW.md)
- **Аудит и живая верификация**: [AUDIT_REPORT.md](AUDIT_REPORT.md), [VERIFICATION_REPORT.md](VERIFICATION_REPORT.md)
- **Итоговый отчёт миграции и квалификации**: [docs/FINAL_PROJECT_MIGRATION_REPORT.md](docs/FINAL_PROJECT_MIGRATION_REPORT.md)
- **Архитектура и ADR**: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md), [docs/DECISIONS.md](docs/DECISIONS.md)
- **Эксплуатация и тестирование**: [docs/OPERATIONS.md](docs/OPERATIONS.md), [docs/TESTING.md](docs/TESTING.md)
- **Протоколы**: [docs/protocols/README.md](docs/protocols/README.md) (`vless`, `wireguard`, `amneziawg31`, `hysteria2`)
- **Production Hardening (`H01–H05`)**: [H01](docs/hardening01/H01_AWG_ZERO_DOWNTIME.md), [H02](docs/hardening01/H02_CRASH_RECOVERY.md), [H03](docs/hardening01/H03_MTU_PQTLS_MATRIX.md), [H04](docs/hardening01/H04_SAFE_UPDATER.md), [H05](docs/hardening01/H05_RELEASE_CONSISTENCY.md)
- **Веб-заглушки**: [docs/web/WEB_PLACEHOLDERS_SYSTEM.md](docs/web/WEB_PLACEHOLDERS_SYSTEM.md), [docs/web/BROWSER_QA_REPORT.md](docs/web/BROWSER_QA_REPORT.md)
- **Безопасность и правила вклада**: [SECURITY.md](SECURITY.md), [CONTRIBUTING.md](CONTRIBUTING.md), [CHANGELOG.md](CHANGELOG.md), [README.en.md](README.en.md)
