# 🚀 3XUI-WORK-SUN

[![Release](https://img.shields.io/github/v/release/greatxof/3xui-work-sun?color=blue)](https://github.com/greatxof/3xui-work-sun/releases/latest)
[![Core CI](https://github.com/greatxof/3xui-work-sun/actions/workflows/core-ci.yml/badge.svg)](https://github.com/greatxof/3xui-work-sun/actions/workflows/core-ci.yml)
[![Release Verify](https://github.com/greatxof/3xui-work-sun/actions/workflows/release-verify.yml/badge.svg)](https://github.com/greatxof/3xui-work-sun/actions/workflows/release-verify.yml)
[![Quality Gate Status](https://sonarcloud.io/api/project_badges/measure?project=greatxof_3xui-work-sun&metric=alert_status)](https://sonarcloud.io/summary/new_code?id=greatxof_3xui-work-sun)
![Go Pure-Go SQLite](https://img.shields.io/badge/Go%201.27.5-CGO__ENABLED%3D0%20Pure--Go%20SQLite-00ADD8)
![Arch](https://img.shields.io/badge/arch-linux%2Famd64%20%7C%20linux%2Farm64-brightgreen)
[![License](https://img.shields.io/github/license/greatxof/3xui-work-sun)](LICENSE)

> 🇬🇧 **English documentation:** [README.en.md](README.en.md) · 🔁 **Reverse Tunnel Guide (`ADR-030`):** [docs/REVERSE_TUNNEL.md](docs/REVERSE_TUNNEL.md) ([EN](docs/REVERSE_TUNNEL.en.md)) · 🤖 **MCP Server Guide (`/panel/api/mcp`):** [docs/MCP.md](docs/MCP.md) ([EN](docs/MCP.en.md))

Автономный, защищённый (`production-hardened`) серверный VPN/Proxy-стек **v1.16.0** (контракт панели **`3.12.0-work-sun`**) для **Debian 13 (`trixie`)**, **Ubuntu 24.04 LTS (`noble`)** и **Ubuntu 26.04 LTS (`resolute`)** (`systemd`, **`linux/amd64` и `linux/arm64`**).

Стек разворачивается одной командой (`quick-install.sh`) и объединяет:
- кастомизированную панель `3x-ui` на **Go `1.27.5`** (`CGO_ENABLED=0`, Pure-Go SQLite `modernc.org/sqlite` — полностью статические `ELF64`-бинарники без зависимости от `glibc`);
- запиненное ядро **`xray-core v26.11.9`** (`upstream` и профиль `Jolymmiles/Xray-core` с поддержкой `h2Flow` / `h2mux`);
- строгий двухдоменный **`Nginx`** (адаптивный HTTP/2 для `1.24–1.28`) + SAN TLS Let's Encrypt + L4-мультиплексор `stream ssl_preread` на `:443` + живой `Self-Steal` decoy, **5 автономных HTML5 веб-заглушек** и **Stealth Panel Gate («Панель, которой нет», `ADR-029`)** — доступ к панели открывается только по секретной knock-ссылке `/auth/login?<K>=<V>` → `HttpOnly; Secure; SameSite=Lax` cookie (без cookie снаружи строго `404`);
- единый персистентный контур фаервола `3xui-work-sun-firewall.service` (`nftables + ufw`);
- **9 базовых стартовых протоколов «из коробки»** (12 IPv4-инбаундов с 4-профильной ТСПУ-матрицей `TrustTunnel v1.3.1` + **5 выделенных IPv6-инбаундов** при `--ipv6 enable`);
- нативный **Multi-Exit Каскад** (`1 Entry → до 8 Exits`, `/panel/cascade`), подсистему **обратного туннеля — Reverse Tunnel (`ADR-030`)** (`Reverse Exit` через узлы за NAT/CGNAT + `Reverse Publish` HTTPS/WebSocket/L4 + автономную роль `--role reverse-bridge`) и лёгкий транзитный ретранслятор (`--role ru-relay`);
- криптографическую верификацию поставок **`Ed25519 + SHA-256`** (контракт `H05`) и встроенный opt-in **MCP-сервер** `/panel/api/mcp` со строгой изоляцией на loopback (`127.0.0.1`).

Репозиторий: `https://github.com/greatxof/3xui-work-sun` (независимый публичный репозиторий без спонсорских вставок и телеметрии апстрима; `GH_TOKEN` и SSH-ключи для установки не требуются).

---

## ⚡ Операционные сценарии — шпаргалка команд (`v1.16.0`)

*(Во всех примерах используются зарезервированные RFC-заглушки `example.com`, `sub.example.com`, `198.51.100.10`, `2001:db8::10`).*

### 1. Чистая установка (`clean install`)

```bash
# 1) Чистая установка (IPv4-only, 12 стартовых инбаундов с 4-профильным TrustTunnel suite; домены передаются явно):
curl -fsSL https://raw.githubusercontent.com/greatxof/3xui-work-sun/main/quick-install.sh | sudo bash -s -- \
  --domain example.com --sub-domain sub.example.com --acme-email admin@example.com

# 2) Чистая установка с полным Dual-Stack IPv6 (12 IPv4 + 5 выделенных IPv6-инбаундов + NAT66 = 17):
curl -fsSL https://raw.githubusercontent.com/greatxof/3xui-work-sun/main/quick-install.sh | sudo bash -s -- \
  --domain example.com --sub-domain sub.example.com --acme-email admin@example.com --ipv6 enable --web-placeholder xonix

# 3) Предварительный безопасный dry-run без root и без изменения системы:
curl -fsSLO https://raw.githubusercontent.com/greatxof/3xui-work-sun/main/quick-install.sh
bash quick-install.sh --domain example.com --sub-domain sub.example.com --dry-run
```

### 2. Обновление до `v1.16.0` (`--upgrade`)

> [!IMPORTANT]
> Для каскадных инсталляций (**Entry → Exit**) всегда обновляйте **сначала выходные узлы (Exit)**, а затем **входной узел (Entry)**. Обновление выполняется в устойчивом к обрыву SSH фоновом воркере с предварительным онлайн-бэкапом SQLite (`VACUUM INTO`), проверкой `Ed25519 + SHA-256` и авто-миграцией (при `0` обратных туннелей стек остаётся в нулевом режиме без открытия порта `19447`). На уже работающих узлах (`<= v1.14.0`) Stealth Panel Gate при `--upgrade` не включается автоматически — включить его можно одной командой `sudo 3xui-work-sun security panel-gate enable`.

```bash
# Идемпотентное обновление до актуального подписанного релиза v1.16.0 (с фиксацией тега fail-closed):
curl -fsSL https://raw.githubusercontent.com/greatxof/3xui-work-sun/main/quick-install.sh | sudo bash -s -- \
  --upgrade --version v1.16.0

# Управление Stealth Panel Gate («Панель, которой нет», ADR-029):
sudo 3xui-work-sun security panel-gate status
sudo 3xui-work-sun security panel-gate show
sudo 3xui-work-sun security panel-gate enable --ttl-days 30
sudo 3xui-work-sun security panel-gate rotate
sudo 3xui-work-sun security panel-gate disable

# Обновление до последнего релиза с включением/проверкой выделенных IPv6-инбаундов:
curl -fsSL https://raw.githubusercontent.com/greatxof/3xui-work-sun/main/quick-install.sh | sudo bash -s -- \
  --upgrade --ipv6 enable

# Проверка статуса фонового воркера обновления или повторное подключение к его выводу:
sudo bash quick-install.sh --status
sudo bash quick-install.sh --attach
```

### 3. Безопасный откат (`rollback`) и контролируемый даунгрейд (`--allow-downgrade`)

```bash
# Просмотр доступных снапшотов (/root/backups/3xui-work-sun/<UTC_STAMP>-<VERSION>/) и откат в один клик:
sudo 3xui-work-sun rollback --list
sudo 3xui-work-sun rollback --dry-run
sudo 3xui-work-sun rollback --yes
# (или удалённо через установщик: curl -fsSL https://raw.githubusercontent.com/greatxof/3xui-work-sun/main/quick-install.sh | sudo bash -s -- --rollback --yes)

# Контролируемый даунгрейд на предыдущий подписанный тег (без --allow-downgrade даунгрейд fail-closed заблокирован):
curl -fsSL https://raw.githubusercontent.com/greatxof/3xui-work-sun/main/quick-install.sh | sudo bash -s -- \
  --upgrade --version v1.13.3 --allow-downgrade
```

### 4. Проверка криптографической целостности (`H05`) и конфигурации на сервере

```bash
# Полная верификация установленного релиза (подпись Ed25519, SHA-256 бинарников/скриптов/заглушек, схема SQLite из 25 таблиц и активность systemd):
sudo python3 /opt/3xui-work-sun/scripts/verify_release_consistency.py --installed --require-signature

# Валидация сгенерированного конфига Xray v26.11.9 и возможностей активного ядра:
sudo 3xui-work-sun preflight check-config --config /opt/3xui-work-sun/panel/bin/config.json --json

# Сводная карточка сервера (URL панели, домены, пути подписок и все активные инбаунды):
sudo 3xui-work-sun info
```

### 5. Корректное удаление стека (`--uninstall`)

```bash
# Сначала проверьте план удаления без изменений на диске (--dry-run):
sudo 3xui-work-sun uninstall --full --dry-run --json

# Штатное полное удаление сервисов, бинарников, таблиц nftables/ufw, конфигов и БД (сертификаты ACME сохраняются!):
sudo 3xui-work-sun uninstall --full --yes
# (или через quick-install.sh: curl -fsSL https://raw.githubusercontent.com/greatxof/3xui-work-sun/main/quick-install.sh | sudo bash -s -- --uninstall --yes)
```

> [!WARNING]
> **Осторожно с флагом `--purge-acme`:** по умолчанию деинсталлятор намеренно **сохраняет** каталог сертификатов Let's Encrypt `/var/lib/3xui-preview-acme`, чтобы при повторной чистой установке на тех же доменах не расходовать недельные лимиты (rate limits) Let's Encrypt. Передавайте `--purge-acme` (и `--purge-backups`) **только** при окончательном выводе VPS из эксплуатации, когда переустановка на этих доменах не планируется.

---

## 📦 Актуальный стек и поддерживаемые платформы (`v1.16.0`)

| Компонент / Слой | Версия / Контракт | Технические характеристики |
|---|---|---|
| **Целевые ОС и архитектуры** | Debian 13 (`trixie`), Ubuntu 24.04 LTS (`noble`), Ubuntu 26.04 LTS (`resolute`) | `systemd`, полная нативная поддержка **`linux/amd64`** (`x86_64`) и **`linux/arm64`** (`aarch64`) |
| **`panel/x-ui`** | `v1.14.0` (`3.12.0-work-sun`, совместим с `3.11.0-work-sun`) | **Go `1.27.5`**, `CGO_ENABLED=0`, Pure-Go драйвер `modernc.org/sqlite` (WAL, 24 прикладные таблицы + `sqlite_sequence`), статические `ELF64`-бинарники без `glibc`, React 19 + Ant Design 6 + Vite 8, opt-in MCP `/panel/api/mcp` (`go-sdk v1.8.0`) |
| **`xray-core`** | Запинен строго на **`v26.11.9`** (`upstream` / `Jolymmiles/Xray-core`) | Профиль по умолчанию `jolymmiles-h2flow` (`h2Flow` / `h2mux` + `VLESS Encryption`), переключение и откат через `3xui-work-sun core` |
| **`amneziawg-go` + `awg`** | `3.1.20260828` + `3.1.20260812` | Embedded `AMNEZIAWG-3.1` с `HeaderProtectionKey` внутри `MainPID` панели, zero-downtime hot gRPC reconcile (`< 1 с`, `H01`) |
| **`openvpn-errorfree`** | `2.6-errorfree` (`linux/amd64` и `linux/arm64`) | Патч AntiZapret `Error-Free` UDP, кросс-дистрибутивный ABI (`OPENSSL_3.0.0` / `GLIBC_2.38`), `x-ui-openvpn@<id>.service`, ECDSA P-256 PKI + `tls-crypt`, IPv4 + IPv6 UDP6/TCP6 + NAT66 |
| **`trusttunnel-endpoint`** | `1.3.1` (`linux/amd64` и `linux/arm64`) | Верифицирован по GPG AdGuard + SHA-256, `x-ui-trusttunnel@<id>.service`, 4-профильная ТСПУ-матрица + `TRUSTTUNNEL-IPV6` + каскадный мост TT-B `socks5` |
| **`nginx`** | `1.24.0`..`1.28.x` (штатные подписанные пакеты APT Debian/Ubuntu) | Двухдоменная SAN TLS изоляция, адаптивный HTTP/2, L4 `stream ssl_preread` мультиплексор `:443`, `Self-Steal` decoy (`:19444`), **Stealth Panel Gate** (`404` без cookie, `0600`-сниппеты) и WAN `404` guard для `/panel/api/mcp` |

---

## 🧩 Протоколы, подписки и сетевая архитектура

### 1. Девять стартовых протоколов и матрица инбаундов (`IPv4` + `IPv6`)

При установке названия инбаундов автоматически формируются с эмодзи-флагом страны VPS (`release/vps_geo_remark.py`, fallback `🌐`):

| № | Протокол / Название | Порт / Bind | Транспорт, обфускация и особенности `v1.14.0` | Владелец runtime | Клиентский профиль |
|---|---|---|---|---|---|
| 1 | `<FLAG> 🚀 VLESS XHTTP REALITY` (`P0`) | TCP `8443` *(loopback за `:443`)* | XHTTP H2 + REALITY (`Self-Steal` `:19444`), anti-16KB hardening | Xray child | VLESS URI / JSON / Clash / Mihomo |
| 2 | `<FLAG> 🚀 VLESS XHTTP TLS` (`P1`) | TCP `443` → `127.0.0.1:19441` | XHTTP H2 (`stream-up`) за Nginx SAN TLS 1.3 | Nginx + Xray child | VLESS URI / JSON / Clash / Mihomo |
| 3 | `<FLAG> ⚡ VLESS REALITY Vision` (`P3`) | TCP `9443` *(loopback за `:443`)* | Raw TCP + `xtls-rprx-vision` REALITY, безобрывное live-добавление клиентов с `testseed` | Xray child | VLESS URI / JSON / Clash / Mihomo |
| 4 | `<FLAG> 🔐 WireGuard` | UDP `51820` | Pure RFC 7748 (`10.89.8.0/24`, `noKernelTun: true`, MTU `1420`), **безобрывное per-peer обновление** по `publicKey` без рестарта Xray | Xray child | `.conf` / `wireguard://` / JSON (`finalmask`) / `MikroTik .rsc` |
| 5 | `<FLAG> 🕶️ AmneziaWG 3.1` | UDP `29177` | `amneziawg-go 3.1.20260828` + `HeaderProtectionKey` (`10.88.32.0/24`, MTU `1420`), `< 1 с` hot reconcile (`H01`) | Embedded в `x-ui` MainPID | `.conf` / `vpn://` (`Jc/Jmin/Jmax/S1..S4/H1..H4`) |
| 6 | `<FLAG> 🌀 Hysteria2` | UDP `443` → `24443` | Hysteria v2 QUIC / TLS ALPN `h3` (атомарный `nftables` DNAT `UDP 443 -> 24443`) | Xray child | `hysteria2://` / Clash / Mihomo |
| 7 | `<FLAG> 🚀 VLESS XHTTP h2Flow` | TCP `10443` *(loopback за `:443`)* | XHTTP + REALITY Self-Steal + `VLESS Encryption` + `h2Flow`/`h2mux` (`flow=""`) | Xray child | VLESS URI / Jolymmiles JSON / sing-box / Mihomo |
| 8 | `<FLAG> 🛡️ OpenVPN (Error-Free)` | UDP `41194` | Патченный `openvpn-errorfree` (`Error-Free` UDP), ECDSA P-256 PKI, `tls-crypt` | `x-ui-openvpn@<id>.service` | `.ovpn` (`/root/starter-openvpn.ovpn`) |
| 9a | `<FLAG> 🚇 TT-H2-STEALTH` *(suite #1)* | TCP `28443` | TrustTunnel HTTP/2 (`http2_only`), `chrome`, ACME/auto TLS, `antiDpi`, `0x0F` `client_random_auth_key` | `x-ui-trusttunnel@<id>.service` | `tt://?` / `.toml` (`SubSortIndex: 13`) |
| 9b | `<FLAG> 🚇 TT-QUIC-MOBILE` *(suite #2)* | TCP+UDP `28445` | TrustTunnel HTTP/3 QUIC, `okhttp`, PMTU `1250`, active migration, `0x0F` auth key | `x-ui-trusttunnel@<id>.service` | `tt://?` / `.toml` (`SubSortIndex: 14`) |
| 9c | `<FLAG> 🚇 TT-DECOY-SNI` *(suite #3)* | TCP `28446` | TrustTunnel HTTP/2 (`http2_only`), `firefox`, self-signed `CA:TRUE` + `customSni`, `0x0B` bitmask | `x-ui-trusttunnel@<id>.service` | `tt://?` / `.toml` (`SubSortIndex: 15`) |
| 9d | `<FLAG> 🚇 TT-MUX443-H2` *(suite #4)* | TCP `443` → `127.0.0.1:19445` | TrustTunnel HTTP/2 за `Nginx stream ssl_preread` (без терминации TLS), `safari`, self-signed `CA:TRUE`, `0x0F` | Nginx stream + `x-ui-trusttunnel@<id>.service` | `tt://?` / `.toml` (`externalPort: 443`, `SubSortIndex: 16`) |

#### Выделенные IPv6-инбаунды в режиме Dual-Stack (`--ipv6 enable`)

При наличии глобального IPv6 на сервере (`--ipv6 enable` или `3xui-work-sun inbound create-ipv6`) создаются **5 отдельных IPv6-инбаундов** с явной привязкой `listen` к глобальному IPv6-адресу хоста (`2001:db8::10`), уникальными клиентами `*-v6` и отдельными `subId` (не затрагивая IPv4-only установки):

| № | Протокол / транспорт | Тег / `SubSortIndex` | Порт / `listen` | Стартовый клиент (`email`) | Ссылка / профиль |
|---|---|---|---|---|---|
| 10 | `<FLAG> ⚡ VLESS REALITY Vision [IPv6]` | `VLESS-REALITY-VISION-IPV6` (`9`) | TCP `20443` / `2001:db8::10` | `starter-vless-reality-vision-v6` | `vless://<uuid>@[2001:db8::10]:20443?...` |
| 11 | `<FLAG> 🚀 VLESS XHTTP REALITY [IPv6]` | `VLESS-REALITY-XHTTP-H2-IPV6` (`10`) | TCP `20444` / `2001:db8::10` | `starter-vless-reality-xhttp-v6` | `vless://<uuid>@[2001:db8::10]:20444?...` |
| 12 | `<FLAG> 🛡️ OpenVPN [IPv6 UDP]` (`fd00:10:8:11::/64`) | `OPENVPN-UDP-IPV6` (`11`) | UDP `21194` / `2001:db8::10` | `starter-openvpn-udp-v6` | `.ovpn` (`proto udp6`, `remote 2001:db8::10 21194`) |
| 13 | `<FLAG> 🛡️ OpenVPN [IPv6 TCP]` (`fd00:10:8:12::/64`) | `OPENVPN-TCP-IPV6` (`12`) | TCP `21195` / `2001:db8::10` | `starter-openvpn-tcp-v6` | `.ovpn` (`proto tcp6-client`, `remote 2001:db8::10 21195`) |
| 14 | `<FLAG> 🚇 TrustTunnel [IPv6]` (`antiDpi`, `0x0F`) | `TRUSTTUNNEL-IPV6` (`17`) | TCP+UDP `28444` / `2001:db8::10` | `starter-trusttunnel-v6` | `tt://?` / `.toml` (`[2001:db8::10]:28444`) |

> [!TIP]
> Для пакетного офлайн-импорта `.toml`-профилей TrustTunnel в официальные клиенты Android и Windows (`TLV v2` `tt://?`, теги `0x00`..`0x10`) используйте встроенные утилиты в [`tools/trusttunnel-import/`](tools/trusttunnel-import/README.md) (`import-tt.html`, `import_toml_to_tt.py`, `import-tt.ps1`).

### 2. Нативный Multi-Exit Каскад (`cascade_relay`) и лёгкий RU-релей (`ru_relay`)

- **Нативный Multi-Exit Каскад (`release/cascade_relay.py`, UI `/panel/cascade`, `1 Entry → до 8 Exits`):**
  - Входной сервер (**Entry**) подключает до 8 независимых выходных серверов (**Exits**, `cascade-state-v3`, `slot 0..7`) **без отключения локальных инбаундов** (`OpenVPN`, `TrustTunnel`, `VLESS`, `Hysteria2`, `AWG`, `WG`).
  - **Парные транки `:443` без коллизии SNI (Вариант 1A):** `xhttp-primary` (`vless-tls-xhttp` за Nginx HTTP/2 TLS 1.3 → `127.0.0.1:19441`) и `vision-fallback` (`vless-reality-vision` через Nginx stream → `127.0.0.1:9443`) одновременно активны под управлением `burstObservatory` (`leastPing`, fail-closed).
  - **Выделенные инбаунды на каждый слот (`SubSortIndex 18 + slot*5 .. 22 + slot*5`):** `CASCADE-<SLUG>-VLESS-XHTTP-TLS` (`/cx-<slug>-<rand>/`), `CASCADE-<SLUG>-VLESS-REALITY-VISION` (`20445+slot`), нативный `CASCADE-<SLUG>-TRUSTTUNNEL` (`29443+slot`, схема **TT-B** `[forward_protocol.socks5]` → loopback Xray `127.0.0.1:(62900+id)` с `auth: "password"` и `udp: true`), опционально `HYSTERIA2` (`24444+slot`) и `AMNEZIAWG-3.1` (`29178+slot`).
  - Поддерживаются одновременная роль `Entry + Exit` (`export-bundle --allow-on-entry` со строгим исключением транзитных петель `A → B → C`), редактирование выходов без перевыгрузки бандла (`cascade update-exit`), пресеты маршрутизации (`ru-direct` / `full`) и транзакционный откат `CascadeTransaction`.
- **Лёгкий транзитный ретранслятор (`--role ru-relay`, `release/ru_relay.py`):**
  - Прозрачный L4-ретранслятор `Nginx stream` TCP/UDP `:443` (и опционально `--relay-trusttunnel` для портов `28443/28445/28446`) перед зарубежным `--upstream 198.51.100.10:443` без установки локальной панели, SQLite и ACME-сертификатов.
- **Обратный туннель — Reverse Tunnel (`release/reverse_tunnel.py`, `--role reverse-bridge`, `ADR-030`, [docs/REVERSE_TUNNEL.md](docs/REVERSE_TUNNEL.md)):**
  - Нативный `xray-core v26.11.9` VLESS Simple Reverse Proxy (до `8` слотов `slot 0..7`) поверх парного `:443` транспорта (`VLESS-XHTTP-TLS` `/assets/rx-<slug>-<12hex>/` → `127.0.0.1:(19500+slot)` + `VLESS-REALITY-VISION` на `<sub_domain>:443` через изолированный mux `127.0.0.1:19447` с нулевым режимом при `0` туннелях): выход в интернет через узлы за NAT/CGNAT (`Reverse Exit`: режимы `--routing-mode {rules,inbounds,both}`, пресеты `--preset {ru-local,ai,streaming,antibot,google,youtube-antibot,all}` и выделенный клиентский инбаунд `REVERSE-<SLUG>-VLESS-XHTTP-TLS` с `SubSortIndex = 58 + slot*5`), публикация локальных сервисов наружу (`Reverse Publish`: `https://<main_domain>/pub-<slug>/` с WebSocket или L4 `30000..32767` `tcp`/`udp`/`tcp,udp` на литеральный `--target <IP:port>`), двусторонняя Zero-Trust защита (`portal-ingress-block` + `freedom.finalRules`) и однокомандное развёртывание моста через `quick-install.sh --role reverse-bridge --bundle <file|->`.

### 3. Выборочный WARP (`warp_presets`), JSON-подписки (`udphop`, `xdns`, балансировщик) и двухдоменный Nginx

- **Выборочный opt-in `warp-masque` (`release/warp_presets.py`):** пресеты точечной маршрутизации (`ai`, `streaming`, `antibot`, `google`, `youtube-antibot`, `all`) никогда не включаются скрытно при установке или `--upgrade` и управляются явно через `3xui-work-sun routing warp-preset`.
- **JSON-подписки и `finalmask` (`v1.14.0`):**
  - **Актуальная схема `udphop` для Xray `v26.11.9`:** `release/finalmask_presets.py` (`tlshello-6-98`, `tlshello-0-len`) формирует `{"mode": "intervalRemote", "remotePorts": "20000-20100", "interval": "30-60"}`, пробрасывает `finalmask` в JSON-аутбаунды (включая `WireGuard`), сохраняет `h2Params`, а устаревшие конфиги `udp[].settings.port` прозрачно мигрируются через `migrate_legacy_udphop_finalmask()` и Go `maskcompat.UpgradeLegacyUDPHop`.
  - **Клиентские балансировщики (`sub_balancers`), DNS (`xdns` / `subJsonDns`) и `roscomvpn-routing`:** поддержка клиентских балансировщиков с `burstObservatory` в JSON-подписках, единых DNS/baked-routing правил, жёсткий лимит `8 MiB` на рендеринг одного ответа подписки и 6-часовой атомарный автосинк 36 файлов `roscomvpn-routing` для `Happ`, `Incy` и `Mihomo`.
- **Двухдоменный `Nginx` + `Self-Steal` + 5 веб-заглушек:**
  - Основной домен (`example.com`) обслуживает панель по закрытому пути `/<panel_path>/`, XHTTP-транспорты и живой `Self-Steal` decoy (`127.0.0.1:19444`, `Alt-Svc: h3=":443"; ma=86400`) с атомарным переключением 5 однофайловых HTML5-приложений без внешних CDN (`xonix`, `screenlab-v2`, `ekranlab-offline`, `lode-runner`, `lode-runner-mac1984`).
  - Домен подписок (`sub.example.com`) изолированно проксирует только рандомизированные маршруты `/sub-<12hex>/`, `/json-<12hex>/`, `/clash/`, `/mihomo/`, `/ovpn/` и `/trusttunnel/` (`Referrer-Policy: no-referrer`, `Cache-Control: no-store`, `421 Misdirected Request` при подмене `Host`/SNI, `404` на корне).

---

## 🛡️ Безопасность и целостность поставок (`H01–H05` & `ADR-028`)

1. **Криптографический контракт релизов (`H05`, `Ed25519 + SHA-256`):**
   - Каждый релиз сопровождается каноническим манифестом [`release-manifest.json`](release-manifest.json) и отсоединённой подписью [`release-manifest.json.sig`](release-manifest.json.sig), проверяемой по открытому ключу [`configs/release/release-signing-pub.pem`](configs/release/release-signing-pub.pem).
   - Установщик `quick-install.sh` (пиннинг `refs/tags/<tag>.tar.gz`) и 9-стадийный `SafeUpdater` (`H04`) работают строго **fail-closed**: до любой записи на диск сверяются подпись `Ed25519`, хеши `SHA-256` всех 103 файлов/ассетов и заголовки `ELF64`.
2. **Hardening панели `3.12.0-work-sun` (`v1.14.0`):**
   - **Сессии и аутентификация:** однократная ротация секрета cookie (`SessionSecretRotation`), принудительный `s.Clear()` при входе, атомарный инкремент `LOGIN_EPOCH` + сброс 2FA в одной транзакции SQLite, нормализация TOTP 2FA и IP-wide + `inFlight` rate-limiter на `/login` (лимиты `16 KiB` на тело и `256 B` на логин).
   - **Сетевые и DoS-барьеры:** строгая сверка `Origin` для WebSocket с учётом `X-Forwarded-Proto: https` и порта `:443` за двухдоменным Nginx, `NewLimitListener(2048, 256)` (без ограничения loopback `127.0.0.1`), пулинг `GzipStatic`, лимиты загрузки геодаты (`128 MiB`, `60s` idle timeout, `65536` категорий, права `0600`) и потолок `8 MiB` на ответ подписки.
   - **Защита от SSRF и симлинк-атак:** фильтрация адресов через `internal/util/netsafe` (включая нормализацию legacy IPv4, проверку редиректов во внешних/исходящих подписках, глубину JSON `16` и запрет HTTPS → HTTP downgrade), а также `ProtectSystem=full`, `UMask=0077` и `release/path_safety.py` (`O_CREAT|O_EXCL|O_NOFOLLOW`).
3. **Изолированный opt-in MCP-сервер (`/panel/api/mcp`):** трёхуровневая защита (`mcpEnable="false"` по умолчанию → жёсткий `404` в Nginx WAN → доступ только с `127.0.0.1` по Bearer API-токену с блокировкой мутации бинарников по контракту `H05`).

---

## 🤖 Встроенный MCP-сервер (`/panel/api/mcp`)

Начиная с `v1.14.0`, панель `x-ui` включает нативный stateless **Streamable HTTP MCP-сервер** (`Model Context Protocol`, `go-sdk v1.8.0`, 44 инструмента в 4 наборах `inbounds`, `clients`, `server`, `panel`) для диагностики и управления узлом из ИИ-клиентов (**Cursor**, **Claude Code / Desktop**, **Codex CLI**, **Gemini CLI**).

**Трёхуровневая модель изоляции MCP в `3xui-work-sun`:**
1. **Opt-in (`404` по умолчанию):** пока оператор явно не включит переключатель **«Сервер MCP»** (`Настройки панели → Безопасность → API-токен`), эндпоинт `/panel/api/mcp` скрыт (`HTTP 404`).
2. **Жёсткий блок из интернета в Nginx (`WAN 404`):** правила `location = /<panel_path>/panel/api/mcp { return 404; }` и `location ^~ /<panel_path>/panel/api/mcp/ { return 404; }` блокируют любые запросы через внешний порт `:443` даже при включённом `mcpEnable`.
3. **Loopback-only + Bearer Token + барьер `H05`:** подключение выполняется строго через локальный SSH-туннель к `127.0.0.1:<web_port>` с `Authorization: Bearer <API_TOKEN>`, логи в `get_logs` изолируются от prompt injection тегами `<untrusted-log-data>`, а установка/подмена бинарников `x-ui` и `xray` через MCP программно заблокирована контрактом `H05`.

```bash
# Проброс локального SSH-туннеля к loopback-порту панели (<web_port> из `sudo 3xui-work-sun info`):
ssh -N -L 127.0.0.1:2053:127.0.0.1:<web_port> root@198.51.100.10
# Локальный адрес для MCP-клиента: http://127.0.0.1:2053/<panel_path>/panel/api/mcp
```

👉 **Полная пошаговая инструкция, конфиги для Cursor / Claude / Codex / Gemini CLI, матрица скоупов, справочник всех 44 инструментов и проверки `curl`:** **[docs/MCP.md](docs/MCP.md)** (English: **[docs/MCP.en.md](docs/MCP.en.md)**).

---

## 🛠️ Полный справочник CLI (`3xui-work-sun` и `quick-install.sh`)

### Основные флаги `quick-install.sh`

| Флаг | По умолчанию | Назначение |
|---|---|---|
| `--domain` / `--sub-domain` | — | Основной домен (decoy/P1/панель) и домен подписок (обязательны для clean install) |
| `--acme-email` / `--web-placeholder` | `—` / `xonix` | Email для SAN-сертификата Let's Encrypt и стартовая HTML5-заглушка |
| `--version <tag\|latest>` / `--allow-downgrade` | `latest` / выкл | Строгий fail-closed пиннинг подписанного тега (`refs/tags/<tag>.tar.gz`, Ed25519 + SHA-256 всех `releaseFiles`); даунгрейд разрешается только с `--allow-downgrade` |
| `--upgrade` | выкл | Идемпотентное обновление без дублирования инбаундов и без сброса ключей/PKI/UUID (`--foreground`, `--status`, `--attach`) |
| `--ipv6 <auto\|enable\|disable>` / `--public-bind-ipv6` | `auto` | Режим Dual-Stack IPv4+IPv6 (автоопределение AAAA+локального IPv6 или строгий fail-closed с 5 IPv6-инбаундами) |
| `--core <profile>` | `jolymmiles-h2flow` *(clean)* | Профиль ядра Xray (`jolymmiles-h2flow` или `upstream`; на `--upgrade` сохраняется текущий) |
| `--with-h2flow-inbound` / `--no-h2flow-inbound` | вкл *(clean)* | Управление созданием стартового `VLESS XHTTP h2Flow` инбаунда (`--h2flow-port 10443`, `--reality-mode auto\|self-steal\|external`) |
| `--no-openvpn` / `--ensure-openvpn` | выкл | Пропустить `OpenVPN (Error-Free)` (`--openvpn-port 41194`) / идемпотентно досоздать при `--upgrade` |
| `--trusttunnel-profile <suite\|single>` | `suite` | Пакет из 4 ТСПУ-профилей TrustTunnel (`suite`) или одиночный инбаунд `:28443` (`single`); `--no-trusttunnel` / `--ensure-trusttunnel` |
| `--cascade-bundle <path>` | — | Настройка Entry-узла из `0600` бандла Exit-узла с выделенными инбаундами `CASCADE-*` (`--cascade-ip-family`, `--cascade-tt-preset`) |
| `--role <server\|ru-relay\|reverse-bridge>` | `server` | Полный сервер, лёгкий TCP/UDP `:443` ретранслятор (`--upstream`, `--relay-trusttunnel`) или автономный узел обратного моста за NAT/CGNAT (`--bundle <path>`) |
| `--udp-443-hysteria2` / `--no-udp-443-hysteria2` | вкл | Атомарный IPv4+IPv6 `nftables` редирект `UDP 443 -> 24443` для Hysteria2 |
| `--finalmask-preset` / `--udphop-range` | `none` | Клиентские пресеты `subJsonFinalMask` (`tlshello-6-98`, `tlshello-0-len`) и `intervalRemote` UDP hopping |
| `--rollback [id]` / `--list-backups` | выкл | Безопасный откат бинарника `panel/x-ui` и SQLite БД / список бэкапов (`--yes` без запроса) |
| `--uninstall` / `--yes` (`-y`) | выкл | Полное удаление стека через `uninstall.sh` (**ACME `/var/lib/3xui-preview-acme` сохраняется по умолчанию**; `--purge-acme` и `--purge-backups` передаются только явно) |
| `--dry-run` / `--help` (`-h`) | выкл | Показать JSON-план действий / справку без изменения хоста |

### Команды серверного CLI `3xui-work-sun`

```bash
# Сводная карточка доступа, доменов и активных протоколов
sudo 3xui-work-sun info

# Ядро Xray v26.11.9 (upstream / Jolymmiles h2Flow)
3xui-work-sun core list --json
3xui-work-sun core status --json
3xui-work-sun core check-update --json
sudo 3xui-work-sun core update --json
sudo 3xui-work-sun core switch jolymmiles-h2flow --json
sudo 3xui-work-sun core rollback --json

# Инбаунды h2Flow, OpenVPN (Error-Free), TrustTunnel Suite и IPv6
3xui-work-sun inbound probe-reality --reality-mode auto --json
sudo 3xui-work-sun inbound create-h2flow --port 10443 --server-host vpn.example.com --apply-panel --out-file /root/h2flow-client-bundle.json --json
sudo 3xui-work-sun inbound verify-h2flow --repair --json
sudo 3xui-work-sun inbound create-openvpn --port 41194 --server-host vpn.example.com --out-ovpn /root/starter-openvpn.ovpn --json
sudo 3xui-work-sun inbound create-trusttunnel-suite --server-host vpn.example.com --json
sudo 3xui-work-sun inbound create-ipv6 --json

# Preflight-проверка и безопасное транзакционное применение config.json
sudo 3xui-work-sun preflight check-config --config /opt/3xui-work-sun/panel/bin/config.json --auto-fix-freedom --json
sudo 3xui-work-sun preflight apply-config --candidate /var/lib/3xui-work-sun/candidate.json --config /opt/3xui-work-sun/panel/bin/config.json --bin-path /opt/3xui-work-sun/panel/bin/xray-linux-amd64 --json

# Multi-Exit Каскад (1 Entry -> до 8 Exits; также доступен в веб-панели /panel/cascade)
sudo 3xui-work-sun cascade export-bundle --out /root/exit-cascade-bundle.json [--allow-on-entry] --json
sudo 3xui-work-sun cascade set-exit --bundle /root/exit-cascade-bundle.json --exit-id eu1 --label "EU-1" --ip-family ipv4 --routing-preset ru-direct --dry-run --json
sudo 3xui-work-sun cascade update-exit --exit-id eu1 --with-hysteria2 --with-amneziawg --json
3xui-work-sun cascade status --json
sudo 3xui-work-sun cascade mode direct --exit-id eu1 --json
sudo 3xui-work-sun cascade resync --json
sudo 3xui-work-sun cascade delete --exit-id eu1 --json

# Обратный туннель — Reverse Tunnel (Reverse Exit + Reverse Publish, до 8 слотов, ADR-030)
sudo 3xui-work-sun reverse add-exit --id home1 --label "Home Exit" --routing-mode both --preset ru-local --on-disconnect block --json
sudo 3xui-work-sun reverse add-publish --id app1 --mode https --target 127.0.0.1:8080 --json
sudo 3xui-work-sun reverse add-publish --id game1 --mode l4 --listen-port 30100 --network tcp,udp --target 127.0.0.1:25565 --json
sudo 3xui-work-sun reverse export-bridge --id home1 --out-dir /root/reverse-bridge-home1 --json
sudo 3xui-work-sun reverse status --json
sudo 3xui-work-sun reverse doctor --json
sudo 3xui-work-sun reverse test --id home1 --json
sudo 3xui-work-sun reverse resync --json
sudo 3xui-work-sun reverse delete --id home1 --json

# Выборочные пресеты warp-masque (opt-in) и автосинк roscomvpn-routing
3xui-work-sun routing warp-preset list --json
3xui-work-sun routing warp-preset status --json
sudo 3xui-work-sun routing warp-preset apply ai --json
sudo 3xui-work-sun routing warp-preset clear --json
3xui-work-sun routing roscomvpn status --json
sudo 3xui-work-sun routing roscomvpn sync --json

# Веб-заглушки (xonix, screenlab-v2, ekranlab-offline, lode-runner, lode-runner-mac1984)
3xui-work-sun web list
3xui-work-sun web status --json
sudo 3xui-work-sun web set screenlab-v2 --reload-nginx
sudo 3xui-work-sun web rollback --reload-nginx

# Харденинг эндпоинтов, клиентский finalmask (udphop intervalRemote), MikroTik RouterOS 7 и Multi-VPS подписки
sudo 3xui-work-sun security harden-endpoints --dry-run --json
3xui-work-sun security finalmask status --json
sudo 3xui-work-sun security finalmask apply tlshello-6-98 --udphop-range 20000-20100 --json
sudo 3xui-work-sun router export --inbound 4 --out /root/mikrotik-wg.rsc
3xui-work-sun sub-agg list --json

# Бэкапы, откат и безопасное удаление (без удаления ACME-сертификатов по умолчанию)
sudo 3xui-work-sun rollback --list --json
sudo 3xui-work-sun rollback --yes --json
sudo 3xui-work-sun uninstall --full --dry-run --json
```

---

## 🏗️ Схема потоков трафика

```text
Internet / WAN (IPv4 + IPv6)
   ├── TCP 80/443 ──► nginx (stream ssl_preread L4 mux + SAN TLS Let's Encrypt, HTTP->HTTPS 308, HTML5 веб-заглушка)
   │                    ├── ssl_preread (REALITY SNI)  -> 127.0.0.1:8443 / 9443 / 10443 (P0 / P3 / h2Flow + Self-Steal :19444)
   │                    ├── ssl_preread (mux443 SNI)   -> 127.0.0.1:19445 (TrustTunnel TT-MUX443-H2, raw L4 TLS passthrough)
   │                    ├── https://example.com/assets/stream-<hex>/ -> 127.0.0.1:19441 (P1 VLESS XHTTP TLS)
   │                    ├── https://example.com/cx-<slug>-<rand>/    -> 127.0.0.1:(19446+slot) (CASCADE-*-VLESS-XHTTP-TLS)
   │                    ├── https://example.com/<panel_path>/panel/api/mcp* -> HTTP 404 (жёсткий Nginx WAN guard)
   │                    ├── https://example.com/<panel_path>/        -> http://127.0.0.1:<web_port> (x-ui Web/API; MCP только через SSH loopback)
   │                    └── https://sub.example.com/{sub-<hex>,json-<hex>,clash,mihomo,ovpn,trusttunnel}/ -> 127.0.0.1:2096
   ├── UDP 443 -> 24443 / 51820 ──► xray-core v26.11.9 (Hysteria2 через nftables DNAT / WireGuard noKernelTun с live peer update)
   ├── UDP 29177                ──► x-ui MainPID (embedded amneziawgnet 3.1 -> Xray loopback, <1s hot gRPC reconcile)
   ├── UDP 41194 (+ IPv6 21194/21195) ──► openvpn-errorfree (x-ui-openvpn@<id>.service, ECDSA PKI + NAT/NAT66)
   ├── TCP/UDP 28443, 28445, 28446 (+ IPv6 28444) ──► trusttunnel-endpoint v1.3.1 (x-ui-trusttunnel@<id>.service, inet xui_trusttunnel)
   └── Multi-Exit CASCADE-<SLUG>-* (slot 0..7) ──► Vision 20445+s / TT-B 29443+s -> socks5 127.0.0.1:(62900+id) / Hy2 24444+s / AWG 29178+s -> exit-<slug>-balancer (:443 TLS+REALITY)
```

---

## 📚 Навигация по документации

- **Обратный туннель — Reverse Tunnel (`ADR-030`)**: **[docs/REVERSE_TUNNEL.md](docs/REVERSE_TUNNEL.md)** (English: **[docs/REVERSE_TUNNEL.en.md](docs/REVERSE_TUNNEL.en.md)**)
- **Встроенный MCP-сервер (`/panel/api/mcp`)**: **[docs/MCP.md](docs/MCP.md)** (English: **[docs/MCP.en.md](docs/MCP.en.md)**)
- **Архитектура, ADR, деплой и безопасность**: [ARCHITECTURE.md](ARCHITECTURE.md), [DECISIONS.md](DECISIONS.md), [DEPLOY.md](DEPLOY.md), [SECURITY.md](SECURITY.md), [TESTING.md](TESTING.md), [SETUP.md](SETUP.md)
- **Установка, эксплуатация и обновление**: [docs/INSTALLATION.md](docs/INSTALLATION.md), [docs/OPERATIONS.md](docs/OPERATIONS.md), [docs/UPGRADE_AND_ROLLBACK.md](docs/UPGRADE_AND_ROLLBACK.md), [docs/RECOVERY.md](docs/RECOVERY.md)
- **Руководство `Jolymmiles/Xray-core` и `h2Flow`**: [docs/GUIDE_XRAY_CORE_AND_H2FLOW.md](docs/GUIDE_XRAY_CORE_AND_H2FLOW.md)
- **Протоколы**: [docs/protocols/README.md](docs/protocols/README.md) (`vless`, `wireguard`, `amneziawg31`, `hysteria2`)
- **Production Hardening (`H01–H05`)**: [H01](docs/hardening01/H01_AWG_ZERO_DOWNTIME.md), [H02](docs/hardening01/H02_CRASH_RECOVERY.md), [H03](docs/hardening01/H03_MTU_PQTLS_MATRIX.md), [H04](docs/hardening01/H04_SAFE_UPDATER.md), [H05](docs/hardening01/H05_RELEASE_CONSISTENCY.md)
- **Веб-заглушки**: [docs/web/WEB_PLACEHOLDERS_SYSTEM.md](docs/web/WEB_PLACEHOLDERS_SYSTEM.md), [docs/web/NGINX_INTEGRATION.md](docs/web/NGINX_INTEGRATION.md), [docs/web/BROWSER_QA_REPORT.md](docs/web/BROWSER_QA_REPORT.md)
- **Клиентский импорт TrustTunnel (`Android` & `Windows`)**: [tools/trusttunnel-import/README.md](tools/trusttunnel-import/README.md)
- **Вклад в проект и история релизов**: [CONTRIBUTING.md](CONTRIBUTING.md), [CHANGELOG.md](CHANGELOG.md), [README.en.md](README.en.md)
