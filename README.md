# 🚀 3XUI-WORK-SUN

[![Release](https://img.shields.io/github/v/release/greatxof/3xui-work-sun?color=blue)](https://github.com/greatxof/3xui-work-sun/releases/latest)
[![Core CI](https://github.com/greatxof/3xui-work-sun/actions/workflows/core-ci.yml/badge.svg)](https://github.com/greatxof/3xui-work-sun/actions/workflows/core-ci.yml)
[![Release Verify](https://github.com/greatxof/3xui-work-sun/actions/workflows/release-verify.yml/badge.svg)](https://github.com/greatxof/3xui-work-sun/actions/workflows/release-verify.yml)
[![Quality Gate Status](https://sonarcloud.io/api/project_badges/measure?project=greatxof_3xui-work-sun&metric=alert_status)](https://sonarcloud.io/summary/new_code?id=greatxof_3xui-work-sun)
![Go Pure-Go SQLite](https://img.shields.io/badge/Go-CGO__ENABLED%3D0%20Pure--Go%20SQLite-00ADD8)
![Arch](https://img.shields.io/badge/arch-linux%2Famd64%20%7C%20linux%2Farm64-brightgreen)
[![License](https://img.shields.io/github/license/greatxof/3xui-work-sun)](LICENSE)

Автономный, защищённый (production-hardened) серверный стек на базе Debian 13 (`systemd`), объединяющий модифицированную панель `3x-ui` (Pure-Go SQLite `modernc.org/sqlite`, `CGO_ENABLED=0`, статические ELF64-бинарники без `glibc`), ядро `Jolymmiles/Xray-core` / `upstream`, строгий двухдоменный `Nginx` + ACME TLS, систему пяти автономных HTML5 веб-заглушек, автоопределение флага страны VPS в названиях инбаундов и **все 9 стартовых инбаундов «из коробки»** — включая `VLESS XHTTP h2Flow`, системный `OpenVPN (Error-Free)` и `TrustTunnel`.

Репозиторий: `https://github.com/greatxof/3xui-work-sun` (публичный независимый репозиторий, `GH_TOKEN` и SSH-ключи не требуются).

---

## ⚡ Запуск одной командой (`v1.6.0` / TrustTunnel TSPU Suite)

При чистом запуске `quick-install.sh` автоматически разворачивает панель, `Nginx` + ACME SAN TLS + `stream ssl_preread`, веб-заглушку, ядро `Jolymmiles/Xray-core`, базовые стартовые инбаунды + **4 специализированных ТСПУ-профиля TrustTunnel** (`--trusttunnel-profile suite|single`, по умолчанию `suite`: `TT-H2-STEALTH` `:28443`, `TT-QUIC-MOBILE` `:28445`, `TT-DECOY-SNI` `:28446`, `TT-MUX443-H2` за `Nginx :443 -> 127.0.0.1:19445`) и **5 выделенных IPv6-инбаундов** при `--ipv6 enable` (VLESS REALITY Vision/XHTTP + OpenVPN UDP/TCP с NAT66 + `TRUSTTUNNEL-IPV6` `:28444`), проверяя Ed25519-подпись + SHA-256 всех бинарников:

```bash
# 1) Чистая установка (IPv4-only, интерактивный запрос доменов или с --domain / --sub-domain):
curl -fsSL https://raw.githubusercontent.com/greatxof/3xui-work-sun/main/quick-install.sh | sudo bash

# 2) Чистая установка с полным IPv6 (Dual-Stack: Xray VLESS-REALITY Vision/XHTTP + OpenVPN UDP/TCP + NAT66):
curl -fsSL https://raw.githubusercontent.com/greatxof/3xui-work-sun/main/quick-install.sh | sudo bash -s -- --ipv6 enable

# 3) Обновление существующего сервера до последней версии (создаёт бэкап, сохраняет БД/PKI/клиентов, досоздаёт IPv6):
curl -fsSL https://raw.githubusercontent.com/greatxof/3xui-work-sun/main/quick-install.sh | sudo bash -s -- --upgrade --ipv6 enable

# 4) Неинтерактивный пример с RFC-параметрами (A и AAAA для example.com / sub.example.com -> 198.51.100.10 / 2001:db8::10):
curl -fsSL https://raw.githubusercontent.com/greatxof/3xui-work-sun/main/quick-install.sh | sudo bash -s -- \
  --domain example.com --sub-domain sub.example.com --acme-email admin@example.com --ipv6 enable --web-placeholder xonix
```

### Что делать дальше (после установки)

1. **Открыть панель управления и получить учётные данные:**
   - В финальном выводе `quick-install.sh` печатаются сгенерированный URL панели (`https://example.com/<panel_path>/`), логин, пароль и токен API.
   - Повторно посмотреть сохранённый путь панели и конфигурацию можно на сервере (права `0600`): `sudo cat /var/lib/3xui-pro-fork/preview-panel.json`.
2. **Подключить клиентов:**
   - **Подписка Xray / VLESS / Hysteria2 / AWG / WG:** скопируйте ссылку подписки `https://sub.example.com/<subPath>/<subId>` из карточки клиента в панели и импортируйте в клиент (`Happ`, `Incy`, `v2rayN`, `v2rayNG`, `Mihomo`, `sing-box`). При `--ipv6 enable` в подписке автоматически доступны `VLESS-REALITY-VISION-IPV6` (`[2001:db8::10]:20443`) и `VLESS-REALITY-XHTTP-H2-IPV6` (`[2001:db8::10]:20444`).
   - **OpenVPN `.ovpn`-профили (IPv4, IPv6 UDP и IPv6 TCP):** стартовый IPv4-профиль сохраняется в `/root/starter-openvpn.ovpn`; профили всех OpenVPN-инбаундов (`OpenVPN (Error-Free)` IPv4 `:41194`, `OPENVPN-UDP-IPV6` `:21194`, `OPENVPN-TCP-IPV6` `:21195`) скачиваются прямо из карточки клиента в панели или по URL `https://sub.example.com/<subPath>/ovpn/<subId>.ovpn`.
   - **TrustTunnel (`tt://?` Deep Link и `.toml` профили, IPv4 `:28443` и IPv6 `:28444`):** стартовый IPv4-профиль сохраняется в `/root/starter-trusttunnel.toml`; `tt://?` QR-код и `.toml`-файлы доступны в карточке клиента панели и на странице подписки `https://sub.example.com/<subPath>/trusttunnel/<subId>.toml`.
3. **Базовая проверка работы на VPS и основные команды CLI `3xui-work-sun`:**
   ```bash
   # Статус панели, Nginx и OpenVPN-инстансов:
   systemctl status 3xui-pro-fork.service nginx.service 'x-ui-openvpn@*' --no-pager

   # Слушающие сокеты (443, 20443, 20444, 21194, 21195, 24443, 29177, 41194, 51820) и правила фаервола:
   ss -tulnp | grep -E "443|20443|20444|21194|21195|24443|29177|41194|51820"
   nft list ruleset

   # Основные команды CLI 3xui-work-sun:
   3xui-work-sun inbound create-ipv6      # идемпотентно создать/проверить IPv6-инбаунды и фаервол
   3xui-work-sun core status              # статус ядра Xray (jolymmiles-h2flow / upstream)
   3xui-work-sun rollback --list          # список бэкапов для отката
   ```

### Варианты установки, обновления и отката

```bash
# Установка конкретной подписанной версии (--version или переменная XUI_VERSION):
curl -fsSL https://raw.githubusercontent.com/greatxof/3xui-work-sun/main/quick-install.sh | sudo bash -s -- \
  --version v1.5.0 --domain example.com --sub-domain sub.example.com --acme-email admin@example.com

# Установка без OpenVPN (7 инбаундов) или без стартовых h2Flow/OpenVPN (6 базовых инбаундов):
curl -fsSL https://raw.githubusercontent.com/greatxof/3xui-work-sun/main/quick-install.sh | sudo bash -s -- \
  --domain example.com --sub-domain sub.example.com --no-openvpn

# Просмотр бэкапов и откат в один клик (без повторного скачивания при наличии локального CLI):
curl -fsSL https://raw.githubusercontent.com/greatxof/3xui-work-sun/main/quick-install.sh | sudo bash -s -- --list-backups
curl -fsSL https://raw.githubusercontent.com/greatxof/3xui-work-sun/main/quick-install.sh | sudo bash -s -- --rollback --yes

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
| `--version <tag\|latest>` | `latest` | Конкретный тег релиза (или переменная `XUI_VERSION`) |
| `--core <profile>` | `jolymmiles-h2flow` *(clean)* | Профиль ядра Xray (`jolymmiles-h2flow` или `upstream`; на `--upgrade` сохраняется текущий) |
| `--with-h2flow-inbound` / `--no-h2flow-inbound` | вкл *(clean)* | Управление созданием стартового `VLESS XHTTP h2Flow` инбаунда (`--h2flow-port 10443`) |
| `--reality-mode <auto\|self-steal\|external>` | `auto` | Режим REALITY для `h2Flow` (локальный Self-Steal с fallback на внешний SNI) |
| `--openvpn-port <port>` | `41194` | UDP-порт стартового `OpenVPN (Error-Free)` (автоподбор свободного при конфликте) |
| `--openvpn-out-file <path>` | `/root/starter-openvpn.ovpn` | Путь сохранения готового стартового `.ovpn`-профиля (`chmod 0600`) |
| `--no-openvpn` / `--ensure-openvpn` | выкл | Пропустить `OpenVPN` при установке / идемпотентно досоздать при `--upgrade` |
| `--no-starter-inbounds` | выкл | Пропустить оба стартовых инбаунда (`h2Flow` + `OpenVPN`, только 6 базовых) |
| `--upgrade` | выкл | Идемпотентное обновление без дублирования инбаундов и без сброса ключей/PKI/UUID |
| `--ipv6 <auto\|enable\|disable>` / `--public-bind-ipv6` | `auto` | Режим Dual-Stack IPv4+IPv6 (автоопределение AAAA+локального IPv6 или строгий fail-closed) |
| `--expose-legacy-ports` / `--hide-legacy-ports` | скрыты | Скрытие не-443 TCP-портов REALITY (`8443`/`9443`/`10443`) за единым контуром `:443` |
| `--udp-443-hysteria2` / `--no-udp-443-hysteria2` | вкл | Атомарный IPv4+IPv6 `nftables` редирект `UDP 443 -> 24443` для Hysteria2 |
| `--finalmask-preset` / `--udphop-range` | `none` | Клиентские пресеты `subJsonFinalMask` (`tlshello-6-98`, `tlshello-0-len`) и UDP hopping |
| `--role <server\|ru-relay>` / `--upstream` | `server` | Полный сервер или лёгкий прозрачный TCP/UDP `:443` ретранслятор |
| `--rollback [id]` / `--list-backups` | выкл | Безопасный откат бинарника `panel/x-ui` и SQLite БД / список бэкапов (`--yes` без запроса) |
| `--dry-run` / `--help` | выкл | Показать JSON-план действий / справку без изменения хоста |

---

## 🧩 Восемь стартовых протоколов и инбаундов

При чистой установке названия инбаундов автоматически формируются с эмодзи-флагом страны VPS (`release/vps_geo_remark.py`, fallback `🌐`):

| № | Протокол / Название | Порт / Bind | Транспорт и обфускация | Владелец runtime | Клиентский профиль |
|---|---|---|---|---|---|
| 1 | `<FLAG> 🚀 VLESS XHTTP REALITY` (`P0`) | TCP `8443` | XHTTP H2 + REALITY | Xray child | VLESS URI / Xray / Clash / Mihomo |
| 2 | `<FLAG> 🚀 VLESS XHTTP TLS` (`P1`) | TCP `443` → `127.0.0.1:19441` | XHTTP H2 за Nginx SAN TLS | Nginx + Xray child | VLESS URI / Xray / Clash / Mihomo |
| 3 | `<FLAG> ⚡ VLESS REALITY Vision` (`P3`) | TCP `9443` | Raw TCP + `xtls-rprx-vision` REALITY | Xray child | VLESS URI / Xray / Clash / Mihomo |
| 4 | `<FLAG> 🔐 WireGuard` | UDP `51820` | Pure RFC 7748 (`10.89.8.0/24`, `noKernelTun: true`, MTU `1420`) | Xray child | `.conf` / `wireguard://` (`PersistentKeepalive = 25`) |
| 5 | `<FLAG> 🕶️ AmneziaWG 3.1` | UDP `29177` | `amneziawg-go 3.1.20260828` + `HeaderProtectionKey` (`10.88.32.0/24`, MTU `1420`) | Embedded в `x-ui` MainPID | `.conf` / `vpn://` (`Jc/Jmin/Jmax/S1..S4/H1..H4`, `PersistentKeepalive = 25`) |
| 6 | `<FLAG> 🌀 Hysteria2` | UDP `24443` | Hysteria v2 QUIC / TLS ALPN `h3` | Xray child | `hysteria2://` / Clash / Mihomo |
| 7 | `<FLAG> 🚀 VLESS XHTTP h2Flow` | TCP `10443` | XHTTP + REALITY Self-Steal + `VLESS Encryption` + `h2Flow`/`h2mux` (`flow=""`) | Xray child | VLESS URI / Jolymmiles JSON / Xray / sing-box / Mihomo |
| 8 | `<FLAG> 🛡️ OpenVPN (Error-Free)` | UDP `41194` | Патченный `openvpn-errorfree` (`Error-Free` UDP), ECDSA P-256 PKI, `tls-crypt` | `x-ui-openvpn@<id>.service` | `.ovpn` (`/root/starter-openvpn.ovpn` и `panel/api/inbounds/<id>/ovpn/<email>`) |

#### Отдельные IPv6-инбаунды при `--ipv6 enable` (`v1.5.2`)

При установке или обновлении (`--upgrade --ipv6 enable`) на сервере с глобальным IPv6-адресом (например, IPv4 `198.51.100.10` + IPv6 `2001:db8::10`, домены `example.com` и `sub.example.com`) дополнительно идемпотентно создаются четыре отдельных IPv6-инбаунда (2 VLESS REALITY + 2 OpenVPN раздельно для UDP и TCP). **В IPv4-only режиме (без `--ipv6 enable`) эти инбаунды не создаются** — поведение установки полностью сохраняется.

| № | Протокол / транспорт | Тег / `SubSortIndex` | Порт / `listen` | Стартовый клиент (`email`) | Ссылка / профиль |
|---|---|---|---|---|---|
| 9 | `<FLAG> ⚡ VLESS REALITY Vision [IPv6]` (`VLESS + TCP Vision + REALITY`) | `VLESS-REALITY-VISION-IPV6` (`9`) | TCP `20443` / `2001:db8::10` | `starter-reality-vision-v6` | `vless://<uuid>@[2001:db8::10]:20443?...` |
| 10 | `<FLAG> 🚀 VLESS XHTTP REALITY [IPv6]` (`VLESS + XHTTP stream-up + REALITY`) | `VLESS-REALITY-XHTTP-H2-IPV6` (`10`) | TCP `20444` / `2001:db8::10` | `starter-xhttp-reality-v6` | `vless://<uuid>@[2001:db8::10]:20444?...` |
| 11 | `<FLAG> 🛡️ OpenVPN [IPv6 UDP]` (`openvpn-errorfree`, `proto udp6`, `fd00:10:8:11::/64`) | `OPENVPN-UDP-IPV6` (`11`) | UDP `21194` / `2001:db8::10` | `starter-openvpn-udp-v6` | `.ovpn` (`proto udp6`, `remote 2001:db8::10 21194`) |
| 12 | `<FLAG> 🛡️ OpenVPN [IPv6 TCP]` (`openvpn-errorfree`, `proto tcp6-server`, `fd00:10:8:12::/64`) | `OPENVPN-TCP-IPV6` (`12`) | TCP `21195` / `2001:db8::10` | `starter-openvpn-tcp-v6` | `.ovpn` (`proto tcp6-client`, `remote 2001:db8::10 21195`) |

- **Изоляция сокетов и фаервол:** `listen` привязывается к конкретному глобальному IPv6-адресу сервера (исключая конфликт сокетов с IPv4-инбаундами, Nginx и Hysteria2), а правила фаервола (`nftables` `table inet xui_work_sun`: `meta nfproto ipv6 tcp dport { 20443, 20444, 21195 } accept` и `meta nfproto ipv6 udp dport { 21194 } accept`, плюс `table inet xui_openvpn` / `table ip6 xui_openvpn_nat` для NAT66 и `net.ipv6.conf.all.forwarding=1`, а также `ufw` и `ip6tables`) настраиваются автоматически.
- **OpenVPN IPv6 (раздельно UDP и TCP):** каждый инбаунд получает собственный `tun-ovpn-<id>`, изолированную IPv4-подсеть (`10.8.11.0/24` / `10.8.12.0/24`) и уникальную ULA IPv6-подсеть `/64` (`fd00:10:8:11::/64` / `fd00:10:8:12::/64`), директивы `server-ipv6`, `push "route-ipv6 2000::/3"`, `push "redirect-gateway def1 ipv6 bypass-dhcp"` и IPv6 DNS (`push "dhcp-option DNS6 ..."`).
- **Нет коллизий в БД и честный IPv6 в подписках:** стартовые клиенты получают уникальные `email` с суффиксом `-v6` и отдельные `subId` (исключая конфликт `UNIQUE(email)` / `UNIQUE(sub_id)` с раздельным учётом трафика и live speed); в VLESS-ссылках подставляется `[2001:db8::10]:port`, а в `.ovpn` — `proto udp6` / `proto tcp6-client` с `remote 2001:db8::10 <port>`.

```bash
# Чистая установка с отдельными IPv6-инбаундами:
curl -fsSL https://raw.githubusercontent.com/greatxof/3xui-work-sun/main/quick-install.sh | sudo bash -s -- --ipv6 enable

# Идемпотентное обновление существующего сервера до v1.5.2 с созданием IPv6-инбаундов:
curl -fsSL https://raw.githubusercontent.com/greatxof/3xui-work-sun/main/quick-install.sh | sudo bash -s -- --upgrade --version v1.5.2 --ipv6 enable

# Ручное / повторное (идемпотентное) создание через CLI:
3xui-work-sun inbound create-ipv6

# Проверка сокетов и правил фаервола на сервере:
ss -tulnp | grep -E "20443|20444|21194|21195"
nft list table inet xui_work_sun
nft list table ip6 xui_openvpn_nat
```

---

## ✨ Что внутри (`v1.5.0`)

- **🌐 Dual-Stack IPv4+IPv6, единый внешний контур `:443`, Self-Steal & Alt-Svc и UDP `:443` Hysteria2:** сквозная поддержка IPv6 (`--ipv6 auto|enable|disable`), скрытие не-443 портов REALITY за `:443`, живой Self-Steal decoy с заголовком `Alt-Svc: h3=":443"; ma=86400`, атомарный `nftables` редирект `UDP 443 -> 24443` для Hysteria2, anti-16KB XHTTP hardening, приоритетный `SubSortIndex` (`1..8`), CLI `security finalmask` и роль транзитного узла `--role ru-relay`.
- **🧱 Pure-Go SQLite (`CGO_ENABLED=0`) для `linux/amd64` и `linux/arm64`:** панель `panel/x-ui` полностью переведена на чистый Go-драйвер `modernc.org/sqlite` без `mattn/go-sqlite3` и `glibc` (`statically linked` ELF64), с параметризованными `VACUUM INTO ?` онлайн-бэкапами, точным версионированием `-ldflags` (`x-ui -v`, API и HTML-шапка) и подтверждённым качеством кода (SonarQube Reliability A / Security A / Maintainability A).
- **🧩 8 стартовых протоколов «из коробки»:** `VLESS REALITY XHTTP`, `VLESS TLS XHTTP`, `VLESS REALITY Vision`, `WireGuard`, `AmneziaWG 3.1` (zero-downtime hot reconcile), `Hysteria2`, `VLESS XHTTP h2Flow` и `OpenVPN (Error-Free)` (`x-ui-openvpn@.service` + ECDSA P-256 PKI).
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

# Инбаунды h2Flow и OpenVPN (Error-Free)
3xui-work-sun inbound probe-reality --reality-mode auto --json
sudo 3xui-work-sun inbound create-h2flow --port 10443 --server-host vpn.example.com --apply-panel --out-file /root/h2flow-client-bundle.json --json
sudo 3xui-work-sun inbound verify-h2flow --repair --json
sudo 3xui-work-sun inbound create-openvpn --port 41194 --server-host vpn.example.com --out-ovpn /root/starter-openvpn.ovpn --json

# Preflight и безопасное применение config.json
3xui-work-sun preflight check-config --config /opt/3xui-pro-fork/panel/bin/config.json --auto-fix-freedom --json
sudo 3xui-work-sun preflight apply-config --candidate /var/lib/3xui-work-sun/candidate.json --config /opt/3xui-pro-fork/panel/bin/config.json --bin-path /opt/3xui-pro-fork/panel/bin/xray-linux-amd64 --json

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

# Пресеты warp-masque (строго opt-in после ручного добавления исходящего warp-masque в панели)
3xui-work-sun routing warp-preset list --json
3xui-work-sun routing warp-preset status --json
sudo 3xui-work-sun routing warp-preset apply all --json
sudo 3xui-work-sun routing warp-preset apply google --json
sudo 3xui-work-sun routing warp-preset clear --json

# Харденинг дефолтных эндпоинтов на существующем сервере (webPort, subPath, subJsonPath)
sudo 3xui-work-sun security harden-endpoints --dry-run --json
sudo 3xui-work-sun security harden-endpoints --json
```

---

## 🏗️ Краткая архитектура

```text
Internet / WAN
   ├── TCP 80/443 ──► nginx (TLS SAN Let's Encrypt, HTTP->HTTPS 308, веб-заглушка)
   │                    ├── https://vpn.example.com/xhttp/        -> 127.0.0.1:19441 (P1 Xray)
   │                    ├── https://vpn.example.com/<PANEL_PATH>/ -> http://127.0.0.1:<WEB_PORT> (3x-ui Web/API + .ovpn)
   │                    └── https://sub.example.com/{sub-<hex>,json-<hex>,clash,mihomo}/ -> http://127.0.0.1:2096 (3x-ui Sub)
   ├── TCP 8443 / 9443 / 10443 ──► xray (P0 / P3 / VLESS XHTTP h2Flow)
   ├── UDP 51820 / 24443       ──► xray (WireGuard / Hysteria2)
   ├── UDP 29177               ──► x-ui MainPID (embedded amneziawgnet 3.1 -> Xray loopback)
   └── UDP 41194               ──► openvpn-errorfree (x-ui-openvpn@<id>.service, ECDSA PKI + NAT/UFW/nftables)
```

- **Почему поля сертификата подписок в UI панели остаются пустыми:** публичный TLS на `443/tcp` завершается на `Nginx`, который проксирует запросы на внутренний HTTP-слушатель `127.0.0.1:2096`. Это предотвращает двойной TLS и конфликт порта `443`.
- **Почему `OpenVPN (Error-Free)` работает как отдельный сервис `x-ui-openvpn@.service`:** системный патченный бинарник `/usr/local/sbin/openvpn-errorfree` управляется из Go-модуля панели (`internal/openvpn/`) через `systemd`, отдельную CRL/PKI и kernel TUN/NAT/UFW/nftables.

---

## 📦 Закреплённый стек (`v1.4.3`)

| Компонент | Версия / Режим | Детали |
|---|---|---|
| `panel/x-ui` | `v1.4.3` (`3.11.0-work-sun`) | Pure-Go `CGO_ENABLED=0`, `modernc.org/sqlite`, статические `linux/amd64` и `linux/arm64` |
| `xray-linux-*` | `26.11.9` (`upstream`) / `Jolymmiles/Xray-core` | Автообновление/переключение через `3xui-work-sun core` |
| `openvpn-errorfree` | `2.6.14-errorfree` (`linux/amd64` и `arm64`) | AntiZapret `Error-Free` UDP + `x-ui-openvpn@.service` |
| `awg/amneziawg-go` + `awg` | `3.1.20260828` + `3.1.20260812` | Embedded `AMNEZIAWG-3.1` + `HeaderProtectionKey` |
| `nginx` (Debian 13 Security) | `1.26.3-3+deb13u11` | Двухдоменная строгая изоляция (см. [release/preview_nginx_packages.py](release/preview_nginx_packages.py)) |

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
- **Безопасность, вклад и изменения**: [SECURITY.md](SECURITY.md), [CONTRIBUTING.md](CONTRIBUTING.md), [CHANGELOG.md](CHANGELOG.md), [README.en.md](README.en.md)
