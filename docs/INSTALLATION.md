# Установка и режимы развёртывания (`INSTALLATION.md`)

## 1. Требования к целевому серверу

- ОС: **Debian 13 (`trixie`)**, **Ubuntu 24.04 LTS (`noble`)** или **Ubuntu 26.04 LTS (`resolute`)** архитектур **`amd64` (`x86_64`) и `arm64` (`aarch64`)** с активным `systemd` (PID 1).
- Права: `root`.
- Доступный Python 3 (`>= 3.11`: Debian 13 — `3.13`, Ubuntu 24.04 — `3.12`, Ubuntu 26.04 — `3.13`/`3.14`; строго `stdlib`, PEP 668 compliant без `pip install`).
- Два DNS-имени, указывающих на IPv4-адрес сервера (основной домен decoy/панели/P1 и отдельный домен подписок; при `--ipv6 enable` — также AAAA-записи).
- Свободные внешние порты: TCP `80`, `443`; UDP `443` (редирект `nftables` на `24443`), `24443`, `29177`, `41194`, `51820`; TCP+UDP `28443`, `28445`, `28446` (TrustTunnel `suite`); при `--ipv6 enable` дополнительно TCP `20443`, `20444`, `21195`, UDP `21194`, TCP+UDP `28444`. Legacy-порты REALITY `8443`, `9443`, `10443` по умолчанию привязаны к `127.0.0.1` за Nginx `:443` (`--hide-legacy-ports`).
- Ресурсы и ядро: минимум `512 MiB` свободного места на диске, минимум `128 MiB` доступной RAM (`MemAvailable`), символьное устройство `/dev/net/tun` и capability `CAP_NET_ADMIN`.

### 1.1. Системные и runtime-пакеты Debian 13 (`apt`)

Базовые пакеты для развёртывания, управления сертификатами, криптографической верификации релизов, диагностики SQLite и подключения к GitHub:

```bash
sudo apt-get update
sudo apt-get install -y --no-install-recommends \
  python3 sqlite3 ca-certificates curl git openssl \
  iproute2 util-linux certbot tar gzip procps gh
```

Назначение пакетов по кодовой базе (`release/preview_install.py`, `release/preview_acme.py`, `release/install_candidate.py`):
- **`python3`** (`>= 3.11`, Debian 13 штатно `3.13`): инсталлятор, `SafeUpdater`, H05-верификатор и CLI `bin/3xui-work-sun` (используется только стандартная библиотека без сторонних `pip`-пакетов).
- **`sqlite3`**: проверка целостности базы (`PRAGMA integrity_check;`) и снятие онлайн-бэкапов.
- **`iproute2`** (`ip`, `ss`): проверка маршрутов, подсетей и владельцев TCP/UDP-сокетов.
- **`util-linux`** (`/usr/bin/flock`): блокировки при обновлении сертификатов в `3xui-preview-renew.service`.
- **`openssl`**: проверка Ed25519-подписи `release-manifest.json.sig` и X.509 SAN-сертификатов.
- **`certbot`**: изолированный выпуск и продление Let's Encrypt SAN-сертификата (`/var/lib/3xui-preview-acme`).
- **`ca-certificates`**, **`curl`**, **`tar`**, **`gzip`**, **`procps`**: загрузка компонентов, распаковка архивов, проверка TLS и процессов (`pgrep`).
- **`git`**, **`gh`** *(опционально)*: работа с публичным репозиторием GitHub и скачивание подписанных релизов.

> **Важно про Nginx и фаервол (`release/preview_nginx_packages.py`, `release/firewall_sync.py`)**: проект использует штатные GPG-подписанные APT-пакеты ОС (`nginx`, `nginx-common`, `libnginx-mod-stream`) без сторонних репозиториев: `1.26.3-3+deb13u11+` на Debian 13, `1.24.0-*ubuntu*` на Ubuntu 24.04 LTS (с автоматической адаптацией `listen ... ssl http2;`) и `1.26+/1.28+` на Ubuntu 26.04 LTS. При чистой установке автоматически отключается стоковый симлинк `/etc/nginx/sites-enabled/default`, устанавливается `nftables` и включается персистентный сервис `3xui-work-sun-firewall.service` (с синхронной поддержкой активного `ufw`).

### 1.2. Зависимости для сборки панели и frontend из исходников (опционально)

Требуются только при локальной пересборке статического pure-Go бинарника `x-ui` (`CGO_ENABLED=0`) и frontend (`./scripts/build_panel.sh`); для установки из готового релиза не нужны:

- **Go `1.27.3` (`CGO_ENABLED=0`, Pure-Go `modernc.org/sqlite`)**: компилятор C и `gcc` больше не требуются ни для сборки панели, ни для SQLite-драйвера (`x-ui-linux-amd64` и `x-ui-linux-arm64` полностью статически линкуются без `glibc`). Если версия `golang` в штатных репозиториях ниже `1.27.3`, установите официальный tar-архив `go1.27.3.linux-amd64.tar.gz` с `go.dev/dl` в `/usr/local/go`.
- **`build-essential`** (`gcc`, `libc6-dev`, `make`): требуется только при опциональной пересборке утилит `awg` (`release/distribution/build/build_pinned.sh`).
- **`Node.js >= 26.0.0` и `npm >= 11.0.0`** (`panel-src/frontend/package.json`): сборка Vite 8 + React 19 + Ant Design 6 (`npm ci --no-audit --no-fund && npm run build`).

### 1.3. Пакеты для сетевой диагностики и E2E-проверок (опционально)

```bash
sudo apt-get install -y --no-install-recommends wireguard-tools dnsutils iputils-ping
```

Используются для клиентских и диагностических проверок (`wg` в `tests/protocols/wireguard/`, `dig` и `ping -M do` в `scripts/mtu_pqtls_matrix.py`).

## Установка из GitHub (публичный репозиторий)

Репозиторий проекта: `https://github.com/greatxof/3xui-work-sun.git` (публичный репозиторий, ветка по умолчанию: `main`). Авторизация GitHub (`GH_TOKEN`, PAT или SSH-ключи) **не требуется**.

### Запуск одной командой (`quick-install.sh`, релиз `v1.13.0`)

```bash
# 1) Чистая установка (IPv4-only, 9 протоколов / 12 инбаундов при --trusttunnel-profile suite; домены передаются явно):
curl -fsSL https://raw.githubusercontent.com/greatxof/3xui-work-sun/main/quick-install.sh | sudo bash -s -- \
  --domain example.com --sub-domain sub.example.com --acme-email admin@example.com

# 2) Чистая установка с полным IPv6 (Dual-Stack: 12 IPv4 + 5 выделенных IPv6 инбаундов = 17):
curl -fsSL https://raw.githubusercontent.com/greatxof/3xui-work-sun/main/quick-install.sh | sudo bash -s -- --ipv6 enable

# 3) Обновление существующего сервера до последней версии (бэкап, сохранение БД/PKI/клиентов + IPv6):
curl -fsSL https://raw.githubusercontent.com/greatxof/3xui-work-sun/main/quick-install.sh | sudo bash -s -- --upgrade --ipv6 enable

# 4) Неинтерактивный пример (RFC-заглушки example.com / sub.example.com -> 198.51.100.10 / 2001:db8::10):
curl -fsSL https://raw.githubusercontent.com/greatxof/3xui-work-sun/main/quick-install.sh | sudo bash -s -- \
  --domain example.com --sub-domain sub.example.com --acme-email admin@example.com --ipv6 enable --web-placeholder xonix

# 5) Установка Entry-узла в режиме Multi-Exit каскада (сохраняет локальные OpenVPN/TrustTunnel):
curl -fsSL https://raw.githubusercontent.com/greatxof/3xui-work-sun/main/quick-install.sh | sudo bash -s -- \
  --domain example.com --sub-domain sub.example.com --cascade-bundle /root/exit-cascade-bundle.json
```

### Что делать дальше (после установки)

1. **Открыть панель и получить учётные данные:** URL панели (`https://example.com/<panel_path>/`), логин, пароль и API-токен выводятся в конце работы `quick-install.sh` и сохраняются в `/var/lib/3xui-work-sun/preview-panel.json` (`chmod 0600`).
2. **Подключить клиентов:**
   - **Подписки (VLESS-REALITY Vision/XHTTP IPv4 & IPv6, Hysteria2, AWG, WG):** скопируйте `https://sub.example.com/<subPath>/<subId>` из панели в клиент (`Happ`, `Incy`, `v2rayN`, `v2rayNG`, `Mihomo`, `sing-box`).
   - **Профили OpenVPN (`.ovpn`):** стартовый IPv4-профиль лежит в `/root/starter-openvpn.ovpn`; профили для IPv4 (`:41194`), IPv6 UDP (`:21194`) и IPv6 TCP (`:21195`) скачиваются из карточки клиента в панели или по ссылке `https://sub.example.com/<subPath>/ovpn/<subId>.ovpn`.
   - **Профили TrustTunnel (`tt://?` и `.toml`, ТСПУ-матрица `v1.7.0`):** по умолчанию (`--trusttunnel-profile suite`) создаются 4 IPv4-профиля (`TT-H2-STEALTH` `:28443`, `TT-QUIC-MOBILE` `:28445`, `TT-DECOY-SNI` `:28446`, `TT-MUX443-H2` на внешнем `TCP :443` через `Nginx stream ssl_preread -> 127.0.0.1:19445`) и при `--ipv6 enable` — `TRUSTTUNNEL-IPV6` (`:28444`). Для пакетного офлайн-импорта `.toml` в GUI-клиенты на Android и Windows используйте утилиты [`tools/trusttunnel-import/`](../tools/trusttunnel-import/README.md).
3. **Базовая проверка на VPS и CLI `3xui-work-sun`:**
   ```bash
   systemctl status 3xui-work-sun.service nginx.service 'x-ui-openvpn@*' 'x-ui-trusttunnel@*' --no-pager
   ss -tulnp | grep -E "443|19445|20443|20444|21194|21195|24443|28443|28444|28445|28446|29177|41194|51820"
   nft list ruleset
   3xui-work-sun inbound create-trusttunnel-suite
   3xui-work-sun inbound create-ipv6
   ```

Ключевые флаги `quick-install.sh` (`v1.5.0+` — `v1.11.1`):
- `--version <vX.Y.Z|latest>` и `--allow-downgrade`: явная фиксация целевого подписанного релиза и разрешение отката версии при `--upgrade`.
- `--ipv6 auto|enable|disable` и `--public-bind-ipv6 <ipv6>`: Dual-Stack IPv4+IPv6 (Nginx, ACME HTTP-01, Hysteria2, подписки) и 5 отдельных IPv6-инбаундов при `--ipv6 enable`.
- `--hide-legacy-ports` *(по умолчанию)* / `--expose-legacy-ports`: скрытие не-443 портов REALITY (`8443`/`9443`/`10443`) за единым контуром `:443` с живым Self-Steal decoy (`127.0.0.1:19444`, `xver: 1`, `200 OK`, `Alt-Svc: h3=":443"; ma=86400`).
- `--udp-443-hysteria2` *(по умолчанию)* / `--no-udp-443-hysteria2`: атомарный IPv4+IPv6 `nftables` редирект `UDP 443 -> 24443` без затрагивания `22`, `29177`, `41194`, `51820`.
- `--trusttunnel-profile suite|single` и `--no-trusttunnel` / `--no-openvpn` / `--no-starter-inbounds`: управление стартовым набором протоколов.
- `--finalmask-preset none|tlshello-6-98|tlshello-0-len` и `--udphop-range <start-end>`: клиентский `subJsonFinalMask`.
- `--role server|ru-relay` и `--upstream <host[:port]>`: выбор роли узла (`ru-relay` — лёгкий TCP/UDP ретранслятор).
- `--cascade-bundle <path>` и `--cascade-mode cascade|direct`: автоподключение Exit-бандла в режиме Multi-Exit каскада (локальные OpenVPN и TrustTunnel остаются включёнными по умолчанию).
- `--uninstall [--purge-data] [--purge-acme] [--purge-backups] [--dry-run] [--yes]`: управляемое удаление стека.

### Отдельные IPv6-инбаунды (`--ipv6 enable`, `v1.5.2+` / `v1.7.0+`)

При установке или обновлении с флагом `--ipv6 enable` на сервере с глобальным IPv6-адресом (например, IPv4 `198.51.100.10` + IPv6 `2001:db8::10`, домены `example.com` и `sub.example.com`) дополнительно идемпотентно создаются **пять** отдельных IPv6-инбаундов (2 VLESS REALITY + 2 OpenVPN раздельно для UDP и TCP + 1 TrustTunnel). **В IPv4-only режиме (без `--ipv6 enable`) эти инбаунды не создаются.**

| Тег | Протокол / транспорт | Порт | `listen` / `shareAddr` | `SubSortIndex` | Стартовый клиент (`email`) | Ссылка / профиль |
|---|---|---|---|---|---|---|
| `VLESS-REALITY-VISION-IPV6` | VLESS + TCP Vision + REALITY | TCP `20443` | `2001:db8::10` | `9` | `starter-reality-vision-v6` | `vless://<uuid>@[2001:db8::10]:20443?...` |
| `VLESS-REALITY-XHTTP-H2-IPV6` | VLESS + XHTTP `stream-up` + REALITY | TCP `20444` | `2001:db8::10` | `10` | `starter-xhttp-reality-v6` | `vless://<uuid>@[2001:db8::10]:20444?...` |
| `OPENVPN-UDP-IPV6` | OpenVPN (`openvpn-errorfree`, `udp6`, `fd00:10:8:11::/64`) | UDP `21194` | `2001:db8::10` | `11` | `starter-openvpn-udp-v6` | `.ovpn` (`proto udp6`, `remote 2001:db8::10 21194`) |
| `OPENVPN-TCP-IPV6` | OpenVPN (`openvpn-errorfree`, `tcp6-server`, `fd00:10:8:12::/64`) | TCP `21195` | `2001:db8::10` | `12` | `starter-openvpn-tcp-v6` | `.ovpn` (`proto tcp6-client`, `remote 2001:db8::10 21195`) |
| `TRUSTTUNNEL-IPV6` | TrustTunnel (`trusttunnel-endpoint v1.3.1`, `antiDpi`, `0x0F` auth key) | TCP+UDP `28444` | `2001:db8::10` | `17` | `starter-trusttunnel-v6` | `tt://?` / `.toml` (`[2001:db8::10]:28444`) |

- **Изоляция сокетов и фаервол:** `listen` привязывается к конкретному глобальному IPv6-адресу сервера (без конфликта сокетов с IPv4-инбаундами, Nginx и Hysteria2); автоматически применяются правила фаервола (`nftables` `table inet xui_work_sun`: `meta nfproto ipv6 tcp dport { 20443, 20444, 21195 } accept` и `meta nfproto ipv6 udp dport { 21194 } accept`, плюс `table inet xui_openvpn` / `table ip6 xui_openvpn_nat` для NAT66 и `net.ipv6.conf.all.forwarding=1`, а также `ufw` и `ip6tables`).
- **OpenVPN IPv6 (UDP и TCP раздельно):** каждый инбаунд использует свой `tun-ovpn-<id>`, изолированную IPv4-подсеть (`10.8.11.0/24` / `10.8.12.0/24`) и уникальную ULA IPv6-подсеть `/64` (`fd00:10:8:11::/64` / `fd00:10:8:12::/64`), `server-ipv6`, `push "route-ipv6 2000::/3"`, `push "redirect-gateway def1 ipv6 bypass-dhcp"` и IPv6 DNS (`push "dhcp-option DNS6 ..."`).
- **Нет коллизий `email` в БД и честный IPv6 в подписках:** суффикс `-v6` и уникальные `subId` исключают коллизии `UNIQUE(email)` / `UNIQUE(sub_id)` (раздельный трафик и live speed); VLESS-ссылки содержат `[2001:db8::10]:port`, а `.ovpn`-профили — `proto udp6` / `proto tcp6-client` и `remote 2001:db8::10 <port>`.

```bash
# Чистая установка с IPv6:
curl -fsSL https://raw.githubusercontent.com/greatxof/3xui-work-sun/main/quick-install.sh | sudo bash -s -- --ipv6 enable

# Обновление существующего сервера до v1.11.1 с созданием IPv6-инбаундов (идемпотентно):
curl -fsSL https://raw.githubusercontent.com/greatxof/3xui-work-sun/main/quick-install.sh | sudo bash -s -- --upgrade --version v1.11.1 --ipv6 enable

# Ручное / повторное создание через CLI:
3xui-work-sun inbound create-ipv6

# Проверка сокетов и правил фаервола на сервере:
ss -tulnp | grep -E "20443|20444|21194|21195|28444"
nft list table inet xui_work_sun
nft list table ip6 xui_openvpn_nat
```

### Дополнительные варианты запуска (`quick-install.sh`)

```bash
# Без OpenVPN (11 инбаундов при suite) или без дополнительных стартовых инбаундов (6 базовых):
curl -fsSL https://raw.githubusercontent.com/greatxof/3xui-work-sun/main/quick-install.sh | sudo bash -s -- \
  --domain example.com --sub-domain sub.example.com --no-openvpn

# Откат к последнему или указанному бэкапу:
curl -fsSL https://raw.githubusercontent.com/greatxof/3xui-work-sun/main/quick-install.sh | sudo bash -s -- --rollback --yes
```

> Переменная `GH_TOKEN` не нужна для публичного доступа; задавать её имеет смысл только опционально, если с IP-адреса сервера исчерпан анонимный rate-limit GitHub API.

### Установка напрямую через `git clone`

- **Для какого сценария подходит**: разработка, аудит исходников, локальный запуск тестов и полная сборка бинарника панели `x-ui` и frontend из исходного кода.
- **Требования**: `git`, `Python >= 3.11` (для скриптов установки, верификации и CLI `bin/3xui-work-sun` используется только стандартная библиотека — корневых `pyproject.toml` и `requirements.txt` нет), `openssl`. Для сборки панели и frontend (`scripts/build_panel.sh`): `Go 1.27.3` (pure-Go `CGO_ENABLED=0` для `linux/amd64` и `linux/arm64`, компилятор C не нужен), `Node.js >= 26.0.0` и `npm >= 11.0.0` (`panel-src/frontend/package.json`).

```bash
# Публичное клонирование по HTTPS без токенов и ключей
git clone https://github.com/greatxof/3xui-work-sun.git
cd 3xui-work-sun

# Установка зависимостей Go-бэкенда (panel-src/go.mod) и frontend (panel-src/frontend/package.json)
(cd panel-src && go mod download)
(cd panel-src/frontend && npm ci --no-audit --no-fund)

# Сборка frontend (vite build) и Linux amd64 бинарника панели -> dist/x-ui-linux-amd64
./scripts/build_panel.sh

# Развёртывание на целевом сервере Debian 13 amd64
sudo ./install.sh \
  --domain example.com \
  --sub-domain sub.example.com \
  --acme-email admin@example.com \
  --web-placeholder xonix
```

### Установка готового релиза напрямую из GitHub (без сборки)

- **Для какого сценария подходит**: развёртывание на сервере без установки Go/Node.js и компиляции на целевом узле. Проект представляет собой серверный стек с бинарником Go и системным оркестратором Debian 13, а не библиотеку для `pip install git+...` или `npm install git+...` (`panel-src/frontend/package.json` помечен `"private": true`, корневого Python-пакета нет), поэтому пакетным аналогом прямой установки из GitHub является запуск `quick-install.sh --version v1.11.1` либо ручная проверка подписанных артефактов `GitHub Releases` (`release-manifest.json`, `release-manifest.json.sig`, `SHA256SUMS`).
- **Требования**: Debian 13 (`trixie`) `amd64` или `arm64`, `Python >= 3.11`, `openssl`, `tar`, `sha256sum`, `curl` (или `gh`).

```bash
# Рекомендуемый способ: установка конкретного подписанного релиза v1.11.1 (Ed25519 + SHA-256 проверяются автоматически)
curl -fsSL https://raw.githubusercontent.com/greatxof/3xui-work-sun/v1.11.1/quick-install.sh | sudo bash -s -- \
  --version v1.11.1 \
  --domain example.com \
  --sub-domain sub.example.com \
  --acme-email admin@example.com \
  --web-placeholder xonix
```

### Установка конкретной версии (тега) или ветки

- **Для какого сценария подходит**: фиксация тега (`v1.11.1`) — для воспроизводимых production-развёртываний; ветка `main` — для получения актуальных коммитов разработки и тестовых прогонов.
- **Требования**: `git` или `curl` для загрузки архива релиза/среза.

```bash
# Клонирование конкретного релизного тега (v1.11.1)
git clone --branch v1.11.1 --depth 1 https://github.com/greatxof/3xui-work-sun.git
cd 3xui-work-sun

# Либо клонирование конкретной ветки (main)
git clone --branch main --single-branch https://github.com/greatxof/3xui-work-sun.git
cd 3xui-work-sun

# Переключение уже склонированного репозитория на тег или ветку
git fetch --tags origin
git checkout v1.11.1
# или обновление ветки разработки:
git checkout main && git pull --ff-only origin main
```

Для скачивания конкретного тега/ветки в виде исходного архива без `git clone` можно использовать прямые публичные URL GitHub (`https://github.com/greatxof/3xui-work-sun/archive/refs/tags/v1.11.1.tar.gz` и `https://github.com/greatxof/3xui-work-sun/archive/refs/heads/main.tar.gz`) без токенов и авторизации.

### Проверка установки

```bash
# 1. Проверка локального CLI, списка веб-заглушек и инсталлятора (в корне репозитория)
./bin/3xui-work-sun web --help
./bin/3xui-work-sun web list
python3 scripts/verify_release_consistency.py --local --require-signature
python3 -m unittest discover -s tests/web -p "test_*.py" -v

# 2. Проверка после развёртывания на сервере Debian 13 (под root)
sudo ./install.sh --list-placeholders
sudo python3 /opt/3xui-work-sun/scripts/verify_release_consistency.py \
  --installed --prefix /opt/3xui-work-sun --systemd-unit 3xui-work-sun.service --require-signature
```

## 2. Прямой вызов `./install.sh` (`release/universal_installer.py`)

Точка входа базового 6-inbound слоя (`./install.sh` → `release/universal_installer.py`, вызывается автоматически из `quick-install.sh`):

```bash
sudo ./install.sh \
  --domain example.com \
  --sub-domain sub.example.com \
  --acme-email admin@example.com \
  --web-placeholder xonix
```

### Основные опции

| Флаг | По умолчанию | Описание |
|---|---|---|
| `--domain` | *(обязательно)* | Основной домен (decoy, P1 Nginx TLS, закрытый путь панели) |
| `--sub-domain` | *(обязательно)* | Выделенный домен подписок (рандомизированные `/sub-<12hex>/`, `/json-<12hex>/`, `/clash/`, `/mihomo/`) |
| `--acme-email` | *(опционально)* | Email для выпуска SAN-сертификата Let's Encrypt |
| `--public-bind` | *автоопределение по A-записи DNS* | Явное указание публичного IPv4 сервера при необходимости |
| `--web-placeholder` | `xonix` | Начальная заглушка (`xonix`, `screenlab-v2`, `ekranlab-offline`, `lode-runner`, `lode-runner-mac1984`) |
| `--p0-port` / `--p3-port` | `8443` / `9443` | Порты VLESS REALITY XHTTP / Vision |
| `--wg-port` / `--wg-subnet` | `51820` / `10.89.8.0/24` | Порт и подсеть чистого WireGuard |
| `--awg-port` / `--awg-subnet` | `29177` / `10.88.32.0/24` | Порт и подсеть embedded AmneziaWG 3.1 |
| `--hy2-port` | `24443` | UDP-порт Hysteria2 v2 |
| `--panel-binary` | *авто (`dist/` или GitHub Release)* | Путь к локальному статическому бинарнику `x-ui-linux-<arch>` (`CGO_ENABLED=0`) |
| `--release-tag` | `v1.11.1` *(из манифеста)* | Тег GitHub Release для автозагрузки бинарников `x-ui`, `openvpn-errorfree` и `trusttunnel-endpoint` |
| `--no-openvpn` | выкл | Пропустить автосоздание стартового инбаунда `OpenVPN (Error-Free)` |
| `--openvpn-port` | `41194` | Предпочтительный UDP-порт для `OpenVPN (Error-Free)` |
| `--no-starter-inbounds` | выкл | Пропустить дополнительные стартовые инбаунды (`h2Flow`, `OpenVPN`, `TrustTunnel`) |
| `--no-print-credentials` | выкл | Не выводить итоговый блок с учётными данными панели |
| `--dry-run` | выкл | Проверка параметров и окружения без мутации системы |
| `--vless-only` | выкл | Legacy opt-out режим (3 VLESS + standalone `awg.service` на `/30`) |

## 3. Что выполняет установщик

1. Проверяет Debian 13 (`amd64` / `arm64` для статических бинарников, `systemd`) и политику APT-подписанных пакетов Nginx Security `1.26.3-3+deb13u11+` (`release/preview_nginx_packages.py`).
2. Загружает статический pure-Go бинарник `panel/x-ui` (`CGO_ENABLED=0`, `modernc.org/sqlite`, без `glibc`), `openvpn-errorfree` и `trusttunnel-endpoint v1.3.1` (`amd64`/`arm64`) из подписанного GitHub Release с проверкой Ed25519 и SHA-256.
3. Разворачивает `/opt/3xui-work-sun`, каталог управления `/opt/3xui-work-sun` и CLI `/usr/local/bin/3xui-work-sun`.
4. Создаёт 25-табличную SQLite БД (`24` прикладные таблицы + `sqlite_sequence`), строгий двухдоменный Nginx-конфиг (`two-domain-strict.conf.template` с терминацией TLS для панели и подписок), SAN-сертификат ACME и **все 9 базовых протоколов** (12 IPv4 инбаундов при `--trusttunnel-profile suite`, плюс 5 выделенных IPv6 инбаундов при `--ipv6 enable`).
5. Инициализирует `/var/www/3xui-work-sun/` с правами `0755` на каталоги (независимо от `umask 077`), активирует выбранную заглушку и включает `/favicon.ico → 204`.
6. Записывает `/var/lib/3xui-work-sun/installed-release.json`, проверяет `verify_release_consistency.py --installed --require-signature` и выводит полную сводку доступа (URL панели, логин, пароль, API-токен, URL подписок, путь к `.ovpn`/TrustTunnel и CLI-команды).

## 4. Деинсталляция (`uninstall.sh`, `quick-install.sh --uninstall`, `3xui-work-sun uninstall`)

Скрипт `uninstall.sh` полностью удаляет все юниты (`3xui-pro-fork`, `x-ui-openvpn@*`, `x-ui-trusttunnel@*`, `3xui-preview-renew.timer`, включая `failed`-слоты и симлинки `multi-user.target.wants`), все `nftables`-таблицы стека (`inet xui_work_sun*`, `inet xui_trusttunnel*`, `inet xui_openvpn`, `ip/ip6 xui_openvpn_nat`, `inet xui_awg*`), сетевые интерфейсы `xui-awg*`, конфиги Nginx стека и бинарники, сохраняя при этом посторонние конфиги Nginx и (по умолчанию) сертификат Let's Encrypt.

```bash
# Сухой прогон (просмотр всех действий без изменений системы):
sudo ./uninstall.sh --dry-run --purge-data --purge-acme --purge-backups

# Базовое удаление сервисов, бинарников (/opt/3xui-*) и Nginx-конфигов с сохранением данных:
sudo ./uninstall.sh --confirm-uninstall

# Полное удаление с финальным бэкапом SQLite перед переустановкой (сертификат Let's Encrypt сохраняется):
sudo ./uninstall.sh --confirm-uninstall --purge-data --confirm-purge-data

# Полное удаление включая ACME-каталог (/var/lib/3xui-preview-acme) и бэкапы (/var/backups/3xui-work-sun):
sudo ./uninstall.sh --confirm-uninstall --purge-data --confirm-purge-data --purge-acme --purge-backups

# Те же операции через обёртки quick-install.sh и CLI 3xui-work-sun:
curl -fsSL https://raw.githubusercontent.com/greatxof/3xui-work-sun/main/quick-install.sh | sudo bash -s -- --uninstall --purge-data --yes
sudo 3xui-work-sun uninstall --full --yes
```
