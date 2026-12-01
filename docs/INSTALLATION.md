# Установка и режимы развёртывания (`INSTALLATION.md`)

## 1. Требования к целевому серверу

- ОС: **Debian 13 (`trixie`) `amd64` (`x86_64`)** с активным `systemd` (PID 1).
- Права: `root`.
- Доступный Python 3 (`>= 3.11`, в Debian 13 штатно `3.13`).
- Два DNS-имени, указывающих на IPv4-адрес сервера (основной домен decoy/панели/P1 и отдельный домен подписок).
- Свободные порты: TCP `80`, `443`, `8443`, `9443`; UDP `51820`, `29177`, `24443`.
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

> **Важно про Nginx в Debian 13 (`release/preview_nginx_packages.py`)**: проект жёстко закреплён за пакетами Debian 13 Security версии **`1.26.3-3+deb13u11`** (`nginx`, `nginx-common`, `libnginx-mod-stream`) с проверкой SHA256. Штатный установщик автоматически скачивает и устанавливает именно эти три пакета из `deb.debian.org/debian-security`; если в системе заранее установлен Nginx другой версии, инсталлятор откажется от автоматической подмены (`fail-closed`).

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

Репозиторий проекта: `https://github.com/greatxof/3xui-work-sun.git` (публичный репозиторий, ветка по умолчанию: `main`, релизный тег: `v1.1.0`). Авторизация GitHub (`GH_TOKEN`, PAT или SSH-ключи) **не требуется**.

### Установка в одну команду (`quick-install.sh`)

```bash
# Стандартная установка 6 Inbounds:
curl -fsSL https://raw.githubusercontent.com/greatxof/3xui-work-sun/main/quick-install.sh | sudo bash -s -- \
  --domain example.com \
  --sub-domain sub.example.com \
  --acme-email admin@example.com \
  --web-placeholder xonix

# Или с переключением на Jolymmiles/Xray-core и созданием h2Flow Inbound:
curl -fsSL https://raw.githubusercontent.com/greatxof/3xui-work-sun/main/quick-install.sh | sudo bash -s -- \
  --domain example.com \
  --sub-domain sub.example.com \
  --acme-email admin@example.com \
  --core jolymmiles-h2flow \
  --with-h2flow-inbound \
  --reality-mode auto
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

- **Для какого сценария подходит**: развёртывание на сервере без установки Go/Node.js и компиляции на целевом узле. Проект представляет собой серверный стек с бинарником Go и системным оркестратором Debian 13, а не библиотеку для `pip install git+...` или `npm install git+...` (`panel-src/frontend/package.json` помечен `"private": true`, корневого Python-пакета нет), поэтому пакетным аналогом прямой установки из GitHub является загрузка подписанного релиза `GitHub Releases` с проверкой `SHA256SUMS` и Ed25519-подписи.
- **Требования**: Debian 13 (`trixie`) `amd64`, `Python >= 3.11`, `openssl`, `tar`, `sha256sum`, `curl` (или `gh`).

```bash
# Публичная загрузка подписанного релиза v1.1.0 без авторизации и проверка контрольных сумм
mkdir -p 3xui-work-sun-v1.1.0 && cd 3xui-work-sun-v1.1.0
curl -fsSLO https://github.com/greatxof/3xui-work-sun/releases/download/v1.1.0/SHA256SUMS
curl -fsSLO https://github.com/greatxof/3xui-work-sun/releases/download/v1.1.0/3xui-work-sun-installer.tar.gz
sha256sum -c --ignore-missing SHA256SUMS

# Распаковка инсталлятора, веб-заглушек и конфигурации и запуск установки
tar -xzf 3xui-work-sun-installer.tar.gz
sudo ./install.sh \
  --domain example.com \
  --sub-domain sub.example.com \
  --acme-email admin@example.com \
  --web-placeholder xonix
```

### Установка конкретной версии (тега) или ветки

- **Для какого сценария подходит**: фиксация тега (`v1.1.0`) — для воспроизводимых production-развёртываний; ветка `main` — для получения актуальных коммитов разработки и тестовых прогонов.
- **Требования**: `git` или `curl` для загрузки архива релиза/среза.

```bash
# Клонирование конкретного релизного тега (v1.1.0)
git clone --branch v1.1.0 --depth 1 https://github.com/greatxof/3xui-work-sun.git
cd 3xui-work-sun

# Либо клонирование конкретной ветки (main)
git clone --branch main --single-branch https://github.com/greatxof/3xui-work-sun.git
cd 3xui-work-sun

# Переключение уже склонированного репозитория на тег или ветку
git fetch --tags origin
git checkout v1.1.0
# или обновление ветки разработки:
git checkout main && git pull --ff-only origin main
```

Для скачивания конкретного тега/ветки в виде исходного архива без `git clone` можно использовать прямые публичные URL GitHub (`https://github.com/greatxof/3xui-work-sun/archive/refs/tags/v1.1.0.tar.gz` и `https://github.com/greatxof/3xui-work-sun/archive/refs/heads/main.tar.gz`) без токенов и авторизации.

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
  --installed --prefix /opt/3xui-pro-fork --systemd-unit 3xui-pro-fork.service --require-signature
```

## 2. Свежая установка 6 Inbounds + Web Placeholder

Точка входа: `./install.sh` → `release/universal_installer.py`:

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
| `--sub-domain` | *(обязательно)* | Выделенный домен подписок (`/sub/`, `/json/`, `/clash/`) |
| `--acme-email` | *(опционально)* | Email для выпуска SAN-сертификата Let's Encrypt |
| `--public-bind` | *автоопределение по A-записи DNS* | Явное указание публичного IPv4 сервера при необходимости |
| `--web-placeholder` | `xonix` | Начальная заглушка (`xonix`, `screenlab-v2`, `ekranlab-offline`, `lode-runner`, `lode-runner-mac1984`) |
| `--p0-port` / `--p3-port` | `8443` / `9443` | Порты VLESS REALITY XHTTP / Vision |
| `--wg-port` / `--wg-subnet` | `51820` / `10.89.8.0/24` | Порт и подсеть чистого WireGuard |
| `--awg-port` / `--awg-subnet` | `29177` / `10.88.32.0/24` | Порт и подсеть embedded AmneziaWG 3.1 |
| `--hy2-port` | `24443` | UDP-порт Hysteria2 v2 |
| `--panel-binary` | *авто (`dist/` или GitHub Release `v1.1.0`)* | Путь к локальному бинарнику `x-ui-linux-amd64` (`H01`) |
| `--release-tag` | `v1.1.0` | Тег GitHub Release для автозагрузки бинарника `H01` |
| `--no-print-credentials` | выкл | Не выводить итоговый блок с учётными данными панели |
| `--dry-run` | выкл | Проверка параметров и окружения без мутации системы |
| `--vless-only` | выкл | Legacy opt-out режим (3 VLESS + standalone `awg.service` на `/30`) |

## 3. Что выполняет установщик

1. Проверяет Debian 13 `x86_64`, systemd и pinned-пакеты Nginx Security (`release/preview_nginx_packages.py`).
2. Автоматически подготавливает стек закреплённых компонентов и пропатченный бинарник `panel/x-ui` (`3.11.0-work-sun`, `H01`) с проверкой SHA256 (из `--panel-binary`, `./dist/x-ui-linux-amd64`, `gh release` или GitHub API через токен/учётные данные `git`).
3. Разворачивает бинарники `/opt/3xui-pro-fork`, каталог управления `/opt/3xui-work-sun` и CLI `/usr/local/bin/3xui-work-sun`.
4. Создаёт 25-табличную SQLite БД, строгий двухдоменный Nginx-конфиг (`two-domain-strict.conf.template`), SAN-сертификат ACME и 6 управляемых inbounds.
5. Инициализирует `/var/www/3xui-work-sun/` с правами `0755` на каталоги (независимо от `umask 077`), активирует выбранную заглушку и включает `/favicon.ico → 204`.
6. Записывает `/var/lib/3xui-work-sun/installed-release.json`, запускает проверку `verify_release_consistency.py --installed --require-signature` и выводит полную сводку доступа (URL панели, логин, пароль, API-токен, URL подписок, веб-заглушка и порты 6 протоколов).

## 4. Деинсталляция (`uninstall.sh`)

```bash
# Базовое удаление сервисов, бинарников (/opt/3xui-*) и Nginx-конфигов с сохранением данных
sudo ./uninstall.sh --confirm-uninstall

# Полное удаление с финальным бэкапом SQLite перед переустановкой (сертификат Let's Encrypt сохраняется для повторного использования)
sudo ./uninstall.sh --confirm-uninstall --purge-data --confirm-purge-data

# Полное удаление включая ACME-каталог (/var/lib/3xui-preview-acme)
sudo ./uninstall.sh --confirm-uninstall --purge-data --confirm-purge-data --purge-acme
```
