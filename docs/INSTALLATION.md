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
- **`git`**, **`gh`**: работа с приватным репозиторием GitHub и загрузка подписанных релизов.

> **Важно про Nginx в Debian 13 (`release/preview_nginx_packages.py`)**: проект жёстко закреплён за пакетами Debian 13 Security версии **`1.26.3-3+deb13u11`** (`nginx`, `nginx-common`, `libnginx-mod-stream`) с проверкой SHA256. Штатный установщик автоматически скачивает и устанавливает именно эти три пакета из `deb.debian.org/debian-security`; если в системе заранее установлен Nginx другой версии, инсталлятор откажется от автоматической подмены (`fail-closed`).

### 1.2. Зависимости для сборки панели и frontend из исходников (опционально)

Требуются только при локальной пересборке бинарника `x-ui` и frontend (`./scripts/build_panel.sh`); для установки из готового релиза не нужны:

```bash
# Базовый toolchain C/Make (для CGO_ENABLED=1 и mattn/go-sqlite3 в panel-src/go.mod)
sudo apt-get install -y --no-install-recommends build-essential
```

- **`build-essential`** (`gcc`, `libc6-dev`, `make`): сборка Go-бэкенда с `CGO_ENABLED=1` и опциональная пересборка утилит `awg` (`release/distribution/build/build_pinned.sh`).
- **`Go 1.27.3`** (`panel-src/go.mod`): если версия `golang` в штатных репозиториях ниже `1.27.3`, установите официальный tar-архив `go1.27.3.linux-amd64.tar.gz` с `go.dev/dl` в `/usr/local/go`.
- **`Node.js >= 26.0.0` и `npm >= 11.0.0`** (`panel-src/frontend/package.json`): сборка Vite 8 + React 19 + Ant Design 6 (`npm ci --no-audit --no-fund && npm run build`).

### 1.3. Пакеты для сетевой диагностики и E2E-проверок (опционально)

```bash
sudo apt-get install -y --no-install-recommends wireguard-tools dnsutils iputils-ping
```

Используются для клиентских и диагностических проверок (`wg` в `tests/protocols/wireguard/`, `dig` и `ping -M do` в `scripts/mtu_pqtls_matrix.py`).

## Установка из GitHub

Репозиторий проекта: `https://github.com/greatxof/3xui-work-sun.git` (приватный репозиторий, ветка по умолчанию: `main`, текущий релизный тег: `v1.0.0`).

### Подключение к закрытому репозиторию GitHub

Поскольку репозиторий `greatxof/3xui-work-sun` является приватным, перед клонированием, обновлением или загрузкой релиза необходимо настроить один из трёх способов аутентификации (ключи и токены **никогда** не сохраняются в дерево репозитория):

1. **Через SSH Deploy Key / SSH-ключ Ed25519 (рекомендуется для серверов)**
   - **Сценарий**: постоянный доступ для `git clone`, `git fetch`/`git pull`, переключения тегов/веток на сервере (Deploy Key с правами *Read-only*; *Allow write access* включайте только на рабочей машине, откуда выполняется `git push`).

```bash
# 1. Генерация отдельного ключа (без перезаписи основного id_ed25519)
mkdir -p ~/.ssh && chmod 0700 ~/.ssh
ssh-keygen -t ed25519 -C "work-sun-deploy" -f ~/.ssh/id_ed25519_work_sun

# 2. Выведите публичный ключ и добавьте его в GitHub:
# Repo -> Settings -> Deploy keys -> Add deploy key (или в Settings -> SSH keys вашего аккаунта)
cat ~/.ssh/id_ed25519_work_sun.pub

# 3. Зафиксируйте alias в ~/.ssh/config
cat <<'EOF' >> ~/.ssh/config
Host github.com-work-sun
  HostName github.com
  User git
  IdentityFile ~/.ssh/id_ed25519_work_sun
  IdentitiesOnly yes
EOF
chmod 0600 ~/.ssh/config

# 4. Проверка подключения и клонирование
ssh -T git@github.com-work-sun
git clone git@github.com-work-sun:greatxof/3xui-work-sun.git
```

2. **Через GitHub CLI (`gh`, рекомендуется для загрузки релизов `v1.0.0`, CI и HTTPS Git)**
   - **Сценарий**: загрузка артефактов из `GitHub Releases`, просмотр статусов Actions (`gh run list`) и прозрачная HTTPS-аутентификация `git`.

```bash
# Интерактивная авторизация (выберите GitHub.com -> HTTPS -> Login with web browser или токен)
gh auth login
# Либо передача токена через переменную окружения без попадания в аргументы ps:
printf '%s\n' "$GH_TOKEN" | gh auth login --with-token

# Настройка Git credential helper и проверка активного аккаунта
gh auth setup-git
gh auth status

# Основные операции после подключения
gh repo clone greatxof/3xui-work-sun
gh release download v1.0.0 --repo greatxof/3xui-work-sun
gh run list --repo greatxof/3xui-work-sun --limit 5
```

3. **Через Fine-Grained Personal Access Token (PAT) по HTTPS (для автоматизации без `gh`)**
   - **Сценарий**: минимальный доступ только к одному репозиторию `greatxof/3xui-work-sun` (права *Contents: Read-only* для установки и скачивания релизов; *Contents: Read and write* только при необходимости `git push`).

```bash
# Не записывайте токен в URL в .git/config — передавайте его через окружение на время операции
export GITHUB_TOKEN="<fine-grained-token>"

git -c http.extraheader="AUTHORIZATION: bearer ${GITHUB_TOKEN}" \
  clone https://github.com/greatxof/3xui-work-sun.git

# Загрузка релизного тега или файла без клонирования
curl -fsSL -H "Authorization: Bearer ${GITHUB_TOKEN}" \
  -L https://github.com/greatxof/3xui-work-sun/archive/refs/tags/v1.0.0.tar.gz \
  -o 3xui-work-sun-v1.0.0.tar.gz

unset GITHUB_TOKEN
```

| Операция | SSH (`github.com-work-sun`) | HTTPS (`gh auth setup-git` / PAT) |
|---|---|---|
| Клонирование | `git clone git@github.com-work-sun:greatxof/3xui-work-sun.git` | `gh repo clone greatxof/3xui-work-sun` |
| Получение обновлений | `git pull --ff-only origin main` | `git pull --ff-only origin main` |
| Переход на релизный тег | `git fetch --tags origin && git checkout v1.0.0` | `git fetch --tags origin && git checkout v1.0.0` |
| Скачивание релиза `v1.0.0` | Через `gh` или `curl` с PAT | `gh release download v1.0.0 --repo greatxof/3xui-work-sun` |
| Публикация изменений (write) | `git push origin main` *(требует write Deploy Key / аккаунт)* | `git push origin main` *(требует scope `repo` + `workflow`)* |

### Установка напрямую через `git clone`

- **Для какого сценария подходит**: разработка, аудит исходников, локальный запуск тестов и полная сборка бинарника панели `x-ui` и frontend из исходного кода.
- **Требования**: `git`, `Python >= 3.11` (для скриптов установки, верификации и CLI `bin/3xui-work-sun` используется только стандартная библиотека — корневых `pyproject.toml` и `requirements.txt` нет), `openssl`. Для сборки панели и frontend (`scripts/build_panel.sh`): `Go 1.27.3` (`panel-src/go.mod`), C-компилятор (`gcc` / libc-dev для `CGO_ENABLED=1` и `mattn/go-sqlite3`), `Node.js >= 26.0.0` и `npm >= 11.0.0` (`panel-src/frontend/package.json`).

```bash
# Клонирование репозитория и переход в рабочую директорию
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
- **Требования**: Debian 13 (`trixie`) `amd64`, `Python >= 3.11`, `openssl`, `tar`, `sha256sum`, авторизованный GitHub CLI `gh` (репозиторий приватный).

```bash
# Загрузка подписанного релиза v1.0.0 и проверка контрольных сумм
mkdir -p 3xui-work-sun-v1.0.0 && cd 3xui-work-sun-v1.0.0
gh release download v1.0.0 --repo greatxof/3xui-work-sun
sha256sum -c SHA256SUMS

# Распаковка инсталлятора, веб-заглушек и конфигурации и запуск установки
tar -xzf 3xui-work-sun-installer.tar.gz
sudo ./install.sh \
  --domain example.com \
  --sub-domain sub.example.com \
  --acme-email admin@example.com \
  --web-placeholder xonix
```

### Установка конкретной версии (тега) или ветки

- **Для какого сценария подходит**: фиксация тега (`v1.0.0`) — для воспроизводимых production-развёртываний; ветка `main` — для получения актуальных коммитов разработки и тестовых прогонов.
- **Требования**: `git` (или `gh` / `curl` для загрузки архива релиза/среза).

```bash
# Клонирование конкретного релизного тега (v1.0.0)
git clone --branch v1.0.0 --depth 1 https://github.com/greatxof/3xui-work-sun.git
cd 3xui-work-sun

# Либо клонирование конкретной ветки (main)
git clone --branch main --single-branch https://github.com/greatxof/3xui-work-sun.git
cd 3xui-work-sun

# Переключение уже склонированного репозитория на тег или ветку
git fetch --tags origin
git checkout v1.0.0
# или обновление ветки разработки:
git checkout main && git pull --ff-only origin main
```

Для скачивания конкретного тега/ветки в виде исходного архива без `git clone` можно использовать URL архивов GitHub (`.../archive/refs/tags/v1.0.0.tar.gz` и `.../archive/refs/heads/main.tar.gz` с авторизацией для приватного репозитория) или `gh release download v1.0.0 --repo greatxof/3xui-work-sun`.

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
| `--panel-binary` | *авто (`dist/` или GitHub Release `v1.0.0`)* | Путь к локальному бинарнику `x-ui-linux-amd64` (`H01`) |
| `--release-tag` | `v1.0.0` | Тег GitHub Release для автозагрузки бинарника `H01` |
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
