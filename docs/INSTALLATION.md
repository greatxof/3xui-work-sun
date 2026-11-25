# Установка и режимы развёртывания (`INSTALLATION.md`)

## 1. Требования к целевому серверу

- ОС: **Debian 13 (`trixie`) `amd64` (`x86_64`)** с активным `systemd` (PID 1).
- Права: `root`.
- Доступный Python 3 (`>= 3.11`, в Debian 13 штатно `3.13`).
- Два DNS-имени, указывающих на IPv4-адрес сервера (основной домен decoy/панели/P1 и отдельный домен подписок).
- Свободные порты: TCP `80`, `443`, `8443`, `9443`; UDP `51820`, `29177`, `24443`.

## Установка из GitHub

Репозиторий проекта: `https://github.com/greatxof/3xui-work-sun.git` (ветка по умолчанию: `main`, текущий релизный тег: `v1.0.0`).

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
| `--web-placeholder` | `xonix` | Начальная заглушка (`xonix`, `screenlab-v2`, `ekranlab-offline`, `lode-runner`, `lode-runner-mac1984`) |
| `--p0-port` / `--p3-port` | `8443` / `9443` | Порты VLESS REALITY XHTTP / Vision |
| `--wg-port` / `--wg-subnet` | `51820` / `10.89.8.0/24` | Порт и подсеть чистого WireGuard |
| `--awg-port` / `--awg-subnet` | `29177` / `10.88.32.0/24` | Порт и подсеть embedded AmneziaWG 3.1 |
| `--hy2-port` | `24443` | UDP-порт Hysteria2 v2 |
| `--dry-run` | выкл | Проверка параметров и окружения без мутации системы |
| `--vless-only` | выкл | Legacy opt-out режим (3 VLESS + standalone `awg.service` на `/30`) |

## 3. Что выполняет установщик

1. Проверяет Debian 13 `x86_64`, systemd и pinned-пакеты Nginx Security (`release/preview_nginx_packages.py`).
2. Разворачивает бинарники `/opt/3xui-pro-fork` и каталог управления `/opt/3xui-work-sun` + CLI `/usr/local/bin/3xui-work-sun`.
3. Создаёт 25-табличную SQLite БД, строгий двухдоменный Nginx-конфиг (`two-domain-strict.conf.template`), SAN-сертификат ACME и 6 управляемых inbounds.
4. Инициализирует `/var/www/3xui-work-sun/` с правами `0755` на каталоги (независимо от `umask 077`), активирует выбранную заглушку и включает `/favicon.ico → 204`.
5. Записывает `/var/lib/3xui-work-sun/installed-release.json` и верифицирует установку.

## 4. Деинсталляция (`uninstall.sh`)

```bash
# Базовое удаление сервисов и системных файлов с сохранением бэкапов данных
sudo ./uninstall.sh

# Полное удаление (требует явного подтверждения)
sudo ./uninstall.sh --purge --confirm-purge
```
