# SETUP.md — Инструкция по Поднятию Проекта с Нуля

Этот документ описывает пошаговую настройку среды разработки, установку зависимостей, список переменных окружения (без значений), подключение ключей подписания и проверку работоспособности всех контуров проекта `3xui-work-sun`. Главный документ проекта — [GEMINI.md](GEMINI.md). Инструкции по боевому развёртыванию на VPS см. в [DEPLOY.md](DEPLOY.md).

---

## 1. Системные зависимости

Для полноценной локальной разработки, сборки и запуска всех тестовых наборов требуются:

| Инструмент | Требуемая версия | Назначение |
|---|---|---|
| **Git** | `>= 2.34` (с поддержкой SSH commit signing) | Работа с репозиторием, подписание коммитов и тегов |
| **Python** | `3.11+` (в CI используется `3.13`, совместимо до `3.15`) | Оркестратор `release/`, `web/`, скрипты `scripts/`, утилита `tools/trusttunnel-import/import_toml_to_tt.py` и оффлайн unit-тесты |
| **Go** | `1.27.5` (см. [panel-src/go.mod](panel-src/go.mod)) | Сборка и тестирование Pure-Go бэкенда панели (`CGO_ENABLED=0`) |
| **Node.js + npm** | `Node >= 26.0.0`, `npm >= 11.0.0` (см. [panel-src/.nvmrc](panel-src/.nvmrc)) | Сборка и тестирование React 19 фронтенда (`panel-src/frontend/`) и Browser QA |
| **OpenSSL CLI** | `>= 3.0` (в Windows входит в Git for Windows) | Криптографическая проверка и подписание `Ed25519` манифестов релиза |
| **Bash** | `>= 5.0` (Linux / macOS / WSL / Git Bash) | Скрипты `scripts/build_panel.sh`, `quick-install.sh`, `install.sh` |
| **Docker** *(опционально)* | `>= 24.0` | Прогон тестов в контейнерах `debian:trixie-slim`, `ubuntu:24.04` и `ubuntu:26.04` (как в CI) |
| **SonarQube CLI** *(опционально)* | `sonarqube-cli >= 1.4` (`sonar`) | Проверка статуса `SonarQube Cloud` Quality Gate и списка замечаний |

> **Примечание по целевой серверной ОС:** Боевая установка и `SafeUpdater` поддерживают **Debian 13 (`trixie`)**, **Ubuntu 24.04 LTS (`noble`)** и **Ubuntu 26.04 LTS (`resolute`)** (`systemd`, архитектуры `amd64` и `arm64`). Разработка и прогон unit-тестов поддерживаются на Linux, macOS и Windows (PowerShell / WSL2).

---

## 2. Пошаговое поднятие среды разработки с нуля

### Шаг 1. Клонирование репозитория и настройка переводов строк
```bash
git clone https://github.com/greatxof/3xui-work-sun.git
cd 3xui-work-sun
git config core.autocrlf false
```

### Шаг 2. Установка зависимостей Go-панели (`panel-src/`)
```bash
cd panel-src
CGO_ENABLED=0 go mod download
cd ..
```

### Шаг 3. Установка зависимостей фронтенда (`panel-src/frontend/`) и Browser QA
```bash
cd panel-src/frontend
npm ci --no-audit --no-fund
cd ../..

# Опционально (только если нужно гонять Playwright Browser QA из tests/xonix/):
npm install --no-save playwright
npx playwright install chromium
```

### Шаг 4. Первичная сборка фронтенда и статики панели
Go-бэкенд встраивает фронтенд из `panel-src/internal/web/dist` через `//go:embed`. Для полной сборки выполните:
```bash
bash scripts/build_panel.sh dist
```
Если требуется только быстро прогнать Go unit-тесты без полной сборки Vite, достаточно создать минимальную заглушку `dist/index.html`:
```bash
mkdir -p panel-src/internal/web/dist
printf '<!doctype html><title>dev</title>\n' > panel-src/internal/web/dist/index.html
```

---

## 3. Необходимые переменные окружения (без значений)

Проект **не требует** создания файла `.env` для разработки и запуска тестов. Все конфигурационные параметры передаются явно через флаги CLI или стандартные переменные окружения сессии:

| Переменная окружения | Обязательность | Назначение |
|---|---|---|
| `CGO_ENABLED` | Обязательно `0` при сборке/тестах Go | Гарантирует чистую Pure-Go сборку с драйвером `modernc.org/sqlite` без `glibc` |
| `PYTHONDONTWRITEBYTECODE` | Рекомендуется (`1`) | Предотвращает засорение дерева каталогами `__pycache__` при тестовых прогонах |
| `RELEASE_TAG` | При сборке релиза (`build_panel.sh`) | Инжектируемая в `-ldflags` версия панели (например `v1.11.1`) |
| `BUILD_COMMIT` | При сборке релиза (`build_panel.sh`) | Короткий SHA коммита сборки (12 символов) |
| `BUILD_DATE` | При сборке релиза (`build_panel.sh`) | ISO-8601 дата коммита сборки |
| `XUI_VERSION` | Опционально (`quick-install.sh`) | Переопределение целевого тега релиза при установке на тестовую VM |
| `GH_TOKEN` / `GITHUB_TOKEN` | Опционально | Повышает лимит запросов к публичному GitHub API при частых скачиваниях артефактов и работе `gh release` |
| `SONAR_TOKEN` | Опционально (только для `sonar-scanner`) | Аутентификация внешнего сканера SonarCloud (для `sonar` CLI не нужна — используется OS Keychain) |

> **Запрещено** сохранять реальные токены в `.env` или конфигурационные файлы внутри репозитория (см. [SECURITY.md](SECURITY.md)).

---

## 4. Как подключить ключи подписания

### 4.1. Подключение ключа подписания Git-коммитов и тегов (SSH)
В репозитории принято подписывать все коммиты и теги по протоколу SSH (либо GPG):

1. Убедитесь, что ваша пара ключей Ed25519 находится в системном каталоге `~/.ssh/` (вне репозитория), а публичный ключ добавлен в настройках GitHub как **Signing Key**.
2. Привяжите публичный ключ в локальной конфигурации Git:
   ```bash
   git config user.name "<your-github-username>"
   git config user.email "<id>+<your-github-username>@users.noreply.github.com"
   git config gpg.format ssh
   git config user.signingkey ~/.ssh/<your_signing_key>.pub
   git config commit.gpgsign true
   git config tag.gpgsign true
   ```
3. Для локальной верификации подписей (`git log --show-signature`) добавьте свой публичный ключ в `~/.ssh/allowed_signers` и укажите:
   ```bash
   git config --global gpg.ssh.allowedSignersFile ~/.ssh/allowed_signers
   ```

### 4.2. Подключение ключа подписания релизного манифеста (`Ed25519`)
- Для **разработки, запуска тестов и обновления документации** приватный ключ релиза **не нужен** — проверка существующего манифеста использует публичный ключ [configs/release/release-signing-pub.pem](configs/release/release-signing-pub.pem).
- Для **выпуска нового релиза** или обновления файлов из секции `releaseFiles` владелец релиза передаёт путь к внешнему оффлайн-ключу Ed25519 (расположенному строго за пределами дерева репозитория):
  ```bash
  python3 scripts/generate_release_manifest.py \
    --status CANDIDATE \
    --release-tag v1.11.1 \
    --sign-key /path/outside/repo/release-signing-key.pem
  ```
  *Модуль `release/release_contract.py` автоматически заблокирует попытку подписания, если приватный ключ лежит внутри репозитория.*

---

## 5. Как проверить, что всё работает

Выполните последовательно проверочный блок команд. Все команды должны завершиться с кодом возврата `0`:

### На Linux / macOS / WSL (Bash)
```bash
# 1. Проверка чистоты репозитория и отсутствия секретов / CRLF
python3 scripts/secret_scan.py --root .

# 2. Проверка криптографической подписи текущего release-manifest.json и целостности реестра заглушек
python3 scripts/verify_release_consistency.py --local --require-signature

# 3. Smoke-проверка серверного CLI на временном каталоге без root
TMP_DIR="$(mktemp -d)"
./bin/3xui-work-sun web list --json
./bin/3xui-work-sun web set xonix --web-root "$TMP_DIR/www" --state-file "$TMP_DIR/state.json" --json
./bin/3xui-work-sun web verify --web-root "$TMP_DIR/www" --state-file "$TMP_DIR/state.json" --json
rm -rf "$TMP_DIR"

# 4. Запуск оффлайн unit-тестов Python
python3 -m unittest discover -s tests/security -p "test_*.py" -v
python3 -m unittest discover -s tests/web -p "test_*.py" -v
python3 -m unittest discover -s tests/release -p "test_*.py" -v

# 5. Проверка компиляции и тестов Go-панели (CGO_ENABLED=0)
(
  cd panel-src
  mkdir -p internal/web/dist
  test -f internal/web/dist/index.html || printf '<!doctype html><title>ok</title>\n' > internal/web/dist/index.html
  CGO_ENABLED=0 go vet ./...
  CGO_ENABLED=0 go test -count=1 ./internal/config/... ./internal/database/... ./internal/amneziawgnet/... ./internal/openvpn/... ./internal/trusttunnel/... ./internal/sub/... ./internal/web/controller/... ./internal/web/service/...
)

# 6. Проверка типизации, линтера и Vitest фронтенда
(
  cd panel-src/frontend
  npm run typecheck
  npm run lint
  npm test
)
```

### На Windows (PowerShell 5.1)
```powershell
$env:PYTHONDONTWRITEBYTECODE = "1"
python scripts/secret_scan.py --root .
python scripts/verify_release_consistency.py --local --require-signature
python -m unittest discover -s tests/security -p "test_*.py" -v
python -m unittest discover -s tests/web -p "test_*.py" -v

Push-Location panel-src
$env:CGO_ENABLED = "0"
if (-not (Test-Path internal/web/dist/index.html)) {
  New-Item -ItemType Directory -Force -Path internal/web/dist | Out-Null
  [System.IO.File]::WriteAllText((Join-Path $PWD "internal/web/dist/index.html"), "<!doctype html><title>ok</title>`n")
}
go vet ./...
go test -count=1 ./internal/config/... ./internal/database/... ./internal/amneziawgnet/... ./internal/openvpn/... ./internal/trusttunnel/... ./internal/sub/... ./internal/web/controller/... ./internal/web/service/...
Pop-Location
```

Ожидаемые маркеры успеха:
- `SECRET_SCAN_PASS: 0 findings`
- `"status": "CONSISTENT"` и `"signature_verified": true` от `verify_release_consistency.py`
- `OK` во всех тестовых пакетах Python, Go и Vitest.
