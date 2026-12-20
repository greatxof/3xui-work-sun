# GEMINI.md — Главный Handoff-документ и Источник Правил Проекта

> **ВНИМАНИЕ СЛЕДУЮЩЕМУ АГЕНТУ:** Этот файл является главным источником правил, актуального состояния проекта и регламента передачи смены между аккаунтами Antigravity. Перед выполнением любых команд, правок кода или деплоя ты **ОБЯЗАН** полностью прочитать `GEMINI.md` и связанные профильные документы из раздела [Связанные обязательные документы](#связанные-обязательные-документы).

---

## 1. Краткое описание проекта

- **Название и репозиторий:** `3xui-work-sun` (`https://github.com/greatxof/3xui-work-sun`) — независимый публичный репозиторий (не GitHub fork), полностью очищенный от спонсорских вставок, телеметрии апстрима и приватных инфраструктурных данных.
- **Назначение:** Автономный, защищённый (`production-hardened`) серверный VPN/Proxy-стек для **Debian 13 (`trixie`, `systemd`, `amd64` и `arm64`)**, разворачиваемый одной командой (`quick-install.sh`). Объединяет кастомизированную панель `3x-ui`, ядро `Jolymmiles/Xray-core` (с поддержкой `h2Flow` / `h2mux`) и `upstream`, строгий двухдоменный `Nginx` + ACME SAN TLS + Self-Steal decoy, 5 автономных HTML5 веб-заглушек, **9 базовых стартовых протоколов «из коробки»** (включая `OpenVPN (Error-Free)` и `TrustTunnel`) и **5 выделенных IPv6-инбаундов** в режиме Dual-Stack (`--ipv6 enable`), а также лёгкий режим транзитного ретранслятора (`--role ru-relay`).
- **Технологический стек:**
  - **Backend панели (`panel-src/`):** Go `1.27.3`, `CGO_ENABLED=0`, Pure-Go драйвер `modernc.org/sqlite` (статические ELF64-бинарники `linux/amd64` и `linux/arm64` без зависимости от `glibc`), встроенный `amneziawg-go v3.1.20260828`, gRPC управление Xray, системные менеджеры `openvpn-errorfree` (`internal/openvpn/`) и `trusttunnel-endpoint v1.3.1` (`internal/trusttunnel/`), планировщик `roscomvpn-routing` и генератор подписок (`internal/sub/`).
  - **Frontend панели (`panel-src/frontend/`):** React 19, TypeScript 7, Ant Design 6, Vite 8, Zod 4, TanStack Query 5, `oxlint` / `oxfmt`, `vitest`.
  - **Оркестратор, установщик и CLI (`release/`, `bin/3xui-work-sun`, `quick-install.sh`):** Python 3.11–3.15 (стандартная библиотека, fail-closed проверка путей и транзакционные журналы `H01–H05`) + POSIX/Bash-скрипты.
  - **Веб-заглушки (`web/`):** Менеджер атомарного symlink-переключения и 5 однофайловых автономных HTML5-приложений (`xonix`, `screenlab-v2`, `ekranlab-offline`, `lode-runner`, `lode-runner-mac1984`) с нулевыми внешними запросами.
  - **Криптография релизов:** Отсоединённая подпись `Ed25519` (`release-manifest.json` + `release-manifest.json.sig`) с проверкой по публичному ключу `configs/release/release-signing-pub.pem` и SHA-256 всех бинарных компонентов.
- **Структура репозитория:**
  - `panel-src/` — исходный код Go-панели `x-ui` и React-фронтенда (`panel-src/frontend/`).
  - `release/` — Python-модули установщика, `SafeUpdater`, провижининга протоколов (IPv4/IPv6), откатов и CLI `work_sun_cli.py`.
  - `bin/3xui-work-sun` — единая точка входа серверного CLI.
  - `web/` — менеджер и реестр 5 HTML5 веб-заглушек (`web/placeholders/registry.json`).
  - `configs/` — шаблоны `Nginx`, `systemd`-юниты и публичный ключ релизов `configs/release/release-signing-pub.pem`.
  - `scripts/` — сборка панели (`build_panel.sh`), генерация и проверка манифеста релиза, сканер секретов (`secret_scan.py`), матрица MTU/PQ-TLS.
  - `tools/trusttunnel-import/` — автономные клиентские утилиты офлайн-импорта профилей TrustTunnel (`TLV v2` `tt://?`) для Android (`import-tt.html`) и Windows (`import_toml_to_tt.py`, `import-tt.ps1`).
  - `tests/` — модульные, интеграционные, протокольные, recovery, security и Playwright-тесты.
  - `docs/` — углублённая эксплуатационная документация, спецификации протоколов и отчёты `H01–H05`.
  - `.github/workflows/` — 4 конвейера CI/CD (`core-ci.yml`, `web-placeholders-ci.yml`, `release-verify.yml`, `build-release.yml`).

---

## 2. Связанные обязательные документы

Все ключевые регламенты проекта вынесены в корневые файлы репозитория. Каждый агент обязан сверяться с ними по профилю задачи:

1. [AGENTS.md](AGENTS.md) — входная точка маршрутизации правил для всех ИИ-агентов (ссылается на этот документ).
2. [SECURITY.md](SECURITY.md) — политика безопасности, правила работы с секретами, хранение ключей (без значений), подписание коммитов/релизов и реагирование на инциденты.
3. [SonarQube.md](SonarQube.md) — команды анализа `SonarQube Cloud`, локальная конфигурация, обязательные Quality Gates, метрики и история исправлений.
4. [SETUP.md](SETUP.md) — пошаговое развёртывание среды разработки с нуля, зависимости, переменные окружения и подключение ключей подписания.
5. [ARCHITECTURE.md](ARCHITECTURE.md) — архитектура процессов и сети, ответственность модулей, потоки данных и неизменяемые технические инварианты.
6. [DECISIONS.md](DECISIONS.md) — журнал архитектурных и технических решений (ADR) с причинами и последствиями.
7. [CONTRIBUTING.md](CONTRIBUTING.md) — правила работы с ветками, конвенции коммитов, оформление PR, код-ревью и стандарты кодирования.
8. [TESTING.md](TESTING.md) — запуск всех видов тестов (Python, Go, Frontend, Playwright, QEMU VM), требования к покрытию и предкоммитный чек-лист.
9. [DEPLOY.md](DEPLOY.md) — описание окружений, выпуск подписанных релизов, деплой на VPS, CI/CD, переменные деплоя, откат и риски.

Дополнительная справочная документация для операторов серверов расположена в [README.md](README.md), [CHANGELOG.md](CHANGELOG.md) и каталоге [docs/](docs/).

---

## 3. Текущее состояние проекта (Handoff — смена `2026-12-20` / ветка `feat/v1.12.0-unified-work-sun`)

- **Актуальная ветка:** `feat/v1.12.0-unified-work-sun` (подготовка релиза `v1.12.0`, `ADR-025`).
- **Последний опубликованный и подписанный релиз в `main`:** `v1.11.1` (для `v1.12.0` подготовлены все изменения кода, тестов и документации; осталось переподписать `release-manifest.json` оффлайн-ключом Ed25519 и выпустить тег `v1.12.0` по [DEPLOY.md](DEPLOY.md)).
- **Что сделано в текущей смене (`v1.12.0`, `ADR-025`):**
  1. **Полное устранение зависимости от `3xui-pro-fork` во всех слоях ОС:** удалены `release/3xui-pro-fork*.service`; весь стек консолидирован в `/opt/3xui-work-sun/`, `/var/lib/3xui-work-sun/`, `/var/log/3xui-work-sun/`, `/var/www/3xui-work-sun/` (`active` + `decoy/`), `/var/backups/3xui-work-sun/`, `/etc/nginx/conf.d/3xui-work-sun-preview.conf` и единую службу `3xui-work-sun.service` (`configs/systemd/3xui-work-sun.service` переведена на `XUI_DB_FOLDER=/var/lib/3xui-work-sun`).
  2. **Транзакционный авто-мигратор `release/host_migration.py`:** при `quick-install.sh --upgrade` на серверах `<= v1.11.1` выполняется резервный снапшот, перенос БД/state/Nginx/Certbot renewal (`webroot_path` и `flock`) в `3xui-work-sun`, переключение на `3xui-work-sun.service`, авто-откат при ошибке и полная зачистка всех legacy-путей `3xui-pro-fork` после проверки здоровья.
  3. **Единый стандарт именования клиентов (`starter-*`):** все стартовые и каскадные клиенты приведены к единому формату `starter-<протокол>[-v6]` (`starter-vless-xhttp-tls`, `starter-vless-xhttp-h2flow`, `starter-vless-reality-vision`, `starter-vless-reality-xhttp`, `starter-hysteria2`, `starter-amneziawg`, `starter-wireguard`, `starter-openvpn`, `starter-tt-*`, `starter-*-v6`, `starter-cascade-<slug>-*`), добавлены заголовки TrustTunnel Suite в `vps_geo_remark.py`, а при `--upgrade` старые системные имена (`preview-P0/P1/P3`, `h2flow-client`, `starter-amneziawg31`, `starter-reality-vision-v6`, `starter-xhttp-reality-v6`) автоматически мигрируются с полным сохранением `UUID`, ключей, `subId` и счётчиков трафика.
  4. **Интерактивный цветной TUI-инсталлятор, финальная сводная таблица и `3xui-work-sun info`:** добавлен `release/install_ui.py` и TUI-движок прогресса в `quick-install.sh` (баннер, живая шкала `[████████░░░░] %`, спиннер, тайминги `✔`, запись шума в `/var/log/3xui-work-sun/install.log` `0600`, флаг `--verbose`, полная Unicode-таблица в конце установки со всеми 12/17+ протоколами и сохранением карточки доступа в `/root/3xui-work-sun-access.txt` `0600` + CLI `3xui-work-sun info`).
  5. **Автотесты:** добавлены `tests/release/test_host_migration.py` и `tests/release/test_install_ui_and_summary.py`, обновлены регрессионные тесты; проверены Go-тесты (`CGO_ENABLED=0`), `bash -n`, `secret_scan.py` и эталонный контейнер Debian 13.

### 3.2. Что незавершено / в работе
- Для финального выпуска `v1.12.0` в `main` осталось перегенерировать и подписать `release-manifest.json` внешним оффлайн-ключом `Ed25519` (`scripts/generate_release_manifest.py --status CANDIDATE --release-tag v1.12.0 --sign-key ...`) и провести двухфазный релиз по [DEPLOY.md](DEPLOY.md).

### 3.3. Известные баги, ограничения и техдолг
1. **Ложные срабатывания `S1313` (Hardcoded IP) в New Code (`8` замечаний `MINOR` / `LOW`):** В `panel-src/internal/openvpn/types.go` и `release/preview_ipv6_inbounds.py` анализатор отмечает дефолтные RFC 1918 / ULA подсети туннелей (`10.8.11.0`, `10.8.12.0`) и публичные DNS-резолверы (`1.1.1.1`, `8.8.8.8`, `2606:4700:4700::1111`, `2001:4860:4860::8888`). На прохождение Quality Gate не влияют, но требуют либо вынесения в именованные константы/конфиг, либо статуса `Accepted` в UI SonarCloud.
2. **Ложные срабатывания `json:S6418` в `release-manifest.json`:** Ключ `"scripts/secret_scan.py"` с 64-символьным SHA-256 хешем воспринимается эвристикой JSON-сканера как потенциальный захардкоженный секрет в Overall Code (можно исключить `release-manifest.json` из правила `json:S6418` в настройках SonarCloud).
3. **Исторический техдолг в `panel-src/` (Overall Code):** В кодовой базе объёмом ~414k NCLOC числятся исторические замечания от базового дерева `3x-ui` (при этом все новые изменения проходят строгий Clean as You Code `0 Bugs / 0 Vulnerabilities`).
4. **Удаление non-relay клиентов (`WIREGUARD` / `HYSTERIA2`):** Использует штатный отложенный reconcile-рестарт Xray (~30 секунд), тогда как `AMNEZIAWG-3.1` работает полностью без рестарта (`H01` zero-downtime hot gRPC reconcile).
5. **Веб-заглушка `ekranlab-offline` на экране `320×568`:** Имеет горизонтальный скролл `28px` (`scrollWidth=348`). Оставлено намеренно ради побайтовой неизменности оригинального однофайлового HTML5-ресурса и его SHA-256 (`ADR-005`).

### 3.4. Важные принятые решения
- Полный реестр решений с датами, причинами и последствиями ведётся в [DECISIONS.md](DECISIONS.md).
- Ключевые инварианты последних смен:
  - Режим IPv6 Dual-Stack создаёт 5 отдельных выделенных инбаундов (`SubSortIndex` `9..12` и `17` для `TRUSTTUNNEL-IPV6`) с явной привязкой `listen` к глобальному IPv6 хоста и уникальными клиентами `*-v6` / отдельными `subId`, не затрагивая IPv4-only установки.
  - Любое изменение файлов, перечисленных в секциях `releaseFiles` и `webPlaceholders` (включая 5 файлов `web/placeholders/*/README.md`) файла `release-manifest.json`, **требует перегенерации и переподписания** `release-manifest.json` оффлайн-ключом Ed25519; документация `*.md` в корне и `docs/` в манифест не входит и не ломает подпись текущего релиза.
  - Файл `sonar-project.properties` внесён в `.gitignore`, чтобы исключить случайный коммит локальных путей или токенов агентов.

### 3.5. Что следующий агент должен сделать в первую очередь (приоритетный список)
1. **Прочитать контекст смены:** Ознакомиться с `GEMINI.md`, `SECURITY.md`, `ARCHITECTURE.md`, `DEPLOY.md` и `SonarQube.md`, проверить `git status`, `git log -n 5` и убедиться в чистоте рабочего дерева.
2. **Проверить окружение и тесты перед началом новых задач:** Запустить `python scripts/secret_scan.py --root .` и `python scripts/verify_release_consistency.py --local --require-signature`, а также проверить статус Quality Gate через `sonar quality-gate status -p greatxof_3xui-work-sun --branch main --format json`.
3. **Закрыть мелкий техдолг `S1313` / `json:S6418` при следующем цикле правок кода:** При следующей модификации `release/preview_ipv6_inbounds.py` или `panel-src/internal/openvpn/types.go` устранить или задокументировать срабатывания `S1313`, а для `release-manifest.json` настроить узкое исключение правила `json:S6418` в SonarCloud.
4. **При работе над новыми фичами `v1.11.2+` / `v1.12.0`:** Строго соблюдать двухэтапный конвейер релиза (см. [DEPLOY.md](DEPLOY.md)) и не модифицировать файлы из `releaseFiles` без наличия доступа к оффлайн-ключу подписи релиза либо без явного согласования выпуска нового тега.
5. **По завершении своей смены:** Выполнить обязательный протокол передачи смены (раздел 6 ниже).

---

## 4. Основные команды проекта

```bash
# 1. Сканирование репозитория на секреты, приватные ключи, БД, пути ОС и CRLF
python3 scripts/secret_scan.py --root .

# 2. Проверка криптографической целостности манифеста релиза (Ed25519 + SHA-256)
python3 scripts/verify_release_consistency.py --local --require-signature

# 3. Запуск всех Python-тестов (offline)
for s in tests/web tests/recovery tests/security tests/protocols tests/release tests/integration; do
  python3 -m unittest discover -s "$s" -p "test_*.py" -v
done

# 4. Запуск проверок и тестов Go-панели (Pure-Go SQLite, CGO_ENABLED=0)
cd panel-src && CGO_ENABLED=0 go vet ./... && CGO_ENABLED=0 go test -count=1 ./internal/config/... ./internal/database/... ./internal/amneziawgnet/... ./internal/openvpn/... ./internal/trusttunnel/... ./internal/sub/... ./internal/web/controller/... ./internal/web/service/...

# 5. Проверки и тесты фронтенда панели
cd panel-src/frontend && npm run typecheck && npm run lint && npm test

# 6. Полная сборка фронтенда и статических бинарников панели (linux/amd64 и linux/arm64)
bash scripts/build_panel.sh dist

# 7. Проверка статуса Quality Gate в SonarQube Cloud
sonar quality-gate status -p greatxof_3xui-work-sun --branch main --format json
```

*(В Windows PowerShell вместо `python3` и циклов `bash` используйте `python` и соответствующие командлеты PowerShell — см. примеры в [TESTING.md](TESTING.md) и [SETUP.md](SETUP.md)).*

---

## 5. Правила работы с Git

1. **Ветки:**
   - `main` — защищённая релизная ветка; в любой момент времени обязана проходить `secret_scan.py`, `verify_release_consistency.py --local --require-signature`, все тесты CI и `SonarQube Cloud` Quality Gate.
   - Для крупных доработок создавайте тематические ветки: `feat/<topic>`, `fix/<topic>`, `chore/<topic>`, `docs/<topic>`, `release/vX.Y.Z`.
   - Запрещены `git push --force` в `main` и переписывание опубликованных тегов `v*`.
2. **Коммиты и подписание:**
   - Сообщения коммитов оформляются по **Conventional Commits**: `feat(openvpn): ...`, `fix(ipv6): ...`, `chore(release): ...`, `docs(handoff): ...`.
   - В репозитории включено **обязательное криптографическое подписание коммитов и тегов** (`commit.gpgsign=true`, `tag.gpgsign=true`, `gpg.format=ssh` либо GPG — см. [SECURITY.md](SECURITY.md) и [SETUP.md](SETUP.md)). Не отключайте `--no-gpg-sign` без явного указания владельца проекта.
3. **Гигиена индекса:**
   - Все текстовые файлы коммитятся строго в `UTF-8` без BOM и с окончаниями строк `LF` (`\n`) — контролируется `.gitattributes` и `scripts/secret_scan.py`.
   - Запрещено добавлять в индекс реальные домены/IP серверов (используйте только RFC-заглушки `example.com`, `198.51.100.10`, `2001:db8::10`), локальные пути рабочей станции, `.env`, `*.db`, `*.ovpn`, `*.key`, `*.pem` (кроме публичного `configs/release/release-signing-pub.pem`).

---

## 6. Обязательный процесс передачи смены (Shift Handoff Protocol)

Работа над проектом ведётся в режиме непрерывной передачи смены между аккаунтами Antigravity. Нарушение этого протокола запрещено:

1. **В конце каждой смены завершающий агент ОБЯЗАН обновить все файлы из обязательного списка в корне репозитория:**
   - `GEMINI.md` (актуализировать секцию текущего состояния, список сделанного, баги/техдолг, решения и приоритеты для следующей смены)
   - `SECURITY.md`
   - `SonarQube.md`
   - `SETUP.md`
   - `ARCHITECTURE.md`
   - `DECISIONS.md`
   - `CONTRIBUTING.md`
   - `TESTING.md`
   - `DEPLOY.md`
   - `AGENTS.md` (поддерживать явную ссылку на `GEMINI.md` как главный источник правил)
2. **Проверить отсутствие секретов и зафиксировать изменения:**
   - Выполнить `python scripts/secret_scan.py --root .` и `python scripts/verify_release_consistency.py --local --require-signature`.
   - Создать подписанный коммит с осмысленным сообщением и отправить его в удалённый репозиторий (`git push origin <branch>`).
3. **При старте новой смены принимающий агент ОБЯЗАН:**
   - В первую очередь прочитать `GEMINI.md` и все связанные корневые файлы из раздела 2.
   - Сверить `git status` / `git log` с описанием handoff и приступить к выполнению приоритетного списка задач из раздела 3.5.
