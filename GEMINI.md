# GEMINI.md — Главный Handoff-документ и Источник Правил Проекта

> **ВНИМАНИЕ СЛЕДУЮЩЕМУ АГЕНТУ:** Этот файл является главным источником правил, актуального состояния проекта и регламента передачи смены между аккаунтами Antigravity. Перед выполнением любых команд, правок кода или деплоя ты **ОБЯЗАН** полностью прочитать `GEMINI.md` и связанные профильные документы из раздела [Связанные обязательные документы](#связанные-обязательные-документы).

---

## 1. Краткое описание проекта

- **Название и репозиторий:** `3xui-work-sun` (`https://github.com/greatxof/3xui-work-sun`) — независимый публичный репозиторий (не GitHub fork), полностью очищенный от спонсорских вставок, телеметрии апстрима и приватных инфраструктурных данных.
- **Назначение:** Автономный, защищённый (`production-hardened`) серверный VPN/Proxy-стек для **Debian 13 (`trixie`)**, **Ubuntu 24.04 LTS (`noble`)** и **Ubuntu 26.04 LTS (`resolute`)** (`systemd`, **`amd64` и `arm64`**), разворачиваемый одной командой (`quick-install.sh`). Объединяет кастомизированную панель `3x-ui`, ядро `Jolymmiles/Xray-core` (с поддержкой `h2Flow` / `h2mux`) и `upstream`, строгий двухдоменный `Nginx` + ACME SAN TLS + Self-Steal decoy, 5 автономных HTML5 веб-заглушек, **9 базовых стартовых протоколов «из коробки»** (включая `OpenVPN (Error-Free)` и `TrustTunnel`) и **5 выделенных IPv6-инбаундов** в режиме Dual-Stack (`--ipv6 enable`), а также лёгкий режим транзитного ретранслятора (`--role ru-relay`).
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

## 3. Текущее состояние проекта (Handoff — смена `2026-12-22` / релиз `v1.13.3`)

- **Актуальная ветка:** `fix/v1.13.3-explicit-manifest-and-mawk` (подготовка патч-релиза `v1.13.3`, `ADR-027`).
- **Последний опубликованный и подписанный релиз в `main`:** `v1.13.2` (`releaseStatus: "RELEASED"`, подпись `release-manifest.json.sig` валидна, GitHub Release `v1.13.2` опубликован с мультиархитектурными артефактами `amd64`/`arm64`, кросс-дистрибутивная матрица CI Debian 13 / Ubuntu 24.04 / Ubuntu 26.04 зелёная, SonarQube Cloud Quality Gate: `OK`).
- **Что сделано в `v1.13.3` (хотфикс синхронизации `--manifest` при чистой установке и `mawk` в `uninstall.sh`):**
  - `release/universal_installer.py`: добавлен `_sync_manifest_to_opt()`, копирующий актуальный `--manifest` (`RELEASED`) и его `.sig` (fail-closed на симлинках) в `/opt/3xui-work-sun/release-manifest.json(.sig)` до запуска `preview_install.py` (устраняет `component manifest differs from pinned baseline` при `quick-install.sh --version vX.Y.Z`).
  - `uninstall.sh`: выражение `awk` для фильтрации правил `iptables`/`ip6tables` приведено к однострочному виду, совместимому с `mawk` на Ubuntu 24.04/26.04.
  - Добавлены регрессионные тесты в `tests/release/test_universal_installer_security.py` и `tests/release/test_uninstall_and_version_pin.py`.
- **Что сделано в `v1.13.2` (хотфикс чистой установки на Ubuntu 24.04/26.04 LTS и `arm64`):**
  - `release/preview_install.py`: добавлен единый fail-closed хелпер `_is_fresh_panel_host()`, проверяющий реальные маркеры установленной панели и журналов `preview-*.json` (а не существование каталога `DATA` с предсозданным `web-state.json` / `.lock`).
  - `tools/fetch_preview_components.py`, `tools/build_all_components.py`, `release/preview_install.py`: `host_platform.py` включён в `_CANDIDATE_FILES`, `_CANDIDATE_RELEASE_FILES` и побайтовую сверку `verify_package()` (вместе с `upgrade_candidate.py`).
  - `quick-install.sh`: во всех 3 ветках `ui_run_step` заменено `exec 9>&- 2>/dev/null || true` на `exec 9>&-`, восстановив запись `stderr` в `/var/log/3xui-work-sun/install.log` и вывод ошибок.
  - `release/upgrade_candidate.py`, `release/preview_transport.py`: добавлена архитектурно-осведомлённая валидация `arm64` (`PINNED_ARM64_XRAY_ARCHIVE_SHA256`, ELF64 `arm64`, автономный импорт `host_platform`) и динамический путь `xray_binary_path()` / `render_service_unit()`.
  - Добавлены 4 регрессионных теста в `tests/release/test_preview_install.py`, `tests/release/test_ubuntu_and_arch_support.py` и `tests/release/test_quick_install_ssh_resilience.py`.
- **Что сделано в `v1.13.1` (хотфикс поверх `v1.13.0`):**
  - `scripts/verify_release_consistency.py --installed` поддерживает верхнеуровневые поля `activeProfile` и `sha256` в `xray-core-state.json` (с обратной совместимостью `current.binary_sha256`).
  - `release/firewall_sync.py` парсит заголовки цепочек `nft -a list table ...` формата `chain <name> { # handle <N>` и полностью вычищает осиротевшие правила `ovpn-*` / `tt-*` из `nftables`.
- **Что сделано в текущей смене (`v1.13.0`, `ADR-027`):**
  1. **Официальная поддержка Ubuntu 24.04 LTS (`noble`), Ubuntu 26.04 LTS (`resolute`) и `arm64` (`aarch64`):** добавлен единый модуль `release/host_platform.py`, сняты устаревшие блокировки `Debian 13 / x86_64-only` в `quick-install.sh`, `install.sh`, `universal_installer.py`, `install_candidate.py`, `preview_install.py`, `safe_updater.py`, `panel_rollback.py`, `xray_core_manager.py` и `tools/{fetch_preview_components,build_all_components}.py`.
  2. **Адаптивный Nginx (`1.24.0`..`1.28.x`) и кросс-дистрибутивный ABI `openvpn-errorfree`:** `preview_nginx_packages.py` поддерживает штатные пакеты Ubuntu APT; `preview_two_domain.py`, `preview_transport.py` и `web/manager/nginx_integrator.py` рендерят `listen ... ssl http2;` для Nginx `< 1.25.1` и `http2 on;` для `>= 1.25.1`; при чистой установке отключается `/etc/nginx/sites-enabled/default`; сборка `openvpn-errorfree` переведена на `ubuntu:24.04` с `objdump -T` гейтом (`OPENSSL_3.0.0` / `GLIBC_2.38`).
  3. **Единый персистентный фаервол (`nftables + ufw`) и уборка сирот:** добавлены `configs/systemd/3xui-work-sun-firewall.service` и `release/firewall_sync.py`; гарантирована установка `nftables`, убраны дубли `UDP 443 -> 24443`, добавлен `iifname != "lo"`, сужен `MASQUERADE`, расширен `ReadWritePaths=-/etc/ufw -/run` в `3xui-work-sun.service` (синхронизирован `UNITS` в `upgrade_candidate.py`), реализована аддитивная синхронизация `nft + ufw` в `panel-src/internal/trusttunnel/network.go`, авто-уборка сирот `tt-*`/`ovpn-*` в Go `Reconcile()`, `cascade_relay.py` и `host_migration.py`, а `uninstall.sh` теперь очищает `iptables`/`ip6tables`/`ufw` и использует `sqlite3 .backup`.
  4. **Закрытие багов постаудита `v1.12.2`:** восстановление `database/x-ui.db` и sidecar `.integrity.json` в `SafeUpdater._restore_from_verified_backup` и `panel_rollback.py`; поддержка `jolymmiles-h2flow` (`xray-core-state.json`) и `arm64` в `verify_release_consistency.py --installed`; поле `ExitCount` в Go `CascadeStatus`; лечение `preview-web.json['nginx']` (`nginxHttpSynced`) и миграция динамических `cascade-<slug>-<proto>-starter` → `starter-cascade-<slug>-<proto>` в `host_migration.py`; дефолт `starter-vless-xhttp-h2flow` в `work_sun_cli.py`; закрытие замечаний SonarCloud `S1313` в `types.go` и `preview_ipv6_inbounds.py`.
  5. **Матрица CI и тотальная синхронизация документации:** в `.github/workflows/core-ci.yml` добавлена fail-closed матрица `debian:trixie-slim`, `ubuntu:24.04`, `ubuntu:26.04` с реальным `nginx -t`; добавлены автотесты `test_ubuntu_and_arch_support.py`, `test_firewall_and_orphan_cleanup.py` и `network_reconcile_v113_test.go`; обновлены все `.md`-документы (включая явные `--domain` / `--sub-domain` в примерах установки).

### 3.2. Что незавершено / в работе
- Незавершённых задач нет; релиз `v1.13.0` полностью опубликован, верифицирован и проверен вживую на стендах `hl` и `de119`.

### 3.3. Известные баги, ограничения и техдолг
1. **Ложные срабатывания `json:S6418` в `release-manifest.json`:** Ключ `"scripts/secret_scan.py"` с 64-символьным SHA-256 хешем воспринимается эвристикой JSON-сканера как потенциальный захардкоженный секрет в Overall Code (можно исключить `release-manifest.json` из правила `json:S6418` в настройках SonarCloud).
2. **Исторический техдолг в `panel-src/` (Overall Code):** В кодовой базе объёмом ~414k NCLOC числятся исторические замечания от базового дерева `3x-ui` (при этом все новые изменения проходят строгий Clean as You Code `0 Bugs / 0 Vulnerabilities`).
3. **Удаление non-relay клиентов (`WIREGUARD` / `HYSTERIA2`):** Использует штатный отложенный reconcile-рестарт Xray (~30 секунд), тогда как `AMNEZIAWG-3.1` работает полностью без рестарта (`H01` zero-downtime hot gRPC reconcile).
4. **Веб-заглушка `ekranlab-offline` на экране `320×568`:** Имеет горизонтальный скролл `28px` (`scrollWidth=348`). Оставлено намеренно ради побайтовой неизменности оригинального однофайлового HTML5-ресурса и его SHA-256 (`ADR-005`).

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
