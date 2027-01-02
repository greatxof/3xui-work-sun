# GEMINI.md — Главный Handoff-документ и Источник Правил Проекта

> **ВНИМАНИЕ СЛЕДУЮЩЕМУ АГЕНТУ:** Этот файл является главным источником правил, актуального состояния проекта и регламента передачи смены между аккаунтами Antigravity. Перед выполнением любых команд, правок кода или деплоя ты **ОБЯЗАН** полностью прочитать `GEMINI.md` и связанные профильные документы из раздела [Связанные обязательные документы](#связанные-обязательные-документы).

---

## 1. Краткое описание проекта

- **Название и репозиторий:** `3xui-work-sun` (`https://github.com/greatxof/3xui-work-sun`) — независимый публичный репозиторий (не GitHub fork), полностью очищенный от спонсорских вставок, телеметрии апстрима и приватных инфраструктурных данных.
- **Назначение:** Автономный, защищённый (`production-hardened`) серверный VPN/Proxy-стек для **Debian 13 (`trixie`)**, **Ubuntu 24.04 LTS (`noble`)** и **Ubuntu 26.04 LTS (`resolute`)** (`systemd`, **`amd64` и `arm64`**), разворачиваемый одной командой (`quick-install.sh`). Объединяет кастомизированную панель `3x-ui`, ядро `Jolymmiles/Xray-core` (с поддержкой `h2Flow` / `h2mux`) и `upstream`, строгий двухдоменный `Nginx` + ACME SAN TLS + Self-Steal decoy + Stealth Panel Gate (`ADR-029`), 5 автономных HTML5 веб-заглушек, **9 базовых стартовых протоколов «из коробки»** (включая `OpenVPN (Error-Free)` и `TrustTunnel`) и **5 выделенных IPv6-инбаундов** в режиме Dual-Stack (`--ipv6 enable`), нативный **Multi-Exit Каскад** (`1 Entry → до 8 Exits`), подсистему **обратного туннеля — Reverse Tunnel (`ADR-030`)** (`Reverse Exit` + `Reverse Publish` + роль `--role reverse-bridge`), а также лёгкий режим транзитного ретранслятора (`--role ru-relay`).
- **Технологический стек:**
  - **Backend панели (`panel-src/`):** Go `1.27.5`, `CGO_ENABLED=0`, Pure-Go драйвер `modernc.org/sqlite` (статические ELF64-бинарники `linux/amd64` и `linux/arm64` без зависимости от `glibc`), встроенный `amneziawg-go v3.1.20260828`, gRPC управление Xray (`v26.11.9`), opt-in loopback-only MCP-сервер `/panel/api/mcp` (`go-sdk v1.8.0`), системные менеджеры `openvpn-errorfree` (`internal/openvpn/`) и `trusttunnel-endpoint v1.3.1` (`internal/trusttunnel/`), планировщик `roscomvpn-routing` и генератор подписок (`internal/sub/`).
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

## 3. Текущее состояние проекта (Handoff — смена `2027-01-02` / минорный релиз `v1.16.0`, Фаза 1 `CANDIDATE`)

- **Актуальная ветка разработки:** `feat/v1.16.0-reverse-tunnel` (ответвлена от `main` @ `v1.15.1` / `58adadc`; контрольная точка Фазы 1 перед слиянием PR в `main` и публикацией тега `v1.16.0`).
- **Последний опубликованный `RELEASED`-релиз в `main`:** `v1.15.1` (`releaseStatus: "RELEASED"`, панель `3.12.0-work-sun`, `Go 1.27.5`, `xray-core` строго `v26.11.9`); в ветке `feat/v1.16.0-reverse-tunnel` подготовлен и подписан Ed25519 `CANDIDATE`-манифест для **`v1.16.0`** (`ADR-030`, 107 файлов в `releaseFiles`).
- **Актуальный боевой/контрольный стенд оператора:** только `pol` (остаётся на `v1.15.0`, Stealth Panel Gate пока выключен; строго hands-off без явной команды; реальные домены и IP в репозиторий не записываются).
- **Что сделано в текущей смене (`v1.16.0`, `ADR-030` — подсистема обратного туннеля Reverse Tunnel, Фаза 1):**
  1. **Go-слой и живой E2E-тест (`panel-src/`, `CGO_ENABLED=0`, 0 изменений в 24 таблицах SQLite):**
     - `panel-src/internal/sub/service.go` (`+ service_reverse_filter_test.go`): сервисные инбаунды `REVERSE-PORTAL-*` и `REVERSE-PUB-*` жёстко исключены из всех форматов подписок (`URI`, `JSON`, `Clash`/`Mihomo`), а клиентские `REVERSE-<SLUG>-*` ранжируются в диапазоне `SubSortIndex 58..97`.
     - `panel-src/internal/web/service/inbound.go` (`+ inbound_update_tag_test.go`): защита системных тегов `REVERSE-*` от переименования/затирания в `UpdateInbound`.
     - `panel-src/internal/xray/reverse_e2e_test.go`: живой in-process `Portal ↔ Bridge` loopback E2E-тест на `xray-core v26.11.9` (`Reverse Exit`, блокировка прямого ingress от скомпрометированного `Bridge` правилом `portal-ingress-block`, успешный `Reverse Publish` на целевой порт и жёсткий отказ на соседнем порту через `freedom.finalRules`).
  2. **Оркестратор Portal и легковесная роль Bridge (`release/reverse_tunnel.py`, `release/reverse_bridge_node.py`, `configs/systemd/3xui-work-sun-reverse-bridge.service`):**
     - Реализованы `Reverse Exit` и `Reverse Publish` (`https://<main_domain>/pub-<slug>/` с WebSocket `Upgrade` и `access_log off;` в `0600` `/etc/3xui-work-sun/reverse-server.conf` + внешний L4 в безопасном диапазоне `30000..32767` `tcp`/`udp`/`tcp,udp` с синхронизацией в `release/firewall_sync.py`), парный транспорт `:443` (`VLESS-XHTTP-TLS` `/assets/rx-<slug>-<12hex>/` + `VLESS-REALITY-VISION` mux `127.0.0.1:19447` с нулевым режимом `<sub_domain>:443 → 18443` при `0` активных туннелей и изолированным `<sub_domain>` на `127.0.0.1:19444` без `panel-gate`/`panel_locations`, плюс `XHTTP-only` в single-domain режиме).
     - Выполнена интеграция с `cascade_relay.py` (аддитивный `burstObservatory` `["exit-", "rev-out-"]` и сохранение `19447` в `stream_config`), `warp_presets.py`, `sub_sort_order.py`, `xray_preflight.py`, `panel_rollback.py`, `host_migration.py`, `quick-install.sh` (`--role reverse-bridge --bundle <file>`), `universal_installer.py` (защита от даунгрейда `< v1.16.0` при активных туннелях) и `uninstall.sh`.
  3. **Тесты, CI и документация:**
     - Добавлены `tests/release/test_reverse_tunnel.py`, `tests/release/test_reverse_bridge_role.py`, живые проверки в `.github/workflows/core-ci.yml` (Debian 13, Ubuntu 24.04 LTS, Ubuntu 26.04 LTS: `/pub-app1/` + WebSocket + `19447 -> 19444` PROXY-v1 и `backup 18443`), руководства `docs/REVERSE_TUNNEL.md` / `docs/REVERSE_TUNNEL.en.md` и обновлены все корневые документы проекта + подписан Ed25519 `CANDIDATE`-манифест `v1.16.0`.

### 3.2. Что незавершено / в работе
- **Фаза 2 выпуска `v1.16.0` (после команды оператора «ок, мержим»):** влить PR `feat/v1.16.0-reverse-tunnel` в `main`, поставить подписанный тег `v1.16.0`, дождаться `Build Release Artifacts` (`6/6 PASS`, `amd64` + `arm64`), подписать финальный `RELEASED` `release-manifest.json` + `.sig` и загрузить в GitHub Release `v1.16.0` и `main`. Боевой сервер `pol` остаётся на `v1.15.0` (hands-off до отдельной команды оператора).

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
