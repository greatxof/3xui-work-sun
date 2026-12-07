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

## 3. Текущее состояние проекта (Handoff — смена `2026-12-07` / `feat/trusttunnel`)

- **Актуальная ветка:** `feat/trusttunnel` (ответвлена от подписанного `main` `v1.5.5`; финальное переподписание `release-manifest.json` внешним ключом `Ed25519` выполняется при слиянии в `main` / выпуске `v1.6.0`).
- **Последний опубликованный и подписанный релиз в `main`:** `v1.5.5` (`releaseStatus: "RELEASED"`, подпись `release-manifest.json.sig` валидна).
- **Статус CI и Quality Gate:** `SonarQube Cloud` Quality Gate на `main` — **OK / PASSED**; в ветке `feat/trusttunnel` реализована и проверена полная end-to-end интеграция протокола **TrustTunnel** (`v1.3.1`).

### 3.1. Что сделано в этой смене (конкретно)
1. **Реализована полноценная end-to-end интеграция протокола TrustTunnel (`v1.3.1`, Apache-2.0):**
   - **Системный юнит и фаервол:** добавлен `configs/systemd/x-ui-trusttunnel@.service` (`ExecReload=/bin/kill -HUP $MAINPID`, права `0700`/`0600`), автооткрытие TCP+UDP портов `28443` (IPv4) и `28444` (IPv6) через `nftables` (`inet xui_trusttunnel`, комментарий `"tt-<id>"`), `ufw` и `iptables`/`ip6tables`.
   - **Go Backend (`CGO_ENABLED=0`):** добавлен `model.TrustTunnel` (`"trusttunnel"`), пакет `panel-src/internal/trusttunnel/` (`types.go`, `pki.go` с ACME / self-signed ECDSA P-256, `config.go` с экранированием TOML и `allow_private_network_connections = false`, Pure-Go RFC 9000 TLV `deeplink.go` `tt://?`, `client_toml.go`, `metrics.go`, `network*.go`, `manager.go` с усыновлением активного юнита), `internal/web/service/inbound_trusttunnel.go`, API `panel/api/inbounds/:id/trusttunnel/:email`, джоба `TrustTunnelJob` (опрос `/clients` каждые 10s на loopback `127.0.0.1:<19870+id>`, защита от сброса счётчиков, WebSocket-бакет `trusttunnel`) и подписки `internal/sub/trusttunnel.go` (`trusttunnelProfiles`, `tt://?`, `<subPath>trusttunnel/<token>.toml`, IPv6 `[2001:db8::10]:28444`).
   - **Frontend (`panel-src/frontend/`):** добавлены `Protocols.TRUSTTUNNEL`, Zod-схема `trusttunnel.ts`, форма инбаунда `TrustTunnelFields`, кнопки «Copy `tt://`» / «Download `.toml`» и QR-код `tt://?` в `ClientQrModal`, `ClientInfoModal`, `InboundInfoModal`, `ClientExportButtons`, `SubPage`, независимый бакет live speed `trusttunnel` и обновлена спецификация `public/openapi.json`.
   - **Python, CLI, `quick-install.sh` и CI:** созданы `release/preview_trusttunnel.py`, `tests/release/test_trusttunnel.py`, расширены `release/preview_ipv6_inbounds.py` (`TRUSTTUNNEL-IPV6` `:28444`, `starter-trusttunnel-v6`), `release/work_sun_cli.py` (`inbound create-trusttunnel`), `quick-install.sh` (`--trusttunnel-port`, `--trusttunnel-out-file`, `--no-trusttunnel`, `--ensure-trusttunnel`), `.gitignore` (`*trusttunnel*.toml`), `release/release_contract.py`, `scripts/generate_release_manifest.py` и `.github/workflows/build-release.yml` (`package-trusttunnel` с проверкой SHA-256, GPG AdGuard и ELF64).
1. **Выпущена и стабилизирована серия релизов `v1.5.1` – `v1.5.5`:**
   - **`v1.5.1`:** Изолирован учёт трафика `OpenVPN (Error-Free)` и `AmneziaWG` (`id = ? AND node_id IS NULL`), добавлено усыновление активного `x-ui-openvpn@<id>.service` при рестарте панели и независимые WebSocket-бакеты live speed (`xray`, `openvpn`, `amneziawg`, `tuic`, `node`) на бэкенде и фронтенде.
   - **`v1.5.2` – `v1.5.3`:** Реализован идемпотентный провижининг выделенных IPv6-инбаундов `VLESS-REALITY-VISION-IPV6` (`:20443`) и `VLESS-REALITY-XHTTP-H2-IPV6` (`:20444`) при `--ipv6 enable` и через `3xui-work-sun inbound create-ipv6`, устранена коллизия `subId already in use`, добавлено самовосстановление непривязанных стартовых клиентов и правил фаервола (`nftables` / `ufw` / `ip6tables`).
   - **`v1.5.4`:** Добавлена раздельная поддержка IPv6 для `OpenVPN (Error-Free)` — `OPENVPN-UDP-IPV6` (`udp6`, `:21194`, `fd00:10:8:11::/64`) и `OPENVPN-TCP-IPV6` (`tcp6-server`, `:21195`, `fd00:10:8:12::/64`) с NAT66 (`table ip6 xui_openvpn_nat`), генерацией `.ovpn` и закрытием `pythonsecurity:S8707` в `release/preview_ipv6_inbounds.py`.
   - **`v1.5.5`:** Закрыты замечания `SonarQube Cloud` `pythonsecurity:S8705` (`release/preview_transport.py` переведён на статический вызов `ss -H -ltnp`) и `python:S5332` (`release/preview_acme.py` со строгой валидацией `ipaddress` и изоляцией RFC 8555 HTTP-01 зонда), дополнен `.gitignore` (`.scannerwork/`, `*.ovpn`, `sonar-project.properties`), обновлены `README.md` / `README.en.md` / `docs/INSTALLATION.md`, подписан финальный `RELEASED` манифест `v1.5.5`.
2. **Подготовлена полная передача смены (Handoff):**
   - Проведён полный аудит дерева репозитория, истории коммитов, настроек SSH-подписания и актуальных метрик `SonarQube Cloud` (`greatxof_3xui-work-sun`).
   - Созданы и актуализированы все 9 обязательных корневых документов (`GEMINI.md`, `SECURITY.md`, `SonarQube.md`, `SETUP.md`, `ARCHITECTURE.md`, `DECISIONS.md`, `CONTRIBUTING.md`, `TESTING.md`, `DEPLOY.md`) и входной индекс `AGENTS.md`.
   - Выполнены предкоммитные проверки безопасности (`scripts/secret_scan.py`) и консистентности подписанного релиза (`scripts/verify_release_consistency.py --local --require-signature`).

### 3.2. Что незавершено / в работе
- Ветка `feat/trusttunnel` готова к ревью, слиянию в `main` и двухфазному подписанному выпуску `v1.6.0` (перегенерация и подпись `release-manifest.json` внешним ключом `Ed25519` после сборки CI-артефактов `x-ui`, `openvpn-errorfree` и `trusttunnel-endpoint`).
- Остаётся плановый разбор исторического (Overall Code) бэклога `SonarQube Cloud` в унаследованном коде `panel-src/` и разметка ложноположительных срабатываний (`S1313` и `json:S6418`).

### 3.3. Известные баги, ограничения и техдолг
1. **Ложные срабатывания `S1313` (Hardcoded IP) в New Code (`8` замечаний `MINOR` / `LOW`):** В `panel-src/internal/openvpn/types.go` и `release/preview_ipv6_inbounds.py` анализатор отмечает дефолтные RFC 1918 / ULA подсети туннелей (`10.8.11.0`, `10.8.12.0`) и публичные DNS-резолверы (`1.1.1.1`, `8.8.8.8`, `2606:4700:4700::1111`, `2001:4860:4860::8888`). На прохождение Quality Gate не влияют, но требуют либо вынесения в именованные константы/конфиг, либо статуса `Accepted` в UI SonarCloud.
2. **Ложные срабатывания `json:S6418` в `release-manifest.json`:** Ключ `"scripts/secret_scan.py"` с 64-символьным SHA-256 хешем воспринимается эвристикой JSON-сканера как потенциальный захардкоженный секрет в Overall Code (можно исключить `release-manifest.json` из правила `json:S6418` в настройках SonarCloud).
3. **Исторический техдолг в `panel-src/` (Overall Code):** В кодовой базе объёмом ~414k NCLOC числятся исторические замечания от базового дерева `3x-ui` (при этом все новые изменения проходят строгий Clean as You Code `0 Bugs / 0 Vulnerabilities`).
4. **Удаление non-relay клиентов (`WIREGUARD` / `HYSTERIA2`):** Использует штатный отложенный reconcile-рестарт Xray (~30 секунд), тогда как `AMNEZIAWG-3.1` работает полностью без рестарта (`H01` zero-downtime hot gRPC reconcile).
5. **Веб-заглушка `ekranlab-offline` на экране `320×568`:** Имеет горизонтальный скролл `28px` (`scrollWidth=348`). Оставлено намеренно ради побайтовой неизменности оригинального однофайлового HTML5-ресурса и его SHA-256 (`ADR-005`).

### 3.4. Важные принятые решения
- Полный реестр решений с датами, причинами и последствиями ведётся в [DECISIONS.md](DECISIONS.md).
- Ключевые инварианты последних смен:
  - Режим IPv6 Dual-Stack создаёт 4 отдельных инбаунда (`SubSortIndex` `9..12`) с явной привязкой `listen` к глобальному IPv6 хоста и уникальными клиентами `*-v6` / отдельными `subId`, не затрагивая IPv4-only установки.
  - Любое изменение файлов, перечисленных в секции `releaseFiles` файла `release-manifest.json` (`release/*`, `scripts/*.py`, `configs/systemd/*`, `install.sh`, `upgrade.sh`, `uninstall.sh`, `quick-install.sh`), **требует перегенерации и переподписания** `release-manifest.json` оффлайн-ключом Ed25519; документация `*.md` в корне в `releaseFiles` не входит и не ломает подпись текущего релиза.
  - Файл `sonar-project.properties` внесён в `.gitignore`, чтобы исключить случайный коммит локальных путей или токенов агентов.

### 3.5. Что следующий агент должен сделать в первую очередь (приоритетный список)
1. **Прочитать контекст смены:** Ознакомиться с `GEMINI.md`, `SECURITY.md`, `ARCHITECTURE.md`, `DEPLOY.md` и `SonarQube.md`, проверить `git status`, `git log -n 5` и убедиться в чистоте рабочего дерева.
2. **Проверить окружение и тесты перед началом новых задач:** Запустить `python scripts/secret_scan.py --root .` и `python scripts/verify_release_consistency.py --local --require-signature`, а также проверить статус Quality Gate через `sonar quality-gate status -p greatxof_3xui-work-sun --branch main --format json`.
3. **Закрыть мелкий техдолг `S1313` / `json:S6418` при следующем цикле правок кода:** При следующей модификации `release/preview_ipv6_inbounds.py` или `panel-src/internal/openvpn/types.go` устранить или задокументировать срабатывания `S1313`, а для `release-manifest.json` настроить узкое исключение правила `json:S6418` в SonarCloud.
4. **При работе над новыми фичами `v1.5.6+` / `v1.6.0`:** Строго соблюдать двухэтапный конвейер релиза (см. [DEPLOY.md](DEPLOY.md)) и не модифицировать файлы из `releaseFiles` без наличия доступа к оффлайн-ключу подписи релиза либо без явного согласования выпуска нового тега.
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
cd panel-src && CGO_ENABLED=0 go vet ./... && CGO_ENABLED=0 go test -count=1 ./internal/config/... ./internal/database/... ./internal/amneziawgnet/... ./internal/openvpn/... ./internal/sub/...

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
