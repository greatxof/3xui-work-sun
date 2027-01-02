# TESTING.md — Руководство по Тестированию Проекта `3xui-work-sun`

Этот документ описывает виды тестов в проекте, способы их локального и контейнерного запуска, требования к покрытию, правила написания новых тестов и обязательный предкоммитный чек-лист. Главный документ проекта — [GEMINI.md](GEMINI.md).

---

## 1. Виды тестов в проекте

Тестовая стратегия `3xui-work-sun` разделена на 5 уровней верификации:

1. **Оффлайн unit- и контрактные наборы Python (`tests/`):**
   - `tests/security/` — тесты сканера секретов `secret_scan.py`, запрета приватных ключей/путей ОС, гигиены `uninstall.sh` (`test_uninstall_hygiene.py`) и строгой изоляции шаблонов `Nginx`.
   - `tests/web/` — реестр 5 HTML5 веб-заглушек (`SHA-256`, размеры), валидатор, атомарное переключение symlink, откат и локальный Web Admin API.
   - `tests/recovery/` — crash-safe транзакционные журналы (`H02`), `SQLite PRAGMA integrity_check`, защита от симлинков и `veth_guard.py`.
   - `tests/protocols/` — изолированные контрактные и протокольные тесты для `vless`, `wireguard`, `amneziawg31` и `hysteria2`.
   - `tests/release/` — крупнейший набор (36+ тестовых модулей): `quick-install.sh`, `universal_installer`, `safe_updater` (`H04`), `release_contract` (`H05`), Dual-Stack и выделенные IPv6-инбаунды (`test_ipv6_inbounds.py`), OpenVPN IPv4/IPv6, TrustTunnel Advanced и 4-профильная ТСПУ-матрица (`test_trusttunnel.py`), клиентские инструменты импорта TrustTunnel `TLV v2` (`test_trusttunnel_import_tools.py`), нативный Multi-Exit каскад `Entry → до 8 Exits` (`test_cascade_relay.py`), mock-rootfs деинсталляция и пиннинг `--version` (`test_uninstall_and_version_pin.py`), `h2Flow`, `xray_core_manager`, `warp_presets`, `roscomvpn`, `router_export`, `sub_aggregator`, `preview_transport`, `two_domain_preview`.
   - `tests/integration/` — сквозная проверка сборки мульти-инбаунд конфигурации и взаимодействия компонентов.
2. **Модульные и конкурентные тесты Go-панели (`panel-src/`):**
   - Проверка Pure-Go SQLite драйвера и миграций (`internal/database/`), инжекции версии `-ldflags`, zero-downtime hot gRPC reconcile `AmneziaWG 3.1` (`internal/amneziawgnet/`, `internal/web/service/`), генерации конфигов и сетевых правил `OpenVPN` IPv4/UDP6/TCP6 (`internal/openvpn/`), полного спектра TrustTunnel Advanced (`internal/trusttunnel/`: `ValidateClientRandomSequences`, `RenderRulesTOML` с `client_random_auth_key` и `deny`, мультивходовый `hosts.toml`, self-signed SAN + `custom-pem`, `externalPort = 443`, `TagClientRandomAuthKey = 0x0F`, селективный фаервол и loopback skip), веб-API Multi-Exit каскада `Entry → Exit` (`internal/web/service/cascade_test.go`, `internal/web/controller/cascade_test.go`, `TestRouteRegistryContract`), изоляции трафика и live speed (`internal/web/job/`) и Dual-Stack подписок (`internal/sub/`).
3. **Тесты фронтенда (`panel-src/frontend/`):**
   - Наборы `Vitest` + Testing Library (`src/test/*.test.ts{,x}`): схемы протоколов, `finalmask`, `sockopt`, `dns`, безопасность настроек, `warp-masque`, экран Multi-Exit каскада `Entry → Exit` (`cascade-page.test.tsx`), агрегация трафика OpenVPN и независимые бакеты live speed по WebSocket.
4. **Browser QA веб-заглушек (`tests/xonix/*.cjs`, Playwright Chromium):**
   - Проверка всех 5 автономных HTML5-сайтов на отсутствие `console.error`, `pageerror` и любых внешних сетевых запросов, рендеринг Canvas/SVG и интерактивные сценарии на desktop (`1024..1920`) и mobile (`320×568`..`414×896`) экранах.
5. **Квалификационные E2E-испытания в Debian 13 VM (QEMU/KVM):**
   - Полный цикл чистой установки, `--upgrade`, `--ipv6 enable`, `CAP_NET_ADMIN`, проверка матрицы MTU/PQ-TLS (`scripts/mtu_pqtls_matrix.py`) и тест жёсткого отключения питания во время фазы `DEPLOYING` с проверкой `RECOVERY_REQUIRED` / автоотката.

---

## 2. Как запускать тесты

### 2.1. Python unit- и контрактные тесты (локально)
```bash
export PYTHONDONTWRITEBYTECODE=1

python3 -m unittest discover -s tests/security -p "test_*.py" -v
python3 -m unittest discover -s tests/web -p "test_*.py" -v
python3 -m unittest discover -s tests/recovery -p "test_*.py" -v
python3 -m unittest discover -s tests/protocols -p "test_*.py" -v
python3 -m unittest discover -s tests/release -p "test_*.py" -v
python3 -m unittest discover -s tests/integration -p "test_*.py" -v
```
Запуск одного конкретного тестового файла:
```bash
python3 -m unittest tests/release/test_ipv6_inbounds.py -v
```

### 2.2. Эталонный прогон Python-тестов и `nginx -t` в контейнерах (Debian 13 / Ubuntu 24.04 / Ubuntu 26.04 — как в CI)
```bash
for img in debian:trixie-slim ubuntu:24.04 ubuntu:26.04; do
  docker run --rm -e PYTHONDONTWRITEBYTECODE=1 -e DEBIAN_FRONTEND=noninteractive -v "$(pwd):/work:ro" "$img" bash -lc '
    set -euo pipefail
    apt-get update -qq && apt-get install -y --no-install-recommends python3 openssl sqlite3 nginx libnginx-mod-stream nftables >/dev/null
    cd /work
    for suite in tests/protocols tests/integration tests/recovery tests/release tests/security tests/web; do
      echo "=== SUITE ($img): $suite ==="
      python3 -m unittest discover -s "$suite" -p "test_*.py" -v
    done
  '
done
```

### 2.3. Тесты Go-панели (`panel-src/`)
```bash
cd panel-src
mkdir -p internal/web/dist
test -f internal/web/dist/index.html || printf '<!doctype html><title>test</title>\n' > internal/web/dist/index.html

# Основные пакеты с чистым Go SQLite (CGO_ENABLED=0):
CGO_ENABLED=0 go vet ./...
CGO_ENABLED=0 go test -count=1 ./internal/config/... ./internal/database/... ./internal/amneziawgnet/... ./internal/openvpn/... ./internal/trusttunnel/... ./internal/sub/... ./internal/web/job/... ./internal/web/controller/... ./internal/web/service/...
CGO_ENABLED=0 go test -count=1 -run 'Test.*Reconcile|Test.*AmneziaWG|Test.*Hot|Test.*XrayUpdate|TestGetXrayUpdateInfo' ./internal/web/service
CGO_ENABLED=0 go test -count=1 -run 'TestVersionLdflagsInjection' .

# Кросс-проверка статической компиляции обеих архитектур:
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -o /dev/null .
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -o /dev/null .
```

### 2.4. Тесты фронтенда (`panel-src/frontend/`) и Browser QA
```bash
cd panel-src/frontend
npm run typecheck
npm run lint
npm run format:check
npm test

# Browser QA 5 веб-заглушек (из корня репозитория при установленном Playwright Chromium):
cd ../..
node tests/xonix/web_placeholders_qa.cjs
```

---

## 3. Требования к покрытию и качеству тестов

1. **100% прохождение существующих наборов:** Любое изменение кода обязано сохранять 100% зелёный статус всех оффлайн-сьютов Python, Go и Vitest.
2. **Правило обязательного регрессионного теста:**
   - Каждый исправленный баг, коллизия миграции/БД или закрытое замечание `SonarQube Cloud` должны сопровождаться целевым unit-тестом, который падал бы до фикса и проходит после него.
   - Новые подкоманды CLI `3xui-work-sun` и флаги `quick-install.sh` покрываются тестами парсинга аргументов, `--dry-run`, идемпотентности повторного запуска и отказа при невалидных входных данных.
3. **Оффлайн-детерминированность:** Unit-тесты в `tests/` и `panel-src/` не должны ходить во внешнюю сеть, обращаться к реальному `systemd`/`nftables` рабочей станции или модифицировать файлы вне `tempfile.TemporaryDirectory()`.

---

## 4. Как добавлять новые тесты

- **Куда класть:**
  - Логика установщика, провижининга инбаундов, CLI, бэкапов и апдейтера → `tests/release/test_<feature>.py`.
  - Правила безопасности, сканеры, права доступа и шаблоны Nginx → `tests/security/test_<feature>.py`.
  - Менеджер веб-заглушек → `tests/web/test_<feature>.py`.
  - Специфика конкретного протокола → `tests/protocols/<protocol>/test_<feature>.py`.
  - Go-пакеты панели → рядом с тестируемым кодом `panel-src/internal/<pkg>/<feature>_test.go` (кросс-платформенно совместимо с `CGO_ENABLED=0`).
  - Компоненты, хуки и схемы фронтенда → `panel-src/frontend/src/test/<feature>.test.ts` (или `.tsx`).
- **Правила оформления фикстур:**
  - Используйте исключительно RFC-домены и IP (`example.com`, `sub.example.com`, `198.51.100.10`, `2001:db8::10`).
  - Никогда не вставляйте в тесты реальные заголовки приватных PEM-ключей — генерируйте временные ключи на лету через `openssl` в `TemporaryDirectory` либо мокайте крипто-вызовы, чтобы не вызывать срабатываний `scripts/secret_scan.py`.
  - Для тестирования взаимодействия с панелью без поднятия реального процесса используйте паттерн `FakePanelAPI` (см. пример в [tests/release/test_ipv6_inbounds.py](tests/release/test_ipv6_inbounds.py)).

---

## 5. Команды для проверки качества перед коммитом

Перед каждым `git commit` и перед завершением смены выполните обязательный проверочный набор:

```bash
# 1. Синтаксис shell-скриптов и проверка битов исполнения (Linux/WSL/Git Bash)
bash -n install.sh upgrade.sh uninstall.sh quick-install.sh scripts/build_panel.sh \
  scripts/web-list.sh scripts/web-set.sh scripts/web-verify.sh scripts/web-rollback.sh

# 2. Проверка компилируемости всех Python-модулей
python3 -c "import pathlib, py_compile; [py_compile.compile(str(p), doraise=True) for r in ('release','scripts','web','tests') for p in pathlib.Path(r).rglob('*.py')]"

# 3. Сканер секретов, приватных ключей, SQLite БД, путей ОС и CRLF
python3 scripts/secret_scan.py --root .

# 4. Проверка консистентности релиза и Ed25519-подписи манифеста
python3 scripts/verify_release_consistency.py --local --require-signature

# 5. Прогон оффлайн-тестов Python, Go (CGO_ENABLED=0) и Frontend (Vitest + TypeScript + Oxlint)
for s in tests/security tests/web tests/recovery tests/protocols tests/release tests/integration; do
  python3 -m unittest discover -s "$s" -p "test_*.py"
done
(cd panel-src && CGO_ENABLED=0 go vet ./... && CGO_ENABLED=0 go test -count=1 ./internal/config/... ./internal/database/... ./internal/amneziawgnet/... ./internal/openvpn/... ./internal/trusttunnel/... ./internal/sub/... ./internal/web/controller/... ./internal/web/service/...)
(cd panel-src/frontend && npm run typecheck && npm run lint && npm test)
```

### Дополнительные регрессионные проверки `v1.10.0`–`v1.16.0` (`ADR-022`..`ADR-030`)
- **Go & Live Loopback E2E (`v1.16.0`, `ADR-030` — Reverse Tunnel):** `panel-src/internal/xray/reverse_e2e_test.go` (`TestReverseTunnelPortalBridgeSecurityAndPublishE2E` — живой in-process `Portal ↔ Bridge` тест на `xray-core v26.11.9`: прохождение трафика клиента через `Reverse Exit`, блокировка прямого ingress от скомпрометированного `Bridge` правилом `portal-ingress-block`, успешный `Reverse Publish` на разрешённый `target_port` и жёсткий блок соседнего порта через `freedom.finalRules`), `panel-src/internal/sub/service_reverse_filter_test.go` (исключение сервисных `REVERSE-PORTAL-*` и `REVERSE-PUB-*` из всех подписок при сохранении клиентских `REVERSE-<SLUG>-*` `SubSortIndex 58..97`), `panel-src/internal/web/service/inbound_update_tag_test.go` (защита системных тегов `REVERSE-*` в `UpdateInbound`).
- **Python & Live Nginx CI (`v1.16.0`, `ADR-030`):** `tests/release/test_reverse_tunnel.py` (нулевой режим `<sub_domain>:443 → 18443` при `0` туннелях, включение `19447 + backup 18443` и изоляция `<sub_domain>` на `19444` без `panel-gate`/`panel_locations`, single-domain `XHTTP-only`, аддитивный `burstObservatory` с `cascade_relay` и `warp_presets`, L4-диапазон `30000..32767`, `ReverseTransaction` rollback и сохранение `panel-gate` + `WAN MCP 404 Guard`), `tests/release/test_reverse_bridge_role.py` (валидация бандла, H05 SHA-256 верификация `xray-core` для `amd64`/`arm64`, `install_reverse_bridge` с откатом), плюс живой прогон `nginx` + `stream` в `core-ci.yml` на Debian 13, Ubuntu 24.04 LTS и Ubuntu 26.04 LTS (`/pub-app1/` + WebSocket `Upgrade` + `19447 -> 19444` PROXY-v1 и `backup 18443` при выключенном `19447`).
- **Go & Python (`v1.15.0`–`v1.15.1`, `ADR-029`):** `tests/release/test_panel_gate.py` + живой HTTPS-прогон Stealth Panel Gate в `core-ci.yml`, `panel-src/internal/web/service/server_xray_update_test.go` (`TestPersistXrayCoreStateIntegrityAndOverwrite`, `TestPersistXrayCoreStateGoPythonCrossVerify`).
- **Go (`v1.14.0`, `ADR-028`):** `panel-src/internal/web/controller/websocket_test.go` (`TestCheckSameOriginBehindTwoDomainNginx`), `panel-src/internal/web/middleware/login_limit_test.go`, `panel-src/internal/web/network/limit_listener_test.go`, `panel-src/internal/web/service/outbound_subscription_ssrf_test.go`, `panel-src/internal/web/service/inbound_vless_testseed_test.go`, `panel-src/internal/web/service/hot_diff_wireguard_test.go`, `panel-src/internal/util/maskcompat/udphop_test.go`, `panel-src/internal/sub/render_budget_test.go`, `panel-src/internal/web/mcp/mcp_test.go` (`TestMCPBlocksH05BinaryMutations`).
- **Python (`v1.14.0`, `ADR-028`):** `tests/release/test_mcp_nginx_guard.py` (нормализация `{panel}` + WAN 404 guard на clean install и `--upgrade`), `tests/release/test_finalmask_and_ru_relay.py` (новый `udphop` `intervalRemote` и строгий no-op `migrate_legacy_udphop_finalmask()`), `tests/release/test_v114_contracts.py` (`3.12.0-work-sun` + обратная совместимость с `3.11.0-work-sun`).
- **Go (`v1.10.0`–`v1.11.1`):** `panel-src/internal/trusttunnel/config_test.go` (`[forward_protocol.socks5]`), `panel-src/internal/web/service/trusttunnel_socks_test.go` (`auth: password` + `udp: true` + `sniffing routeOnly`), `panel-src/internal/web/service/inbound_update_tag_test.go` (защита пользовательских и `CASCADE-*` тегов при пустом `tag` и запрет переименования `CASCADE-*`), `panel-src/internal/web/service/cascade_test.go` (Multi-Exit `ObservatorySnapshot()`, `UpdateExit`, `SwitchModeForExit`, `DeleteForExit`), `panel-src/internal/web/controller/cascade_test.go` (`/update-exit`, `/resync`, `/delete`, `exitId`, `TestRouteRegistryContract`).
- **Frontend (`Vitest`):** `panel-src/frontend/src/test/cascade-page.test.tsx` (3/3: `<AppSidebar />`, `Restore Sync`, `Delete Cascade`, Multi-Exit карточки, редактирование выхода без перевыгрузки бандла и удаление одного выхода).
- **Python & POSIX shell:** `tests/release/test_cascade_relay.py` (14 тестов: Вариант 1A `vless-tls-xhttp`, анти-транзитный фильтр `--allow-on-entry`, предупреждение/исключение легаси-коллизии `SNI:443`, Multi-Exit 2 слота, 4-табличная синхронизация SQLite, канонический JSON AWG, `update-exit`, удаление правил при стёртом `comment`, `CascadeTransaction` rollback), `tests/release/test_uninstall_and_version_pin.py` (диспетчеры `bin/3xui-work-sun` и `web/manager/cli.py`, mock-rootfs тест `uninstall.sh` с `● failed` Multi-Exit инстансами, всеми таблицами `nftables`, WAL-бэкапом, сохранением ACME, предупреждением `nginx -t` и идемпотентностью), `tests/recovery/test_installer_and_nginx.py`, плюс `shellcheck` в контейнере Debian 13.
- **Живая 2-серверная E2E-приёмка (`v1.11.0`, Debian 13, `hl` Entry ↔ `de119` Exit):** 6/6 (`E2E-0..E2E-5`) — зачистка осиротевшего `id=22`, одновременный `alive: true` у `xhttp-primary` и `vision-fallback`, 4/4 `alive: true` на 2 выходах (`ipv4` + `ipv6`), `update-exit` без бандла, `--allow-on-entry` без утечки `CASCADE-*`, изолированное удаление одного выхода и чистый возврат в `standalone`.
