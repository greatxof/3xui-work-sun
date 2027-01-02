# Changelog

Все заметные изменения проекта `3xui-work-sun` фиксируются в этом файле.

## [v1.16.0] — 2027-01-02

### Added
- **Нативная подсистема обратного туннеля — Reverse Tunnel (`ADR-030`, `release/reverse_tunnel.py`, `release/reverse_bridge_node.py`):**
  - Реализованы два боевых сценария поверх штатного **`xray-core v26.11.9` VLESS Simple Reverse Proxy** (`clients[].reverse` + `outbounds[].settings.reverse`) без добавления сторонних бинарников (`H05`) и без изменения 24 прикладных таблиц SQLite (`SCHEMA_CONTRACT_VERSION = 1`):
    1. **`Reverse Exit` (выход в интернет через узел за NAT/CGNAT, до `8` слотов `slot 0..7`):** удалённый узел сам подключается к публичному серверу Portal; поддерживаются селективные правила, выделенный клиентский инбаунд `REVERSE-<SLUG>-VLESS-XHTTP-TLS` (`SubSortIndex = 58 + slot*5`, диапазон `58..97`) или оба режима одновременно (`--routing-mode {rules,inbounds,both}`) с пресетами `--preset {ru-local,ai,streaming,antibot,google,youtube-antibot,all}` и политикой `--on-disconnect {block,direct}`.
    2. **`Reverse Publish` (проброс сервисов из-за NAT):** публикация локального HTTP/WebSocket-сервиса (строго на литеральный `--target <IP:port>`) наружу по `https://<main_domain>/pub-<slug>/` (через `0600` сниппет `/etc/3xui-work-sun/reverse-server.conf` с `access_log off;` и пробросом `Host` / `--upstream-host`, `X-Forwarded-Proto`, `Upgrade`/`Connection`) либо сырого L4-порта в безопасном диапазоне `30000..32767` (`tcp`, `udp`, `tcp,udp`, ниже эфемерного диапазона Linux `32768..60999`) с автосинхронизацией `nftables`/`ufw` в `release/firewall_sync.py`.
  - **Парный транспорт `:443` без коллизии с клиентским `P3 REALITY` и нулевой режим при 0 туннелей:**
    - `Primary`: `VLESS-XHTTP-TLS` на `https://<main_domain>/assets/rx-<slug>-<12hex>/` → `127.0.0.1:(19500+slot)`.
    - `Fallback`: `VLESS-REALITY-VISION` на `<sub_domain>:443` через единый мультиплексор `REVERSE-PORTAL-VISION-MUX` (`127.0.0.1:19447`, `xver: 1`, `dest: "127.0.0.1:19444"`) с прозрачным fallback легитимных запросов подписок в зеркальный `<sub_domain>` блок на `127.0.0.1:19444` (строго без `panel-gate`, `panel_locations` и `reverse-server.conf`). При `0` активных Vision-туннелей (в том числе после `--upgrade` с `v1.15.1`) `Nginx stream` маршрутизирует `<sub_domain>:443 → 127.0.0.1:18443` напрямую; при `>= 1` активном туннеле включается `upstream reverse_sub_vision_backend` (`127.0.0.1:19447` + `backup 127.0.0.1:18443`). В single-domain режиме без `<sub_domain>` автоматически используется `XHTTP-only`.
  - **Двусторонняя Zero-Trust защита от SSRF и бокового перемещения:**
    - На **Portal**: высокоприоритетное правило `3xui-work-sun:reverse:portal-ingress-block` (`REVERSE-PORTAL-VISION-MUX` + `REVERSE-PORTAL-*` → `outboundTag: "blocked"`) блокирует любой прямой ingress-трафик от скомпрометированного Bridge к `127.0.0.1` и интернету, не затрагивая обратный управляющий канал `vless.Reverse`; все сервисные `REVERSE-PORTAL-*` и `REVERSE-PUB-*` инбаунды жёстко исключены из всех форматов подписок (`panel-src/internal/sub/service.go`, `ExcludeFromSub`).
    - На **Bridge**: разделены `direct-exit` (блокировка `127.0.0.0/8`, `::1/128`, RFC1918, CGNAT, link-local/cloud metadata `169.254.0.0/16`, multicast через `freedom.finalRules`) и точечный `direct-publish-<slug>` (`redirect: "<target_ip>:<target_port>"` + whitelist-only `finalRules` строго на `(target_ip, target_port, network)` с финальным `block`).
  - **CLI и легковесная роль `--role reverse-bridge`:**
    - Добавлена секция CLI `sudo 3xui-work-sun reverse {add-exit|add-publish|status|export-bridge|enable|disable|delete|resync|doctor|test} [--json]`.
    - Добавлена автономная роль `quick-install.sh --role reverse-bridge --bundle <file|->` (`configs/systemd/3xui-work-sun-reverse-bridge.service` с `UMask=0077`, `NoNewPrivileges=true`, `CapabilityBoundingSet=`, `ProtectSystem=strict`, `ProtectHome=true`, `PrivateTmp=true`, `PrivateDevices=true` и H05-верификацией `xray-core v26.11.9` для `linux/amd64` и `linux/arm64`) и полная очистка в `uninstall.sh`.
  - **Документация и тесты:**
    - Добавлены практические руководства [`docs/REVERSE_TUNNEL.md`](docs/REVERSE_TUNNEL.md) и [`docs/REVERSE_TUNNEL.en.md`](docs/REVERSE_TUNNEL.en.md).
    - Добавлен живой in-process loopback E2E-тест `Portal ↔ Bridge` на `xray-core v26.11.9` (`panel-src/internal/xray/reverse_e2e_test.go`), тест фильтрации подписок (`panel-src/internal/sub/service_reverse_filter_test.go`), сьюты `tests/release/test_reverse_tunnel.py` и `tests/release/test_reverse_bridge_role.py`, а также живой прогон Nginx `/pub-app1/` + WebSocket + `19447/18443` stream failover на Debian 13, Ubuntu 24.04 LTS и Ubuntu 26.04 LTS в `core-ci.yml`.

### Changed
- **Координация с Multi-Exit Cascade, WARP, `UpdateInbound`, `preflight` и `rollback`:**
  - `release/cascade_relay.py` и `release/reverse_tunnel.py` аддитивно синхронизируют `burstObservatory.subjectSelector` (`["exit-", "rev-out-"]`) и сохраняют `reverse_vision_mux_port` при обновлении `stream_config`.
  - `release/warp_presets.py` сохраняет правила `3xui-work-sun:reverse:*` при применении/сбросе пресетов `warp-masque`.
  - `panel-src/internal/web/service/inbound.go` (`UpdateInbound`) защищает системные теги `REVERSE-*` наравне с `CASCADE-*`.
  - `release/xray_preflight.py` валидирует `dokodemo-door` для `REVERSE-PUB-*` и `reverse.tag` у VLESS-клиентов; `release/panel_rollback.py` сохраняет и восстанавливает `reverse-tunnel.json` (создавая пустой `0600` `reverse-server.conf` при откате на снапшоты `< v1.16.0`), а `quick-install.sh` (`check_downgrade_guard`) блокирует даунгрейд `< v1.16.0` (`DOWNGRADE_REFUSED`) при наличии активных обратных туннелей до выполнения `3xui-work-sun reverse delete --id all`.

## [v1.15.1] — 2026-12-29

### Fixed
- **Согласованность `xray-core-state.json` и sidecar `.integrity.json` при обновлении Xray из веб-интерфейса (`panel-src/internal/web/service/recovery_state_json.go`, `server_xray_update.go`):**
  - Исправлен рассинхрон, при котором обновление ядра Xray через веб-панель (`persistXrayCoreState()`) перезаписывало `/var/lib/3xui-work-sun/xray-core-state.json` напрямую без поля `_integrity` и без обновления sidecar `/var/lib/3xui-work-sun/xray-core-state.json.integrity.json`, из-за чего последующий `quick-install.sh --upgrade` (шаг 7/7) или `3xui-work-sun preflight check-config` падал с `RECOVERY_REQUIRED: integrity sidecar digest mismatch`.
  - Реализован переиспользуемый Pure-Go хелпер `writeVerifiedJSONFile()` (`CGO_ENABLED=0`), полностью совместимый с контрактом `release/recovery_journal.py` (`embed_integrity=True`, `write_sidecar=True`, канонизация JSON с `sort_keys` и экранированием не-ASCII, права `0600`, отказ на симлинках, предварительная запись и `Sync()` обоих временных файлов, атомарный `Rename()` с best-effort откатом при ошибке второго `Rename()`).
  - `persistXrayCoreState()` теперь сохраняет существующие метаданные `xray_core_manager.py` (`arch`, `configPath`, `service`, `features`, `previous`, `history` и др.) вместо их затирания.
- **Тесты (`panel-src/internal/web/service/server_xray_update_test.go`):**
  - Добавлены Go unit-тесты (`TestPersistXrayCoreStateIntegrityAndOverwrite`) на `_integrity`, `.integrity.json`, права `0600`, отсутствие `.tmp`-файлов, перезапись поверх устаревшего sidecar и защиту от симлинков.
  - Добавлен автоматический кросс-тест Go ↔ Python (`TestPersistXrayCoreStateGoPythonCrossVerify`), проверяющий записанную Go-кодом пару файлов через реальные `recovery_journal.read_verified_json(..., require_integrity=True)` и `xray_core_manager.get_active_core_status(...)`.

## [v1.15.0] — 2026-12-28

### Added
- **«Панель, которой нет» — Stealth Panel Gate / Knock-Cookie Access (`ADR-029`, `release/panel_gate.py`):**
  - Реализована защита веб-панели на уровне штатного **Nginx** (без Lua/OpenResty/NJS, без правок Go-кода `panel-src/` и без изменения 24 таблиц SQLite / `SCHEMA_CONTRACT_VERSION = 1`), работающая синхронно в обоих TLS-блоках (`127.0.0.1:18443` и Self-Steal `127.0.0.1:19444`) и single-domain `preview_install.py` (с обязательным `access_log off; error_log /dev/null crit;`).
  - Без валидной секретной cookie и без верного `?K=V` внешние запросы к `/auth/login` и `/<panel_path>/` (включая путь без завершающего слэша) получают штатный `HTTP 404`, неотличимый от `location / { return 404; }`.
  - Вход по секретной ссылке `https://<domain>/auth/login?<K>=<V>` (4 независимых 16-символьных Base62-секрета `K`, `V`, `CNAME`, `CVAL`, регистрозависимый PCRE `~` в `map $args` / `map $http_cookie`, `error_page 418 = @panel_gate_knock`) выставляет cookie `Path=/<panel_segment>; Max-Age=<TTL>; HttpOnly; Secure; SameSite=Lax` (TTL 30 дней по умолчанию), `Cache-Control: no-store, no-cache, must-revalidate`, `Referrer-Policy: no-referrer` и делает `302 Found` на явный `https://<domain>/<panel_path>/`.
  - Мастер-стейт вынесен в `/var/lib/3xui-work-sun/panel-gate.json` (`0600`), а секретные директивы Nginx — в `0600`-сниппеты `/etc/3xui-work-sun/panel-gate-{http,server}.conf` (`0700` каталог): ротация секретов не меняет `SHA-256` основного `3xui-work-sun-preview.conf` и не перезапускает `3xui-work-sun.service`.
  - Добавлена CLI-подкоманда `sudo 3xui-work-sun security panel-gate {status|show|enable|disable|rotate} [--ttl-days N] [--json]` (`status` маскирует секреты; `enable` проверяет и при отсутствии идемпотентно инъектирует директивы в `3xui-work-sun-preview.conf`; `rotate` мгновенно инвалидирует все ранее выданные браузерные cookie через `nginx reload`).
  - В `.github/workflows/core-ci.yml` добавлен живой HTTPS-прогон реального `nginx` на Debian 13, Ubuntu 24.04 LTS и Ubuntu 26.04 LTS (все сценарии `404` / `302`+`Set-Cookie` / `308` без порта `:18443` / `200` / приоритет WAN MCP `404` / `rotate` / `disable`) и новый тестовый сьют `tests/release/test_panel_gate.py`.

### Changed
- **Чистая установка vs `--upgrade` (`release/preview_install.py`, `release/host_migration.py`):** на чистых установках Stealth Panel Gate включён по умолчанию (с 3-шаговой самопроверкой в `check_sandbox_https()`); при `--upgrade` с `<= v1.14.0` gate автоматически не включается (создаются валидные pass-through сниппеты `$panel_gate_cookie = 1`), чтобы не закрыть доступ без ведома оператора, а в финале выводится подсказка `sudo 3xui-work-sun security panel-gate enable`.
- **Необрезаемый вывод секретной ссылки (`release/install_ui.py`, `release/universal_installer.py`):** `3xui-work-sun info`, финальный экран установки и `/root/3xui-work-sun-access.txt` (`0600`) выводят статус Stealth Panel Gate и полную секретную ссылку входа отдельной полноширинной строкой без обрезки `…`.
- **Резервное копирование и откат (`release/panel_rollback.py`):** `panel-gate.json` включён в `backup-meta.json` и восстанавливается при `rollback` (при откате к снапшоту `<= v1.14.0` сниппеты переводятся в pass-through для сохранения валидности `nginx -t` и совместимости с `--allow-downgrade`).

## [v1.14.0] — 2026-12-23

### Added
- **Выборочный бэкпорт hardening-улучшений `MHSanaei/3x-ui` (`v3.12.0` + `v3.13.0`, `ADR-028`, метка компонента `3.12.0-work-sun`):**
  - Однократная ротация ключа сессий `SessionSecretRotation` (`4167597a`), сброс сессии `s.Clear()` при логине (`ce532e8d`) и атомарный инкремент `LOGIN_EPOCH` + сброс 2FA в одной транзакции SQLite (`#7697`).
  - IP-wide и `inFlight` rate-limiter для `/login`, потолок `16 KiB` на тело запроса и `256 B` на имя пользователя (`8e8541a5`, `2e14a2a5`).
  - Нормализация и защита от паники TOTP 2FA на пустом/невалидном base32-секрете (`#7113`).
  - Строгая сверка WebSocket `Origin` по `scheme` (с учётом `X-Forwarded-Proto: https` за двухдоменным Nginx) и `host:port`, а также обновление `gorilla/websocket` до `v1.5.4-0.20240701034025-d67f41855da4` и `Go 1.27.5`.
  - Лимитер соединений `NewLimitListener(2048, 256)` (с освобождением loopback `127.0.0.1`), пулинг `GzipStatic`, лимиты геодаты (`128 MiB`, `60s` idle timeout, `65536` категорий) и `0600` для загружаемых файлов (`#7698` выборочно).
  - SSRF-защита `netsafe`, `external_subscription.go` (проверка проксируемых редиректов `#7690`, allowlist схем, лимит 1000 ссылок, редакция URL в ошибках), `outbound_subscription.go` (глубина JSON 16, очистка host-local ключей, `parseLegacyIPv4` `#7696`) и запрет HTTPS → HTTP downgrade (`#7689`).
- **Встроенный opt-in MCP-сервер `/panel/api/mcp` (`#6956`, `d037709e`, `go-sdk v1.8.0`, `CGO_ENABLED=0`):**
  - Выключен по умолчанию (`mcpEnable = "false"` → `404 Not Found`).
  - **Loopback-only WAN guard в Nginx:** в `release/preview_two_domain.py` (оба TLS-блока `18443` и `19444`), `release/preview_install.py` и `release/host_migration.py` (идемпотентно при `--upgrade`) добавлены явные блоки `location = <panel>panel/api/mcp { return 404; }` и `location ^~ <panel>panel/api/mcp/ { return 404; }`.
  - **Двойной барьер H05:** в MCP жёстко заблокированы `manage_xray(action="install")` и вызовы `call_api` к `/server/installXray/*`, `/server/updatePanel*`, `/server/setUpdateChannel*` (включая `%`-кодированные пути).

### Changed
- **Безобрывное обновление клиентов (Вариант 2A):** `github.com/xtls/xray-core` синхронизирован ровно с запиненным рантаймом `v26.11.9` (без `v26.12.22`); перенесены безобрывное удаление/re-add пиров WireGuard по `publicKey` (`eccf2e71`), точность runtime-снапшота инбаундов (`6aefb145`), немедленный `pendingXraySessionDrop` (`d4ce1195`) и критический фикс краша Xray на live-добавлении `VLESS Vision` с `testseed` (`#7686`, `#7701`, `#7703`).
- **Контрактная метка панели:** переведена на `'3.12.0-work-sun'` во всех 8 модулях с сохранением обратной совместимости валидаторов с `'3.11.0-work-sun'` для бесшовных апгрейдов и `--allow-downgrade` / rollback на `v1.13.3`. Схема SQLite остаётся неизменной (24 прикладные таблицы).

### Fixed
- **Схема `udphop` в `release/finalmask_presets.py` и Go `maskcompat`:** `build_finalmask()` теперь формирует валидный для Xray `26.10.10+/26.11.9` формат `{"mode": "intervalRemote", "remotePorts": "...", "interval": "30-60"}`; добавлена строгая no-op авто-миграция `migrate_legacy_udphop_finalmask()` (без лишнего бэкапа, если устаревшего ключа `port` нет) при `--upgrade` и on-the-fly нормализация `udp[].settings.port` в `maskcompat.UpgradeLegacyUDPHop`.
- **JSON-подписки (`v3.12.0`):** удалён устаревший `"noises": []` из `default.json` (`ff7d3198`), добавлен проброс `finalmask` в WireGuard JSON-аутбаунды (`5414381b`), сохранён `h2Params` (`ba27b74b`) и введён лимит `8 MiB` на рендеринг одного ответа подписки (`2467b9d5`).

## [v1.13.3] — 2026-12-22

### Fixed
- **Синхронизация явного `--manifest` в `/opt/3xui-work-sun/` до запуска `preview_install.py` (`release/universal_installer.py`):** добавлен хелпер `_sync_manifest_to_opt()`, копирующий актуальный подписанный `RELEASED`-манифест (`--manifest` и его `.sig` без следования симлинкам) в `/opt/3xui-work-sun/release-manifest.json(.sig)` всегда при `src.resolve() != dst.resolve()`. Устранена ошибка `component manifest differs from pinned baseline` при чистой установке через `quick-install.sh --version vX.Y.Z` (когда в тарболе тега лежит `CANDIDATE`-манифест со старым `panel/x-ui` SHA-256).
- **Совместимость `awk`-фильтра очистки `iptables` с `mawk` на Ubuntu 24.04/26.04 (`uninstall.sh`):** выражение фильтрации правил переведено в однострочный POSIX-совместимый вид без переноса строки после `(`, устраняя синтаксическую ошибку `mawk: unexpected newline or end of string`.
- **Регрессионные тесты:** добавлены тесты в `tests/release/test_universal_installer_security.py` (копирование явного `RELEASED` `--manifest` + `.sig`, запрет симлинков, прохождение `matches_pinned_files`) и `tests/release/test_uninstall_and_version_pin.py` (проверка фильтра `iptables` в `uninstall.sh` под `mawk`/`awk`).

## [v1.13.2] — 2026-12-22

### Fixed
- **Чистая установка при предсозданном `/var/lib/3xui-work-sun/web-state.json` (`release/preview_install.py`):** введён единый fail-closed хелпер `_is_fresh_panel_host()`, проверяющий реальные маркеры установленной панели и журналов (`x-ui.db`, `awg/`, `preview-*.json`, `/opt/3xui-work-sun/{panel,awg}`) вместо факта существования каталога `DATA`. Устранён пропуск `install_candidate.py` и падение `ownership.inspect_installed(...)` на шаге `[1/10]` после `web set <placeholder>` (при сохранении fail-closed отказа на симлинках и частично развёрнутых артефактах).
- **Изолированный запуск `install_candidate.py` из каталога `staged` (`tools/fetch_preview_components.py`, `tools/build_all_components.py`, `release/preview_install.py`):** `host_platform.py` добавлен в `_CANDIDATE_FILES`, `_CANDIDATE_RELEASE_FILES` и побайтовую сверку `verify_package()` (вместе с `upgrade_candidate.py`), устраняя `ModuleNotFoundError: No module named 'host_platform'` при запуске из `/tmp/3xui-work-sun-components-*/staged/`.
- **Сохранение `stderr` во всех режимах `ui_run_step` (`quick-install.sh`):** заменено `exec 9>&- 2>/dev/null || true` на `exec 9>&-` во всех трёх ветках (`VERBOSE`, `UI_IS_TTY=1`, `UI_IS_TTY=0`), так как bare `exec ... 2>/dev/null` перенаправлял `fd 2` всего subshell в `/dev/null` и съедал диагностику `nginx -t`, `PREVIEW_INSTALL_INCOMPLETE` и `INSTALL_FAILED` в `/var/log/3xui-work-sun/install.log`.
- **Чистая установка на `arm64` (`release/upgrade_candidate.py`, `release/preview_transport.py`, `release/preview_install.py`):** добавлена архитектурно-осведомлённая валидация `matches_pinned_files(..., arch=..., sources=...)` и `inspect_installed()` (с проверкой `ELF64 arm64` и `PINNED_ARM64_XRAY_ARCHIVE_SHA256`), автономный импорт `host_platform` в `upgrade_candidate.py` для изолированного `staged`, а также динамический путь `xray_binary_path()` / `render_service_unit()` в `preview_transport.py`.
- **Регрессионные тесты:** добавлены 4 сценария в `tests/release/test_preview_install.py`, `tests/release/test_ubuntu_and_arch_support.py` и `tests/release/test_quick_install_ssh_resilience.py` (включая проверку синхронности `PINNED_ARM64_XRAY_ARCHIVE_SHA256` с `build_all_components.XRAY_ARCHIVES['arm64']`).

## [v1.13.1] — 2026-12-21

### Fixed
- **`scripts/verify_release_consistency.py --installed`:** добавлена поддержка актуальной схемы `/var/lib/3xui-work-sun/xray-core-state.json` с верхнеуровневыми полями `activeProfile` и `sha256` (с сохранением обратной совместимости с вложенным объектом `current.binary_sha256`), благодаря чему `--installed --require-signature` возвращает `CONSISTENT` (`rc=0`) на хостах с активным ядром `jolymmiles-h2flow`.
- **`release/firewall_sync.py`:** исправлен парсер заголовков цепочек `nft -a list table ...` (`^chain\s+([A-Za-z0-9_.-]+)\s*\{`), корректно обрабатывающий строки вида `chain input { # handle <N>` и вычищающий осиротевшие правила `ovpn-*` / `tt-*` из всех таблиц `nftables`.
- **Регрессионные тесты:** обновлены `tests/release/test_ubuntu_and_arch_support.py` и `tests/release/test_firewall_and_orphan_cleanup.py`.

## [v1.13.0] — 2026-12-21

### Added
- **Официальная поддержка Ubuntu 24.04 LTS (`noble`) и Ubuntu 26.04 LTS (`resolute`) + полная разблокировка `arm64` (`aarch64`) (`ADR-027`):**
  - Добавлен единый модуль валидации платформы `release/host_platform.py`; сняты ограничения `Debian 13 / x86_64-only` в `quick-install.sh`, `install.sh`, `release/universal_installer.py`, `release/install_candidate.py`, `release/preview_install.py`, `release/safe_updater.py`, `release/panel_rollback.py`, `release/xray_core_manager.py` и `tools/{fetch_preview_components,build_all_components}.py`.
  - В `.github/workflows/core-ci.yml` добавлена fail-closed матрица `debian:trixie-slim`, `ubuntu:24.04` и `ubuntu:26.04` с полными Python-сьютами, реальной проверкой `nginx -t` на сгенерированном двухдоменном конфиге и `nft -c -f`.
- **Единый персистентный контур фаервола (`3xui-work-sun-firewall.service` + `release/firewall_sync.py`):**
  - Обязательная установка `nftables`, `iproute2`, `libcap-ng0`, `libsystemd0` в `quick-install.sh` и `preview_install.py`.
  - Персистентный systemd-юнит `configs/systemd/3xui-work-sun-firewall.service` восстанавливает `table inet xui_work_sun`, `sysctl.d` (`net.ipv4.ip_forward = 1` + IPv6 forwarding) и правила `ufw` после перезагрузки ОС, включая порты слотов Multi-Exit Cascade (`24444+slot/udp`, `29178+slot/udp`) и TrustTunnel.
  - Автоматический сборщик сирот `cleanup_orphaned_tunnels()` (Python) и `discoverDiskInstanceIDsLocked()` (Go `Reconcile()` в `internal/trusttunnel` и `internal/openvpn`) вычищает осиротевшие правила `tt-*`/`ovpn-*`, dead-юниты `x-ui-{trusttunnel,openvpn}@*` и каталоги `/etc/x-ui/{trusttunnel,openvpn}`.

### Changed
- **Адаптивный Nginx (`1.24.0`..`1.28.x`) без сторонних репозиториев:** `release/preview_nginx_packages.py` поддерживает штатные пакеты Ubuntu APT; `preview_two_domain.py`, `preview_transport.py` и `web/manager/nginx_integrator.py` рендерят `listen ... ssl http2;` для Nginx `< 1.25.1` (Ubuntu 24.04 `1.24.0`) и `http2 on;` для `>= 1.25.1` (Debian 13 / Ubuntu 26.04); при чистой установке безопасно удаляется стоковый симлинк `/etc/nginx/sites-enabled/default`.
- **Кросс-дистрибутивная сборка `openvpn-errorfree` (`OPENSSL_3.0.0` / `GLIBC_2.38`):** джоба `build-openvpn-errorfree` в `.github/workflows/build-release.yml` переведена на контейнер `ubuntu:24.04` с `objdump -T` ABI-проверкой (запрет символов `OPENSSL_3.2+` / `GLIBC_2.39+`), обеспечивая совместимость единого бинарника на Ubuntu 24.04 LTS, Debian 13 и Ubuntu 26.04 LTS.
- **Синхронная работа `nftables + ufw` и `ProtectSystem=full`:** в `configs/systemd/3xui-work-sun.service` расширен `ReadWritePaths` (`-/etc/ufw -/run`, обновлён SHA-256 в `release/upgrade_candidate.py`); `panel-src/internal/trusttunnel/network.go` применяет правила аддитивно (`nft` + активный `ufw`) и очищает правила по тегу `tt-<id>` даже при `port == 0`.
- **Единый стандарт клиентов `starter-*`:** дефолт `3xui-work-sun inbound create-h2flow --email` изменён на `starter-vless-xhttp-h2flow`; `release/host_migration.py` идемпотентно мигрирует старые системные `cascade-<slug>-<proto>-starter` → `starter-cascade-<slug>-<proto>` без затрагивания кастомных клиентов.

### Fixed
- **`SafeUpdater` SQLite WAL rollback и sidecar integrity:** `_restore_from_verified_backup()` в `release/safe_updater.py` теперь останавливает панель, удаляет `-wal`/`-shm`, атомарно восстанавливает `database/x-ui.db` с `PRAGMA integrity_check` и переподписывает `installed-release.json.integrity.json` (аналогичный фикс sidecar в `release/panel_rollback.py`).
- **`scripts/verify_release_consistency.py --installed`:** корректно верифицирует активное ядро `jolymmiles-h2flow` через `/var/lib/3xui-work-sun/xray-core-state.json` и архитектуру `arm64`.
- **`nginxHttpSynced: false` после миграции `v1.12.x`:** `release/host_migration.py` записывает SHA-256 конфига Nginx в ключ `state['nginx']` файла `preview-web.json` (удаляя ошибочный `nginx_sha256`) и автоматически исправляет состояние на уже мигрированных хостах при `--upgrade`.
- **Go `CascadeStatus.ExitCount`:** добавлено поле `ExitCount int` (`json:"exitCount"`) в `panel-src/internal/web/service/cascade.go`, восстановившее отображение счётчика `N/8` в React UI (`/panel/cascade`).
- **Дубли правил `UDP 443 -> 24443` и широкий `MASQUERADE`:** удаляется устаревшая отдельная таблица `inet xui_work_sun_hy2`, добавлен `iifname != "lo"`, сужено правило `ip6tables -t nat POSTROUTING`.
- **Полная очистка в `uninstall.sh`:** добавлена зачистка `3xui-work-sun-firewall.service`, `/etc/3xui-work-sun/hy2-udp443.nft`, fallback-правил `iptables`/`ip6tables`, правил `ufw` и безопасный fallback `sqlite3 .backup` при отсутствии `python3`.
- **SonarCloud `S1313`:** устранены захардкоженные IP-литералы в `panel-src/internal/openvpn/types.go` и `release/preview_ipv6_inbounds.py`.

## [v1.12.2] — 2026-12-21

### Fixed
- **Retry ожидания локального API панели в `release/xray_core_manager.py`:** в `_verify_post_restart_health()` добавлен цикл повторных попыток (`15s` таймаут, интервал `0.5s`) для транзиентных ошибок (`Connection refused` / `panel API request failed`) сразу после `systemctl restart 3xui-work-sun.service`, что устраняет ложный авто-откат ядра при `3xui-work-sun core switch jolymmiles-h2flow`.
- **Сохранение живого бинарника Xray и целостности `xray-core-state.json` в `release/host_migration.py`:** при миграции с `3xui-pro-fork` всегда переносится живой `panel/bin/xray-linux-{amd64,arm64}` (даже если `/opt/3xui-work-sun/panel/` уже существует), а устаревшие пути `3xui-pro-fork` и служба `3xui-pro-fork.service` в `xray-core-state.json` переписываются на `3xui-work-sun` с пересчётом `_integrity.sha256` и sidecar.
- **Прозрачная диагностика `preflight` и автосинхронизация ядра в `quick-install.sh`:** убрано `>/dev/null` у `preflight check-config --json` в `_finalize_upgrade_checks()` и `_finalize_clean_install_checks()` с явной проброской кода возврата (`|| return $?`) для non-TTY режима; в `run_upgrade` добавлена автосинхронизация `_ensure_expected_xray_core_if_needed()`, восстанавливающая `jolymmiles-h2flow` при дрейфе активного бинарника до шага preflight.
- **Регрессионные тесты:** добавлены тесты в `tests/release/test_xray_core_manager.py`, `tests/release/test_host_migration.py` и `tests/release/test_quick_install_ssh_resilience.py` (`251` тест в `tests/release`).

## [v1.12.1] — 2026-12-21

### Fixed
- **Устойчивость `quick-install.sh` к обрыву SSH-соединения (`ADR-026`):**
  - Все мутирующие режимы (`--upgrade`, `--install`, `--rollback`, `--uninstall`) по умолчанию запускаются в изолированном фоновом воркере через `systemd-run --unit=3xui-work-sun-installer` (`system.slice`, `StandardInput/Output/Error=null`, `KillMode=process`, `--collect`) с автоматическим fallback на `setsid` для сред без активного `systemd` (Docker CI / chroot).
  - Воркер запускается через явный бинарник `bash` для совместимости с `noexec` монтированием `/run` на Debian 13; при запуске через пайп `curl ... | sudo bash -s -- ...` скрипт самоматериализуется из памяти через `init_globals()` + `declare -f` (без `eval` и `/tmp/`).
  - NUL-разделённые `0600` `.env`/`.args` файлы удаляются сразу после чтения в память и дополнительно зачищаются двойным `trap EXIT` при любом исходе; эксклюзивный `flock` на `/run/3xui-work-sun/installer.lock` (с закрытием `exec 9>&-` в дочерних шагах) поддерживает `Auto-Attach`, fail-closed `INSTALLER_BUSY` при конфликтах и флаги `--detach`, `--foreground`/`--no-detach`, `--attach`, `--no-attach`, `--status`.
  - Построчный сброс (`PYTHONUNBUFFERED=1`) напрямую в `/var/log/3xui-work-sun/install.log` (`0600`) с маркерами `>>> STEP START / <<< STEP OK|FAIL` и ротацией предыдущего лога в `/var/log/3xui-work-sun/install.prev.log` (`0600`).
- **Автотесты:** добавлен набор `tests/release/test_quick_install_ssh_resilience.py` (5 тестов: выживание после `SIGHUP`/`SIGTERM`, `systemd-run` + `noexec`/setsid, очистка секретов в `trap EXIT`, `flock` + `Auto-Attach` + изоляция fd 9, построчный flush и ротация `install.prev.log`).

## [v1.12.0] — 2026-12-20

### Changed
- **Полный отказ от `3xui-pro-fork` во всех слоях ОС (`ADR-025`):** удалены `release/3xui-pro-fork*.service`; бинарники, данные, логи, веб-заглушки, ACME HTTP-01 webroot, конфиг Nginx и служба `systemd` полностью консолидированы в единый контур `3xui-work-sun` (`/opt/3xui-work-sun`, `/var/lib/3xui-work-sun`, `/var/log/3xui-work-sun`, `/var/www/3xui-work-sun`, `/var/backups/3xui-work-sun`, `/etc/nginx/conf.d/3xui-work-sun-preview.conf`, `3xui-work-sun.service`).
- **Единый стандарт именования стартовых и каскадных клиентов (`starter-*`):** все стартовые клиенты переведены на единый формат `starter-<протокол>[-v6]` (`starter-vless-xhttp-tls`, `starter-vless-xhttp-h2flow`, `starter-vless-reality-vision`, `starter-vless-reality-xhttp`, `starter-hysteria2`, `starter-amneziawg`, `starter-wireguard`, `starter-openvpn`, `starter-tt-*`, `starter-*-v6`) и `starter-cascade-<slug>-<протокол>`; в `vps_geo_remark.py` добавлены заголовки `🛡️ TrustTunnel ...` для всех 4 профилей TrustTunnel Suite.

### Added
- **Транзакционный авто-мигратор `release/host_migration.py`:** при запуске `quick-install.sh --upgrade` на серверах `<= v1.11.1` автоматически создаёт резервный снапшот, переносит БД/state/Nginx/Certbot renewal (`webroot_path` + `flock`) в `3xui-work-sun`, мигрирует старые системные имена клиентов (`preview-P0/P1/P3`, `h2flow-client`, `starter-amneziawg31`, `starter-*-v6`) с 100% сохранением `UUID`, ключей, `subId` и трафика, запускает `3xui-work-sun.service` и удаляет все старые пути `3xui-pro-fork` (с авто-откатом при сбое).
- **Интерактивный цветной TUI-инсталлятор, финальная таблица и `3xui-work-sun info` (`release/install_ui.py`):** в `quick-install.sh` добавлены баннер, живая шкала прогресса `[████████░░░░] %` со спиннером и таймингами `✔`, запись подробного лога в `/var/log/3xui-work-sun/install.log` (`0600`), флаг `--verbose`, полная Unicode-таблица в самом конце установки (после поднятия всех 12/17+ протоколов) с сохранением копии в `/root/3xui-work-sun-access.txt` (`chmod 0600`, удаляется при `uninstall.sh --purge-data`) и CLI-команда `sudo 3xui-work-sun info [--json]`.

## [v1.11.1] — 2026-12-19

### Fixed
- **Топ-левел CLI-диспетчеры (`bin/3xui-work-sun`, `web/manager/cli.py`, `ADR-024`):** добавлена секция `'uninstall'` в маршрутизацию команд (устранена ошибка `unknown section 'uninstall'` при вызове `3xui-work-sun uninstall --full`), обновлена справка `bin/3xui-work-sun --help` под нейтральную терминологию Multi-Exit (`Entry -> Exit`).
- **Полная очистка `nftables`, `systemd` и файлов в `uninstall.sh` (`ADR-024`):**
  - удаляются из памяти ядра все управляемые таблицы `nftables`: `inet xui_work_sun` (снимает перехват `UDP :443 -> :24443`, `drop` на `8443/9443/10443` и IPv6 `masquerade`), `inet xui_work_sun_hy2`, `inet xui_trusttunnel`, `inet xui_trusttunnel_relay`, `inet xui_openvpn`, `ip xui_openvpn_nat`, `ip6 xui_openvpn_nat`, динамические `inet xui_awg*` и kernel-интерфейсы `xui-awg*`;
  - добавлен флаг `--plain` в `systemctl list-units` (устраняет поломку `awk '{print $1}'` на маркере `●` у `failed` Multi-Exit инстансов `x-ui-trusttunnel@*.service` / `x-ui-openvpn@*.service`), очистка симлинков в `multi-user.target.wants/` и `systemctl reset-failed`;
  - при `--purge-data` дополнительно удаляются `/etc/x-ui` целиком (включая `node_token_key.json`), `/var/log/x-ui`, `/etc/nginx/conf.d/3xui-work-sun-preview.conf`, `/root/exit-cascade-bundle.json` и `/root/de-cascade-bundle.json`, а при `--purge-backups` — также `/var/backups/3xui-work-sun`; `/var/lib/3xui-preview-acme` по-прежнему сохраняется по умолчанию;
  - добавлен нативный флаг `uninstall.sh --dry-run` и явное предупреждение `UNINSTALL_WARN` в `stderr` при ошибке `nginx -t`; в `release/work_sun_cli.py` гарантировано удаление временного `/tmp/.3xui-uninstall-*.sh`.
- **`quick-install.sh`:** исправлены расчёт `starterInboundCount` в `--dry-run` (учтены `TrustTunnel` `suite`/`single` и `+5` для `--ipv6 enable`) и лог `TRUSTTUNNEL-IPV6 :28444`; убрано устаревшее автоотключение локальных `OpenVPN` и `TrustTunnel` при передаче `--cascade-bundle`.

### Documentation & Tests
- **Тотальная синхронизация документации под `v1.11.1`:** актуализированы все корневые документы, витрины `README.md` / `README.en.md`, `THIRD_PARTY_NOTICES.md`, `docs/*`, `tools/trusttunnel-import/README.md`, `release/distribution/README.md`, `panel-src/frontend/{CLAUDE,README}.md` и `.github/*`; устранена коллизия нумерации ADR в `docs/DECISIONS.md`; 4 исторических отчёта снабжены архивной плашкой.
- **Mock-rootfs тесты и `shellcheck`:** расширен `tests/release/test_uninstall_and_version_pin.py` (изолированный `mock-rootfs` с `● failed` Multi-Exit инстансами, всеми таблицами `nftables`, WAL-бэкапом, сохранением ACME, проверкой `bin/3xui-work-sun uninstall` и идемпотентностью).

## [v1.11.0] — 2026-12-18

### Added
- **Multi-Exit каскад (`1 Entry → до 8 Exits`, `cascade-state-v3`, `ADR-023`):**
  - Поддержка до `8` независимых выходных узлов на одном Entry-сервере с уникальными `exitId` (`[a-z0-9-]{2,16}`), отображаемыми метками (`label`), отдельными Xray outbound'ами (`exit-<slug>-xhttp`, `exit-<slug>-vision`), fail-closed балансировщиками (`exit-<slug>-balancer`) и индивидуальным live-мониторингом `burstObservatory`.
  - Детерминированный аллокатор слотов (`slot 0..7`) для непересекающихся портов (`XHTTP` loopback, `Vision`, `TrustTunnel` TT-B, `Hysteria2`, `AmneziaWG 3.1`), `/24` подсетей AWG, мульти-маршрутов Nginx HTTP (`cascade_xhttp_routes` в `preview-web.json`) и блоков `SubSortIndex` (`18 + slot*5 .. 22 + slot*5`), с проверкой `x-ui.db`, `RESERVED_PORTS`, `ss` и `ip route`.
  - Бесшовная авто-миграция одиночного `cascade-state-v2` (`v1.10.0`) → `cascade-state-v3` (`slot: 0`, `legacyTagLayout: true`) без обрыва активных клиентов и смены портов/путей.
  - Редактирование настроек существующего выхода (`label`, `ipFamily`, `routingPreset`, протоколы) без повторной загрузки бандла (`POST /panel/api/cascade/update-exit`, CLI `3xui-work-sun cascade update-exit`), обновление бандла конкретного `exitId`, изолированное переключение `mode` и удаление одного выхода без влияния на остальные.
  - Разрешение экспорта локальных direct-инбаундов на активном Entry-узле (`--allow-on-entry` / `confirmActiveEntry: true`) со строгим исключением `CASCADE-*` и `forwardMode == "socks5"` для защиты от транзитных петель.
  - Обновлённый React UI `/panel/cascade` (карточки всех выходов, модалка редактирования настроек, выбор протоколов, предупреждение о легаси-бандлах, чекбокс подтверждения экспорта на активном Entry) и синхронизированная спецификация OpenAPI (`endpoints.ts` + `public/openapi.json`).

### Fixed
- **Устранён баг `xhttp-primary: Недоступен` (Вариант 1A):** `export-bundle` экспортирует `xhttp-primary` как `vless-tls-xhttp` (`:443` за Nginx HTTP/2 TLS 1.3 → `127.0.0.1:19441`) с уникальным email `<trunk-email>-xhttp-tls` (по умолчанию `cascade-entry-trunk-xhttp-tls`), рядом с `vision-fallback` (`vless-reality-vision`, `:443` через Nginx stream). Для старых бандлов `v1.10.0` с коллизией `SNI:443` выдаётся предупреждение `LEGACY_V110_XHTTP_REALITY_443_COLLISION`, а недостижимый дубликат автоматически исключается из балансировщика.
- **Защита пользовательских и `CASCADE-*` тегов в Go `InboundService.UpdateInbound`:** сохраняется `oldInbound.Tag` при пустом `tag` из UI-формы и отклоняется переименование `CASCADE-*` тегов; глобальный `cascade delete` дополнительно зачищает осиротевшие `Cascade *` (`in-*`, `sub_sort_index >= 18`).
- **Полная синхронизация стартовых клиентов и канонический JSON AWG:** стартовые клиенты `cascade-<slug>-*-starter` синхронизируются во все 4 таблицы SQLite (`clients`, `client_inbounds`, `client_traffics`, `hosts`); `CASCADE-*-AMNEZIAWG-3.1` использует каноническую схему `{"server": {...}, "clients": [...]}`; удаление правил каскада в Xray опирается также на `inboundTag` (на случай стирания `comment` функцией `stripDisabledRules()`).

## [v1.10.0] — 2026-12-16

### Added
- **Выделенные каскадные инбаунды `CASCADE-*` и нативный мост `CASCADE-TRUSTTUNNEL` (TT-B, `ADR-022`):**
  - Локальные инбаунды входного узла (включая локальные `TrustTunnel` и `OpenVPN`) больше никогда не отключаются и продолжают работать напрямую (`direct`).
  - Каскад создаёт отдельные инбаунды с тегами `CASCADE-*` (`SubSortIndex` `18..22`), доступные для выбора в разделах «Входящие» и «Клиенты»: `CASCADE-VLESS-XHTTP-TLS` (`:443` за Nginx TLS на рандомизированном пути `/assets/cascade-<12hex>/` → `127.0.0.1:19446`), `CASCADE-VLESS-REALITY-VISION` (`:20445/tcp`), нативный `CASCADE-TRUSTTUNNEL` (`:29443` TCP+UDP с `[forward_protocol.socks5]` → Xray loopback SOCKS5 `127.0.0.1:(62900+id)` с `auth: "password"`, `udp: true` и `sniffing routeOnly: true`), плюс опциональные `CASCADE-HYSTERIA2` (`:24444/udp`) и `CASCADE-AMNEZIAWG-3.1` (`:29178/udp`, `10.88.33.0/24`).
  - Правила маршрутизации каскада привязаны строго к `inboundTag: ["CASCADE-*"]` → `exit-balancer` (fail-closed) с опциональным серверным пресетом `Bypass РФ (ru-direct)`.
- **Транзакционный откат (`CascadeTransaction`), `resync` и всегда доступное удаление (`delete`):**
  - Все мутации каскада (`set-exit`, `mode`, `resync`, `disable`, `delete`) выполняются в all-or-nothing транзакции под `cascade.lock` с резервной копией SQLite (Backup API), конфигов Nginx/Xray и `SIGTERM`-ожиданием (`CascadeCommandTimeout = 60s`).
  - Добавлены эндпоинты `POST /panel/api/cascade/resync` и `POST /panel/api/cascade/delete`, команды CLI `3xui-work-sun cascade resync` (`rollback`) и `cascade delete`, а также кнопки **«Восстановить синхронизацию»** и всегда доступная **«Удалить каскад»** в шапке `/panel/cascade` (включая состояния ошибки и рассинхронизации).
- **Полное удаление стека (`--uninstall` / `uninstall --full`) и fail-closed пиннинг версий (`--version <tag>`):**
  - `quick-install.sh --uninstall` (`--purge-all`, `--yes`, `--purge-acme`, `--purge-backups`) и `3xui-work-sun uninstall --full` вызывают единый `uninstall.sh` (копируется в `/opt/3xui-work-sun/uninstall.sh`, самоудаление через временный файл `0700`); расширена зачистка `/usr/local/sbin/{openvpn-errorfree,trusttunnel-endpoint}`, `/etc/sysctl.d/99-3xui-work-sun-ipv6.conf`, `/etc/nftables.d/3xui-work-sun.nft` и стартовых выгрузок `/root/starter-*`; `/var/lib/3xui-preview-acme` сохраняется по умолчанию.
  - `quick-install.sh [--upgrade] --version <tag>` полностью устраняет split-brain: код скачивается строго с `refs/tags/<tag>.tar.gz`, проверяются Ed25519-подпись `release-manifest.json.sig`, `releaseTag == <tag>`, `releaseStatus == "RELEASED"` и SHA-256 всех `releaseFiles` и бинарников; добавлен защитный барьер даунгрейда (`--allow-downgrade` + проверка `SCHEMA_CONTRACT_VERSION` и активного каскада/TrustTunnel).

### Fixed
- **Левое меню и тема на `/panel/cascade`:** `CascadePage.tsx` обёрнут в стандартный каркас `<ConfigProvider theme={antdThemeConfig}><Layout><AppSidebar /><Layout className="content-shell">...</Layout></Layout></ConfigProvider>` с автоматической инвалидацией кеша TanStack Query (`keys.inbounds.options()`, `keys.inbounds.root()`, `keys.clients.root()`, `keys.xray.root()`).
- **Нейтральная терминология UI (`ru-RU` / `en-US`) и OpenAPI:** раздел и заголовки переименованы в «Каскад» / «Cascade», роли — в «Входной узел (Entry / Relay)» и «Выходной узел (Exit)»; упоминание РФ оставлено только в опциональном пресете `Bypass РФ (ru-direct)`.
- **Устранена ложная рассинхронизация `Nginx stream`:** `release/preview_trusttunnel.py` (`ensure_nginx_trusttunnel_mux443`) переведён на единый `preview_transport.update_managed_stream_config()` с сохранением `trusttunnel_mux443_sni` в `preview-web.json`; в `_probe_live_health()` исправлена проверка `'http2_and_quic'` → `'both'`, а в `_rebuild_entry_http_conf()` и `CASCADE-HYSTERIA2` — единый резолвер ACME-сертификатов `live/3xui-preview`.

## [v1.9.0] — 2026-12-16

### Added
- **Веб-интерфейс управления нативным каскадом `Клиент → RU VPS → DE VPS` прямо в панели (`ADR-021`):**
  - **Страница `/panel/cascade` («Каскад (RU → DE)»):** единый экран статуса роли (`standalone` / `cascade` / `direct`), live-индикации DE-выхода, статуса `Nginx stream` (сверка SHA-256 с `preview-web.json`), `nftables` (`inet xui_trusttunnel_relay`), live-метрик `burstObservatory` (`alive` / `RTT ms`) для `de-exit-xhttp` и `de-exit-vision`, а также таблицы пробрасываемых профилей TrustTunnel и копируемого в один клик списка `Bypass РФ (RU → direct)` (построчно и в формате TOML). Полная RU/EN локализация без внешних CDN.
  - **Управление ролями DE и RU из браузера:** скачивание `de-cascade-bundle.json` на DE-узле с модальным подтверждением и `Cache-Control: no-store` (одноразовый `0600` temp-файл с немедленным удалением), загрузка `.json` файла (drag-and-drop, лимит `256 KiB`) или вставка JSON (с автоочисткой буфера после отправки) на RU-узле, безопасный предпросмотр `Dry-Run`, синхронный переключатель `cascade` ↔ `direct` и модальное отключение (`disable` + опциональный `--purge-state`).
  - **REST API `/panel/api/cascade/*` (`GET /status`, `POST /export-bundle`, `POST /dry-run`, `POST /set-exit`, `POST /mode`, `POST /disable`):** строгий доступ только для сессии администратора (`CSRF`) или токена `scope=admin`, передача бандла в Python SSOT через `stdin` (`--bundle -`) без утечки секретов в `argv`, синхронизация OpenAPI (`endpoints.ts` + `public/openapi.json` + `TestRouteRegistryContract`).
  - **Zero-502 / Zero-AWG-drop Reconcile и двухуровневая блокировка:** Go вызывает `3xui-work-sun cascade ... --no-restart --json`, после чего внутри процесса выполняет `TrustTunnel/OpenVPN Reconcile()` и `XrayService.RestartXray(true)` без перезапуска `MainPID` (сохраняя HTTP-сессию браузера и все туннели `AmneziaWG 3.1`). Добавлены `cascadeMu` (`409 Conflict`), координация с `TrustTunnelJob`/`OpenVPNJob`, POSIX `flock` `/var/lib/3xui-pro-fork/cascade.lock` и SQLite `busy_timeout=15000`.
  - **Алиас `tt-preset` и выравнивание `systemd`:** поддержан алиас `all-tunnel` → `full` в CLI и API; синхронизированы `ReadWritePaths` в `configs/systemd/3xui-work-sun.service`.

## [v1.8.0] — 2026-12-16

### Added
- **Нативный каскадный режим `Клиент → RU VPS → DE VPS` (`ADR-020`, `release/cascade_relay.py`):**
  - **L7-каскад в Xray на RU VPS:** `VLESS REALITY XHTTP` (основной) + `VLESS REALITY Vision` (резервный) с балансировщиком `de-exit-balancer` (`burstObservatory` / `leastPing`) строго в режиме **fail-closed** (без `fallbackTag: "direct"`). Безопасный split-routing (`geosite:category-ru`, `geosite:tld-ru`, `.xn--p1ai`, `geoip:ru` → `direct`, остальное → `de-exit`) с `domainStrategy: "AsIs"` (нулевая утечка доменов в DNS российского хостера), авто-включением `sniffing: ["http", "tls", "quic"]` (`routeOnly: true`) на клиентских инбаундах Xray (включая `WireGuard` и `Hysteria2`) и детерминированной совместимостью с `warp_presets.py`.
  - **Прозрачный L4-проброс `TrustTunnel suite` (TCP + UDP + `:443` `ssl_preread`):** расширен единый `Nginx stream` (`release/preview_transport.py`) для L4-маршрутизации `tt.<de-domain> -> <DE_IP>:443` и dedicated TCP/UDP портов (`28443/tcp`, `28445/tcp+udp`, `28446/tcp`, `[<RU_V6>]:28444/tcp+udp`) с атомарной синхронизацией `SHA-256` `transport.stream` в `preview-web.json` и таблицей `nftables` `inet xui_trusttunnel_relay` (`3xui-work-sun-tt-relay.service`), без терминации TLS и с полным сохранением `0x08`, `0x0B` и `0x0F`.
  - **Pairing Bundle `DE → RU` (`cascade-bundle-v1`, `0600`) и CLI `3xui-work-sun cascade`:** команды `export-bundle` (на DE), `set-exit`, `mode <cascade|direct>`, `status` (без вывода секретов), `export-trusttunnel`, `disable`, плюс флаги `quick-install.sh` (`--cascade-bundle`, `--cascade-ip-family`, `--cascade-tt-preset`) и расширение лёгкого `--role ru-relay --relay-trusttunnel`.
  - **Подписки и клиентский пресет `RU → direct` для TrustTunnel:** выдача переписанных профилей (`addresses = RU`, `SNI/cert/keys = DE`) в `panel-src/internal/sub/trusttunnel.go` строго для активных `subId` RU-панели, генерация `.toml` с `vpn_mode = "general"` и `exclusions_tcp_early_ack_enabled = true`, и новая офлайн-вкладка **«Bypass РФ (RU → direct)»** в `tools/trusttunnel-import/import-tt.html`.

### Fixed
- **Синхронизация чистого удаления в `uninstall.sh`:** добавлена зачистка `3xui-work-sun-hy2-udp443.service`, `3xui-work-sun-tt-relay.service`, `x-ui-openvpn@*`, `x-ui-trusttunnel@*`, `99-3xui-ru-relay-stream.conf`, управляемых таблиц `nftables` (`inet xui_work_sun_hy2`, `inet xui_trusttunnel`, `inet xui_trusttunnel_relay`, `ip6 xui_openvpn_nat`) и `/etc/3xui-work-sun/` (с включением в финальный `0700` бэкап при `--purge-data --confirm-purge-data`).

## [v1.7.2] — 2026-12-15

### Fixed
- **Белый список каталогов `path_safety.safe_confined_path` при чистой установке с `--ipv6 enable` (`release/path_safety.py`):**
  - Устранена ошибка `path '/etc/sysctl.d/99-3xui-work-sun-ipv6.conf' is outside allowed directories` при применении IPv6 forwarding в `release/net_dualstack.py`.
  - По итогам полного статического аудита всех путей записи установщика в `_STATIC_ALLOWED_ROOTS` добавлены легитимные системные каталоги: `/etc/sysctl.d`, `/etc/nftables.d`, `/etc/3xui-work-sun`, `/etc/systemd/system`, `/var/lib/3xui-preview-acme`, `/var/www/3xui-work-sun` и `/root` (для стартовых клиентских профилей и бандлов вне зависимости от текущей рабочей директории).
  - Сохранена fail-closed защита от записи в чувствительные системные пути (`/etc/shadow`, `/etc/passwd`) и path traversal (`..` / symlink escape); добавлены регрессионные тесты в `tests/release/test_path_safety.py`.

## [v1.7.1] — 2026-12-15

### Fixed
- **Устойчивая установка Nginx из Debian 13 Security (`release/preview_nginx_packages.py`, `release/preview_install.py`):**
  - Устранена ошибка `HTTP Error 404: Not Found` при скачивании удалённых из `deb.debian.org/debian-security/pool/` старых `.deb`-пакетов (`1.26.3-3+deb13u11`) после выхода security-обновления Debian `1.26.3-3+deb13u12`.
  - Установка `nginx`, `nginx-common` и `libnginx-mod-stream` переведена на штатный GPG-подписанный `apt-get install` (`debian13-apt-signed`) с поддержкой `amd64` и `arm64` и fail-closed проверкой минимальной версии Debian 13 (`>= 1.26.3-3+deb13u11`) до и после установки.
  - Обновлены контракт манифеста (`release/release_contract.py`, `scripts/generate_release_manifest.py`) и модульные тесты (`tests/release/test_standalone_preview.py`, `tests/release/test_safe_updater.py`).

### Added
- **Клиентские офлайн-инструменты импорта профилей TrustTunnel (`tools/trusttunnel-import/`):**
  - `import-tt.html` — автономная однофайловая страница (чистый HTML/CSS/JS без внешних CDN и сетевых запросов, `connect-src 'none'`) с вкладками пакетной конвертации `.toml` → `tt://?` (TLV v2 `0x00`..`0x10`, PEM→DER `0x08`, приоритет `0x0F` над `0x0B`) и валидации ссылок `tt://?` (защита от обрезанных ссылок с остатком 6 бит) для вызова системного Android Intent;
  - `import_toml_to_tt.py` и `import-tt.ps1` — консольный конвертер/импортер на стандартной библиотеке Python 3.11+ (`tomllib`, `os.startfile`) и обёртка PowerShell 7+ (`Start-Process` для `.toml`, `.txt`, `.uri`, `.link`) с режимами пошагового импорта, `--auto`/`--delay` и кроссплатформенного `--print-only` без утечки паролей и ключей в консоль;
  - подробное руководство `tools/trusttunnel-import/README.md`, обновлённая документация `v1.7.0` и автотесты `tests/release/test_trusttunnel_import_tools.py` (включая проверку побайтового совпадения JS и Python кодировщиков).

## [v1.7.0] — 2026-12-07

### Added
- **TrustTunnel (`v1.3.1`) Advanced-параметры в Go Backend + React Frontend:**
  - Полная модель `tlsAuthType` (`none`, `client_random`, `client_random_auth_key`), строгий валидатор `ValidateClientRandomSequences` (`abcdef, 0a0b0c/0f0f0f`, чётная длина `2..64` hex, совпадение длины маски), взаимное исключение `client_random_auth_key` и `client_random_prefix` в `RenderClientTOML` и `BuildClientDeepLink` (`TagClientRandomAuthKey = 0x0F`), наследование и детерминированный `action = "deny"` в `RenderRulesTOML`.
  - Селективный серверный слушатель `listenProtocolsMode` (`both` / `http2_only` / `quic_only`, с сохранением `[listen_protocols.http1]` для совместимости с `trusttunnel-endpoint` v1.3.1) и селективным открытием `tcp`/`udp` в `nftables`/`ufw`/`iptables` (с пропуском внешних правил для loopback `127.0.0.1` и гарантированной очисткой правил в `Manager.Remove`), QUIC-тюнинг (`quicUdpPayloadSize`, `quicEnableEarlyData`, `quicAllowActiveMigration`), мультивходовый `hosts.toml` для `customSni`, автоматический SAN-пининг и перевыпуск self-signed ECDSA P-256 (`CA:TRUE`, `KeyUsageCertSign`, авто-перевыпуск устаревших `CA:FALSE` сертификатов с сохранением в SQLite), inline-импорт `tlsMode = "custom-pem"` (`tls.X509KeyPair`, `0600`) и `externalPort`.
  - Обновлённый UI (`trusttunnel.tsx` с генератором ключей/масок через Web Crypto API и построчным DNS, клиентские оверрайды в `ClientFormModal.tsx`, телеметрия в `InboundInfoModal.tsx` и `ClientInfoModal.tsx`, пересобранный `public/openapi.json`).
- **Матрица из 4 специализированных ТСПУ-профилей TrustTunnel + Nginx `:443` `ssl_preread`:**
  - Идемпотентный провижининг (`--trusttunnel-profile suite|single` в `quick-install.sh`, по умолчанию `suite`; CLI `3xui-work-sun inbound create-trusttunnel-suite`) с общим `subId`: `TT-H2-STEALTH` (`:28443`), `TT-QUIC-MOBILE` (`:28445`, PMTU `1250`, active migration), `TT-DECOY-SNI` (`:28446`, self-signed `CA:TRUE` + `customSni` + битовая маска) и `TT-MUX443-H2` (`127.0.0.1:19445`, `externalPort: 443`, self-signed `CA:TRUE`, сырой L4-маршрут `Nginx stream ssl_preread`).
  - Для выделенного `TRUSTTUNNEL-IPV6` (`:28444`, `SubSortIndex: 17`) включены `antiDpi = true` и автогенерация `client_random_auth_key`.

## [v1.6.0] — 2026-12-07

### Added
- **Полноценная end-to-end интеграция протокола TrustTunnel (`v1.3.1`, Apache-2.0):**
  - **Системный юнит и фаервол:** добавлен `configs/systemd/x-ui-trusttunnel@.service` (`ExecReload=/bin/kill -HUP $MAINPID`, `Restart=on-failure`, права `0700`/`0600`), автооткрытие TCP+UDP портов `28443` (IPv4) и `28444` (IPv6) через `nftables` (`inet xui_trusttunnel`, комментарий `"tt-<id>"`) с fallback на `ufw` и `iptables`/`ip6tables`.
  - **Go Backend (`CGO_ENABLED=0`):** добавлен протокол `model.TrustTunnel` (`"trusttunnel"`), пакет `panel-src/internal/trusttunnel/` (генерация `vpn.toml`/`hosts.toml`/`credentials.toml`/`rules.toml` с экранированием TOML и `allow_private_network_connections = false`, ACME или self-signed ECDSA P-256 TLS, Pure-Go RFC 9000 varint TLV кодировщик/декодер `tt://?`, клиентский `.toml`, опрос метрик `/clients` на loopback `127.0.0.1:<19870+id>`, защита от сброса счётчиков, усыновление активного юнита при рестарте `x-ui`), сервис `inbound_trusttunnel.go`, API `panel/api/inbounds/:id/trusttunnel/:email`, джоба `TrustTunnelJob` (изолированный WebSocket-бакет `trusttunnel`) и подписки `internal/sub/trusttunnel.go` (`trusttunnelProfiles`, `tt://?`, `<subPath>trusttunnel/<token>.toml`, форматирование `[<ipv6>]:port`).
  - **Frontend (`panel-src/frontend/`):** добавлены `Protocols.TRUSTTUNNEL`, Zod-схема `trusttunnel.ts`, форма инбаунда `TrustTunnelFields`, QR-код `tt://?` и кнопки «Copy `tt://`» / «Download `.toml`» в `ClientQrModal`, `ClientInfoModal`, `InboundInfoModal`, `ClientExportButtons` и `SubPage`, независимый бакет live speed `trusttunnel`, обновлена спецификация `public/openapi.json` и добавлены Vitest-тесты `src/test/trusttunnel.test.tsx`.
  - **Python, CLI, установщик и CI:** созданы `release/preview_trusttunnel.py` и `tests/release/test_trusttunnel.py`, добавлен выделенный `TRUSTTUNNEL-IPV6` (`:28444`, `starter-trusttunnel-v6`) в `release/preview_ipv6_inbounds.py`, команда `3xui-work-sun inbound create-trusttunnel` в `release/work_sun_cli.py`, флаги `--trusttunnel-port`, `--trusttunnel-out-file`, `--no-trusttunnel`, `--ensure-trusttunnel` в `quick-install.sh`, `.gitignore` (`*trusttunnel*.toml`) и CI-упаковка `trusttunnel-endpoint-linux-{amd64,arm64}` в `.github/workflows/build-release.yml` + `scripts/generate_release_manifest.py` + `release/release_contract.py`.

## [v1.5.5] — 2026-12-05

### Security & Code Quality
- **Закрыты оставшиеся 2 замечания SonarCloud (`Quality Gate: PASSED`):**
  - `release/preview_transport.py` (`pythonsecurity:S8705`): `check_available()` переведена на статический вызов `ss -H -ltnp` без интерполяции аргументов в командную строку со строгой валидацией TCP-портов (`1..65535`);
  - `release/preview_acme.py` (`python:S5332`): добавлена валидация IPv4/IPv6-эндпоинтов через `ipaddress.ip_address(...)`, а обязательный по RFC 8555 §8.3 HTTP-01 challenge-зонд на порту 80 изолирован в `_acme_http01_url()` с явным обоснованием для Sonar.
- **Тесты и гигиена репозитория:** добавлены unit-тесты на отклонение невалидных портов и форматирование ACME HTTP-01 эндпоинтов (`tests/release/test_preview_transport.py`, `tests/release/test_two_domain_preview.py`); дополнен `.gitignore` (`.scannerwork/`, `*.ovpn`).

### Documentation
- **Запуск одной командой и post-install руководство:** обновлены `README.md`, `README.en.md` и `docs/INSTALLATION.md` (только RFC-заглушки `example.com`, `198.51.100.10`, `2001:db8::10`) с блоками «Запуск одной командой» (IPv4-only, IPv6 Dual-Stack, Upgrade) и «Что делать дальше (после установки)» (вход в панель, подписки, `.ovpn`-профили и проверка сервисов).

## [v1.5.4] — 2026-12-05

### Added
- **Полноценная раздельная поддержка IPv6 для OpenVPN (`openvpn-errorfree`) — UDP (`udp6`) и TCP (`tcp6-server`):**
  - в Go-панели (`panel-src/internal/openvpn`, `internal/web/service/inbound_openvpn.go`, `frontend/src/schemas/protocols/inbound/openvpn.ts`) добавлена поддержка раздельных протоколов `udp6` и `tcp6-server` с привязкой к глобальному IPv6 (`local <global_ipv6>`), уникальными ULA `/64`-подсетями туннеля (`server-ipv6 fd00:10:8:<id>::/64`), директивами `push "redirect-gateway def1 ipv6 bypass-dhcp"`, `push "route-ipv6 2000::/3"` и IPv6 DNS (`push "dhcp-option DNS6 ..."`), без `explicit-exit-notify` на TCP;
  - генерация клиентских `.ovpn`-профилей (включая `/sub/ovpn/<token>.ovpn`) формирует `proto udp6` для UDP IPv6 и `proto tcp6-client` для TCP IPv6 с `remote <global_ipv6> <port>`;
  - в `network.go` / `network_linux.go` добавлены включение `net.ipv6.conf.all.forwarding=1`, правила `nftables` (`inet xui_openvpn` `input`/`forward` + `ip6 xui_openvpn_nat` `postrouting` NAT66 с очисткой по комментарию `"ovpn-<id>"`), а также fallback для `ip6tables` и `ufw` (`<port>/udp`, `<port>/tcp`);
  - в `release/preview_ipv6_inbounds.py`, `release/net_dualstack.py`, `release/work_sun_cli.py` (`3xui-work-sun inbound create-ipv6`) и `quick-install.sh --ipv6 enable` добавлено идемпотентное создание двух отдельных IPv6 OpenVPN-инбаундов с защитой от коллизий портов, `tun-ovpn-*`, подсетей, `email` и `subId`:
    - `OPENVPN-UDP-IPV6` (`proto udp6`, UDP `21194`, `10.8.11.0/24`, `fd00:10:8:11::/64`, `SubSortIndex: 11`, `remark` `[IPv6 UDP]`, `starter-openvpn-udp-v6`);
    - `OPENVPN-TCP-IPV6` (`proto tcp6-server`, TCP `21195`, `10.8.12.0/24`, `fd00:10:8:12::/64`, `SubSortIndex: 12`, `remark` `[IPv6 TCP]`, `starter-openvpn-tcp-v6`);
  - в IPv4-only режиме (без `--ipv6 enable`) поведение не меняется; обновлены `README.md`, `README.en.md`, `docs/INSTALLATION.md` (только RFC-заглушки) и добавлены unit-тесты Go и Python.

### Security
- **Исправлено замечание SonarQube `pythonsecurity:S8707` (`release/preview_ipv6_inbounds.py`):** путь `panel_state_file` в `provision_ipv6_inbounds_from_state()` теперь валидируется через `path_safety.safe_confined_path(...)` с отказом от симлинков.

## [v1.5.3] — 2026-12-05

### Fixed
- **Устранение ошибки `subId already in use` при провижининге отдельных IPv6-инбаундов (`release/preview_ipv6_inbounds.py`):**
  - каждому отдельному стартовому клиенту (`starter-reality-vision-v6` и `starter-xhttp-reality-v6`) теперь назначается уникальный `subId` без пересечения между собой и с существующими клиентами в БД (в соответствии с инвариантом `ClientService.Create`);
  - если передан `sub_id`, уже принадлежащий существующему клиенту в панели, новые IPv6 `inboundIds` привязываются к нему через `POST /panel/api/clients/<email>/attach` без вызова `clients/add`;
  - добавлено идемпотентное восстановление после частичного прогона: если `VLESS-REALITY-VISION-IPV6` / `VLESS-REALITY-XHTTP-H2-IPV6` уже созданы, но стартовый клиент к ним не привязан, повторный запуск `--upgrade --ipv6 enable` или `3xui-work-sun inbound create-ipv6` допривязывает недостающего клиента (`status: "repaired"`) и гарантированно применяет правила фаервола (`nftables`/`ufw`/`ip6tables`) и `dualstack-state.json`.
- **Регрессионные тесты:** в `tests/release/test_ipv6_inbounds.py` добавлена проверка `subId already in use` в `FakePanelAPI` и тесты на сценарии апгрейда с существующим `subId` и восстановления недостающих клиентов + правил фаервола.

## [v1.5.2] — 2026-12-05

### Added
- **Отдельные IPv6-инбаунды при установке и обновлении с `--ipv6 enable`:**
  - автоматическое идемпотентное создание двух отдельных IPv6-инбаундов при наличии глобального IPv6-адреса на сервере (например `2001:db8::10`):
    - `VLESS-REALITY-VISION-IPV6` (`VLESS + TCP Vision + REALITY`, порт `20443`, `SubSortIndex: 9`, стартовый клиент `starter-reality-vision-v6`);
    - `VLESS-REALITY-XHTTP-H2-IPV6` (`VLESS + XHTTP stream-up + REALITY`, anti-16KB hardening, порт `20444`, `SubSortIndex: 10`, стартовый клиент `starter-xhttp-reality-v6`);
  - при IPv4-only установке (без `--ipv6 enable`) отдельные IPv6-инбаунды не создаются, поведение полностью сохраняется;
  - `listen` привязывается к конкретному глобальному IPv6-адресу сервера без конфликта сокетов с IPv4-инбаундами, Nginx и Hysteria2; уникальные `email` с суффиксом `-v6` исключают коллизии `UNIQUE(email)` в `client_traffics`.
- **Новая CLI-команда `3xui-work-sun inbound create-ipv6`:**
  - ручной и идемпотентный запуск провижининга отдельных IPv6-инбаундов, обновления правил фаервола и записи `dualstack-state.json`.
- **Фаервол и подписки:**
  - автоматическое открытие IPv6 TCP-портов (`20443`, `20444`) в `nftables` (`table inet xui_work_sun`: `meta nfproto ipv6 tcp dport { 20443, 20444 } accept`), а также поддержка `ufw` и `ip6tables`-fallback;
  - в подписках для отдельных IPv6-инбаундов формируются валидные URI с IPv6-адресом в квадратных скобках (`[2001:db8::10]:20443`, `[2001:db8::10]:20444`) без отката на IPv4 `A`-запись и без дублирования в `withDualStackEndpoints`.
- **Тесты и документация:** добавлены Python-тесты `tests/release/test_ipv6_inbounds.py` и Go-тест `TestDedicatedIPv6Inbounds_SubscriptionURIBracketingAndNoDuplication` в `panel-src/internal/sub/dualstack_test.go`; обновлены `README.md`, `README.en.md` и `docs/INSTALLATION.md`.

## [v1.5.1] — 2026-12-05

### Fixed
- **Изоляция учёта трафика OpenVPN (`openvpn-errorfree`) и AmneziaWG (AWG):**
  - обновление счётчиков `inbounds` при передаче `InboundId` привязано строго к `id = ? AND node_id IS NULL` (исключено попадание трафика OpenVPN в статистику AmneziaWG при совпадении `email` клиента);
  - `openvpn.Manager` усыновляет уже активный systemd-юнит `x-ui-openvpn@<id>.service` после перезапуска панели без потери учёта трафика; `OpenVPNJob` больше не помечает простаивающие OpenVPN-инбаунды активными;
  - для kernel-mode AmneziaWG добавлены агрегация трафика на уровне inbound (`AddTraffic(inboundTraffics, clientTraffics)`), обновление `last_online` и регистрация активных клиентов/инбаундов.
- **Текущая скорость (live speed) на уровне inbound и клиента для OpenVPN и AmneziaWG:**
  - `OpenVPNJob` и `AmneziaWGJob` вычисляют фактический интервал опроса и отправляют WebSocket-события `traffic` (`trafficSource`/`clientTrafficSource`: `openvpn`, `amneziawg`, `*IntervalMs`) и `client_stats`;
  - на фронтенде (`useInbounds`, `useClients`, `websocket-events.ts`) добавлен `Protocols.OPENVPN` в `TRACKED_PROTOCOLS` для клиентского rollup и переведена скорость инбаундов и клиентов на независимые бакеты по источникам (`xray`, `node`, `tuic`, `openvpn`, `amneziawg`), чтобы 5s-тики Xray не затирали 10s-скорость OpenVPN/AWG.
- **Тесты:** добавлены Go unit-тесты на изоляцию трафика OpenVPN/AWG при общем `email`, расчёт интервалов/live speed и усыновление юнита OpenVPN, а также Vitest-тесты на клиентский rollup OpenVPN и независимую live speed OpenVPN/AWG.

## [v1.5.0] — 2026-12-04

### Added / Changed
- **IPv6 Dual-Stack (`--ipv6 auto|enable|disable`, `--public-bind-ipv6`):** сквозная поддержка IPv4+IPv6 от `quick-install.sh` → `install.sh` → `universal_installer.py` → `preview_install.py` → Nginx (`[::]:80`, `[<ipv6>]:443`), ACME HTTP-01 (`AAAA` проверка), Hysteria2 (`::`) и Dual-Stack генерации подписок в Go (`panel-src/internal/sub` во всех форматах: raw URI, JSON, Clash/Mihomo, Happ/Incy). Режим `auto` включает Dual-Stack при совпадении локального IPv6 и `AAAA`, иначе откатывается на IPv4-only; `enable` работает fail-closed.
- **Единый внешний контур `:443` + Own-Domain Self-Steal + UDP `:443` Hysteria2:**
  - внешние не-443 порты REALITY (`8443`, `9443`, `10443`) закрыты на loopback по умолчанию (сохранены флаги `--expose-legacy-ports` / `--hide-legacy-ports`);
  - Self-Steal REALITY (`xver: 1`) направлен на живой локальный Nginx TLS 1.3 server block (`127.0.0.1:19444`, `proxy_protocol`) с активным HTML5 web decoy (`xonix` / `screenlab-v2`), отдающим `200 OK` с сертификатом Let's Encrypt и заголовком `Alt-Svc: h3=":443"; ma=86400`;
  - Hysteria2 принимает подключения на внешнем **UDP `:443`** по умолчанию через атомарный IPv4+IPv6 `nftables` (`table inet xui_work_sun_hy2`, с fallback на `iptables`/`ip6tables`, персистентный systemd-юнит) без затрагивания `22`, `29177`, `41194`, `51820` (`--udp-443-hysteria2` / `--no-udp-443-hysteria2`).
- **Anti-16KB XHTTP и порядок подписок `SubSortIndex`:**
  - рандомизированный путь XHTTP (`/assets/stream-<12hex>/` вместо `/xhttp/`) при первичной установке, сохраняемый идемпотентно при `--upgrade`, с дохарденингом legacy-инсталляций через `3xui-work-sun security harden-endpoints`;
  - параметры `xhttpSettings` по умолчанию (`xPaddingBytes: "100-1000"`, `scStreamUpServerSecs: "20-80"`, `xmux` с `maxConcurrency: "16-32"`, `hMaxRequestTimes: "600-900"`, `hMaxReusableSecs: "1800-3000"`) и проверка `stream-up` / `packet-up` / `auto` за Nginx;
  - приоритетный `SubSortIndex` по умолчанию: 1) VLESS XHTTP TLS (`:443`), 2) VLESS XHTTP h2Flow, 3) VLESS REALITY Vision, 4) Hysteria2 (`:443/udp`), 5) AmneziaWG 3.1 (`29177/udp`), 6) VLESS XHTTP REALITY (fallback), 7) WireGuard (`51820/udp`), 8) OpenVPN Error-Free (`41194/udp`, IPv4 `10.8.0.0/24` и MikroTik `.rsc` сохранены на 100%).
- **CLI `3xui-work-sun security finalmask` и лёгкий режим `--role ru-relay`:**
  - управление клиентскими пресетами `subJsonFinalMask` (`none`, `tlshello-6-98`, `tlshello-0-len` + опциональный `--udphop-range`) через `3xui-work-sun security finalmask list|status|apply|clear`;
  - транзитный режим `--role ru-relay --domain <fqdn> --upstream <host[:port]>` разворачивает минимальный прозрачный Nginx `stream` TCP/UDP `:443` ретранслятор без панели, SQLite и ACME.
- **Качество кода и верификация:** подтверждён рейтинг **SonarQube Reliability A / Security A / Maintainability A** (0 Bugs / 0 Vulnerabilities / 0 Blockers), синхронизированы OpenAPI-маршруты `endpoints.ts` и обеспечено 100% прохождение тестов Go (`CGO_ENABLED=0`), Frontend (`vitest`) и Python (`tests/release`).

## [v1.4.3] — 2026-12-02

### Added / Changed
- **Гарантированный 6-часовой фоновый автосинк `hydraponique/roscomvpn-routing`:** внутри процесса `x-ui` запущен выделенный жизненный цикл планировщика (`StartAutoSync` / `StopAutoSync`) с интервалом по умолчанию `6` часов, проверкой актуальности кеша при старте панели, сериализацией через mutex (без гонок между ручной синхронизацией и фоновым тикером), атомарной подменой файлов через временный staging-каталог (старый кеш полностью сохраняется при любом сбое сети/GitHub), наблюдаемыми записями в `journalctl -u 3xui-pro-fork.service` и полями телеметрии `lastSyncedAt`, `nextSyncAt`, `syncIntervalHours`, `lastError` в API и UI (`RoscomVpnSection`).
- **Сквозное динамическое обновление правил в `Mihomo`, `Happ` и `Incy`:**
  - все `rule-providers` в `BuildSmartMihomoOverlay` используют `interval: 43200` (12 часов) и текущий рандомизированный `subPath` (`<subPath>roscomvpn/...`), в том числе когда в настройках сохранена ссылка на `roscomvpn-routing`;
  - подписки `Happ` и `Incy` отдают `Profile-Update-Interval: 12` при активной интеграции RoscomVPN и динамически пересобирают `happ://routing/onadd/...` / `incy://routing/onadd/...` из свежего локального кеша с текущим рандомизированным `subPath` (включая замену устаревших статических RoscomVPN-ссылок со старым путём `/sub/roscomvpn/` без затрагивания кастомных пользовательских правил).
- **Гигиена репозитория и витрины GitHub:** усилен `.gitignore`, актуализированы `README.md`, `docs/INSTALLATION.md`, `docs/OPERATIONS.md` и метаданные репозитория под `v1.4.3`.

## [v1.4.2] — 2026-12-02

### Added / Changed
- **Чистый Full-экспорт для `OpenVPN (Error-Free)` и `MikroTik RouterOS 7 (.rsc)`:** удалены `Split`-кнопки и режим `?mode=split` из UI, API и CLI. В карточке клиента для `WireGuard` отображается единая кнопка **`MikroTik .rsc`** (`<client>-mikrotik.rsc`) с полноценным Full-туннелем (`/interface wireguard`, `persistent-keepalive=25s`, `/32` bypass-маршрут до endpoint VPS через основной шлюз без петли, `0.0.0.0/0` через туннель и `masquerade`), а для `OpenVPN (Error-Free)` — единая кнопка **`Скачать .ovpn`** (`<client>.ovpn`, без `route-nopull` и захардкоженных подсетей).
- **`warp-masque` и пресеты маршрутизации строго opt-in:** при чистой установке и `--upgrade` исходящий `warp-masque` не регистрируется и пресеты не применяются автоматически; правила маршрутизации по умолчанию остаются чистыми (`api` → `blocked: geoip:private` → `blocked: bittorrent` → `direct`). Ручное подключение в веб-панели и CLI (`3xui-work-sun routing warp-preset list|status|apply|clear`) сохранено полностью.
- **Устранение предупреждений безопасности (`webPort`, `subPath`, `subJsonPath`):** при чистой установке автоматически генерируются случайный свободный loopback-порт панели `webPort` (`20000..59999`, без `2053`), `subPath` (`/sub-<12hex>/`) и `subJsonPath` (`/json-<12hex>/`) с синхронизацией `x-ui.db` и Nginx. Для существующих серверов добавлена атомарная CLI-команда `3xui-work-sun security harden-endpoints [--dry-run] [--json]` с бэкапом, проверкой `nginx -t`, обновлением локального зеркала `roscomvpn` и автоматическим откатом при любой ошибке.

## [v1.4.1] — 2026-12-02

### Added / Changed
- **Пресеты маршрутизации `warp-masque` (`ai` без Google + опциональный `google`):** из базового пресета `ai` удалены все домены Google/Gemini для исключения конфликта `IP ≠ IP` на проверках Google; добавлен отдельный опциональный пресет `google` (полная экосистема Google: `google.com`, `googleapis.com`, `gstatic.com`, `googleusercontent.com`, `ggpht.com`, `gvt1.com`, `gvt2.com`, `labs.google`, `withgoogle.com`, `recaptcha.net`, `1e100.net`), не входящий в базовый набор `all` и включаемый отдельно в UI панели и CLI (`3xui-work-sun routing warp-preset apply google`) с сохранением строгого порядка правил (`api > blocked > warp-masque > user > direct`).
- **Видимые кнопки экспорта `MikroTik .rsc` и `OpenVPN Split (.ovpn)` в карточке клиента:** на `/panel/clients` (QR и Info-модалки) и `/panel/inbounds` (Info-модалка) отображаются кнопки скачивания **`MikroTik .rsc (Split)`**, **`MikroTik .rsc (Full)`** для `WireGuard` и **`Скачать .ovpn (Split)`** для `OpenVPN (Error-Free)` с учётом `webBasePath` панели и безопасными ASCII-именами файлов.
- **`Sniffing` по умолчанию и сохранение для `WireGuard`:** при создании новых Xray-инбаундов (`vless`, `vmess`, `trojan`, `shadowsocks`, `hysteria`, `wireguard`) автоматически выставляется `{"enabled": true, "destOverride": ["http", "tls", "quic"], "metadataOnly": false, "routeOnly": true}`; исправлен сброс `sniffing` при редактировании `WireGuard` в веб-интерфейсе и бэкенде.
- **UX-модалка обновления панели:** кнопка обновления в шапке Дашборда открывает информационное окно с готовой командой `quick-install.sh --upgrade --version <tag>` (Ed25519 + SHA-256 + автобэкап) и кнопкой копирования без отправки запроса на отключённый in-panel self-update.

## [v1.4.0] — 2026-12-01

### Added / Changed
- **Исправление `keepAlive` для WireGuard на сервере и пресеты маршрутизации `warp-masque`:** серверный конфиг Xray теперь выставляет `keepAlive: 0` для пиров `WireGuard` (устраняет лог-спам `no known endpoint for peer` при сохранении клиентского `PersistentKeepalive = 25`); добавлен единый реестр управляемых пресетов `warp-masque` (`ai` без общего `google.com`, `streaming`, `antibot`, опциональный `youtube-antibot`) с жёстким порядком правил (`api > blocked > warp-masque > user > direct`) и fail-closed проверкой `xray run -test` в API/UI панели и CLI `3xui-work-sun routing warp-preset`.
- **Умные подписки `Clash / Mihomo`, `Happ` и `Incy` на базе `hydraponique/roscomvpn-routing`:** реализована SSRF-безопасная серверная синхронизация правил и гео-баз (`geoip.dat`, `geosite.dat`, `.mrs` архивы, профили `HAPP`/`INCY`) с локальным HTTPS-зеркалом на эндпоинте подписок (`<subPath>roscomvpn/:file`), graceful offline fallback, приоритетной сортировкой узлов (`h2Flow` → `REALITY Vision` → `Hysteria2` → остальные) и управлением через UI панели и CLI `3xui-work-sun routing roscomvpn`.
- **Раздельная маршрутизация `OpenVPN (Error-Free)` и экспорт для `MikroTik RouterOS 7 (.rsc)`:** добавлен опциональный split-route режим (`.ovpn?mode=split`) с привязкой к DNS/подсетям через `route-nopull`, а также генератор скриптов `MikroTik RouterOS 7` (`split` и `full`) со строгим экранированием инъекций в API/UI клиента (`panel/api/inbounds/:id/mikrotik/:email`) и CLI `3xui-work-sun router export`.
- **Агрегатор подписок нескольких VPS (`Multi-VPS Aggregator`):** добавлено SSRF-защищённое объединение удалённых HTTPS-подписок (URI-списки, base64 и Clash YAML) с TTL-кешированием, singleflight, graceful HTTP 200 fallback, нормализацией флагов стран и дедупликацией имён узлов в API (`/panel/api/setting/sub-sources`), UI панели и CLI `3xui-work-sun sub-agg`.

## [v1.3.1] — 2026-12-01

### Added / Changed
- **Самодостаточная установка в одну команду (`quick-install.sh`, 8 стартовых инбаундов «из коробки»):** чистая установка по умолчанию поднимает профиль ядра `jolymmiles-h2flow`, `VLESS XHTTP h2Flow` (7-й инбаунд) и `OpenVPN (Error-Free)` (8-й инбаунд через новый модуль `release/preview_openvpn.py` и CLI `3xui-work-sun inbound create-openvpn`), включая автоподбор свободного UDP-порта (`41194`), ECDSA P-256 PKI, NAT/UFW/nftables, systemd-сервис `x-ui-openvpn@<id>.service` и готовый профиль `/root/starter-openvpn.ovpn`.
- **Новые управляемые флаги и строгий инвариант `--upgrade`:** добавлены `--no-openvpn`, `--ensure-openvpn`, `--openvpn-port`, `--openvpn-out-file`, `--no-h2flow-inbound`, `--no-starter-inbounds`. Режим `--upgrade` строго идемпотентен и сохраняет все существующие инбаунды, ключи, PKI, UUID и клиентов без дублирования.
- **Актуализация документации и метаданных:** обновлены `README.md`, `docs/INSTALLATION.md`, `docs/OPERATIONS.md`, `docs/ARCHITECTURE.md`, `docs/UPGRADE_AND_ROLLBACK.md`, `docs/GUIDE_XRAY_CORE_AND_H2FLOW.md`, `docs/protocols/README.md` и `scripts/generate_release_notes.py`.

## [v1.3.0] — 2026-12-01

### Added / Changed
- **Pure-Go SQLite (`CGO_ENABLED=0`):** полностью удалены `github.com/mattn/go-sqlite3` и `gorm.io/driver/sqlite`; панель переведена на чистый Go-драйвер `modernc.org/sqlite` с внутренним GORM-диалектом (`_pragma=busy_timeout(10000)`, WAL, `_txlock=immediate`, `VACUUM INTO` для онлайн-бэкапов).
- **Статические мультиархитектурные бинарники (`linux/amd64` и `linux/arm64`):** кросс-компиляция без Docker и зависимости от `glibc`/`libc.so.6`, поддержка автоопределения архитектуры (`x86_64`/`amd64` и `aarch64`/`arm64`) во всех скриптах (`quick-install.sh`, `universal_installer.py`, `upgrade_candidate.py`, `tools/build_all_components.py`, CI workflows).
- **Точная инжекция релизной версии (`-ldflags`):** исправлена логика `IsDevBuild()`, добавлен автотест `TestVersionLdflagsInjection` для проверки вывода `v1.3.0` в `x-ui -v`, API и веб-интерфейсе.
- **Стандартизированные бэкапы и откат в один клик (`rollback`):** единый каталог `/root/backups/3xui-work-sun/<UTC_STAMP>-<VERSION>/` (онлайн-снапшот `x-ui.db` с `PRAGMA integrity_check`, бинарник `x-ui`, `installed-release.json`, `config.json`, `release-manifest.json`), команды `quick-install.sh --rollback [backup-id]` / `--list-backups` и `3xui-work-sun rollback` (`--list`, `--dry-run`, `--yes`).
- **Безопасный апдейтер `Jolymmiles/Xray-core` (`3xui-work-sun core update`):** fail-closed проверка `.dgst`/`.sha256` контрольных сумм, защита от Zip Slip через `path_safety.safe_confined_path`, предпроверка `xray run -test`, бэкап в `/root/backups/3xui-work-sun/xray-...`, проверка здоровья после рестарта и автоматический откат при сбое.

## [v1.1.0] (`3.11.0-work-sun`) — 2026-11-30

### Changed & Added
- **Автономный бинарник `panel/x-ui` (`linux/amd64`, Debian Bookworm / `GLIBC_2.34`)**: пересобран из полностью отвязанного от апстрима кода `panel-src/` без спонсоров, без удалённого апдейтера `update.sh` и без сетевых URL `MHSanaei/3x-ui` (SHA256 `661a47a75bae7a661b53e574565718cb4f325dca721f74b87e45da9f64f7a4dc`, `77 225 008` B).
- **Публичный установщик в одну команду (`quick-install.sh`)**: поддержка `--core upstream|jolymmiles-h2flow`, `--with-h2flow-inbound`, `--reality-mode auto|self-steal|external` и `--upgrade` без обязательных токенов/SSH-ключей.
- **Интеграция `Jolymmiles/Xray-core` (`h2Flow` / `h2mux`) и `h2Flow`-пресета**: `release/xray_core_manager.py`, `release/xray_preflight.py`, `release/inbound_h2flow.py`, `release/admin_web.py`.
- **Безопасность установщика (`release/universal_installer.py`)**: каноническая проверка путей и аргументов CLI через `release/path_safety.py`, устранение строковых IP-литералов и обновление релиза по умолчанию на `v1.1.0` с публичным HTTPS fallback.

## [v1.0.0] (`3.11.0-work-sun`) — 2026-11-25

### Added
- **Независимый репозиторий `greatxof/3xui-work-sun`** с полной анонимизацией и проверкой `scripts/secret_scan.py`.
- **H01 (`AMNEZIAWG-3.1` Zero-Downtime Peer CRUD)**:
  - Реализован hot gRPC reconcile для `AMNEZIAWG-3.1` (`relay_gate.go`, `xray.go`, `amneziawg_relay_apply.go`, `tuic_relay_apply.go`, `web.go`) с немедленным пробуждением (`SetReconcileWakeup` / `ApplyPendingReconcile`) и защитой от spin-loop при отложенном повторе (`markNeedReconcileDeferred`).
  - Собрана production-совместимая ELF64 amd64 сборка `x-ui` (`3.11.0-work-sun`, SHA256 `528593fe3d117df91dd82fbd1ff5eb85676cad488e9f38f0b57b12f158b7ec6d`), подтверждённая в lab VM (140+ запросов/канал, `0` потерь) и в production (407 запросов по 6 каналам, `0` потерь, `xray_pid` без изменений).
- **H02 (Crash-Safe Journals, Recovery & VETH Guard)**:
  - Атомарная запись журналов (`recovery_journal.py`) с `O_CREAT|O_EXCL|O_NOFOLLOW`, `fsync`, directory `fsync` и sidecar SHA256; fail-closed перевод в `RECOVERY_REQUIRED`; `SQLite PRAGMA integrity_check`; `veth_guard.py` с защитой от TOCTOU/ABA (`CAP_NET_ADMIN`).
  - Пройден реальный тест жёсткого отключения питания Debian 13 QEMU VM.
- **H03 (PMTUD, Encapsulation & PQ TLSv1.3 Matrix)**:
  - Добавлен независимый инструмент `scripts/mtu_pqtls_matrix.py` (`--wg-only` / `--awg-only`) для 6-ступенчатой матрицы MTU (`1420..1280`) и PQ TLSv1.3 (`X25519MLKEM768`) при сохранении серверного инварианта MTU `1420`.
  - Подтверждено прохождение матрицы в lab VM и в реальном production WAN (`Path MTU 1443 B`, `X25519MLKEM768`, UDP DNS `53`, 256 KiB payload).
- **H04 (9-Stage Safe Updater)**:
  - Реализован `release/safe_updater.py` + `upgrade.sh` (`CHECK → VERIFY → BACKUP → DRY_RUN → STAGING → TEST → DEPLOY → VERIFY_POST → COMPLETE`) с проверкой Ed25519-подписи, автоматическим откатом (`SAFE_ROLLBACK_SUCCEEDED`) и безопасным исключением исторических каталогов миграционных бэкапов в `release/backup_candidate.py`.
- **H05 (Signed Release Manifest & Consistency Verification)**:
  - Реализованы `scripts/generate_release_manifest.py`, `scripts/verify_release_consistency.py` и `release/release_contract.py` с публичным ключом `configs/release/release-signing-pub.pem`.
- **Система многосайтовых веб-заглушек (`WEB-01..WEB-13`)**:
  - Импортированы 5 побайтово идентичных однофайловых HTML5-сайтов (`xonix`, `screenlab-v2`, `ekranlab-offline`, `lode-runner`, `lode-runner-mac1984`).
  - Реализованы CLI `bin/3xui-work-sun` (`web list|status|preview|select|set|verify|rollback|reset|repair|map-domain|unmap-domain`), шаблоны Nginx Mode 1 / Mode 2 с `/favicon.ico → 204`, исправление прав обхода `/var/www` при `umask 077`, Playwright Browser QA и live-переключение без перезапуска Xray.
- **Универсальный установщик Debian 13**: `install.sh`, `upgrade.sh`, `uninstall.sh`, `release/universal_installer.py`.
- **CI Workflows**: `.github/workflows/core-ci.yml`, `web-placeholders-ci.yml`, `release-verify.yml`.

### Known Limitations
- `ekranlab-offline` имеет горизонтальный overflow `28px` (`scrollWidth=348` при `innerWidth=320`) на ультра-узком мобильном экране `320×568` (desktop `1024..1920` и все 8 интерактивных проверок проходят; исходный HTML сохранён побайтово без изменений).
- Удаление временных non-relay клиентов (`WIREGUARD` / `HYSTERIA2`) продолжает использовать штатный `RestartXrayOnClientDisable=true` на ~30-секундном тике reconcile (zero-downtime hot reconcile реализован для `AMNEZIAWG-3.1`).
