# ARCHITECTURE.md — Архитектура Проекта `3xui-work-sun`

Этот документ описывает общую архитектуру системы, зоны ответственности ключевых модулей, потоки данных и неизменяемые технические ограничения проекта `3xui-work-sun` (`v1.16.0`). Главный документ проекта — [GEMINI.md](GEMINI.md). Дополнительные детали по подсистемам доступны в [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md), [docs/REVERSE_TUNNEL.md](docs/REVERSE_TUNNEL.md) и [docs/hardening01/](docs/hardening01/).

---

## 1. Общая архитектура системы

`3xui-work-sun` представляет собой единый контролируемый серверный стек на базе **Debian 13 (`trixie`)**, **Ubuntu 24.04 LTS (`noble`)** и **Ubuntu 26.04 LTS (`resolute`)** (`systemd`, **`amd64` и `arm64`**), спроектированный вокруг принципов разделения привилегий сокетов, криптографической верификации обновлений и минимизации поверхности обнаружения (единый внешний контур `:443` + реалистичный Self-Steal decoy).

```mermaid
flowchart LR
    WAN["Internet / WAN (IPv4 + IPv6)"]
    WAN -->|"TCP 80 (ACME HTTP-01 + 308)"| NGINX["Nginx (SAN TLS + Stream ssl_preread)"]
    WAN -->|"TCP 443 (TLS / REALITY mux)"| NGINX
    WAN -->|"UDP 443 -> nftables DNAT"| HY2["Xray Child: Hysteria2 (:24443/udp)"]
    WAN -->|"UDP 51820"| WG["Xray Child: WireGuard (noKernelTun)"]
    WAN -->|"UDP 29177"| AWG["x-ui MainPID: Embedded AmneziaWG 3.1"]
    WAN -->|"UDP 41194"| OVPN4["x-ui-openvpn@ID: openvpn-errorfree (IPv4)"]
    WAN -->|"TCP+UDP 28443"| TT4["x-ui-trusttunnel@ID: trusttunnel-endpoint (IPv4)"]
    WAN -->|"IPv6 TCP 20443 / 20444"| XRAY6["Xray Child: Dedicated IPv6 REALITY Vision & XHTTP"]
    WAN -->|"IPv6 UDP 21194 / TCP 21195"| OVPN6["x-ui-openvpn@ID: Dedicated IPv6 UDP6 & TCP6 + NAT66"]
    WAN -->|"IPv6 TCP+UDP 28444"| TT6["x-ui-trusttunnel@ID: Dedicated IPv6 TrustTunnel"]

    NGINX -->|"Self-Steal / Decoy HTTPS"| WEB["/var/www/3xui-work-sun/active (HTML5 Placeholder)"]
    NGINX -->|"XHTTP stream-up"| XRAY_P1["Xray Child: P1 VLESS XHTTP TLS (127.0.0.1:19441)"]
    NGINX -->|"cascade_xhttp_routes /cx-slug-rand/"| XRAY_CAS["Xray Child: CASCADE-SLUG-VLESS-XHTTP-TLS (127.0.0.1:19446+slot)"]
    NGINX -->|"ssl_preread -> loopback"| XRAY_REALITY["Xray Child: P0/P3/h2Flow REALITY (8443/9443/10443)"]
    NGINX -->|"ssl_preread mux443 SNI -> L4 TCP"| TT_MUX["x-ui-trusttunnel@ID: TT-MUX443-H2 (127.0.0.1:19445)"]
    NGINX -->|"https://main/<panel_path>/"| PANEL_UI["x-ui Web/API (127.0.0.1:<webPort>)"]
    NGINX -->|"https://sub/{sub,json,clash,mihomo}/"| PANEL_SUB["x-ui Sub Server (127.0.0.1:2096)"]

    WAN -->|"CASCADE-SLUG-TRUSTTUNNEL (29443+slot)"| TT_CAS["x-ui-trusttunnel@ID (TT-B socks5 -> 127.0.0.1:62900+id)"]
    TT_CAS -->|"Loopback SOCKS5 (auth=password, udp=true)"| XRAY_CORE["Jolymmiles / Upstream Xray-core (exit-slug-balancer)"]
    XRAY_CAS -->|"exit-slug-xhttp (:443 TLS) + exit-slug-vision (:443 REALITY)"| EXIT_VPS["Exit VPS (до 8 независимых Exits)"]
    AWG -->|"Hot gRPC SOCKS5 Loopback"| XRAY_CORE
    PANEL_UI <-->|"Pure-Go modernc.org/sqlite (WAL)"| DB[("/var/lib/3xui-work-sun/x-ui.db")]
```

### Поддерживаемые роли развёртывания
1. **`--role server` (по умолчанию):** Полноценный VPN-узел с панелью `x-ui`, SQLite БД, двухдоменным `Nginx` + ACME SAN TLS, веб-заглушкой, 9 базовыми протоколами (12 стартовых IPv4-инбаундов при `--trusttunnel-profile suite`, 9 при `single`) и (при `--ipv6 enable`) 5 выделенными IPv6-инбаундами (`SubSortIndex` `1..17`).
2. **`--role server` + Multi-Exit каскад (`--cascade-bundle` / `3xui-work-sun cascade` / `/panel/cascade`, `ADR-022` / `ADR-023`):** Полноценный входной узел (**Entry / Relay**) с поддержкой **до 8 независимых выходных узлов (Exits)** в `cascade-state-v3` (`slot 0..7`), детерминированным аллокатором портов/подсетей/путей Nginx (`cascade_xhttp_routes`) и выделенными инбаундами `CASCADE-<SLUG>-*` (`SubSortIndex` `18 + slot*5 .. 22 + slot*5`, включая нативный `CASCADE-<SLUG>-TRUSTTUNNEL` по схеме **TT-B** `[forward_protocol.socks5]` → loopback Xray `127.0.0.1:(62900+id)` с `auth: "password"`, `udp: true`, `sniffing.routeOnly: true`). Локальные сервисы (включая локальные `TrustTunnel` и `OpenVPN`) не отключаются; парные транки на `:443` (`vless-tls-xhttp` + `vless-reality-vision`) работают одновременно без конфликта SNI, а роль `Entry + Exit` поддерживается с предохранителем `--allow-on-entry` / `confirmActiveEntry`.
3. **`--role ru-relay`:** Лёгкий транзитный узел (`release/ru_relay.py`) — прозрачный `Nginx stream` TCP/UDP `:443` (и опционально `--relay-trusttunnel` для `28443/28445/28446`) ретранслятор до зарубежного `--upstream` без установки панели, SQLite и ACME.
4. **`--role reverse-bridge` (`ADR-030`, `v1.16.0`):** Автономный легковесный узел-мост за NAT/CGNAT (`release/reverse_bridge_node.py`, `3xui-work-sun-reverse-bridge.service` с `UMask=0077`, `NoNewPrivileges=true`, `CapabilityBoundingSet=`, `ProtectSystem=strict`, `ProtectHome=true`, `PrivateTmp=true`, `PrivateDevices=true` + верифицированный по H05 `xray-core v26.11.9` для `amd64`/`arm64`, без панели, Nginx, SQLite и открытых входящих портов), устанавливающий исходящий парный туннель (`VLESS-XHTTP-TLS` + `VLESS-REALITY-VISION`) к публичному `Portal` для сценариев `Reverse Exit` и `Reverse Publish`.

---

## 2. Основные модули и их ответственность

| Модуль / Каталог | Язык / Среда | Зона ответственности |
|---|---|---|
| `panel-src/` | Go `1.27.5` (`CGO_ENABLED=0`) | Статический сервер панели `x-ui` (`3.12.0-work-sun`): HTTP API/UI (включая `/panel/api/cascade/*` в `CascadeService`/`CascadeController` и opt-in loopback MCP `/panel/api/mcp` с H05-ограничениями), управление процессом Xray по gRPC (`xray-core v26.11.9`), Pure-Go SQLite (`internal/database/`), embedded `AmneziaWG 3.1` (`internal/amneziawgnet/`), системные менеджеры OpenVPN (`internal/openvpn/`) и TrustTunnel (`internal/trusttunnel/`), генератор подписок и Dual-Stack URI (`internal/sub/`), фоновая синхронизация `roscomvpn-routing`, расчёт трафика и WebSocket live speed (`internal/web/job/`). |
| `panel-src/frontend/` | React 19 + TypeScript + Vite 8 | Веб-интерфейс панели управления: управление инбаундами и клиентами, QR/профили (`.ovpn`, `.toml`, `tt://?`, `MikroTik .rsc`), настройки безопасности, `RoscomVPN`, `Multi-VPS Aggregator`, экран управления Multi-Exit каскадом (`/panel/cascade`, `ADR-021..023`), live-телеметрия скорости по независимым бакетам источников. |
| `release/` | Python 3 (stdlib) | Серверный оркестратор жизненного цикла: установка (`universal_installer.py`, `preview_install.py`), ACME HTTP-01 (`preview_acme.py`), двухдоменный Nginx (`preview_two_domain.py`), провижининг 9 базовых протоколов (12 IPv4 + 5 IPv6 инбаундов: `preview_vpn_inbounds.py`, `preview_openvpn.py`, `preview_trusttunnel.py`, `preview_ipv6_inbounds.py`, `inbound_h2flow.py`), Multi-Exit каскад (`cascade_relay.py`), подсистема обратного туннеля (`reverse_tunnel.py`, `reverse_bridge_node.py`), Stealth Panel Gate (`panel_gate.py`), `SafeUpdater` (`safe_updater.py`), транзакционные журналы (`recovery_journal.py`), откаты (`panel_rollback.py`), менеджер ядер Xray (`xray_core_manager.py`) и единый CLI (`work_sun_cli.py`). |
| `bin/3xui-work-sun` & `quick-install.sh` | Bash / Python CLI | Публичный интерфейс администратора: однокомандная установка (`--role server\|ru-relay\|reverse-bridge`), `--upgrade`, `--version <tag>`, `--allow-downgrade`, `--rollback`, `--uninstall`, `--dry-run`, `--detach`/`--foreground`/`--attach`/`--status` и все 13 секций CLI (`web`, `cascade`, `reverse`, `core`, `inbound`, `info`, `preflight`, `rollback`, `routing`, `router`, `security`, `sub-agg`, `uninstall`). |
| `web/` | Python 3 + автономный HTML5 | Система управления сайтами-прикрытиями (`web/manager/` и `web/placeholders/`): валидация SHA-256 по `registry.json`, атомарный деплой через symlink `/var/www/3xui-work-sun/active`, откат и локальная админка `127.0.0.1:18090`. |
| `configs/` | Nginx, systemd, PEM | Эталонные шаблоны двухдоменного `Nginx`, unit-файлы `3xui-work-sun.service`, `3xui-work-sun-firewall.service`, `3xui-work-sun-awg.service`, `x-ui-openvpn@.service`, `x-ui-trusttunnel@.service` и открытый ключ проверки релизов `configs/release/release-signing-pub.pem`. |
| `scripts/` | Python 3 / Bash | Инфраструктура сборки и контроля целостности: `build_panel.sh`, `generate_release_manifest.py`, `verify_release_consistency.py`, `secret_scan.py`, `generate_release_notes.py`, `mtu_pqtls_matrix.py`. |
| `tools/trusttunnel-import/` | HTML/JS, Python 3, PowerShell 7+ | Автономные офлайн-инструменты клиентского импорта профилей TrustTunnel (`TLV v2` `tt://?`, теги `0x00`..`0x10`) для Android (`import-tt.html`) и Windows (`import_toml_to_tt.py`, `import-tt.ps1`). |
| `tests/` | Python `unittest`, Playwright | Контрактные, модульные, протокольные, security, recovery и браузерные тесты. |

---

## 3. Ключевые потоки данных

### 3.1. Обработка клиентского трафика и единый контур `:443`
1. **Внешний TCP `:443`:** Принимается модулем `Nginx` (`ssl_preread` / TLS SAN):
   - Трафик REALITY маршрутизируется на внутренние слушатели Xray (`P0`, `P3`, `VLESS XHTTP h2Flow`), использующие живой локальный Self-Steal блок Nginx (`127.0.0.1:19444`, `proxy_protocol`, `200 OK`, заголовок `Alt-Svc: h3=":443"; ma=86400`).
   - HTTPS-запросы к основному домену отдают активную HTML5-заглушку из `/var/www/3xui-work-sun/active`, проксируют рандомизированный путь XHTTP (`/assets/stream-<12hex>/`) в `127.0.0.1:19441` (`P1`), динамические каскадные маршруты `cascade_xhttp_routes` (`/cx-<slug>-<rand>/`) в `127.0.0.1:(19446+slot)` и закрытый путь панели `/<panel_path>/` в `127.0.0.1:<webPort>` через **Stealth Panel Gate (`ADR-029`, `v1.15.0`)**: без валидной cookie оба TLS-блока (`18443` и `19444`) возвращают штатный `404`; первый вход выполняется по секретной ссылке `/auth/login?<K>=<V>` (`0600`-сниппеты в `/etc/3xui-work-sun/`), выставляющей `HttpOnly; Secure; SameSite=Lax` cookie на `Path=/<panel_segment>` и редиректящей `302` на `https://<domain>/<panel_path>/`. Внешний доступ к `/<panel_path>/panel/api/mcp` и `/<panel_path>/panel/api/mcp/` жёстко блокируется Nginx (`return 404;`) даже при валидной stealth-cookie — opt-in MCP доступен только локально на loopback (`127.0.0.1` / SSH-туннель).
   - HTTPS-запросы к домену подписок (`sub.example.com`) проксируют `/sub-<12hex>/`, `/json-<12hex>/`, `/clash/`, `/mihomo/`, `/ovpn/` и `/trusttunnel/` на внутренний HTTP-порт подписок `127.0.0.1:2096`.
2. **Внешний UDP `:443` и единый персистентный фаервол (`3xui-work-sun-firewall.service`):** Единая таблица `nftables` (`inet xui_work_sun`) с защитой `iifname != "lo"` атомарно перенаправляет входящий IPv4/IPv6 UDP `:443` на порт `24443` (`Hysteria2` в Xray), синхронизируется с активным `ufw` (включая слоты Multi-Exit Cascade и порты TrustTunnel) и переживает перезагрузку ОС.
3. **Выделенные IPv6-инбаунды (`--ipv6 enable`):** Слушают непосредственно глобальный IPv6-адрес хоста на 5 портах: `20443/tcp` (REALITY Vision), `20444/tcp` (REALITY XHTTP), `21194/udp` (`OPENVPN-UDP-IPV6`, `fd00:10:8:11::/64`), `21195/tcp` (`OPENVPN-TCP-IPV6`, `fd00:10:8:12::/64` с NAT66 через `table ip6 xui_openvpn_nat`) и `28444/tcp+udp` (`TRUSTTUNNEL-IPV6`).

### 3.2. Zero-Downtime Peer Reconcile для `AmneziaWG 3.1` (`H01`)
1. CRUD-операция над клиентом записывается в SQLite (`x-ui.db`).
2. Таблица пиров обновляется в памяти embedded-стека `amneziawgnet` внутри `MainPID` `x-ui` без закрытия UDP-сокета `:29177`.
3. Вызов `SetToNeedReconcile()` мгновенно будит воркер через неблокирующий канал `reconcileWake` → `ApplyPendingReconcile()`.
4. `reconcileAwgHotConfig()` обновляет loopback SOCKS5-аккаунты в работающем процессе Xray через gRPC `HandlerService` за `< 1 с` без перезапуска `xray` и без обрыва активных сессий других протоколов.

### 3.3. Изолированный учёт трафика и Live Speed (`v1.5.1+`)
- Счётчики трафика инбаундов привязаны строго к `id = ? AND node_id IS NULL`, исключая перетекание байтов между `OpenVPN` и `AmneziaWG` даже при общем `email` клиента на классических инбаундах.
- Фоновые джобы (`XrayTrafficJob`, `OpenVPNJob`, `TrustTunnelJob`, `AmneziaWGJob`) транслируют по WebSocket события `traffic` с тегом источника (`trafficSource`: `xray`, `openvpn`, `trusttunnel`, `amneziawg`, `tuic`, `node`) и фактическим интервалом `*IntervalMs`; фронтенд хранит скорости в независимых бакетах и суммирует их без взаимного затирания.

### 3.4. Генерация подписок и автосинк `roscomvpn-routing`
- Внутри процесса `x-ui` каждые 6 часов работает сериализованный планировщик `StartAutoSync`, скачивающий 36 файлов правил и гео-баз `hydraponique/roscomvpn-routing` во временный staging-каталог с атомарной подменой локального кеша (при сбое сети старый кеш сохраняется на 100%).
- Сервис подписок (`internal/sub/`) отдаёт узлы в порядке приоритета `SubSortIndex` (`1..17` для standalone/Dual-Stack и `18 + slot*5 .. 22 + slot*5`, т.е. `18..57`, для Multi-Exit каскада), формирует валидные квадратные скобки `[<ipv6>]:port` для выделенных IPv6-инбаундов, подставляет текущий рандомизированный `subPath` в ссылки `happ://routing/onadd/...`, `incy://routing/onadd/...` и `rule-providers` `Mihomo` (`interval: 43200`), а также объединяет внешние узлы через SSRF-защищённый `Multi-VPS Aggregator`.

### 3.5. Транзакционное обновление и откат (`H02` / `H04` / `H05`)
- Любое обновление проходит стадии `CHECK → VERIFY (Ed25519 + SHA256) → BACKUP (VACUUM INTO + PRAGMA integrity_check) → DRY_RUN → STAGING → TEST (ELF64 + nginx -t) → DEPLOY (fsync + os.replace) → VERIFY_POST → COMPLETE`.
- При сбое на стадиях `DEPLOY` или `VERIFY_POST` выполняется автоматический откат из верифицированного бэкапа (`SAFE_ROLLBACK_SUCCEEDED`) либо fail-closed перевод журнала в `RECOVERY_REQUIRED`.

---

## 4. Изоляция слоёв хранения на целевом сервере

| Путь на VPS | Назначение | Права / Владелец |
|---|---|---|
| `/opt/3xui-work-sun/` | Единое дерево бинарников и оркестратора: `panel/x-ui`, `panel/bin/xray-linux-*`, `geoip.dat`, `geosite.dat`, `awg/`, `release/`, `web/`, `scripts/`, `configs/`, `release-manifest.json{,.sig}` | `0755` / `0700`, `root` |
| `/usr/local/sbin/openvpn-errorfree` | Системный бинарник OpenVPN с патчем AntiZapret `Error-Free` UDP | `0755`, `root` |
| `/usr/local/sbin/trusttunnel-endpoint` | Верифицированный бинарник TrustTunnel Endpoint (`v1.3.1`, Apache-2.0) | `0755`, `root` |
| `/etc/x-ui/openvpn/` | Серверные конфиги, ECDSA P-256 PKI, CRL и ключи `tls-crypt` каждого инстанса | `0755` / `0600`, `root` |
| `/etc/x-ui/trusttunnel/` | Изолированные каталоги `instance-<id>/` (`vpn.toml`, `hosts.toml`, `credentials.toml`, `rules.toml`, self-signed TLS) | `0700` / `0600`, `root` |
| `/etc/3xui-work-sun/` | Стейт Multi-Exit каскада `cascade-exit.json` (`cascade-state-v3`, `0600`), `hy2-udp443.nft`, `0600`-сниппеты Stealth Panel Gate `panel-gate-{http,server}.conf`, сниппет обратных туннелей `reverse-server.conf` (`0600`) и конфиг моста `reverse-bridge.json` (`0600`) | `0700` / `0600`, `root` |
| `/var/lib/3xui-work-sun/` | Единый каталог данных: SQLite БД `x-ui.db` (25 таблиц), `cascade.lock`, `reverse.lock`, `preview-panel.json`, `preview-web.json`, `panel-gate.json` (`0600`), `reverse-tunnel.json` (+ `.integrity.json`, `0600`), `reverse-bridge-state.json` (+ `.integrity.json`, `0600`), `installed-release.json`, `web-state.json`, `xray-core-state.json`, `dualstack-state.json` | `0700` / `0600`, `root` |
| `/var/log/3xui-work-sun/` | Логи панели `x-ui` и лог установки `install.log` (`0600`) | `0700` / `0600`, `root` |
| `/root/backups/3xui-work-sun/` | Стандартизированные снапшоты `<UTC_STAMP>-<VERSION>/` для быстрого `rollback` | `0700` / `0600`, `root` |
| `/root/3xui-work-sun-access.txt` | Итоговая текстовая карточка доступа (URL панели, логин/пароль, подписки, таблица протоколов) | `0600`, `root` |
| `/var/www/3xui-work-sun/` | Каталоги `releases/<site>-<ts>-<hash>/`, атомарная ссылка `active` и `decoy/` (ACME HTTP-01 webroot) | `0755` / `0644` (чтение `www-data`) |

---

## 5. Важные технические ограничения и инварианты

1. **Pure-Go без CGO (`CGO_ENABLED=0`):** Запрещено возвращать `mattn/go-sqlite3` или любые C-зависимости в `panel-src/` — бинарник `x-ui` обязан компилироваться в полностью статический ELF64 (`amd64` и `arm64`).
2. **Контракт схемы БД (`SCHEMA_CONTRACT_VERSION = 1`):** Список из 24 прикладных таблиц зафиксирован в `release/release_contract.py` (`EXPECTED_APP_TABLES`) и автоматически сверяется с `allModels()` в `panel-src/internal/database/db.go`. При добавлении таблицы в Go необходимо синхронно обновлять контракт и манифест.
3. **Запрет TLS внутри сервиса подписок `x-ui`:** Публичный TLS на `443/tcp` всегда терминируется на `Nginx`, который проксирует подписки по HTTP на `127.0.0.1:2096`. Заполнение путей сертификатов подписок в БД панели приведёт к двойному TLS или конфликту портов.
4. **Строгое разделение `WireGuard` и `AmneziaWG 3.1`:** Запрещено смешивать поля обфускации AWG с RFC WireGuard; серверный `MTU` обоих протоколов на сервере фиксирован на значении `1420` (клиентская адаптация под узкий PMTU выполняется на стороне клиента).
5. **Уникальность `email` и `subId` для IPv6-клиентов:** Стартовые клиенты выделенных IPv6-инбаундов обязаны иметь суффикс `-v6` и собственные `subId` (либо привязываться к существующему клиенту через `/attach`), чтобы не нарушать `UNIQUE` ограничения таблицы `client_traffics` / `clients`.
6. **Побайтовая неизменность веб-заглушек:** Файлы `web/placeholders/*/index.html` не должны подгружать внешние ресурсы (шрифты, CDN, аналитику) и обязаны побайтово совпадать с `sha256` и `entryBytes` в `web/placeholders/registry.json`.
7. **`warp-masque` строго opt-in:** Исходящий туннель `warp-masque` и его пресеты (`ai`, `google`, `streaming`, `antibot`) никогда не включаются автоматически при чистой установке или `--upgrade`.
8. **Каскад v2/v3 (`ADR-022` / `ADR-023`, `v1.10.0`–`v1.11.0`) — Multi-Exit (`1 Entry → до 8 Exits`), Вариант 1A и мост TT-B:**
   - Локальные инбаунды входного узла (включая локальные `TrustTunnel` и `OpenVPN`) никогда не отключаются каскадом и продолжают работать напрямую (`direct`).
   - Основной XHTTP-транк экспортируется как `vless-tls-xhttp` (`:443` за Nginx HTTP/2 TLS 1.3 → `127.0.0.1:19441`, email `<trunk-email>-xhttp-tls`, по умолчанию `cascade-entry-trunk-xhttp-tls`), не конфликтуя на `:443` с `vision-fallback` (`vless-reality-vision` через Nginx stream → `127.0.0.1:9443`). Для легаси-бандлов `v1.10.0` с коллизией `SNI:443` мёртвый дубликат `vless-reality-xhttp` автоматически исключается из балансировщика с предупреждением `LEGACY_V110_XHTTP_REALITY_443_COLLISION`.
   - Стейт `cascade-state-v3` (`0600`) поддерживает до `MAX_CASCADE_EXITS = 8` независимых выходов (`slot 0..7`) с детерминированным аллокатором портов, подсетей AWG `/24`, мульти-маршрутов Nginx HTTP (`layout.cascade_xhttp_routes` в `preview-web.json`), блоков `SubSortIndex` (`18+slot*5..22+slot*5`) и бесшовной авто-миграцией `v2 → v3`.
   - Стартовые клиенты `starter-cascade-<slug>-*` синхронизируются во все 4 таблицы SQLite (`clients`, `client_inbounds`, `client_traffics`, `hosts`), `CASCADE-*-AMNEZIAWG-3.1` использует канонический JSON `{"server": {...}, "clients": [...]}`, а `InboundService.UpdateInbound` защищает пользовательские и `CASCADE-*` теги от перезаписи.
   - Все мутации каскада (`set-exit`, `update-exit`, `mode`, `resync`, `disable`, `delete`) выполняются в all-or-nothing `CascadeTransaction` под `cascade.lock` с единой синхронизацией SHA-256 `Nginx stream` и `Nginx HTTP` в `preview-web.json`.
9. **Обратный туннель — Reverse Tunnel (`ADR-030`, `v1.16.0`):**
   - Использует штатный `xray-core v26.11.9` VLESS Simple Reverse Proxy (`clients[].reverse` + `outbounds[].settings.reverse`, до `MAX_REVERSE_TUNNELS = 8` слотов `slot 0..7`) без внешних бинарников и без изменения 24 таблиц SQLite (`SubSortIndex = 58 + slot*5` в диапазоне `58..97` для выделенного клиентского инбаунда `REVERSE-<SLUG>-VLESS-XHTTP-TLS`, сервисные `REVERSE-PORTAL-*` и `REVERSE-PUB-*` исключены из всех подписок).
   - При `0` активных Vision-туннелей `Nginx stream` остаётся в нулевом режиме `<sub_domain>:443 → 127.0.0.1:18443` напрямую; при `>= 1` активном туннеле включается `upstream reverse_sub_vision_backend` (`127.0.0.1:19447` + `backup 127.0.0.1:18443` без `proxy_protocol` в `stream`), а `REVERSE-PORTAL-VISION-MUX` (`19447`) отправляет fallback с `xver: 1` в изолированный `<sub_domain>` блок на `127.0.0.1:19444` (без `panel-gate`, `panel_locations` и `reverse-server.conf`). В single-domain режиме без `<sub_domain>` автоматически работает `XHTTP-only`.
   - Внешние порты L4 `Reverse Publish` ограничены диапазоном `30000..32767` (строго ниже стандартного `net.ipv4.ip_local_port_range = 32768..60999`), а `burstObservatory.subjectSelector` аддитивно координируется между `cascade_relay.py` (`exit-`) и `reverse_tunnel.py` (`rev-out-`).
