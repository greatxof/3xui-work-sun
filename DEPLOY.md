# DEPLOY.md — Руководство по Выпуску Релизов, Деплою и Откату

Этот документ описывает все целевые окружения проекта `3xui-work-sun`, пошаговый процесс выпуска подписанного релиза и его развёртывания на серверах, работу CI/CD конвейера, необходимые переменные/секреты (без значений), процедуры отката и известные эксплуатационные риски. Главный документ проекта — [GEMINI.md](GEMINI.md).

---

## 1. Описание окружений

| Окружение | ОС / Платформа | Назначение и особенности |
|---|---|---|
| **Local Dev** | Linux / macOS / Windows (WSL2 / PowerShell) | Разработка кода `panel-src/`, `release/`, `web/`, запуск оффлайн unit-тестов, статического анализа и локальная сборка артефактов. Без мутации хостового `systemd`/`nftables`. |
| **Lab / Staging VM** | Одноразовая VM **Debian 13 (`trixie`)**, **Ubuntu 24.04 LTS (`noble`)** или **Ubuntu 26.04 LTS (`resolute`)** (`amd64` / `arm64`) | Предрелизная проверка `quick-install.sh`, `--upgrade`, `--ipv6 enable`, `SafeUpdater` (`H04`), матрицы MTU и аварийного восстановления до выкатки на боевые узлы. |
| **Production VPS (`server`)** | **Debian 13 (`trixie`)**, **Ubuntu 24.04 LTS (`noble`)** или **Ubuntu 26.04 LTS (`resolute`)** (`systemd`, `amd64` или `arm64`, `>= 512 MiB` свободно на диске, `>= 128 MiB` RAM) | Боевой VPN-сервер с публичным IPv4 (и опционально глобальным IPv6 `/64`), двумя DNS-записями (`MAIN_DOMAIN` и `SUB_DOMAIN`), ACME TLS, панелью `x-ui`, единым персистентный фаерволом `3xui-work-sun-firewall.service` (`nftables` + `ufw`), подсистемой обратных туннелей (`Portal`) и 9 базовыми протоколами (12 стартовых IPv4 инбаундов при `suite` / 9 при `single`, плюс 5 IPv6 при `--ipv6 enable` = до 17 инбаундов). |
| **RU-Relay Node (`ru-relay`)** | **Debian 13 (`trixie`)** / **Ubuntu 24.04 LTS** / **Ubuntu 26.04 LTS** (`systemd`) | Минимальный транзитный ретранслятор TCP/UDP `:443` (`Nginx stream`) перед зарубежным `Production VPS` без локальной панели, БД и сертификатов. |
| **Reverse Bridge Node (`reverse-bridge`)** | **Debian 13 (`trixie`)** / **Ubuntu 24.04 LTS** / **Ubuntu 26.04 LTS** (`systemd`, `amd64` или `arm64`, за NAT/CGNAT) | Автономный легковесный узел-мост (`3xui-work-sun-reverse-bridge.service` + верифицированный по H05 `xray-core v26.11.9`, без панели, Nginx, SQLite и входящих портов), сам устанавливающий исходящие соединения на `:443` публичного `Portal` для сценариев `Reverse Exit` и `Reverse Publish`. |

---

## 2. Требования перед деплоем / выпуском релиза

Перед созданием релизного тега или обновлением боевого сервера обязательно убедитесь, что:
1. Все тесты из [TESTING.md](TESTING.md) (Python, Go `CGO_ENABLED=0`, Frontend `vitest`/`tsc`/`oxlint`) проходят на `100%`.
2. Сканер `python3 scripts/secret_scan.py --root .` выдаёт `SECRET_SCAN_PASS: 0 findings`.
3. Ветка `main` прошла облачный анализ **SonarQube Cloud** со статусом `Quality Gate: OK` (см. [SonarQube.md](SonarQube.md)).
4. Актуализирована запись о версии в [CHANGELOG.md](CHANGELOG.md).
5. Коммиты и теги подписываются ключом разработчика (`SSH` или `GPG`), а манифест `release-manifest.json` подписан внешним оффлайн-ключом `Ed25519` (`release-manifest.json.sig`).

---

## 3. Как деплоить проект

В проекте разделены два контура деплоя: **А) Выпуск нового релиза в GitHub Releases** и **Б) Развёртывание / обновление целевого VPS**.

### Контур А. Пошаговый выпуск нового релиза (`vX.Y.Z`)

Поскольку CI проверяет подпись манифеста на каждом пуше (`release-verify.yml`), а финальные бинарники `x-ui-linux-{amd64,arm64}`, `openvpn-errorfree-linux-{amd64,arm64}` и `trusttunnel-endpoint-linux-{amd64,arm64}` собираются и верифицируются в GitHub Actions при пуше тега `vX.Y.Z` (`build-release.yml`), выпуск выполняется строго в две фазы:

```bash
# Фаза 1: Подготовка и пуш подписанного CANDIDATE-манифеста + тега
# 1. Убедиться, что все тесты и secret_scan проходят, а CHANGELOG.md содержит секцию [vX.Y.Z]
python3 scripts/secret_scan.py --root .

# 2. Если менялись файлы из releaseFiles / webPlaceholders — пересобрать и подписать CANDIDATE манифест
#    (приватный ключ лежит СТРОГО ВНЕ дерева репозитория!)
python3 scripts/generate_release_manifest.py \
  --status CANDIDATE \
  --release-tag vX.Y.Z \
  --sign-key /path/outside/repo/release-signing-key.pem

python3 scripts/verify_release_consistency.py --local --require-signature

# 3. Закоммитить подготовку релиза, поставить подписанный тег и отправить в origin
git add -A
git commit -m "chore(release): prepare vX.Y.Z release"
git tag -s vX.Y.Z -m "vX.Y.Z"
git push origin main vX.Y.Z

# Фаза 2: Фиксация финальных SHA-256 CI-артефактов в RELEASED-манифесте
# 4. Дождаться успешного завершения workflow "Build Release Artifacts" для тега vX.Y.Z,
#    скачать собранные артефакты релиза во временный каталог вне репозитория:
gh release download vX.Y.Z --dir /tmp/release-vX.Y.Z --clobber

# 5. Обновить release-manifest.json точными SHA-256 собранных бинарников со статусом RELEASED и подписать:
python3 scripts/generate_release_manifest.py \
  --status RELEASED \
  --release-tag vX.Y.Z \
  --panel-binary /tmp/release-vX.Y.Z/x-ui-linux-amd64 \
  --panel-arm64-binary /tmp/release-vX.Y.Z/x-ui-linux-arm64 \
  --openvpn-binary /tmp/release-vX.Y.Z/openvpn-errorfree-linux-amd64 \
  --openvpn-arm64-binary /tmp/release-vX.Y.Z/openvpn-errorfree-linux-arm64 \
  --trusttunnel-binary /tmp/release-vX.Y.Z/trusttunnel-endpoint-linux-amd64 \
  --trusttunnel-arm64-binary /tmp/release-vX.Y.Z/trusttunnel-endpoint-linux-arm64 \
  --sign-key /path/outside/repo/release-signing-key.pem

python3 scripts/verify_release_consistency.py --local --require-signature

# 6. Загрузить финальные release-manifest.json и release-manifest.json.sig в GitHub Release и в ветку main:
gh release upload vX.Y.Z release-manifest.json release-manifest.json.sig --clobber
git add release-manifest.json release-manifest.json.sig
git commit -m "release(vX.Y.Z): sign RELEASED manifest for CI vX.Y.Z artifacts"
git push origin main
rm -rf /tmp/release-vX.Y.Z
```

### Контур Б. Деплой и обновление на целевом VPS (Debian 13 / Ubuntu 24.04 LTS / Ubuntu 26.04 LTS)

*(В примерах ниже используются исключительно RFC-заглушки `example.com`, `sub.example.com`, `198.51.100.10`, `2001:db8::10`).*

```bash
# 1. Предварительный безопасный dry-run без внесения изменений в систему:
curl -fsSLO https://raw.githubusercontent.com/greatxof/3xui-work-sun/main/quick-install.sh
bash quick-install.sh --domain example.com --sub-domain sub.example.com --dry-run

# 2. Чистая установка (IPv4-only, 9 базовых протоколов / 12 стартовых инбаундов с 4-профильным TrustTunnel suite):
curl -fsSL https://raw.githubusercontent.com/greatxof/3xui-work-sun/main/quick-install.sh | sudo bash -s -- \
  --domain example.com --sub-domain sub.example.com --acme-email admin@example.com --web-placeholder xonix

# 3. Чистая установка с полным Dual-Stack IPv6 (12 IPv4 + 5 выделенных IPv6-инбаундов + NAT66 = 17):
curl -fsSL https://raw.githubusercontent.com/greatxof/3xui-work-sun/main/quick-install.sh | sudo bash -s -- \
  --domain example.com --sub-domain sub.example.com --acme-email admin@example.com --ipv6 enable

# 4. Безопасное идемпотентное обновление (или пиннинг версии / контролируемый даунгрейд):
# ВАЖНО для каскадных пар: всегда обновляйте сначала Exit-узлы, затем Entry-узел!
curl -fsSL https://raw.githubusercontent.com/greatxof/3xui-work-sun/main/quick-install.sh | sudo bash -s -- --upgrade
# Фиксация точного подписанного тега (fail-closed) и опции фонового воркера (ADR-026):
curl -fsSL https://raw.githubusercontent.com/greatxof/3xui-work-sun/main/quick-install.sh | sudo bash -s -- --upgrade --version v1.13.0
# Синхронный вывод без detached-воркера / проверка статуса / повторное подключение:
sudo bash quick-install.sh --upgrade --foreground --verbose
sudo bash quick-install.sh --status
sudo bash quick-install.sh --attach
# Контролируемый даунгрейд с предварительным SQLite-бэкапом:
curl -fsSL https://raw.githubusercontent.com/greatxof/3xui-work-sun/main/quick-install.sh | sudo bash -s -- --upgrade --version v1.12.2 --allow-downgrade

# 5. Развёртывание Multi-Exit каскада (1 Entry -> до 8 Exits, ADR-022 / ADR-023):
# Вариант A — из браузера через панель: откройте раздел «Каскад» (/panel/cascade) на Exit VPS,
# скачайте exit-cascade-bundle.json и добавьте выход в том же разделе на Entry VPS.
# Вариант B — через CLI: на Exit VPS выгрузить 0600 бандл спаривания (на активном Entry добавить --allow-on-entry):
sudo 3xui-work-sun cascade export-bundle --out /root/exit-cascade-bundle.json
# На Entry VPS: добавить/обновить Exit (или изменить настройки без перевыгрузки бандла через `cascade update-exit`):
sudo 3xui-work-sun cascade set-exit --bundle /root/exit-cascade-bundle.json --exit-id eu1 --label "EU-1" --ip-family ipv4 --routing-preset ru-direct --json
sudo 3xui-work-sun cascade update-exit --exit-id eu1 --with-hysteria2 --json

# 6. Развёртывание лёгкого транзитного узла (RU-Relay) или узла обратного моста за NAT/CGNAT (Reverse Bridge, v1.16.0):
curl -fsSL https://raw.githubusercontent.com/greatxof/3xui-work-sun/main/quick-install.sh | sudo bash -s -- \
  --role ru-relay --domain relay.example.com --upstream 198.51.100.10:443 --relay-trusttunnel

# На Portal VPS: создать Reverse Exit (пресеты: ru-local, ai, streaming, antibot, google, youtube-antibot, all) и экспортировать 0600 комплект для Bridge:
sudo 3xui-work-sun reverse add-exit --id home1 --label "Home Exit" --routing-mode both --preset ru-local --json
sudo 3xui-work-sun reverse export-bridge --id home1 --out-dir /root/reverse-bridge-home1 --json
# На удалённом Bridge-узле за NAT/CGNAT: развернуть автономный сервис моста с H05-проверкой xray-core (из файла или через stdin `--bundle -`):
curl -fsSL https://raw.githubusercontent.com/greatxof/3xui-work-sun/main/quick-install.sh | sudo bash -s -- \
  --role reverse-bridge --bundle /root/bridge-bundle.json --version v1.16.0

# 7. Пост-деплойная верификация целостности установленного релиза (H05) на VPS:
python3 /opt/3xui-work-sun/scripts/verify_release_consistency.py \
  --installed \
  --prefix /opt/3xui-work-sun \
  --data-dir /var/lib/3xui-work-sun \
  --manifest /opt/3xui-work-sun/release-manifest.json \
  --sig /opt/3xui-work-sun/release-manifest.json.sig \
  --pubkey /opt/3xui-work-sun/configs/release/release-signing-pub.pem \
  --systemd-unit 3xui-work-sun.service \
  --require-signature

# 8. Безопасное полное удаление стека (ACME /var/lib/3xui-preview-acme сохраняется по умолчанию):
sudo /opt/3xui-work-sun/uninstall.sh --confirm-uninstall --purge-data --confirm-purge-data --dry-run
sudo 3xui-work-sun uninstall --full --yes
# или удалённо одной командой:
curl -fsSL https://raw.githubusercontent.com/greatxof/3xui-work-sun/main/quick-install.sh | sudo bash -s -- --uninstall --yes
```

Для оффлайн-обновления из заранее скачанного локального бандла также доступен 9-стадийный оркестратор `./upgrade.sh` (`release/safe_updater.py`, см. [docs/UPGRADE_AND_ROLLBACK.md](docs/UPGRADE_AND_ROLLBACK.md)).

---

## 4. Секреты и переменные для деплоя (только названия, без значений)

| Название секрета / параметра | Где используется | Назначение |
|---|---|---|
| `secrets.GITHUB_TOKEN` | GitHub Actions (`build-release.yml`) | Автоматический токен GitHub для создания релиза и загрузки артефактов при пуше тега `v*` |
| Внешний файл ключа `--sign-key` | Локальная машина релиз-менеджера (вне репозитория) | Приватный ключ `Ed25519` для подписания `release-manifest.json.sig` |
| `GH_TOKEN` / `GITHUB_TOKEN` | Опционально на VPS или у релиз-менеджера | Обход анонимного rate-limit GitHub API при скачивании релизных ассетов и вызовах `gh release` |
| `XUI_VERSION` / `--version <tag>` | Опционально на VPS (`quick-install.sh`) | Fail-closed фиксация конкретного подписанного тега версии (например `v1.11.1` вместо `latest`; даунгрейд требует `--allow-downgrade`) |
| `--domain`, `--sub-domain`, `--acme-email` | CLI аргументы `quick-install.sh` при clean install | Публичные FQDN узла и контактный адрес для выпуска SAN-сертификата Let's Encrypt |

---

## 5. Как откатывать деплой

В системе предусмотрено 4 независимых контура отката в зависимости от затронутого слоя:

```bash
# 1. Откат панели x-ui и базы SQLite x-ui.db к последнему или выбранному снапшоту (/root/backups/3xui-work-sun/):
sudo 3xui-work-sun rollback --list
sudo 3xui-work-sun rollback --dry-run
sudo 3xui-work-sun rollback --yes
# (или к конкретному ID: sudo 3xui-work-sun rollback --to <BACKUP_ID> --yes)
# (или через установщик: curl -fsSL https://raw.githubusercontent.com/greatxof/3xui-work-sun/main/quick-install.sh | sudo bash -s -- --rollback --yes)

# 2. Откат через 9-стадийный SafeUpdater (для снапшотов в /var/backups/3xui-work-sun/):
sudo python3 /opt/3xui-work-sun/release/safe_updater.py \
  --restore-backup <BACKUP_ID> --confirm-restore \
  --prefix /opt/3xui-work-sun --panel-unit 3xui-work-sun.service

# 3. Откат только бинарника Xray-core после обновления ядра:
sudo 3xui-work-sun core rollback --json

# 4. Мгновенный откат только активной HTML5 веб-заглушки (без рестарта панели и Xray):
sudo 3xui-work-sun web rollback --reload-nginx

# 5. Восстановление синхронизации Nginx/Xray каскада или чистый возврат в standalone:
sudo 3xui-work-sun cascade resync --json
sudo 3xui-work-sun cascade delete --exit-id <slug|all> --json

# 6. Контролируемый даунгрейд на предыдущий подписанный тег:
curl -fsSL https://raw.githubusercontent.com/greatxof/3xui-work-sun/main/quick-install.sh | sudo bash -s -- --upgrade --version v1.11.0 --allow-downgrade
```

---

## 6. Конвейер CI/CD (`.github/workflows/`)

В репозитории настроены 4 автоматических workflow GitHub Actions:

1. **[core-ci.yml](.github/workflows/core-ci.yml)** *(на каждый `push` и `pull_request` в `main`)*:
   - `bash -n` и проверка битов исполнения `chmod +x` скриптов;
   - проверка компиляции всех `.py` файлов;
   - сканирование секретов, БД, путей ОС и `CRLF` (`scripts/secret_scan.py --root .`);
   - полный прогон 6 оффлайн-сьютов Python внутри эталонного контейнера Debian 13 (`python:3.13-slim-trixie`);
   - сборка и прогон Go-тестов с `CGO_ENABLED=0` (`go vet`, `config`, `database`, `amneziawgnet`, `openvpn`, `trusttunnel`, `sub`, `service`, `controller`, `TestVersionLdflagsInjection`, кросс-сборка `linux/amd64` и `linux/arm64`).
2. **[web-placeholders-ci.yml](.github/workflows/web-placeholders-ci.yml)** *(на каждый `push` и `pull_request` в `main`)*:
   - побайтовая сверка `SHA-256` и размеров всех 5 HTML5-заглушек с `web/placeholders/registry.json`;
   - запуск `tests/web` и полный smoke-цикл CLI `bin/3xui-work-sun web` (`list`, `set`, `verify`, `rollback`, `reset`, `status`).
3. **[release-verify.yml](.github/workflows/release-verify.yml)** *(на `push` в `main`, теги `v*` и `pull_request`)*:
   - валидация открытого ключа `configs/release/release-signing-pub.pem` через `openssl pkey`, `secret_scan.py` и строгая проверка отсоединённой подписи релиза `verify_release_consistency.py --local --require-signature`.
4. **[build-release.yml](.github/workflows/build-release.yml)** *(при пуше тега `v*` или ручном `workflow_dispatch`)*:
   - параллельная сборка патченного `openvpn-errorfree-linux-{amd64,arm64}` в контейнере `debian:trixie-slim` (с патчем AntiZapret `Error-Free` UDP и проверкой линковки `libsystemd` без `libnl`);
   - загрузка и криптографическая верификация официального `trusttunnel-endpoint-linux-{amd64,arm64}` (`v1.3.1`, проверка закреплённого `SHA-256`, GPG-подписи AdGuard и заголовков `ELF64`);
   - сборка фронтенда и статических Pure-Go бинарников `x-ui-linux-{amd64,arm64}` (`CGO_ENABLED=0`, проверка `statically linked`, отсутствия upstream-строк и точного вывода `x-ui -v == <tag>`);
   - генерация заметок релиза (`scripts/generate_release_notes.py`) и публикация всех бинарников, `.sha256` и манифеста в **GitHub Releases**.

Дополнительно на каждый `push` / `pull_request` автоматически срабатывает облачный анализ **SonarQube Cloud**.

---

## 7. Важные ограничения и риски при деплое

- **Лимиты Let's Encrypt и доступность порта `80/tcp`:** Для первичного выпуска SAN-сертификата по HTTP-01 порт `80/tcp` должен быть открыт на внешнем фаерволе хостинга, а `A`-записи (и `AAAA` при Dual-Stack) обоих доменов должны указывать строго на этот VPS. Для проверки без расхода квот используйте `--dry-run`.
- **Поведение `--ipv6 enable` (fail-closed):** Если передать `--ipv6 enable` на сервере без рабочей глобальной IPv6-маршрутизации или с неверной `AAAA`-записью домена, установщик аварийно остановится до внесения ломающих изменений (используйте `--ipv6 auto`, если наличие IPv6 на узле заранее неизвестно).
- **Синхронность `releaseFiles` и подписи манифеста:** Прямое редактирование файлов в `release/`, `scripts/*.py`, `configs/systemd/*` или `quick-install.sh` без переподписания `release-manifest.json` сломает job `Release Verify` в CI и будет отклонено `SafeUpdater` на боевых серверах.
- **Окно reconcile для non-relay клиентов:** При удалении временных клиентов `WireGuard` / `Hysteria2` на боевом узле учитывайте штатный ~30-секундный цикл рестарта Xray (`AmneziaWG 3.1` перестраивается горячо без рестарта).

---

## 8. История последних релизов и решённых проблем деплоя

| Версия | Дата | Ключевые изменения деплоя и решённые эксплуатационные проблемы |
|---|---|---|
| **`v1.16.0`** | `2027-01-02` | **Нативная подсистема обратного туннеля — Reverse Tunnel (`ADR-030`, `release/reverse_tunnel.py`, `release/reverse_bridge_node.py`, панель `3.12.0-work-sun`, `xray-core v26.11.9`):** до `8` слотов (`slot 0..7`), `Reverse Exit` (`REVERSE-<SLUG>-VLESS-XHTTP-TLS`, `SubSortIndex = 58 + slot*5` в диапазоне `58..97`, `--routing-mode {rules,inbounds,both}`, `--preset {ru-local,ai,streaming,antibot,google,youtube-antibot,all}`) и `Reverse Publish` (`https://<main_domain>/pub-<slug>/` с WebSocket + внешний L4 `30000..32767` `tcp`/`udp`/`tcp,udp` на литеральный `IP:port`), парный транспорт `:443` (`VLESS-XHTTP-TLS` + `VLESS-REALITY-VISION` mux `19447` с нулевым режимом `<sub_domain>:443 -> 18443` при `0` туннелях и изолированным `<sub_domain>` на `19444`), двусторонняя Zero-Trust защита (`portal-ingress-block` + `freedom.finalRules`), автономная роль `quick-install.sh --role reverse-bridge --bundle <file\|->` (`3xui-work-sun-reverse-bridge.service` с `NoNewPrivileges=true`, `CapabilityBoundingSet=`, `ProtectSystem=strict` и H05-верификацией `xray-core` `amd64`/`arm64`), живой E2E тест `Portal ↔ Bridge` и живой Nginx/stream-прогон на 3 ОС в `core-ci.yml`. |
| **`v1.15.1`** | `2026-12-29` | Фикс целостности `/var/lib/3xui-work-sun/xray-core-state.json` + `.integrity.json` при обновлении ядра Xray из веб-панели (`writeVerifiedJSONFile()`, `CGO_ENABLED=0`, сохранение метаданных `xray_core_manager.py` и кросс-тест Go ↔ Python). |
| **`v1.15.0`** | `2026-12-28` | **«Панель, которой нет» — Stealth Panel Gate (`ADR-029`, `release/panel_gate.py`, панель `3.12.0-work-sun`, `xray-core v26.11.9`):** скрытие панели на штатном Nginx (`18443`/`19444`, `return 404;` без cookie), вход по `/auth/login?<K>=<V>` → `302` + `HttpOnly; Secure; SameSite=Lax` cookie (`Path=/<panel_segment>`, TTL 30 дн.), 4 независимых 16-символьных Base62-секрета в `0600`-сниппетах `/etc/3xui-work-sun/panel-gate-{http,server}.conf` и `/var/lib/3xui-work-sun/panel-gate.json`, CLI `3xui-work-sun security panel-gate {status\|show\|enable\|disable\|rotate}`, pass-through на `--upgrade` с `<= v1.14.0`, необрезаемый вывод секретной ссылки в `install_ui.py`/`info` и живой HTTPS-прогон Nginx на 3 ОС в `core-ci.yml`. |
| **`v1.14.0`** | `2026-12-23` | Выборочный бэкпорт `MHSanaei/3x-ui` `v3.12.0` + `v3.13.0` (`ADR-028`, контракт панели `3.12.0-work-sun` с обратной совместимостью `3.11.0-work-sun`, `Go 1.27.5`, `xray-core` строго `v26.11.9`): auth/session/DoS/SSRF hardening, безобрывные WireGuard peer updates и VLESS Vision `testseed` фиксы, opt-in loopback MCP `/panel/api/mcp` с Nginx WAN `404` guard (включая авто-инъекцию при `--upgrade`) и H05-блокировкой мутаций бинарников, фикс схемы `udphop` (`intervalRemote`) с no-op авто-миграцией в SQLite/Go и бюджетом `8 MiB` на ответ подписки. |
| **`v1.13.3`** | `2026-12-22` | Хотфикс синхронизации явного `--manifest` (`.sig`) в `/opt/3xui-work-sun/` при чистой установке с `--version` и совместимость `awk` с `mawk` в `uninstall.sh` на Ubuntu 24.04/26.04 LTS. |
| **`v1.13.0`** | `2026-12-21` | Официальная поддержка Ubuntu 24.04 LTS / 26.04 LTS и `arm64`, адаптивный Nginx HTTP/2, персистентный фаервол `3xui-work-sun-firewall.service` (`nftables` + `ufw`) и уборка сирот `tt-*`/`ovpn-*` (`ADR-027`). |
| **`v1.12.0`** | `2026-12-20` | Полный отказ от путей и служб `3xui-pro-fork` в пользу единого контура `3xui-work-sun` (`/opt/3xui-work-sun`, `/var/lib/3xui-work-sun`, `/var/log/3xui-work-sun`, `/var/www/3xui-work-sun`, `/etc/nginx/conf.d/3xui-work-sun-preview.conf`, `3xui-work-sun.service`) с транзакционным авто-мигратором `release/host_migration.py` при `--upgrade`; унификация всех стартовых и каскадных клиентов к стандарту `starter-*`; интерактивный цветной TUI-прогресс в `quick-install.sh` + итоговая сводная таблица с сохранением `/root/3xui-work-sun-access.txt` (`0600`) и CLI `3xui-work-sun info` (`ADR-025`). |
| **`v1.11.1`** | `2026-12-19` | Полный аудит и исправление контура деинсталляции (`ADR-024`): починка диспетчеров `3xui-work-sun uninstall` (`bin/3xui-work-sun`, `web/manager/cli.py`), очистка всех таблиц `nftables` (`inet xui_work_sun`, `inet xui_openvpn`, `ip/ip6 xui_openvpn_nat`, динамических `inet xui_awg*` и `xui-awg*`), `systemctl list-units --plain` + чистка `multi-user.target.wants/x-ui-*@*.service` + `reset-failed`, удаление `/etc/x-ui`, `/var/log/x-ui`, `/root/{exit,de}-cascade-bundle.json`, `/var/backups/3xui-work-sun`, нативный `uninstall.sh --dry-run`, устранение утечки `/tmp/.3xui-uninstall-*.sh`, сохранение локальных `OpenVPN`/`TrustTunnel` при `quick-install.sh --cascade-bundle` и полная синхронизация всей документации репозитория. |
| **`v1.11.0`** | `2026-12-18` | Вариант 1A (`vless-tls-xhttp` + `vless-reality-vision` на `:443` без конфликта SNI, уникальный email `<trunk-email>-xhttp-tls`, по умолчанию `cascade-entry-trunk-xhttp-tls`, авто-исключение легаси-коллизии `v1.10.0`) + Multi-Exit каскад (`cascade-state-v3`, до 8 независимых выходов, `cascade_xhttp_routes`, `POST /panel/api/cascade/update-exit`, `--allow-on-entry`, защита `CASCADE-*` тегов в `UpdateInbound`, 4-табличная синхронизация SQLite, канонический JSON AWG и фильтрация правил по `inboundTag`, `ADR-023`). |
| **`v1.10.0`** | `2026-12-16` | Каскад v2 (`ADR-022`): выделенные `CASCADE-*` инбаунды и нативный `CASCADE-TRUSTTUNNEL` (TT-B `[forward_protocol.socks5]` → Xray loopback `auth=password`) без отключения локальных сервисов, `CascadeTransaction` + `resync`/`delete`, `<AppSidebar />` на `/panel/cascade`, полный деинсталлятор (`quick-install.sh --uninstall`, `3xui-work-sun uninstall --full`, ACME сохраняется по умолчанию) и fail-closed `--version <tag>` (`refs/tags/<tag>.tar.gz`, проверка всех `releaseFiles` SHA-256, `--allow-downgrade`). |
| **`v1.9.0`** | `2026-12-16` | Веб-интерфейс управления каскадом `/panel/cascade` и REST API `/panel/api/cascade/*` (`ADR-021`) с in-process `Reconcile()` без рестарта `MainPID`. |
| **`v1.8.0`** | `2026-12-16` | Нативный каскад Xray L7 + TrustTunnel L4 (`ADR-020`), CLI `3xui-work-sun cascade` и синхронизация `uninstall.sh`. |
| **`v1.7.0`** | `2026-12-07` | Выпущен подписанный релиз 4-профильной ТСПУ-матрицы `TrustTunnel v1.3.1` (`--trusttunnel-profile suite\|single`, `TT-H2-STEALTH`, `TT-QUIC-MOBILE`, `TT-DECOY-SNI`, `TT-MUX443-H2` за `Nginx :443 ssl_preread -> 127.0.0.1:19445`, self-signed `CA:TRUE` пининг `0x08`, `client_random_auth_key` `0x0F`, селективный `nftables` `inet xui_trusttunnel`) и клиентские офлайн-утилиты импорта `tools/trusttunnel-import/`. |
| **`v1.6.0`** | `2026-12-07` | Базовая интеграция `TrustTunnel` (`v1.3.1`, `x-ui-trusttunnel@.service`, `TRUSTTUNNEL-IPV6` `:28444`, Pure-Go `tt://?`, CI-верификация GPG/SHA-256). |
| **`v1.5.5`** | `2026-12-05` | Закрыты замечания SonarCloud `S8705`/`S5332` в `preview_transport.py` и `preview_acme.py`; актуализирована post-install документация и подписан `RELEASED` манифест. |
| **`v1.5.4`** | `2026-12-05` | Добавлен автоматический деплой выделенных IPv6 OpenVPN-инбаундов (`OPENVPN-UDP-IPV6` `:21194` и `OPENVPN-TCP-IPV6` `:21195`) с ULA `/64` и `nftables` NAT66 при `--ipv6 enable`. |
| **`v1.5.3`** | `2026-12-05` | Устранена ошибка деплоя `subId already in use` при повторном или частичном провижининге IPv6-инбаундов; добавлено автовосстановление клиентов и правил фаервола в `inbound create-ipv6`. |
| **`v1.5.2`** | `2026-12-05` | Внедрён деплой выделенных IPv6 REALITY-инбаундов (`:20443` Vision и `:20444` XHTTP) при `--ipv6 enable` и команда `3xui-work-sun inbound create-ipv6`. |
| **`v1.5.1`** | `2026-12-05` | Исправлено усыновление работающего `x-ui-openvpn@<id>.service` после рестарта панели и изолирован учёт трафика/live speed OpenVPN и AmneziaWG. |
| **`v1.5.0`** | `2026-12-04` | Внедрён Dual-Stack IPv4+IPv6, единый внешний контур `:443`, `nftables` `UDP 443 -> 24443`, роль `--role ru-relay`, решены проблемы порядка установки `openvpn-errorfree` и динамических `geoip.dat`/`geosite.dat` в `verify_installed`. |
