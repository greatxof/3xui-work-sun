# Итоговый отчёт миграции, Production Hardening и квалификации (`3XUI-WORK-SUN`)

> [!NOTE]
> **Архивный отчёт (снимок релиза `v1.0.0`, 2026-11-25).** Фиксирует исходную миграцию и квалификацию базовых H01–H05. Актуальное состояние проекта (`v1.11.1`, 9 протоколов, IPv6 Dual-Stack, Multi-Exit каскад) см. в [../GEMINI.md](../GEMINI.md), [../ARCHITECTURE.md](../ARCHITECTURE.md) и [../CHANGELOG.md](../CHANGELOG.md).

Дата финализации отчёта: `2026-11-25`
Репозиторий: `https://github.com/greatxof/3xui-work-sun` (независимый публичный репозиторий, ветка `main`, релиз `v1.0.0`, версия панели `3.11.0-work-sun`).

---

## A. Резюме и цели проекта

Проект **`3XUI-WORK-SUN`** создан как самостоятельный production-hardened стек на базе Debian 13 (amd64, `systemd`), объединяющий:
1. Панель `3x-ui` (`3.11.0-work-sun`) с доработанным механизмом zero-downtime hot gRPC reconcile для `AMNEZIAWG-3.1`.
2. Шесть независимых нативных Inbounds: `VLESS-REALITY-XHTTP-H2` (P0), `VLESS-TLS-XHTTP-H2` (P1), `VLESS-REALITY-VISION` (P3), `WIREGUARD`, `AMNEZIAWG-3.1`, `HYSTERIA2`.
3. Пять направлений Production Hardening (`H01–H05`).
4. Автономную систему управления многосайтовыми веб-заглушками (`web/placeholders/` + `web/manager/` + `bin/3xui-work-sun`) для пяти побайтово идентичных однофайловых HTML5-приложений.
5. Универсальный установщик/обновлятор/деинсталлятор для Debian 13 amd64 (`install.sh`, `upgrade.sh`, `uninstall.sh`), CI-пайплайны GitHub Actions и криптографически подписанный Ed25519 release manifest.

Все реальные production-идентификаторы (SSH-алиасы, IPv4-адреса, доменные имена, приватные пути панели, ключи, пароли, HPK, UUID, подписки и резервные копии) полностью исключены из публичного дерева репозитория.

---

## B. Миграция исходного кода и учёт production-конфигурации

- Выполнен перенос актуальной кодовой базы `3x-ui` + нативных протоколов + установщиков и тестов в чистое дерево `3xui-work-sun` без истории `fork` и без утечек секретов.
- Подтверждено сохранение структуры 25 таблиц SQLite (`EXPECTED_SQLITE_TABLES`, отпечаток схемы в `release/release_contract.py`), журналов `preview-panel.json`, `preview-panel-inbounds.json`, `preview-vpn-inbounds.json`, `preview-web.json` и модели 6 активных inbounds.
- В процессе переноса и тестирования выявлено и устранено несовпадение в `release/backup_candidate.py`: при наличии исторических каталогов миграционных бэкапов внутри `/var/lib/3xui-pro-fork/` (`preview-panel-migration-backups`, `preview08-backup-*`, `preview-web-backups`, `preview-vpn-migration-backups`) прежняя проверка считала архивные базы посторонними SQLite-файлами. Исправлено явным исключением известных исторических каталогов бэкапов при сохранении строгого отказа на любые посторонние `.db`/`.sqlite`-файлы.

---

## C. Изоляция шести независимых Inbounds

| Tag | Протокол | Порт | Runtime-владелец | Подсеть / Идентичность | MTU сервера | Статус |
|---|---|---|---|---|---|---|
| `VLESS-REALITY-XHTTP-H2` (P0) | `vless` (`xhttp` H2 + REALITY) | TCP `8443` | Xray (`26.11.9`) | UUID + REALITY keys/shortIds | — | Активен |
| `VLESS-TLS-XHTTP-H2` (P1) | `vless` (`xhttp` H2 за Nginx TLS) | Public TCP `443` → `127.0.0.1:19441` | Nginx + Xray | UUID + ACME SAN (`externalProxy`) | — | Активен |
| `VLESS-REALITY-VISION` (P3) | `vless` (`raw`/`tcp` REALITY Vision) | TCP `9443` | Xray (`26.11.9`) | UUID + `xtls-rprx-vision` | — | Активен |
| `WIREGUARD` | `wireguard` (`noKernelTun: true`) | UDP `51820` | Xray (`26.11.9`) | `10.89.8.0/24`, X25519 без AWG-полей | `1420` | Активен |
| `AMNEZIAWG-3.1` | `amneziawg` (`kernelMode: false`) | UDP `29177` | Embedded `amneziawgnet` (`3.1.20260828`) в `x-ui` → SOCKS5 loopback | `10.88.32.0/24`, `awg` (`3.1.20260812`) + `HeaderProtectionKey` | `1420` | Активен |
| `HYSTERIA2` | `hysteria` v2 (QUIC/TLS `h3`) | UDP `24443` | Xray (`26.11.9`) | Auth token + строгая проверка ACME TLS CA | — | Активен |

- **WireGuard и AmneziaWG 3.1 строго разделены**: разные порты (`51820` vs `29177`), подсети (`10.89.8.0/24` vs `10.88.32.0/24`), ключевые пары, модули (`preview_wireguard.py` vs `preview_amneziawg31.py`) и наборы тестов.
- Обычный WireGuard-клиент принудительно отклоняется на UDP `29177` (подтверждено как в lab VM, так и в production).

---

## D. H01 — AWG 3.1 Zero-Downtime Peer CRUD

- **Корневая проблема**: ранее добавление/изменение/ротация/удаление пира `AMNEZIAWG-3.1` переводило `isNeedXrayReconcile` в ожидание 30-секундного тика cron в `web.go` и могло запускать избыточный перезапуск Xray при ошибках.
- **Решение в Go (`panel-src/`)**:
  - Разделена обработка ошибок hot reconcile (`xray.go`) и добавлено немедленное неблокирующее пробуждение через буферизованный канал `reconcileWake` (`SetReconcileWakeup` / `ApplyPendingReconcile` в `xray.go` и цикл обработки в `internal/web/web.go`).
  - В `amneziawg_relay_apply.go` и `tuic_relay_apply.go` реализован `markNeedReconcileDeferred`, предотвращающий spin-loop при временной недоступности gRPC `HandlerService`.
  - В `internal/amneziawgnet/relay_gate.go` добавлен корректный метод готовности `ReadyFor`.
- **Результаты сборки и верификации**:
  - Собран stripped Debian 13 ELF64 amd64 бинарник `x-ui` (`77 286 544` B, SHA256 `528593fe3d117df91dd82fbd1ff5eb85676cad488e9f38f0b57b12f158b7ec6d`, динамические зависимости только `libc.so.6` и `/lib64/ld-linux-x86-64.so.2`).
  - **Lab VM (`step3b-h01-live.json`)**: `initialPanelPid=2542` и `initialXrayPid=2551` не изменились ни на одном шаге CRUD пира `peerB` + `36s` reconcile-ожидания; сходимость `0.27–0.41 s`; `0` обрывов по всем 6 непрерывным каналам (`P0: 143/0`, `P1: 143/0`, `P3: 142/0`, `WIREGUARD: 144/0`, `HYSTERIA2: 144/0`, `AWG_PEER_A: 140/0`).
  - **Production (`prod-h01-live.json`)**: `panelPidChanged=false`, `xrayPidChanged=false` на протяжении `Add (0.64s) → Update (0.44s) → Key Rotate (old denied / new 0.45s) → Disable → Re-enable (0.43s) → Delete` + `36s` ожидания; **407 успешных непрерывных запросов по всем 6 каналам и `0` обрывов** (`P0: 72/0`, `P1: 71/0`, `P3: 59/0`, `HYSTERIA2: 72/0`, `WIREGUARD: 67/0`, `AWG_PEER_A: 66/0`).
  - *Ограничение*: non-relay протоколы (`WIREGUARD`, `HYSTERIA2`) при удалении клиента по-прежнему выполняют штатный `RestartXrayOnClientDisable=true` на ~30-секундном reconcile-тике.

---

## E. H02 — Crash-Safe Journals, VETH Guard и жёсткое отключение питания

- Реализованы `release/recovery_journal.py` (`O_CREAT|O_EXCL|O_NOFOLLOW`, `fsync` файла + `fsync` родительского каталога + `.integrity` sidecar SHA256 + встроенный `_integrity`) и `release/veth_guard.py`.
- **`tests/recovery` в lab VM с `CAP_NET_ADMIN`**: пройдены без единого пропуска (`0 skips`), включая `test_real_kernel_veth_aba_when_cap_net_admin_available`.
- **Реальный Hard Power-Cut в Debian 13 QEMU VM (`step3f-powercut.json`)**:
  - Перед выключением питания активирована заглушка `lode-runner` и записан журнал `update-journal.json` в состоянии `DEPLOYING` (`live_mutated: true`) с `sync`.
  - После принудительного обрыва процесса QEMU и повторной загрузки того же `disk.qcow2`:
    - `SQLite PRAGMA integrity_check == ok`;
    - Все 4 рабочих журнала (`preview-panel.json`, `preview-panel-inbounds.json`, `preview-vpn-inbounds.json`, `preview-web.json`) в состоянии `READY`;
    - `safe_updater.py --recover-status` выявил `INTERRUPTED_UPDATE`; `--resume-interrupted` безопасно перевёл состояние в fail-closed `RECOVERY_REQUIRED`; повторное обновление было отклонено;
    - Явный `--restore-backup --confirm-restore` перевёл журнал в `ROLLED_BACK` и восстановил все 6 активных inbounds;
    - Активная заглушка `lode-runner` сохранилась после сбоя и затем сброшена в `xonix`.

---

## F. H03 — Матрица PMTUD, инкапсуляции и PQ TLSv1.3 (`X25519MLKEM768`)

- Реализован `scripts/mtu_pqtls_matrix.py` с жёстким разделением `--wg-only` и `--awg-only`, расчётом оверхеда (`60 B` для WireGuard, `72 B` для AWG 3.1 при `S4=12`), 16-байтного выравнивания WG/AWG и TCP MSS.
- Серверный инвариант `MTU = 1420` не изменяется ни в одном из сценариев.
- **Lab VM (`step3e-h03-wg.json`, `step3e-h03-awg.json`)**: `Path MTU 1440 B`, все 6 ступеней клиентского MTU (`1420..1280`) прошли HTTP / классический HTTPS / `X25519MLKEM768` / 256 KiB payload. *Честное примечание*: в изолированной lab-сети тестовый `dnsmasq` слушал на нестандартном порту `8053`, поэтому `udp_dns` по порту 53 в lab-отчёте помечен как `false` (на нестандартном порту локально не имитировался) и полноценно проверен в production WAN.
- **Production WAN (`prod-h03-wg.json`, `prod-h03-awg.json`)**: измерен внешний DF-bit `Path MTU = 1443 B`; **все 6 ступеней клиентского MTU (`1420, 1400, 1380, 1368, 1320, 1280`) раздельно для WireGuard и AmneziaWG 3.1 прошли 100% проверок**: handshake, HTTP, классический HTTPS (`X25519`), PQ TLSv1.3 (`X25519MLKEM768`, подтверждено `openssl s_client` OpenSSL 3.5.7), реальный UDP DNS порт `53` (`1.1.1.1`) и передачу `262 144 B`.

---

## G. H04 & H05 — 9-этапный SafeUpdater и подписанный Release Manifest

- `release/safe_updater.py` выполняет стадии `CHECK → VERIFY → BACKUP → DRY_RUN → STAGING → TEST → DEPLOY → VERIFY_POST → COMPLETE`.
- **Lab VM (`step3cd-veth-updater.json`)**: подтверждены `--dry-run`, отказ при подмене одного байта манифеста (`Ed25519 signature rejected`), штатное обновление до `COMPLETE`/`READY` и искусственно спровоцированный сбой после деплоя с автоматическим `SAFE_ROLLBACK_SUCCEEDED` и восстановлением исходного SHA256.
- **Production (`safe-updater-dryrun.json`, `safe-updater-live.json`)**: без сбоев выполнен `--dry-run` (изменяется только `panel/x-ui`, остальные 5 бинарников не затронуты), затем живое обновление до `528593fe...` с сохранением SQLite, клиентов, ключей, сертификатов и портов.
- `scripts/generate_release_manifest.py` + `scripts/verify_release_consistency.py` обеспечивают криптографическую связь `Git commit ↔ Release Artifact Bundle ↔ Production Binary/SQLite/Symlink` с внешним приватным ключом Ed25519 и публичным ключом `configs/release/release-signing-pub.pem`.

---

## H. Система многосайтовых веб-заглушек (`WEB-01..WEB-13`) и Browser QA

- Перенесены и проверены побайтово 5 однофайловых HTML5-сайтов (`xonix`, `screenlab-v2`, `ekranlab-offline`, `lode-runner`, `lode-runner-mac1984`).
- CLI `bin/3xui-work-sun web` (`list`, `status`, `preview`, `select`, `set`, `verify`, `rollback`, `reset`, `repair`, `map-domain`, `unmap-domain`) управляет symlink-переключением `/var/www/3xui-work-sun/active`.
- В процессе lab-квалификации выявлена и исправлена проблема наследования прав при `umask 077`: родительские каталоги `/var/www` создавались с `0700`, что мешало процессу `www-data` Nginx. Введена функция `_mkdir_traversable` (права `0755`) в `web/manager/builder.py`, `deployer.py`, `universal_installer.py` и добавлен регрессионный тест `test_umask_077_creates_traversable_web_ancestors`.
- **Playwright Chromium Browser QA**: 50 функциональных сценариев пройдены без `console.error`, `pageerror` и внешних запросов. **Честный найденный дефект вёрстки**: на сверх-узком мобильном вьюпорте `320×568` заглушка `ekranlab-offline` имеет горизонтальный overflow `28px` (`scrollWidth=348` при `innerWidth=320`); на desktop `1024..1920` переполнения нет; исходный HTML оставлен побайтово без изменений согласно политике сохранности.
- **Live-переключение под VPN-нагрузкой (Lab + Production WEB-12)**: последовательность `xonix → screenlab-v2 → ekranlab-offline → lode-runner → lode-runner-mac1984 → rollback → reset` выполнена на обоих контурах с HTTP `200`, точными `<title>`, `/favicon.ico == 204`, доменом подписок `/` == `404`, сохранностью `/sub/` и панели, неизменным `xray_pid` и **`0` потерянных VPN-запросов** (`32/32` в lab, `70/70` суммарно в production).

---

## I. Матрица проверок и честные Quality Gates

| № | Направление проверки | Среда | Область / Результат | Статус |
|---|---|---|---|---|
| 1 | Go race + non-race unit & service tests (`H01`) | Build container (`go 1.27.3`) | `internal/xray`, `amneziawgnet`, `web/service` (отдельный `discord` rerun зелёный после 1 flake под нагрузкой) | **PASS** |
| 2 | Сборка `x-ui` ELF64 amd64 (`528593fe...`) + frontend | Debian 13 / Vite 8 | Динамическая линковка только `libc.so.6` + `ld-linux-x86-64.so.2` | **PASS** |
| 3 | Offline Python suites (`web`, `recovery`, `security`, `protocols`, `release`) | `3xuiprofork-stage05:debian13 --network none` | Юнит/контрактные прогоны (без живых VM E2E и контейнера без `CAP_NET_ADMIN`) | **PASS** |
| 4 | Сканер утечек и гигиены (`scripts/secret_scan.py`) | Локально + `--denylist-file` | 0 секретов, 0 закрытых путей, 0 Windows-путей, 0 CRLF | **PASS** |
| 5 | Playwright Browser QA всех 5 веб-заглушек | Chromium headless | Все 50 сценариев и 5 desktop PASS; `ekranlab-offline` имеет `overflowX=28px` на `320×568` (HTML побайтово сохранён) | **PARTIAL** |
| 6 | Fresh universal `install.sh` + 6 inbounds + E2E + 6-inbound integration | Debian 13 QEMU VM | Step 3A + all 6 Step 3B suites PASS (`10/10` протокольные, `7/7` интеграция) | **PASS** |
| 7 | `test_veth_guard.py` с реальным `CAP_NET_ADMIN` | Debian 13 QEMU VM (root) | `0` skips, kernel veth ABA guard verified | **PASS** |
| 8 | `H04` `safe_updater.py` tamper / happy-path / auto-rollback | Debian 13 QEMU VM | Все сценарии включая `SAFE_ROLLBACK_SUCCEEDED` | **PASS** |
| 9 | `H02` реальный Hard Power-Cut QEMU VM | Debian 13 QEMU VM | `SQLite ok`, `RECOVERY_REQUIRED`, ручное восстановление, сохранность заглушки | **PASS** |
| 10 | `H03` MTU + PQ TLS матрица в Lab VM | Debian 13 QEMU VM | `1420..1280` HTTP/HTTPS/PQ TLS/256K PASS; `udp_dns=false` из-за `dnsmasq:8053` в lab | **PARTIAL** |
| 11 | Production pre-flight, backup & H04 `safe_updater.py` | Production VPS | `CHECK..COMPLETE` -> `READY`, `x-ui` SHA256 `528593fe...`, SQLite & клиенты целы | **PASS** |
| 12 | Production 6-inbound regression + H01 live proof + H03 WAN + WEB-12 | Production + External Debian 13 client | 6 протоколов PASS; H01 `407/407` `0` drops `xray_pid` неизменен; H03 WAN `1443 B` + `X25519MLKEM768` + порт `53` PASS; WEB-12 `7/7` + `0` drops | **PASS** |
| 13 | GitHub Actions (`core-ci`, `web-placeholders-ci`, `release-verify`) | GitHub Runners (`ubuntu-latest`) | Все 3 workflow прогнаны и зелёные после публикации `main` | **PASS** |
| 14 | Финальный паритет production ↔ GitHub Release `v1.0.0` | Production + `verify_release_consistency.py` | `--installed --require-signature` -> `CONSISTENT`, `signature_verified: true` | **PASS** |

---

## J. Созданная и обновлённая архитектура файлов

- Установщики и жизненный цикл: `install.sh`, `upgrade.sh`, `uninstall.sh`, `release/universal_installer.py`, `release/safe_updater.py`, `release/backup_candidate.py`, `release/recovery_journal.py`, `release/veth_guard.py`, `release/release_contract.py`.
- Скрипты верификации и диагностики: `scripts/generate_release_manifest.py`, `scripts/verify_release_consistency.py`, `scripts/mtu_pqtls_matrix.py`, `scripts/secret_scan.py`, `scripts/web-*.sh`.
- Система веб-заглушек: `bin/3xui-work-sun`, `web/manager/`, `web/placeholders/`, `configs/nginx/`, `configs/release/release-signing-pub.pem`.
- Панель Go (`H01`): `panel-src/internal/amneziawgnet/relay_gate.go`, `panel-src/internal/web/service/xray.go`, `panel-src/internal/web/service/amneziawg_relay_apply.go`, `panel-src/internal/web/service/tuic_relay_apply.go`, `panel-src/internal/web/web.go`.

---

## K. Известные ограничения и условия эксплуатации

1. Глобальный серверный `MTU` на интерфейсах WG/AWG3.1 зафиксирован на уровне `1420`; подбор меньшего клиентского MTU (`1280` для PQ TLSv1.3 `ClientHello ~1568 B` через реальный WAN-путь `1443 B`) выполняется только на стороне клиента.
2. Заглушка `ekranlab-offline` сохраняется в оригинальном побайтовом виде с известным `28px` горизонтальным переполнением исключительно при ширине `320px`.
3. Удаление пиров/клиентов в `WIREGUARD` и `HYSTERIA2` использует ~30-секундный цикл reconcile Xray (instant zero-downtime hot gRPC apply реализован специально для `AMNEZIAWG-3.1`).
4. При переходе журналов в состояние `RECOVERY_REQUIRED` автоматический откат запрещён — требуется ручная инспекция через `safe_updater.py --recover-status` и осознанный вызов `--restore-backup <id> --confirm-restore`.

---

## L. Эксплуатационные рекомендации

- Регулярно проверяйте согласованность сервера командой:
  `python3 /opt/3xui-work-sun/scripts/verify_release_consistency.py --installed --require-signature`.
- Перед каждым обновлением обязательно прогоняйте `--dry-run` и проверяйте доступность места на диске (`>= 512 MiB` в разделе резервных копий).
- Храните внешний приватный ключ подписи Ed25519 строго вне репозитория и вне production-сервера.
