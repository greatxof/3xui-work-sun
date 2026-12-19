# Безопасное обновление, откат и удаление (`UPGRADE_AND_ROLLBACK.md`)

В `3xui-work-sun` доступны два дополняющих механизма безопасного обновления и отката:
- **Единое обновление, пиннинг версий, откат и удаление через `quick-install.sh` / `3xui-work-sun`** (`release/panel_rollback.py`, `uninstall.sh`) — работает с каталогом `/root/backups/3xui-work-sun/<UTC_STAMP>-<VERSION>/` и legacy-бэкапами.
- **H04 9-стадийный оркестратор `SafeUpdater`** (`release/safe_updater.py`, `./upgrade.sh`) для локальных подписанных бандлов.

## 0. Быстрое обновление, пиннинг версий, откат и удаление (`quick-install.sh` / CLI)

> [!IMPORTANT]
> При обновлении каскадной пары (`Entry ↔ Exit`) **всегда обновляйте сначала Exit-узлы, и только затем Entry-узел**.

```bash
# Обновление поверх установленного сервера (создаёт бэкап /root/backups/3xui-work-sun/<UTC>-<VER>/, сохраняет БД, PKI и все инбаунды, включая CASCADE-*):
curl -fsSL https://raw.githubusercontent.com/greatxof/3xui-work-sun/main/quick-install.sh | sudo bash -s -- --upgrade

# Строгий fail-closed пиннинг подписанного тега (refs/tags/<tag>.tar.gz + Ed25519 + SHA-256 всех releaseFiles):
curl -fsSL https://raw.githubusercontent.com/greatxof/3xui-work-sun/main/quick-install.sh | sudo bash -s -- --upgrade --version v1.11.1

# Контролируемый даунгрейд на более старый тег (после бэкапа и проверки SCHEMA_CONTRACT_VERSION / активного каскада):
curl -fsSL https://raw.githubusercontent.com/greatxof/3xui-work-sun/main/quick-install.sh | sudo bash -s -- --upgrade --version v1.11.0 --allow-downgrade

# Просмотр доступных бэкапов и сухой прогон отката:
sudo 3xui-work-sun rollback --list
sudo 3xui-work-sun rollback --dry-run

# Откат панели и SQLite БД к последнему или указанному бэкапу:
sudo 3xui-work-sun rollback --yes
sudo 3xui-work-sun rollback --to <BACKUP_ID> --yes
# или напрямую через quick-install.sh:
curl -fsSL https://raw.githubusercontent.com/greatxof/3xui-work-sun/main/quick-install.sh | sudo bash -s -- --rollback --yes

# Безопасное полное удаление стека (ACME /var/lib/3xui-preview-acme сохраняется по умолчанию):
sudo 3xui-work-sun uninstall --full --dry-run --json
sudo 3xui-work-sun uninstall --full --yes
# или напрямую через quick-install.sh:
curl -fsSL https://raw.githubusercontent.com/greatxof/3xui-work-sun/main/quick-install.sh | sudo bash -s -- --uninstall --yes
```

## 1. Девять стадий `SafeUpdater`

| № | Стадия | Действие | Поведение при сбое |
|---|---|---|---|
| 1 | `CHECK` | Проверка Debian 13 (`amd64` / `arm64`), systemd, места на диске (`>= 512 MiB`), RAM (`>= 128 MiB`), отсутствия `RECOVERY_REQUIRED` и целостности SQLite (`PRAGMA integrity_check == ok`) | Отказ до любых изменений на диске |
| 2 | `VERIFY` | Проверка Ed25519-подписи `release-manifest.json.sig` ключом `configs/release/release-signing-pub.pem`, структуры манифеста, pinned версий и SHA-256 всех компонентов бандла (включая `x-ui`, `openvpn-errorfree`, `trusttunnel-endpoint`) | `SafeUpdateError` / `SignatureVerificationError`, система не тронута |
| 3 | `BACKUP` | Создание приватного бэкапа (`0700`): онлайн `.backup` SQLite (с учётом WAL) + `PRAGMA integrity_check`, копии `x-ui`, `xray`, `awg`, systemd unit-ов, Nginx-конфига, журналов и метаданных активной веб-заглушки + `SHA256SUMS` | Немедленный останов без деплоя |
| 4 | `DRY_RUN` | Расчёт diff по SHA-256 и списка затронутых сервисов; при флаге `--dry-run` завершение без мутаций | — |
| 5 | `STAGING` | Копирование новых файлов во временный каталог `/var/lib/3xui-work-sun/staging/<run_id>` с `0700`/`0600` и повторным пересчётом SHA-256 | Отказ, живые бинарники не тронуты |
| 6 | `TEST` | Проверка ELF64 (`amd64` / `arm64`) заголовков и `nginx -t` на staged конфиге (если конфиг менялся) | Удаление staging, живые бинарники не тронуты |
| 7 | `DEPLOY` | Запись фазы `DEPLOYING` в `update-journal.json` (`live_mutated: true`, `fsync`), атомарная замена бинарников через temp-файл + `fsync` + `os.replace()` + `daemon-reload` + restart | Автоматический откат из бэкапа (`_restore_from_verified_backup`) |
| 8 | `VERIFY_POST` | Проверка активности unit-а панели, `SQLite PRAGMA integrity_check`, `nginx -t` | Автоматический откат → `SafeRollbackSucceededError` (`ROLLED_BACK`) или `RECOVERY_REQUIRED` |
| 9 | `COMPLETE` | Запись `/var/lib/3xui-work-sun/installed-release.json`, удаление staging, перевод `update-journal.json` в `READY` | — |

## 2. Штатные команды обновления локального бандла (`./upgrade.sh`)

```bash
# Предварительная сухая проверка без изменения живой системы
sudo ./upgrade.sh \
  --bundle-dir /path/to/bundle \
  --manifest /path/to/release-manifest.json \
  --sig /path/to/release-manifest.json.sig \
  --prefix /opt/3xui-pro-fork \
  --panel-unit 3xui-pro-fork.service \
  --dry-run

# Живое атомарное обновление
sudo ./upgrade.sh \
  --bundle-dir /path/to/bundle \
  --manifest /path/to/release-manifest.json \
  --sig /path/to/release-manifest.json.sig \
  --prefix /opt/3xui-pro-fork \
  --panel-unit 3xui-pro-fork.service
```

## 3. Защита от подмены и принудительный ручной откат

- Если подпись `.sig` отсутствует или модифицирован хотя бы один байт `release-manifest.json` либо любого бинарника бандла, обновление немедленно отклоняется на стадии `VERIFY` с кодом выхода `1`.
- Для осознанного отката администратором к конкретному проверенному снапшоту:

```bash
ls -1 /var/backups/3xui-pro-fork/ /var/backups/3xui-work-sun/ 2>/dev/null
sudo python3 /opt/3xui-work-sun/release/safe_updater.py \
  --restore-backup <BACKUP_ID> \
  --confirm-restore \
  --prefix /opt/3xui-pro-fork \
  --panel-unit 3xui-pro-fork.service
```
