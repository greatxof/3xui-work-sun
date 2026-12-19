# H04 — 9-этапный безопасный обновлятор (`SafeUpdater`)

Реализация: `release/safe_updater.py`, `release/backup_candidate.py`, `./upgrade.sh`
Тесты: `tests/release/test_safe_updater.py`, `tests/release/test_backup_candidate.py`

## 1. Пайплайн обновления

`CHECK → VERIFY → BACKUP → DRY_RUN → STAGING → TEST → DEPLOY → VERIFY_POST → COMPLETE`

1. **`CHECK`**: Debian 13 (`amd64` / `arm64`), systemd, свободное место `>= 512 MiB`, RAM `>= 128 MiB`, отсутствие `RECOVERY_REQUIRED`, `SQLite PRAGMA integrity_check == ok`.
2. **`VERIFY`**: проверка Ed25519-подписи `release-manifest.json.sig` ключом `configs/release/release-signing-pub.pem`, проверка `schemaVersion`, pinned-версий и SHA256 всех бинарных компонентов бандла (включая `x-ui`, Xray, `openvpn-errorfree` и `trusttunnel-endpoint`).
3. **`BACKUP`**: онлайн `.backup()` SQLite + проверка копии, архивирование бинарников, systemd unit-ов, Nginx-конфига, журналов и метаданных активной веб-заглушки + `SHA256SUMS`. (Исключены известные исторические архивные подкаталоги миграционных бэкапов в `backup_candidate.py`, при этом посторонние SQLite-файлы по-прежнему отклоняются).
4. **`DRY_RUN`**: вычисление точного diff и затронутых сервисов; при `--dry-run` выход без создания бэкапов и без изменений.
5. **`STAGING` & `TEST`**: копирование в `/var/lib/3xui-work-sun/staging/<run_id>` с правами `0700`/`0600`, пересчёт SHA256, проверка ELF64 (`amd64`/`arm64`) и `nginx -t` (при смене конфига).
6. **`DEPLOY` & `VERIFY_POST` & `COMPLETE`**: запись `DEPLOYING`, атомарная замена (`O_EXCL|O_NOFOLLOW` + `fsync` + `os.replace()` + `sync_directory()`), `daemon-reload` + restart, пост-проверка unit-а/SQLite/Nginx, запись `/var/lib/3xui-work-sun/installed-release.json` и перевод журнала в `READY`.

## 2. Автоматический и ручной откат
- При любом исключении на `DEPLOY` или `VERIFY_POST` выполняется `_restore_from_verified_backup`, перезапуск сервисов и выброс `SafeRollbackSucceededError` (`phase: ROLLED_BACK`).
- Проверено как в Debian 13 lab VM (включая отказ подделанного манифеста и принудительный пост-деплой откат), так и при успешном обновлении `panel/x-ui` на production до `528593fe...`.
