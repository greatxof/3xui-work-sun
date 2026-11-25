# H02 — Атомарные журналы, VETH Guard и Crash Recovery

## 1. Атомарное сохранение журналов (`release/recovery_journal.py`)
- Запись через `atomic_write_json()`: эксклюзивный временный файл в том же каталоге (`O_CREAT|O_EXCL|O_NOFOLLOW`), права `0600`, принудительный `fsync` файла, `os.replace()` и `sync_directory()` (`fsync` каталога).
- Двойной контроль целостности: встроенное поле `_integrity.sha256` и файл-спутник `.integrity` (sidecar SHA256 + размер).
- Любое усечение, невалидный JSON, symlink-подмена или расхождение контрольной суммы вызывает `RecoveryRequiredError`.

## 2. Fail-Closed Recovery Policy
- Если обновление прервалось **до** мутации живой системы (`live_mutated: false`), `--resume-interrupted` очищает staging и безопасно завершает незавершённую подготовку.
- Если сбой произошёл на фазе `DEPLOYING` (`live_mutated: true`), `--resume-interrupted` переводит журнал в `RECOVERY_REQUIRED` (код выхода `2`) и запрещает любые повторные обновления до явной проверки и ручного `--restore-backup <id> --confirm-restore`.

## 3. Защита от VETH TOCTOU/ABA (`release/veth_guard.py`)
- Исключает гонки при создании и переключении виртуальных сетевых интерфейсов в тестовых и диагностических сценариях через привязку к `ifindex` и строгую валидацию владельца namespace.
- В Debian 13 lab VM под `root` с реальным `CAP_NET_ADMIN` пройдены все 15 тестов `tests/recovery` (включая `test_real_kernel_veth_aba_when_cap_net_admin_available`) с `0` пропусками.

## 4. Тест жёсткого отключения питания (QEMU Power-Cut)
В реальном тесте (`step3f-powercut.json`) процесс QEMU VM был принудительно убит при `update-journal.json` в фазе `DEPLOYING` (`live_mutated: true`) и активной заглушке `lode-runner`. После перезапуска того же `disk.qcow2`:
- `SQLite PRAGMA integrity_check == ok`;
- Все 4 рабочих журнала сохранили фазу `READY`;
- `--recover-status` и `--resume-interrupted` перевели систему в `RECOVERY_REQUIRED`, а повторный запуск обновления был отклонён;
- `--restore-backup --confirm-restore` восстановил все 6 активных inbounds и перевёл `update-journal.json` в `ROLLED_BACK`;
- Веб-заглушка `lode-runner` пережила отключение питания и штатно сброшена в `xonix`.
