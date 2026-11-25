# Аварийное восстановление и Fail-Closed журналы (`RECOVERY.md`)

## 1. Инвариант Fail-Closed

Система ведёт атомарные журналы состояния в `/var/lib/3xui-pro-fork/` и `/var/lib/3xui-work-sun/`:
- `preview-panel.json`
- `preview-panel-inbounds.json`
- `preview-vpn-inbounds.json`
- `preview-web.json`
- `update-journal.json`
- `reconcile-journal.json`

Правило жёсткого отказа (fail-closed):
- После достижения фазы `READY` в миграционных журналах автоматический обратный откат запрещён.
- Если сбой или отключение питания произошли **до** `live_mutated: true`, система очищает staging и безопасно прерывает незавершённую подготовку.
- Если сбой произошёл **во время** `DEPLOYING` (`live_mutated: true`) или журнал повреждён/нарушен SHA256 sidecar, `safe_updater.py --resume-interrupted` переводит журнал в `RECOVERY_REQUIRED` (код выхода `2`) и блокирует любые новые обновления до явного вмешательства оператора.

## 2. Порядок действий при инциденте или отключении питания

### Шаг 1. Диагностика (read-only)

```bash
sudo python3 /opt/3xui-work-sun/release/safe_updater.py --recover-status
sudo sqlite3 /var/lib/3xui-pro-fork/x-ui.db "PRAGMA integrity_check;"
sudo systemctl status 3xui-pro-fork.service nginx --no-pager
```

### Шаг 2. Попытка безопасного возобновления прерванной подготовки

```bash
sudo python3 /opt/3xui-work-sun/release/safe_updater.py --resume-interrupted
```

- Код выхода `0` (`NONE` / `CLEANED`): живая система не мутировалась, можно продолжать штатную работу.
- Код выхода `2` (`RECOVERY_REQUIRED`): требуется проверка бэкапа и осознанный restore.

### Шаг 3. Осознанный откат из проверенного бэкапа

```bash
# Посмотреть ID доступных верифицированных снапшотов
ls -1t /var/backups/3xui-work-sun/

# Проверить целостность конкретного бэкапа перед откатом
sudo bash -lc 'cd /var/backups/3xui-work-sun/<BACKUP_ID> && sha256sum -c SHA256SUMS'
sudo sqlite3 /var/backups/3xui-work-sun/<BACKUP_ID>/x-ui.db "PRAGMA integrity_check;"

# Выполнить явное восстановление
sudo python3 /opt/3xui-work-sun/release/safe_updater.py \
  --restore-backup <BACKUP_ID> \
  --confirm-restore \
  --prefix /opt/3xui-pro-fork \
  --panel-unit 3xui-pro-fork.service
```

### Шаг 4. Восстановление активной веб-заглушки (при необходимости)

Если ссылка `/var/www/3xui-work-sun/active` повреждена или права на каталог нарушены:

```bash
sudo 3xui-work-sun web repair --reload-nginx
# Или возврат на гарантированный default (xonix):
sudo 3xui-work-sun web reset --reload-nginx
```
