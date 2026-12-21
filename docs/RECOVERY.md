# Аварийное восстановление и Fail-Closed журналы (`RECOVERY.md`)

## 1. Инвариант Fail-Closed

Система ведёт атомарные журналы состояния в `/var/lib/3xui-work-sun/`, `/var/lib/3xui-work-sun/` и `/etc/3xui-work-sun/`:
- `preview-panel.json`, `preview-panel-inbounds.json`, `preview-vpn-inbounds.json`, `preview-web.json`
- `update-journal.json`, `reconcile-journal.json`
- `/var/lib/3xui-work-sun/installed-release.json`, `dualstack-state.json`, `web-state.json`, `xray-core-state.json`
- `/etc/3xui-work-sun/cascade-exit.json` (`cascade-state-v3`, `0600`) и временные staging-транзакции каскада `/var/lib/3xui-work-sun/.cascade-tx-<id>/` (`CascadeTransaction`, удаляются автоматически после коммита или отката)

Правило жёсткого отказа (fail-closed):
- После достижения фазы `READY` в миграционных журналах автоматический обратный откат запрещён.
- Если сбой или отключение питания произошли **до** `live_mutated: true`, система очищает staging и безопасно прерывает незавершённую подготовку.
- Если сбой произошёл **во время** `DEPLOYING` (`live_mutated: true`) или журнал повреждён/нарушен SHA-256 sidecar, `safe_updater.py --resume-interrupted` переводит журнал в `RECOVERY_REQUIRED` (код выхода `2`) и блокирует любые новые обновления до явного вмешательства оператора.

## 2. Порядок действий при инциденте или отключении питания

### Шаг 1. Диагностика (read-only)

```bash
sudo python3 /opt/3xui-work-sun/release/safe_updater.py --recover-status
sudo sqlite3 'file:/var/lib/3xui-work-sun/x-ui.db?mode=ro' "PRAGMA integrity_check;"
sudo systemctl status 3xui-work-sun.service nginx 'x-ui-openvpn@*' 'x-ui-trusttunnel@*' --no-pager
sudo 3xui-work-sun cascade status --json
```

### Шаг 2. Восстановление синхронизации каскада (при дрейфе Nginx/Xray)

```bash
# Восстановить SHA-256 Nginx stream/http и правила маршрутизации каскада:
sudo 3xui-work-sun cascade resync --json

# Или полностью удалить каскад (один exitId или all) и вернуть узел в standalone:
sudo 3xui-work-sun cascade delete --exit-id all --json
```

### Шаг 3. Быстрый откат панели и SQLite БД (`3xui-work-sun rollback`)

```bash
sudo 3xui-work-sun rollback --list
sudo 3xui-work-sun rollback --dry-run
sudo 3xui-work-sun rollback --yes
# (или к конкретному снапшоту: sudo 3xui-work-sun rollback --to <BACKUP_ID> --yes)
```

### Шаг 4. Попытка возобновления или restore через `SafeUpdater`

```bash
sudo python3 /opt/3xui-work-sun/release/safe_updater.py --resume-interrupted
```

- Код выхода `0` (`NONE` / `CLEANED`): живая система не мутировалась, можно продолжать штатную работу.
- Код выхода `2` (`RECOVERY_REQUIRED`): выполните проверку и осознанный restore из `/var/backups/3xui-work-sun/` (или `/var/backups/3xui-work-sun/`):

```bash
ls -1t /var/backups/3xui-work-sun/ /var/backups/3xui-work-sun/ 2>/dev/null
sudo bash -lc 'cd /var/backups/3xui-work-sun/<BACKUP_ID> && sha256sum -c SHA256SUMS'
sudo sqlite3 /var/backups/3xui-work-sun/<BACKUP_ID>/x-ui.db "PRAGMA integrity_check;"

sudo python3 /opt/3xui-work-sun/release/safe_updater.py \
  --restore-backup <BACKUP_ID> \
  --confirm-restore \
  --prefix /opt/3xui-work-sun \
  --panel-unit 3xui-work-sun.service
```

### Шаг 5. Восстановление активной веб-заглушки (при необходимости)

```bash
sudo 3xui-work-sun web repair --reload-nginx
# Или возврат на гарантированный default (xonix):
sudo 3xui-work-sun web reset --reload-nginx
```
