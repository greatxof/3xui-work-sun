# Архитектура системы многосайтовых веб-заглушек (`WEB_PLACEHOLDERS_SYSTEM.md`)

## 1. Структура каталогов и модулей

```text
bin/3xui-work-sun                 # Точка входа CLI (`3xui-work-sun web ...`)
web/
  placeholders/
    registry.json                 # Машиночитаемый реестр, ожидаемые SHA256 и размеры
    xonix/index.html              # 25 222 B  (default)
    screenlab-v2/index.html       # 97 503 B
    ekranlab-offline/index.html   # 98 268 B
    lode-runner/index.html        # 28 367 B
    lode-runner-mac1984/index.html# 26 413 B
  manager/
    registry.py                   # Загрузка/проверка registry.json и site.json
    validator.py                  # Проверка UTF-8, отсутствия symlink, запрет внешних URL
    builder.py                    # Создание релизного каталога + _mkdir_traversable (0755)
    deployer.py                   # Блокировка flock, атомарная замена symlink active, verify_active
    rollback.py                   # rollback / reset (xonix) / repair
    selector.py                   # Интерактивный выбор заглушки
    nginx_integrator.py           # Генерация конфигов Mode 1 / Mode 2, map-domain / unmap-domain
    admin_web.py                  # Локальный loopback Web Admin UI (127.0.0.1:18090)
    cli.py                        # Полный CLI-интерфейс + --json вывод
```

## 2. Атомарное развёртывание и защита от `umask 077`

На сервере релизы разворачиваются в `/var/www/3xui-work-sun/`:
1. `_mkdir_traversable()` создаёт `/var/www`, `/var/www/3xui-work-sun` и `/var/www/3xui-work-sun/releases` с явным `0755`, даже если процесс запущен под `umask 077` (подтверждено регрессионным тестом `test_umask_077_creates_traversable_web_ancestors`).
2. Содержимое сайта копируется во временный release-каталог `/var/www/3xui-work-sun/releases/<site_id>-<UTC>-<hash8>/`, проходит проверку `SHA256` и размера файла.
3. Создаётся временная символическая ссылка `.active.tmp-*` на новый каталог и выполняется атомарный `os.replace()` на `/var/www/3xui-work-sun/active`.
4. Журнал `/var/lib/3xui-work-sun/web-state.json` сохраняется атомарно с `fsync` (текущий сайт, предыдущий сайт, `domainMap`, история переключений).

## 3. Справочник CLI команд

```bash
3xui-work-sun web list [--enabled-only] [--json]
3xui-work-sun web status [--json]
3xui-work-sun web preview <site_id> [--port 18088] [--check] [--json]
3xui-work-sun web select [<site_id>] [--json]
3xui-work-sun web set <site_id> [--reload-nginx] [--verify-url URL] [--json]
3xui-work-sun web verify [--url URL] [--json]
3xui-work-sun web rollback [--reload-nginx] [--verify-url URL] [--json]
3xui-work-sun web reset [--reload-nginx] [--verify-url URL] [--json]
3xui-work-sun web repair [--reload-nginx] [--verify-url URL] [--json]
3xui-work-sun web map-domain <host> <site_id> --cert CERT --key KEY [--no-nginx] [--json]
3xui-work-sun web unmap-domain <host> [--no-nginx] [--json]
3xui-work-sun web admin [--port 18090]
```
