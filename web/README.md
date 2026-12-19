# Мультисайтовый каталог заглушек (`web/`)

Каталог `web/` объединяет библиотеку автономных статических сайтов-заглушек (`web/placeholders/`) и stdlib-менеджер атомарного переключения (`web/manager/`), управляемый через CLI `bin/3xui-work-sun web ...` и обёртки `scripts/web-*.sh`.

## Структура

- `web/placeholders/registry.json` — канонический реестр доступных сайтов (`schemaVersion: 1`, `defaultSite: "xonix"`).
- `web/placeholders/<id>/` — каталог конкретного сайта (`index.html`, `site.json`, `README.md`):
  - `xonix` — **XONIX — Neon Frontier** (по умолчанию, byte-identical копия `assets/decoy/xonix/index.html`).
  - `screenlab-v2` — **ScreenLab Offline v2** (диагностика дисплеев, 4K/2K/FHD/HD, 60–360 Гц).
  - `ekranlab-offline` — **ЭкранЛаб Offline** (26 инструментов проверки монитора и экспорт отчёта).
  - `lode-runner` — **Lode Runner • Золотые шахты** (HTML5 Canvas, 8 уровней, touch-панель).
  - `lode-runner-mac1984` — **Lode Runner — Macintosh 1984** (1-bit ретро-окно Macintosh, 8 уровней).
- `web/manager/` — Python stdlib-модули (`registry.py`, `validator.py`, `builder.py`, `selector.py`, `deployer.py`, `rollback.py`, `nginx_integrator.py`, `admin_web.py`, `cli.py`).

## Архитектура развёртывания и атомарного переключения

1. Перед публикацией менеджер валидирует `registry.json`, `site.json`, целостность SHA256, отсутствие path traversal, отсутствие внешних сетевых ссылок и достаточность свободного места на диске.
2. Сайт копируется во временный неизменяемый каталог релиза `<web_root>/releases/<site_id>-<timestamp>-<rand>/` (каталоги `0755`, файлы `0644`), после чего `<web_root>/active` атомарно переключается через временный symlink + `os.replace` + `fsync` каталога.
3. Состояние хранится в `web-state.json` (режим `0600`) с записью `activeSite`, `previousSite`, `activeRelease`, `previousRelease`, `mode` (`single` / `multi-domain`), `domainMap` и истории переключений.
4. Переключение заглушки **никогда не перезапускает Xray**. При изменении конфигурации Nginx в режиме multi-domain выполняется проверка `nginx -t` и `systemctl reload nginx` с автоматическим откатом при любой ошибке.

## Основные команды CLI

```bash
bin/3xui-work-sun web list
bin/3xui-work-sun web status
bin/3xui-work-sun web preview screenlab-v2 --port 18088 --check
bin/3xui-work-sun web set screenlab-v2
bin/3xui-work-sun web verify
bin/3xui-work-sun web rollback
bin/3xui-work-sun web reset
bin/3xui-work-sun web repair
bin/3xui-work-sun web admin --port 18090
```
