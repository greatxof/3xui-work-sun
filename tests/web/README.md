# Тестирование подсистемы веб-заглушек (`tests/web/README.md`)

## Юнит- и интеграционные Python-тесты (`tests/web/`)

1. **`test_registry_and_validator.py`**:
   - Валидация `web/placeholders/registry.json` и метаданных `site.json`.
   - Проверка точных `SHA256` и размеров файлов (включая побайтовую идентичность `xonix` с `assets/decoy/xonix/index.html`).
   - Проверка UTF-8, LF-переводов строк, запрета внешних URL (`<script src>`, `<link href>`, `fetch`, `XHR`, `WebSocket`) и отсутствия symlink внутри заглушек.
2. **`test_manager_switching.py`**:
   - CLI `list`, `status`, `set`, `verify`, `rollback`, `reset`, `repair`.
   - Создание предсказуемых релизов, атомарная замена symlink `active`, сохранение `web-state.json`.
   - Регрессионный тест **`test_umask_077_creates_traversable_web_ancestors`**: гарантирует режим `0755` на родительских каталогах `/var/www/...` при `umask 077` для корректной работы процесса `www-data` Nginx.
   - Генерация Mode 1 (`two-domain-strict`) и Mode 2 (`map-domain` / `unmap-domain`) конфигураций Nginx с проверкой `location = /favicon.ico { return 204; ... }`.

Запуск offline:

```bash
python3 -m unittest discover -s tests/web -p "test_*.py" -v
```

## Browser QA (`tests/xonix/web_placeholders_qa.cjs`)
- Автоматический прогон всех 5 сайтов в headless Chromium на desktop и mobile (включая фиксацию `320×568` `overflowX=28px` для `ekranlab-offline`), проверка `0` консольных ошибок и `0` внешних сетевых запросов.
