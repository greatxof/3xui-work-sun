# Веб-сайты-заглушки (`docs/web/README.md`)

Подсистема веб-заглушек `3XUI-WORK-SUN` обеспечивает безопасную публикацию, валидацию, предпросмотр, атомарное переключение и откат статических однофайловых HTML5-сайтов без прерывания работы `Xray` и активных VPN-туннелей.

## Документы раздела
- [WEB_PLACEHOLDERS_SYSTEM.md](WEB_PLACEHOLDERS_SYSTEM.md) — архитектура `web/manager/`, реестр `registry.json`, CLI `3xui-work-sun web` и жизненный цикл релизов в `/var/www/3xui-work-sun/`.
- [NGINX_INTEGRATION.md](NGINX_INTEGRATION.md) — режим 1 (единый decoy-домен + sub-домен `404`) и режим 2 (multi-domain `map-domain`), маршруты ACME и `/favicon.ico → 204`.
- [BROWSER_QA_REPORT.md](BROWSER_QA_REPORT.md) — результаты автоматизированного Playwright Chromium QA всех 5 заглушек на desktop/mobile и live-переключений.
- [PLACEHOLDER_SOURCE_AUDIT.md](PLACEHOLDER_SOURCE_AUDIT.md) — исходный read-only аудит 5 однофайловых приложений (0 внешних запросов, UTF-8/LF, точные размеры и контрольные суммы).
- [FILE_RENAME_MAP.md](FILE_RENAME_MAP.md) — карта переименования импортированных файлов.
- [../../tests/web/README.md](../../tests/web/README.md) — описание тестовой матрицы веб-подсистемы.
