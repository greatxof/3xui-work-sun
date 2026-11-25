# Интеграция веб-заглушек с Nginx (`NGINX_INTEGRATION.md`)

Шаблоны:
- `configs/nginx/two-domain-strict.conf.template` (Mode 1 — основной двухдоменный режим)
- `configs/nginx/multi-domain-placeholder.conf.template` (Mode 2 — сопоставление дополнительных TLS-доменов)

## 1. Mode 1 (строгий двухдоменный режим)

На основном домене (`MAIN_DOMAIN`) виртуальный хост на `127.0.0.1:18443 ssl`:
- Проверяет соответствие SNI и `Host` (`421 Misdirected Request` при расхождении).
- Блокирует автоиндексацию (`autoindex off`) и dotfiles (`location ~ (^|/)\. { return 404; }`).
- Отдаёт статическую заглушку **только** на корневом и ресурсном маршрутах:
  - `location = / { root /var/www/3xui-work-sun/active; try_files /index.html =404; }`
  - `location ^~ /assets/ { root /var/www/3xui-work-sun/active; try_files $uri =404; }`
  - `location = /favicon.ico { return 204; access_log off; log_not_found off; }`
- Проксирует служебные маршруты без вмешательства в них заглушки:
  - `location ^~ /xhttp/` → `grpc://127.0.0.1:19441` (P1)
  - `location ^~ /<PANEL_PATH>/` → `http://127.0.0.1:2053` (`3x-ui` панель)
- Любые прочие неизвестные пути на `MAIN_DOMAIN` возвращают `404`.
- На порту `80` сохраняется `location ^~ /.well-known/acme-challenge/` для продления сертификатов Let's Encrypt и редирект `308` на HTTPS.

На домене подписок (`SUB_DOMAIN`):
- Разрешены только `/sub/`, `/json/`, `/clash/` (прокси к `127.0.0.1:2096` с `Referrer-Policy: no-referrer` и `Cache-Control: no-store`).
- Корневой путь `https://<SUB_DOMAIN>/` и неизвестные пути строго возвращают **`404`**.

## 2. Mode 2 (`map-domain` для дополнительных доменов)

Команда `3xui-work-sun web map-domain <host> <site_id> --cert <cert> --key <key>` проверяет валидность TLS-пары (не symlink, корректные права приватного ключа) и генерирует отдельный HTTPS server block, привязанный к каталогу выбранной заглушки.

## 3. Безопасность перезагрузки при переключении

Вызов `3xui-work-sun web set ... --reload-nginx`:
1. Атомарно переключает symlink `active`.
2. Выполняет `nginx -t` и только при успехе `systemctl reload nginx`.
3. Не перезагружает `3xui-pro-fork.service` и не касается процесса `xray-linux-amd64` (`0` обрывов VPN).
