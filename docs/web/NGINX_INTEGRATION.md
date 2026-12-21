# Интеграция веб-заглушек с Nginx (`NGINX_INTEGRATION.md`)

Шаблоны:
- `configs/nginx/two-domain-strict.conf.template` (Mode 1 — основной двухдоменный режим + `stream ssl_preread`)
- `configs/nginx/multi-domain-placeholder.conf.template` (Mode 2 — сопоставление дополнительных TLS-доменов)

## 1. Mode 1 (строгий двухдоменный режим)

Внешний TCP `:443` обслуживается модулем `nginx-stream` (`ssl_preread`):
- Маршрутизирует TLS-сессии по SNI между локальным веб-стеком (`127.0.0.1:18443`), скрытыми REALITY-инбаундами (`127.0.0.1:8443/9443/10443`) и `TT-MUX443-H2` (`127.0.0.1:19445`).
- Для REALITY Self-Steal decoy работает локальный HTTPS-слушатель `127.0.0.1:19444` (`proxy_protocol`, `xver: 1`, `200 OK`, заголовок `Alt-Svc: h3=":443"; ma=86400`).

На основном домене (`MAIN_DOMAIN`) виртуальный хост на `127.0.0.1:18443 ssl`:
- Проверяет соответствие SNI и `Host` (`421 Misdirected Request` при расхождении).
- Блокирует автоиндексацию (`autoindex off`) и dotfiles (`location ~ (^|/)\. { return 404; }`).
- Отдаёт статическую заглушку **только** на корневом и ресурсном маршрутах:
  - `location = / { root /var/www/3xui-work-sun/active; try_files /index.html =404; }`
  - `location ^~ /assets/ { root /var/www/3xui-work-sun/active; try_files $uri =404; }`
  - `location = /favicon.ico { return 204; access_log off; log_not_found off; }`
- Проксирует служебные маршруты без вмешательства в них заглушки:
  - `location ^~ /assets/stream-<12hex>/` → `grpc://127.0.0.1:19441` (P1 `VLESS-TLS-XHTTP-H2`, рандомизированный путь)
  - `cascade_xhttp_routes` (`location ^~ /cx-<slug>-<rand>/`) → `grpc://127.0.0.1:(19446+slot)` (Multi-Exit каскад `v1.11.0+`, до 8 слотов)
  - `location ^~ /<PANEL_PATH>/` → `http://127.0.0.1:<webPort>` (`3x-ui` панель на локальном порту)
- Любые прочие неизвестные пути на `MAIN_DOMAIN` возвращают `404`.
- На порту `80` сохраняется `location ^~ /.well-known/acme-challenge/` для продления сертификатов Let's Encrypt и редирект `308` на HTTPS.

На домене подписок (`SUB_DOMAIN`):
- Разрешены только рандомизированные и профильные пути подписок: `/sub-<12hex>/`, `/json-<12hex>/`, `/clash/`, `/mihomo/`, `/ovpn/`, `/trusttunnel/`, `<subPath>roscomvpn/` (прокси к `127.0.0.1:<subPort>` с `Referrer-Policy: no-referrer` и `Cache-Control: no-store`).
- Корневой путь `https://<SUB_DOMAIN>/` и неизвестные пути строго возвращают **`404`**.

## 2. Mode 2 (`map-domain` для дополнительных доменов)

Команда `3xui-work-sun web map-domain <host> <site_id> --cert <cert> --key <key>` проверяет валидность TLS-пары (не symlink, корректные права приватного ключа) и генерирует отдельный HTTPS server block, привязанный к каталогу выбранной заглушки.

## 3. Безопасность перезагрузки при переключении

Вызов `3xui-work-sun web set ... --reload-nginx`:
1. Атомарно переключает symlink `active`.
2. Выполняет `nginx -t` и только при успехе `systemctl reload nginx`.
3. Не перезагружает `3xui-work-sun.service` и не касается процесса Xray (`0` обрывов VPN).
