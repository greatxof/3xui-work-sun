# Архитектура системы (`3XUI-WORK-SUN`)

## 1. Обзор и модель владения процессами

`3XUI-WORK-SUN` построен по принципу единого контролируемого `systemd`-стека на Debian 13 (`amd64` / `arm64`, статический pure-Go бинарник `panel/x-ui` на `modernc.org/sqlite` с `CGO_ENABLED=0`) с жёстким разграничением владельцев сетевых портов, конфигурационных файлов и данных:

```text
Internet / WAN
   │
   ├── TCP 80/443 ──► nginx (public TLS SAN, HTTP->HTTPS 308, ACME webroot)
   │                    ├── https://<MAIN_DOMAIN>/              -> /var/www/3xui-work-sun/active/index.html
   │                    ├── https://<MAIN_DOMAIN>/assets/       -> /var/www/3xui-work-sun/active/assets/
   │                    ├── https://<MAIN_DOMAIN>/favicon.ico   -> 204 No Content
   │                    ├── https://<MAIN_DOMAIN>/xhttp/        -> gRPC 127.0.0.1:19441 (P1 Xray)
   │                    ├── https://<MAIN_DOMAIN>/<PANEL_PATH>/ -> http://127.0.0.1:2053 (3x-ui Web/API + .ovpn)
   │                    └── https://<SUB_DOMAIN>/{sub,json,clash,mihomo}/ -> http://127.0.0.1:2096 (3x-ui Sub)
   │
   ├── TCP 8443 ────► xray (P0 VLESS REALITY XHTTP H2)
   ├── TCP 9443 ────► xray (P3 VLESS REALITY Vision)
   ├── TCP 10443 ───► xray (VLESS XHTTP h2Flow Self-Steal)
   ├── UDP 51820 ───► xray (WIREGUARD, noKernelTun: true, 10.89.8.0/24, MTU 1420)
   ├── UDP 24443 ───► xray (HYSTERIA2, QUIC/TLS ALPN h3)
   ├── UDP 29177 ───► x-ui MainPID (embedded amneziawgnet 3.1.20260828, 10.88.32.0/24, MTU 1420)
   │                    └── hot gRPC SOCKS5 loopback relay -> xray
   └── UDP 41194 ───► openvpn-errorfree (x-ui-openvpn@<ID>.service, ECDSA P-256 PKI, NAT/UFW/nftables)
```

> **Почему поля TLS-сертификата подписок в UI панели пустые, и почему OpenVPN работает отдельно:**
> Публичный TLS (`443/tcp`, SAN-сертификат Let's Encrypt) терминируется на **Nginx**, который проксирует подписки на loopback `127.0.0.1:2096` по HTTP — повторное указание сертификатов в настройках подписок `3x-ui` создало бы двойной TLS/конфликт порта `443`.
> `OpenVPN (Error-Free)` реализован как отдельный системный TUN-сервис (`x-ui-openvpn@<ID>.service`, `/usr/local/sbin/openvpn-errorfree`) с управлением жизненным циклом и CRL из Go-пакета `internal/openvpn/`, поэтому маршрутизация Xray не перехватывает его трафик напрямую.

## 2. Изоляция слоёв хранения

| Каталог / Путь | Назначение | Права доступа | Владелец |
|---|---|---|---|
| `/opt/3xui-pro-fork/` | Статический бинарник `panel/x-ui`, `xray-linux-*`, `geoip.dat`, `geosite.dat`, `awg/` | `0700` / `0755` | `root` |
| `/opt/3xui-work-sun/` | Модули управления, `web/`, `release/`, `scripts/`, `configs/`, `release-manifest.json{,.sig}` | `0755` / `0644` | `root` |
| `/usr/local/sbin/openvpn-errorfree` | Патченный бинарник OpenVPN (Error-Free UDP) | `0755` | `root` |
| `/etc/x-ui/openvpn/` | Конфиги, ECDSA CA/сертификаты, CRL и ключи `tls-crypt` | `0755` / `0600` | `root` |
| `/var/lib/3xui-pro-fork/` | SQLite база `x-ui.db`, журналы `preview-*.json`, `update-journal.json` | `0700` / `0600` | `root` |
| `/var/lib/3xui-work-sun/` | `installed-release.json`, `web-state.json`, `xray-core-state.json`, staging | `0700` / `0600` | `root` |
| `/root/backups/3xui-work-sun/` | Стандартизированные `<UTC_STAMP>-<VERSION>/` снапшоты (`x-ui.db`, `panel/x-ui`, `config.json`) и бэкапы Xray | `0700` / `0600` | `root` |
| `/var/backups/3xui-work-sun/` | Legacy-каталог снапшотов `SafeUpdater` (`upgrade.sh`) | `0700` | `root` |
| `/var/www/3xui-work-sun/` | `releases/<site>-<ts>-<hash>/` и атомарная ссылка `active` | `0755` / `0644` | `root` (читает `www-data`) |
| `/var/lib/3xui-preview-acme/` | Каталог сертификатов Let's Encrypt и двухдоменный webroot ACME | `0755` (чтение Nginx) | `root` |

## 3. Архитектура Zero-Downtime H01 (`AMNEZIAWG-3.1`)

При изменении пира в `AMNEZIAWG-3.1` панель `3x-ui` выполняет:
1. Запись обновления в SQLite (`inbounds` / `clients`).
2. Локальное обновление таблицы пиров embedded `amneziawgnet` в памяти процесса `x-ui` без остановки UDP-сокета `:29177`.
3. `SetToNeedReconcile()` + немедленное неблокирующее пробуждение через `reconcileWake` → `ApplyPendingReconcile()`.
4. `reconcileAwgHotConfig()` обновляет loopback SOCKS5-аккаунты через gRPC `HandlerService` запущенного `xray-linux-amd64` без его рестарта и без разрыва активных TCP/UDP-потоков других пиров и других 5 протоколов.

## 4. Архитектура системы веб-заглушек

См. детали в [WEB_PLACEHOLDERS_SYSTEM.md](web/WEB_PLACEHOLDERS_SYSTEM.md) и [NGINX_INTEGRATION.md](web/NGINX_INTEGRATION.md). Переключение выполняется созданием нового staging-каталога, копированием статических файлов с `0644` / `0755`, проверкой SHA256, атомарным `os.replace()` временной символической ссылки поверх `/var/www/3xui-work-sun/active`, записью журнала `web-state.json` (fsync) и, при необходимости, `nginx -t && systemctl reload nginx`.
