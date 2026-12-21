# Архитектура системы (`3XUI-WORK-SUN`, `v1.11.1`)

> Главный архитектурный обзор, Mermaid-схема и список неизменяемых инвариантов находятся в корневом [ARCHITECTURE.md](../ARCHITECTURE.md).

## 1. Обзор и модель владения процессами

`3XUI-WORK-SUN` построен по принципу единого контролируемого `systemd`-стека на Debian 13 (`amd64` / `arm64`, статический Pure-Go бинарник `panel/x-ui` на `modernc.org/sqlite` с `CGO_ENABLED=0`) с жёстким разграничением владельцев сетевых портов, конфигурационных файлов и данных:

```text
Internet / WAN (IPv4 + IPv6)
   │
   ├── TCP 80/443 ──► nginx (stream ssl_preread + SAN TLS Let's Encrypt, HTTP->HTTPS 308, ACME webroot)
   │                    ├── ssl_preread (REALITY SNI)  -> 127.0.0.1:8443 / 9443 / 10443 (P0 / P3 / h2Flow + Self-Steal :19444)
   │                    ├── ssl_preread (mux443 SNI)   -> 127.0.0.1:19445 (TrustTunnel TT-MUX443-H2, L4 passthrough)
   │                    ├── https://<MAIN_DOMAIN>/              -> /var/www/3xui-work-sun/active/index.html
   │                    ├── https://<MAIN_DOMAIN>/assets/stream-<12hex>/ -> 127.0.0.1:19441 (P1 VLESS XHTTP TLS)
   │                    ├── https://<MAIN_DOMAIN>/cx-<slug>-<rand>/      -> 127.0.0.1:(19446+slot) (CASCADE-*-VLESS-XHTTP-TLS)
   │                    ├── https://<MAIN_DOMAIN>/<PANEL_PATH>/ -> http://127.0.0.1:<WEB_PORT> (3x-ui Web/API)
   │                    └── https://<SUB_DOMAIN>/{sub-<12hex>,json-<12hex>,clash,mihomo,ovpn,trusttunnel}/ -> 127.0.0.1:2096
   │
   ├── UDP 443 -> 24443 ──► xray (HYSTERIA2, QUIC/TLS ALPN h3, nftables inet xui_work_sun_hy2 / xui_work_sun)
   ├── UDP 51820 ─────────► xray (WIREGUARD, noKernelTun: true, 10.89.8.0/24, MTU 1420)
   ├── UDP 29177 ─────────► x-ui MainPID (embedded amneziawgnet 3.1.20260828, 10.88.32.0/24, MTU 1420 -> hot gRPC SOCKS5)
   ├── UDP 41194 (+ IPv6 21194/21195) ──► openvpn-errorfree (x-ui-openvpn@<ID>.service, ECDSA P-256 PKI, NAT/NAT66)
   ├── TCP/UDP 28443/28445/28446 (+ IPv6 28444) ──► trusttunnel-endpoint (x-ui-trusttunnel@<ID>.service, inet xui_trusttunnel)
   ├── IPv6 TCP 20443/20444 ──► xray (VLESS-REALITY-VISION-IPV6 & VLESS-REALITY-XHTTP-H2-IPV6)
   └── Multi-Exit CASCADE-<SLUG>-* (slot 0..7) ──► Vision 20445+s / TT-B 29443+s (-> socks5 127.0.0.1:62900+id) / Hy2 24444+s / AWG 29178+s -> exit-<slug>-balancer (:443 TLS+REALITY)
```

> **Почему поля TLS-сертификата подписок в UI панели пустые, и почему OpenVPN/TrustTunnel работают отдельно:**
> Публичный TLS (`443/tcp`, SAN-сертификат Let's Encrypt) терминируется на **Nginx**, который проксирует подписки на loopback `127.0.0.1:2096` по HTTP — повторное указание сертификатов в настройках подписок `3x-ui` создало бы двойной TLS/конфликт порта `443`.
> `OpenVPN (Error-Free)` (`x-ui-openvpn@<ID>.service`) и `TrustTunnel` (`x-ui-trusttunnel@<ID>.service`) реализованы как отдельные системные сервисы под управлением Go-пакетов `internal/openvpn/` и `internal/trusttunnel/`. Для каскадного `CASCADE-<SLUG>-TRUSTTUNNEL` используется нативный мост **TT-B** (`[forward_protocol.socks5]` → loopback Xray `127.0.0.1:(62900+id)` с `auth: "password"`, `udp: true` и `sniffing.routeOnly: true`).

## 2. Изоляция слоёв хранения

| Каталог / Путь | Назначение | Права доступа | Владелец |
|---|---|---|---|
| `/opt/3xui-work-sun/` | Статический бинарник `panel/x-ui`, `xray-linux-*`, `geoip.dat`, `geosite.dat`, `awg/` | `0700` / `0755` | `root` |
| `/opt/3xui-work-sun/` | Модули управления, `web/`, `release/`, `scripts/`, `configs/`, `uninstall.sh`, `release-manifest.json{,.sig}` | `0755` / `0644` | `root` |
| `/usr/local/sbin/openvpn-errorfree` | Патченный бинарник OpenVPN (Error-Free UDP) | `0755` | `root` |
| `/usr/local/sbin/trusttunnel-endpoint` | Верифицированный бинарник TrustTunnel Endpoint (`v1.3.1`, Apache-2.0) | `0755` | `root` |
| `/etc/x-ui/openvpn/` | Конфиги, ECDSA CA/сертификаты, CRL и ключи `tls-crypt` | `0755` / `0600` | `root` |
| `/etc/x-ui/trusttunnel/` | Изолированные каталоги `instance-<id>/` (`vpn.toml`, `hosts.toml`, `credentials.toml`, `rules.toml`, TLS) | `0700` / `0600` | `root` |
| `/etc/3xui-work-sun/` | Стейт Multi-Exit каскада `cascade-exit.json` (`cascade-state-v3`, `0600`) и `hy2-udp443.nft` | `0700` / `0600` | `root` |
| `/var/lib/3xui-work-sun/` | SQLite база `x-ui.db` (24 прикладные таблицы + `sqlite_sequence` = 25), `cascade.lock`, журналы `preview-*.json`, `update-journal.json` | `0700` / `0600` | `root` |
| `/var/lib/3xui-work-sun/` | `installed-release.json`, `web-state.json`, `xray-core-state.json`, `dualstack-state.json`, `staging` | `0700` / `0600` | `root` |
| `/root/backups/3xui-work-sun/` | Стандартизированные `<UTC_STAMP>-<VERSION>/` снапшоты (`x-ui.db`, `panel/x-ui`, `config.json`) и бэкапы Xray | `0700` / `0600` | `root` |
| `/var/backups/3xui-work-sun/` и `/var/backups/3xui-work-sun/` | Финальные снапшоты `uninstall.sh` и снапшоты `SafeUpdater` (`upgrade.sh`) | `0700` | `root` |
| `/var/www/3xui-work-sun/` | `releases/<site>-<ts>-<hash>/` и атомарная ссылка `active` | `0755` / `0644` | `root` (читает `www-data`) |
| `/var/lib/3xui-preview-acme/` | Каталог сертификатов Let's Encrypt и двухдоменный webroot ACME (сохраняется при удалении по умолчанию) | `0755` (чтение Nginx) | `root` |

## 3. Архитектура Zero-Downtime H01 (`AMNEZIAWG-3.1`)

При изменении пира в `AMNEZIAWG-3.1` панель `3x-ui` выполняет:
1. Запись обновления в SQLite (`inbounds` / `clients`).
2. Локальное обновление таблицы пиров embedded `amneziawgnet` в памяти процесса `x-ui` без остановки UDP-сокета `:29177`.
3. `SetToNeedReconcile()` + немедленное неблокирующее пробуждение через `reconcileWake` → `ApplyPendingReconcile()`.
4. `reconcileAwgHotConfig()` обновляет loopback SOCKS5-аккаунты через gRPC `HandlerService` запущенного Xray без его рестарта и без разрыва активных TCP/UDP-потоков других пиров и всех остальных протоколов.

## 4. Архитектура системы веб-заглушек

См. детали в [WEB_PLACEHOLDERS_SYSTEM.md](web/WEB_PLACEHOLDERS_SYSTEM.md) и [NGINX_INTEGRATION.md](web/NGINX_INTEGRATION.md). Переключение выполняется созданием нового staging-каталога, копированием статических файлов с `0644` / `0755`, проверкой SHA-256, атомарным `os.replace()` временной символической ссылки поверх `/var/www/3xui-work-sun/active`, записью журнала `web-state.json` (`fsync`) и, при необходимости, `nginx -t && systemctl reload nginx`.
