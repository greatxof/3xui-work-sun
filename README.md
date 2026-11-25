# 3XUI-WORK-SUN

Самостоятельный, защищённый (production-hardened) серверный стек на базе Debian 13 (amd64, `systemd`), объединяющий модифицированную панель `3x-ui` (`3.11.0-work-sun`), ядро `Xray` (`26.11.9`), строгий двухдоменный `Nginx` + ACME TLS, систему управляемых автономных веб-сайтов-заглушек и **шесть независимых нативных inbound-протоколов**.

Репозиторий: `https://github.com/greatxof/3xui-work-sun` (независимый проект, не GitHub fork).

## Ключевые особенности

- **Шесть независимых нативных Inbounds**:
  - `VLESS-REALITY-XHTTP-H2` (P0, TCP `8443`, Xray)
  - `VLESS-TLS-XHTTP-H2` (P1, публичный TCP `443` за Nginx TLS → `127.0.0.1:19441`, Xray)
  - `VLESS-REALITY-VISION` (P3, TCP `9443`, raw/`tcp` + `xtls-rprx-vision`, Xray)
  - `WIREGUARD` (UDP `51820`, `10.89.8.0/24`, `noKernelTun: true`, MTU `1420`, чистый WireGuard без AWG-полей, Xray)
  - `AMNEZIAWG-3.1` (UDP `29177`, `10.88.32.0/24`, встроенный `amneziawgnet` + `amneziawg-go 3.1.20260828` + `awg 3.1.20260812` + `HeaderProtectionKey`, `kernelMode: false`, MTU `1420`)
  - `HYSTERIA2` (UDP `24443`, Hysteria v2 QUIC/TLS ALPN `h3`, строгая проверка сертификата CA, Xray)
- **Строгая изоляция WireGuard и AmneziaWG 3.1**: отдельные runtime-владельцы, UDP-порты, ключи, подсети, клиенты и наборы тестов.
- **Пять направлений Production Hardening (`H01–H05`)**:
  - **H01**: Zero-downtime CRUD пиров `AMNEZIAWG-3.1` (hot gRPC reconcile, `0` перезапусков Xray, `0` обрывов действующих подключений, сходимость `< 1 с`).
  - **H02**: Crash-safe атомарные JSON-журналы (`O_CREAT|O_EXCL|O_NOFOLLOW`, `fsync` + directory `fsync` + sidecar SHA256), fail-closed `RECOVERY_REQUIRED`, проверка `SQLite PRAGMA integrity_check`, `veth` TOCTOU/ABA guard (`CAP_NET_ADMIN`) и подтверждённое восстановление после жёсткого отключения питания.
  - **H03**: Независимая матрица PMTUD, инкапсуляции и PQ TLSv1.3 (`X25519MLKEM768`) по клиентским MTU `1420/1400/1380/1368/1320/1280` для WireGuard и AmneziaWG 3.1 при неизменном серверном инварианте MTU `1420`.
  - **H04**: 9-этапный безопасный обновлятор (`CHECK → VERIFY → BACKUP → DRY_RUN → STAGING → TEST → DEPLOY → VERIFY_POST → COMPLETE`) с проверкой Ed25519-подписи манифеста, SHA256-хэшей, ELF64 amd64 и автоматическим откатом.
  - **H05**: Подписанный Ed25519 `release-manifest.json` + `.sig` и верификатор паритета `scripts/verify_release_consistency.py` (`--local`, `--artifact-dir`, `--installed`).

## Закреплённый стек компонентов (`v1.0.0` / `3.11.0-work-sun`)

| Компонент | Версия | SHA256 |
|---|---|---|
| `panel/x-ui` | `3.11.0-work-sun` | `528593fe3d117df91dd82fbd1ff5eb85676cad488e9f38f0b57b12f158b7ec6d` |
| `panel/bin/xray-linux-amd64` | `26.11.9` | `e87bce586acdb9136aa5b1f1d9c8db9f1ea1d145b6d86368c7f6f662f9f6a66d` |
| `panel/bin/geoip.dat` | pinned | `a6271d3c96361d96156e6d3f7cf1550ef21b00d2f951deb772f464db91e89ac5` |
| `panel/bin/geosite.dat` | pinned | `e16ee9af893247f9c8b15c5259e5c0a6ae491b85ee351c22f1954e696ebb8997` |
| `awg/amneziawg-go` | `3.1.20260828` | `fdfee29667271d584be54459a100c53e91772ca55585d3f214d173d98ef13b59` |
| `awg/awg` | `3.1.20260812` | `a604430b4b85e1cfb2e5a9fbd3ca0219e5cd1a0a0173243c0a4201332b522d28` |
| `release/distribution/awg-linux-amd64.tar.gz` | pinned | `1273dc4a82b2eff7624db91b77a18f0f603365606e938d052a3a0dc17323d50b` |
| `nginx` (Debian 13 Security) | `1.26.3-3+deb13u11` | См. `release/preview_nginx_packages.py` |

## Быстрый старт (Debian 13 amd64)

```bash
# Свежая установка 6 нативных Inbounds + веб-заглушки (по умолчанию: xonix)
sudo ./install.sh \
  --domain example.com \
  --sub-domain sub.example.com \
  --acme-email admin@example.com \
  --web-placeholder xonix

# Проверка согласованности установленного релиза с подписанным манифестом
sudo python3 /opt/3xui-work-sun/scripts/verify_release_consistency.py \
  --installed --require-signature

# Безопасное обновление с предварительным dry-run
sudo ./upgrade.sh --bundle-dir /path/to/verified-bundle --dry-run
sudo ./upgrade.sh --bundle-dir /path/to/verified-bundle
```

Подробности: [Установка](docs/INSTALLATION.md), [Установка из GitHub](docs/INSTALLATION.md#установка-из-github), [Обновление и откат](docs/UPGRADE_AND_ROLLBACK.md), [Аварийное восстановление](docs/RECOVERY.md).

## Веб-сайты-заглушки

Система управления статическими веб-заглушками (`web/manager/`, CLI `3xui-work-sun web`) поддерживает пять полностью автономных однофайловых HTML5-сайтов без внешних сетевых зависимостей, с атомарным переключением через symlink `/var/www/3xui-work-sun/active` и без перезапуска `Xray` или разрыва VPN-сессий.

| ID | Название | Тип | Размер | SHA256 (`index.html`) | Статус Browser QA |
|---|---|---|---|---|---|
| `xonix` | XONIX — Neon Frontier *(по умолчанию)* | HTML5 Canvas игра | 25 222 B | `cd8cbef1d1d80ad2eacb441467cef9d93aec216b378775b39409b84bffffa325` | Desktop + Mobile PASS (8 сценариев) |
| `screenlab-v2` | ScreenLab Offline v2 | Диагностика дисплеев | 97 503 B | `49da6cbd2b679f461c95bea1a12292081ef0260bec66cad8802cb9ad1be58444` | Desktop + Mobile PASS (15 сценариев) |
| `ekranlab-offline` | ЭкранЛаб | Проверка монитора | 98 268 B | `5385371cd34f2ab1b6238c65d3455babe650feedf37faaa8647d46d7b7a0c2ef` | Desktop PASS (8 сценариев); узкий mobile `320×568`: `overflowX=28px` (исходный HTML не изменялся) |
| `lode-runner` | Lode Runner • Золотые шахты | HTML5 Canvas игра | 28 367 B | `909be78cd83041ce2450a53532c030a0ffffda8a4578dc07e533842ed7fa4b65` | Desktop + Mobile PASS (9 сценариев) |
| `lode-runner-mac1984` | Lode Runner — Macintosh 1984 | Ретро 1-bit Canvas игра | 26 413 B | `db4a79002b01c4b3caa1a11b4881bbca18dc303b80ea4c74916e95cc7f2a944d` | Desktop + Mobile PASS (10 сценариев) |

### Основные команды управления заглушками

```bash
3xui-work-sun web list
3xui-work-sun web status --json
3xui-work-sun web set screenlab-v2 --reload-nginx
3xui-work-sun web verify
3xui-work-sun web rollback --reload-nginx
3xui-work-sun web reset --reload-nginx
```

Nginx обслуживает только `location = /`, `location ^~ /assets/` и `location = /favicon.ico` (`204 No Content`), не затрагивая ACME-валидацию, `/xhttp/`, `/sub/`, `/json/`, `/clash/` и закрытый путь панели. На домене подписок `/` строго возвращает `404`. Подробности: [docs/web/README.md](docs/web/README.md), [docs/web/NGINX_INTEGRATION.md](docs/web/NGINX_INTEGRATION.md), [docs/web/BROWSER_QA_REPORT.md](docs/web/BROWSER_QA_REPORT.md).

## Навигация по документации

- **Итоговый отчёт миграции и квалификации**: [docs/FINAL_PROJECT_MIGRATION_REPORT.md](docs/FINAL_PROJECT_MIGRATION_REPORT.md)
- **Архитектура и ADR**: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md), [docs/DECISIONS.md](docs/DECISIONS.md)
- **Эксплуатация и тестирование**: [docs/OPERATIONS.md](docs/OPERATIONS.md), [docs/TESTING.md](docs/TESTING.md)
- **Протоколы**: [docs/protocols/README.md](docs/protocols/README.md) (`vless`, `wireguard`, `amneziawg31`, `hysteria2`)
- **Production Hardening (`H01–H05`)**: [H01](docs/hardening01/H01_AWG_ZERO_DOWNTIME.md), [H02](docs/hardening01/H02_CRASH_RECOVERY.md), [H03](docs/hardening01/H03_MTU_PQTLS_MATRIX.md), [H04](docs/hardening01/H04_SAFE_UPDATER.md), [H05](docs/hardening01/H05_RELEASE_CONSISTENCY.md)
- **Веб-заглушки**: [docs/web/WEB_PLACEHOLDERS_SYSTEM.md](docs/web/WEB_PLACEHOLDERS_SYSTEM.md), [docs/web/BROWSER_QA_REPORT.md](docs/web/BROWSER_QA_REPORT.md)
- **Безопасность и правила вклада**: [SECURITY.md](SECURITY.md), [CONTRIBUTING.md](CONTRIBUTING.md), [CHANGELOG.md](CHANGELOG.md), [README.en.md](README.en.md)
