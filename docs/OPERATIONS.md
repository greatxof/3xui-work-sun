# Эксплуатация и диагностика (`OPERATIONS.md`)

## 1. Read-only диагностика состояния сервера

```bash
# Статус сервисов
systemctl status 3xui-work-sun.service nginx 'x-ui-openvpn@*' 'x-ui-trusttunnel@*' --no-pager
systemctl is-active 3xui-work-sun-awg.service 3xui-preview-xray.service

# Сетевые сокеты и владельцы PID
ss -H -ltnp
ss -H -lunp

# Конфигурация Nginx, память, диск и отсутствие OOM
nginx -t
free -m
df -h / /var /opt
dmesg | grep -iE 'Out of memory|Killed process' | wc -l

# Целостность SQLite без блокировок
sqlite3 'file:/var/lib/3xui-work-sun/x-ui.db?mode=ro' "PRAGMA integrity_check;"
```

Ожидаемая картина:
- `3xui-work-sun.service` — `active`; `x-ui-openvpn@<ID>.service` и `x-ui-trusttunnel@<ID>.service` (для активных инбаундов OpenVPN Error-Free и TrustTunnel) — `active`; `nginx` — `active`; `3xui-work-sun-awg.service` — `inactive`; `3xui-preview-xray.service` — `inactive`.
- На UDP `:29177` слушает только `MainPID` процесса `x-ui`.
- В режиме по умолчанию (`--hide-legacy-ports`) внешние TCP-порты REALITY (`8443`, `9443`, `10443`) привязаны к `127.0.0.1`; внешний трафик `:443` идёт через Nginx `stream` (`ssl_preread`) → `VLESS-REALITY-VISION` → живой Self-Steal Nginx (`127.0.0.1:19444`, `proxy_protocol`, `200 OK`, `Alt-Svc: h3=":443"; ma=86400`), а также мультиплексирует `TT-MUX443-H2` (`127.0.0.1:19445`) и HTTP/2 маршруты каскада `cascade_xhttp_routes` (`/cx-<slug>-<rand>/ -> 127.0.0.1:(19446+slot)`). На UDP `:443` действует атомарный `nftables` редирект `table inet xui_work_sun_hy2` / `table inet xui_work_sun` → `24443` (Hysteria2).
- Управление `finalmask` и харденингом эндпоинтов: `3xui-work-sun security harden-endpoints [--dry-run]`, `3xui-work-sun security finalmask list|status|apply <preset> [--udphop-range <start-end>]|clear`.
- На UDP `:41194` (или назначенном `--openvpn-port`) слушает системный процесс `openvpn-errorfree` (управляется `x-ui-openvpn@<ID>.service`, IPv4 туннель `10.8.0.0/24`).
- На `127.0.0.1:18443`, публичном TCP `80`/`443` и `127.0.0.1:19444` слушает `nginx` (выполняет TLS-терминацию для рандомизированного `webPort` панели и подписок `subPath`/`subJsonPath`; поля сертификата подписки в UI панели остаются пустыми намеренно).

## 2. Проверка паритета установленного релиза (H05)

```bash
python3 /opt/3xui-work-sun/scripts/verify_release_consistency.py \
  --installed \
  --prefix /opt/3xui-work-sun \
  --manifest /opt/3xui-work-sun/release-manifest.json \
  --sig /opt/3xui-work-sun/release-manifest.json.sig \
  --pubkey /opt/3xui-work-sun/configs/release/release-signing-pub.pem \
  --systemd-unit 3xui-work-sun.service \
  --require-signature
```

## 3. Управление веб-сайтами-заглушками

```bash
3xui-work-sun web list
3xui-work-sun web status --json
3xui-work-sun web set <site_id> --reload-nginx
3xui-work-sun web verify --url https://<DOMAIN>/
3xui-work-sun web rollback --reload-nginx
3xui-work-sun web reset --reload-nginx
```

Переключение заглушки перезагружает только `nginx` и не влияет на `x-ui` или `xray-linux-amd64`.

## 4. Управление клиентами и профилями MTU

- Для `AMNEZIAWG-3.1` операции добавления/обновления/ротации ключа/отключения/удаления пира применяются мгновенно через hot gRPC reconcile без перезапуска Xray.
- В клиентских конфигах `WireGuard` и `AmneziaWG 3.1` используется `PersistentKeepalive = 25` (`keepAlive = 25` для клиента, серверный `keepAlive = 0`).
- На стороне сервера `MTU = 1420` менять не следует. Если у клиента за туннелем WireGuard или AmneziaWG 3.1 обрывается PQ TLSv1.3 рукопожатие (`X25519MLKEM768`, ClientHello ~1568 B) на узких WAN/WSL/ISP-маршрутах, используйте клиентский профиль `MTU = 1280` (или расчётный MTU под конкретный Path MTU, см. `scripts/mtu_pqtls_matrix.py`).

## 5. Управление `OpenVPN (Error-Free)`, `rollback` и `Jolymmiles/Xray-core`

```bash
# Статус и лог host-сервиса OpenVPN (Error-Free) для инбаунда <ID> (обычно ID 8):
systemctl status x-ui-openvpn@8.service --no-pager

# Ручное досоздание (идемпотентно) и экспорт стартового .ovpn профиля:
sudo 3xui-work-sun inbound create-openvpn --port 41194 --out-ovpn /root/starter-openvpn.ovpn --json

# Идемпотентное развёртывание 4-профильной ТСПУ-матрицы TrustTunnel (v1.7.0) и проверка nftables:
sudo 3xui-work-sun inbound create-trusttunnel-suite --json
systemctl status 'x-ui-trusttunnel@*' --no-pager
nft list table inet xui_trusttunnel

# Список стандартизированных бэкапов и откат в один клик:
sudo 3xui-work-sun rollback --list
sudo 3xui-work-sun rollback --dry-run
sudo 3xui-work-sun rollback --yes

# Проверка обновлений и безопасный апдейт Jolymmiles/Xray-core:
3xui-work-sun core check-update --json
sudo 3xui-work-sun core update --json

# Проверка дрейфа h2Flow-инбаунда и preflight конфигурации Xray:
sudo 3xui-work-sun inbound verify-h2flow --repair --json
3xui-work-sun preflight check-config --config /opt/3xui-work-sun/panel/bin/config.json --json

# Пресеты маршрутизации warp-masque (строго opt-in; не включаются при установке/обновлении):
# - базовые (включаются кнопкой/командой all): ai (без Google), streaming, antibot
# - опциональные (включаются отдельно): google, youtube-antibot
3xui-work-sun routing warp-preset list --json
3xui-work-sun routing warp-preset status --json
sudo 3xui-work-sun routing warp-preset apply all --json
sudo 3xui-work-sun routing warp-preset apply google --json
sudo 3xui-work-sun routing warp-preset clear --json

# Харденинг дефолтных эндпоинтов панели и подписок (webPort, subPath, subJsonPath) с автооткатом:
sudo 3xui-work-sun security harden-endpoints --dry-run --json
sudo 3xui-work-sun security harden-endpoints --json

# Локальное зеркало правил hydraponique/roscomvpn-routing (Happ / Incy / Mihomo):
# В процессе x-ui работает фоновый 6-часовой планировщик (логи в journalctl -u 3xui-work-sun.service),
# отдающий Profile-Update-Interval: 12 (Happ/Incy) и interval: 43200 (Mihomo) с текущим subPath.
sudo 3xui-work-sun routing roscomvpn sync --json
3xui-work-sun routing roscomvpn status --json

# Экспорт Full WireGuard-профиля для MikroTik RouterOS 7 (.rsc):
3xui-work-sun router export --inbound 4 --target mikrotik

# Агрегатор подписок нескольких VPS:
3xui-work-sun sub-agg list --json
3xui-work-sun sub-agg render --format mihomo
```

## 6. Управление Multi-Exit каскадом (`Entry → до 8 Exits`) и безопасное удаление

```bash
# На Exit VPS — экспорт 0600 бандла (на активном Entry добавить --allow-on-entry):
sudo 3xui-work-sun cascade export-bundle --out /root/exit-cascade-bundle.json --json

# На Entry VPS — предпросмотр (--dry-run) и подключение выхода (слоты 0..7):
sudo 3xui-work-sun cascade set-exit --bundle /root/exit-cascade-bundle.json --exit-id eu1 --label "EU-1" \
  --ip-family ipv4 --routing-preset ru-direct --dry-run --json
sudo 3xui-work-sun cascade set-exit --bundle /root/exit-cascade-bundle.json --exit-id eu1 --label "EU-1" \
  --ip-family ipv4 --routing-preset ru-direct --json

# Редактирование параметров выхода без перевыгрузки бандла:
sudo 3xui-work-sun cascade update-exit --exit-id eu1 --with-hysteria2 --with-amneziawg --json

# Мониторинг, переключение режима, ресинхронизация Nginx и удаление:
3xui-work-sun cascade status --json
sudo 3xui-work-sun cascade mode direct --exit-id eu1 --json
sudo 3xui-work-sun cascade resync --json
sudo 3xui-work-sun cascade disable --exit-id eu1 --json
sudo 3xui-work-sun cascade delete --exit-id eu1 --json

# Полное безопасное удаление стека (ACME /var/lib/3xui-preview-acme сохраняется по умолчанию):
sudo 3xui-work-sun uninstall --full --dry-run --json
sudo 3xui-work-sun uninstall --full --yes
sudo /opt/3xui-work-sun/uninstall.sh --confirm-uninstall --purge-data --confirm-purge-data --dry-run
```

> Примечание по подпискам: профили `sub`/`json`/`clash`/`mihomo`, локальное зеркало `<subPath>roscomvpn/`, профили OpenVPN (`<subPath>ovpn/<token>.ovpn`, `panel/api/inbounds/<ID>/ovpn/<email>`) и TrustTunnel (`<subPath>trusttunnel/<token>.toml`, `panel/api/inbounds/<ID>/trusttunnel/<email>`) обслуживаются панелью за TLS-терминацией Nginx (`443`).
> Если в `cascade status` отображается предупреждение `LEGACY_V110_XHTTP_REALITY_443_COLLISION`, обновите Exit-узел до `v1.11.0+`, перевыгрузите бандл (`cascade export-bundle`) и обновите выход через `cascade set-exit`.
