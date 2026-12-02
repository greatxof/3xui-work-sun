# Эксплуатация и диагностика (`OPERATIONS.md`)

## 1. Read-only диагностика состояния сервера

```bash
# Статус сервисов
systemctl status 3xui-pro-fork.service nginx --no-pager
systemctl is-active 3xui-pro-fork-awg.service 3xui-preview-xray.service

# Сетевые сокеты и владельцы PID
ss -H -ltnp
ss -H -lunp

# Конфигурация Nginx, память, диск и отсутствие OOM
nginx -t
free -m
df -h / /var /opt
dmesg | grep -iE 'Out of memory|Killed process' | wc -l

# Целостность SQLite без блокировок
sqlite3 'file:/var/lib/3xui-pro-fork/x-ui.db?mode=ro' "PRAGMA integrity_check;"
```

Ожидаемая картина:
- `3xui-pro-fork.service` — `active`; `x-ui-openvpn@<ID>.service` (при активном инбаунде OpenVPN Error-Free) — `active`; `nginx` — `active`; `3xui-pro-fork-awg.service` — `inactive`; `3xui-preview-xray.service` — `inactive`.
- На UDP `:29177` слушает только `MainPID` процесса `x-ui`.
- На TCP `:8443`, `:9443`, `:10443` (`h2Flow`), `127.0.0.1:19441` и UDP `:51820`, `:24443` слушает дочерний процесс `xray-linux-amd64` / `xray-linux-arm64`.
- На UDP `:41194` (или назначенном `--openvpn-port`) слушает системный процесс `openvpn-errorfree` (управляется `x-ui-openvpn@<ID>.service`).
- На `127.0.0.1:18443`, публичном TCP `80`/`443` и `127.0.0.1:19444` слушает `nginx` (выполняет TLS-терминацию для панели и подписок; поля сертификата подписки в UI панели остаются пустыми намеренно).

## 2. Проверка паритета установленного релиза (H05)

```bash
python3 /opt/3xui-work-sun/scripts/verify_release_consistency.py \
  --installed \
  --prefix /opt/3xui-pro-fork \
  --manifest /opt/3xui-work-sun/release-manifest.json \
  --sig /opt/3xui-work-sun/release-manifest.json.sig \
  --pubkey /opt/3xui-work-sun/configs/release/release-signing-pub.pem \
  --systemd-unit 3xui-pro-fork.service \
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

# Список стандартизированных бэкапов и откат в один клик:
sudo 3xui-work-sun rollback --list
sudo 3xui-work-sun rollback --dry-run
sudo 3xui-work-sun rollback --yes

# Проверка обновлений и безопасный апдейт Jolymmiles/Xray-core:
3xui-work-sun core check-update --json
sudo 3xui-work-sun core update --json

# Проверка дрейфа h2Flow-инбаунда и preflight конфигурации Xray:
sudo 3xui-work-sun inbound verify-h2flow --repair --json
3xui-work-sun preflight check-config --config /opt/3xui-pro-fork/panel/bin/config.json --json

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
# В процессе x-ui работает фоновый 6-часовой планировщик (логи в journalctl -u 3xui-pro-fork.service),
# отдающий Profile-Update-Interval: 12 (Happ/Incy) и interval: 43200 (Mihomo) с текущим subPath.
sudo 3xui-work-sun routing roscomvpn sync --json
3xui-work-sun routing roscomvpn status --json

# Экспорт Full WireGuard-профиля для MikroTik RouterOS 7 (.rsc):
3xui-work-sun router export --inbound 4 --target mikrotik

# Агрегатор подписок нескольких VPS:
3xui-work-sun sub-agg list --json
3xui-work-sun sub-agg render --format mihomo
```

> Примечание по подпискам: профили `sub`/`json`/`clash`/`mihomo` и локальное зеркало `<subPath>roscomvpn/` обслуживаются панелью на `127.0.0.1:2096` за TLS-терминацией Nginx (`443`), а готовые Full `.ovpn`-профили OpenVPN отдаются по эндпоинту `panel/api/inbounds/<ID>/ovpn/<email>` с безопасным ASCII `Content-Disposition`.
