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
- `3xui-pro-fork.service` — `active`; `nginx` — `active`; `3xui-pro-fork-awg.service` — `inactive`; `3xui-preview-xray.service` — `inactive`.
- На UDP `:29177` слушает только `MainPID` процесса `x-ui`.
- На TCP `:8443`, `:9443`, `127.0.0.1:19441` и UDP `:51820`, `:24443` слушает дочерний процесс `xray-linux-amd64`.
- На `127.0.0.1:18443`, публичном TCP `80`/`443` и `127.0.0.1:19444` слушает `nginx`.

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
- На стороне сервера `MTU = 1420` менять не следует. Если у клиента за туннелем WireGuard или AmneziaWG 3.1 обрывается PQ TLSv1.3 рукопожатие (`X25519MLKEM768`, ClientHello ~1568 B) на узких WAN/WSL/ISP-маршрутах, используйте клиентский профиль `MTU = 1280` (или расчётный MTU под конкретный Path MTU, см. `scripts/mtu_pqtls_matrix.py`).
