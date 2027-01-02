# 🔁 Обратный туннель (`Reverse Tunnel`, `ADR-030` / `v1.16.0`)

> 🇬🇧 **English version:** [REVERSE_TUNNEL.en.md](REVERSE_TUNNEL.en.md)

Начиная с **`v1.16.0`** (`ADR-030`), `3xui-work-sun` включает нативную подсистему **обратного туннеля (`Reverse Tunnel`)** на базе **`VLESS Simple Reverse Proxy`** (`xray-core v26.11.9`) без сторонних бинарников (`0` новых ассетов в `H05`) и без изменения схемы SQLite (`24` прикладные таблицы, `SCHEMA_CONTRACT_VERSION = 1`).

Удалённый узел (**Bridge**) за NAT / CGNAT, домашним провайдером или корпоративным фаерволом **сам инициирует исходящее соединение на TCP `:443`** публичного сервера `3xui-work-sun` (**Portal**), после чего Portal использует установленный мультиплексированный канал в обратном направлении.

*(Во всех примерах ниже используются исключительно зарезервированные RFC-заглушки: `example.com`, `sub.example.com`, `198.51.100.10`, `2001:db8::10`).*

---

## 0. Обновление существующего сервера Portal до `v1.16.0` и проверка нулевого режима

После штатного `--upgrade` с `v1.15.1` стек остаётся в **нулевом режиме** (`0` активных туннелей: порт `127.0.0.1:19447` не поднимается, а `sub.example.com:443` в `Nginx stream` маршрутизируется напрямую на `127.0.0.1:18443`):

```bash
# 1. Идемпотентное обновление Portal с фиксацией подписанного тега v1.16.0 (без --purge-acme):
curl -fsSL https://raw.githubusercontent.com/greatxof/3xui-work-sun/main/quick-install.sh | sudo bash -s -- \
  --upgrade --version v1.16.0

# 2. Верификация Ed25519-подписи H05 (107 файлов) и проверка нулевого режима Reverse Tunnel:
sudo python3 /opt/3xui-work-sun/scripts/verify_release_consistency.py --installed --require-signature
sudo 3xui-work-sun reverse status --json
sudo 3xui-work-sun reverse doctor --json
# Ожидается: {"ok": true, "tunnelCount": 0, "visionMuxActive": false, "issues": []}
```

---

## 1. Архитектура и парный транспорт на `:443`

Каждый обратный туннель (`до 8 слотов`, `slot 0..7`) по умолчанию поднимает **два независимых обратных транка на TCP `:443`** под управлением `burstObservatory` (`leastPing`):

1. **Primary — `VLESS-XHTTP-TLS` (`example.com:443`):**
   - Маскируется под обычный HTTP/2 трафик за штатным SAN TLS `Nginx` на уникальном высокоэнтропийном пути `/assets/rx-<slug>-<12hex>/` → `127.0.0.1:(19500+slot)` (`REVERSE-PORTAL-<SLUG>-XHTTP`, `access_log off;`).
2. **Fallback — `VLESS-REALITY-VISION` (`sub.example.com:443`):**
   - При наличии `>= 1` активного туннеля с Vision `Nginx stream` (`ssl_preread`) переключает `sub.example.com:443` на `upstream reverse_sub_vision_backend` (`127.0.0.1:19447 max_fails=1 fail_timeout=2s;` + `127.0.0.1:18443 backup;`, без `proxy_protocol` на `stream`).
   - Изолированный инбаунд `REVERSE-PORTAL-VISION-MUX` (`127.0.0.1:19447`) принимает соединения мостов по индивидуальным `(UUID, shortId)`, а обычные HTTPS-запросы подписок прозрачно передаёт с `xver: 1` в зеркальный блок `sub.example.com` на `127.0.0.1:19444` (строго без `panel-gate`, путей консоли панели и маршрутов `/pub-*`).
   - **Нулевой режим (`0` активных туннелей):** пока обратные туннели не созданы (включая сразу после `--upgrade` с `v1.15.1`) либо отключены, `sub.example.com:443` маршрутизируется в `Nginx stream` напрямую на `127.0.0.1:18443`. В single-domain режиме (без `sub_domain`) туннель автоматически работает в режиме `XHTTP-only` (`SINGLE_DOMAIN_XHTTP_ONLY`).

```text
Удалённый узел за NAT / CGNAT (Bridge)                        Публичный VPS 3xui-work-sun (Portal)
┌────────────────────────────────────────┐                    ┌──────────────────────────────────────────────────┐
│ bridge-<slug>-xhttp  (VLESS reverse) ──┼── TLS :443 H2 ────►│ Nginx /assets/rx-<slug>-<hex>/ -> 127.0.0.1:1950x│
│ bridge-<slug>-vision (VLESS reverse) ──┼── REALITY :443 ───►│ Nginx stream (sub) -> 127.0.0.1:19447 (backup    │
│                                        │                    │ 18443) --(xver:1)--> Nginx sub 127.0.0.1:19444   │
│  ├─ Exit:    direct-exit (LAN blocked) │◄══ Reverse Mux ════┤ rev-<slug>-balancer (fail-closed leastPing)      │
│  └─ Publish: direct-publish-<slug>     │                    │  ├─ Reverse Exit (rules / REVERSE-<SLUG>-* 58..97│
│              (whitelist IP:port + proto│                    │  └─ Reverse Publish (/pub-<slug>/ | L4 30000..   │
│               tcp | udp | tcp,udp)     │                    │     32767 via dokodemo-door)                     │
└────────────────────────────────────────┘                    └──────────────────────────────────────────────────┘
```

---

## 2. Сценарий A — `Reverse Exit` (выход в интернет через узел за NAT)

Позволяет направлять трафик клиентов публичного VPS на выход через домашний/резидентский IP или удалённый сервер без белого входящего порта:

- `--routing-mode rules` — выборочная маршрутизация по пресетам `--preset` (`ru-local`, `ai`, `streaming`, `antibot`, `google`, `youtube-antibot`, `all`), спискам `--domains` и/или `--ips` (опционально с фильтром `--source-inbounds`);
- `--routing-mode inbounds` — создание выделенного клиентского инбаунда `REVERSE-<SLUG>-VLESS-XHTTP-TLS` (`SubSortIndex = 58 + slot*5`, диапазон `58..97`), весь трафик которого уходит в обратный туннель;
- `--routing-mode both` — одновременная работа выделенного инбаунда и селективных правил;
- `--on-disconnect block` *(по умолчанию, fail-closed)* — при отрыве моста трафик не утекает через IP публичного VPS (`--on-disconnect direct` включает fallback на прямой выход Portal только по явному выбору оператора).

```bash
# 1. На публичном сервере (Portal): создать Reverse Exit и экспортировать 0600-комплект для моста
sudo 3xui-work-sun reverse add-exit \
  --id home-exit \
  --label "Home Residential" \
  --routing-mode both \
  --preset ru-local \
  --on-disconnect block \
  --json

sudo 3xui-work-sun reverse export-bridge \
  --id home-exit \
  --out-dir /root/reverse-bridge-home-exit \
  --json
```

Если требуется разрешить доступ через `Reverse Exit` к конкретной приватной подсети за мостом (например `192.168.50.0/24`), передайте SSH-флаг `--allow-lan-cidr 192.168.50.0/24` при `export-bridge` (`127.0.0.0/8`, `::1/128` и cloud metadata `169.254.0.0/16` остаются безусловно заблокированными).

---

## 3. Сценарий B — `Reverse Publish` (публикация сервиса из-за NAT)

> [!IMPORTANT]
> **Требование литерального `IP:port` для `--target`:** параметр `--target` обязан содержать **числовой IPv4 или IPv6 адрес и порт** (например `127.0.0.1:8080`, `192.168.1.50:27015` или `[::1]:8080`). Передача DNS-имени в `--target` отклоняется fail-closed, чтобы `freedom.finalRules` на стороне моста жёстко закрепил `/32` (или `/128`) без риска DNS-rebinding. Если локальному HTTP-серверу требуется виртуальный заголовок `Host`, передайте его через `--upstream-host app.example.com:8080`.

### Вариант 1: HTTPS-публикация за штатным Nginx `:443` (`https://example.com/pub-<slug>/`)

Публикует локальный HTTP/WebSocket-сервис с машины за NAT без открытия дополнительных портов:
- строгая валидация `<slug>` (`^[a-z0-9][a-z0-9-]{1,30}$`, запрет коллизий с `Stealth Panel Gate`, `WAN MCP 404 Guard`, `/assets/`, `/sub/` и системными маршрутами);
- `access_log off;`, проброс `Host` (или `--upstream-host`), `X-Real-IP`, `X-Forwarded-For`, `X-Forwarded-Proto: https` и WebSocket (`Upgrade` / `Connection`).

```bash
sudo 3xui-work-sun reverse add-publish \
  --id app1 \
  --mode https \
  --target 127.0.0.1:8080 \
  --upstream-host app.internal:8080 \
  --json

sudo 3xui-work-sun reverse export-bridge --id app1 --json
```

### Вариант 2: L4 TCP/UDP публикация (`30000..32767`)

Публикует произвольный TCP, UDP или TCP+UDP сервис через `dokodemo-door` в выделенном диапазоне **`30000..32767`** (строго ниже стандартного диапазона эфемерных портов Linux `32768..60999`) с автоматической синхронизацией `nftables` / `ufw`:

```bash
sudo 3xui-work-sun reverse add-publish \
  --id game1 \
  --mode l4 \
  --target 192.168.1.50:27015 \
  --listen-port 30120 \
  --network tcp,udp \
  --json

sudo 3xui-work-sun reverse export-bridge --id game1 --json
```

---

## 4. Развёртывание узла-моста (`Bridge`) за NAT

Команда `export-bridge` создаёт каталог `0700` с тремя `0600` файлами:
1. `bridge-bundle.json` — подписанный схемой `reverse-bridge-bundle-v1` бандл для автоматической установки на Linux (`Debian 13`, `Ubuntu 24.04 LTS`, `Ubuntu 26.04 LTS`, `amd64` / `arm64`);
2. `xray-bridge.json` — готовый автономный конфиг для `xray run -c xray-bridge.json`;
3. `router-xkeen-openwrt.json` — готовый фрагмент `outbounds + routing` для роутеров (`XKeen`, `OpenWrt`).

### Формат 1: Установка роли `--role reverse-bridge` одной командой (Linux `systemd`)

Скопируйте `bridge-bundle.json` на удалённую Linux-машину за NAT (или передайте его через `stdin` `--bundle -` без записи бандла на диск) и выполните:

```bash
# Предварительный dry-run:
sudo bash quick-install.sh --role reverse-bridge --bundle /root/bridge-bundle.json --version v1.16.0 --dry-run

# Вариант А — установка из файла с H05-проверкой Ed25519 манифеста и SHA-256/ELF64 бинарника xray-core v26.11.9:
curl -fsSL https://raw.githubusercontent.com/greatxof/3xui-work-sun/main/quick-install.sh | sudo bash -s -- \
  --role reverse-bridge --bundle /root/bridge-bundle.json --version v1.16.0
sudo shred -u /root/bridge-bundle.json

# Вариант Б — установка через stdin без сохранения исходного файла бандла на диск моста:
cat bridge-bundle.json | sudo bash quick-install.sh --role reverse-bridge --bundle - --version v1.16.0
```

Служба `3xui-work-sun-reverse-bridge.service` разворачивает верифицированный бинарник в `/opt/3xui-work-sun/reverse-bridge/bin/xray`, рабочий конфиг в `/etc/3xui-work-sun/reverse-bridge.json` (`0600`) и журнал в `/var/lib/3xui-work-sun/reverse-bridge-state.json` (`0600` + `.integrity.json`), работая в жёстком контуре `systemd` (`UMask=0077`, `NoNewPrivileges=true`, `CapabilityBoundingSet=`, `ProtectSystem=strict`, `ProtectHome=true`, `PrivateTmp=true`, `PrivateDevices=true`) без установки веб-панели, Nginx, SQLite или ACME.

### Формат 2: Прямой запуск автономного `xray-bridge.json`

Для контейнеров и систем без `systemd` с установленным `Xray-core >= v25.8` (рекомендуется `v26.11.9`):

```bash
xray run -test -c /path/to/xray-bridge.json
xray run -c /path/to/xray-bridge.json
```

### Формат 3: Интеграция в роутеры (`OpenWrt` / `Keenetic + Entware XKeen`)

Используйте готовый сниппет `router-xkeen-openwrt.json`:
- **Keenetic (`XKeen`):** добавьте объекты из `outbounds` в `/opt/etc/xray/configs/04_outbounds.json` (убедитесь в наличии `{"tag": "blocked", "protocol": "blackhole"}`), поместите правила из `routing.rules` **в начало** массива `rules` в `/opt/etc/xray/configs/05_routing.json` и выполните `xkeen -restart`.
- **OpenWrt (`/etc/xray/config.json`):** объедините `outbounds`, поставьте правила из `routing.rules` первыми в секции `routing.rules` и перезапустите службу (`/etc/init.d/xray restart`).

---

## 5. Модель безопасности Zero-Trust (защита от бокового перемещения и SSRF)

1. **Запрет прямого ingress от `Bridge` на `Portal`:**
   - На уровне протокола `xray-core v26.11.9` аккаунты с полем `reverse` отвергают любые обычные прокси-запросы (`not allowed to use forward proxy`), принимая только мультиплексор `v1.rvs.cool`.
   - Эшелонированное правило `3xui-work-sun:reverse:portal-ingress-block` в `routing.rules` отправляет любой прямой трафик от `REVERSE-PORTAL-*` (включая `REVERSE-PORTAL-VISION-MUX`) в `blackhole` (`outboundTag: "blocked"`), исключая доступ скомпрометированного моста к `127.0.0.1:<web_port>` (панель и MCP), `127.0.0.1:2096` (подписки) и `169.254.169.254`.
2. **Жёсткое разделение `freedom`-выходов на стороне `Bridge`:**
   - В `Reverse Exit` аутбаунд `direct-exit` блокирует в `freedom.finalRules` `127.0.0.0/8`, `169.254.0.0/16`, `100.64.0.0/10`, `geoip:private`, `::1/128`, `fc00::/7`, `fe80::/10` после резолва DNS (защита от DNS-rebinding).
   - В `Reverse Publish` аутбаунд `direct-publish-<slug>` использует `redirect: "<target_ip>:<target_port>"` и **единственное** whitelist-правило `finalRules` (`action: "allow"`, точный `network` `tcp`/`udp`/`tcp,udp`, точный `port` и `<target_ip>/32` или `/128`): обращение к любому соседнему порту или IP на стороне моста мгновенно отвергается ядром Xray.
3. **Изоляция подписок и секретов:**
   - Служебные инбаунды `REVERSE-PORTAL-*`, `REVERSE-PUB-*` и клиенты с `reverse.tag` принудительно исключены из пользовательских подписок (`/sub/`, `/json/`, `/clash/`, `/mihomo/`) и защищены от случайного переименования в `UpdateInbound`.
   - Стейт `/var/lib/3xui-work-sun/reverse-tunnel.json` (`.integrity.json`) и сниппет `/etc/3xui-work-sun/reverse-server.conf` хранятся с правами `0600`; команды `status` и `doctor` никогда не выводят UUID, `shortId` и приватные ключи.

---

## 6. Диагностика, жизненный цикл и удаление

```bash
# Редактированный статус всех (или одного) обратных туннелей и активных сессий мостов:
sudo 3xui-work-sun reverse status --json

# Проверка слушателя Portal и установленных TCP-сессий моста:
sudo 3xui-work-sun reverse test --id home-exit --json

# Read-only аудит консистентности reverse-tunnel.json, Nginx сниппета, stream mux и Xray preflight:
sudo 3xui-work-sun reverse doctor --json

# Временное выключение / включение / принудительная ресинхронизация:
sudo 3xui-work-sun reverse disable --id home-exit --json
sudo 3xui-work-sun reverse enable --id home-exit --json
sudo 3xui-work-sun reverse resync --json

# Полное удаление одного или всех обратных туннелей (возвращает Nginx stream в нулевой режим):
sudo 3xui-work-sun reverse delete --id home-exit --json
sudo 3xui-work-sun reverse delete --id all --json
```

### Полная ротация ключей и секретного пути XHTTP

Повторный вызов `add-exit` / `add-publish` с тем же `--id` обновляет правила и параметры на месте, **сохраняя** текущие `UUID`, `shortId` и `portalXhttpPath`, чтобы не разрывать соединение моста. Для принудительной смены всех ключей туннеля пересоздайте его и заново экспортируйте комплект:

```bash
# 1. На Portal (удаление --id all дополнительно перегенерирует общую x25519-пару visionMux):
sudo 3xui-work-sun reverse delete --id home-exit --json
sudo 3xui-work-sun reverse add-exit --id home-exit --label "Home Residential" --routing-mode both --preset ru-local --json
sudo 3xui-work-sun reverse export-bridge --id home-exit --out-dir /root/reverse-bridge-home-exit --json

# 2. На Bridge — применить новый бандл поверх работающего сервиса:
sudo bash quick-install.sh --role reverse-bridge --bundle /root/bridge-bundle.json --version v1.16.0
```

### Откат (`rollback`), ограничение даунгрейда `< v1.16.0` и удаление моста

- **Откат снапшота панели (`panel_rollback.py`):** `sudo 3xui-work-sun rollback --yes` восстанавливает `reverse-tunnel.json` и `/etc/3xui-work-sun/reverse-server.conf` из снапшота (а при откате на снапшот `<= v1.15.1` очищает `reverse-tunnel.json` и оставляет пустой `0600` `reverse-server.conf`, сохраняя валидность `nginx -t`).
- **Контролируемый даунгрейд на `< v1.16.0` (`--allow-downgrade`):** пока в системе есть хотя бы один обратный туннель, даунгрейд на `<= v1.15.1` блокируется fail-closed (`DOWNGRADE_REFUSED`). Перед даунгрейдом выполните `sudo 3xui-work-sun reverse delete --id all --json`.
- **Удаление роли `reverse-bridge` на удалённом узле за NAT:**

```bash
sudo /opt/3xui-work-sun/uninstall.sh --confirm-uninstall --purge-data --confirm-purge-data --dry-run
sudo /opt/3xui-work-sun/uninstall.sh --confirm-uninstall --purge-data --confirm-purge-data
```
