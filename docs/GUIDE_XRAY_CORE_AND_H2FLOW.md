# Руководство по установке, обновлению, выбору ядра `Jolymmiles/Xray-core` и пресету `xhttp-reality-encryption-xtls-h2Flow`

Этот документ описывает два полных сценария работы с `3xui-work-sun`:
- **Раздел A:** установка новой версии с нуля (`Clean Install` + ядро `Jolymmiles/Xray-core` + готовые inbounds).
- **Раздел B:** обновление поверх предыдущей установки `3xui-work-sun` (`In-Place Upgrade` без потери клиентов и существующих инбаундов).

---

## Раздел A. Установка новой версии с нуля

### 1. Требования к серверу и зависимости
- **ОС:** Debian 13 (`trixie`, `amd64`, `systemd`) для полного 6-inbound стека и подписанного инсталлятора `install.sh`. Модуль `core` дополнительно поддерживает архитектуру `arm64` (`Xray-linux-arm64-v8a.zip`) для переключения ядер Xray.
- **Права:** `root` (`sudo`).
- **Сетевые порты:**
  - `80/tcp`, `443/tcp` — Nginx + ACME TLS + `VLESS-TLS-XHTTP-H2` (P1)
  - `8443/tcp` — `VLESS-REALITY-XHTTP-H2` (P0)
  - `9443/tcp` — `VLESS-REALITY-VISION` (P3)
  - `10443/tcp` — рекомендуемый порт для `xhttp-reality-encryption-xtls-h2Flow`
  - `51820/udp` — `WIREGUARD`
  - `29177/udp` — `AMNEZIAWG-3.1` (`kernelMode: false`)
  - `24443/udp` — `HYSTERIA2`
  - `22/tcp` — SSH (никогда не закрывается скриптами)
- **Зависимости на хосте:** `python3` (3.11+), `openssl`, `curl`, `sqlite3`, `systemd`. При чистой установке `install.sh` проверяет Debian 13 `amd64` и ставит/настраивает зависимости автоматически.

### 2. Базовая установка `3xui-work-sun` и проверка CLI

#### Быстрый запуск в одну команду (публичный репозиторий, без `GH_TOKEN`)

```bash
# Установка с нуля сразу с Jolymmiles/Xray-core и готовым h2Flow-инбаундом:
curl -fsSL https://raw.githubusercontent.com/greatxof/3xui-work-sun/main/quick-install.sh | sudo bash -s -- \
  --domain vpn.example.com \
  --sub-domain sub.example.com \
  --acme-email admin@example.com \
  --web-placeholder xonix \
  --core jolymmiles-h2flow \
  --with-h2flow-inbound \
  --reality-mode auto
```

Переменная `GH_TOKEN` не нужна (опционально используется только при rate-limit GitHub API). Если вы предпочитаете ручную установку из клона:

```bash
git clone https://github.com/greatxof/3xui-work-sun.git /opt/3xui-work-sun-src
cd /opt/3xui-work-sun-src

sudo ./install.sh \
  --domain vpn.example.com \
  --sub-domain sub.example.com \
  --acme-email admin@example.com \
  --web-placeholder xonix

# Проверка единого CLI после установки:
3xui-work-sun --help
```

Ожидаемый вывод:
```text
usage: 3xui-work-sun [-h] {core,inbound,preflight,rollback,web} ...

sections:
  core       Manage Xray core profiles (upstream vs Jolymmiles h2Flow)
  inbound    Create/verify h2Flow and OpenVPN (Error-Free) inbounds
  preflight  Xray v26.11.9+ preflight checks and safer config apply
  rollback   List backups and safely roll back panel binary and SQLite DB
  web        Manage multi-site web placeholders
```

### 3. Выбор и установка кастомного ядра `Jolymmiles/Xray-core`

По умолчанию инсталлятор ставит проверенный официальный бинарник `XTLS/Xray-core` (`upstream`). Для включения `h2Flow`, `h2mux`/`sing-mux`, `Mux.Cool` KeepAlive и мягкой проверки `requireMlkem: false` переключитесь на профиль `jolymmiles-h2flow`:

```bash
3xui-work-sun core list
sudo 3xui-work-sun core switch jolymmiles-h2flow --json
```

Что происходит при выполнении `core switch jolymmiles-h2flow`:
1. Автоопределяется архитектура (`x86_64` → `Xray-linux-64.zip`, `aarch64` → `Xray-linux-arm64-v8a.zip`).
2. Через GitHub Releases API скачиваются архив `.zip` и файл контрольных сумм `.dgst`; проверяются SHA256/SHA512 и ELF64-заголовок.
3. Выполняется двухэтапная проверка `h2Flow`: валидный `h2Flow`-конфиг должен пройти `xray run -test`, а невалидный (`maxStreamReceiveWindow: 1000`) — быть отклонённым (это отсекает upstream-бинарники, которые молча игнорируют неизвестные JSON-ключи).
4. Новый бинарник проверяется против активного `config.json` с `XRAY_LOCATION_ASSET=/opt/3xui-pro-fork/panel/bin`.
5. Текущий бинарник сохраняется в `/root/backups/xray-core-<UTC>/`, выполняется атомарный `os.replace` (`0700`), перезапуск `3xui-pro-fork.service` и проверка `systemctl is-active`. При любом сбое происходит автоматический откат.
6. Метаданные сохраняются в `/var/lib/3xui-work-sun/xray-core-state.json`.

Пример успешного вывода `core status --json`:
```json
{
  "activeProfile": "jolymmiles-h2flow",
  "version": "26.11.10-1249",
  "h2flowSupported": true,
  "features": {
    "h2Flow": true,
    "h2mux": true,
    "smux": true,
    "muxKeepAlive": true,
    "vlessEncryption": true,
    "xhttp": true,
    "realityMlkemOptional": true
  }
}
```

### 4. Создание готовых Inbounds и открытие портов

#### 4.1. Пресет `xhttp-reality-encryption-xtls-h2Flow` и выбор `--reality-mode`

CLI поддерживает три режима маскировки REALITY (`--reality-mode`):
- **`auto` (по умолчанию):** ищет действующий локальный Self-Steal в существующих REALITY-инбаундах (`x-ui.db` / `config.json` / Panel API) и локальной конфигурации Nginx-заглушки, проверяет доступность `dest`, TLS 1.3 + ALPN `h2` и соответствие сертификата `SNI` (включая PROXY protocol при `xver = 1` или `2`). Если локальный Self-Steal проходит проверку — выбирает его; если нет — переключается на проверенный внешний SNI с указанием `fallbackReason`.
- **`self-steal`:** требует локальный Self-Steal (при необходимости с `--self-steal-dest`, `--self-steal-sni`, `--self-steal-xver`); при недоступности завершается с ошибкой без создания нерабочего инбаунда.
- **`external`:** принудительно использует внешний SNI через `select_reality_target` (`--external-target`, `--external-sni`, `--fallback-target`).

> **Почему в REALITY нельзя менять `serverNames` (SNI) отдельно от `dest`/`target`:**  
> При неавторизованном или внешнем TLS-подключении Xray REALITY прозрачно проксирует рукопожатие на `target`/`dest` и ожидает, что тот предъявит валидный TLS 1.3 сертификат для запрошенного `SNI`. Если указать собственный домен в `serverNames`, оставив внешнюю цель (например, `www.microsoft.com:443`), сервер вернёт чужой сертификат, и маскировка немедленно раскроется (`preflight check-config` блокирует такую рассинхронизацию). Для своего домена используйте локальный Self-Steal (`127.0.0.1:<decoy_port>` + собственный домен с ACME-сертификатом).

Сначала проверьте автоопределение Self-Steal и доступность целей:

```bash
3xui-work-sun inbound probe-reality \
  --reality-mode auto \
  --external-target www.microsoft.com:443 \
  --fallback-target www.apple.com:443 \
  --json
```

Затем создайте и примените инбаунд на свободном порту (например, `10443/tcp`):

```bash
sudo 3xui-work-sun inbound create-h2flow \
  --port 10443 \
  --listen <VPS_IP> \
  --server-host vpn.example.com \
  --reality-mode auto \
  --apply-panel \
  --out-file /root/h2flow-client-bundle.json \
  --json
```

Если на сервере активно ядро `upstream`, команда в строгом режиме остановится и предложит переключиться. Допустимы также:
- `--auto-switch-core` — автоматически переключит ядро на `jolymmiles-h2flow` перед созданием инбаунда;
- `--fallback-upstream` — создаст совместимый конфиг без `h2Flow`, `muxKeepAliveSecs` и `muxKeepAliveBytes`.

> **Почему `clients[].flow` всегда пустой (`""`, `disableFlow: true`):**  
> Поток `xtls-rprx-vision` работает **только** поверх `raw`/`tcp` и несовместим с транспортом `xhttp`. В этом пресете защита и производительность обеспечиваются комбинацией `xhttp` (`stream-up`) + `REALITY` + постквантовым `VLESS Encryption` (`xray vlessenc`, `mlkem768x25519plus`) + `h2Flow` (контроль HTTP/2 окон) + серверным `h2mux` / `Mux.Cool` KeepAlive (`muxKeepAliveSecs`, `muxKeepAliveBytes`).

#### 4.2. Штатные 8 инбаундов и фаервол

После установки в одну команду (`quick-install.sh`) уже развёрнуты все 8 стартовых инбаундов: `VLESS-REALITY-XHTTP-H2` (`8443/tcp`), `VLESS-TLS-XHTTP-H2` (`443/tcp`), `VLESS-REALITY-VISION` (`9443/tcp`), `WIREGUARD` (`51820/udp`), `AMNEZIAWG-3.1` (`29177/udp`), `HYSTERIA2` (`24443/udp`), `XHTTP-REALITY-ENC-H2FLOW` (`10443/tcp`) и `OpenVPN (Error-Free)` (`41194/udp`). При использовании `ufw` или `nftables` откройте нужные порты (не затрагивая `22/tcp`):

```bash
# Пример для UFW (если включён):
sudo ufw allow 80/tcp
sudo ufw allow 443/tcp
sudo ufw allow 8443/tcp
sudo ufw allow 9443/tcp
sudo ufw allow 10443/tcp
sudo ufw allow 24443/udp
sudo ufw allow 29177/udp
sudo ufw allow 51820/udp
sudo ufw allow 41194/udp

# Или точечно в nftables (inet filter input):
sudo nft add rule inet filter input tcp dport 10443 accept
```

### 5. Проверка после установки, Web Admin и экспорт клиентов

```bash
# 1. Preflight-валидация и тест бинарника Xray:
3xui-work-sun preflight check-config --config /opt/3xui-pro-fork/panel/bin/config.json --json
XRAY_LOCATION_ASSET=/opt/3xui-pro-fork/panel/bin /opt/3xui-pro-fork/panel/bin/xray-linux-amd64 run -test -c /opt/3xui-pro-fork/panel/bin/config.json

# 2. Проверка отсутствия дрейфа h2Flow / disable_flow / flow="":
sudo 3xui-work-sun inbound verify-h2flow --json

# 3. Статус службы systemd:
systemctl is-active 3xui-pro-fork.service

# 4. Локальный loopback Web Admin UI (127.0.0.1:18090, доступ через SSH tunnel `ssh -L 18090:127.0.0.1:18090`):
3xui-work-sun web admin --port 18090
```

Файл `/root/h2flow-client-bundle.json` (права `0600`) содержит готовый раздел `clientExports`:
- `vlessUri` — ссылка `vless://...` с `type=xhttp`, `security=reality`, `encryption=...`, `pbk`, `sid`, `sni`, `fp`, `path`, `mode`, `extra` (`xmux` + `h2Flow`);
- `xrayJolymmilesClient` — клиентский JSON с `h2Flow`, `muxKeepAliveSecs`/`Bytes` и `smux.protocol="h2mux"`;
- `xrayOfficialClient` — совместимый JSON для официального `XTLS/Xray-core` без форк-полей;
- `singboxOutbound` — шаблон для `sing-box` (`multiplex.protocol="h2mux"`);
- `mihomoProxy` — шаблон для `Mihomo` (`smux.protocol="h2mux"`).

---

## Раздел B. Обновление с предыдущей версии `3xui-work-sun` (In-Place Upgrade)

Для обновления в одну команду без токенов GitHub (автоматический онлайн-бэкап SQLite и `config.json`, обновление модулей/CLI, `preflight` и проверка дрейфа `verify-h2flow --repair`):

```bash
curl -fsSL https://raw.githubusercontent.com/greatxof/3xui-work-sun/main/quick-install.sh | sudo bash -s -- \
  --upgrade --core jolymmiles-h2flow
```

Если выполняете обновление вручную по шагам:

### 1. Обязательный резервный бэкап перед обновлением

```bash
TS=$(date -u +%Y%m%dT%H%M%SZ)
BDIR="/root/backups/3xui-work-sun-${TS}"
install -d -m 0700 "$BDIR"

python3 - "$BDIR/x-ui.db" <<'PY'
import os, sqlite3, sys
with sqlite3.connect('file:/var/lib/3xui-pro-fork/x-ui.db?mode=ro', uri=True) as src, sqlite3.connect(sys.argv[1]) as dst:
    src.backup(dst)
os.chmod(sys.argv[1], 0o600)
with sqlite3.connect(f'file:{sys.argv[1]}?mode=ro', uri=True) as chk:
    assert chk.execute('PRAGMA integrity_check').fetchone() == ('ok',)
print('SQLite backup OK')
PY

cp -a /opt/3xui-pro-fork/panel/bin/xray-linux-amd64 "$BDIR/"
cp -a /opt/3xui-pro-fork/panel/bin/config.json "$BDIR/"
cp -a /etc/systemd/system/3xui-pro-fork.service "$BDIR/"
cp -a /var/lib/3xui-pro-fork/preview-panel.json "$BDIR/"
chmod 0600 "$BDIR"/*.json "$BDIR"/*.service
```

### 2. Обновление кода, модулей CLI и Web-панели без потери пользователей

Обновите локальную копию репозитория и скопируйте обновлённые Python-модули в `/opt/3xui-work-sun/` (база данных `/var/lib/3xui-pro-fork/x-ui.db`, сертификаты, UUID и пиры не затрагиваются):

```bash
git pull --ff-only origin main
cp -f release/path_safety.py release/xray_core_manager.py release/xray_preflight.py release/inbound_h2flow.py release/work_sun_cli.py /opt/3xui-work-sun/release/
cp -f web/manager/admin_web.py web/manager/cli.py /opt/3xui-work-sun/web/manager/
cp -f bin/3xui-work-sun /opt/3xui-work-sun/bin/3xui-work-sun
chmod 0755 /opt/3xui-work-sun/bin/3xui-work-sun
chmod 0644 /opt/3xui-work-sun/release/*.py /opt/3xui-work-sun/web/manager/*.py

# Проверка, что системный враппер видит новые команды:
3xui-work-sun --help
```

### 3. Preflight-проверка совместимости с `Xray-core v26.11.9+`

```bash
3xui-work-sun preflight check-config \
  --config /opt/3xui-pro-fork/panel/bin/config.json \
  --auto-fix-freedom \
  --json
```

Проверьте и при необходимости исправьте перед переключением ядра:
- **Незашифрованные VLESS/Trojan outbound:** в Xray `v26.10.29+` запрещены outbound без TLS/REALITY/VLESS-encryption на адреса `100.64.0.0/10`, `198.18.0.0/15` и публичные IP/домены. Добавьте TLS/REALITY/`encryption` или переведите на RFC 1918/loopback.
- **Секция `geodata`:** не более 100 assets, имена файлов строго `.dat`, URL только `https://`, интервал `@every` не меньше `1m`.
- **`freedom` `finalRules`:** устаревшее поле `blockDelay` переименовывается в `delay`; `delay` и `logLevel` допустимы только для правил с `action: "block"`.

### 4. Переключение ядра на `Jolymmiles/Xray-core` с проверкой существующих инбаундов

```bash
sudo 3xui-work-sun core switch jolymmiles-h2flow --json
systemctl is-active 3xui-pro-fork.service
/opt/3xui-pro-fork/panel/bin/xray-linux-amd64 api lsi -server=127.0.0.1:62789 -isOnlyTags=true
```

Убедитесь, что все прежние инбаунды (`VLESS-REALITY-XHTTP-H2`, `VLESS-TLS-XHTTP-H2`, `VLESS-REALITY-VISION`, `WIREGUARD`, `AMNEZIAWG-3.1`, `HYSTERIA2`) остались в списке активных.

### 5. Добавление `xhttp-reality-encryption-xtls-h2Flow` и защита от дрейфа

Выберите свободный порт (проверьте `ss -H -ltnp 'sport = :10443'`) и создайте новый инбаунд рядом со старыми, после чего регулярно или после любых правок через UI проверяйте дрейф:

```bash
sudo 3xui-work-sun inbound create-h2flow \
  --port 10443 \
  --listen <VPS_IP> \
  --server-host vpn.example.com \
  --apply-panel \
  --out-file /root/h2flow-client-bundle.json

# Проверка дрейфа (и автовосстановление при --repair, если кто-то пересохранил форму в веб-панели):
sudo 3xui-work-sun inbound verify-h2flow --repair --json
```

##### Быстрый перевод существующего `h2Flow`-инбаунда на Self-Steal с ротацией ключей
1. Сделайте резервный снапшот `/var/lib/3xui-pro-fork/x-ui.db` (`PRAGMA integrity_check`) и `config.json`.
2. Узнайте локальный Self-Steal (`dest`, `serverNames`, `xver`) через `3xui-work-sun inbound probe-reality --reality-mode self-steal --json`.
3. Сгенерируйте новую пару ключей (`/opt/3xui-pro-fork/panel/bin/xray-linux-amd64 x25519`) и новый `shortId` (`openssl rand -hex 8`).
4. Обновите `realitySettings` инбаунда через Panel API (`inbounds/update/<id>`), перенеся `target`, `serverNames`, `xver` и новые ключи, не изменяя `clients[].id`, `clients[].flow=""`, `disableFlow: true`, `decryption` и `xhttpSettings.h2Flow`.
5. Перезапустите службу и проверьте: `xray run -test -c /opt/3xui-pro-fork/panel/bin/config.json` и `3xui-work-sun inbound verify-h2flow --json`.

### 6. Процедура безопасного отката

- **Откат только ядра Xray** (если инбаунды не используют `h2Flow`, иначе предварительно отключите/удалите `h2Flow`-поля):
  ```bash
  sudo 3xui-work-sun core rollback --json
  ```
- **Полный откат из бэкапа (если нужно вернуть состояние до обновления):**
  ```bash
  systemctl stop 3xui-pro-fork.service
  cp -a "$BDIR/xray-linux-amd64" /opt/3xui-pro-fork/panel/bin/xray-linux-amd64
  cp -a "$BDIR/config.json" /opt/3xui-pro-fork/panel/bin/config.json
  cp -a "$BDIR/x-ui.db" /var/lib/3xui-pro-fork/x-ui.db
  systemctl start 3xui-pro-fork.service
  systemctl is-active 3xui-pro-fork.service
  ```
