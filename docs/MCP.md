# 🤖 Руководство по встроенному MCP-серверу (`3xui-work-sun` v1.14.0+)

> 🇬🇧 **English version:** [docs/MCP.en.md](MCP.en.md) · 🏠 **На главную:** [README.md](../README.md)

Начиная с релиза **`v1.14.0`** (контракт панели **`3.12.0-work-sun`**, `ADR-028`), в бинарник панели `x-ui` встроен официальный stateless **Model Context Protocol (MCP)** сервер на базе `github.com/modelcontextprotocol/go-sdk v1.8.0` (`CGO_ENABLED=0`), работающий по транспорту **Streamable HTTP** (`/<panel_path>/panel/api/mcp`).

MCP позволяет подключить локального ИИ-ассистента (**Cursor**, **Claude Code**, **Claude Desktop**, **Codex CLI**, **Gemini CLI**) напрямую к API панели через защищённый SSH-туннель для диагностики инбаундов, проверки трафика и логов, выгрузки ссылок подписок и безобрывного управления клиентами.

*(Во всех примерах ниже используются исключительно зарезервированные RFC-заглушки: домен `example.com`, IPv4 `198.51.100.10`, IPv6 `2001:db8::10`, тестовый путь панели `console-0123456789abcdef` и плейсхолдеры `<ADMIN_API_TOKEN>` / `<MONITOR_API_TOKEN>`).*

---

## 1. Модель безопасности (3 уровня защиты)

В `3xui-work-sun` MCP-сервер спроектирован по принципу **defense-in-depth** — компрометация или случайное включение одного слоя не открывает доступ к управлению сервером из интернета и не позволяет нарушить криптографическую целостность релиза:

```mermaid
flowchart LR
    WAN["Интернет / WAN (:443)"] -->|"HTTPS /<panel_path>/panel/api/mcp*"| NGINX["Уровень 2: Nginx WAN Guard"]
    NGINX -->|"Безусловный return 404"| DROP["Блокировка в WAN"]

    OP["Оператор (локальный ПК)"] -->|"SSH -L 127.0.0.1:2053:127.0.0.1:<web_port>"| LO["127.0.0.1:<web_port> (Loopback VPS)"]
    LO -->|"Authorization: Bearer <TOKEN>"| AUTH["Уровень 3: API Auth + Scope + H05"]
    AUTH -->|"Проверка settings.mcpEnable"| OPTIN["Уровень 1: Opt-In (default false -> 404)"]
    OPTIN -->|"mcpEnable = true"| MCP["Streamable HTTP MCP (44 tools)"]
```

### Уровень 1. Opt-In — выключен по умолчанию (`HTTP 404`)
- В базе `x-ui.db` настройка `mcpEnable` по умолчанию равна `"false"`.
- Пока оператор явно не включит переключатель **«Сервер MCP»** в веб-интерфейсе панели, middleware `requireMCPEnabled` (`panel-src/internal/web/controller/api.go`) отвечает **`HTTP 404 Not Found`** на любые `GET` и `POST` запросы к `/panel/api/mcp` даже при наличии валидного административного токена.

### Уровень 2. Жёсткая блокировка снаружи на уровне Nginx (`WAN 404 Guard`)
- Во всех двухдоменных конфигурациях Nginx (`/etc/nginx/conf.d/3xui-work-sun-preview.conf`, генератор `release/preview_two_domain.py` для обоих TLS-блоков `:18443` и Self-Steal `:19444`, а также авто-инъекция `_ensure_nginx_mcp_guard()` в `release/host_migration.py` при `--upgrade`) перед проксированием панели объявлены два жёстких правила:
  ```nginx
  location = /<panel_path>/panel/api/mcp { return 404; }
  location ^~ /<panel_path>/panel/api/mcp/ { return 404; }
  ```
- Внешний порт `:443` **физически не пропускает** трафик к MCP из интернета, даже если тумблер `mcpEnable` включён в UI, атакующему известны `<panel_path>` и токен, либо в запросе присутствует валидная cookie **Stealth Panel Gate (`v1.15.0`, `ADR-029`)** — правила `location = ...mcp` и `location ^~ ...mcp/` имеют высший приоритет над `location ^~ /<panel_path>/`. При этом локальный SSH-туннель на `127.0.0.1:<web_port>` идёт мимо Nginx и не требует stealth-cookie.

### Уровень 3. Доступ только по Loopback (`127.0.0.1` / SSH-туннель) + Bearer API-токен + барьер `H05`
1. **Сетевая изоляция на loopback:** веб-сервер `x-ui` слушает строго `127.0.0.1:<web_port>` (`webListen = 127.0.0.1`). Доступ к `/panel/api/mcp` возможен только локально на самом сервере или через зашифрованный SSH port-forwarding.
2. **Аутентификация Bearer API-токеном и разграничение скоупов (`monitor` vs `admin`):**
   - Токены хранятся в таблице `api_tokens` исключительно в виде хеша `SHA-256` и передаются в заголовке `Authorization: Bearer <API_TOKEN>`.
   - **`scope = "monitor"` («Мониторинг» — read-only для REST-скриптов):** разрешает только безопасные `GET`/`HEAD` запросы к маршрутам состояния и телеметрии REST API (`/panel/api/server/status`, `/server/cpuHistory/:bucket`, `/server/history/:metric/:bucket`, `/server/xrayMetricsState`, `/server/xrayMetricsHistory/:metric/:bucket`, `/server/xrayObservatory*`, `/server/getXrayVersion`, `/server/getPanelUpdateInfo`) без доступа к секретам клиентов. **Важная особенность реализации (`enforceTokenScope` в `api.go`):** на самом эндпоинте `POST /<panel_path>/panel/api/mcp` ограниченные токены (`monitor`, `node-sync`, `node-admin`) **отклоняются с кодом `HTTP 403 Forbidden`**, поскольку протокол Streamable HTTP MCP работает поверх `POST /mcp` и передаёт контекст токена во внутренний роутер панели.
   - **`scope = "admin"` («Администратор» — требуется для подключения MCP-клиента):** открывает работу с `/panel/api/mcp`. Чтобы безопасно работать в **read-only режиме внутри ИИ-клиента**, все 44 инструмента MCP снабжены строгими аннотациями спецификации MCP:
     - `readOnlyHint: true` (19 инструментов чтения и диагностики) — можно разрешить автовыполнение в клиенте;
     - `destructiveHint: true` / `additive` (25 инструментов изменения) — MCP-клиент запрашивает ручное подтверждение оператора перед каждым вызовом.
   - Дополнительно параметр строки запроса `?toolsets=...` позволяет ограничить список подключаемых групп инструментов (`inbounds`, `clients`, `server`, `panel`).
3. **Двойной барьер целостности релиза `H05`:** даже с токеном `scope=admin` внутри MCP программно заблокированы любые действия по скачиванию, установке или обновлению бинарников `xray` и `x-ui` на диске (см. раздел 4).

---

## 2. Пошаговая инструкция подключения и работы

### Шаг 1. Узнайте локальный порт `<web_port>` и путь `<panel_path>` на сервере

Подключитесь к VPS по SSH и выполните штатную команду `info` либо прочитайте `layout` из `/var/lib/3xui-work-sun/preview-panel.json`:

```bash
# Сводная таблица сервера (показывает URL панели https://example.com/<panel_path>/ и статус сервисов):
sudo 3xui-work-sun info

# Точный вывод локального loopback-порта <web_port> и <panel_path> из состояния панели:
sudo python3 -c '
import json
d = json.load(open("/var/lib/3xui-work-sun/preview-panel.json"))["layout"]
print("web_port  :", d.get("web_port", 2053))
print("panel_path:", "/" + d["panel_path"].strip("/"))
'
```

Пример вывода:
```text
web_port  : 38419
panel_path: /console-0123456789abcdef
```
*(До запуска `security harden-endpoints` или на базовой раскладке `web_port` может быть равен `2053`; после рандомизации — случайному порту, например `38419`).*

---

### Шаг 2. Включите MCP в веб-интерфейсе и выпустите API-токен

1. Откройте веб-панель в браузере по вашему штатному адресу `https://example.com/console-0123456789abcdef/`.
2. Перейдите в меню **Настройки панели → Безопасность → вкладка «API Token» («API-токен»)** *(в английском интерфейсе: **Panel Settings → Security → API Token**)*.
3. Включите переключатель **«Сервер MCP»** (`MCP server` / `mcpEnable`) и нажмите **«Сохранить»** (`Save`) в верхней панели настроек.
4. Нажмите кнопку **`+ Новый токен`** (`+ New token`):
   - **Рекомендация по минимальным привилегиям:**
     - Если вам нужен только автоматический опрос статуса сервера, версий Xray и графиков нагрузки скриптами/мониторингом **через REST API**, начните с выпуска токена с областью **`Мониторинг` (`scope=monitor`)** — он гарантированно read-only на уровне HTTP-роутера.
     - Для подключения интерактивного **MCP-клиента** к `/panel/api/mcp` выпустите **отдельный именованный токен** (например, `mcp-laptop-session`) с областью **`Администратор` (`scope=admin`)** — его можно мгновенно выключить тумблером в строке токена сразу после завершения сессии с ИИ-агентом, не затрагивая другие интеграции.
5. **Сразу скопируйте сгенерированный токен** из модального окна — в открытом виде он показывается только один раз при создании.

---

### Шаг 3. Пробросьте локальный SSH-туннель на loopback

На вашей **локальной рабочей станции** откройте терминал и поднимите SSH port-forwarding строго на локальный интерфейс `127.0.0.1` (замените `<web_port>` на порт из Шага 1, например `38419` или `2053`, а `198.51.100.10` — на IP вашего VPS):

```bash
ssh -N -L 127.0.0.1:2053:127.0.0.1:<web_port> root@198.51.100.10
```

- Явная привязка `127.0.0.1:2053:...` гарантирует, что локальный порт `2053` доступен только процессам на вашем компьютере и не виден другим устройствам в локальной Wi-Fi/LAN сети.
- Флаг `-N` не открывает интерактивный shell на сервере. Держите это окно открытым на время работы с MCP (и закройте `Ctrl+C` по завершении).

Итоговый локальный URL MCP-эндпоинта для всех клиентов:
```text
http://127.0.0.1:2053/console-0123456789abcdef/panel/api/mcp
```

> [!TIP]
> **Фильтрация наборов инструментов (`?toolsets=...`) и корректный домен в ссылках (`X-Forwarded-Host`):**
> - Полный сервер экспортирует **44 инструмента**. Некоторые IDE (например, Cursor) ограничивают число инструментов одного MCP-сервера около ~40. Добавьте `?toolsets=inbounds,clients,server` к URL, чтобы загрузить только нужные группы (инструменты `call_api` и `get_openapi_spec` остаются доступны всегда).
> - Передача заголовков `"X-Forwarded-Host": "example.com"` и `"X-Forwarded-Proto": "https"` позволяет инструменту `get_client_links` формировать прямые клиентские ссылки с вашим публичным доменом `example.com`, а не с адресом туннеля `127.0.0.1:2053`.

---

### Шаг 4. Готовые примеры конфигурации для популярных MCP-клиентов

#### 4.1. Cursor (`.cursor/mcp.json` или `~/.cursor/mcp.json`)

```json
{
  "mcpServers": {
    "3xui-work-sun": {
      "type": "http",
      "url": "http://127.0.0.1:2053/console-0123456789abcdef/panel/api/mcp?toolsets=inbounds,clients,server",
      "headers": {
        "Authorization": "Bearer <ADMIN_API_TOKEN>",
        "X-Forwarded-Host": "example.com",
        "X-Forwarded-Proto": "https"
      }
    }
  }
}
```

#### 4.2. Claude Code (CLI и `.mcp.json`) и Claude Desktop

Добавление одной командой в **Claude Code**:
```bash
claude mcp add --transport http 3xui-work-sun \
  "http://127.0.0.1:2053/console-0123456789abcdef/panel/api/mcp" \
  --header "Authorization: Bearer <ADMIN_API_TOKEN>" \
  --header "X-Forwarded-Host: example.com" \
  --header "X-Forwarded-Proto: https"
```

Или декларативно в проектном `.mcp.json` (Claude Code):
```json
{
  "mcpServers": {
    "3xui-work-sun": {
      "type": "http",
      "url": "http://127.0.0.1:2053/console-0123456789abcdef/panel/api/mcp",
      "headers": {
        "Authorization": "Bearer <ADMIN_API_TOKEN>",
        "X-Forwarded-Host": "example.com",
        "X-Forwarded-Proto": "https"
      }
    }
  }
}
```

Для **Claude Desktop** (`claude_desktop_config.json`, локальный мост `mcp-remote` → Streamable HTTP на `127.0.0.1`):
```json
{
  "mcpServers": {
    "3xui-work-sun": {
      "command": "npx",
      "args": [
        "-y",
        "mcp-remote",
        "http://127.0.0.1:2053/console-0123456789abcdef/panel/api/mcp",
        "--header",
        "Authorization: Bearer ${XUI_MCP_TOKEN}",
        "--header",
        "X-Forwarded-Host: example.com"
      ],
      "env": {
        "XUI_MCP_TOKEN": "<ADMIN_API_TOKEN>"
      }
    }
  }
}
```

#### 4.3. OpenAI Codex CLI (`~/.codex/config.toml`)

Экспортируйте токен в переменную окружения `export XUI_MCP_TOKEN="<ADMIN_API_TOKEN>"` (чтобы не хранить токен на диске) и добавьте секцию в `~/.codex/config.toml`:

```toml
[mcp_servers.3xui_work_sun]
url = "http://127.0.0.1:2053/console-0123456789abcdef/panel/api/mcp"
bearer_token_env_var = "XUI_MCP_TOKEN"
http_headers = { "X-Forwarded-Host" = "example.com", "X-Forwarded-Proto" = "https" }
```

#### 4.4. Gemini CLI (`~/.gemini/settings.json`)

```json
{
  "mcpServers": {
    "3xui-work-sun": {
      "httpUrl": "http://127.0.0.1:2053/console-0123456789abcdef/panel/api/mcp",
      "headers": {
        "Authorization": "Bearer <ADMIN_API_TOKEN>",
        "X-Forwarded-Host": "example.com",
        "X-Forwarded-Proto": "https"
      }
    }
  }
}
```

---

### Шаг 5. Быстрая самопроверка (`curl`)

Выполните эти 4 проверки с локальной машины при активном SSH-туннеле, чтобы убедиться, что все 3 контура защиты работают штатно:

```bash
PANEL_PATH="console-0123456789abcdef"

# 1) Проверка WAN-изоляции Nginx: внешний адрес ОБЯЗАН вернуть HTTP 404 даже с валидным токеном!
curl -sS -o /dev/null -w "WAN Nginx status: %{http_code}\n" \
  -X POST "https://example.com/${PANEL_PATH}/panel/api/mcp" \
  -H "Authorization: Bearer <ADMIN_API_TOKEN>" \
  -H "Content-Type: application/json" \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}'
# Ожидается: WAN Nginx status: 404

# 2) Проверка аутентификации в туннеле:
#    - без заголовка Authorization панель маскирует маршрут под HTTP 404;
#    - с неверным/выключенным Bearer-токеном возвращает HTTP 401;
#    - с ограниченным токеном scope=monitor на /mcp возвращает HTTP 403 (а на GET /server/status — 200).
curl -sS -o /dev/null -w "No token status : %{http_code}\n" \
  -X POST "http://127.0.0.1:2053/${PANEL_PATH}/panel/api/mcp"
# Ожидается: No token status : 404

curl -sS -o /dev/null -w "Bad token status: %{http_code}\n" \
  -X POST "http://127.0.0.1:2053/${PANEL_PATH}/panel/api/mcp" \
  -H "Authorization: Bearer <INVALID_TOKEN>"
# Ожидается: Bad token status: 401

curl -sS -o /dev/null -w "Monitor on /mcp : %{http_code}\n" \
  -X POST "http://127.0.0.1:2053/${PANEL_PATH}/panel/api/mcp" \
  -H "Authorization: Bearer <MONITOR_API_TOKEN>"
# Ожидается: Monitor on /mcp : 403

# 3) Проверка рабочего JSON-RPC рукопожатия MCP (initialize) с токеном scope=admin -> HTTP 200:
curl -sS -X POST "http://127.0.0.1:2053/${PANEL_PATH}/panel/api/mcp" \
  -H "Authorization: Bearer <ADMIN_API_TOKEN>" \
  -H "Content-Type: application/json" \
  -H "Accept: application/json, text/event-stream" \
  -d '{
    "jsonrpc": "2.0",
    "id": 1,
    "method": "initialize",
    "params": {
      "protocolVersion": "2025-03-26",
      "capabilities": {},
      "clientInfo": { "name": "curl-check", "version": "1.0.0" }
    }
  }'
# Ожидается HTTP 200 и JSON с "serverInfo":{"name":"3x-ui","version":"3.12.0-work-sun"}
```

---

## 3. Справочник инструментов MCP (`44` инструмента)

Все инструменты распределены по 4 наборам (`toolsets`: `inbounds`, `clients`, `server`, `panel`) плюс 2 базовых инструмента (`get_openapi_spec`, `call_api`), доступных всегда. Каждый вызов MCP фиксируется в аудит-логе панели строкой `MCP tool request: <METHOD> <PATH> -> <STATUS> (from <REMOTE_ADDR>)`.

> [!NOTE]
> В значениях трафика (`totalGB`, `add_bytes`) панель использует **байты** (`0` = без лимита), а во временных метках (`expiryTime`) — **Unix миллисекунды** (`0` = бессрочно). Клиент идентифицируется по своему уникальному `email`.

### 3.1. Read-Only инструменты (`readOnlyHint: true` — 19 инструментов)

Рекомендуются для автоматического разрешения (auto-approve) в настройках вашего MCP-клиента:

| Набор (`toolset`) | Инструмент | Основные аргументы | Внутренний маршрут `/panel/api` и назначение |
|---|---|---|---|
| *(всегда вкл)* | `get_openapi_spec` | `prefix?` (напр. `"/clients/add"`) | `GET /openapi.json` — индекс всех маршрутов панели или полная OpenAPI-схема конкретного маршрута (бюджет 32 KiB) |
| `inbounds` | `list_inbounds` | `view?`: `"brief"` *(по умолч.)*, `"slim"`, `"full"` | `GET /inbounds/{options,list/slim,list}` — компактный список ID, тегов, портов и протоколов инбаундов (`full` включает секреты клиентов) |
| `inbounds` | `get_inbound` | `inbound_id` | `GET /inbounds/get/:id` — полные настройки одного инбаунда (`settings`, `streamSettings`, `sniffing`, клиенты, трафик) |
| `clients` | `list_clients` | `page?`, `page_size?`, `search?`, `filter?`, `protocol?`, `inbound_ids?`, `group?`, `sort?`, `order?` | `GET /clients/list/paged` — постраничный поиск клиентов со сводной статистикой панели (`filter`: `active,deactive,depleted,expiring,online`) |
| `clients` | `get_client` | Ровно один из: `email`, `sub_id` или `tg_id` | `GET /clients/get/...` — карточка клиента, привязанные `inboundIds` и израсходованный трафик |
| `clients` | `get_client_links` | Ровно один из: `email` или `sub_id` | `GET /clients/{links,subLinks}/...` — прямые URI-ссылки (`vless://`, `hysteria2://`, `tt://?`...) по `email` или URL подписок по `sub_id` |
| `clients` | `get_client_activity` | `kind`: `"online"`, `"last_online"`, `"ips"`, `"hwids"`; `email?` | `POST /clients/{onlines,lastOnline,ips/:email,hwids/:email}` — кто онлайн сейчас, время последнего входа, IP-лог и HWID-устройства |
| `clients` | `list_client_groups` | — | `GET /clients/groups` — список групп клиентов и количество участников в каждой |
| `server` | `get_server_status` | — | `GET /server/status` — CPU, RAM, диск, сеть, `load average`, `uptime`, состояние и версия `xray-core` (`v26.11.9`) |
| `server` | `list_xray_versions` | — | `GET /server/getXrayVersion` — справочные метаданные версий Xray *(установка через MCP отключена контрактом H05)* |
| `server` | `get_logs` | `source`: `"panel"` \| `"xray"`; `count?` (`100`), `level?`, `syslog?`, `filter?`, `hide_direct?`, `hide_blocked?`, `hide_proxy?` | `POST /server/{logs,xraylogs}/:count` — последние строки логов панели/systemd или access-лога Xray; **изолированы тегами `<untrusted-log-data>` (`openWorldHint: true`)** |
| `server` | `get_xray_config` | `kind`: `"running"`, `"template"` или `"default"` | `GET /server/getConfigJson`, `POST /xray/`, `GET /xray/getDefaultJsonConfig` — текущий `config.json` или редактируемый шаблон |
| `server` | `get_outbounds_traffic` | — | `GET /xray/getOutboundsTraffic` — счётчики отправленного и принятого трафика по каждому тегу аутбаунда |
| `server` | `test_outbounds` | `outbounds` (до 50), `all_outbounds?`, `mode?` (`"tcp"` \| `"real"` \| `""`) | `POST /xray/testOutbounds` — замер задержки и проверка связности аутбаундов через изолированный временный процесс Xray |
| `server` | `generate_credentials` | `kind`: `"uuid"`, `"x25519"`, `"mldsa65"`, `"mlkem768"`, `"vless_enc"`, `"ech"` (+ `sni`) | `GET/POST /server/getNew*` — криптографическая генерация свежих UUID, ключей REALITY X25519, PQ-ключей или ECH без записи в БД |
| `panel` | `list_nodes` | — | `GET /nodes/list` — дерево подключённых удалённых узлов со статусом и счётчиками |
| `panel` | `get_node` | `id` | `GET /nodes/get/:id` — настройки узла (`apiToken` скрыт как write-only) |
| `panel` | `list_hosts` | `inbound_id?` | `GET /hosts/list` или `/hosts/byInbound/:id` — группы хостов и переопределения адресов/TLS для подписок |
| `panel` | `get_settings` | — | `POST /setting/all` — все настройки панели (пароли/токены скрыты флагами `has*`) |

---

### 3.2. Write / Additive / Destructive инструменты (`25` инструментов, требуют `scope=admin`)

Рекомендуется оставлять **ручное подтверждение оператором** в UI вашего MCP-клиента:

| Набор (`toolset`) | Инструмент | Режим мутации | Назначение и важные инварианты |
|---|---|---|---|
| *(всегда вкл)* | `call_api` | Произвольный API-вызов (`destructive`) | Вызов любого маршрута `/panel/api/<path>` (`GET`/`POST`/`PUT`/`DELETE`), для которого нет отдельного инструмента (например, чтение `/cascade/status`). **Защищён от обхода `/mcp` и барьером H05** |
| `inbounds` | `save_inbound` | **Full replace** (`destructive`) | Создаёт (`inbound_id` не задан) или **целиком заменяет** инбаунд (`POST /inbounds/update/:id`). Перед редактированием всегда вызывайте `get_inbound` и отправляйте полный объект |
| `inbounds` | `set_inbound_enabled` | Точечное переключение (`destructive`) | Включает или выключает инбаунд (`POST /inbounds/setEnable/:id`) без риска сбросить его настройки |
| `inbounds` | `reset_inbound_traffic` | Сброс счётчиков (`destructive`) | Обнуляет `up`/`down` одного инбаунда (`inbound_id`) или всех сразу (`all: true`) |
| `inbounds` | `delete_inbounds` | Необратимое удаление (`destructive`) | Удаляет один или несколько инбаундов (`inbound_ids`) вместе с записями трафика их клиентов |
| `clients` | `save_client` | **Partial update** / Create (`destructive`) | Создаёт клиента на `inbound_ids` (если `email` верхнего уровня не задан) или **обновляет только переданные поля** существующего клиента (`POST /clients/update/:email`). На `VLESS Vision` (включая `testseed`), `WireGuard` и `AmneziaWG 3.1` применяется **безобрывно (in-place)** без сброса активных сессий других пиров |
| `clients` | `bulk_create_clients` | Массовое создание (`additive`) | Пакетное создание списка клиентов (`POST /clients/bulkCreate`) с привязкой каждого к своим `inbound_ids` |
| `clients` | `adjust_clients` | Продление квот/сроков (`destructive`) | Безопасное продление/уменьшение срока (`add_days`), квоты (`add_bytes`), изменение `flow` или лимита устройств (`limit_hwid`) для списка `emails` без перезаписи остальных полей |
| `clients` | `set_client_inbounds` | Привязка к инбаундам (`destructive`) | Подключает (`action: "attach"`) или отключает (`action: "detach"`) существующих клиентов на выбранных `inbound_ids` с сохранением их UUID/паролей |
| `clients` | `set_clients_enabled` | Вкл/выкл клиентов (`destructive`) | Массово включает или отключает клиентов (`emails`) на всех их инбаундах |
| `clients` | `set_clients_group` | Группировка (`destructive`) | Перемещает клиентов в группу `group` (или убирает из группы при пустом значении) |
| `clients` | `reset_client_traffic` | Сброс трафика (`destructive`) | Обнуляет счётчики трафика выбранных `emails` или всех клиентов панели (`all: true`) |
| `clients` | `delete_clients` | Необратимое удаление (`destructive`) | Удаляет клиентов ровно в одном режиме: по списку `emails` (опционально `keep_traffic: true`), всех исчерпавших лимит/срок (`depleted: true`) или осиротевших (`orphans: true`) |
| `server` | `manage_xray` | Управление процессом (`destructive`) | `action: "restart"` или `"stop"` (активные соединения Xray прервутся). **`action: "install"` заблокирован контрактом H05!** |
| `server` | `update_xray_template` | **Full replace** шаблона (`destructive`) | Полностью заменяет шаблон конфигурации Xray (`POST /xray/update`, начинайте с `get_xray_config(kind="template")` и сохраняйте `outbound_test_url`) |
| `server` | `manage_vpn_outbound` | Внешние VPN-аутбаунды (`destructive`) | Управление интеграциями `warp`, `nord` или `pia` (`/xray/<provider>/<action>`) |
| `panel` | `probe_node` | Проверка узла (`additive`) | Живая проверка доступности удалённого узла (`POST /nodes/probe/:id`) с обновлением статуса |
| `panel` | `save_node` / `delete_node` | **Full replace** / Delete (`destructive`) | Добавление/обновление (`get_node` → `save_node`) или удаление удалённого узла |
| `panel` | `save_host_group` / `delete_host_group` | **Full replace** / Delete (`destructive`) | Добавление/обновление (`list_hosts` → `save_host_group`) или удаление группы хостов подписок |
| `panel` | `update_settings` | **Full replace** настроек (`destructive`) | Полная замена объекта настроек из `get_settings` (`POST /setting/update`) |
| `panel` | `restart_panel` | Рестарт панели (`destructive`) | Перезапускает веб-панель через 3 секунды (`POST /setting/restartPanel`) |
| `panel` | `test_notifier` | Тест уведомлений (`additive`) | Отправляет тестовое сообщение в `smtp`, `telegram` или `discord` |
| `panel` | `backup_to_telegram` | Бэкап в Telegram (`additive`) | Отправляет резервную копию БД администраторам настроенного Telegram-бота |

---

### 3.3. Типовые практические запросы к ИИ-агенту

1. **Полная read-only диагностика сервера и инбаундов:**
   > *«Проверь состояние сервера (`get_server_status`), выведи краткую таблицу всех инбаундов (`list_inbounds` в режиме `brief`), покажи кто сейчас онлайн (`get_client_activity` `online`) и проверь последние 50 строк лога панели уровня `warning` и выше (`get_logs`).»*
2. **Поиск клиента и выдача готовых ссылок подписки:**
   > *«Найди клиента по подстроке `alice` (`list_clients`), покажи его остаток трафика, привязанные инбаунды (`get_client`) и выведи его URL подписки по `subId` и прямые ссылки (`get_client_links`).»*
3. **Безобрывное создание клиента сразу на VLESS, WireGuard, AmneziaWG и TrustTunnel:**
   > *«Найди ID всех активных стартовых IPv4-инбаундов (`list_inbounds`), создай нового клиента `dev-laptop` с лимитом 100 ГБ и сроком на 30 дней (`save_client`) без перезапуска Xray, затем верни его ссылку подписки.»*
4. **Продление квоты и проверка каскада без риска сброса настроек:**
   > *«Добавь клиенту `dev-laptop` ещё 30 дней и 50 ГБ трафика через `adjust_clients`, а также проверь текущий статус каскада через `get_openapi_spec(prefix="/cascade")` и `call_api` `GET /cascade/status`.»*

---

## 4. Ограничения контракта `H05` и правила безопасности эксплуатации

### 4.1. Жёстко заблокированные в MCP операции (`H05 Release Integrity`)

В `3xui-work-sun` целостность всех бинарных компонентов (`panel/x-ui`, `xray-linux-*`, `openvpn-errorfree`, `trusttunnel-endpoint`, `amneziawg-go`) защищена контрактом **`H05`** (`release-manifest.json` + подпись `Ed25519`). Чтобы исключить подмену подписанных бинарников на диске через ИИ-агента или ошибку галлюцинации модели, в коде `panel-src/internal/web/mcp/` установлен **двойной программный запрет** (включая защиту от регистровых вариаций и URL `%`-кодирования в `cleanAPIPath`):

| Заблокированный вызов в MCP | Текст отказа MCP | Чем выполнять штатно на сервере (по SSH) |
|---|---|---|
| `manage_xray(action="install", ...)` | `xray binary installation via MCP is disabled by 3xui-work-sun H05 release integrity contract` | `sudo 3xui-work-sun core status` / `sudo 3xui-work-sun core switch jolymmiles-h2flow` / `sudo 3xui-work-sun core update` |
| `call_api` → `/server/installXray/*` | `binary installation/update routes are disabled via MCP by 3xui-work-sun H05 release integrity contract` | `sudo 3xui-work-sun core update` или `sudo 3xui-work-sun core rollback` |
| `call_api` → `/server/updatePanel*` | `binary installation/update routes are disabled via MCP by 3xui-work-sun H05 release integrity contract` | `curl -fsSL https://raw.githubusercontent.com/greatxof/3xui-work-sun/main/quick-install.sh \| sudo bash -s -- --upgrade --version v1.14.0` |
| `call_api` → `/server/setUpdateChannel*` | `binary installation/update routes are disabled via MCP by 3xui-work-sun H05 release integrity contract` | Пиннинг подписанного тега `--version vX.Y.Z` или откат `sudo 3xui-work-sun rollback --yes` |

---

### 4.2. Обязательные правила эксплуатационной гигиены

1. **Никогда не удаляйте `Nginx WAN 404 Guard` ради прямого доступа без SSH:**
   - Не убирайте строки `location = /<panel_path>/panel/api/mcp { return 404; }` из `/etc/nginx/conf.d/3xui-work-sun-preview.conf` и не пробрасывайте `<web_port>` наружу в `nftables`/`ufw`. Публикация MCP в открытый интернет превращает любой утёкший Bearer-токен в полный удалённый контроль над инбаундами и клиентами без 2FA и IP rate-limit логина.
2. **Разделяйте токены и ограничивайте автовыполнение в клиенте:**
   - Для внешних скриптов мониторинга здоровья сервера всегда используйте токен со **`scope=monitor`** (REST `GET /panel/api/server/status`).
   - Для MCP создавайте отдельный токен (`scope=admin`), подключайте только нужные наборы через `?toolsets=inbounds,clients,server` и никогда не включайте в IDE режим «Auto-approve all / YOLO» для `destructive` инструментов (`delete_inbounds`, `delete_clients`, `update_settings`, `update_xray_template`).
3. **Закрывайте SSH-туннель и выключайте `mcpEnable` между сессиями:**
   - Когда активная работа с ИИ-агентом завершена, завершите процесс `ssh -N -L ...` и выключите тумблер отдельного MCP-токена (или сам переключатель **«Сервер MCP»**) во вкладке **`Настройки панели → Безопасность → API-токен`**.
4. **Учитывайте защиту от косвенного Prompt Injection при чтении логов (`<untrusted-log-data>`):**
   - Логи панели и Xray содержат данные, контролируемые внешними неаутентифицированными отправителями (например, специально сформированный `username` при неудачной попытке логина или произвольный `SNI` / `User-Agent`).
   - Инструмент `get_logs` помечен аннотацией `openWorldHint: true`, автоматически вырезает поддельные закрывающие теги (`[removed fence tag]`) и оборачивает весь вывод в защитный контейнер `<untrusted-log-data>...</untrusted-log-data>`. Никогда не подтверждайте мутирующие вызовы инструментов, если ИИ-агент инициировал их сразу после чтения подозрительных инструкций внутри логов.
