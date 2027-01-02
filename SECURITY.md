# SECURITY.md — Политика Безопасности Проекта `3xui-work-sun`

Настоящий документ определяет обязательную политику безопасности, правила обращения с секретами, регламент криптографического подписания коммитов и релизов, а также порядок проверки и реагирования на инциденты. Главный координационный документ проекта — [GEMINI.md](GEMINI.md).

---

## 1. Политика безопасности и архитектурные инварианты

1. **Криптографическая верификация релизов (`Ed25519` + `SHA-256`):**
   - Каждый релиз сопровождается каноническим манифестом `release-manifest.json` и отсоединённой 64-байтовой подписью `release-manifest.json.sig`.
   - Публичный ключ проверки закоммичен в репозитории: [configs/release/release-signing-pub.pem](configs/release/release-signing-pub.pem).
   - Установщик (`quick-install.sh`, `release/universal_installer.py`) и оркестратор обновлений (`release/safe_updater.py`, `H04`) работают в режиме **fail-closed**: до любой модификации системы проверяются подпись `Ed25519`, контрольные суммы `SHA-256` всех бинарных артефактов и заголовки `ELF64` (`amd64` / `arm64`).
2. **Сетевая и протокольная изоляция:**
   - `WIREGUARD` (`UDP 51820`, `10.89.8.0/24`) и `AMNEZIAWG-3.1` (`UDP 29177`, `10.88.32.0/24`, `HeaderProtectionKey`, `kernelMode: false`) полностью изолированы по портам, ключам, подсетям и владельцам сокетов.
   - Выделенные IPv6-инбаунды (`20443/tcp`, `20444/tcp`, `21194/udp`, `21195/tcp`, `28444/tcp+udp`) привязываются строго к глобальному IPv6-адресу хоста без перехвата IPv4-сокетов.
   - `TrustTunnel` (ТСПУ-матрица `28443/tcp`, `28445/tcp+udp`, `28446/tcp`, loopback `127.0.0.1:19445` за `Nginx :443 ssl_preread`, IPv6 `28444/tcp+udp`) принудительно выставляет `allow_private_network_connections = false` (защита от SSRF в локальную сеть сервера), биндит `[metrics]` строго на loopback `127.0.0.1:<19870+id>`, открывает во внешнем фаерволе (`nftables` + аддитивно `ufw`, если активен) только реально слушаемые протоколы (`tcp`/`udp`/`tcp+udp`, никогда не открывая loopback `:19445`), проверяет `custom-pem` пары через `tls.X509KeyPair`, сохраняет `skip_verification = false` с пинингом DER/PEM, хранит конфиги в `/etc/x-ui/trusttunnel/instance-<id>/` с правами `0700`/`0600`, экранирует все строки TOML, не логирует пароли/`tt://?` ссылки и автоматически вычищает осиротевшие каталоги/правила при удалении инбаунда или в `Reconcile()`.
   - Сервис `3xui-work-sun.service` запускается под `ProtectSystem=full`, `NoNewPrivileges=true`, `ProtectHome=true`, `PrivateTmp=true`, `UMask=0077` с `ReadWritePaths=-/etc/x-ui/openvpn -/etc/x-ui/trusttunnel -/etc/3xui-work-sun -/etc/nginx/conf.d -/etc/nginx/modules-enabled -/etc/nftables.d -/etc/ufw -/etc/systemd/system -/run -/var/lib/3xui-work-sun -/var/log/3xui-work-sun`, обеспечивая совместимость с AppArmor и `ufw` на Ubuntu 24.04/26.04 LTS.
   - Не-443 TCP-порты REALITY (`8443`, `9443`, `10443`), каскадные XHTTP-слушатели (`127.0.0.1:(19446+slot)`) и каскадные SOCKS5-мосты TrustTunnel TT-B (`127.0.0.1:(62900+id)` с `auth: "password"`) по умолчанию закрыты на loopback (`127.0.0.1`) за единым контуром `:443`.
   - В `Nginx` принудительно включены: `autoindex off`, блокировка скрытых файлов (`location ~ (^|/)\. { return 404; }`), **Stealth Panel Gate (`v1.15.0`, `ADR-029`)** — закрытие панели на `404` без валидной cookie (вход через `/auth/login?<K>=<V>` → `Set-Cookie: <CNAME>=<CVAL>; Path=/<panel_segment>; HttpOnly; Secure; SameSite=Lax`, 4 независимых 16-символьных Base62-секрета в `0600`-сниппетах `/etc/3xui-work-sun/panel-gate-{http,server}.conf` и `/var/lib/3xui-work-sun/panel-gate.json`), блокировка внешнего доступа к MCP (`location = /<panel_path>/panel/api/mcp { return 404; }` и `location ^~ /<panel_path>/panel/api/mcp/ { return 404; }` с наивысшим приоритетом даже при валидной stealth-cookie), `421 Misdirected Request` при рассинхронизации TLS SNI и заголовка `Host`, `Referrer-Policy: no-referrer` и `Cache-Control: no-store` на маршрутах подписок и `@panel_gate_knock`, `404` на корне домена подписок.
3. **Hardening панели `x-ui` (`v1.14.0`, `ADR-028`), файловая безопасность, защита от инъекций и SSRF:**
   - Авторизация и сессии: однократная ротация ключа сессий (`SessionSecretRotation`), принудительный `s.Clear()` при логине и атомарная инвалидация по `LOGIN_EPOCH`, IP-лимитер логина с `inFlight` и ограничениями размера полей (`16 KiB` / `256 B`), валидация 2FA TOTP, строгая проверка WebSocket `Origin` с учётом `X-Forwarded-Proto: https` и порта, лимитированный слушатель `NewLimitListener(2048, 256)` и бюджеты DoS (`128 MiB` / `60s` idle на `installGeofiles`, `8 MiB` на ответ подписки, права `0600` для загружаемых файлов).
   - Opt-in MCP (`/panel/api/mcp`): по умолчанию отключён (`mcpEnable = "false"`, `404 Not Found`), заблокирован в WAN на уровне Nginx (включая авто-инъекцию при `--upgrade`) и защищён двойным H05-барьером (`manage_xray(action="install")` и маршруты `/server/installXray/*`, `/server/updatePanel*`, `/server/setUpdateChannel*` в `call_api` жёстко отклоняются, чтобы исключить обход Ed25519-манифеста).
   - Конфигурации, журналы транзакций и база `x-ui.db` создаются с правами `0600` / `0700`, флагами `O_CREAT|O_EXCL|O_NOFOLLOW` и защитой от симлинк-атак и Zip Slip через `release/path_safety.py` (`safe_confined_path`).
   - Вызовы системных утилит (`ss`, `nft`, `ip`, `systemctl`, `openssl`) выполняются списками аргументов без shell-интерполяции и со строгой валидацией портов и `ipaddress`.
   - Синхронизация внешних правил (`roscomvpn-routing`, `Multi-VPS Aggregator`, `external_subscription`, `outbound_subscription`) проходит SSRF-фильтрацию целевых адресов (`internal/util/netsafe`, включая нормализацию legacy IPv4 и ограничение глубины цепочек).

---

## 2. Правила работы с секретами (что можно и что нельзя)

### Строго ЗАПРЕЩЕНО коммитить, логировать или записывать в `.md` / код / тесты:
- Приватные ключи любого типа (Ed25519 ключи релиза, SSH-ключи `id_rsa` / `id_ed25519`, GPG-ключи, TLS `privkey.pem`, WireGuard / AmneziaWG / REALITY / OpenVPN приватные ключи) и любые блоки приватных PEM-заголовков;
- Токены и учётные данные (`GH_TOKEN`, `GITHUB_TOKEN`, `SONAR_TOKEN`, OAuth/Bearer токены, API-ключи панели, пароли администраторов, cookie сессий);
- Файлы окружения `.env`, `.env.*` (кроме обезличенного `.env.example` без реальных значений);
- Содержимое системных каталогов ключей (`~/.ssh/`, `~/.gnupg/`, хранилищ сертификатов ОС);
- Бинарные базы SQLite (`*.db`, `*.db-wal`, `*.db-shm`, `*.sqlite`), клиентские профили `*.ovpn`, `*trusttunnel*.toml`, `TT-*.toml`, `tt-*.toml`, `*.uri`, `*.link` и архивы бэкапов;
- Реальные IP-адреса, домены боевых VPS, закрытые пути админ-панели (`console-...`) и локальные пути рабочих станций разработчиков/агентов (например пути домашнего каталога ОС).

### Разрешено хранить в репозитории:
- Публичный ключ проверки подписи релизов: [configs/release/release-signing-pub.pem](configs/release/release-signing-pub.pem);
- Названия переменных окружения и пути расположения секретов на целевом сервере **без их значений**;
- Документационные и тестовые примеры строго на базе зарезервированных RFC-заглушек:
  - Домены (RFC 2606): `example.com`, `sub.example.com`, `vpn.example.com`
  - IPv4 (RFC 5737 TEST-NET-2): `198.51.100.10`
  - IPv6 (RFC 3849): `2001:db8::10`
  - Разрешённая тестовая фикстура пути консоли: `console-0123456789abcdef`

---

## 3. Где хранятся реальные секреты (без значений)

| Категория секрета | Место хранения (только расположение) | Назначение и защита |
|---|---|---|
| Приватный ключ подписи релизов (`Ed25519`) | Внешнее оффлайн-хранилище владельца релиза **строго вне дерева репозитория** | Передаётся локально через `--sign-key` в `scripts/generate_release_manifest.py`; `release_contract.py` программно блокирует ключи внутри репозитория |
| Ключ подписания Git-коммитов и тегов (SSH / GPG) | Системный профиль разработчика (`~/.ssh/` или `~/.gnupg/` + SSH/GPG agent ОС) | Используется Git при `git commit` и `git tag`; публичная часть загружена в GitHub Signing Keys |
| Токен `SonarQube Cloud` | Системное хранилище учётных данных ОС (`OS Keychain` через `sonar auth login`) и GitHub Organization/Repo Secrets | Аутентификация `sonarqube-cli` и облачного анализатора без записи токена в файлы проекта |
| Токен публикации GitHub Releases (`GITHUB_TOKEN`) | Эфемерный токен GitHub Actions (`secrets.GITHUB_TOKEN`) в job `publish-release` | Выдаётся автоматически только на время публикации тега `v*` с минимальными правами `contents: write` |
| Учётные данные, карточка доступа и база панели на боевом VPS | `/var/lib/3xui-work-sun/x-ui.db`, `/var/lib/3xui-work-sun/preview-panel.json`, `/var/lib/3xui-work-sun/panel-gate.json`, `/etc/3xui-work-sun/panel-gate-{http,server}.conf`, `/root/3xui-work-sun-access.txt` | Права `0600` (`0700` на `/etc/3xui-work-sun`), владелец `root:root`; ротация gate-секретов через `sudo 3xui-work-sun security panel-gate rotate` мгновенно инвалидирует все браузерные cookie без рестарта `x-ui` (карточка удаляется при `uninstall.sh --purge-data`) |
| Серверная PKI и `tls-crypt` ключи OpenVPN на VPS | `/etc/x-ui/openvpn/` и стартовый профиль `/root/starter-openvpn.ovpn` | Права `0600` на закрытые ключи и `.ovpn`, владелец `root:root` |
| Конфиги, учётные данные и сертификаты TrustTunnel на VPS | `/etc/x-ui/trusttunnel/instance-<id>/` и стартовый профиль `/root/starter-trusttunnel.toml` | Права `0700` на каталог инстанса, `0600` на `.toml`/ключи, владелец `root:root` |
| Конфигурация и бандл Multi-Exit каскада (`Entry → Exit`) на VPS | `/etc/3xui-work-sun/cascade-exit.json` (`cascade-state-v3`), `/var/lib/3xui-work-sun/cascade.lock`, `/root/exit-cascade-bundle.json`, `/var/lib/3xui-work-sun/cascade-trusttunnel/*.toml` | Права `0700` на каталог, `0600` (`O_CREAT\|O_EXCL\|O_NOFOLLOW`), владелец `root:root`; секреты никогда не выводятся в `cascade status`, `/panel/api/cascade/*` и `argv` (передача через `stdin` `--bundle -`); экспорт бандла через `/panel/api/cascade/export-bundle` использует `Cache-Control: no-store` и одноразовый `0600` файл с `defer os.Remove`; при `uninstall.sh --purge-data` все бандлы `/root/{exit,de}-cascade-bundle.json` гарантированно удаляются |
| Состояние, сниппеты и бандлы обратного туннеля (`Reverse Tunnel`, `v1.16.0`) | `/var/lib/3xui-work-sun/reverse-tunnel.json` (+ `.integrity.json`), `/var/lib/3xui-work-sun/reverse.lock`, `/var/lib/3xui-work-sun/reverse-bridge-state.json` (+ `.integrity.json`), `/etc/3xui-work-sun/reverse-server.conf`, `/etc/3xui-work-sun/reverse-bridge.json`, `/root/reverse-bridge-<slug>/*` | Права `0700` на каталоги, `0600` на JSON/сниппеты/бандлы (`O_CREAT\|O_EXCL\|O_NOFOLLOW`, целостность `_integrity` + sidecar); `reverse status` маскирует `UUID`, `shortId`, `privateKey` и внутренние XHTTP-пути; передача бандла поддерживает `stdin` (`--bundle -`); при `uninstall.sh --purge-data` стейт, сервис моста и бандлы `/root/reverse-bridge-*` полностью удаляются |
| TLS-сертификаты Let's Encrypt на VPS | `/var/lib/3xui-preview-acme/` | Управляются ACME-модулем, закрытые ключи доступны только `root` |

---

## 4. Правила подписания коммитов и релизов (SSH / GPG)

В проекте применяется обязательное криптографическое подписание Git-коммитов и релизных тегов:

1. **Настройка SSH-подписания Git (рекомендуемый стандарт проекта):**
   ```bash
   git config gpg.format ssh
   git config user.signingkey ~/.ssh/<your_public_signing_key>.pub
   git config commit.gpgsign true
   git config tag.gpgsign true
   ```
   - Приватный ключ никогда не копируется в проект и остаётся в `~/.ssh/` под защитой `ssh-agent` ОС.
   - Для локальной проверки подписей `git log --show-signature` настройте вне репозитория файл доверенных публичных ключей:
     ```bash
     git config --global gpg.ssh.allowedSignersFile ~/.ssh/allowed_signers
     ```
2. **Альтернативная настройка GPG-подписания:**
   ```bash
   git config gpg.format openpgp
   git config user.signingkey <GPG_PUBLIC_KEY_ID>
   git config commit.gpgsign true
   git config tag.gpgsign true
   ```
3. **Подписание манифеста релиза (`H05`):**
   - Выполняется только внешним приватным ключом Ed25519, расположенным вне каталога репозитория (подробная процедура приведена в [DEPLOY.md](DEPLOY.md)).
   - Проверка подписи выполняется открытым ключом `configs/release/release-signing-pub.pem`:
     ```bash
     python3 scripts/verify_release_consistency.py --local --require-signature
     ```

---

## 5. Как проверять безопасность

Запускайте следующие проверки локально перед каждым коммитом и перед передачей смены:

```bash
# 1. Полное сканирование рабочего дерева на секреты, приватные заголовки, БД, пути ОС и CRLF:
python3 scripts/secret_scan.py --root .

# 2. Сканирование только подготовленного git-индекса (staged files):
python3 scripts/secret_scan.py --root . --staged

# 3. Сканирование с дополнительным внешним списком запрещённых доменов/IP (файл вне репо):
python3 scripts/secret_scan.py --root . --denylist-file /path/outside/repo/denylist.txt

# 4. Запуск автотестов безопасности и санитизации конфигурации Nginx:
python3 -m unittest discover -s tests/security -p "test_*.py" -v

# 5. Верификация Ed25519-подписи манифеста и целостности артефактов:
python3 scripts/verify_release_consistency.py --local --require-signature

# 6. Аудит зависимостей фронтенда и статический анализ SonarQube Cloud:
cd panel-src/frontend && npm audit --omit=dev --audit-level=high
sonar list issues -p greatxof_3xui-work-sun --branch main --new-code --statuses OPEN,CONFIRMED --format toon
```

---

## 6. Действия при обнаружении уязвимости или утечки секрета

### 6.1. При обнаружении уязвимости в коде
1. **Не публикуйте** рабочие эксплойты, дампы баз, реальные IP/домены или URL подписок в открытых GitHub Issues или Pull Requests.
2. Передайте описание уязвимости владельцу репозитория через закрытый канал (**GitHub Private Security Advisory** на вкладке `Security -> Advisories` репозитория `greatxof/3xui-work-sun`).
3. Подготовьте исправление с обязательным регрессионным тестом в `tests/security/` или `tests/release/`, убедитесь в прохождении `SonarQube Cloud` и выпустите подписанный патч-релиз.

### 6.2. При подозрении на утечку секрета или ключа
1. **Считайте скомпрометированный секрет недействительным немедленно** — простого удаления файла новым коммитом недостаточно.
2. **Немедленно отзовите и перевыпустите секрет:**
   - Токен GitHub / SonarCloud — отозвать в веб-консоли провайдера и выпустить новый в OS Keychain / Secrets.
   - SSH / GPG ключ разработчика — удалить из GitHub Settings (`SSH and GPG keys`), сгенерировать новую пару.
   - Учётные данные панели / пути эндпоинтов на VPS — сменить пароль/API-токен и выполнить `sudo 3xui-work-sun security harden-endpoints` для ротации `webPort`, `subPath`, `subJsonPath`.
   - Приватный ключ подписи релизов Ed25519 — сгенерировать новую пару вне репозитория, обновить `configs/release/release-signing-pub.pem`, переподписать актуальный манифест и выпустить экстренный релиз.
3. **Очистите историю Git** (при попадании секрета в историю коммитов) с помощью `git filter-repo` по согласованию с владельцем репозитория и повторно прогоните `python3 scripts/secret_scan.py --root .`.

---

## 7. Инварианты безопасности каскада v2/v3, `--uninstall` и `--version` (`ADR-022` / `ADR-023` / `ADR-024`)

- **Loopback SOCKS5 Bridge (`CASCADE-<SLUG>-TRUSTTUNNEL`):** Xray SOCKS5-инбаунд на `127.0.0.1:(62900+id)` всегда требует `auth: "password"` (активные клиенты TrustTunnel или случайный 32-байтный hex-страж), исключая доступ непривилегированных локальных процессов к выходу каскада.
- **Транзакционный откат (`CascadeTransaction`):** staging-снимки (`x-ui.db`, конфиги Nginx/Xray, `cascade-exit.json`) создаются строго в `/var/lib/3xui-work-sun/.cascade-tx-<id>/` с правами `0700` и удаляются сразу после коммита/отката.
- **Безопасное полное удаление (`--uninstall` / `3xui-work-sun uninstall --full` / `uninstall.sh --dry-run`):** в неинтерактивной оболочке без `--yes` удаление fail-closed отклоняется; каталог `/var/lib/3xui-preview-acme` сохраняется по умолчанию (удаляется только с явным `--purge-acme`); при удалении зачищаются все таблицы `nftables` (`inet xui_work_sun`, `inet xui_work_sun_hy2`, `inet xui_trusttunnel`, `inet xui_trusttunnel_relay`, `inet xui_openvpn`, `ip/ip6 xui_openvpn_nat`, динамические `inet xui_awg*`), интерфейсы `xui-awg*`, `/etc/x-ui` (включая `node_token_key.json`) и `/root/{exit,de}-cascade-bundle.json`.
- **Fail-closed пиннинг версий (`--version <tag>`):** код скачивается строго с `refs/tags/<tag>.tar.gz` (без fallback в `main`), проверяется Ed25519-подпись `release-manifest.json.sig`, `releaseStatus == "RELEASED"`, совпадение `releaseTag` и SHA-256 всех `releaseFiles` и бинарников; даунгрейд заблокирован без явного `--allow-downgrade`.
- **Защита от транзитных петель при Entry + Exit (`ADR-023`, `v1.11.0`):** `export-bundle` на активном Entry-сервере отклоняется по умолчанию и требует явного `--allow-on-entry` (в UI — чекбокса `confirmActiveEntry: true`); при экспорте гарантированно исключаются все `CASCADE-*` инбаунды и `forwardMode == "socks5"`, поэтому транзитные цепочки `A → B → C` невозможны. `InboundService.UpdateInbound` запрещает переименование `CASCADE-*` тегов и сохраняет `oldInbound.Tag` при пустом `tag` из формы.

---

## 8. Инварианты безопасности обратного туннеля — Reverse Tunnel (`ADR-030`, `v1.16.0`)

- **Защита Portal от прямого ingress со стороны скомпрометированного Bridge (`portal-ingress-block`):** правило `3xui-work-sun:reverse:portal-ingress-block` в начале `routing.rules` направляет любой прямой трафик с сервисных инбаундов `REVERSE-PORTAL-VISION-MUX` и `REVERSE-PORTAL-*` в `outboundTag: "blocked"` (blackhole), исключая доступ моста к `127.0.0.1:<webPort>`, `/panel/api/mcp`, `127.0.0.1:2096` и внешнему интернету через Portal, при этом внутренний обратный канал `vless.Reverse` продолжает штатно обслуживать `Reverse Exit` и `Reverse Publish`.
- **Изоляция подписок и `19444` `<sub_domain>`:** сервисные инбаунды `REVERSE-PORTAL-*` и `REVERSE-PUB-*` помечены `ExcludeFromSub: true` и жёстко отфильтрованы в `panel-src/internal/sub/service.go` из всех форматов подписок; зеркальный `<sub_domain>` серверный блок на `127.0.0.1:19444` (для REALITY fallback из `127.0.0.1:19447`) не включает ни `panel-gate`, ни `panel_locations`, ни `reverse-server.conf`.
- **Защита LAN на стороне Bridge (`freedom.finalRules`):** сценарий `Reverse Exit` (`direct-exit`) блокирует `127.0.0.0/8`, `::1/128`, RFC1918, CGNAT `100.64.0.0/10`, link-local/cloud metadata `169.254.0.0/16`, `fe80::/10`, ULA `fc00::/7` и multicast; сценарий `Reverse Publish` (`direct-publish-<slug>`) использует `redirect: "<target_ip>:<target_port>"` и whitelist-only `finalRules` строго на разрешённую тройку `(target_ip, target_port, network)` с безусловным финальным `block`.
- **Безопасность `--role reverse-bridge` и сниппетов:** сервис `3xui-work-sun-reverse-bridge.service` работает с жёсткой systemd-изоляцией (`UMask=0077`, `NoNewPrivileges=true`, `CapabilityBoundingSet=`, `ProtectSystem=strict`, `ProtectHome=true`, `PrivateTmp=true`, `PrivateDevices=true`), читая `0600` конфиг `/etc/3xui-work-sun/reverse-bridge.json` после H05 SHA-256 верификации бинарника `xray-core v26.11.9` (`amd64`/`arm64`); мастер-стейт `/var/lib/3xui-work-sun/reverse-tunnel.json` защищён `_integrity` + `.integrity.json` (`0600`), а Nginx-сниппет `/etc/3xui-work-sun/reverse-server.conf` (`0600`) валидирует `<slug>` по `^[a-z0-9][a-z0-9-]{1,30}$`, запрещает пересечение с путями панели/MCP/`/assets/` и всегда держит `access_log off;`.
