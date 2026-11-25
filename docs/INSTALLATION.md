# Установка и режимы развёртывания (`INSTALLATION.md`)

## 1. Требования к целевому серверу

- ОС: **Debian 13 (`trixie`) `amd64` (`x86_64`)** с активным `systemd` (PID 1).
- Права: `root`.
- Доступный Python 3 (`>= 3.11`, в Debian 13 штатно `3.13`).
- Два DNS-имени, указывающих на IPv4-адрес сервера (основной домен decoy/панели/P1 и отдельный домен подписок).
- Свободные порты: TCP `80`, `443`, `8443`, `9443`; UDP `51820`, `29177`, `24443`.

## 2. Свежая установка 6 Inbounds + Web Placeholder

Точка входа: `./install.sh` → `release/universal_installer.py`:

```bash
sudo ./install.sh \
  --domain example.com \
  --sub-domain sub.example.com \
  --acme-email admin@example.com \
  --web-placeholder xonix
```

### Основные опции

| Флаг | По умолчанию | Описание |
|---|---|---|
| `--domain` | *(обязательно)* | Основной домен (decoy, P1 Nginx TLS, закрытый путь панели) |
| `--sub-domain` | *(обязательно)* | Выделенный домен подписок (`/sub/`, `/json/`, `/clash/`) |
| `--acme-email` | *(опционально)* | Email для выпуска SAN-сертификата Let's Encrypt |
| `--web-placeholder` | `xonix` | Начальная заглушка (`xonix`, `screenlab-v2`, `ekranlab-offline`, `lode-runner`, `lode-runner-mac1984`) |
| `--p0-port` / `--p3-port` | `8443` / `9443` | Порты VLESS REALITY XHTTP / Vision |
| `--wg-port` / `--wg-subnet` | `51820` / `10.89.8.0/24` | Порт и подсеть чистого WireGuard |
| `--awg-port` / `--awg-subnet` | `29177` / `10.88.32.0/24` | Порт и подсеть embedded AmneziaWG 3.1 |
| `--hy2-port` | `24443` | UDP-порт Hysteria2 v2 |
| `--dry-run` | выкл | Проверка параметров и окружения без мутации системы |
| `--vless-only` | выкл | Legacy opt-out режим (3 VLESS + standalone `awg.service` на `/30`) |

## 3. Что выполняет установщик

1. Проверяет Debian 13 `x86_64`, systemd и pinned-пакеты Nginx Security (`release/preview_nginx_packages.py`).
2. Разворачивает бинарники `/opt/3xui-pro-fork` и каталог управления `/opt/3xui-work-sun` + CLI `/usr/local/bin/3xui-work-sun`.
3. Создаёт 25-табличную SQLite БД, строгий двухдоменный Nginx-конфиг (`two-domain-strict.conf.template`), SAN-сертификат ACME и 6 управляемых inbounds.
4. Инициализирует `/var/www/3xui-work-sun/` с правами `0755` на каталоги (независимо от `umask 077`), активирует выбранную заглушку и включает `/favicon.ico → 204`.
5. Записывает `/var/lib/3xui-work-sun/installed-release.json` и верифицирует установку.

## 4. Деинсталляция (`uninstall.sh`)

```bash
# Базовое удаление сервисов и системных файлов с сохранением бэкапов данных
sudo ./uninstall.sh

# Полное удаление (требует явного подтверждения)
sudo ./uninstall.sh --purge --confirm-purge
```
