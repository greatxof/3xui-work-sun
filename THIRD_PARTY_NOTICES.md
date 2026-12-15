# Third-Party Notices and Upstream Attributions

Проект `3xui-work-sun` является независимым репозиторием, созданным для production hardening и управления мультисайтовыми веб-заглушками на Debian 13, и включает компоненты с открытым исходным кодом под соответствующими лицензиями.

| Компонент | Версия | Исходный проект | Лицензия | Где хранится уведомление |
|---|---|---|---|---|
| `3x-ui` (Go/Vue панель) | `3.11.0` (+ локальный патч H01) | `MHSanaei/3x-ui` | GNU GPL v3.0 | `LICENSE`, `release/distribution/LICENSE.3x-ui` |
| `Xray-core` | `26.11.9` | `XTLS/Xray-core` | Mozilla Public License 2.0 | `release/distribution/LICENSE.Xray-core` |
| `amneziawg-go` | `3.1.20260828` | `amnezia-vpn/amneziawg-go` | MIT License | `release/distribution/LICENSE.amneziawg-runtime` |
| `amneziawg-tools` (`awg`) | `3.1.20260812` | `amnezia-vpn/amneziawg-tools` | GNU GPL v2.0 | `release/distribution/LICENSE.amneziawg-tools` |
| `Nginx` (Debian Security) | `1.26.3-3+deb13u11+` | `nginx.org` / Debian Trixie | BSD-2-Clause | Debian system packages (APT GPG-signed) |
| `roscomvpn-routing` (`geoip` / `geosite`) | `main` / latest | `hydraponique/roscomvpn-routing` | Open Source (GitHub upstream) | Динамическая серверная синхронизация правил `Happ`, `Incy`, `Clash/Mihomo` |
| `XONIX` & локальные веб-заглушки | статические HTML5-сборки | Локальный архив заглушек + встроенная `XONIX` | Сохранены локально в составе `web/placeholders/` | `web/placeholders/<id>/README.md` |

Полные тексты лицензий сохранены в корне (`LICENSE`) и в каталоге [`release/distribution/`](release/distribution/).
