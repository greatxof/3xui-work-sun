# Third-Party Notices and Upstream Attributions

Проект `3xui-work-sun` является независимым репозиторием, созданным для production hardening, Multi-Exit каскадирования и управления мультисайтовыми веб-заглушками на Debian 13, и включает компоненты с открытым исходным кодом под соответствующими лицензиями.

| Компонент | Версия | Исходный проект | Лицензия | Где хранится уведомление |
|---|---|---|---|---|
| `3x-ui` (Go + React 19 / TypeScript / Ant Design 6 панель) | `3.11.0-work-sun` (`v1.11.1`) | `MHSanaei/3x-ui` | GNU GPL v3.0 | `LICENSE`, `release/distribution/LICENSE.3x-ui` |
| `modernc.org/sqlite` (Pure-Go SQLite драйвер, `CGO_ENABLED=0`) | `v1.x` (`panel-src/go.mod`) | `modernc.org/sqlite` | BSD-3-Clause | `panel-src/go.mod` |
| `Xray-core` (upstream и форк `h2Flow`) | `26.11.9` / `Jolymmiles/Xray-core` | `XTLS/Xray-core`, `Jolymmiles/Xray-core` | Mozilla Public License 2.0 | `release/distribution/LICENSE.Xray-core` |
| `OpenVPN (Error-Free)` | `2.6-errorfree` | `OpenVPN/openvpn` + патч `GubernievS/AntiZapret-VPN` | GNU GPL v2.0 | Собирается в CI (`build-release.yml`) |
| `TrustTunnel Endpoint` | `v1.3.1` | `TrustTunnel/TrustTunnel` | Apache License 2.0 | Официальный GPG-верифицированный релиз |
| `amneziawg-go` | `3.1.20260828` | `amnezia-vpn/amneziawg-go` | MIT License | `release/distribution/LICENSE.amneziawg-runtime` |
| `amneziawg-tools` (`awg`) | `3.1.20260812` | `amnezia-vpn/amneziawg-tools` | GNU GPL v2.0 | `release/distribution/LICENSE.amneziawg-tools` |
| `Nginx` (Debian Security) | `1.26.3-3+deb13u11+` | `nginx.org` / Debian Trixie | BSD-2-Clause | Debian system packages (APT GPG-signed) |
| `roscomvpn-routing` (`geoip` / `geosite`) | `main` / latest | `hydraponique/roscomvpn-routing` | Open Source (GitHub upstream) | Динамическая серверная синхронизация правил `Happ`, `Incy`, `Clash/Mihomo` |
| `XONIX` & локальные веб-заглушки | статические HTML5-сборки | Локальный архив заглушек + встроенная `XONIX` | Сохранены локально в составе `web/placeholders/` | `web/placeholders/<id>/README.md` |

Полные тексты лицензий сохранены в корне (`LICENSE`) и в каталоге [`release/distribution/`](release/distribution/).
