# Независимый Hysteria2 Inbound (`HYSTERIA2`)

Модуль управления: `release/preview_hysteria2.py`
Тесты: `tests/protocols/hysteria2/`

## Параметры и инварианты
- **Tag**: `HYSTERIA2`, **Protocol**: `hysteria` (версия `2`).
- **Порт**: UDP `24443` (QUIC/TLS ALPN `h3` под управлением Xray); по умолчанию (`--udp-443-hysteria2`) активен атомарный IPv4+IPv6 `nftables` редирект `UDP 443 -> 24443` (`table inet xui_work_sun_hy2`), позволяющий клиентам подключаться по стандартному `UDP :443`.
- **Антицензурные опции**: опциональные `--udphop-range <start-end>` (порт-хоппинг) и `--finalmask-preset none|tlshello-6-98|tlshello-0-len` (`subJsonFinalMask`).
- **TLS и безопасность**: использует двухдоменный SAN-сертификат ACME (`/var/lib/3xui-preview-acme/...`); параметр `insecure` всегда отключён (`false`), в клиентских ссылках `hysteria2://` и outbound-ах строго проверяется системный CA.
- **Аутентификация**: случайный криптографический `auth` токен.
- **Multi-Exit Каскад (`v1.11.0+`)**: на Entry-узле создаётся выделенный `CASCADE-<SLUG>-HYSTERIA2` на порту UDP `24444+slot` (`slot 0..7`).

## Верификация
- В lab VM и на production подтверждены: TLS ALPN `h3` с проверкой системным CA без `allowInsecure`, передача TCP (`64 KiB` двунаправленно) и UDP (DNS порт 53 / эхо-пакеты), отказ при неверном токене, ротация `auth` токена с немедленным отказом старому, disable/re-enable и корректный учёт трафика.
