# Независимый Hysteria2 Inbound (`HYSTERIA2`)

Модуль управления: `release/preview_hysteria2.py`
Тесты: `tests/protocols/hysteria2/`

## Параметры и инварианты
- **Tag**: `HYSTERIA2`, **Protocol**: `hysteria` (версия `2`).
- **Порт**: UDP `24443` (QUIC/TLS ALPN `h3` под управлением `xray-linux-amd64 26.11.9`).
- **TLS и безопасность**: использует двухдоменный SAN-сертификат ACME (`/var/lib/3xui-preview-acme/...`); параметр `insecure` всегда отключён (`false`), в клиентских ссылках `hysteria2://` и outbound-ах строго проверяется системный CA.
- **Аутентификация**: случайный криптографический `auth` токен.

## Верификация
- В lab VM и на production подтверждены: TLS ALPN `h3` с проверкой системным CA без `allowInsecure`, передача TCP (`64 KiB` двунаправленно) и UDP (DNS порт 53 / эхо-пакеты), отказ при неверном токене, ротация `auth` токена с немедленным отказом старому, disable/re-enable и корректный учёт трафика.
