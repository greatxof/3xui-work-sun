# Отчёт Browser QA и live-переключений (`BROWSER_QA_REPORT.md`)

Стенд Browser QA: Playwright Chromium (`codex-preview07-chromium-client:local`), скрипт `tests/xonix/web_placeholders_qa.cjs`.
Дата прогона: `2026-11-24`, HTTP endpoint локального изолированного стенда `http://127.0.0.1:<port>/`.

## 1. Интерактивный и сетевой аудит (Desktop + Mobile)

| Сайт (`ID`) | HTTP | `<title>` | Функциональные сценарии | `console.error` / `pageerror` | Внешние запросы | Desktop (`1024..1920`) | Mobile (`320..414`) | Итог |
|---|---|---|---|---|---|---|---|---|
| `xonix` | `200` | `XONIX — Neon Frontier` | 8 / 8 PASS | `0 / 0` | `0` | PASS | PASS | **PASS** |
| `screenlab-v2` | `200` | `ScreenLab Offline v2 — Диагностика мониторов и дисплеев` | 15 / 15 PASS | `0 / 0` | `0` | PASS | PASS | **PASS** |
| `ekranlab-offline` | `200` | `ЭкранЛаб — автономная проверка монитора` | 8 / 8 PASS | `0 / 0` | `0` | PASS | **FAIL на `320×568` (`overflowX=28px`)** | **PARTIAL** |
| `lode-runner` | `200` | `Lode Runner • Золотые шахты` | 9 / 9 PASS | `0 / 0` | `0` | PASS | PASS | **PASS** |
| `lode-runner-mac1984` | `200` | `Lode Runner — Macintosh 1984` | 10 / 10 PASS | `0 / 0` | `0` | PASS | PASS | **PASS** |

### Примечание по `ekranlab-offline`
- При ширине вьюпорта `320×568` зафиксировано реальное горизонтальное переполнение **`overflowX = 28px`** (`scrollWidth = 348` при `innerWidth = 320`).
- На desktop (`1024×768`, `1440×900`, `1920×1080`) и во всех 8 интерактивных сценариях (переключение режимов, тесты цветов, градиенты, сетка, рендер Canvas/SVG) ошибок нет.
- Согласно архитектурному требованию побайтового сохранения импортированных заглушек исходный `web/placeholders/ekranlab-offline/index.html` оставлен без правки, а ограничение документируется открыто.

## 2. Live-переключение под VPN-нагрузкой (`WEB-12`)

Проверялась полная последовательность:
`xonix → screenlab-v2 → ekranlab-offline → lode-runner → lode-runner-mac1984 → rollback (lode-runner) → reset (xonix)`

| Среда | Шагов | HTTP / `<title>` | `/favicon.ico` | Sub `/` | Утечка на `/sub/`, `/xhttp/`, `/<panel>/` | `xray_pid` до/после | Непрерывный VPN-трафик | Потери (`drops`) |
|---|---|---|---|---|---|---|---|---|
| **Lab VM (`step3e-web-switch.json`)** | `7 / 7` | `200` / exact | `204` | `404` | Нет (`0`) | `9364 → 9364` (неизменен) | P0 `32/32`, WG `32/32`, AWG `32/32` | **`0`** |
| **Production (`prod-web-switch.json`)** | `7 / 7` | `200` / exact | `204` | `404` | Нет (`0`) | `115412 → 115412` (неизменен) | P0 `24/24`, WG `23/23`, AWG `23/23` | **`0`** |
