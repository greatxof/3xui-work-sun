# Аудит источников статических заглушек (`PLACEHOLDER_SOURCE_AUDIT`)

## Цель и область проверки

Документ фиксирует результаты read-only аудита пяти однофайловых HTML5-приложений, импортированных в `web/placeholders/` в качестве автономных веб-заглушек (decoy sites) для `3xui-work-sun`.

## Сводная таблица аудита

| ID сайта | Исходный файл | Размер (байты) | Кодировка / EOL | Технологии | Внешние зависимости | Лицензия / происхождение | Вердикт |
|---|---|---|---|---|---|---|---|
| `xonix` | `assets/decoy/xonix/index.html` | 25 222 | UTF-8 / LF | HTML5 Canvas, inline CSS/JS, `localStorage`, SVG `data:` favicon | Нет (0 внешних URL) | Встроенный ресурс проекта | `IMPORTED` |
| `screenlab-v2` | Импортированный статический архив (`index-v2.html`) | 97 503 | UTF-8 / LF | HTML5 Canvas, inline SVG/CSS/JS, `localStorage`, Fullscreen & Screen API | Нет (0 внешних URL) | Автономный однофайловый ресурс проекта | `IMPORTED` |
| `ekranlab-offline` | Импортированный статический архив (`ScreenLab_Offline.html`) | 98 268 | UTF-8 / LF | HTML5 Canvas, inline SVG/CSS/JS, hash-SPA, `Blob` export, `localStorage` | Нет (0 внешних URL) | Самостоятельная локальная реализация тестов монитора | `IMPORTED` |
| `lode-runner` | Импортированный статический архив (`lode-runner.html`) | 28 367 | UTF-8 / LF | HTML5 Canvas (`960×640`), Web Audio API, Pointer Events, `localStorage` | Нет (0 внешних URL) | Самостоятельная игра по мотивам классической механики | `IMPORTED` |
| `lode-runner-mac1984` | Импортированный статический архив (`lode-runner-macintosh-1984.html`) | 26 413 | UTF-8 / LF | HTML5 1-bit Canvas (`384×256`), Web Audio API, inline SVG (`xmlns`), `data:image/svg+xml` | Только XML namespace `http://www.w3.org/2000/svg` (сетевых запросов нет) | Самостоятельная реализация в ретро-стилистике 1984 года | `IMPORTED` |

## Детальные проверки безопасности и автономности

1. **Сетевая изоляция (Zero External Requests)**:
   - Во всех пяти файлах отсутствуют внешние `<script src=...>`, `<link href=...>`, `@import`, сторонние веб-шрифты, вызовы `fetch()`, `XMLHttpRequest`, `WebSocket`, `EventSource` и `navigator.sendBeacon`.
   - В `lode-runner-mac1984` единственная строка вида `http://...` — стандартный XML-namespace SVG (`http://www.w3.org/2000/svg`) внутри CSS `data:image/svg+xml`, который не инициирует сетевых запросов.
   - В `ekranlab-offline` функция локального скачивания отчёта использует `URL.createObjectURL(new Blob(...))` полностью на стороне браузера.
2. **Контрольные суммы и переносимость**:
   - Все файлы исходно используют кодировку UTF-8 без BOM и чистые переводы строк LF (`\n`, `CRLF = 0`, `CR = 0`).
   - Исходные файлы скопированы побайтово без модификации содержимого; для `xonix` сохранена точная побайтовая идентичность с `assets/decoy/xonix/index.html` (`cd8cbef1d1d80ad2eacb441467cef9d93aec216b378775b39409b84bffffa325`).
3. **Персональные данные и секреты**:
   - В исходном коде заглушек не обнаружены реальные домены, IPv4/IPv6-адреса серверов, токены API, приватные ключи или локальные пути файловой системы.
