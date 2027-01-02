# SonarQube.md — Контроль Качества и Безопасности Кода (`SonarQube Cloud`)

Этот документ описывает интеграцию проекта `3xui-work-sun` с **SonarQube Cloud**, точные команды запуска проверок, правила конфигурации, критерии прохождения Quality Gate и историю устранённых замечаний. Главный документ проекта — [GEMINI.md](GEMINI.md).

---

## 1. Параметры проекта и расположение конфигурации

- **Сервер:** `https://sonarcloud.io`
- **Организация (`sonar.organization`):** `greatxof`
- **Ключ проекта (`sonar.projectKey`):** `greatxof_3xui-work-sun`
- **Основная ветка:** `main`
- **Дашборд проекта:** `https://sonarcloud.io/summary/new_code?id=greatxof_3xui-work-sun`
- **Режим правил:** Multi-Quality Rule (MQR) Mode (`BLOCKER`, `HIGH`, `MEDIUM`, `LOW`, `INFO`).

### Где лежит конфигурация
1. **Облачный анализ (основной контур):** На стороне `SonarQube Cloud` включён автоматический анализ репозитория `greatxof/3xui-work-sun` при каждом `push` и `pull_request` в `main`.
2. **Локальная конфигурация (`sonar-project.properties`):**
   - Файл `sonar-project.properties` и временный каталог `.scannerwork/` **намеренно внесены в [.gitignore](.gitignore)** (строки 44 и 46), чтобы исключить случайный коммит локальных путей рабочей станции или токенов агента.
   - При необходимости локального запуска `sonar-scanner` или привязки CLI создайте в корне репозитория локальный неотслеживаемый файл `sonar-project.properties` строго без секретов (токен хранится только в OS Keychain или переменной окружения `SONAR_TOKEN`):
     ```properties
     sonar.organization=greatxof
     sonar.projectKey=greatxof_3xui-work-sun
     sonar.projectName=3xui-work-sun
     sonar.sourceEncoding=UTF-8
     sonar.exclusions=**/node_modules/**,**/dist/**,**/.scannerwork/**,panel-src/internal/web/dist/**,web/placeholders/*/index.html
     sonar.tests=tests,panel-src
     sonar.test.inclusions=tests/**/test_*.py,panel-src/**/*_test.go,panel-src/frontend/src/test/**/*.test.*
     ```
   - **Запрещено** записывать `sonar.token` или `sonar.login` внутрь `sonar-project.properties`.

---

## 2. Точные команды запуска анализа и проверки статуса

Основной инструмент для агентов и разработчиков — официальный CLI **`sonarqube-cli` (`sonar`)**, аутентифицированный через системное хранилище ключей (`OS Keychain`).

```bash
# 1. Проверить подключение и статус авторизации (без вывода токена)
sonar auth status

# 2. Первичная авторизация (если CLI ещё не подключён к SonarQube Cloud)
sonar auth login

# 3. Проверить статус обязательного Quality Gate на ветке main (JSON)
sonar quality-gate status -p greatxof_3xui-work-sun --branch main --format json

# 4. Проверить статус Quality Gate для конкретного Pull Request
sonar quality-gate status -p greatxof_3xui-work-sun --pull-request <PR_NUMBER> --format json

# 5. Получить список открытых замечаний ТОЛЬКО в новом коде (Clean as You Code)
sonar list issues -p greatxof_3xui-work-sun --branch main --new-code --statuses OPEN,CONFIRMED --format toon

# 6. Отфильтровать открытые замечания высокой критичности по всему проекту (MQR severities)
sonar list issues -p greatxof_3xui-work-sun --branch main --severities BLOCKER,HIGH --statuses OPEN,CONFIRMED --format toon

# 7. Проверить замечания в конкретном файле перед/после правок
sonar list issues -p greatxof_3xui-work-sun --branch main --file 'release/preview_transport.py' --statuses OPEN,CONFIRMED --format toon

# 8. Локальный экспресс-анализ изменяемого файла через sonarqube-cli (если поддерживается окружением)
sonar analyze release/preview_transport.py -p greatxof_3xui-work-sun

# 9. Запросить числовые метрики проекта через API SonarQube Cloud
sonar api get "/api/measures/component?component=greatxof_3xui-work-sun&branch=main&metricKeys=alert_status,bugs,vulnerabilities,security_hotspots,code_smells,reliability_rating,security_rating,sqale_rating,duplicated_lines_density,new_bugs,new_vulnerabilities,new_security_hotspots,new_violations"
```

Если используется классический локальный `sonar-scanner` (при отключённом Automatic Analysis или в отдельном стенде):
```bash
# SONAR_TOKEN передаётся только через переменную окружения сессии
sonar-scanner -Dsonar.organization=greatxof -Dsonar.projectKey=greatxof_3xui-work-sun -Dsonar.host.url=https://sonarcloud.io
```

---

## 3. Обязательные Quality Gates

Проект использует политику **Clean as You Code (`Sonar way`)** для ветки `main` и всех Pull Requests. Релиз и передача смены с упавшим Quality Gate (`status: "ERROR"`) **запрещены**.

| Условие на новом коде (New Code) | Порог прохождения | Требование проекта |
|---|---|---|
| Общий статус (`alert_status`) | `OK` (`PASSED`) | Обязательно `OK` перед тегированием любого релиза |
| Новые баги (`new_bugs` / Reliability) | `0` (Рейтинг `A` / `1.0`) | Ни одного нового бага в изменённом коде |
| Новые уязвимости (`new_vulnerabilities` / Security) | `0` (Рейтинг `A` / `1.0`) | Ни одной новой уязвимости (`pythonsecurity:*`, `gosecurity:*`, `tssecurity:*`) |
| Новые Security Hotspots | `100% Reviewed` (`0` неразобранных) | Все хотспоты безопасности проверены или устранены в коде |
| Поддерживаемость (`new_maintainability_rating`) | Рейтинг `A` (`1.0`) | Отсутствие критического техдолга и высокой когнитивной сложности |
| Дублирование нового кода (`new_duplicated_lines_density`) | `<= 3.0%` | Общая логика выносится во вспомогательные функции |

---

## 4. Что делать при падении Quality Gate

Если `sonar quality-gate status` вернул `"status": "ERROR"`:

1. **Остановить выпуск релиза / слияние PR:** Не создавать релизный тег `v*` и не подписывать `RELEASED` манифест до возврата статуса `OK`.
2. **Локализовать причину падения:**
   - Изучить массив `conditions` и `breakdown` из вывода `sonar quality-gate status -p greatxof_3xui-work-sun --branch <branch> --format json`.
   - Запустить `sonar list issues -p greatxof_3xui-work-sun --branch <branch> --new-code --statuses OPEN,CONFIRMED --format toon`.
3. **Устранить первопричину по категории:**
   - **Security / Path Traversal / Command Injection (`S8705`, `S8707`, `S2076`, `S5332`):** Заменить динамические команды на статические массивы аргументов, провалидировать входы (`ipaddress`, диапазоны портов `1..65535`) и обернуть файловые пути в `path_safety.safe_confined_path(...)` с отказом от симлинков.
   - **Bugs / Reliability:** Исправить обработку ошибок, потенциальные nil-dereference в Go, гонки или утечки дескрипторов.
   - **Duplications (> 3%):** Вынести повторяющиеся блоки Go/Python/TS в переиспользуемые хелперы, не нарушая изоляцию `WIREGUARD` и `AMNEZIAWG-3.1`.
   - **Обоснованный протокольный инвариант (например HTTP-01 challenge на порту 80 по RFC 8555 §8.3):** Изолировать вызов в минимальную выделенную функцию с явным комментарием стандарта RFC и строгой проверкой входного IP/хоста.
4. **Покрыть фикс автотестами и проверить локально:**
   - Добавить unit-тест в `tests/` или `panel-src/**/*_test.go`.
   - Выполнить `python3 scripts/secret_scan.py --root .` и профильные тестовые наборы.
   - При изменении файлов из `releaseFiles` обновить `release-manifest.json` (+ `.sig` перед релизом).
5. **Отправить коммит и повторно убедиться, что `sonar quality-gate status` вернул `"status": "OK"`.**

---

## 5. Принятые стандарты качества кода

- **Python (`release/`, `scripts/`, `web/`):**
  - Никаких `shell=True`; вызовы `subprocess.run` только со списком фиксированных аргументов и явным `timeout`.
  - Все пути из внешних источников или state-файлов проходят через `release/path_safety.py`.
  - Снижение когнитивной сложности (`python:S3776`) путём декомпозиции крупных функций провижининга на чистые проверяемые шаги.
- **Go (`panel-src/`):**
  - Строгая совместимость с `CGO_ENABLED=0` на `linux/amd64` и `linux/arm64` (`go vet ./...` без единого предупреждения).
  - Параметризованные SQL-запросы GORM / `database/sql` (включая `VACUUM INTO ?`), сериализация фоновых задач через `sync.Mutex` без дата-рейсов (`go test -race`).
- **Frontend (`panel-src/frontend/`):**
  - Нулевые ошибки `tsc --noEmit` и `oxlint`, синхронизация схем API (`npm run gen:api`).

---

## 6. Как интерпретировать основные метрики

- **Численные рейтинги SonarQube API (`1.0` – `5.0`):**
  - `1.0` = **A** (отлично, целевой показатель)
  - `2.0` = **B**
  - `3.0` = **C**
  - `4.0` = **D**
  - `5.0` = **E** (наличие критических/блокирующих проблем)
- **Уровни серьёзности в режиме MQR (`--severities`):**
  - Допустимые значения фильтра в `sonar list issues`: `BLOCKER`, `HIGH`, `MEDIUM`, `LOW`, `INFO` *(устаревший фильтр `CRITICAL,MAJOR` в MQR-режиме отклоняется CLI)*.
- **New Code vs Overall Code:**
  - Проект содержит ~`414 221` строк кода (`ncloc`), основную массу которых составляет историческое дерево `panel-src/`.
  - В **New Code** поддерживается строгий ноль багов, уязвимостей и хотспотов (`new_bugs = 0`, `new_vulnerabilities = 0`, `new_security_hotspots = 0`, `sqale_rating = 1.0 / A`, `duplicated_lines_density = 3.8%`).
  - В **Overall Code** сохраняется унаследованный бэклог из базового `panel-src/`, который планово сокращается без деградации существующей функциональности.

---

## 7. История последних проблем и текущий статус

- **Текущий статус (`2027-01-02`, ветка `feat/v1.16.0-reverse-tunnel` / `main` `v1.15.1`):** `Quality Gate: OK (PASSED)` на `main`; все новые модули `v1.16.0` (`release/reverse_tunnel.py`, `release/reverse_bridge_node.py`, `panel-src/internal/xray/reverse_e2e_test.go`, `panel-src/internal/sub/service_reverse_filter_test.go`) написаны без `shell=True`, со строгой валидацией путей `path_safety.safe_confined_path`, сбалансированным парсером Nginx без backtracking-регулярок и нулевым дублированием.
- **Хронология недавних исправлений:**
  1. **`v1.16.0` (`2027-01-02`):**
     - Парсер инъекций директив в блоки `server { ... }` Nginx (`release/reverse_tunnel.py`) реализован детерминированным обходом скобок `_iter_nginx_server_spans()` вместо `re.DOTALL` регулярных выражений (исключает `python:S5852` ReDoS и перетекание между соседними блоками).
  2. **`v1.13.0` (`2026-12-21`):**
     - Устранены все `8` замечаний `S1313` в [types.go](panel-src/internal/openvpn/types.go) и [preview_ipv6_inbounds.py](release/preview_ipv6_inbounds.py).
     - Новые модули `release/host_platform.py`, `release/firewall_sync.py` и правки Go-панели (`internal/trusttunnel/`, `internal/openvpn/`, `internal/web/service/cascade.go`) написаны без `shell=True`, без захардкоженных IP и с явной проверкой путей и таймаутов.
  2. **`v1.5.5` (`2026-12-05`, коммит `625d771`):**
     - Исправлено `pythonsecurity:S8705` в [preview_transport.py](release/preview_transport.py): функция `check_available()` переведена на статический вызов `['ss', '-H', '-ltnp']` без подстановки пользовательских аргументов и со строгой проверкой диапазона портов `1..65535`.
     - Исправлено `python:S5332` в [preview_acme.py](release/preview_acme.py): добавлена валидация адресов через `ipaddress.ip_address(...)`, а обязательный по RFC 8555 §8.3 HTTP-01 challenge-зонд на порту `80` изолирован в `_acme_http01_url()`.
  3. **`v1.5.4` (`2026-12-05`, коммит `1b7a79f`):**
     - Исправлено `pythonsecurity:S8707` в [preview_ipv6_inbounds.py](release/preview_ipv6_inbounds.py): чтение `panel_state_file` в `provision_ipv6_inbounds_from_state()` защищено через `path_safety.safe_confined_path(...)` с отказом от симлинков.
  4. **`v1.5.0` (`2026-12-04`, коммит `86c7a76`):**
     - Массово устранены замечания безопасности, надёжности и блокеры в модулях Dual-Stack, `nftables` и провижининга панели.
- **Текущие открытые неблокирующие замечания для учёта следующей смене:**
  - Ложноположительные срабатывания `json:S6418` в [release-manifest.json](release-manifest.json) на строку с именем файла `"scripts/secret_scan.py"` и его публичным SHA-256 дайджестом (Overall Code).
