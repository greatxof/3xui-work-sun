# Методология и наборы тестирования (`TESTING.md`)

## 1. Быстрые offline-наборы (запускаются в CI и контейнере `--network none`)

```bash
python3 -m unittest discover -s tests/web -p "test_*.py" -v
python3 -m unittest discover -s tests/recovery -p "test_*.py" -v
python3 -m unittest discover -s tests/security -p "test_*.py" -v
python3 -m unittest discover -s tests/protocols -p "test_*.py" -v
python3 -m unittest discover -s tests/release -p "test_*.py" -v
python3 scripts/secret_scan.py --root .
python3 scripts/verify_release_consistency.py --local --require-signature
```

Отдельные Go-тесты `H01` (`panel-src`):

```bash
cd panel-src
go test -race -count=1 ./internal/xray/... ./internal/web/runtime/...
go test -count=1 ./internal/amneziawgnet/... ./internal/web/service/... ./internal/web ./internal/web/controller
```

## 2. Изолированная лаборатория Debian 13 (QEMU KVM/WHPX VM)

Для полной квалификации изменений на уровне ядра, `systemd`, `Nginx`, `CAP_NET_ADMIN` и жёсткого отключения питания используется одноразовая виртуальная машина Debian 13:
- **Step 3A**: чистая установка через `./install.sh` + проверка 6 inbounds + `xonix` + `/favicon.ico == 204` + Ed25519 паритет.
- **Step 3B**: `preview08_existing_smoke.py`, `tests/protocols/wireguard/test_e2e.py`, `tests/protocols/amneziawg31/test_e2e.py`, `tests/protocols/hysteria2/test_e2e.py`, `tests/integration/test_six_inbounds.py` + live H01 zero-downtime proof под 6-канальной непрерывной нагрузкой.
- **Step 3C**: `tests/recovery/test_veth_guard.py` под реальным `CAP_NET_ADMIN` (`0 skips`).
- **Step 3D**: `H04` `safe_updater.py` (`--dry-run`, tamper refusal, happy-path и forced post-deploy auto-rollback `SAFE_ROLLBACK_SUCCEEDED`).
- **Step 3E**: `WEB-12` live-переключение заглушек + `H03` матрица MTU для WG и AWG 3.1.
- **Step 3F**: реальное жёсткое выключение процесса QEMU во время `DEPLOYING` → перезагрузка диска → проверка `PRAGMA integrity_check`, fail-closed `RECOVERY_REQUIRED`, явный `--restore-backup --confirm-restore` и сохранность активной заглушки.

## 3. Browser QA веб-заглушек (Playwright Chromium)

Playwright-тест `tests/xonix/web_placeholders_qa.cjs` проверяет все 5 заглушек на отсутствие `console.error`, `pageerror`, внешних сетевых запросов, валидный рендеринг Canvas/SVG, интерактивные сценарии (`8–15` действий на сайт) и вёрстку на desktop (`1024..1920`) и mobile (`320×568`..`414×896`) вьюпортах.

## 4. Production Verification Rules

- Любые проверки на production используют только **временных тестовых клиентов/пиров** с гарантированной очисткой в `finally`.
- Исходные клиенты, ключи, порты, домены, сертификаты и активная заглушка по завершении проверок остаются неизменными.
- После удаления временных non-relay клиентов (`WIREGUARD` / `HYSTERIA2`) требуется технологическая пауза >30s для завершения штатного reconcile-рестарта Xray до старта следующего этапа измерений.
