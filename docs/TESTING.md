# Методология и наборы тестирования (`docs/TESTING.md`)

> Подробное руководство по тестированию, предкоммитный чек-лист и правила оформления фикстур см. в корневом [TESTING.md](../TESTING.md).

## 1. Быстрые offline-наборы (запускаются в CI и контейнере Debian 13)

```bash
export PYTHONDONTWRITEBYTECODE=1
for s in tests/web tests/recovery tests/security tests/protocols tests/release tests/integration; do
  python3 -m unittest discover -s "$s" -p "test_*.py" -v
done
python3 scripts/secret_scan.py --root .
python3 scripts/verify_release_consistency.py --local --require-signature
```

Тесты Go-панели строго в режиме Pure-Go (`CGO_ENABLED=0`) и фронтенда (`Vitest`):

```bash
cd panel-src
CGO_ENABLED=0 go vet ./...
CGO_ENABLED=0 go test -count=1 ./internal/config/... ./internal/database/... ./internal/amneziawgnet/... ./internal/openvpn/... ./internal/trusttunnel/... ./internal/sub/... ./internal/web/controller/... ./internal/web/service/...
cd frontend && npm run typecheck && npm run lint && npm test
```

Статический анализ shell-скриптов (`uninstall.sh`, `quick-install.sh`):

```bash
sh -n uninstall.sh install.sh upgrade.sh
bash -n quick-install.sh scripts/build_panel.sh
shellcheck -s sh uninstall.sh
shellcheck -s bash quick-install.sh
```

## 2. Изолированная лаборатория Debian 13 (QEMU KVM/WHPX VM)

Для полной квалификации изменений на уровне ядра, `systemd`, `Nginx`, `CAP_NET_ADMIN` и жёсткого отключения питания используется одноразовая виртуальная машина Debian 13 (`amd64` / `arm64`):
- Чистая установка `quick-install.sh` (9 протоколов / 12 IPv4 + 5 IPv6 инбаундов + `xonix` + `/favicon.ico == 204` + Ed25519 паритет).
- Live `H01` zero-downtime proof для `AMNEZIAWG-3.1` под многоканальной нагрузкой.
- `tests/recovery/test_veth_guard.py` под реальным `CAP_NET_ADMIN` (`0 skips`).
- `H04` `safe_updater.py` (`--dry-run`, tamper refusal, happy-path и forced post-deploy auto-rollback `SAFE_ROLLBACK_SUCCEEDED`).
- `WEB-12` live-переключение заглушек + `H03` матрица MTU для WG и AWG 3.1.
- Жёсткое выключение VM во время `DEPLOYING` → проверка `PRAGMA integrity_check`, fail-closed `RECOVERY_REQUIRED` и явный `--restore-backup --confirm-restore`.

## 3. Browser QA веб-заглушек (Playwright Chromium)

Playwright-тест `tests/xonix/web_placeholders_qa.cjs` проверяет все 5 заглушек на отсутствие `console.error`, `pageerror`, внешних сетевых запросов, валидный рендеринг Canvas/SVG и вёрстку на desktop (`1024..1920`) и mobile (`320×568`..`414×896`) вьюпортах.

## 4. Production Verification Rules

- Любые проверки на production используют только **временных тестовых клиентов/пиров** с гарантированной очисткой в `finally`.
- Исходные клиенты, ключи, порты, домены, сертификаты и активная заглушка по завершении проверок остаются неизменными.
- После удаления временных non-relay клиентов (`WIREGUARD` / `HYSTERIA2`) требуется технологическая пауза >30s для завершения штатного reconcile-рестарта Xray до старта следующего этапа измерений.
