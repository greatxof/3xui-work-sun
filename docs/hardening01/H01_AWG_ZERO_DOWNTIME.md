# H01 — AWG 3.1 Zero-Downtime Peer CRUD

## 1. Проблема до исправления
`AMNEZIAWG-3.1` работает поверх embedded `amneziawgnet` (`3.1.20260828`) в процессе `x-ui`, направляя трафик пиров в Xray через локальный SOCKS5 inbound с password-auth. Ранее вызов `SetToNeedReconcile()` выставлял флаг `isNeedXrayReconcile` и ожидал периодического ~30-секундного тика в `web.go` либо, при временной ошибке, мог инициировать полный перезапуск `xray-linux-amd64`.

## 2. Реализация в коде (`panel-src/`)
- `panel-src/internal/amneziawgnet/relay_gate.go`: исправлен метод готовности `ReadyFor`.
- `panel-src/internal/web/service/xray.go`:
  - Разделена обработка ошибок hot reconcile без немедленного рестарта процесса Xray;
  - Добавлены `SetReconcileWakeup`, `ApplyPendingReconcile` и `markNeedReconcileDeferred`, что обеспечивает немедленное неблокирующее пробуждение reconciler-а при сохранении анти-spin-loop защиты при повторах.
- `panel-src/internal/web/service/amneziawg_relay_apply.go` и `tuic_relay_apply.go`: переведены на отложенный retry через `markNeedReconcileDeferred`.
- `panel-src/internal/web/web.go`: в `startTask()` добавлен цикл прослушивания буферизованного канала `reconcileWake`, немедленно вызывающий `ApplyPendingReconcile()`.
- Юнит-тесты: `zero_downtime_test.go`, `amneziawg_zero_downtime_test.go` (`TestSetToNeedReconcileTriggersWakeupAndDeferredRetryDoesNotSpin`) и `tests/protocols/test_awg_zero_downtime_contract.py`.

## 3. Подтверждённые результаты
- **Debian 13 QEMU Lab (`step3b-h01-live.json`)**:
  - `initialXrayPid=2551`, `initialPanelPid=2542` не изменились на протяжении полного цикла `peerB` (Add `0.41s`, Update, Key Rotate — старый ключ отклонён / новый `0.31s`, Disable, Re-enable `0.27s`, Delete) и последующей 36-секундной паузы.
  - Зафиксировано `0` обрывов по всем 6 непрерывным каналам (`P0: 143/0`, `P1: 143/0`, `P3: 142/0`, `WIREGUARD: 144/0`, `HYSTERIA2: 144/0`, `AWG_PEER_A: 140/0`).
- **Production VPS (`prod-h01-live.json`)**:
  - `panelPidChanged=false` (`113846`), `xrayPidChanged=false` (`114986`) на протяжении всего CRUD пира `peerB` (`Add 0.64s`, `Update 0.44s`, `Rotate 0.45s` с отказом старому ключу, `Disable`, `Re-enable 0.43s`, `Delete`) и 36s reconcile-ожидания.
  - **407 непрерывных запросов** через все 6 каналов с **`0` обрывами** (`P0: 72/0`, `P1: 71/0`, `P3: 59/0`, `HYSTERIA2: 72/0`, `WIREGUARD: 67/0`, `AWG_PEER_A: 66/0`).
