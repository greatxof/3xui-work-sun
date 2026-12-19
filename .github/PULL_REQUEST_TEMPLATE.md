## Описание изменений

## Обязательный чек-лист
- [ ] WireGuard и AmneziaWG 3.1 остаются полностью раздельными.
- [ ] Проверка секретов и anonymization (`python3 scripts/secret_scan.py --root .`) пройдена без срабатываний (`0 findings`).
- [ ] Проверка целостности релиза (`python3 scripts/verify_release_consistency.py --local --require-signature`) пройдена (`CONSISTENT`, `signature_verified: true`).
- [ ] Все изменения используют UTF-8 без BOM и окончания строк LF (`\n`).
- [ ] Соответствующие Python/Go (`CGO_ENABLED=0`)/Frontend/shellcheck тесты пройдены; в отчёте приведены только фактически выполненные проверки.
- [ ] Коммиты криптографически подписаны (`git commit -S`) и оформлены по Conventional Commits.
