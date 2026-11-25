# H05 — Подписанный Release Manifest и проверка паритета

Реализация: `release/release_contract.py`, `scripts/generate_release_manifest.py`, `scripts/verify_release_consistency.py`
Тесты: `tests/release/test_release_consistency.py`

## 1. Цепочка криптографического соответствия

`GitHub Source Commit → Artifact Bundle → GitHub Release v1.0.0 → Production Installed Binaries/SQLite/Symlink`

- Генератор `scripts/generate_release_manifest.py` собирает детерминированный JSON (`sort_keys=True`) содержащий:
  - `project` (`3xui-work-sun`), `version` (`3.11.0-work-sun`), `releaseStatus` (`CANDIDATE` | `RELEASED`);
  - `git` (`repository`, `sourceCommit`, `buildCommit`, `branch`);
  - `compiler` (`go`, `node`, `python`);
  - `components` и `artifactFiles` (SHA256 всех 6 бинарников: `panel/x-ui`, `panel/bin/xray-linux-amd64`, `panel/bin/geoip.dat`, `panel/bin/geosite.dat`, `awg/awg`, `awg/amneziawg-go`);
  - `releaseFiles` (SHA256 всех скриптов установки, оркестрации, systemd и release-контрактов);
  - `webPlaceholders` (хэш `registry.json` и контрольные суммы всех 5 заглушек);
  - `databaseSchema` (`tableCount = 25`, 24 таблицы приложения + `sqlite_sequence`, криптографический `schemaFingerprint`);
  - `signature` (`algorithm: Ed25519`, `publicKeyPath: configs/release/release-signing-pub.pem`, `signatureFile: release-manifest.json.sig`).

## 2. Три режима верификатора (`scripts/verify_release_consistency.py`)

```bash
# 1. Проверка дерева репозитория, LF/UTF-8, гигиены, AWG-архива, allModels() и подписи манифеста
python3 scripts/verify_release_consistency.py --local --require-signature

# 2. Проверка каталога собранных артефактов и подписи
python3 scripts/verify_release_consistency.py --artifact-dir /path/to/bundle --require-signature

# 3. Проверка живого production-сервера (бинарники, installed-release.json, SQLite 25 таблиц, активная заглушка, systemd unit)
python3 /opt/3xui-work-sun/scripts/verify_release_consistency.py \
  --installed --prefix /opt/3xui-pro-fork --systemd-unit 3xui-pro-fork.service --require-signature
```

Во всех трёх режимах ожидается `status: "CONSISTENT"` и `signature_verified: true`.
