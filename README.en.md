# 3XUI-WORK-SUN

Independent, production-hardened Debian 13 (`amd64`, `systemd`) server stack combining a hardened `3x-ui` panel (`3.11.0-work-sun`), `Xray` (`26.11.9`), strict two-domain `Nginx` + ACME TLS, an atomic multi-site offline HTML5 web placeholder manager, and **six independent native inbounds**.

Repository: `https://github.com/greatxof/3xui-work-sun` (standalone repository, not a GitHub fork).

## Architecture Highlights

- **Six Independent Native Inbounds**:
  - `VLESS-REALITY-XHTTP-H2` (P0, TCP `8443`, Xray)
  - `VLESS-TLS-XHTTP-H2` (P1, public TCP `443` via Nginx TLS → `127.0.0.1:19441`, Xray)
  - `VLESS-REALITY-VISION` (P3, TCP `9443`, raw/`tcp` + `xtls-rprx-vision`, Xray)
  - `WIREGUARD` (UDP `51820`, `10.89.8.0/24`, `noKernelTun: true`, MTU `1420`, pure WireGuard with zero AWG parameters, Xray)
  - `AMNEZIAWG-3.1` (UDP `29177`, `10.88.32.0/24`, embedded `amneziawgnet` + `amneziawg-go 3.1.20260828` + `awg 3.1.20260812` + `HeaderProtectionKey`, `kernelMode: false`, MTU `1420`)
  - `HYSTERIA2` (UDP `24443`, Hysteria v2 QUIC/TLS ALPN `h3`, strict system CA verification, Xray)
- **Strict WireGuard / AmneziaWG 3.1 Isolation**: separate runtime owners, UDP listeners, keys, subnets, peers, and acceptance tests.
- **Five Production Hardening Pillars (`H01–H05`)**:
  - **H01**: True zero-downtime `AMNEZIAWG-3.1` peer CRUD via hot gRPC reconcile (`0` Xray restarts, `0` drops on surviving peers, `< 1 s` convergence).
  - **H02**: Crash-safe atomic JSON journals (`O_CREAT|O_EXCL|O_NOFOLLOW`, `fsync` + dir `fsync` + integrity sidecars), fail-closed `RECOVERY_REQUIRED`, `SQLite PRAGMA integrity_check`, `veth` TOCTOU/ABA guard (`CAP_NET_ADMIN`), and verified hard power-cut recovery.
  - **H03**: Independent WireGuard & AmneziaWG 3.1 PMTUD + encapsulation + PQ TLSv1.3 (`X25519MLKEM768`) matrix across client MTUs `1420..1280` while preserving server MTU `1420`.
  - **H04**: 9-stage `SafeUpdater` (`CHECK → VERIFY → BACKUP → DRY_RUN → STAGING → TEST → DEPLOY → VERIFY_POST → COMPLETE`) with Ed25519 manifest signature checks, SHA256/ELF64 verification, and automatic rollback.
  - **H05**: Ed25519-signed `release-manifest.json` + `.sig` and `scripts/verify_release_consistency.py` enforcing source-to-production parity.
- **Multi-Site Offline Web Placeholders**: five byte-identical zero-external-request HTML5 sites (`xonix`, `screenlab-v2`, `ekranlab-offline`, `lode-runner`, `lode-runner-mac1984`) with atomic symlink switching (`3xui-work-sun web ...`), `/favicon.ico → 204`, zero Xray restarts, and zero VPN drops.

## Quick Start (One-Line Public Install / Upgrade — No `GH_TOKEN` Required)

```bash
# Clean install (6 native inbounds + Jolymmiles Xray-core + h2Flow inbound with REALITY auto Self-Steal):
curl -fsSL https://raw.githubusercontent.com/greatxof/3xui-work-sun/main/quick-install.sh | sudo bash -s -- \
  --domain example.com \
  --sub-domain sub.example.com \
  --acme-email admin@example.com \
  --core jolymmiles-h2flow \
  --with-h2flow-inbound \
  --reality-mode auto

# In-place upgrade over an existing host:
curl -fsSL https://raw.githubusercontent.com/greatxof/3xui-work-sun/main/quick-install.sh | sudo bash -s -- \
  --upgrade --core jolymmiles-h2flow

# Manual CLI & verification after install:
sudo 3xui-work-sun web list
sudo 3xui-work-sun preflight check-config --config /opt/3xui-pro-fork/panel/bin/config.json --json
sudo 3xui-work-sun inbound verify-h2flow --json

sudo python3 /opt/3xui-work-sun/scripts/verify_release_consistency.py \
  --installed --require-signature
```

## Documentation Index

- Primary Russian overview: [README.md](README.md)
- Final Migration & Qualification Report (sections A–L, honest Quality Gates): [docs/FINAL_PROJECT_MIGRATION_REPORT.md](docs/FINAL_PROJECT_MIGRATION_REPORT.md)
- Architecture & ADRs: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md), [docs/DECISIONS.md](docs/DECISIONS.md)
- Installation, Upgrade & Recovery: [docs/INSTALLATION.md](docs/INSTALLATION.md), [docs/UPGRADE_AND_ROLLBACK.md](docs/UPGRADE_AND_ROLLBACK.md), [docs/RECOVERY.md](docs/RECOVERY.md)
- Operations & Testing: [docs/OPERATIONS.md](docs/OPERATIONS.md), [docs/TESTING.md](docs/TESTING.md)
- Protocols: [docs/protocols/README.md](docs/protocols/README.md)
- Production Hardening (`H01–H05`): [docs/hardening01/H01_AWG_ZERO_DOWNTIME.md](docs/hardening01/H01_AWG_ZERO_DOWNTIME.md) … [H05](docs/hardening01/H05_RELEASE_CONSISTENCY.md)
- Web Placeholders & Browser QA: [docs/web/README.md](docs/web/README.md), [docs/web/BROWSER_QA_REPORT.md](docs/web/BROWSER_QA_REPORT.md)
