#!/usr/bin/env python3
"""H04 9-stage safe update orchestrator with Ed25519 manifest verification and rollback."""
import argparse
import copy
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.parse
import urllib.request

try:
    import backup_candidate as backup
    import host_platform
    import recovery_journal
    from recovery_journal import RecoveryRequiredError
    import release_contract as contract
    import upgrade_candidate as ownership
except ImportError:  # pragma: no cover
    from release import backup_candidate as backup
    from release import host_platform
    from release import recovery_journal
    from release.recovery_journal import RecoveryRequiredError
    from release import release_contract as contract
    from release import upgrade_candidate as ownership


STAGES = (
    'CHECK',
    'VERIFY',
    'BACKUP',
    'DRY_RUN',
    'STAGING',
    'TEST',
    'DEPLOY',
    'VERIFY_POST',
    'COMPLETE',
)

DEFAULT_PATHS = {
    'prefix': Path('/opt/3xui-work-sun'),
    'data_dir': Path('/var/lib/3xui-work-sun'),
    'work_sun_state_dir': Path('/var/lib/3xui-work-sun'),
    'backup_root': Path('/var/backups/3xui-work-sun'),
    'staging_root': Path('/var/lib/3xui-work-sun/staging'),
    'systemd_dir': Path('/etc/systemd/system'),
    'nginx_conf': Path('/etc/nginx/conf.d/3xui-work-sun-preview.conf'),
    'web_root': Path('/var/www/3xui-work-sun'),
    'pubkey': Path(__file__).resolve().parents[1] / contract.DEFAULT_SIGNING_PUBKEY_REL,
}

# Maps artifact relative path -> (target relative path under prefix, file mode, is_elf64)
ARTIFACT_TARGETS = {
    'panel/x-ui': ('panel/x-ui', 0o700, True),
    'panel/bin/xray-linux-amd64': ('panel/bin/xray-linux-amd64', 0o700, True),
    'panel/bin/geoip.dat': ('panel/bin/geoip.dat', 0o644, False),
    'panel/bin/geosite.dat': ('panel/bin/geosite.dat', 0o644, False),
    'awg/awg': ('awg/awg', 0o700, True),
    'awg/amneziawg-go': ('awg/amneziawg-go', 0o700, True),
}

DEFAULT_MIN_DISK_BYTES = 512 * 1024 * 1024
DEFAULT_MIN_RAM_BYTES = 128 * 1024 * 1024


class SafeUpdateError(RuntimeError):
    """Base error for pre-deploy or verification failures (no live mutation occurred)."""


class SafeRollbackSucceededError(SafeUpdateError):
    """Raised when DEPLOY/post-VERIFY failed but rollback cleanly restored pre-update state."""

    def __init__(self, message, *, result=None):
        super().__init__(message)
        self.result = result or {}


def _default_run_cmd(args, *, timeout=30):
    return subprocess.run(
        list(args),
        capture_output=True,
        text=True,
        timeout=timeout,
        check=True,
    )


def _default_system_probe(prefix, backup_root):
    if os.name != 'posix' or os.geteuid() != 0:
        raise SafeUpdateError('root on Debian 13 or Ubuntu 24.04/26.04 LTS is required for live updates')
    try:
        host_info = host_platform.validate_supported_host()
    except RuntimeError as exc:
        raise SafeUpdateError(str(exc)) from exc
    if Path('/proc/1/comm').read_text(encoding='utf-8').strip() != 'systemd' or not shutil.which('systemctl'):
        raise SafeUpdateError('running systemd is required')

    mem_avail = DEFAULT_MIN_RAM_BYTES
    meminfo = Path('/proc/meminfo')
    if meminfo.is_file():
        for line in meminfo.read_text(encoding='utf-8').splitlines():
            if line.startswith('MemAvailable:'):
                mem_avail = int(line.split()[1]) * 1024
                break

    disk_target = backup_root if backup_root.exists() else prefix.parent
    disk_free = shutil.disk_usage(disk_target).free
    return {
        'os_id': host_info.os_id,
        'version_id': host_info.version_id,
        'arch': host_info.machine,
        'systemd': True,
        'disk_free_bytes': disk_free,
        'ram_available_bytes': mem_avail,
    }


def _atomic_install_file(source, destination, mode):
    """Copy source to private temp file inside destination.parent, fsync, and os.replace."""
    source = Path(source)
    destination = Path(destination)
    destination.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
    if destination.is_symlink():
        raise RecoveryRequiredError(f'refusing to overwrite symlink target: {destination}')

    tmp = destination.parent / f'.{destination.name}.swap-{secrets.token_hex(8)}'
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, 'O_NOFOLLOW', 0)
    fd = os.open(tmp, flags, mode)
    try:
        with source.open('rb') as src, os.fdopen(fd, 'wb') as dst:
            fd = -1
            if os.name == 'posix':
                os.fchmod(dst.fileno(), mode)
            while block := src.read(1024 * 1024):
                dst.write(block)
            dst.flush()
            os.fsync(dst.fileno())
        os.replace(tmp, destination)
        recovery_journal.sync_directory(destination.parent)
    finally:
        if fd >= 0:
            os.close(fd)
        if tmp.exists():
            tmp.unlink()


def _copy_to_private_dir(source, destination, mode):
    destination.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    _atomic_install_file(source, destination, mode)


def _snapshot_web_metadata(work_sun_state_dir, web_root):
    extra_files = {}
    extra_json = {}
    web_state_file = work_sun_state_dir / 'web-state.json'
    if web_state_file.is_file() and not web_state_file.is_symlink():
        extra_files['web/web-state.json'] = web_state_file
    active = web_root / 'active'
    meta = {'active_exists': False}
    if active.is_symlink():
        target = os.readlink(active)
        resolved = active.resolve()
        meta = {
            'active_exists': True,
            'symlink_target': target,
            'resolved': str(resolved),
            'index_sha256': contract.sha256_file(resolved / 'index.html') if (resolved / 'index.html').is_file() else None,
        }
    extra_json['web/active-placeholder.json'] = meta
    return extra_files, extra_json


class SafeUpdater:
    """9-stage atomic updater: CHECK->VERIFY->BACKUP->DRY_RUN->STAGING->TEST->DEPLOY->VERIFY->COMPLETE."""

    def __init__(
        self,
        *,
        prefix=DEFAULT_PATHS['prefix'],
        data_dir=DEFAULT_PATHS['data_dir'],
        work_sun_state_dir=DEFAULT_PATHS['work_sun_state_dir'],
        backup_root=DEFAULT_PATHS['backup_root'],
        staging_root=DEFAULT_PATHS['staging_root'],
        systemd_dir=DEFAULT_PATHS['systemd_dir'],
        nginx_conf=DEFAULT_PATHS['nginx_conf'],
        web_root=DEFAULT_PATHS['web_root'],
        pubkey_path=DEFAULT_PATHS['pubkey'],
        panel_unit='3xui-work-sun.service',
        openvpn_bin=Path('/usr/local/sbin/openvpn-errorfree'),
        min_disk_bytes=DEFAULT_MIN_DISK_BYTES,
        min_ram_bytes=DEFAULT_MIN_RAM_BYTES,
        system_probe_fn=None,
        run_cmd_fn=None,
        health_check_fn=None,
        verify_sig_fn=None,
        verify_elf_fn=None,
    ):
        self.prefix = Path(prefix)
        self.data_dir = Path(data_dir)
        self.work_sun_state_dir = Path(work_sun_state_dir)
        self.backup_root = Path(backup_root)
        self.staging_root = Path(staging_root)
        self.systemd_dir = Path(systemd_dir)
        self.nginx_conf = Path(nginx_conf)
        self.web_root = Path(web_root)
        self.pubkey_path = Path(pubkey_path)
        self.panel_unit = panel_unit
        self.openvpn_bin = Path(openvpn_bin)
        self.min_disk_bytes = min_disk_bytes
        self.min_ram_bytes = min_ram_bytes
        self.system_probe_fn = system_probe_fn or _default_system_probe
        self.run_cmd_fn = run_cmd_fn or _default_run_cmd
        self.health_check_fn = health_check_fn
        self.verify_sig_fn = verify_sig_fn or contract.verify_ed25519_signature
        self.verify_elf_fn = verify_elf_fn or contract.check_elf64_amd64

    @property
    def journal_path(self):
        return self.data_dir / 'update-journal.json'

    @property
    def installed_release_path(self):
        return self.work_sun_state_dir / 'installed-release.json'

    def _write_journal(self, journal, phase, **fields):
        updated = copy.deepcopy(journal)
        updated.update(fields)
        updated['phase'] = phase
        updated.setdefault('history', []).append({
            'phase': phase,
            'time': int(time.time()),
            'utc': recovery_journal.utc_now_iso(),
        })
        recovery_journal.atomic_write_json(
            self.journal_path,
            updated,
            mode=0o600,
            embed_integrity=True,
            write_sidecar=True,
        )
        return updated

    def _default_health_check(self, context):
        self.run_cmd_fn(['systemctl', 'is-active', '--quiet', self.panel_unit])
        db_path = self.data_dir / 'x-ui.db'
        if db_path.exists():
            recovery_journal.validate_sqlite_integrity(db_path)
        if self.nginx_conf.exists():
            self.run_cmd_fn(['nginx', '-t'])

    def _run_health_check(self, context):
        if self.health_check_fn is not None:
            self.health_check_fn(context)
        else:
            self._default_health_check(context)

    def stage_check(self):
        probe = self.system_probe_fn(self.prefix, self.backup_root)
        if probe.get('os_id') != 'debian' or str(probe.get('version_id')) != '13':
            raise SafeUpdateError(f'unsupported OS for safe update: {probe}')
        if probe.get('arch') != 'x86_64':
            raise SafeUpdateError(f"unsupported arch: {probe.get('arch')}")
        if not probe.get('systemd'):
            raise SafeUpdateError('systemd is required')
        if probe.get('disk_free_bytes', 0) < self.min_disk_bytes:
            raise SafeUpdateError('insufficient free disk space for safe update')
        if probe.get('ram_available_bytes', 0) < self.min_ram_bytes:
            raise SafeUpdateError('insufficient available RAM for safe update')

        recovery_state = recovery_journal.inspect_system_recovery(
            self.data_dir,
            backup_root=self.backup_root,
        )
        if recovery_state['recovery_required'] or recovery_state['interrupted_update'] or recovery_state['interrupted_reconcile']:
            raise RecoveryRequiredError(
                'system journals are not in clean READY state: ' +
                recovery_state['overall_status'] + '; ' + '; '.join(recovery_state['errors'])
            )

        db_path = self.data_dir / 'x-ui.db'
        if db_path.exists() or db_path.is_symlink():
            recovery_journal.validate_sqlite_integrity(db_path)

        return {'probe': probe, 'recovery_state': recovery_state}

    def stage_verify(self, bundle_dir, *, manifest_path=None, sig_path=None):
        bdir = Path(bundle_dir)
        if bdir.is_symlink() or not bdir.is_dir():
            raise SafeUpdateError(f'invalid update bundle directory: {bdir}')
        mpath = Path(manifest_path) if manifest_path else (bdir / 'release-manifest.json')
        spath = Path(sig_path) if sig_path else mpath.with_name(mpath.name + '.sig')
        if mpath.is_symlink() or not mpath.is_file():
            raise SafeUpdateError(f'missing release manifest: {mpath}')
        if spath.is_symlink() or not spath.is_file():
            raise SafeUpdateError(f'missing Ed25519 manifest signature: {spath}')

        manifest_bytes = mpath.read_bytes()
        sig_bytes = spath.read_bytes()
        try:
            self.verify_sig_fn(manifest_bytes, sig_bytes, self.pubkey_path)
        except Exception as exc:
            raise contract.SignatureVerificationError(
                f'Ed25519 manifest signature rejected: {exc}'
            ) from exc

        manifest = json.loads(manifest_bytes.decode('utf-8'))
        contract.validate_manifest_structure(manifest)

        # Verify every artifact file present in bundle matches exact manifest SHA256.
        artifact_map = manifest.get('artifactFiles', {})
        if not artifact_map:
            raise contract.ManifestValidationError('manifest artifactFiles map is empty')
        bundle_files = {}
        for rel, expected_sha in artifact_map.items():
            if rel not in ARTIFACT_TARGETS:
                raise contract.ManifestValidationError(f'unexpected artifact path in manifest: {rel}')
            src = bdir / rel
            if src.is_symlink() or not src.is_file():
                raise contract.ManifestValidationError(f'missing bundle artifact: {rel}')
            actual_sha = contract.sha256_file(src)
            if actual_sha != expected_sha:
                raise contract.ManifestValidationError(
                    f'SHA256 mismatch for staged bundle file {rel}: expected {expected_sha}, got {actual_sha}'
                )
            bundle_files[rel] = src

        openvpn_binary = None
        ovpn_comp = (manifest.get('components') or {}).get('openvpn-errorfree')
        if isinstance(ovpn_comp, dict):
            ovpn_src = bdir / 'openvpn-errorfree-linux-amd64'
            if ovpn_src.exists() or ovpn_src.is_symlink():
                if ovpn_src.is_symlink() or not ovpn_src.is_file():
                    raise contract.ManifestValidationError('unsafe openvpn-errorfree bundle file')
                expected_ovpn_sha = ovpn_comp.get('sha256')
                actual_ovpn_sha = contract.sha256_file(ovpn_src)
                if actual_ovpn_sha != expected_ovpn_sha:
                    raise contract.ManifestValidationError(
                        f'SHA256 mismatch for openvpn-errorfree-linux-amd64: expected {expected_ovpn_sha}, got {actual_ovpn_sha}'
                    )
                openvpn_binary = ovpn_src

        return {
            'manifest': manifest,
            'manifest_bytes': manifest_bytes,
            'manifest_sha256': contract.sha256_bytes(manifest_bytes),
            'bundle_files': bundle_files,
            'openvpn_binary': openvpn_binary,
        }

    def stage_backup(self, manifest):
        components = {}
        component_dirs = {'.': self.prefix}
        for rel in ARTIFACT_TARGETS:
            target = self.prefix / rel
            if target.exists() or target.is_symlink():
                components[rel] = target
            if target.parent.is_dir() and not target.parent.is_symlink():
                component_dirs[target.parent.relative_to(self.prefix).as_posix()] = target.parent

        units = {}
        for unit_name in (self.panel_unit, '3xui-work-sun-awg.service', '3xui-pro-fork.service', '3xui-pro-fork-awg.service'):
            upath = self.systemd_dir / unit_name
            if upath.is_file() and not upath.is_symlink():
                units[unit_name] = upath

        extra_files, extra_json = _snapshot_web_metadata(self.work_sun_state_dir, self.web_root)
        if self.nginx_conf.is_file() and not self.nginx_conf.is_symlink():
            extra_files['nginx/' + self.nginx_conf.name] = self.nginx_conf
        if self.installed_release_path.is_file() and not self.installed_release_path.is_symlink():
            extra_files['release/installed-release.json'] = self.installed_release_path

        awg_dir = self.data_dir / 'awg'
        snapshot = backup.create_backup(
            backup_root=self.backup_root,
            database=self.data_dir / 'x-ui.db',
            awg_dir=awg_dir,
            components=components,
            units=units,
            versions={
                'panel': manifest['components']['x-ui']['version'],
                'xray': manifest['components']['xray']['version'],
                'amneziawg-go': manifest['components']['amneziawg-go']['version'],
                'awg': manifest['components']['awg']['version'],
            },
            panel_data_dir=self.data_dir,
            component_directories=component_dirs,
            extra_files=extra_files,
            extra_json=extra_json,
            require_awg_files=False,
        )
        verified_manifest = backup.verify_backup(snapshot)
        return {'backup_path': snapshot, 'backup_manifest': verified_manifest}

    def stage_dry_run(self, verified, bundle_dir):
        manifest = verified['manifest']
        plan_changes = []
        affected_services = set()
        for rel, src in verified['bundle_files'].items():
            dst_rel, mode, is_elf = ARTIFACT_TARGETS[rel]
            dst = self.prefix / dst_rel
            new_sha = manifest['artifactFiles'][rel]
            old_sha = contract.sha256_file(dst) if dst.is_file() and not dst.is_symlink() else None
            changed = (old_sha != new_sha)
            plan_changes.append({
                'artifact': rel,
                'target': str(dst),
                'mode': oct(mode),
                'is_elf64': is_elf,
                'old_sha256': old_sha,
                'new_sha256': new_sha,
                'changed': changed,
            })
            if changed:
                affected_services.add(self.panel_unit)

        new_nginx = Path(bundle_dir) / 'configs' / 'nginx.conf'
        nginx_changed = False
        if new_nginx.is_file() and not new_nginx.is_symlink():
            if not self.nginx_conf.is_file() or contract.sha256_file(new_nginx) != contract.sha256_file(self.nginx_conf):
                nginx_changed = True
                affected_services.add('nginx')

        return {
            'plan': plan_changes,
            'nginx_changed': nginx_changed,
            'affected_services': sorted(affected_services),
            'target_version': manifest['version'],
        }

    def stage_staging_and_test(self, run_id, verified, bundle_dir, dry_run_plan):
        self.staging_root.mkdir(mode=0o700, parents=True, exist_ok=True)
        stage_dir = self.staging_root / run_id
        stage_dir.mkdir(mode=0o700, parents=False)

        staged_files = {}
        for rel, src in verified['bundle_files'].items():
            dst_rel, mode, is_elf = ARTIFACT_TARGETS[rel]
            staged_path = stage_dir / rel
            _copy_to_private_dir(src, staged_path, 0o700 if is_elf else 0o600)
            if contract.sha256_file(staged_path) != verified['manifest']['artifactFiles'][rel]:
                raise SafeUpdateError(f'staged copy digest mismatch: {rel}')
            if is_elf:
                self.verify_elf_fn(staged_path)
            staged_files[rel] = staged_path

        # Stage optional nginx candidate config and test it if changed.
        staged_nginx = None
        bundle_nginx = Path(bundle_dir) / 'configs' / 'nginx.conf'
        if dry_run_plan['nginx_changed'] and bundle_nginx.is_file():
            staged_nginx = stage_dir / 'nginx.conf'
            _copy_to_private_dir(bundle_nginx, staged_nginx, 0o600)
            self.run_cmd_fn(['nginx', '-t', '-c', str(staged_nginx)])

        staged_openvpn = None
        if verified.get('openvpn_binary') is not None:
            staged_openvpn = stage_dir / 'openvpn-errorfree-linux-amd64'
            _copy_to_private_dir(verified['openvpn_binary'], staged_openvpn, 0o700)
            expected_ovpn_sha = verified['manifest']['components']['openvpn-errorfree']['sha256']
            if contract.sha256_file(staged_openvpn) != expected_ovpn_sha:
                raise SafeUpdateError('staged openvpn-errorfree digest mismatch')
            self.verify_elf_fn(staged_openvpn)

        return {
            'stage_dir': stage_dir,
            'staged_files': staged_files,
            'staged_nginx': staged_nginx,
            'staged_openvpn': staged_openvpn,
        }

    def _restore_from_verified_backup(self, backup_path, affected_services):
        bpath = Path(backup_path)
        bmanifest = backup.verify_backup(bpath)
        src_meta = bmanifest['source_metadata']

        has_db_backup = 'database/x-ui.db' in bmanifest['files']
        panel_svcs = [s for s in affected_services if s != 'nginx']
        if has_db_backup and panel_svcs:
            for svc in panel_svcs:
                self.run_cmd_fn(['systemctl', 'stop', svc])

        for rel in sorted(bmanifest['files']):
            if rel.startswith('components/'):
                comp_rel = rel[len('components/'):]
                target = self.prefix / comp_rel
                mode = src_meta[rel]['mode']
                _atomic_install_file(bpath / rel, target, mode)
            elif rel == 'database/x-ui.db':
                target_db = self.data_dir / 'x-ui.db'
                for suffix in ('-wal', '-shm'):
                    sidecar = Path(str(target_db) + suffix)
                    if sidecar.exists() and not sidecar.is_symlink():
                        sidecar.unlink()
                mode = src_meta[rel].get('mode', 0o600)
                _atomic_install_file(bpath / rel, target_db, mode)
                for suffix in ('-wal', '-shm'):
                    sidecar = Path(str(target_db) + suffix)
                    if sidecar.exists() and not sidecar.is_symlink():
                        sidecar.unlink()
                recovery_journal.validate_sqlite_integrity(target_db)
            elif rel.startswith('units/'):
                unit_name = rel[len('units/'):]
                target = self.systemd_dir / unit_name
                mode = src_meta[rel]['mode']
                _atomic_install_file(bpath / rel, target, mode)
            elif rel.startswith('extras/nginx/'):
                mode = src_meta[rel]['mode']
                _atomic_install_file(bpath / rel, self.nginx_conf, mode)
            elif rel == 'extras/release/installed-release.json':
                mode = src_meta[rel]['mode']
                raw_inst = (bpath / rel).read_text(encoding='utf-8')
                try:
                    parsed_inst = json.loads(raw_inst)
                except ValueError:
                    _atomic_install_file(bpath / rel, self.installed_release_path, mode)
                else:
                    if isinstance(parsed_inst, dict):
                        parsed_inst.pop('_integrity', None)
                        recovery_journal.atomic_write_json(
                            self.installed_release_path,
                            parsed_inst,
                            mode=mode,
                            embed_integrity=True,
                            write_sidecar=True,
                        )
                    else:
                        _atomic_install_file(bpath / rel, self.installed_release_path, mode)

        if any(s != 'nginx' for s in affected_services):
            self.run_cmd_fn(['systemctl', 'daemon-reload'])
        for svc in affected_services:
            if svc == 'nginx':
                self.run_cmd_fn(['nginx', '-t'])
                self.run_cmd_fn(['systemctl', 'reload', 'nginx'])
            else:
                self.run_cmd_fn(['systemctl', 'restart', svc])

        self._run_health_check({'mode': 'rollback_verify', 'backup_path': str(bpath)})

    def run_update(self, bundle_dir, *, manifest_path=None, sig_path=None, dry_run=False):
        """Execute all 9 stages with durable update-journal.json and fail-closed rollback."""
        stages_completed = []

        # 1. CHECK
        self.stage_check()
        stages_completed.append('CHECK')

        # 2. VERIFY
        verified = self.stage_verify(bundle_dir, manifest_path=manifest_path, sig_path=sig_path)
        manifest = verified['manifest']
        stages_completed.append('VERIFY')

        # 4 (plan preview before mutating/backup if --dry-run? Wait: order is CHECK->VERIFY->BACKUP->DRY_RUN)
        # In --dry-run mode, do NOT create persistent backups or write journals!
        if dry_run:
            plan = self.stage_dry_run(verified, bundle_dir)
            stages_completed.extend(['BACKUP_SKIPPED_DRY_RUN', 'DRY_RUN'])
            return {
                'status': 'DRY_RUN_OK',
                'stages': stages_completed,
                'target_version': manifest['version'],
                'plan': plan,
            }

        run_id = time.strftime('%Y%m%dT%H%M%SZ', time.gmtime()) + '-' + secrets.token_hex(6)
        journal = {
            'schema': 1,
            'id': run_id,
            'phase': 'PREPARING',
            'target_version': manifest['version'],
            'manifest_sha256': verified['manifest_sha256'],
            'live_mutated': False,
            'backup': None,
            'staging_dir': None,
            'affected_services': [],
            'history': [],
        }
        self.data_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        journal = self._write_journal(journal, 'PREPARING')

        # 3. BACKUP
        bkp = self.stage_backup(manifest)
        backup_path = bkp['backup_path']
        journal = self._write_journal(journal, 'BACKUP_VERIFIED', backup=str(backup_path))
        stages_completed.append('BACKUP')

        # 4. DRY_RUN (plan verification)
        plan = self.stage_dry_run(verified, bundle_dir)
        journal = self._write_journal(journal, 'DRY_RUN', affected_services=plan['affected_services'])
        stages_completed.append('DRY_RUN')

        # 5. STAGING & 6. TEST
        try:
            journal = self._write_journal(journal, 'STAGING')
            staged = self.stage_staging_and_test(run_id, verified, bundle_dir, plan)
            stage_dir = staged['stage_dir']
            journal = self._write_journal(journal, 'STAGED', staging_dir=str(stage_dir))
            stages_completed.append('STAGING')

            journal = self._write_journal(journal, 'TESTING')
            # Re-verify backup integrity right before live mutation
            backup.verify_backup(backup_path)
            stages_completed.append('TEST')
        except Exception as exc:
            # Failed before any live mutation: clean staging and mark ROLLED_BACK cleanly.
            if journal.get('staging_dir') and Path(journal['staging_dir']).exists():
                shutil.rmtree(journal['staging_dir'], ignore_errors=True)
            self._write_journal(
                journal,
                'ROLLED_BACK',
                live_mutated=False,
                failed_phase=journal.get('phase'),
                error_class=type(exc).__name__,
            )
            raise SafeUpdateError(f'pre-deploy staging/test failed cleanly without live changes: {exc}') from exc

        # 7. DEPLOY & 8. VERIFY (post-deploy)
        affected_services = plan['affected_services'] or [self.panel_unit]
        try:
            journal = self._write_journal(journal, 'DEPLOYING', live_mutated=True)
            for rel, staged_src in staged['staged_files'].items():
                dst_rel, mode, _ = ARTIFACT_TARGETS[rel]
                _atomic_install_file(staged_src, self.prefix / dst_rel, mode)

            if staged['staged_nginx'] is not None:
                _atomic_install_file(staged['staged_nginx'], self.nginx_conf, 0o644)

            if staged.get('staged_openvpn') is not None:
                _atomic_install_file(staged['staged_openvpn'], self.openvpn_bin, 0o755)

            ovpn_unit_src = Path(bundle_dir) / 'configs' / 'systemd' / 'x-ui-openvpn@.service'
            ovpn_unit_installed = False
            if ovpn_unit_src.is_file() and not ovpn_unit_src.is_symlink():
                _atomic_install_file(ovpn_unit_src, self.systemd_dir / 'x-ui-openvpn@.service', 0o644)
                ovpn_unit_installed = True

            if ovpn_unit_installed or any(s != 'nginx' for s in affected_services):
                self.run_cmd_fn(['systemctl', 'daemon-reload'])
            for svc in affected_services:
                if svc == 'nginx':
                    self.run_cmd_fn(['nginx', '-t'])
                    self.run_cmd_fn(['systemctl', 'reload', 'nginx'])
                else:
                    self.run_cmd_fn(['systemctl', 'restart', svc])
            stages_completed.append('DEPLOY')

            journal = self._write_journal(journal, 'VERIFYING', live_mutated=True)
            self._run_health_check({
                'mode': 'post_deploy_verify',
                'manifest': manifest,
                'prefix': str(self.prefix),
                'data_dir': str(self.data_dir),
            })
            stages_completed.append('VERIFY_POST')

            self.work_sun_state_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
            installed_record = {
                'schemaVersion': 1,
                'project': contract.PROJECT_NAME,
                'version': manifest['version'],
                'releaseStatus': manifest['releaseStatus'],
                'manifestSha256': verified['manifest_sha256'],
                'components': manifest['components'],
                'installedAtUtc': recovery_journal.utc_now_iso(),
                'backupId': backup_path.name,
            }
            recovery_journal.atomic_write_json(
                self.installed_release_path,
                installed_record,
                mode=0o600,
                embed_integrity=True,
                write_sidecar=True,
            )

            if stage_dir.exists():
                shutil.rmtree(stage_dir, ignore_errors=True)

            journal = self._write_journal(journal, 'READY', staging_dir=None)
            stages_completed.append('COMPLETE')
            return {
                'status': 'COMPLETE',
                'phase': 'READY',
                'stages': stages_completed,
                'version': manifest['version'],
                'backup': str(backup_path),
                'journal': str(self.journal_path),
            }
        except Exception as deploy_exc:
            failed_phase = journal.get('phase', 'DEPLOYING')
            journal = self._write_journal(
                journal,
                'ROLLING_BACK',
                failed_phase=failed_phase,
                error_class=type(deploy_exc).__name__,
            )
            try:
                self._restore_from_verified_backup(backup_path, affected_services)
                if stage_dir.exists():
                    shutil.rmtree(stage_dir, ignore_errors=True)
                journal = self._write_journal(journal, 'ROLLED_BACK', staging_dir=None)
                stages_completed.append('SAFE_ROLLBACK')
                rollback_result = {
                    'status': 'ROLLED_BACK',
                    'phase': 'ROLLED_BACK',
                    'stages': stages_completed,
                    'backup': str(backup_path),
                    'error': str(deploy_exc),
                }
                raise SafeRollbackSucceededError(
                    f'SAFE_ROLLBACK_SUCCEEDED: deployment failed at {failed_phase} ({deploy_exc}); '
                    f'pre-update state restored from verified backup {backup_path}',
                    result=rollback_result,
                ) from deploy_exc
            except SafeRollbackSucceededError:
                raise
            except Exception as rollback_exc:
                self._write_journal(
                    journal,
                    'RECOVERY_REQUIRED',
                    rollback_error=str(rollback_exc),
                )
                raise RecoveryRequiredError(
                    f'update failed ({deploy_exc}) AND rollback failed ({rollback_exc}); '
                    f'verified backup preserved at {backup_path}'
                ) from rollback_exc

    def recover_status(self):
        return recovery_journal.inspect_system_recovery(
            self.data_dir,
            backup_root=self.backup_root,
        )

    def resume_interrupted(self):
        if not self.journal_path.exists() and not self.journal_path.is_symlink():
            return {'status': 'NO_UPDATE_JOURNAL', 'action': 'NONE'}

        def cleanup_staging(data):
            sdir = data.get('staging_dir')
            if isinstance(sdir, str) and sdir:
                sp = Path(sdir)
                try:
                    sp.resolve().relative_to(self.staging_root.resolve())
                except ValueError as exc:
                    raise RecoveryRequiredError(f'unsafe staging_dir in journal: {sdir}') from exc
                if sp.is_dir() and not sp.is_symlink():
                    shutil.rmtree(sp)

        return recovery_journal.recover_unfinished_journal(
            self.journal_path,
            staging_cleanup_fn=cleanup_staging,
        )

    def restore_backup_explicit(self, backup_id, *, confirm=False):
        if not confirm:
            raise SafeUpdateError('explicit --confirm-restore is required to restore from a backup')
        if not re.fullmatch(r'[A-Za-z0-9._-]+', str(backup_id)):
            raise SafeUpdateError(f'invalid backup identifier: {backup_id!r}')
        bpath = self.backup_root / backup_id
        if not bpath.is_dir() or bpath.is_symlink():
            raise RecoveryRequiredError(f'backup not found: {bpath}')
        affected = [self.panel_unit]
        if self.nginx_conf.exists():
            affected.append('nginx')
        self._restore_from_verified_backup(bpath, affected)
        if self.journal_path.exists():
            current = recovery_journal.read_verified_json(self.journal_path, require_private=True)
            self._write_journal(current, 'ROLLED_BACK', restored_from_backup=str(bpath))
        return {'status': 'RESTORED_FROM_BACKUP', 'backup': str(bpath)}


def _detect_panel_unit(prefix, explicit_unit=None):
    if explicit_unit:
        return explicit_unit
    if Path(prefix).name == '3xui-pro-fork':
        return '3xui-pro-fork.service'
    if (
        not Path('/etc/systemd/system/3xui-work-sun.service').exists()
        and Path('/etc/systemd/system/3xui-pro-fork.service').exists()
    ):
        return '3xui-pro-fork.service'
    return '3xui-work-sun.service'


DEFAULT_GITHUB_REPO = 'greatxof/3xui-work-sun'
MAX_REMOTE_ASSET_BYTES = 160 * 1024 * 1024
_SAFE_VERSION_RE = re.compile(r'^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$')
_SAFE_REPO_RE = re.compile(r'^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}/[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$')


class _HttpsAssetRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Allow HTTPS redirects only during release bundle downloads."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if urllib.parse.urlparse(newurl).scheme != 'https':
            raise SafeUpdateError('refused non-HTTPS redirect during release download')
        new_req = super().redirect_request(req, fp, code, msg, headers, newurl)
        if new_req is not None:
            old_host = urllib.parse.urlparse(req.full_url).netloc.lower()
            new_host = urllib.parse.urlparse(newurl).netloc.lower()
            if old_host != new_host:
                new_req.remove_header('Authorization')
        return new_req


def validate_version_selector(version):
    val = str(version or '').strip()
    if not val or val == 'latest':
        return 'latest'
    if not _SAFE_VERSION_RE.fullmatch(val) or '..' in val:
        raise SafeUpdateError(f'unsafe version selector: {version!r}')
    return val


def _validate_github_repo(repo):
    val = str(repo or '').strip()
    if not _SAFE_REPO_RE.fullmatch(val) or '..' in val:
        raise SafeUpdateError(f'unsafe GitHub repository: {repo!r}')
    return val


def _http_fetch_bytes(url, *, accept=None, max_bytes=MAX_REMOTE_ASSET_BYTES, opener=None):
    if urllib.parse.urlparse(url).scheme != 'https':
        raise SafeUpdateError(f'HTTPS URL required: {url}')
    headers = {'User-Agent': '3xui-work-sun-safe-updater'}
    if accept:
        headers['Accept'] = accept
    client = opener or urllib.request.build_opener(_HttpsAssetRedirectHandler())
    req = urllib.request.Request(url, headers=headers)
    buf = bytearray()
    with client.open(req, timeout=60) as resp:
        while chunk := resp.read(1024 * 1024):
            if len(buf) + len(chunk) > max_bytes:
                raise SafeUpdateError(f'downloaded asset exceeds {max_bytes} bytes: {url}')
            buf.extend(chunk)
    return bytes(buf)


def resolve_release_tag(version, *, github_repo=DEFAULT_GITHUB_REPO, opener=None):
    sel = validate_version_selector(version)
    repo = _validate_github_repo(github_repo)
    if sel != 'latest':
        return sel
    raw = _http_fetch_bytes(
        f'https://api.github.com/repos/{repo}/releases/latest',
        accept='application/vnd.github+json',
        max_bytes=4 * 1024 * 1024,
        opener=opener,
    )
    data = json.loads(raw.decode('utf-8'))
    return validate_version_selector(data.get('tag_name'))


def _populate_unchanged_artifacts(bdir, artifact_map, prefixes):
    for rel, expected_sha in artifact_map.items():
        dst = bdir / rel
        if dst.is_file():
            continue
        for base in prefixes:
            if not base:
                continue
            cand = Path(base) / rel
            if cand.is_file() and not cand.is_symlink() and contract.sha256_file(cand) == expected_sha:
                dst.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
                shutil.copyfile(cand, dst)
                break


def download_verified_release_bundle(
    version,
    dest_dir,
    *,
    github_repo=DEFAULT_GITHUB_REPO,
    pubkey_path=DEFAULT_PATHS['pubkey'],
    existing_prefix=DEFAULT_PATHS['prefix'],
    fallback_prefixes=(Path('/opt/3xui-pro-fork'),),
    opener=None,
):
    """Download a tag's signed manifest and verified binaries into a staging bundle dir."""
    repo = _validate_github_repo(github_repo)
    tag = resolve_release_tag(version, github_repo=repo, opener=opener)
    bdir = Path(dest_dir)
    bdir.mkdir(mode=0o700, parents=True, exist_ok=True)
    base_dl = f'https://github.com/{repo}/releases/download/{tag}'

    manifest_raw = _http_fetch_bytes(f'{base_dl}/release-manifest.json', max_bytes=4 * 1024 * 1024, opener=opener)
    sig_raw = _http_fetch_bytes(f'{base_dl}/release-manifest.json.sig', max_bytes=256, opener=opener)
    contract.verify_ed25519_signature(manifest_raw, sig_raw, pubkey_path)
    manifest = json.loads(manifest_raw.decode('utf-8'))
    contract.validate_manifest_structure(manifest)

    mpath = bdir / 'release-manifest.json'
    spath = bdir / 'release-manifest.json.sig'
    mpath.write_bytes(manifest_raw)
    spath.write_bytes(sig_raw)

    artifact_map = manifest.get('artifactFiles') or {}
    panel_expected = artifact_map.get('panel/x-ui')
    if not panel_expected:
        raise contract.ManifestValidationError('manifest missing artifactFiles[panel/x-ui]')
    panel_bytes = _http_fetch_bytes(f'{base_dl}/x-ui-linux-amd64', opener=opener)
    if contract.sha256_bytes(panel_bytes) != panel_expected:
        raise contract.ManifestValidationError('downloaded x-ui-linux-amd64 SHA256 mismatch')
    panel_dst = bdir / 'panel' / 'x-ui'
    panel_dst.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
    panel_dst.write_bytes(panel_bytes)
    contract.check_elf64_amd64(panel_dst)

    ovpn_comp = (manifest.get('components') or {}).get('openvpn-errorfree')
    if isinstance(ovpn_comp, dict) and ovpn_comp.get('sha256'):
        ovpn_bytes = _http_fetch_bytes(f'{base_dl}/openvpn-errorfree-linux-amd64', opener=opener)
        if contract.sha256_bytes(ovpn_bytes) != ovpn_comp['sha256']:
            raise contract.ManifestValidationError('downloaded openvpn-errorfree SHA256 mismatch')
        ovpn_dst = bdir / 'openvpn-errorfree-linux-amd64'
        ovpn_dst.write_bytes(ovpn_bytes)
        contract.check_elf64_amd64(ovpn_dst)

    _populate_unchanged_artifacts(bdir, artifact_map, (existing_prefix, *fallback_prefixes))
    return {
        'tag': tag,
        'bundle_dir': bdir,
        'manifest_path': mpath,
        'sig_path': spath,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--bundle-dir', type=Path, help='verified release bundle directory')
    parser.add_argument('--version', default=os.environ.get('XUI_VERSION', ''),
                        help='release tag to download and apply, or "latest" (defaults to XUI_VERSION env)')
    parser.add_argument('--github-repo', default=DEFAULT_GITHUB_REPO,
                        help='GitHub owner/repo for --version bundle download')
    parser.add_argument('--manifest', type=Path, help='path to release-manifest.json')
    parser.add_argument('--sig', type=Path, help='path to release-manifest.json.sig')
    parser.add_argument('--pubkey', type=Path, default=DEFAULT_PATHS['pubkey'])
    parser.add_argument('--dry-run', action='store_true', help='run CHECK/VERIFY/DRY_RUN without mutating system')
    parser.add_argument('--recover-status', action='store_true', help='inspect all runtime recovery journals')
    parser.add_argument('--resume-interrupted', action='store_true', help='clean up pre-live interrupted update or fail closed')
    parser.add_argument('--restore-backup', help='explicit operator-confirmed backup ID to restore')
    parser.add_argument('--confirm-restore', action='store_true', help='required confirmation flag for --restore-backup')
    parser.add_argument('--prefix', type=Path, default=DEFAULT_PATHS['prefix'])
    parser.add_argument('--data-dir', type=Path, default=DEFAULT_PATHS['data_dir'])
    parser.add_argument('--backup-root', type=Path, default=DEFAULT_PATHS['backup_root'])
    parser.add_argument('--panel-unit', help='systemd unit name (auto-detected if omitted)')
    args = parser.parse_args()

    panel_unit = _detect_panel_unit(args.prefix, args.panel_unit)
    updater = SafeUpdater(
        prefix=args.prefix,
        data_dir=args.data_dir,
        backup_root=args.backup_root,
        pubkey_path=args.pubkey,
        panel_unit=panel_unit,
    )

    if args.recover_status:
        print(json.dumps(updater.recover_status(), indent=2, sort_keys=True))
        return
    if args.resume_interrupted:
        print(json.dumps(updater.resume_interrupted(), indent=2, sort_keys=True))
        return
    if args.restore_backup:
        print(json.dumps(updater.restore_backup_explicit(args.restore_backup, confirm=args.confirm_restore), indent=2, sort_keys=True))
        return

    requested_ver = str(args.version or '').strip()
    if not args.bundle_dir and not requested_ver:
        parser.error('--bundle-dir or --version is required unless using --recover-status / --resume-interrupted / --restore-backup')

    if args.bundle_dir:
        result = updater.run_update(
            args.bundle_dir,
            manifest_path=args.manifest,
            sig_path=args.sig,
            dry_run=args.dry_run,
        )
    else:
        with tempfile.TemporaryDirectory(prefix='3xui-safe-update-') as tmp_bundle:
            dl = download_verified_release_bundle(
                requested_ver,
                Path(tmp_bundle),
                github_repo=args.github_repo,
                pubkey_path=args.pubkey,
                existing_prefix=args.prefix,
            )
            result = updater.run_update(
                dl['bundle_dir'],
                manifest_path=dl['manifest_path'],
                sig_path=dl['sig_path'],
                dry_run=args.dry_run,
            )
            result['release_tag'] = dl['tag']
    print(json.dumps(result, indent=2, sort_keys=True))


if __name__ == '__main__':
    try:
        main()
    except SafeRollbackSucceededError as exc:
        print(json.dumps(exc.result, indent=2, sort_keys=True), file=sys.stderr)
        print(str(exc), file=sys.stderr)
        raise SystemExit(1)
    except (SafeUpdateError, contract.SignatureVerificationError, contract.ManifestValidationError) as exc:
        print(f'SAFE_UPDATE_ABORTED: {exc}', file=sys.stderr)
        raise SystemExit(1)
    except RecoveryRequiredError as exc:
        print(str(exc), file=sys.stderr)
        raise SystemExit(2)
