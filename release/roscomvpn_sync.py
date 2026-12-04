#!/usr/bin/env python3
"""SSRF-safe hydraponique/roscomvpn-routing synchronizer and cache manager for 3xui-work-sun."""
from __future__ import annotations

import datetime
import hashlib
import http.client
import io
import ipaddress
import json
import os
from pathlib import Path
import re
import socket
import sqlite3
import ssl
import tarfile
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request

try:
    import path_safety
except ImportError:  # pragma: no cover
    from release import path_safety


DEFAULT_DB_FILE = Path('/var/lib/3xui-pro-fork/x-ui.db')
DEFAULT_CACHE_DIR = Path('/var/lib/3xui-pro-fork/routing-cache')
MAX_JSON_BYTES = 2 * 1024 * 1024
MAX_BIN_BYTES = 8 * 1024 * 1024
MAX_EXTRACTED_BYTES = 8 * 1024 * 1024
MAX_REDIRECTS = 5
DEFAULT_SYNC_INTERVAL_HOURS = 6
SAFE_FILENAME_RE = re.compile(r'^[a-z0-9._-]+\.(mrs|dat|yaml|json)$')

DEFAULT_ENDPOINTS = {
    'happ': {
        'default': 'https://raw.githubusercontent.com/hydraponique/roscomvpn-routing/main/HAPP/DEFAULT.JSON',
        'whitelist': 'https://raw.githubusercontent.com/hydraponique/roscomvpn-routing/main/HAPP/WHITELIST.JSON',
        'jsonsub': 'https://raw.githubusercontent.com/hydraponique/roscomvpn-routing/main/HAPP/JSONSUB.JSON',
    },
    'incy': {
        'default': 'https://raw.githubusercontent.com/hydraponique/roscomvpn-routing/main/INCY/DEFAULT.JSON',
        'whitelist': 'https://raw.githubusercontent.com/hydraponique/roscomvpn-routing/main/INCY/WHITELIST.JSON',
        'jsonsub': 'https://raw.githubusercontent.com/hydraponique/roscomvpn-routing/main/INCY/JSONSUB.JSON',
    },
    'mihomo_yaml': 'https://raw.githubusercontent.com/hydraponique/roscomvpn-routing/main/MIHOMO/default.yaml',
    'geoip_dat': 'https://github.com/hydraponique/roscomvpn-geoip/releases/latest/download/geoip.dat',
    'geoip_sha256': 'https://github.com/hydraponique/roscomvpn-geoip/releases/latest/download/geoip.dat.sha256',
    'geoip_mihomo': 'https://github.com/hydraponique/roscomvpn-geoip/releases/latest/download/mihomo.tar.gz',
    'geosite_dat': 'https://github.com/hydraponique/roscomvpn-geosite/releases/latest/download/geosite.dat',
    'geosite_sha256': 'https://github.com/hydraponique/roscomvpn-geosite/releases/latest/download/geosite.dat.sha256',
    'geosite_mihomo': 'https://github.com/hydraponique/roscomvpn-geosite/releases/latest/download/mihomo.tar.gz',
}


class RoscomVPNSyncError(RuntimeError):
    """Raised when roscomvpn-routing synchronization or SSRF validation fails."""


def is_blocked_ip_address(ip_str: str) -> bool:
    """Return True if IP is loopback, private, link-local, multicast, unspecified, or reserved."""
    try:
        addr = ipaddress.ip_address(ip_str.strip('[]'))
    except ValueError:
        return True
    if getattr(addr, 'ipv4_mapped', None) is not None:
        addr = addr.ipv4_mapped
    return (
        addr.is_loopback
        or addr.is_private
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_unspecified
        or addr.is_reserved
    )


def validate_ssrf_https_url(raw_url: str, *, allow_private: bool = False) -> urllib.parse.ParseResult:
    """Ensure URL uses HTTPS and resolves only to public non-internal IP addresses."""
    trimmed = str(raw_url or '').strip()
    parsed = urllib.parse.urlparse(trimmed)
    if parsed.scheme.lower() != 'https' or not parsed.hostname:
        raise RoscomVPNSyncError(f'only https:// URLs with valid host are allowed: {raw_url!r}')
    if not allow_private:
        host = parsed.hostname
        try:
            ipaddress.ip_address(host.strip('[]'))
            resolved = [host.strip('[]')]
        except ValueError:
            try:
                infos = socket.getaddrinfo(host, parsed.port or 443, type=socket.SOCK_STREAM)
            except OSError as exc:
                raise RoscomVPNSyncError(f'cannot resolve host {host!r}: {exc}') from exc
            resolved = [info[4][0] for info in infos if info and len(info) >= 5 and info[4]]

        if not resolved:
            raise RoscomVPNSyncError(f'host {host!r} resolved to no addresses')
        for ip_str in resolved:
            if is_blocked_ip_address(ip_str):
                raise RoscomVPNSyncError(f'blocked non-public target address {ip_str} for {host!r}')
    return parsed


class _SafeRedirectHandler(urllib.request.HTTPRedirectHandler):
    def __init__(self, allow_private: bool = False):
        super().__init__()
        self._allow_private = allow_private

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        resolved = urllib.parse.urljoin(req.full_url, newurl)
        validate_ssrf_https_url(resolved, allow_private=self._allow_private)
        return super().redirect_request(req, fp, code, msg, headers, resolved)


def fetch_https_bytes(
    url: str,
    *,
    max_bytes: int,
    timeout: float = 15.0,
    ssl_context: ssl.SSLContext | None = None,
    allow_private: bool = False,
) -> bytes:
    """Fetch bounded bytes from an SSRF-validated HTTPS endpoint."""
    validate_ssrf_https_url(url, allow_private=allow_private)
    ctx = ssl_context or ssl.create_default_context()
    opener = urllib.request.build_opener(
        _SafeRedirectHandler(allow_private=allow_private),
        urllib.request.HTTPSHandler(context=ctx),
    )
    req = urllib.request.Request(url, headers={'User-Agent': '3xui-work-sun-roscomvpn/1.4'})
    try:
        with opener.open(req, timeout=timeout) as resp:
            status = getattr(resp, 'status', 200)
            if status < 200 or status >= 300:
                raise RoscomVPNSyncError(f'HTTP {status} from {url}')
            data = resp.read(max_bytes + 1)
    except (urllib.error.URLError, http.client.HTTPException, OSError) as exc:
        raise RoscomVPNSyncError(f'fetch failed for {url}: {exc}') from exc
    if len(data) > max_bytes:
        raise RoscomVPNSyncError(f'response exceeds {max_bytes} byte limit for {url}')
    return data


def _extract_safe_mrs(tar_gz: bytes, prefix: str) -> dict[str, bytes]:
    out: dict[str, bytes] = {}
    total = 0
    with tarfile.open(fileobj=io.BytesIO(tar_gz), mode='r:gz') as tf:
        for member in tf.getmembers():
            if member.isdir():
                continue
            if not member.isreg():
                raise RoscomVPNSyncError(f'unsafe tar entry type for {member.name!r}')
            clean = Path(member.name).as_posix()
            if clean.startswith('/') or '..' in clean.split('/'):
                raise RoscomVPNSyncError(f'unsafe tar path {member.name!r}')
            base = Path(clean).name.lower()
            if not base.endswith('.mrs'):
                continue
            target = f'{prefix}-{base}'
            if not SAFE_FILENAME_RE.match(target):
                continue
            stream = tf.extractfile(member)
            if stream is None:
                continue
            content = stream.read(MAX_BIN_BYTES + 1)
            if len(content) > MAX_BIN_BYTES:
                raise RoscomVPNSyncError(f'mrs entry {base!r} exceeds limit')
            total += len(content)
            if total > MAX_EXTRACTED_BYTES:
                raise RoscomVPNSyncError('extracted mrs archive exceeds total limit')
            out[target] = content
    if not out:
        raise RoscomVPNSyncError(f'no .mrs entries found in {prefix} archive')
    return out


def _atomic_write_bytes(dest: Path, data: bytes) -> None:
    dest.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix='.tmp-roscomvpn-', dir=str(dest.parent))
    tmp_path = Path(tmp_name)
    try:
        os.write(fd, data)
        os.close(fd)
        fd = -1
        tmp_path.chmod(0o644)
        tmp_path.replace(dest)
    finally:
        if fd >= 0:
            os.close(fd)
        tmp_path.unlink(missing_ok=True)


def _read_db_setting(db_path: Path, key: str) -> dict | None:
    if not db_path.is_file():
        return None
    conn = sqlite3.connect(str(db_path))
    try:
        row = conn.execute('SELECT value FROM settings WHERE key = ?', (key,)).fetchone()
    except sqlite3.Error:
        return None
    finally:
        conn.close()
    if not row or not row[0]:
        return None
    return json.loads(row[0])


def _write_db_setting(db_path: Path, key: str, payload: dict) -> None:
    if not db_path.is_file():
        return
    raw = json.dumps(payload, separators=(',', ':'), ensure_ascii=False)
    conn = sqlite3.connect(str(db_path))
    try:
        cur = conn.execute('UPDATE settings SET value = ? WHERE key = ?', (raw, key))
        if cur.rowcount == 0:
            conn.execute('INSERT INTO settings (key, value) VALUES (?, ?)', (key, raw))
        conn.commit()
    finally:
        conn.close()


def _format_utc_rfc3339(ts: int) -> str:
    return datetime.datetime.fromtimestamp(int(ts), tz=datetime.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')


def _enrich_sync_meta(meta: dict, interval_hours: int = DEFAULT_SYNC_INTERVAL_HOURS) -> dict:
    out = dict(meta)
    out['syncIntervalHours'] = int(out.get('syncIntervalHours') or interval_hours)
    last_ts = int(out.get('lastSyncAt') or 0)
    if last_ts > 0:
        out['lastSyncedAt'] = _format_utc_rfc3339(last_ts)
        out['nextSyncAt'] = _format_utc_rfc3339(last_ts + out['syncIntervalHours'] * 3600)
    else:
        out.setdefault('lastSyncedAt', '')
        out.setdefault('nextSyncAt', _format_utc_rfc3339(int(time.time()) + out['syncIntervalHours'] * 3600))
    return out


def get_status(
    *,
    cache_dir: Path | None = None,
    db_path: Path | None = None,
) -> dict:
    """Return roscomvpn-routing cache inventory and persisted sync metadata."""
    cdir = path_safety.safe_confined_path(cache_dir or DEFAULT_CACHE_DIR)
    dpath = path_safety.safe_confined_path(db_path or DEFAULT_DB_FILE)
    meta = _read_db_setting(dpath, 'roscomvpnSyncMeta') or {
        'status': 'never_synced',
        'lastSyncAt': 0,
        'sourceRepo': 'hydraponique/roscomvpn-routing',
        'files': {},
    }
    files = dict(meta.get('files') or {})
    if cdir.is_dir():
        for p in sorted(cdir.iterdir()):
            if p.is_file() and SAFE_FILENAME_RE.match(p.name) and p.name not in files:
                raw = p.read_bytes()
                files[p.name] = {
                    'name': p.name,
                    'sha256': hashlib.sha256(raw).hexdigest(),
                    'size': len(raw),
                    'updatedAt': int(p.stat().st_mtime),
                }
    meta['files'] = files
    meta = _enrich_sync_meta(meta)
    return {
        'cacheDir': str(cdir),
        'fileCount': len(files),
        'hasGeoFiles': 'geoip.dat' in files and 'geosite.dat' in files,
        'meta': meta,
    }


def _verify_sha256_text(data: bytes, sha_raw: bytes, label: str) -> None:
    fields = sha_raw.decode('utf-8', errors='replace').strip().split()
    if not fields:
        raise RoscomVPNSyncError(f'empty sha256 response for {label}')
    want = fields[0].lower()
    got = hashlib.sha256(data).hexdigest().lower()
    if want != got:
        raise RoscomVPNSyncError(f'sha256 mismatch for {label}: got {got}, want {want}')


def sync_now(
    *,
    cache_dir: Path | None = None,
    db_path: Path | None = None,
    endpoints: dict | None = None,
    dry_run: bool = False,
    ssl_context: ssl.SSLContext | None = None,
    allow_private: bool = False,
) -> dict:
    """Fetch, verify, and atomically cache roscomvpn-routing artifacts."""
    cdir = path_safety.safe_confined_path(cache_dir or DEFAULT_CACHE_DIR)
    dpath = path_safety.safe_confined_path(db_path or DEFAULT_DB_FILE)
    eps = endpoints or DEFAULT_ENDPOINTS

    staged: dict[str, bytes] = {}
    errors: list[str] = []

    def _fetch_json_profiles(kind: str, urls: dict[str, str]) -> None:
        for prof, u in urls.items():
            try:
                raw = fetch_https_bytes(u, max_bytes=MAX_JSON_BYTES, ssl_context=ssl_context, allow_private=allow_private)
                obj = json.loads(raw.decode('utf-8'))
                if not isinstance(obj, dict) or not obj:
                    raise RoscomVPNSyncError(f'{kind}-{prof} is not a valid JSON object')
                staged[f'{kind}-{prof}.json'] = raw
            except (RoscomVPNSyncError, ValueError, UnicodeDecodeError) as exc:
                errors.append(f'{kind}-{prof}: {exc}')

    _fetch_json_profiles('happ', eps.get('happ', {}))
    _fetch_json_profiles('incy', eps.get('incy', {}))

    if eps.get('mihomo_yaml'):
        try:
            raw_yaml = fetch_https_bytes(eps['mihomo_yaml'], max_bytes=MAX_JSON_BYTES, ssl_context=ssl_context, allow_private=allow_private)
            if 'rules:' not in raw_yaml.decode('utf-8'):
                raise RoscomVPNSyncError('mihomo yaml missing rules:')
            staged['mihomo-default.yaml'] = raw_yaml
        except (RoscomVPNSyncError, UnicodeDecodeError) as exc:
            errors.append(f'mihomo-default.yaml: {exc}')

    for name, dat_key, sha_key in (
        ('geoip.dat', 'geoip_dat', 'geoip_sha256'),
        ('geosite.dat', 'geosite_dat', 'geosite_sha256'),
    ):
        dat_url = eps.get(dat_key)
        if not dat_url:
            continue
        try:
            dat_bytes = fetch_https_bytes(dat_url, max_bytes=MAX_BIN_BYTES, ssl_context=ssl_context, allow_private=allow_private)
            if eps.get(sha_key):
                sha_bytes = fetch_https_bytes(eps[sha_key], max_bytes=1024, ssl_context=ssl_context, allow_private=allow_private)
                _verify_sha256_text(dat_bytes, sha_bytes, name)
            staged[name] = dat_bytes
        except RoscomVPNSyncError as exc:
            errors.append(f'{name}: {exc}')

    for prefix, tgz_key in (('geoip', 'geoip_mihomo'), ('geosite', 'geosite_mihomo')):
        tgz_url = eps.get(tgz_key)
        if not tgz_url:
            continue
        try:
            tgz_bytes = fetch_https_bytes(tgz_url, max_bytes=MAX_BIN_BYTES, ssl_context=ssl_context, allow_private=allow_private)
            staged.update(_extract_safe_mrs(tgz_bytes, prefix))
        except (RoscomVPNSyncError, tarfile.TarError, OSError) as exc:
            errors.append(f'{prefix}-mihomo: {exc}')

    if not staged:
        raise RoscomVPNSyncError('; '.join(errors) or 'no artifacts fetched')

    now_ts = int(time.time())
    files_meta: dict[str, dict] = {}
    for fname, content in sorted(staged.items()):
        if not dry_run:
            _atomic_write_bytes(cdir / fname, content)
        files_meta[fname] = {
            'name': fname,
            'sha256': hashlib.sha256(content).hexdigest(),
            'size': len(content),
            'updatedAt': now_ts,
        }

    meta = _enrich_sync_meta({
        'status': 'degraded' if errors else 'ok',
        'lastSyncAt': now_ts,
        'lastError': '; '.join(errors) if errors else '',
        'sourceRepo': 'hydraponique/roscomvpn-routing',
        'files': files_meta,
    })
    if not dry_run:
        _write_db_setting(dpath, 'roscomvpnSyncMeta', meta)
    return {
        'cacheDir': str(cdir),
        'dryRun': dry_run,
        'fileCount': len(files_meta),
        'errors': errors,
        'meta': meta,
    }
