"""Atomic placeholder deployment, durable state management, HTTP verification, and local preview."""
from contextlib import contextmanager
from datetime import datetime, timezone
from functools import partial
import http.server
import json
import os
from pathlib import Path
import secrets
import shutil
import socketserver
import subprocess
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

from .builder import _mkdir_traversable, stage_site
from .registry import (
    DEFAULT_NGINX_CONF,
    DEFAULT_PLACEHOLDERS_DIR,
    DEFAULT_REGISTRY_PATH,
    DEFAULT_STATE_FILE,
    DEFAULT_WEB_ROOT,
    load_registry,
)
from .validator import (
    DeployError,
    SiteValidationError,
    check_regular_non_symlink,
    extract_html_title,
    sha256_bytes,
    validate_release_target,
    validate_site_bundle,
    validate_site_id,
)

if os.name == 'posix':
    import fcntl
else:
    import msvcrt


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')


def _fsync_dir(path: Path) -> None:
    if os.name != 'posix':
        return
    flags = os.O_RDONLY | getattr(os, 'O_DIRECTORY', 0)
    fd = os.open(path, flags)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def atomic_write_bytes(path: Path, data: bytes, mode: int = 0o600) -> None:
    """Write data atomically to path using temp file, fsync, and os.replace."""
    path = Path(path)
    path.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix='.tmp-', dir=str(path.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, 'wb') as handle:
            if os.name == 'posix':
                os.fchmod(handle.fileno(), mode)
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        if os.name == 'posix':
            os.chmod(tmp_path, mode)
        os.replace(tmp_path, path)
        _fsync_dir(path.parent)
    finally:
        if tmp_path.exists() or tmp_path.is_symlink():
            tmp_path.unlink(missing_ok=True)


def atomic_swap_symlink(link_path: Path, target_dir: Path) -> None:
    """Atomically swap link_path -> target_dir via temporary symlink and os.replace."""
    link_path = Path(link_path)
    target_dir = Path(target_dir)
    if link_path.exists() and not link_path.is_symlink():
        raise DeployError(f'active target exists and is not a symlink: {link_path}')

    tmp_link = link_path.parent / f'.active.tmp.{secrets.token_hex(6)}'
    try:
        os.symlink(str(target_dir), str(tmp_link), target_is_directory=True)
        try:
            os.replace(tmp_link, link_path)
        except PermissionError:
            # Windows without symlink replace privilege cannot replace an existing dir symlink atomically.
            if os.name != 'nt' or not link_path.is_symlink():
                raise
            link_path.unlink()
            os.replace(tmp_link, link_path)
        _fsync_dir(link_path.parent)
    finally:
        if tmp_link.is_symlink() or tmp_link.exists():
            tmp_link.unlink(missing_ok=True)


@contextmanager
def state_lock(state_file: Path):
    """Acquire an exclusive advisory lock protecting state_file transitions."""
    state_file = Path(state_file)
    state_file.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
    lock_path = state_file.with_suffix(state_file.suffix + '.lock')
    flags = os.O_CREAT | os.O_RDWR | getattr(os, 'O_NOFOLLOW', 0)
    fd = os.open(lock_path, flags, 0o600)
    try:
        if os.name == 'posix':
            fcntl.flock(fd, fcntl.LOCK_EX)
        else:
            msvcrt.locking(fd, msvcrt.LK_LOCK, 1)
        yield
    finally:
        try:
            if os.name == 'posix':
                fcntl.flock(fd, fcntl.LOCK_UN)
            else:
                os.lseek(fd, 0, os.SEEK_SET)
                msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
        except OSError:
            pass
        os.close(fd)


def default_state() -> dict:
    """Return initial durable state structure."""
    return {
        'schemaVersion': 1,
        'phase': 'UNINITIALIZED',
        'mode': 'single',
        'activeSite': None,
        'previousSite': None,
        'activeRelease': None,
        'previousRelease': None,
        'activeSha256': None,
        'domainMap': {},
        'history': [],
        'updatedAt': _utc_now(),
    }


def load_state(state_file: Path | None = None, *, strict_mode: bool = False) -> dict:
    """Load web-state.json or return default_state() if absent."""
    path = Path(state_file) if state_file else DEFAULT_STATE_FILE
    if not path.exists() and not path.is_symlink():
        return default_state()
    check_regular_non_symlink(path, private_mode=strict_mode)
    try:
        data = json.loads(path.read_text(encoding='utf-8'))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise DeployError(f'corrupted state file {path}: {exc}') from exc
    if not isinstance(data, dict) or data.get('schemaVersion') != 1:
        raise DeployError(f'unsupported web-state.json schema in {path}')
    data.setdefault('mode', 'single')
    data.setdefault('domainMap', {})
    data.setdefault('history', [])
    return data


def save_state(state_file: Path, state: dict) -> None:
    """Persist web-state.json atomically with private mode 0600."""
    payload = dict(state)
    payload['schemaVersion'] = 1
    payload['updatedAt'] = _utc_now()
    history = list(payload.get('history', []))
    payload['history'] = history[-25:]
    atomic_write_bytes(
        Path(state_file),
        (json.dumps(payload, indent=2, ensure_ascii=False) + '\n').encode('utf-8'),
        mode=0o600,
    )


def default_command_runner(cmd: list[str]) -> subprocess.CompletedProcess:
    """Default safe subprocess runner (list args only, shell=False)."""
    if any('xray' in str(part).lower() for part in cmd):
        raise DeployError('web manager is forbidden from executing xray commands')
    return subprocess.run(cmd, capture_output=True, text=True, timeout=30, check=True)


def run_nginx_reload(runner=None) -> None:
    """Validate Nginx syntax and reload Nginx gracefully; never touch Xray."""
    exec_fn = runner or default_command_runner
    try:
        res_test = exec_fn(['nginx', '-t'])
        if hasattr(res_test, 'returncode') and res_test.returncode != 0:
            raise DeployError(f'nginx -t failed: {getattr(res_test, "stderr", "")}')
        res_reload = exec_fn(['systemctl', 'reload', 'nginx'])
        if hasattr(res_reload, 'returncode') and res_reload.returncode != 0:
            raise DeployError(f'systemctl reload nginx failed: {getattr(res_reload, "stderr", "")}')
    except DeployError:
        raise
    except (OSError, subprocess.SubprocessError) as exc:
        raise DeployError(f'nginx validation/reload failed: {exc}') from None


def _sync_legacy_decoy(legacy_decoy_dir: Path | None, html_bytes: bytes) -> tuple[bool, bytes | None]:
    """Safely update legacy decoy index.html only if directory is owned/regular."""
    if not legacy_decoy_dir:
        return False, None
    decoy_dir = Path(legacy_decoy_dir)
    if decoy_dir.is_symlink():
        return False, None
    _mkdir_traversable(decoy_dir, 0o755)
    target = decoy_dir / 'index.html'
    if target.is_symlink():
        raise DeployError(f'legacy decoy index.html must not be a symlink: {target}')
    old_bytes = target.read_bytes() if target.is_file() else None
    atomic_write_bytes(target, html_bytes, mode=0o644)
    return True, old_bytes


def deploy_site(
    site_id: str,
    *,
    web_root: Path | None = None,
    state_file: Path | None = None,
    registry_path: Path | None = None,
    placeholders_dir: Path | None = None,
    nginx_conf: Path | None = None,
    reload_nginx: bool = False,
    verify_url: str | None = None,
    runner=None,
    opener=None,
    legacy_decoy_dir: Path | None = None,
    min_free_bytes: int | None = None,
    private_routes: tuple[str, ...] = ('/xhttp/', '/sub/', '/json/', '/clash/'),
) -> dict:
    """Stage and atomically switch active placeholder site, auto-reverting on any failure."""
    del nginx_conf  # Mode 1 uses existing nginx pointing at <web_root>/active.
    clean_id = validate_site_id(site_id)
    w_root = Path(web_root) if web_root else DEFAULT_WEB_ROOT
    s_file = Path(state_file) if state_file else DEFAULT_STATE_FILE
    reg = load_registry(registry_path, placeholders_dir)
    if clean_id not in reg['by_id']:
        raise SiteValidationError(f'unknown placeholder site: {clean_id}')
    site_meta = reg['by_id'][clean_id]
    if not site_meta.get('enabled'):
        raise SiteValidationError(f'placeholder site is disabled: {clean_id}')

    with state_lock(s_file):
        prev_state = load_state(s_file)
        active_link = w_root / 'active'
        prev_link_target = None
        if active_link.is_symlink():
            prev_link_target = Path(os.readlink(active_link))
        elif active_link.exists():
            raise DeployError(f'existing active path is not a symlink: {active_link}')

        staged = stage_site(
            site_meta,
            reg['placeholders_dir'],
            w_root,
            min_free_bytes=min_free_bytes,
        )
        new_release = staged['release_dir']
        html_bytes = (new_release / 'index.html').read_bytes()

        legacy_updated = False
        old_legacy_bytes = None
        try:
            atomic_swap_symlink(active_link, new_release)
            if legacy_decoy_dir:
                legacy_updated, old_legacy_bytes = _sync_legacy_decoy(legacy_decoy_dir, html_bytes)

            new_state = dict(prev_state)
            new_state.update({
                'phase': 'READY',
                'activeSite': clean_id,
                'previousSite': prev_state.get('activeSite'),
                'activeRelease': str(new_release),
                'previousRelease': prev_state.get('activeRelease') or (str(prev_link_target) if prev_link_target else None),
                'activeSha256': staged['sha256'],
            })
            history = list(prev_state.get('history', []))
            history.append({
                'action': 'set',
                'site': clean_id,
                'fromSite': prev_state.get('activeSite'),
                'release': str(new_release),
                'at': _utc_now(),
            })
            new_state['history'] = history
            save_state(s_file, new_state)

            if reload_nginx:
                run_nginx_reload(runner=runner)

            verify_result = verify_active(
                web_root=w_root,
                state_file=s_file,
                registry_path=reg['registry_path'],
                placeholders_dir=reg['placeholders_dir'],
                verify_url=verify_url,
                opener=opener,
                private_routes=private_routes,
            )
            return {
                'status': 'OK',
                'action': 'set',
                'activeSite': clean_id,
                'previousSite': new_state.get('previousSite'),
                'activeRelease': str(new_release),
                'sha256': staged['sha256'],
                'verified': verify_result,
            }
        except Exception as exc:
            # Automatic fail-closed rollback to previousRelease & previousState.
            try:
                if prev_link_target is not None:
                    atomic_swap_symlink(active_link, prev_link_target)
                elif active_link.is_symlink():
                    active_link.unlink()
                if legacy_updated and legacy_decoy_dir:
                    target = Path(legacy_decoy_dir) / 'index.html'
                    if old_legacy_bytes is not None:
                        atomic_write_bytes(target, old_legacy_bytes, mode=0o644)
                    elif target.is_file():
                        target.unlink()
                if prev_state.get('phase') != 'UNINITIALIZED':
                    save_state(s_file, prev_state)
                elif s_file.is_file():
                    s_file.unlink()
                if reload_nginx:
                    run_nginx_reload(runner=runner)
            except Exception as revert_exc:
                raise DeployError(
                    f'deploy failed ({exc}); automatic revert also failed: {revert_exc}'
                ) from exc
            raise DeployError(f'deploy failed and reverted cleanly: {exc}') from exc


def _http_fetch(url: str, opener=None, timeout: float = 3.0) -> tuple[int, bytes]:
    class _NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, req, fp, code, msg, headers, newurl):
            return None

    client = opener or urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect())
    req = urllib.request.Request(url, method='GET')
    try:
        with client.open(req, timeout=timeout) as resp:
            return int(getattr(resp, 'status', 200)), resp.read()
    except urllib.error.HTTPError as err:
        body = err.read() if hasattr(err, 'read') else b''
        return int(err.code), body


def verify_active(
    *,
    web_root: Path | None = None,
    state_file: Path | None = None,
    registry_path: Path | None = None,
    placeholders_dir: Path | None = None,
    verify_url: str | None = None,
    opener=None,
    private_routes: tuple[str, ...] = ('/xhttp/', '/sub/', '/json/', '/clash/'),
    retries: int = 10,
) -> dict:
    """Verify active release symlink, checksums, and optional live HTTP endpoint + private route isolation."""
    w_root = Path(web_root) if web_root else DEFAULT_WEB_ROOT
    s_file = Path(state_file) if state_file else DEFAULT_STATE_FILE
    reg = load_registry(registry_path, placeholders_dir)

    active_link = w_root / 'active'
    if not active_link.is_symlink():
        raise DeployError(f'active symlink missing: {active_link}')

    releases_root = w_root / 'releases'
    resolved_release = validate_release_target(active_link.resolve(), releases_root)
    entry_path = resolved_release / 'index.html'
    active_bytes = entry_path.read_bytes()
    active_sha = sha256_bytes(active_bytes)
    active_title = extract_html_title(active_bytes.decode('utf-8'))

    state = load_state(s_file)
    active_site = state.get('activeSite')
    if active_site:
        if active_site not in reg['by_id']:
            raise DeployError(f'state activeSite unknown in registry: {active_site}')
        expected_sha = reg['by_id'][active_site]['sha256']
        if active_sha != expected_sha:
            raise DeployError(f'active release sha256 mismatch for {active_site}')
        if state.get('activeRelease') and Path(state['activeRelease']).resolve() != resolved_release:
            raise DeployError('active symlink target differs from web-state.json activeRelease')

    http_status = None
    if verify_url:
        last_err = None
        for _ in range(max(1, retries)):
            try:
                status, body = _http_fetch(verify_url, opener=opener)
                if status == 200 and body == active_bytes:
                    fetched_title = extract_html_title(body.decode('utf-8', errors='replace'))
                    if active_title and fetched_title != active_title:
                        raise DeployError(f'HTML title mismatch: {fetched_title!r} != {active_title!r}')
                    http_status = status
                    break
                last_err = f'unexpected HTTP {status} or body mismatch ({len(body)} vs {len(active_bytes)} bytes)'
            except (OSError, urllib.error.URLError) as exc:
                last_err = str(exc)
            time.sleep(0.05)
        if http_status != 200:
            raise DeployError(f'HTTP verification failed for {verify_url}: {last_err}')

        parsed = urllib.parse.urlsplit(verify_url)
        base_origin = f'{parsed.scheme}://{parsed.netloc}'
        for route in private_routes:
            route_url = base_origin + route
            try:
                r_status, r_body = _http_fetch(route_url, opener=opener)
            except (OSError, urllib.error.URLError):
                continue
            if r_status == 200 and r_body == active_bytes:
                raise DeployError(f'private route {route} leaked placeholder page!')

    return {
        'status': 'OK',
        'activeSite': active_site,
        'activeRelease': str(resolved_release),
        'sha256': active_sha,
        'bytes': len(active_bytes),
        'title': active_title,
        'httpStatus': http_status,
    }


def status_report(
    *,
    web_root: Path | None = None,
    state_file: Path | None = None,
    registry_path: Path | None = None,
    placeholders_dir: Path | None = None,
) -> dict:
    """Return non-mutating status summary of state, symlink, and available sites."""
    w_root = Path(web_root) if web_root else DEFAULT_WEB_ROOT
    s_file = Path(state_file) if state_file else DEFAULT_STATE_FILE
    reg = load_registry(registry_path, placeholders_dir)
    state = load_state(s_file)
    active_link = w_root / 'active'
    symlink_target = os.readlink(active_link) if active_link.is_symlink() else None
    symlink_valid = False
    if active_link.is_symlink():
        try:
            validate_release_target(active_link.resolve(), w_root / 'releases')
            symlink_valid = True
        except DeployError:
            symlink_valid = False
    return {
        'defaultSite': reg['defaultSite'],
        'activeSite': state.get('activeSite'),
        'previousSite': state.get('previousSite'),
        'availableSites': [s['id'] for s in reg['sites']],
        'state': state,
        'activeSymlink': str(active_link),
        'symlinkTarget': symlink_target,
        'symlinkValid': symlink_valid,
    }


def _make_scoped_handler(site_dir: Path):
    root_resolved = site_dir.resolve()

    class _ScopedPlaceholderHandler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            req_path = urllib.parse.urlsplit(self.path).path
            if req_path == '/':
                rel = 'index.html'
            else:
                rel = req_path.lstrip('/')
            if not rel or '..' in Path(rel).parts or any(p.startswith('.') for p in Path(rel).parts):
                self.send_error(404)
                return
            candidate = (root_resolved / rel).resolve()
            if not candidate.is_relative_to(root_resolved) or candidate.is_symlink() or not candidate.is_file():
                if req_path == '/favicon.ico':
                    self.send_response(204)
                    self.send_header('Content-Length', '0')
                    self.end_headers()
                    return
                self.send_error(404)
                return
            data = candidate.read_bytes()
            mime_map = {
                '.html': 'text/html; charset=utf-8',
                '.css': 'text/css; charset=utf-8',
                '.js': 'application/javascript; charset=utf-8',
                '.svg': 'image/svg+xml',
                '.png': 'image/png',
                '.json': 'application/json',
                '.ico': 'image/x-icon',
            }
            ctype = mime_map.get(candidate.suffix.lower(), 'application/octet-stream')
            self.send_response(200)
            self.send_header('Content-Type', ctype)
            self.send_header('Content-Length', str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def log_message(self, format, *args):
            return

    return _ScopedPlaceholderHandler


class _LocalPreviewServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def preview_site(
    site_id: str,
    *,
    port: int = 18088,
    check: bool = False,
    registry_path: Path | None = None,
    placeholders_dir: Path | None = None,
) -> dict:
    """Serve ONLY the validated placeholder site on 127.0.0.1:<port> (or run one-shot --check)."""
    reg = load_registry(registry_path, placeholders_dir)
    clean_id = validate_site_id(site_id)
    if clean_id not in reg['by_id']:
        raise SiteValidationError(f'unknown placeholder site: {clean_id}')
    site_meta = reg['by_id'][clean_id]
    site_dir = reg['placeholders_dir'] / site_meta['directory']
    bundle = validate_site_bundle(site_meta, site_dir, check_sha=True)
    expected_bytes = bundle['entry_path'].read_bytes()

    bind_port = 0 if (check and port == 18088) else port
    handler = _make_scoped_handler(site_dir)
    server = _LocalPreviewServer(('127.0.0.1', bind_port), handler)
    actual_port = server.server_address[1]
    url = f'http://127.0.0.1:{actual_port}/'

    if check:
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            status, body = _http_fetch(url)
            if status != 200 or body != expected_bytes:
                raise DeployError(f'preview check failed for {clean_id}: status={status}')
            return {
                'status': 'OK',
                'site': clean_id,
                'url': url,
                'httpStatus': status,
                'bytes': len(body),
                'sha256': sha256_bytes(body),
                'title': extract_html_title(body.decode('utf-8')),
            }
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return {'status': 'STOPPED', 'site': clean_id, 'url': url}
