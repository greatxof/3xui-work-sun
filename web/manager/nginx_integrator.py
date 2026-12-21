"""Nginx single-mode & multi-domain placeholder configuration integrator."""
from pathlib import Path
import re

from .builder import stage_site
from .deployer import (
    atomic_write_bytes,
    load_state,
    run_nginx_reload,
    save_state,
    state_lock,
    _utc_now,
)
from .registry import (
    DEFAULT_NGINX_CONF,
    DEFAULT_STATE_FILE,
    DEFAULT_WEB_ROOT,
    REPO_ROOT,
    load_registry,
)
from .validator import (
    DeployError,
    SiteValidationError,
    check_regular_non_symlink,
    validate_domain_name,
    validate_release_target,
    validate_site_id,
)

TEMPLATE_DIR = REPO_ROOT / 'configs' / 'nginx'
SINGLE_TEMPLATE = TEMPLATE_DIR / 'two-domain-strict.conf.template'
MULTI_TEMPLATE = TEMPLATE_DIR / 'multi-domain-placeholder.conf.template'

_RESERVED_PATH_RE = re.compile(r'^/[A-Za-z0-9_-]{16,80}/$')


def _validate_tls_pair(cert_path: Path, key_path: Path, *, strict_key_perms: bool = True) -> tuple[str, str]:
    cert = Path(cert_path)
    key = Path(key_path)
    check_regular_non_symlink(cert, private_mode=False)
    check_regular_non_symlink(key, private_mode=strict_key_perms)
    for item in (cert, key):
        posix = item.as_posix()
        if not posix or any(c.isspace() or c in ';{}' for c in posix):
            raise SiteValidationError(f'unsafe TLS file path: {posix!r}')
    return cert.as_posix(), key.as_posix()


def render_single_nginx_config(
    *,
    main_domain: str,
    sub_domain: str,
    panel_path: str,
    cert_path: str,
    key_path: str,
    active_root: str = '/var/www/3xui-work-sun/active',
    http_port: int = 80,
    https_port: int = 18443,
    p1_port: int = 19441,
    subscription_port: int = 2096,
    cover_port: int = 19444,
) -> str:
    """Render Mode 1 strict two-domain Nginx config pointing at single active placeholder root."""
    validate_domain_name(main_domain)
    validate_domain_name(sub_domain)
    if main_domain == sub_domain:
        raise SiteValidationError('main_domain and sub_domain must differ')
    if not _RESERVED_PATH_RE.fullmatch(panel_path):
        raise SiteValidationError('panel_path must be a private 16-80 char path segment')

    template = SINGLE_TEMPLATE.read_text(encoding='utf-8')
    return template.format(
        MAIN_DOMAIN=main_domain,
        SUB_DOMAIN=sub_domain,
        PANEL_PATH=panel_path,
        PANEL_PATH_TRIM=panel_path.rstrip('/'),
        CERT_PATH=cert_path,
        KEY_PATH=key_path,
        ACTIVE_ROOT=active_root,
        HTTP_PORT=http_port,
        HTTPS_PORT=https_port,
        P1_PORT=p1_port,
        SUBSCRIPTION_PORT=subscription_port,
        COVER_PORT=cover_port,
    )


def render_multi_domain_nginx_config(
    domain_map: dict,
    *,
    http_port: int = 80,
    https_port: int = 18443,
    acme_root: str = '/var/www/3xui-work-sun/active',
) -> str:
    """Render Mode 2 multi-domain placeholder virtual hosts from explicit domainMap."""
    template = MULTI_TEMPLATE.read_text(encoding='utf-8')
    try:
        import preview_nginx_packages as _nginx_pkgs
        use_http2_dir = _nginx_pkgs.supports_http2_directive()
    except ImportError:  # pragma: no cover
        try:
            from release import preview_nginx_packages as _nginx_pkgs
            use_http2_dir = _nginx_pkgs.supports_http2_directive()
        except ImportError:
            use_http2_dir = True
    tls_listen = (
        f'listen 127.0.0.1:{https_port} ssl;\n    http2 on;'
        if use_http2_dir
        else f'listen 127.0.0.1:{https_port} ssl http2;'
    )
    blocks = []
    for host in sorted(domain_map):
        entry = domain_map[host]
        validate_domain_name(host)
        release_root = Path(entry['release']).as_posix()
        cert = Path(entry['cert']).as_posix()
        key = Path(entry['key']).as_posix()
        blocks.append(
            f"""server {{
    listen {http_port};
    server_name {host};
    autoindex off;
    access_log off;
    error_log /dev/null crit;
    if ($host != {host}) {{ return 404; }}
    location ^~ /.well-known/acme-challenge/ {{ root {acme_root}; try_files $uri =404; }}
    location / {{ return 308 https://{host}$request_uri; }}
}}
server {{
    {tls_listen}
    port_in_redirect off;
    server_name {host};
    ssl_certificate {cert};
    ssl_certificate_key {key};
    autoindex off;
    access_log off;
    error_log /dev/null crit;
    if ($ssl_server_name != {host}) {{ return 421; }}
    if ($host != {host}) {{ return 421; }}
    location = / {{ root {release_root}; try_files /index.html =404; add_header Cache-Control "no-cache, must-revalidate" always; add_header X-Content-Type-Options "nosniff" always; add_header Referrer-Policy "no-referrer" always; }}
    location ^~ /assets/ {{ root {release_root}; try_files $uri =404; add_header X-Content-Type-Options "nosniff" always; add_header Referrer-Policy "no-referrer" always; }}
    location = /favicon.ico {{ return 204; access_log off; log_not_found off; }}
    location ~ (^|/)\\. {{ return 404; }}
    location / {{ return 404; }}
}}"""
        )
    server_blocks = '\n'.join(blocks)
    return template.format(
        HTTPS_PORT=https_port,
        SERVER_BLOCKS=server_blocks,
    )


def map_domain(
    host: str,
    site_id: str,
    *,
    cert_path: Path,
    key_path: Path,
    web_root: Path | None = None,
    state_file: Path | None = None,
    registry_path: Path | None = None,
    placeholders_dir: Path | None = None,
    nginx_conf: Path | None = None,
    apply_nginx: bool = True,
    runner=None,
    strict_key_perms: bool = True,
) -> dict:
    """Explicitly map an existing validated TLS domain host -> placeholder site_id (Mode 2)."""
    clean_host = validate_domain_name(host)
    clean_site = validate_site_id(site_id)
    cert_str, key_str = _validate_tls_pair(cert_path, key_path, strict_key_perms=strict_key_perms)

    w_root = Path(web_root) if web_root else DEFAULT_WEB_ROOT
    s_file = Path(state_file) if state_file else DEFAULT_STATE_FILE
    n_conf = Path(nginx_conf) if nginx_conf else DEFAULT_NGINX_CONF
    reg = load_registry(registry_path, placeholders_dir)

    if clean_site not in reg['by_id']:
        raise SiteValidationError(f'unknown placeholder site: {clean_site}')
    site_meta = reg['by_id'][clean_site]
    if not site_meta.get('enabled'):
        raise SiteValidationError(f'placeholder site is disabled: {clean_site}')

    with state_lock(s_file):
        prev_state = load_state(s_file)
        old_conf_bytes = n_conf.read_bytes() if n_conf.is_file() else None
        staged = stage_site(site_meta, reg['placeholders_dir'], w_root)
        release_dir = validate_release_target(staged['release_dir'], w_root / 'releases')

        next_state = dict(prev_state)
        domain_map = dict(prev_state.get('domainMap', {}))
        domain_map[clean_host] = {
            'site': clean_site,
            'release': str(release_dir),
            'cert': cert_str,
            'key': key_str,
            'sha256': staged['sha256'],
        }
        next_state['mode'] = 'multi-domain'
        next_state['domainMap'] = domain_map
        history = list(prev_state.get('history', []))
        history.append({
            'action': 'map-domain',
            'host': clean_host,
            'site': clean_site,
            'release': str(release_dir),
            'at': _utc_now(),
        })
        next_state['history'] = history

        rendered = render_multi_domain_nginx_config(domain_map)
        try:
            atomic_write_bytes(n_conf, rendered.encode('utf-8'), mode=0o644)
            save_state(s_file, next_state)
            if apply_nginx:
                run_nginx_reload(runner=runner)
        except Exception as exc:
            try:
                if old_conf_bytes is not None:
                    atomic_write_bytes(n_conf, old_conf_bytes, mode=0o644)
                elif n_conf.is_file():
                    n_conf.unlink()
                if prev_state.get('phase') != 'UNINITIALIZED' or prev_state.get('domainMap'):
                    save_state(s_file, prev_state)
                elif s_file.is_file():
                    s_file.unlink()
                if apply_nginx and old_conf_bytes is not None:
                    run_nginx_reload(runner=runner)
            except Exception as revert_exc:
                raise DeployError(f'map-domain failed ({exc}); revert failed: {revert_exc}') from exc
            raise DeployError(f'map-domain failed and reverted cleanly: {exc}') from exc

        return {
            'status': 'OK',
            'action': 'map-domain',
            'host': clean_host,
            'site': clean_site,
            'release': str(release_dir),
            'nginxConf': str(n_conf),
            'domainMap': domain_map,
        }


def unmap_domain(
    host: str,
    *,
    web_root: Path | None = None,
    state_file: Path | None = None,
    nginx_conf: Path | None = None,
    apply_nginx: bool = True,
    runner=None,
) -> dict:
    """Remove an explicit multi-domain placeholder mapping and revert Mode if empty."""
    del web_root
    clean_host = validate_domain_name(host)
    s_file = Path(state_file) if state_file else DEFAULT_STATE_FILE
    n_conf = Path(nginx_conf) if nginx_conf else DEFAULT_NGINX_CONF

    with state_lock(s_file):
        prev_state = load_state(s_file)
        domain_map = dict(prev_state.get('domainMap', {}))
        if clean_host not in domain_map:
            raise SiteValidationError(f'domain host is not mapped: {clean_host}')
        old_conf_bytes = n_conf.read_bytes() if n_conf.is_file() else None
        domain_map.pop(clean_host)

        next_state = dict(prev_state)
        next_state['domainMap'] = domain_map
        next_state['mode'] = 'multi-domain' if domain_map else 'single'
        history = list(prev_state.get('history', []))
        history.append({'action': 'unmap-domain', 'host': clean_host, 'at': _utc_now()})
        next_state['history'] = history

        rendered = render_multi_domain_nginx_config(domain_map)
        try:
            atomic_write_bytes(n_conf, rendered.encode('utf-8'), mode=0o644)
            save_state(s_file, next_state)
            if apply_nginx:
                run_nginx_reload(runner=runner)
        except Exception as exc:
            try:
                if old_conf_bytes is not None:
                    atomic_write_bytes(n_conf, old_conf_bytes, mode=0o644)
                save_state(s_file, prev_state)
            except Exception as revert_exc:
                raise DeployError(f'unmap-domain failed ({exc}); revert failed: {revert_exc}') from exc
            raise DeployError(f'unmap-domain failed and reverted cleanly: {exc}') from exc

        return {
            'status': 'OK',
            'action': 'unmap-domain',
            'host': clean_host,
            'mode': next_state['mode'],
            'domainMap': domain_map,
        }
