"""Validation helpers for web placeholder registries, HTML safety, paths, and disk space."""
import hashlib
import os
from pathlib import Path
import re
import shutil
import stat


class WebManagerError(RuntimeError):
    """Base error for web placeholder management."""


class SiteValidationError(WebManagerError):
    """Raised when a placeholder registry, site manifest, path, or HTML fails validation."""


class DeployError(WebManagerError):
    """Raised when staging, atomic switching, Nginx validation, or verification fails."""


SITE_ID_RE = re.compile(r'^[a-z0-9][a-z0-9-]{0,63}$')
DOMAIN_RE = re.compile(
    r'^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$'
)

ALLOWED_XML_NAMESPACES = frozenset({
    'http://www.w3.org/2000/svg',
    'http://www.w3.org/1999/xhtml',
    'http://www.w3.org/1998/Math/MathML',
})

REQUIRED_SITE_FIELDS = (
    'id',
    'name',
    'type',
    'directory',
    'entrypoint',
    'enabled',
    'buildRequired',
    'version',
    'description',
    'source',
    'license',
    'sha256',
    'entryBytes',
    'viewportSupport',
)

_EXT_URL_RE = re.compile(r'''(?:https?:)?//[^\s"'<>`)]+''', re.I)
_ATTR_REF_RE = re.compile(
    r'''(?:src|href|action|poster|data)\s*=\s*["']([^"']+)["']''',
    re.I,
)
_CSS_URL_RE = re.compile(r'''url\(\s*["']?([^"')]+)["']?\s*\)''', re.I)
_CSS_IMPORT_RE = re.compile(r'''@import\s+["']?([^"';)]+)''', re.I)
_NET_CALL_RE = re.compile(
    r'''\b(?:fetch|XMLHttpRequest|WebSocket|EventSource|sendBeacon)\b'''
)
_SECRET_LEAK_RE = re.compile(
    r'''BEGIN [A-Z0-9 ]*PRIVATE KEY|console-[a-f0-9]{16,}|(?:C|D):\\\\(?:Users|proect)|(?:C|D):/(?:Users|proect)''',
    re.I,
)


def sha256_bytes(data: bytes) -> str:
    """Return lowercase hexadecimal SHA-256 digest of bytes."""
    return hashlib.sha256(data).hexdigest()


def validate_site_id(site_id: str) -> str:
    """Validate canonical placeholder identifier syntax."""
    if not isinstance(site_id, str) or not SITE_ID_RE.fullmatch(site_id):
        raise SiteValidationError(f'invalid site id: {site_id!r}')
    return site_id


def validate_domain_name(domain: str) -> str:
    """Validate lowercase DNS hostname without scheme, port, or path."""
    if not isinstance(domain, str) or not DOMAIN_RE.fullmatch(domain):
        raise SiteValidationError(f'invalid domain name: {domain!r}')
    return domain


def safe_subpath(base_dir: Path, rel_path: str, *, allow_dir: bool = True) -> Path:
    """Resolve a relative path strictly inside base_dir without symlinks or traversal."""
    if not isinstance(rel_path, str) or not rel_path.strip():
        raise SiteValidationError('relative path must be a non-empty string')
    if '\x00' in rel_path or '\\' in rel_path or rel_path.startswith('/'):
        raise SiteValidationError(f'unsafe relative path: {rel_path!r}')
    parts = Path(rel_path).parts
    if not parts or any(part in ('', '.', '..') for part in parts) or ':' in rel_path:
        raise SiteValidationError(f'path traversal rejected: {rel_path!r}')

    base_resolved = base_dir.resolve()
    current = base_dir
    for part in parts:
        current = current / part
        if current.is_symlink():
            raise SiteValidationError(f'symlink disallowed in path: {current}')
    resolved = current.resolve()
    if not resolved.is_relative_to(base_resolved) or resolved == base_resolved:
        raise SiteValidationError(f'path escapes base directory: {rel_path!r}')
    if not allow_dir and resolved.is_dir():
        raise SiteValidationError(f'expected file, got directory: {resolved}')
    return current


def validate_no_symlinks_under(root_dir: Path) -> None:
    """Reject any symbolic links anywhere inside root_dir."""
    if root_dir.is_symlink():
        raise SiteValidationError(f'symlink root disallowed: {root_dir}')
    for current_root, dirs, files in os.walk(root_dir, followlinks=False):
        current_path = Path(current_root)
        for name in dirs + files:
            candidate = current_path / name
            if candidate.is_symlink():
                raise SiteValidationError(f'symlink disallowed inside site directory: {candidate}')


def check_disk_space(target_dir: Path, required_bytes: int) -> int:
    """Ensure target filesystem has at least required_bytes free; return free bytes."""
    probe = target_dir
    while not probe.exists():
        parent = probe.parent
        if parent == probe:
            break
        probe = parent
    usage = shutil.disk_usage(probe)
    if usage.free < required_bytes:
        raise DeployError(
            f'insufficient free disk space under {probe}: '
            f'{usage.free} bytes free, {required_bytes} bytes required'
        )
    return usage.free


def validate_release_target(release_dir: Path, releases_root: Path) -> Path:
    """Verify release_dir is a regular directory strictly inside releases_root."""
    if releases_root.is_symlink():
        raise DeployError(f'releases root must not be a symlink: {releases_root}')
    if not releases_root.is_dir():
        raise DeployError(f'releases root does not exist: {releases_root}')
    if release_dir.is_symlink():
        raise DeployError(f'release target must not be a symlink: {release_dir}')
    if not release_dir.is_dir():
        raise DeployError(f'release target is not a directory: {release_dir}')

    root_resolved = releases_root.resolve()
    target_resolved = release_dir.resolve()
    if not target_resolved.is_relative_to(root_resolved) or target_resolved == root_resolved:
        raise DeployError(f'release target escapes releases root: {release_dir}')
    entry = release_dir / 'index.html'
    if entry.is_symlink() or not entry.is_file():
        raise DeployError(f'release target missing regular index.html: {entry}')
    return target_resolved


def extract_html_title(html_text: str) -> str:
    """Extract normalized text inside <title>...</title> if present."""
    match = re.search(r'<title[^>]*>(.*?)</title>', html_text, re.I | re.S)
    if not match:
        return ''
    return ' '.join(match.group(1).split())


def validate_html_safety(html_text: str, site_id: str) -> dict:
    """Validate self-contained HTML safety, inline tags, and absence of external/unsafe links."""
    lower = html_text.lower()
    if '<html' not in lower or '</html>' not in lower:
        raise SiteValidationError(f'{site_id}: missing <html> root structure')
    if '<title' not in lower or '</title>' not in lower:
        raise SiteValidationError(f'{site_id}: missing <title> element')
    if html_text.count('<script') != html_text.count('</script>'):
        raise SiteValidationError(f'{site_id}: unbalanced <script> tags')
    if html_text.count('<style') != html_text.count('</style>'):
        raise SiteValidationError(f'{site_id}: unbalanced <style> tags')
    if html_text.count('<svg') != html_text.count('</svg>'):
        raise SiteValidationError(f'{site_id}: unbalanced <svg> tags')

    for match in _EXT_URL_RE.finditer(html_text):
        url = match.group(0)
        if url in ALLOWED_XML_NAMESPACES:
            continue
        if url.startswith('//') and not re.match(r'^//[a-z0-9.-]+\.[a-z]{2,}', url, re.I):
            continue
        raise SiteValidationError(f'{site_id}: external URL disallowed in offline placeholder: {url}')

    for match in _ATTR_REF_RE.finditer(html_text):
        ref = match.group(1).strip()
        if ref.startswith(('http://', 'https://', '//')) and ref not in ALLOWED_XML_NAMESPACES:
            raise SiteValidationError(f'{site_id}: external attribute reference disallowed: {ref}')

    for match in _CSS_URL_RE.finditer(html_text):
        ref = match.group(1).strip()
        if ref.startswith(('http://', 'https://', '//')):
            raise SiteValidationError(f'{site_id}: external CSS url() disallowed: {ref}')

    for match in _CSS_IMPORT_RE.finditer(html_text):
        ref = match.group(1).strip()
        if ref:
            raise SiteValidationError(f'{site_id}: CSS @import disallowed: {ref}')

    net_call = _NET_CALL_RE.search(html_text)
    if net_call:
        raise SiteValidationError(f'{site_id}: network API disallowed: {net_call.group(0)}')

    secret_match = _SECRET_LEAK_RE.search(html_text)
    if secret_match:
        raise SiteValidationError(f'{site_id}: sensitive pattern found in HTML: {secret_match.group(0)}')

    return {'title': extract_html_title(html_text)}


def validate_site_bundle(
    site_meta: dict,
    site_dir: Path,
    *,
    check_sha: bool = True,
    site_manifest: dict | None = None,
) -> dict:
    """Validate a site directory, manifest consistency, entrypoint, checksum, and HTML safety."""
    if not isinstance(site_meta, dict):
        raise SiteValidationError('site metadata must be a JSON object')
    for field in REQUIRED_SITE_FIELDS:
        if field not in site_meta:
            raise SiteValidationError(f'missing required site field: {field}')

    site_id = validate_site_id(site_meta['id'])
    if site_meta['directory'] != site_id:
        raise SiteValidationError(f'{site_id}: directory must match id ({site_meta["directory"]!r})')
    if not isinstance(site_meta['enabled'], bool):
        raise SiteValidationError(f'{site_id}: enabled must be boolean')
    if not isinstance(site_meta['buildRequired'], bool):
        raise SiteValidationError(f'{site_id}: buildRequired must be boolean')
    if not isinstance(site_meta['viewportSupport'], dict):
        raise SiteValidationError(f'{site_id}: viewportSupport must be an object')

    if site_dir.is_symlink() or not site_dir.is_dir():
        raise SiteValidationError(f'{site_id}: site directory missing or symlink: {site_dir}')
    validate_no_symlinks_under(site_dir)

    if site_manifest is not None:
        for key in ('id', 'name', 'type', 'directory', 'entrypoint', 'enabled', 'buildRequired', 'sha256', 'entryBytes'):
            if site_manifest.get(key) != site_meta.get(key):
                raise SiteValidationError(f'{site_id}: site.json field {key!r} differs from registry.json')

    entry_path = safe_subpath(site_dir, site_meta['entrypoint'], allow_dir=False)
    if not entry_path.is_file():
        raise SiteValidationError(f'{site_id}: missing entrypoint {entry_path}')

    raw = entry_path.read_bytes()
    if b'\x00' in raw:
        raise SiteValidationError(f'{site_id}: binary NUL bytes disallowed in HTML entrypoint')
    if b'\r\n' in raw:
        raise SiteValidationError(f'{site_id}: CRLF line endings disallowed in {entry_path.name}')

    actual_sha = sha256_bytes(raw)
    if check_sha:
        if len(raw) != site_meta['entryBytes']:
            raise SiteValidationError(
                f'{site_id}: entryBytes mismatch ({len(raw)} != {site_meta["entryBytes"]})'
            )
        if actual_sha != site_meta['sha256']:
            raise SiteValidationError(
                f'{site_id}: sha256 mismatch ({actual_sha} != {site_meta["sha256"]})'
            )

    try:
        html_text = raw.decode('utf-8')
    except UnicodeDecodeError as exc:
        raise SiteValidationError(f'{site_id}: entrypoint is not valid UTF-8') from exc

    info = validate_html_safety(html_text, site_id)
    return {
        'id': site_id,
        'entry_path': entry_path,
        'entry_bytes': len(raw),
        'sha256': actual_sha,
        'title': info['title'],
    }


def validate_registry(registry_data: dict, placeholders_dir: Path, *, check_files: bool = True) -> dict:
    """Validate registry.json schema, uniqueness, and all declared site bundles."""
    if not isinstance(registry_data, dict):
        raise SiteValidationError('registry must be a JSON object')
    if registry_data.get('schemaVersion') != 1:
        raise SiteValidationError(f'unsupported registry schemaVersion: {registry_data.get("schemaVersion")!r}')

    default_site = validate_site_id(registry_data.get('defaultSite', ''))
    sites = registry_data.get('sites')
    if not isinstance(sites, list) or not sites:
        raise SiteValidationError('registry sites must be a non-empty list')

    seen_ids = set()
    seen_dirs = set()
    by_id = {}
    bundles = {}
    for item in sites:
        if not isinstance(item, dict):
            raise SiteValidationError('each registry entry must be an object')
        site_id = validate_site_id(item.get('id', ''))
        if site_id in seen_ids:
            raise SiteValidationError(f'duplicate site id in registry: {site_id}')
        directory = item.get('directory', '')
        if directory in seen_dirs:
            raise SiteValidationError(f'duplicate site directory in registry: {directory}')
        seen_ids.add(site_id)
        seen_dirs.add(directory)

        for key in ('name', 'description', 'source', 'license'):
            val = str(item.get(key, ''))
            if _SECRET_LEAK_RE.search(val):
                raise SiteValidationError(f'{site_id}: sensitive pattern in registry {key}')

        if check_files:
            site_dir = safe_subpath(placeholders_dir, directory, allow_dir=True)
            manifest_path = site_dir / 'site.json'
            site_manifest = None
            if manifest_path.exists() or manifest_path.is_symlink():
                if manifest_path.is_symlink() or not manifest_path.is_file():
                    raise SiteValidationError(f'{site_id}: site.json must be a regular file')
                import json
                site_manifest = json.loads(manifest_path.read_text(encoding='utf-8'))
            bundles[site_id] = validate_site_bundle(item, site_dir, check_sha=True, site_manifest=site_manifest)
        by_id[site_id] = item

    if default_site not in by_id:
        raise SiteValidationError(f'defaultSite {default_site!r} missing from registry sites')
    if not by_id[default_site].get('enabled'):
        raise SiteValidationError(f'defaultSite {default_site!r} must be enabled')

    return {
        'schemaVersion': 1,
        'defaultSite': default_site,
        'sites': sites,
        'by_id': by_id,
        'bundles': bundles,
    }


def check_regular_non_symlink(path: Path, *, private_mode: bool = False) -> None:
    """Verify path is a regular non-symlink file, optionally requiring mode 0600 on POSIX."""
    if path.is_symlink() or not path.is_file():
        raise DeployError(f'expected regular non-symlink file: {path}')
    if os.name == 'posix' and private_mode:
        mode = stat.S_IMODE(path.lstat().st_mode)
        if mode & 0o077:
            raise DeployError(f'file must not be group/world accessible ({oct(mode)}): {path}')
