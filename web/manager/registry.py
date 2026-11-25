"""Registry and per-site manifest loader for web placeholders."""
import json
from pathlib import Path

from .validator import (
    SiteValidationError,
    validate_registry,
    validate_site_id,
)

REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_PLACEHOLDERS_DIR = REPO_ROOT / 'web' / 'placeholders'
DEFAULT_REGISTRY_PATH = DEFAULT_PLACEHOLDERS_DIR / 'registry.json'
DEFAULT_WEB_ROOT = Path('/var/www/3xui-work-sun')
DEFAULT_STATE_FILE = Path('/var/lib/3xui-work-sun/web-state.json')
DEFAULT_NGINX_CONF = Path('/etc/nginx/conf.d/3xui-pro-fork-preview.conf')


def _read_json(path: Path) -> dict:
    if path.is_symlink() or not path.is_file():
        raise SiteValidationError(f'expected regular JSON file: {path}')
    try:
        data = json.loads(path.read_text(encoding='utf-8'))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise SiteValidationError(f'failed to parse JSON {path}: {exc}') from exc
    if not isinstance(data, dict):
        raise SiteValidationError(f'JSON root must be an object: {path}')
    return data


def load_registry(
    registry_path: Path | None = None,
    placeholders_dir: Path | None = None,
    *,
    check_files: bool = True,
) -> dict:
    """Load and validate registry.json alongside placeholder site bundles."""
    reg_path = Path(registry_path) if registry_path else DEFAULT_REGISTRY_PATH
    ph_dir = Path(placeholders_dir) if placeholders_dir else reg_path.parent
    raw = _read_json(reg_path)
    validated = validate_registry(raw, ph_dir, check_files=check_files)
    validated['registry_path'] = reg_path
    validated['placeholders_dir'] = ph_dir
    return validated


def get_site(
    site_id: str,
    registry_path: Path | None = None,
    placeholders_dir: Path | None = None,
    *,
    check_files: bool = True,
) -> dict:
    """Return validated metadata for a single site ID."""
    clean_id = validate_site_id(site_id)
    reg = load_registry(registry_path, placeholders_dir, check_files=check_files)
    if clean_id not in reg['by_id']:
        raise SiteValidationError(f'unknown placeholder site id: {clean_id}')
    return reg['by_id'][clean_id]


def list_sites(
    registry_path: Path | None = None,
    placeholders_dir: Path | None = None,
    *,
    enabled_only: bool = False,
    check_files: bool = True,
) -> list[dict]:
    """List validated placeholder sites from the registry."""
    reg = load_registry(registry_path, placeholders_dir, check_files=check_files)
    sites = reg['sites']
    if enabled_only:
        return [s for s in sites if s.get('enabled')]
    return list(sites)
