"""Interactive and programmatic placeholder site selector."""
from pathlib import Path

from .registry import get_site, list_sites
from .validator import SiteValidationError


def select_site(
    site_id: str | None = None,
    *,
    registry_path: Path | None = None,
    placeholders_dir: Path | None = None,
    input_fn=input,
    output_fn=print,
) -> dict:
    """Return validated enabled site metadata either directly or via interactive prompt."""
    enabled = list_sites(registry_path, placeholders_dir, enabled_only=True)
    if not enabled:
        raise SiteValidationError('no enabled placeholder sites in registry')

    if site_id is not None:
        site = get_site(site_id, registry_path, placeholders_dir)
        if not site.get('enabled'):
            raise SiteValidationError(f'site {site_id!r} is disabled')
        return site

    output_fn('Доступные сайты-заглушки:')
    for idx, item in enumerate(enabled, 1):
        output_fn(f'  {idx}. {item["id"]} — {item["name"]}')
    choice = str(input_fn('Выберите номер или ID сайта: ')).strip()
    if not choice:
        raise SiteValidationError('empty site selection')
    if choice.isdigit():
        num = int(choice)
        if not 1 <= num <= len(enabled):
            raise SiteValidationError(f'selection index out of range: {choice}')
        return enabled[num - 1]
    return get_site(choice, registry_path, placeholders_dir)
