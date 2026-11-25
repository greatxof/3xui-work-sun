"""Modular stdlib web placeholder manager package for 3xui-work-sun."""
from .builder import stage_site
from .deployer import deploy_site, load_state, preview_site, status_report, verify_active
from .nginx_integrator import map_domain, render_multi_domain_nginx_config, render_single_nginx_config, unmap_domain
from .registry import get_site, list_sites, load_registry
from .rollback import repair_site, reset_site, rollback_site
from .selector import select_site
from .validator import (
    DeployError,
    SiteValidationError,
    WebManagerError,
    validate_domain_name,
    validate_html_safety,
    validate_registry,
    validate_release_target,
    validate_site_bundle,
    validate_site_id,
)

__all__ = [
    'DeployError',
    'SiteValidationError',
    'WebManagerError',
    'deploy_site',
    'get_site',
    'list_sites',
    'load_registry',
    'load_state',
    'map_domain',
    'preview_site',
    'render_multi_domain_nginx_config',
    'render_single_nginx_config',
    'repair_site',
    'reset_site',
    'rollback_site',
    'select_site',
    'stage_site',
    'status_report',
    'unmap_domain',
    'validate_domain_name',
    'validate_html_safety',
    'validate_registry',
    'validate_release_target',
    'validate_site_bundle',
    'validate_site_id',
    'verify_active',
]
