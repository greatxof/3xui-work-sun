#!/usr/bin/env python3
"""Idempotent warp-masque routing preset manager for 3xui-work-sun."""
from __future__ import annotations

import copy
import json
from pathlib import Path
import sqlite3
import subprocess
import tempfile

try:
    import path_safety
    import xray_preflight as preflight
except ImportError:  # pragma: no cover
    from release import path_safety
    from release import xray_preflight as preflight


DEFAULT_DB_FILE = Path('/var/lib/3xui-work-sun/x-ui.db')
DEFAULT_XRAY_CONFIG_FILE = Path('/opt/3xui-work-sun/panel/bin/config.json')
DEFAULT_XRAY_BIN = Path('/opt/3xui-work-sun/panel/bin/xray-linux-amd64')
DEFAULT_PANEL_SERVICE = '3xui-work-sun.service'
WARP_MASQUE_OUTBOUND_TAG = 'warp-masque'
MANAGED_COMMENT_PREFIX = '3xui-work-sun:warp-preset:'
CASCADE_COMMENT_PREFIX = '3xui-work-sun:cascade:'
REVERSE_COMMENT_PREFIX = '3xui-work-sun:reverse:'

PRESET_CATALOG = (
    {
        'id': 'ai',
        'name': 'AI Services',
        'description': 'OpenAI/ChatGPT, Anthropic/Claude, Perplexity, Grok/xAI, Copilot',
        'defaultBase': True,
        'domains': (
            'domain:openai.com',
            'domain:chatgpt.com',
            'domain:oaistatic.com',
            'domain:oaiusercontent.com',
            'domain:sora.com',
            'domain:anthropic.com',
            'domain:claude.ai',
            'domain:claude.com',
            'domain:perplexity.ai',
            'domain:grok.com',
            'domain:x.ai',
            'domain:copilot.microsoft.com',
        ),
    },
    {
        'id': 'streaming',
        'name': 'Streaming',
        'description': 'Netflix, Spotify, Disney+, HBO / Max',
        'defaultBase': True,
        'domains': (
            'domain:netflix.com',
            'domain:nflxvideo.net',
            'domain:nflxext.com',
            'domain:nflximg.net',
            'domain:nflxso.net',
            'domain:spotify.com',
            'domain:scdn.co',
            'domain:disneyplus.com',
            'domain:bamgrid.com',
            'domain:hbo.com',
            'domain:max.com',
        ),
    },
    {
        'id': 'antibot',
        'name': 'Anti-Bot Protected',
        'description': 'Reddit, Medium, Archive.org, Quora, LinkedIn, Canva, Notion, Figma',
        'defaultBase': True,
        'domains': (
            'domain:reddit.com',
            'domain:redd.it',
            'domain:medium.com',
            'domain:archive.org',
            'domain:quora.com',
            'domain:linkedin.com',
            'domain:canva.com',
            'domain:notion.so',
            'domain:figma.com',
        ),
    },
    {
        'id': 'google',
        'name': 'Google / Gemini',
        'description': 'Optional full Google / Gemini ecosystem (routes all Google via WARP to avoid /sorry/ IP mismatch; enable only if Gemini is blocked on VPS IP)',
        'defaultBase': False,
        'domains': (
            'domain:google.com',
            'domain:googleapis.com',
            'domain:gstatic.com',
            'domain:googleusercontent.com',
            'domain:ggpht.com',
            'domain:gvt1.com',
            'domain:gvt2.com',
            'domain:labs.google',
            'domain:withgoogle.com',
            'domain:recaptcha.net',
            'domain:1e100.net',
        ),
    },
    {
        'id': 'youtube-antibot',
        'name': 'YouTube Anti-Bot',
        'description': 'Optional YouTube domains when DC IP triggers anti-bot checks',
        'defaultBase': False,
        'domains': (
            'domain:youtube.com',
            'domain:googlevideo.com',
            'domain:ytimg.com',
        ),
    },
)

PRESET_BY_ID = {item['id']: item for item in PRESET_CATALOG}


class WarpPresetError(RuntimeError):
    """Raised when warp-masque preset validation or application fails."""


def list_presets() -> list[dict]:
    """Return all registered warp-masque presets."""
    return [
        {
            'id': p['id'],
            'name': p['name'],
            'description': p['description'],
            'defaultBase': p['defaultBase'],
            'domains': list(p['domains']),
        }
        for p in PRESET_CATALOG
    ]


def _resolve_targets(preset_name: str, *, include_optional_on_all: bool) -> list[dict]:
    norm = str(preset_name or '').strip().lower()
    if not norm:
        raise WarpPresetError('preset name is required')
    if norm == 'all':
        return [
            p for p in PRESET_CATALOG
            if p['defaultBase'] or include_optional_on_all
        ]
    if norm not in PRESET_BY_ID:
        raise WarpPresetError(f'unknown warp-masque preset: {preset_name!r}')
    return [PRESET_BY_ID[norm]]


def _has_warp_masque_outbound(cfg: dict) -> bool:
    for ob in cfg.get('outbounds') or ():
        if isinstance(ob, dict) and ob.get('tag') == WARP_MASQUE_OUTBOUND_TAG:
            return True
    return False


def _managed_id(rule: dict) -> str:
    comment = rule.get('comment')
    if isinstance(comment, str) and comment.startswith(MANAGED_COMMENT_PREFIX):
        return comment[len(MANAGED_COMMENT_PREFIX):].strip()
    return ''


def _build_rule(preset: dict) -> dict:
    return {
        'type': 'field',
        'domain': list(preset['domains']),
        'outboundTag': WARP_MASQUE_OUTBOUND_TAG,
        'comment': f"{MANAGED_COMMENT_PREFIX}{preset['id']}",
        'enabled': True,
    }


def inspect_template_status(cfg: dict) -> dict:
    """Inspect active warp-masque presets from an Xray config/template dict."""
    active_ids = set()
    rules = ((cfg.get('routing') or {}).get('rules')) or []
    for rule in rules:
        if not isinstance(rule, dict):
            continue
        if rule.get('enabled') is False:
            continue
        pid = _managed_id(rule)
        if pid and rule.get('outboundTag') == WARP_MASQUE_OUTBOUND_TAG:
            active_ids.add(pid)
    return {
        'hasWarpMasque': _has_warp_masque_outbound(cfg),
        'activePresets': [p['id'] for p in PRESET_CATALOG if p['id'] in active_ids],
        'presets': [
            {
                'id': p['id'],
                'name': p['name'],
                'description': p['description'],
                'defaultBase': p['defaultBase'],
                'domains': list(p['domains']),
                'active': p['id'] in active_ids,
            }
            for p in PRESET_CATALOG
        ],
    }


def apply_presets_to_config(cfg: dict, preset_name: str) -> dict:
    """Return a new config dict with the requested presets applied idempotently."""
    targets = _resolve_targets(preset_name, include_optional_on_all=False)
    if not _has_warp_masque_outbound(cfg):
        raise WarpPresetError('outbound "warp-masque" is not configured in Xray outbounds')

    next_cfg = copy.deepcopy(cfg)
    routing = next_cfg.get('routing')
    if not isinstance(routing, dict):
        routing = {'domainStrategy': 'AsIs'}
        next_cfg['routing'] = routing
    existing_rules = routing.get('rules')
    if not isinstance(existing_rules, list):
        existing_rules = []

    target_map = {p['id']: p for p in targets}
    api_rules = []
    blocked_rules = []
    preserved_managed = {}
    reverse_rules = []
    other_rules = []
    cascade_rules = []

    for rule in existing_rules:
        if not isinstance(rule, dict):
            other_rules.append(rule)
            continue
        pid = _managed_id(rule)
        if pid:
            if pid not in target_map:
                preserved_managed[pid] = rule
            continue
        comment = rule.get('comment')
        if isinstance(comment, str) and comment.startswith(CASCADE_COMMENT_PREFIX):
            cascade_rules.append(rule)
            continue
        if isinstance(comment, str) and comment.startswith(REVERSE_COMMENT_PREFIX):
            if comment == f'{REVERSE_COMMENT_PREFIX}portal-ingress-block':
                blocked_rules.append(rule)
            else:
                reverse_rules.append(rule)
            continue
        out_tag = rule.get('outboundTag')
        if out_tag == 'api':
            api_rules.append(rule)
        elif out_tag in ('blocked', 'block'):
            blocked_rules.append(rule)
        else:
            other_rules.append(rule)

    managed_ordered = []
    for preset in PRESET_CATALOG:
        pid = preset['id']
        if pid in target_map:
            managed_ordered.append(_build_rule(target_map[pid]))
        elif pid in preserved_managed:
            managed_ordered.append(preserved_managed[pid])

    routing['rules'] = [*api_rules, *blocked_rules, *managed_ordered, *reverse_rules, *other_rules, *cascade_rules]
    return next_cfg


def remove_presets_from_config(cfg: dict, preset_name: str) -> dict:
    """Return a new config dict with the requested managed presets removed."""
    targets = _resolve_targets(preset_name, include_optional_on_all=True)
    remove_ids = {p['id'] for p in targets}

    next_cfg = copy.deepcopy(cfg)
    routing = next_cfg.get('routing')
    existing_rules = routing.get('rules') if isinstance(routing, dict) else None
    if isinstance(routing, dict) and isinstance(existing_rules, list):
        kept = []
        for rule in existing_rules:
            if isinstance(rule, dict):
                pid = _managed_id(rule)
                if pid and pid in remove_ids:
                    continue
            kept.append(rule)
        routing['rules'] = kept
    return next_cfg


def _read_template_from_db(db_path: Path) -> dict | None:
    if not db_path.is_file():
        return None
    conn = sqlite3.connect(str(db_path))
    try:
        row = conn.execute("SELECT value FROM settings WHERE key = 'xrayTemplateConfig'").fetchone()
    finally:
        conn.close()
    if not row or not row[0]:
        return None
    parsed = json.loads(row[0])
    if isinstance(parsed, dict) and 'xraySetting' in parsed and not any(
        k in parsed for k in ('inbounds', 'outbounds', 'routing')
    ):
        inner = parsed['xraySetting']
        parsed = json.loads(inner) if isinstance(inner, str) else inner
    return parsed if isinstance(parsed, dict) else None


def _write_template_to_db(db_path: Path, cfg: dict) -> None:
    payload = json.dumps(cfg, indent=2, ensure_ascii=False)
    conn = sqlite3.connect(str(db_path))
    try:
        cur = conn.execute("UPDATE settings SET value = ? WHERE key = 'xrayTemplateConfig'", (payload,))
        if cur.rowcount == 0:
            conn.execute("INSERT INTO settings (key, value) VALUES ('xrayTemplateConfig', ?)", (payload,))
        conn.commit()
    finally:
        conn.close()


def _test_xray_config_json(cfg: dict, xray_bin: Path | None) -> None:
    if xray_bin is None or not xray_bin.is_file():
        return
    with tempfile.NamedTemporaryFile('w', suffix='.json', prefix='xray-preset-', delete=False, encoding='utf-8') as tf:
        json.dump(cfg, tf, indent=2, ensure_ascii=False)
        tmp_path = Path(tf.name)
    try:
        proc = subprocess.run(
            [str(xray_bin), 'run', '-test', '-c', str(tmp_path)],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        if proc.returncode != 0:
            detail = (proc.stderr or proc.stdout or '').strip()
            raise WarpPresetError(f'xray run -test failed: {detail}')
    finally:
        tmp_path.unlink(missing_ok=True)


def get_status(
    *,
    db_path: Path | None = None,
    config_path: Path | None = None,
) -> dict:
    """Read current warp-masque preset status from DB template or live config.json."""
    db_p = path_safety.safe_confined_path(db_path or DEFAULT_DB_FILE)
    cfg_p = path_safety.safe_confined_path(config_path or DEFAULT_XRAY_CONFIG_FILE)

    tpl = _read_template_from_db(db_p)
    source = str(db_p)
    if tpl is None:
        if not cfg_p.is_file():
            raise WarpPresetError(f'neither {db_p} nor {cfg_p} is available')
        tpl = json.loads(cfg_p.read_text(encoding='utf-8'))
        source = str(cfg_p)

    # Also check live config.json outbounds when template omits runtime-injected outbounds.
    status = inspect_template_status(tpl)
    if not status['hasWarpMasque'] and cfg_p.is_file():
        live_cfg = json.loads(cfg_p.read_text(encoding='utf-8'))
        if _has_warp_masque_outbound(live_cfg):
            status['hasWarpMasque'] = True
    status['source'] = source
    return status


def _restart_panel_service(service: str) -> str:
    key = str(service or '').strip()
    if key in ('3xui-work-sun.service', '3xui-work-sun'):
        subprocess.run(
            ['systemctl', 'restart', '3xui-work-sun.service'],
            check=False,
            capture_output=True,
            text=True,
            timeout=20,
        )
        return '3xui-work-sun.service'
    if key in ('3xui-pro-fork.service', '3xui-pro-fork'):
        subprocess.run(
            ['systemctl', 'restart', '3xui-pro-fork.service'],
            check=False,
            capture_output=True,
            text=True,
            timeout=20,
        )
        return '3xui-pro-fork.service'
    if key in ('x-ui.service', 'x-ui'):
        subprocess.run(
            ['systemctl', 'restart', 'x-ui.service'],
            check=False,
            capture_output=True,
            text=True,
            timeout=20,
        )
        return 'x-ui.service'
    raise WarpPresetError(f'unsupported panel service unit: {key!r}')


def mutate_preset(
    preset_name: str,
    *,
    apply: bool,
    db_path: Path | None = None,
    config_path: Path | None = None,
    xray_bin: Path | None = None,
    service: str = DEFAULT_PANEL_SERVICE,
    dry_run: bool = False,
    restart: bool = True,
) -> dict:
    """Apply or remove a warp-masque preset with fail-closed xray -test validation."""
    db_p = path_safety.safe_confined_path(db_path or DEFAULT_DB_FILE)
    cfg_p = path_safety.safe_confined_path(config_path or DEFAULT_XRAY_CONFIG_FILE)
    bin_p = path_safety.safe_xray_binary_path(xray_bin or DEFAULT_XRAY_BIN) if (xray_bin or DEFAULT_XRAY_BIN).exists() else None

    tpl = _read_template_from_db(db_p)
    using_db = tpl is not None
    if tpl is None:
        if not cfg_p.is_file():
            raise WarpPresetError(f'neither {db_p} nor {cfg_p} is available')
        tpl = json.loads(cfg_p.read_text(encoding='utf-8'))

    if apply:
        next_tpl = apply_presets_to_config(tpl, preset_name)
    else:
        next_tpl = remove_presets_from_config(tpl, preset_name)

    live_candidate = None
    if cfg_p.is_file():
        live_cfg = json.loads(cfg_p.read_text(encoding='utf-8'))
        if apply and _has_warp_masque_outbound(live_cfg):
            live_candidate = apply_presets_to_config(live_cfg, preset_name)
        elif not apply:
            live_candidate = remove_presets_from_config(live_cfg, preset_name)
        if live_candidate is not None and not dry_run:
            _test_xray_config_json(live_candidate, bin_p)

    result = inspect_template_status(next_tpl)
    result['action'] = 'apply' if apply else 'remove'
    result['target'] = preset_name
    result['dryRun'] = dry_run
    result['rulesCount'] = len((next_tpl.get('routing') or {}).get('rules') or [])
    result['ruleOrder'] = [
        {
            'outboundTag': r.get('outboundTag'),
            'comment': r.get('comment', ''),
        }
        for r in ((next_tpl.get('routing') or {}).get('rules') or [])
        if isinstance(r, dict)
    ]

    if dry_run:
        return result

    if using_db:
        _write_template_to_db(db_p, next_tpl)
    if live_candidate is not None:
        preflight._atomic_write_json_file(cfg_p, live_candidate, mode=0o600)
    if restart and service:
        result['restartedService'] = _restart_panel_service(service)
    return result
