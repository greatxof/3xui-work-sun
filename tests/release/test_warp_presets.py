"""Unit tests for release/warp_presets.py."""
from __future__ import annotations

import json
from pathlib import Path
import sqlite3
import tempfile
import unittest

import sys

REPO_ROOT = Path(__file__).resolve().parents[2]
RELEASE_DIR = REPO_ROOT / 'release'
if str(RELEASE_DIR) not in sys.path:
    sys.path.insert(0, str(RELEASE_DIR))

import warp_presets  # noqa: E402


def _sample_cfg(with_warp_masque: bool = True) -> dict:
    outbounds = [
        {'tag': 'direct', 'protocol': 'freedom'},
        {'tag': 'blocked', 'protocol': 'blackhole'},
    ]
    if with_warp_masque:
        outbounds.append({'tag': 'warp-masque', 'protocol': 'masque'})
    return {
        'outbounds': outbounds,
        'routing': {
            'domainStrategy': 'AsIs',
            'rules': [
                {'type': 'field', 'inboundTag': ['api'], 'outboundTag': 'api'},
                {'type': 'field', 'outboundTag': 'blocked', 'ip': ['geoip:private']},
                {'type': 'field', 'outboundTag': 'direct', 'domain': ['domain:example.org']},
            ],
        },
    }


class WarpPresetsTests(unittest.TestCase):
    def test_ai_preset_excludes_broad_google_domain(self):
        presets = {p['id']: p for p in warp_presets.list_presets()}
        ai_domains = presets['ai']['domains']
        self.assertNotIn('domain:google.com', ai_domains)
        self.assertIn('domain:gemini.google.com', ai_domains)
        self.assertIn('domain:aistudio.google.com', ai_domains)
        self.assertIn('domain:openai.com', ai_domains)
        self.assertIn('domain:claude.ai', ai_domains)
        self.assertFalse(presets['youtube-antibot']['defaultBase'])

    def test_apply_requires_warp_masque_outbound(self):
        cfg = _sample_cfg(with_warp_masque=False)
        with self.assertRaises(warp_presets.WarpPresetError):
            warp_presets.apply_presets_to_config(cfg, 'ai')

    def test_idempotent_apply_and_ordering_invariant(self):
        cfg = _sample_cfg(with_warp_masque=True)
        once = warp_presets.apply_presets_to_config(cfg, 'all')
        twice = warp_presets.apply_presets_to_config(once, 'all')

        rules = twice['routing']['rules']
        self.assertEqual(len(rules), 6)
        self.assertEqual(
            [r['outboundTag'] for r in rules],
            ['api', 'blocked', 'warp-masque', 'warp-masque', 'warp-masque', 'direct'],
        )
        status = warp_presets.inspect_template_status(twice)
        active = {p['id']: p['active'] for p in status['presets']}
        self.assertEqual(
            active,
            {'ai': True, 'streaming': True, 'antibot': True, 'youtube-antibot': False},
        )

    def test_remove_preserves_user_rules_and_dry_run_db(self):
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            db_path = td_path / 'x-ui.db'
            cfg_path = td_path / 'config.json'
            cfg = _sample_cfg(with_warp_masque=True)
            cfg_path.write_text(json.dumps(cfg), encoding='utf-8')
            conn = sqlite3.connect(str(db_path))
            conn.execute('CREATE TABLE settings (id INTEGER PRIMARY KEY, key TEXT, value TEXT)')
            conn.execute(
                'INSERT INTO settings (key, value) VALUES (?, ?)',
                ('xrayTemplateConfig', json.dumps(cfg)),
            )
            conn.commit()
            conn.close()

            dry = warp_presets.mutate_preset(
                'ai',
                apply=True,
                db_path=db_path,
                config_path=cfg_path,
                dry_run=True,
                restart=False,
            )
            self.assertTrue(dry['dryRun'])
            self.assertEqual(
                [r['outboundTag'] for r in dry['ruleOrder']],
                ['api', 'blocked', 'warp-masque', 'direct'],
            )
            # Ensure dry-run did not mutate DB.
            before_status = warp_presets.get_status(db_path=db_path, config_path=cfg_path)
            self.assertFalse(any(p['active'] for p in before_status['presets']))

            # Real apply without systemd restart.
            applied = warp_presets.mutate_preset(
                'all',
                apply=True,
                db_path=db_path,
                config_path=cfg_path,
                dry_run=False,
                restart=False,
            )
            self.assertEqual(applied['rulesCount'], 6)
            removed = warp_presets.mutate_preset(
                'all',
                apply=False,
                db_path=db_path,
                config_path=cfg_path,
                dry_run=False,
                restart=False,
            )
            self.assertEqual(removed['rulesCount'], 3)


if __name__ == '__main__':
    unittest.main()
