"""Regression tests for v1.14.0 panel contract (3.12.0-work-sun) and 3.11.0-work-sun compatibility."""
from __future__ import annotations

import json
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'release'))

import panel_rollback
import release_contract as contract


class V114ContractTests(unittest.TestCase):
    def test_panel_version_contract_accepts_312_and_legacy_311(self):
        self.assertEqual(contract.PINNED_VERSIONS['x-ui'], '3.12.0-work-sun')
        self.assertEqual(contract.PINNED_VERSIONS['xray'], '26.11.9')
        for valid in ('3.12.0', '3.12.0-work-sun', '3.12.0-work-sun.1', '3.11.0', '3.11.0-work-sun'):
            self.assertTrue(contract.is_valid_panel_version(valid), f'expected valid: {valid}')
        for invalid in ('', '3.10.2', '3.13.0', '26.12.22', None):
            self.assertFalse(contract.is_valid_panel_version(invalid), f'expected invalid: {invalid}')

    def test_panel_rollback_skips_generic_312_and_311_component_labels(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            manifest = root / 'release-manifest.json'
            manifest.write_text(json.dumps({'git': {'releaseTag': 'v1.14.0'}}), encoding='utf-8')
            for generic in ('3.11.0-work-sun', '3.12.0-work-sun'):
                inst = root / 'installed-release.json'
                inst.write_text(json.dumps({'version': generic}), encoding='utf-8')
                detected = panel_rollback._detect_panel_version(None, inst, manifest)
                self.assertEqual(detected, 'v1.14.0')


if __name__ == '__main__':
    unittest.main()
