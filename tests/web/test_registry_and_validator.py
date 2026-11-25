"""Tests for web placeholder registry and bundle validation."""
import hashlib
import json
from pathlib import Path
import shutil
import sys
import tempfile
import unittest

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from web.manager import (
    SiteValidationError,
    get_site,
    list_sites,
    load_registry,
    stage_site,
    validate_html_safety,
    validate_registry,
    validate_site_bundle,
)
from web.manager.validator import safe_subpath

EXPECTED_IDS = (
    'xonix',
    'screenlab-v2',
    'ekranlab-offline',
    'lode-runner',
    'lode-runner-mac1984',
)


class RegistryAndValidatorTests(unittest.TestCase):
    def test_registry_loads_all_five_sites_and_xonix_matches_decoy(self):
        reg = load_registry()
        self.assertEqual(reg['schemaVersion'], 1)
        self.assertEqual(reg['defaultSite'], 'xonix')
        ids = [s['id'] for s in reg['sites']]
        self.assertEqual(len(ids), 5)
        self.assertEqual(len(set(ids)), 5)
        self.assertEqual(tuple(ids), EXPECTED_IDS)

        decoy_xonix = REPO_ROOT / 'assets' / 'decoy' / 'xonix' / 'index.html'
        ph_xonix = REPO_ROOT / 'web' / 'placeholders' / 'xonix' / 'index.html'
        self.assertEqual(
            hashlib.sha256(decoy_xonix.read_bytes()).hexdigest(),
            hashlib.sha256(ph_xonix.read_bytes()).hexdigest(),
        )
        self.assertEqual(
            reg['by_id']['xonix']['sha256'],
            hashlib.sha256(ph_xonix.read_bytes()).hexdigest(),
        )

    def test_all_five_placeholders_pass_html_svg_js_static_sanity(self):
        for site in list_sites():
            site_dir = REPO_ROOT / 'web' / 'placeholders' / site['directory']
            manifest = json.loads((site_dir / 'site.json').read_text(encoding='utf-8'))
            info = validate_site_bundle(site, site_dir, check_sha=True, site_manifest=manifest)
            self.assertTrue(info['title'])
            self.assertEqual(info['sha256'], site['sha256'])
            self.assertEqual(info['entry_bytes'], site['entryBytes'])

    def test_path_traversal_and_symlinks_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp) / 'site'
            base.mkdir()
            (base / 'index.html').write_text('<!doctype html><html><title>X</title></html>', encoding='utf-8')
            for bad in ('../etc/passwd', '/etc/passwd', 'a/../b', 'a\\b', 'C:foo', ''):
                with self.subTest(bad=bad), self.assertRaises(SiteValidationError):
                    safe_subpath(base, bad)

            outside = Path(tmp) / 'outside.html'
            outside.write_text('<!doctype html><html><title>Out</title></html>', encoding='utf-8')
            link = base / 'escape.html'
            link.symlink_to(outside)
            with self.assertRaises(SiteValidationError):
                safe_subpath(base, 'escape.html')

    def test_unknown_site_and_duplicate_ids_rejected(self):
        with self.assertRaises(SiteValidationError):
            get_site('does-not-exist')

        reg_data = json.loads((REPO_ROOT / 'web' / 'placeholders' / 'registry.json').read_text(encoding='utf-8'))
        reg_data['sites'].append(dict(reg_data['sites'][0]))
        with self.assertRaisesRegex(SiteValidationError, 'duplicate site id'):
            validate_registry(reg_data, REPO_ROOT / 'web' / 'placeholders', check_files=False)

    def test_missing_index_html_and_build_error_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            ph = Path(tmp) / 'placeholders'
            site_dir = ph / 'broken-site'
            site_dir.mkdir(parents=True)
            meta = {
                'id': 'broken-site',
                'name': 'Broken',
                'type': 'single-html',
                'directory': 'broken-site',
                'entrypoint': 'index.html',
                'enabled': True,
                'buildRequired': False,
                'version': '1.0.0',
                'description': 'Missing entry test',
                'source': 'test',
                'license': 'test',
                'sha256': '0' * 64,
                'entryBytes': 10,
                'viewportSupport': {'desktop': True, 'mobile': True},
            }
            with self.assertRaisesRegex(SiteValidationError, 'missing entrypoint'):
                validate_site_bundle(meta, site_dir, check_sha=False)

            # buildRequired=true without dist/index.html or npm fails closed.
            html = b'<!doctype html><html><head><title>App</title></head><body></body></html>\n'
            (site_dir / 'index.html').write_bytes(html)
            meta.update({
                'type': 'vite-react',
                'buildRequired': True,
                'sha256': hashlib.sha256(html).hexdigest(),
                'entryBytes': len(html),
            })
            with self.assertRaisesRegex(RuntimeError, 'buildRequired=true'):
                stage_site(meta, ph, Path(tmp) / 'web-root')

    def test_external_urls_and_network_calls_rejected_in_html(self):
        for bad_html in (
            '<html><head><title>Bad</title><script src="https://cdn.example/x.js"></script></head></html>',
            '<html><head><title>Bad</title></head><script>fetch("/api")</script></html>',
            '<html><head><title>Bad</title></head><script>console.log(1)</html>',
        ):
            with self.assertRaises(SiteValidationError):
                validate_html_safety(bad_html, 'bad-site')


if __name__ == '__main__':
    unittest.main()
