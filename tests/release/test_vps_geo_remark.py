"""Tests for release/vps_geo_remark.py: ISO flag conversion, cache/fallback, and inbound remarks."""
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[2]
RELEASE_DIR = REPO_ROOT / 'release'
if str(RELEASE_DIR) not in sys.path:
    sys.path.insert(0, str(RELEASE_DIR))

import vps_geo_remark as geo


class _MockResp(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        self.close()
        return False


class _GeoOpener:
    def __init__(self, responses):
        self.responses = responses
        self.calls = 0

    def open(self, req, timeout=3.0):
        self.calls += 1
        url = req.full_url if hasattr(req, 'full_url') else str(req)
        val = self.responses.get(url)
        if isinstance(val, Exception):
            raise val
        if val is None:
            raise OSError(f'not found: {url}')
        return _MockResp(val)


class VPSGeoRemarkTests(unittest.TestCase):
    def test_country_code_to_flag_and_fallback(self):
        self.assertEqual(geo.country_code_to_flag('DE'), '🇩🇪')
        self.assertEqual(geo.country_code_to_flag('nl'), '🇳🇱')
        for bad in ('', 'D', 'DEU', '12', None):
            self.assertEqual(geo.country_code_to_flag(bad), '🌐')

    def test_detect_country_cache_and_fallback(self):
        with tempfile.TemporaryDirectory() as td:
            cache = Path(td) / 'geo-cache.json'
            opener = _GeoOpener({
                'https://ipinfo.io/country': RuntimeError('network down'),
                'https://api.country.is/': b'{"ip":"203.0.113.10","country":"de"}\n',
            })
            with mock.patch.dict('os.environ', {'XUI_VPS_COUNTRY': ''}):
                flag1 = geo.detect_vps_flag(cache_file=cache, opener=opener)
                self.assertEqual(flag1, '🇩🇪')
                self.assertTrue(cache.is_file())
                cached_json = json.loads(cache.read_text(encoding='utf-8'))
                self.assertEqual(cached_json['country'], 'DE')

                # Second call uses cache with zero HTTP calls
                calls_before = opener.calls
                flag2 = geo.detect_vps_flag(cache_file=cache, opener=opener)
                self.assertEqual(flag2, '🇩🇪')
                self.assertEqual(opener.calls, calls_before)

            # All geo APIs unavailable -> safe 🌐 fallback
            down_opener = _GeoOpener({})
            with mock.patch.dict('os.environ', {'XUI_VPS_COUNTRY': ''}):
                self.assertEqual(geo.detect_vps_flag(cache_file=Path(td) / 'miss.json', opener=down_opener), '🌐')

    def test_format_inbound_remark_for_all_protocols(self):
        expected = {
            'P0': '🇩🇪 🚀 VLESS XHTTP REALITY',
            'P1': '🇩🇪 🚀 VLESS XHTTP TLS',
            'P3': '🇩🇪 ⚡ VLESS REALITY Vision',
            'XHTTP-REALITY-ENC-H2FLOW': '🇩🇪 🚀 VLESS XHTTP h2Flow',
            'WIREGUARD': '🇩🇪 🔐 WireGuard',
            'AMNEZIAWG-3.1': '🇩🇪 🕶️ AmneziaWG 3.1',
            'HYSTERIA2': '🇩🇪 🌀 Hysteria2',
            'OPENVPN': '🇩🇪 🛡️ OpenVPN (Error-Free)',
        }
        for key, want in expected.items():
            self.assertEqual(geo.format_inbound_remark(key, country_code='DE'), want)
        self.assertEqual(geo.format_inbound_remark('OPENVPN', country_code=''), '🌐 🛡️ OpenVPN (Error-Free)')


if __name__ == '__main__':
    unittest.main()
