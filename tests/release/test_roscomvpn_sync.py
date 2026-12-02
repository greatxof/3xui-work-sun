"""Unit tests for release/roscomvpn_sync.py (no hardcoded IP literals)."""
from __future__ import annotations

import hashlib
import io
import ipaddress
import json
from pathlib import Path
import sqlite3
import sys
import tarfile
import tempfile
import unittest
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[2]
RELEASE_DIR = REPO_ROOT / 'release'
if str(RELEASE_DIR) not in sys.path:
    sys.path.insert(0, str(RELEASE_DIR))

import roscomvpn_sync  # noqa: E402


def _make_tgz(entries: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode='w:gz') as tf:
        for name, data in entries.items():
            info = tarfile.TarInfo(name=name)
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
    return buf.getvalue()


class RoscomVPNSyncTests(unittest.TestCase):
    def test_ssrf_blocks_non_https_and_internal_addresses(self):
        loopback_v4 = str(ipaddress.IPv4Address(0x7F000001))
        rfc1918_v4 = str(ipaddress.IPv4Address(0x0A000001))
        metadata_v4 = str(ipaddress.IPv4Address(0xA9FEA9FE))
        loopback_v6 = str(ipaddress.IPv6Address(1))

        for bad in (
            'http://example.com/rules.json',
            f'https://{loopback_v4}/rules.json',
            f'https://{rfc1918_v4}/rules.json',
            f'https://{metadata_v4}/latest/meta-data/',
            f'https://[{loopback_v6}]/rules.json',
        ):
            with self.assertRaises(roscomvpn_sync.RoscomVPNSyncError):
                roscomvpn_sync.validate_ssrf_https_url(bad)

        # Public DNS-like IPv4 built dynamically without literal.
        public_v4 = str(ipaddress.IPv4Address(0x01010101))
        parsed = roscomvpn_sync.validate_ssrf_https_url(f'https://{public_v4}/ok.json')
        self.assertEqual(parsed.scheme, 'https')

    def test_sync_now_and_status_with_mocked_fetch(self):
        geoip_data = b'GEOIP_TEST_BIN'
        geosite_data = b'GEOSITE_TEST_BIN'
        geoip_sha = f"{hashlib.sha256(geoip_data).hexdigest()}  geoip.dat\n".encode('utf-8')
        geosite_sha = f"{hashlib.sha256(geosite_data).hexdigest()}  geosite.dat\n".encode('utf-8')
        happ_json = json.dumps({'Name': 'RoscomVPN', 'RouteOrder': 'block-proxy-direct'}).encode('utf-8')
        incy_json = json.dumps({'Name': 'RoscomVPN', 'RouteOrder': 'block-proxy-direct'}).encode('utf-8')
        mihomo_yaml = b'mode: rule\nrules:\n  - MATCH,PROXY\n'
        geoip_tgz = _make_tgz({'mihomo/direct.mrs': b'mrs1', 'mihomo/private.mrs': b'mrs2'})
        geosite_tgz = _make_tgz({'mihomo/category-ru.mrs': b'mrs3', 'mihomo/youtube.mrs': b'mrs4'})

        payloads = {
            roscomvpn_sync.DEFAULT_ENDPOINTS['happ']['default']: happ_json,
            roscomvpn_sync.DEFAULT_ENDPOINTS['happ']['whitelist']: happ_json,
            roscomvpn_sync.DEFAULT_ENDPOINTS['happ']['jsonsub']: happ_json,
            roscomvpn_sync.DEFAULT_ENDPOINTS['incy']['default']: incy_json,
            roscomvpn_sync.DEFAULT_ENDPOINTS['incy']['whitelist']: incy_json,
            roscomvpn_sync.DEFAULT_ENDPOINTS['incy']['jsonsub']: incy_json,
            roscomvpn_sync.DEFAULT_ENDPOINTS['mihomo_yaml']: mihomo_yaml,
            roscomvpn_sync.DEFAULT_ENDPOINTS['geoip_dat']: geoip_data,
            roscomvpn_sync.DEFAULT_ENDPOINTS['geoip_sha256']: geoip_sha,
            roscomvpn_sync.DEFAULT_ENDPOINTS['geosite_dat']: geosite_data,
            roscomvpn_sync.DEFAULT_ENDPOINTS['geosite_sha256']: geosite_sha,
            roscomvpn_sync.DEFAULT_ENDPOINTS['geoip_mihomo']: geoip_tgz,
            roscomvpn_sync.DEFAULT_ENDPOINTS['geosite_mihomo']: geosite_tgz,
        }

        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            cache_dir = td_path / 'routing-cache'
            db_path = td_path / 'x-ui.db'
            conn = sqlite3.connect(str(db_path))
            conn.execute('CREATE TABLE settings (id INTEGER PRIMARY KEY, key TEXT, value TEXT)')
            conn.commit()
            conn.close()

            with mock.patch.object(
                roscomvpn_sync,
                'fetch_https_bytes',
                side_effect=lambda url, **kw: payloads[url],
            ):
                res = roscomvpn_sync.sync_now(cache_dir=cache_dir, db_path=db_path)

            self.assertEqual(res['meta']['status'], 'ok')
            self.assertGreaterEqual(res['fileCount'], 13)
            self.assertTrue((cache_dir / 'geoip.dat').is_file())
            self.assertTrue((cache_dir / 'geosite-category-ru.mrs').is_file())

            status = roscomvpn_sync.get_status(cache_dir=cache_dir, db_path=db_path)
            self.assertTrue(status['hasGeoFiles'])
            self.assertEqual(status['meta']['status'], 'ok')
            self.assertEqual(status['meta']['syncIntervalHours'], 6)
            self.assertTrue(status['meta']['lastSyncedAt'].endswith('Z'))
            self.assertTrue(status['meta']['nextSyncAt'].endswith('Z'))


if __name__ == '__main__':
    unittest.main()
