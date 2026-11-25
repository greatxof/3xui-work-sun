"""Unit tests for H03 MTU/MSS, WG vs AWG 3.1 encapsulation, strict isolation, and matrix schema."""
import base64
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / 'scripts'))

import mtu_pqtls_matrix as h03


class MtuPqTlsTests(unittest.TestCase):
    def test_wireguard_vs_awg31_encapsulation_overhead_and_mss(self):
        wg_ov = h03.encapsulation_overhead(h03.PROTOCOL_WIREGUARD)
        awg_ov = h03.encapsulation_overhead(h03.PROTOCOL_AWG31, s4=12)

        self.assertEqual(wg_ov['fixedOverheadBytes'], 60)
        self.assertEqual(wg_ov['awgS4Bytes'], 0)
        self.assertEqual(awg_ov['fixedOverheadBytes'], 72)
        self.assertEqual(awg_ov['awgS4Bytes'], 12)

        # 16-byte inner padding alignment + fixed encapsulation
        # Inner 1368 B -> padded to 1376 B; WG = 1376 + 60 = 1436, AWG3.1(S4=12) = 1376 + 72 = 1448
        self.assertEqual(h03.outer_packet_size(1368, protocol=h03.PROTOCOL_WIREGUARD), 1436)
        self.assertEqual(h03.outer_packet_size(1368, protocol=h03.PROTOCOL_AWG31, s4=12), 1448)
        # Inner 1280 B -> exact 16-byte multiple -> AWG3.1 = 1280 + 72 = 1352
        self.assertEqual(h03.outer_packet_size(1280, protocol=h03.PROTOCOL_AWG31, s4=12), 1352)
        # PQ TLSv1.3 1568 B ClientHello fits exact 16-byte multiple (1568 % 16 == 0)
        self.assertEqual(h03.outer_packet_size(1568, protocol=h03.PROTOCOL_AWG31, s4=12), 1640)

        self.assertEqual(h03.tcp_mss_for_mtu(1420), 1380)
        self.assertEqual(h03.tcp_mss_for_mtu(1368), 1328)
        self.assertEqual(h03.tcp_mss_for_mtu(1280), 1240)
        self.assertEqual(h03.tcp_mss_for_mtu(1280, inner_ipv6=True), 1220)

    def test_strict_protocol_isolation_wg_rejects_awg_fields(self):
        with self.assertRaisesRegex(ValueError, 'rejects AWG'):
            h03.encapsulation_overhead(h03.PROTOCOL_WIREGUARD, s4=12)
        with self.assertRaisesRegex(ValueError, 'AWG contamination'):
            h03.validate_protocol_settings(h03.PROTOCOL_WIREGUARD, {'Jc': 4})
        with self.assertRaisesRegex(ValueError, 'AWG contamination'):
            h03.validate_protocol_settings(h03.PROTOCOL_WIREGUARD, {'HeaderProtectionKey': 'x'})
        with self.assertRaisesRegex(ValueError, 'S4'):
            h03.validate_protocol_settings(h03.PROTOCOL_AWG31, s4=4)
        with self.assertRaisesRegex(ValueError, 'HeaderProtectionKey'):
            h03.validate_protocol_settings(h03.PROTOCOL_AWG31, {'s4': 12}, s4=12)

        valid_hpk = base64.b64encode(b'\x01' * 32).decode('ascii')
        self.assertEqual(
            h03.validate_protocol_settings(h03.PROTOCOL_AWG31, {'HeaderProtectionKey': valid_hpk}, s4=12),
            {'protocol': h03.PROTOCOL_AWG31, 's4': 12},
        )

    def test_pmtud_binary_search_and_client_mtu_recommendation(self):
        pmtu = h03.pmtud_binary_search('192.0.2.10', probe_fn=lambda payload: payload + 28 <= 1440)
        self.assertEqual(pmtu['pathMtu'], 1440)
        self.assertEqual(pmtu['maxIcmpPayloadBytes'], 1412)

        rec_awg = h03.recommend_client_mtu(1440, protocol=h03.PROTOCOL_AWG31, s4=12)
        self.assertEqual(rec_awg['rawClientTunMtu'], 1368)
        self.assertEqual(rec_awg['paddedSafeClientTunMtu'], 1360)
        self.assertEqual(rec_awg['pqtlsRecommendedClientMtu'], 1280)
        self.assertEqual(rec_awg['serverMtuInvariant'], 1420)

        rec_wg = h03.recommend_client_mtu(1440, protocol=h03.PROTOCOL_WIREGUARD)
        self.assertEqual(rec_wg['rawClientTunMtu'], 1380)
        self.assertEqual(rec_wg['serverMtuInvariant'], 1420)

    def test_mtu_matrix_json_schema_and_cli_dry_run(self):
        with tempfile.TemporaryDirectory() as tmp:
            out_json = Path(tmp) / 'matrix-awg.json'
            proc = subprocess.run(
                [
                    sys.executable,
                    str(REPO_ROOT / 'scripts' / 'mtu_pqtls_matrix.py'),
                    '--awg-only',
                    '--s4',
                    '12',
                    '--dry-run',
                    '--output-json',
                    str(out_json),
                ],
                capture_output=True,
                text=True,
                check=True,
            )
            data = json.loads(out_json.read_text(encoding='utf-8'))
            self.assertEqual(json.loads(proc.stdout)['protocol'], h03.PROTOCOL_AWG31)
            self.assertEqual(data['schemaVersion'], 1)
            self.assertEqual(data['serverMtuInvariant'], 1420)
            self.assertEqual([row['clientMtu'] for row in data['matrix']], list(h03.DEFAULT_MTU_MATRIX))
            for row in data['matrix']:
                self.assertEqual(
                    set(row['checks'].keys()),
                    {'handshake', 'http', 'https_classical', 'https_pqtls', 'udp_dns', 'large_transfer_256k'},
                )


if __name__ == '__main__':
    unittest.main()
