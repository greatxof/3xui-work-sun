import base64
from contextlib import redirect_stderr, redirect_stdout
import importlib.util
import io
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[2]
TOOL_DIR = REPO_ROOT / 'tools' / 'trusttunnel-import'
PY_TOOL_PATH = TOOL_DIR / 'import_toml_to_tt.py'
HTML_TOOL_PATH = TOOL_DIR / 'import-tt.html'
PS1_TOOL_PATH = TOOL_DIR / 'import-tt.ps1'


def _load_import_module():
    spec = importlib.util.spec_from_file_location('import_toml_to_tt', PY_TOOL_PATH)
    if spec is None or spec.loader is None:
        raise RuntimeError(f'Unable to load module from {PY_TOOL_PATH}')
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


tt_import = _load_import_module()


def _make_sample_cert_pem(seed: bytes = b'3xui-work-sun-rfc-test-cert-der-payload-v170') -> tuple[str, bytes]:
    # Deterministic ASN.1 SEQUENCE header + payload representing a test certificate DER blob.
    body = seed * 4
    der = bytes((0x30, 0x81, len(body))) + body
    b64_lines = base64.encodebytes(der).decode('ascii').strip()
    pem = f'-----BEGIN CERTIFICATE-----\n{b64_lines}\n-----END CERTIFICATE-----'
    return pem, der


class TrustTunnelImportToolsTests(unittest.TestCase):
    def test_varint_boundaries_roundtrip(self):
        for val in (0, 1, 63, 64, 16383, 16384, 1073741823, 1073741824, 4611686018427387903):
            enc = tt_import.encode_varint(val)
            got, used = tt_import.decode_varint(enc, 0)
            self.assertEqual(got, val)
            self.assertEqual(used, len(enc))

    def test_encode_decode_all_key_tags_and_tls_profiles(self):
        cert_pem, cert_der = _make_sample_cert_pem()
        for profile_name, expected_byte in tt_import.TLS_PROFILE_TO_BYTE.items():
            toml_text = f'''
# TrustTunnel RFC fixture
hostname = "vpn.example.com"
addresses = ["203.0.113.10:443", "[2001:db8::10]:28444"]
custom_sni = "tt.vpn.example.com"
has_ipv6 = false
username = "starter-tt-user"
password = "ExamplePassword_v170!"
skip_verification = false
certificate = """
{cert_pem}
"""
upstream_protocol = "http3"
anti_dpi = true
name = "TT-ALL-TAGS-{profile_name}"
dns_upstreams = ["https://dns.example.com/dns-query", "tls://dns.example.com"]
client_random_auth_key = "00112233445566778899AABBCCDDEEFF"
tls_profile = "{profile_name}"
'''
            parsed = tt_import.parse_toml_profile(toml_text)
            uri, tags = tt_import.encode_deeplink(parsed)
            self.assertTrue(uri.startswith('tt://?'))
            self.assertNotIn('=', uri)
            self.assertEqual(
                tags,
                [0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x08, 0x09, 0x0A, 0x0C, 0x0D, 0x0F, 0x10],
            )
            raw_bytes = tt_import.validate_base64url_payload(uri[len('tt://?') :])
            self.assertEqual(raw_bytes[-3:], bytes((0x10, 0x01, expected_byte)))

            decoded, decoded_tags = tt_import.decode_deeplink(uri)
            self.assertEqual(decoded_tags, tags)
            self.assertEqual(decoded.version, 2)
            self.assertEqual(decoded.hostname, 'vpn.example.com')
            self.assertEqual(decoded.addresses, ['203.0.113.10:443', '[2001:db8::10]:28444'])
            self.assertEqual(decoded.custom_sni, 'tt.vpn.example.com')
            self.assertFalse(decoded.has_ipv6)
            self.assertEqual(decoded.username, 'starter-tt-user')
            self.assertEqual(decoded.password, 'ExamplePassword_v170!')
            self.assertFalse(decoded.skip_verification)
            self.assertEqual(decoded.certificate_der, cert_der)
            self.assertEqual(decoded.upstream_protocol, 'http3')
            self.assertTrue(decoded.anti_dpi)
            self.assertEqual(decoded.name, f'TT-ALL-TAGS-{profile_name}')
            self.assertEqual(
                decoded.dns_upstreams,
                ['https://dns.example.com/dns-query', 'tls://dns.example.com'],
            )
            self.assertEqual(decoded.client_random_auth_key, '00112233445566778899aabbccddeeff')
            self.assertEqual(decoded.client_random_prefix, '')
            self.assertEqual(decoded.tls_profile, profile_name)

    def test_tag_0x0f_takes_precedence_over_0x0b_and_0x0b_works_alone(self):
        both_toml = '''
[endpoint]
hostname = "vpn.example.com"
addresses = ["203.0.113.10:28443"]
username = "alice"
password = "ExamplePassword_123"
upstream_protocol = "http2"
client_random_prefix = "0a0b0c0d/0f0f0f0f"
client_random_auth_key = "aabbccddeeff00112233445566778899"
tls_profile = "chrome"
'''
        prof_both = tt_import.parse_toml_profile(both_toml)
        uri_both, tags_both = tt_import.encode_deeplink(prof_both)
        self.assertIn(0x0F, tags_both)
        self.assertNotIn(0x0B, tags_both)
        dec_both, _ = tt_import.decode_deeplink(uri_both)
        self.assertEqual(dec_both.client_random_auth_key, 'aabbccddeeff00112233445566778899')
        self.assertEqual(dec_both.client_random_prefix, '')

        prefix_only_toml = '''
[endpoint]
hostname = "vpn.example.com"
addresses = ["203.0.113.10:28446"]
custom_sni = "cdn.vpn.example.com"
username = "bob"
password = "ExamplePassword_456"
upstream_protocol = "h2"
client_random_prefix = "A1B2C3D4E5F60718/0f0f0f0f0f0f0f0f"
tls_profile = "firefox"
'''
        prof_prefix = tt_import.parse_toml_profile(prefix_only_toml)
        uri_prefix, tags_prefix = tt_import.encode_deeplink(prof_prefix)
        self.assertIn(0x0B, tags_prefix)
        self.assertNotIn(0x0F, tags_prefix)
        dec_prefix, _ = tt_import.decode_deeplink(uri_prefix)
        self.assertEqual(dec_prefix.upstream_protocol, 'http2')
        self.assertEqual(dec_prefix.client_random_prefix, 'a1b2c3d4e5f60718/0f0f0f0f0f0f0f0f')
        self.assertEqual(dec_prefix.client_random_auth_key, '')

    def test_subscription_tag_0x0e_and_skip_verification_0x07(self):
        sub_profile = tt_import.DeepLinkProfile(
            subscription_url='https://sub.example.com/sub-0123456789ab/trusttunnel',
            skip_verification=True,
        )
        uri, tags = tt_import.encode_deeplink(sub_profile)
        self.assertIn(0x0E, tags)
        self.assertIn(0x07, tags)
        decoded, _ = tt_import.decode_deeplink(uri)
        self.assertEqual(decoded.subscription_url, 'https://sub.example.com/sub-0123456789ab/trusttunnel')
        self.assertTrue(decoded.skip_verification)

    def test_rejects_truncated_6bit_base64url_and_corrupted_links(self):
        valid_toml = '''
hostname = "vpn.example.com"
addresses = ["203.0.113.10:28443"]
username = "u"
password = "p"
'''
        uri, _ = tt_import.encode_deeplink(tt_import.parse_toml_profile(valid_toml))
        payload = uri[len('tt://?') :]
        rem1_len = len(payload) - ((len(payload) - 1) % 4)
        if rem1_len % 4 != 1:
            rem1_len = (len(payload) // 4) * 4 + 1
        truncated_6bit = 'tt://?' + (payload + 'AAAAA')[:rem1_len]
        self.assertEqual(len(truncated_6bit[len('tt://?') :]) % 4, 1)

        with self.assertRaisesRegex(tt_import.TrustTunnelImportError, '6-bit remainder'):
            tt_import.decode_deeplink(truncated_6bit)

        with self.assertRaises(tt_import.TrustTunnelImportError):
            tt_import.decode_deeplink(uri + '=')

    def test_cli_print_only_and_no_secret_leak_in_normal_mode(self):
        cert_pem, _ = _make_sample_cert_pem()
        secret_pw = 'UltraSecret_ShouldNotLeak_99!'
        secret_key = 'deadbeefcafebabe0123456789abcdef'
        sample_toml = f'''
hostname = "vpn.example.com"
addresses = ["203.0.113.10:443"]
custom_sni = "tt.vpn.example.com"
has_ipv6 = true
username = "starter-tt-mux443"
password = "{secret_pw}"
skip_verification = false
certificate = """
{cert_pem}
"""
upstream_protocol = "http2"
anti_dpi = true
client_random_auth_key = "{secret_key}"
tls_profile = "safari"
name = "TT-MUX443-H2"
dns_upstreams = ["https://dns.example.com/dns-query"]
'''
        with tempfile.TemporaryDirectory() as tmp:
            tdir = Path(tmp)
            (tdir / '01-mux443.toml').write_text(sample_toml, encoding='utf-8', newline='\n')

            out_buf = io.StringIO()
            err_buf = io.StringIO()
            with redirect_stdout(out_buf), redirect_stderr(err_buf):
                rc = tt_import.main(['--dir', str(tdir), '--print-only'])
            self.assertEqual(rc, 0, err_buf.getvalue())
            lines = [ln.strip() for ln in out_buf.getvalue().splitlines() if ln.strip()]
            self.assertEqual(len(lines), 2)
            self.assertIn('TT-MUX443-H2', lines[0])
            self.assertIn('0x08', lines[0])
            self.assertIn('0x0F', lines[0])
            self.assertNotIn(secret_pw, lines[0])
            self.assertNotIn(secret_key, lines[0])
            self.assertTrue(lines[1].startswith('tt://?'))

            decoded, _ = tt_import.decode_deeplink(lines[1])
            self.assertEqual(decoded.hostname, 'vpn.example.com')
            self.assertEqual(decoded.password, secret_pw)

            # Verify normal --auto mode never prints password, auth key, or raw tt://? URI to stdout.
            auto_out = io.StringIO()
            launched_uris: list[str] = []
            with (
                mock.patch.object(tt_import, 'open_deeplink_in_os', side_effect=launched_uris.append),
                redirect_stdout(auto_out),
            ):
                rc_auto = tt_import.main(['--dir', str(tdir), '--auto', '--delay', '0'])
            self.assertEqual(rc_auto, 0)
            console_log = auto_out.getvalue()
            self.assertNotIn(secret_pw, console_log)
            self.assertNotIn(secret_key, console_log)
            self.assertNotIn('tt://?', console_log)
            self.assertEqual(launched_uris, [lines[1]])

    def test_html_offline_hygiene_and_js_byte_parity_with_python(self):
        self.assertTrue(HTML_TOOL_PATH.is_file())
        self.assertTrue(PS1_TOOL_PATH.is_file())
        html_raw = HTML_TOOL_PATH.read_bytes()
        ps1_raw = PS1_TOOL_PATH.read_bytes()
        py_raw = PY_TOOL_PATH.read_bytes()
        for path_label, raw in (('import-tt.html', html_raw), ('import-tt.ps1', ps1_raw), ('import_toml_to_tt.py', py_raw)):
            self.assertFalse(raw.startswith(b'\xef\xbb\xbf'), f'UTF-8 BOM forbidden in {path_label}')
            self.assertNotIn(b'\r\n', raw, f'CRLF forbidden in {path_label}')

        html_text = html_raw.decode('utf-8')
        # Ensure zero external CDN/font/script/stylesheet references.
        self.assertIsNone(re.search(r'<(?:script|link|img)\b[^>]+(?:src|href)\s*=\s*["\']https?://', html_text, re.I))
        self.assertIn('#f6f2e9', html_text)
        self.assertIn('#fffdf9', html_text)
        self.assertIn('id="pane-bypass"', html_text)
        self.assertIn('id="copy-bypass-ru-btn"', html_text)
        self.assertIn('Split-Routing: RU → direct', html_text)

        node_bin = shutil.which('node')
        if not node_bin:
            self.skipTest('node runtime not available in PATH')

        match = re.search(r'<script id="tt-codec">([\s\S]*?)</script>', html_text)
        self.assertIsNotNone(match, 'tt-codec script block missing from import-tt.html')
        codec_js = match.group(1)

        cert_pem_a, _ = _make_sample_cert_pem(b'cert-a-ca-true-ecdsa-p256-der-fixture')
        cert_pem_b, _ = _make_sample_cert_pem(b'cert-b-decoy-sni-firefox-der-fixture')

        fixtures = [
            f'''# Panel flat export (TT-MUX443-H2) + 0x0F over 0x0B priority
hostname = "vpn.example.com"
addresses = ["203.0.113.10:443"]
custom_sni = "tt.vpn.example.com"
has_ipv6 = true
username = "starter-tt-mux443"
password = "Mux443_Password!"
skip_verification = false
certificate = """
{cert_pem_a}
"""
upstream_protocol = "http2"
anti_dpi = true
client_random_prefix = "deadbeef/0f0f0f0f"
client_random_auth_key = "0123456789abcdef0123456789abcdef"
tls_profile = "safari"
name = "TT-MUX443-H2"
dns_upstreams = ["https://dns.example.com/dns-query", "tls://dns.example.com"]
''',
            '''# [endpoint] section QUIC mobile profile
[endpoint]
hostname = "vpn.example.com"
addresses = [
  "203.0.113.10:28445",
  "[2001:db8::10]:28444",
]
has_ipv6 = true
username = "starter-tt-quic"
password = "Quic_Mobile_Password!"
upstream_protocol = "quic"
anti_dpi = false
client_random_auth_key = "fedcba9876543210fedcba9876543210"
tls_profile = "okhttp"
name = "TT-QUIC-MOBILE"
''',
            f"""# Literal multiline ''' PEM + 0x0B bitmask profile
[endpoint]
hostname = 'vpn.example.com'
addresses = ['203.0.113.10:28446']
custom_sni = 'cdn.vpn.example.com'
has_ipv6 = false
username = 'starter-tt-decoy'
password = 'Decoy_Sni_Password!'
skip_verification = false
certificate = '''
{cert_pem_b}
'''
upstream_protocol = 'http2'
anti_dpi = true
client_random_prefix = 'a0b1c2d3e4f50617/0f0f0f0f0f0f0f0f'
tls_profile = 'firefox'
name = 'TT-DECOY-SNI'
""",
            """# Cascade RU->DE profile with ru-direct exclusions + [endpoint]
vpn_mode = "general"
exclusions_tcp_early_ack_enabled = true
exclusions = [
  "ru",
  "su",
  "xn--p1ai",
  "10.0.0.0/8",
]

[endpoint]
hostname = "de.example.com"
addresses = ["ru.example.com:443"]
custom_sni = "tt.de.example.com"
has_ipv6 = true
username = "starter-tt-mux443"
password = "Cascade_Mux443_Password!"
skip_verification = false
upstream_protocol = "http2"
anti_dpi = true
client_random_auth_key = "00112233445566778899aabbccddeeff"
tls_profile = "safari"
name = "RU->DE TT-MUX443-H2"
""",
        ]

        harness = (
            codec_js
            + """
const fs = require("node:fs");
const input = JSON.parse(fs.readFileSync(0, "utf8"));
const results = input.fixtures.map((toml) => {
  const prof = globalThis.TrustTunnelCodec.tomlToProfile(toml);
  const enc = globalThis.TrustTunnelCodec.encodeDeepLink(prof);
  const dec = globalThis.TrustTunnelCodec.decodeDeepLink(enc.uri);
  return { uri: enc.uri, tags: enc.tags, roundtripHost: dec.profile.hostname };
});
let truncatedRejected = false;
try {
  globalThis.TrustTunnelCodec.decodeDeepLink("tt://?AAAAA");
} catch (err) {
  truncatedRejected = /6 бит|mod 4/.test(String(err.message));
}
process.stdout.write(JSON.stringify({ results, truncatedRejected }));
"""
        )
        with tempfile.TemporaryDirectory() as tmp:
            runner_path = Path(tmp) / 'runner.cjs'
            runner_path.write_text(harness, encoding='utf-8', newline='\n')
            proc = subprocess.run(
                [node_bin, str(runner_path)],
                input=json.dumps({'fixtures': fixtures}),
                capture_output=True,
                text=True,
                timeout=15,
                check=True,
            )
        payload = json.loads(proc.stdout)
        self.assertTrue(payload['truncatedRejected'], 'JS codec must reject 6-bit remainder truncated base64url')

        for idx, toml_fixture in enumerate(fixtures):
            py_prof = tt_import.parse_toml_profile(toml_fixture)
            py_uri, py_tags = tt_import.encode_deeplink(py_prof)
            js_res = payload['results'][idx]
            self.assertEqual(js_res['tags'], py_tags, f'TLV tags mismatch on fixture #{idx + 1}')
            self.assertEqual(js_res['uri'], py_uri, f'Byte-level tt://? mismatch on fixture #{idx + 1}')

    def test_powershell_wrapper_print_only_toml_and_uri_modes(self):
        pwsh_bin = shutil.which('pwsh')
        if not pwsh_bin:
            self.skipTest('pwsh runtime not available in PATH')

        sample_toml = '''
hostname = "vpn.example.com"
addresses = ["203.0.113.10:28443"]
username = "starter-tt-stealth"
password = "Stealth_Password_1!"
upstream_protocol = "http2"
anti_dpi = true
client_random_auth_key = "00112233445566778899aabbccddeeff"
tls_profile = "chrome"
name = "TT-H2-STEALTH"
'''
        expected_uri, _ = tt_import.encode_deeplink(tt_import.parse_toml_profile(sample_toml))

        with tempfile.TemporaryDirectory() as tmp:
            toml_dir = Path(tmp) / 'toml_mode'
            toml_dir.mkdir()
            (toml_dir / 'stealth.toml').write_text(sample_toml, encoding='utf-8', newline='\n')

            res_toml = subprocess.run(
                [pwsh_bin, '-NoProfile', '-File', str(PS1_TOOL_PATH), '-Path', str(toml_dir), '-PrintOnly'],
                capture_output=True,
                text=True,
                timeout=20,
                check=True,
            )
            self.assertIn(expected_uri, res_toml.stdout)

            uri_dir = Path(tmp) / 'uri_mode'
            uri_dir.mkdir()
            (uri_dir / 'profiles.uri').write_text(f'# test link\n{expected_uri}\n', encoding='utf-8', newline='\n')

            res_uri = subprocess.run(
                [pwsh_bin, '-NoProfile', '-File', str(PS1_TOOL_PATH), '-Path', str(uri_dir), '-PrintOnly'],
                capture_output=True,
                text=True,
                timeout=20,
                check=True,
            )
            self.assertIn('TT-H2-STEALTH', res_uri.stdout)
            self.assertIn(expected_uri, res_uri.stdout)


if __name__ == '__main__':
    unittest.main()
