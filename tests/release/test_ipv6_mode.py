import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "release"))

from ipv6_mode import Ipv6ModeError, resolve_ipv6_mode  # noqa: E402

HOST = "2001:db8::2"
DOMAINS = ["vpn.example.com", "sub.example.com"]


def lookup_ok(_name):
    return [HOST]


class Ipv6ModeTests(unittest.TestCase):
    def test_auto_dual_stack_when_host_and_aaaa_match(self):
        # 2001:db8::/32 is documentation space, so inject a global address.
        import ipv6_mode
        orig = ipv6_mode.is_global_ipv6
        ipv6_mode.is_global_ipv6 = lambda v: True
        try:
            d = resolve_ipv6_mode("auto", DOMAINS, host_addresses=[HOST], aaaa_lookup=lookup_ok)
        finally:
            ipv6_mode.is_global_ipv6 = orig
        self.assertTrue(d.enabled)
        self.assertEqual(d.address, HOST)

    def test_auto_fallback_without_host_ipv6(self):
        d = resolve_ipv6_mode("auto", DOMAINS, host_addresses=[], aaaa_lookup=lookup_ok)
        self.assertFalse(d.enabled)
        self.assertIn("auto-fallback", d.summary())

    def test_auto_fallback_without_aaaa(self):
        d = resolve_ipv6_mode("auto", DOMAINS, host_addresses=[HOST], aaaa_lookup=lambda n: [])
        self.assertFalse(d.enabled)

    def test_auto_fallback_on_mismatched_aaaa(self):
        d = resolve_ipv6_mode("auto", DOMAINS, host_addresses=[HOST],
                              aaaa_lookup=lambda n: ["2001:db8::99"])
        self.assertFalse(d.enabled)

    def test_enable_fails_closed(self):
        with self.assertRaises(Ipv6ModeError):
            resolve_ipv6_mode("enable", DOMAINS, host_addresses=[], aaaa_lookup=lookup_ok)

    def test_disable_forces_ipv4_only(self):
        d = resolve_ipv6_mode("disable", DOMAINS, host_addresses=[HOST], aaaa_lookup=lookup_ok)
        self.assertFalse(d.enabled)

    def test_invalid_mode(self):
        with self.assertRaises(Ipv6ModeError):
            resolve_ipv6_mode("maybe", DOMAINS)


if __name__ == "__main__":
    unittest.main()
