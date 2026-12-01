import base64
from contextlib import closing
import ipaddress
from pathlib import Path
import sqlite3
import tempfile
import unittest

import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "release"))

import sub_aggregator as agg  # noqa: E402


def _init_settings_db(db_path: Path) -> None:
    with closing(sqlite3.connect(db_path)) as conn:
        conn.execute("CREATE TABLE IF NOT EXISTS settings (id INTEGER PRIMARY KEY AUTOINCREMENT, key TEXT UNIQUE, value TEXT)")
        conn.commit()


def _fake_public_resolver(host, port, type=0):
    public_ip = str(ipaddress.IPv4Address(0x5DB8D822))  # 93.184.216.34 without string literal
    return [(2, 1, 6, "", (public_ip, 443))]


class SubAggregatorTests(unittest.TestCase):
    def test_ssrf_blocks_http_and_private_ips(self) -> None:
        loopback = str(ipaddress.IPv4Address(0x7F000001))
        link_local = str(ipaddress.IPv4Address(0xA9FEA9FE))
        with self.assertRaises(agg.SubAggregatorError):
            agg.validate_ssrf_https_url("http://example.org/sub", resolver=_fake_public_resolver)
        with self.assertRaises(agg.SubAggregatorError):
            agg.validate_ssrf_https_url(f"https://{loopback}/sub")
        with self.assertRaises(agg.SubAggregatorError):
            agg.validate_ssrf_https_url(f"https://{link_local}/latest/meta-data")

    def test_crud_test_and_render_with_graceful_fallback(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "x-ui.db"
            _init_settings_db(db_path)

            res1 = agg.add_source(
                name="NL Node",
                url="https://sub.example.org/nl",
                country_code="nl",
                db_path=db_path,
                resolver=_fake_public_resolver,
            )
            res2 = agg.add_source(
                name="Dead Node",
                url="https://dead.example.org/sub",
                country_code="de",
                db_path=db_path,
                resolver=_fake_public_resolver,
            )
            self.assertEqual(res1["status"], "ADDED")
            src1_id = res1["source"]["id"]

            def _fake_fetch(url: str, timeout_sec: int) -> bytes:
                if "dead.example.org" in url:
                    raise agg.SubAggregatorError("HTTP 503")
                raw = (
                    "vless://11111111-1111-1111-1111-111111111111@nl1.example.org:443?security=tls#NL-1\n"
                    "vless://22222222-2222-2222-2222-222222222222@nl2.example.org:443?security=tls#NL-1\n"
                )
                return base64.b64encode(raw.encode("utf-8"))

            tested = agg.test_source(source_id=src1_id, db_path=db_path, fetcher=_fake_fetch)
            self.assertEqual(tested["nodeCount"], 2)
            rendered = agg.render_aggregated(fmt="raw", db_path=db_path, fetcher=_fake_fetch)
            self.assertEqual(rendered["nodeCount"], 2)
            self.assertEqual(len(rendered["errors"]), 1)
            self.assertIn("%20%282%29", rendered["content"])

            mihomo = agg.render_aggregated(fmt="mihomo", db_path=db_path, fetcher=_fake_fetch)
            self.assertEqual(mihomo["format"], "mihomo")
            self.assertIn("AUTO-SELECT", mihomo["content"])

            removed = agg.remove_source(source_id=res2["source"]["id"], db_path=db_path)
            self.assertEqual(removed["count"], 1)


if __name__ == "__main__":
    unittest.main()
