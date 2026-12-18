#!/usr/bin/env python3
"""Tests hors ligne du flux retour OpenCTI -> listes CDB Wazuh.

    python3 tests/test_cdb.py
"""
import importlib.util
import os
import re
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
spec = importlib.util.spec_from_file_location("ioc_sync", os.path.join(ROOT, "integration", "opencti-ioc-sync.py"))
sync = importlib.util.module_from_spec(spec)
spec.loader.exec_module(sync)
SAMPLE = os.path.join(ROOT, "samples", "indicators", "opencti_indicators.json")


def cfg():
    return sync.load_config("/nonexistent")


class PatternTests(unittest.TestCase):
    def test_simple(self):
        self.assertEqual(sync.parse_pattern("[ipv4-addr:value = '1.2.3.4']"), [("ipv4-addr", "value", "1.2.3.4")])

    def test_hash_quoted_property(self):
        self.assertEqual(sync.parse_pattern("[file:hashes.'SHA-256' = 'abc']"), [("file", "hashes.sha-256", "abc")])

    def test_or_kept_and_skipped(self):
        self.assertEqual(len(sync.parse_pattern("[file:hashes.MD5 = 'a' OR file:hashes.'SHA-1' = 'b']")), 2)
        self.assertEqual(sync.parse_pattern("[network-traffic:dst_ref.value = '1.2.3.4' AND network-traffic:dst_port = 80]"), [])

    def test_quote_inside_value_not_confused_with_keyword(self):
        self.assertEqual(sync.parse_pattern("[url:value = 'http://x/AND/y']"), [("url", "value", "http://x/AND/y")])


class Ipv4Tests(unittest.TestCase):
    def test_prefixes(self):
        self.assertEqual(sync._ipv4_keys("10.8.0.4"), ["10.8.0.4"])
        self.assertEqual(sync._ipv4_keys("203.0.113.0/24"), ["203.0.113."])
        self.assertEqual(sync._ipv4_keys("10.8.0.0/16"), ["10.8."])
        self.assertEqual(len(sync._ipv4_keys("10.8.0.0/22")), 4)
        self.assertEqual(len(sync._ipv4_keys("10.8.0.0/30")), 4)
        self.assertEqual(sync._ipv4_keys("0.0.0.0/0"), [])


class BuildTests(unittest.TestCase):
    def setUp(self):
        self.c = cfg()
        self.ioc = sync.build_iocs(sync.read_indicators_file(SAMPLE), self.c)

    def test_counts_and_filters(self):
        it = self.ioc.items
        self.assertIn("10.8.0.4", it["ipv4"])
        self.assertNotIn("10.8.0.3", it["ipv4"])          # ignore_ips (manager)
        self.assertNotIn("198.51.100.7", it["ipv4"])      # révoqué
        self.assertNotIn("198.51.100.8", it["ipv4"])      # expiré
        self.assertIn("evil-c2.example", it["domain"])    # minuscules, sans point final
        self.assertIn("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", it["hash"])

    def test_min_score(self):
        self.c["cdb"]["min_score"] = 80
        ioc = sync.build_iocs(sync.read_indicators_file(SAMPLE), self.c)
        self.assertNotIn("evil-c2.example", ioc.items["domain"])
        self.assertIn("10.8.0.4", ioc.items["ipv4"])

    def test_cdb_format(self):
        files = sync.render_all(self.ioc, self.c)
        url = [t for p, t in files.items() if p.endswith("-url")][0]
        self.assertIn('"http://10.8.0.4:8000/xmrig.sh":score=75', url)
        for path, text in files.items():
            if path.endswith(".xml"):
                continue
            for line in text.splitlines():
                if line.startswith("#"):
                    self.assertNotIn(":", line)  # Wazuh lirait l'en-tête comme une clé
                else:
                    self.assertRegex(line, r'^("[^"]+"|[^":]+):score=\d+$')

    def test_sysmon_rules_chunks_under_wazuh_limit(self):
        self.ioc.recent_hashes = ["%064x" % i for i in range(600)]
        xml = sync.render_sysmon_rules(self.ioc.recent_hashes)
        ids = re.findall(r'rule id="(\d+)"', xml)
        self.assertEqual(len(ids), 6)  # 3 blocs x 2 champs
        self.assertTrue(all(100950 <= int(i) <= 100989 for i in ids))
        for content in re.findall(r"<field[^>]*>(.*?)</field>", xml):
            self.assertLess(len(content), 20480)

    def test_write_is_idempotent(self):
        with tempfile.TemporaryDirectory() as d:
            self.c["cdb"]["lists_dir"] = d
            self.c["cdb"]["sysmon_rules_file"] = os.path.join(d, "r.xml")
            files = sync.render_all(self.ioc, self.c)
            changed, _ = sync.write_files(files, self.c)
            self.assertEqual(len(changed), 6)
            changed, _ = sync.write_files(sync.render_all(self.ioc, self.c), self.c)
            self.assertEqual(changed, [])


if __name__ == "__main__":
    unittest.main(verbosity=1)
