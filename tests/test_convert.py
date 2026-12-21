#!/usr/bin/env python3
"""Tests hors ligne (pas besoin d'OpenCTI).

    python3 tests/test_convert.py            # conversion seule (stdlib)
    venv/bin/python tests/test_convert.py    # + validation STIX avec la lib stix2 si installée
"""
import glob
import importlib.util
import json
import os
import sys
import tempfile
import types
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
spec = importlib.util.spec_from_file_location("custom_opencti", os.path.join(ROOT, "integration", "custom-opencti.py"))
co = importlib.util.module_from_spec(spec)
spec.loader.exec_module(co)

SAMPLES = os.path.join(ROOT, "samples")


def load(name):
    with open(os.path.join(SAMPLES, name), encoding="utf-8") as fh:
        return json.load(fh)


def cfg(**over):
    c = co.load_config(path="/nonexistent")
    c.update(over)
    return c


def by_type(bundle, t):
    return [o for o in bundle["objects"] if o["type"] == t]


class TestExtraction(unittest.TestCase):
    def test_sysmon_hashes(self):
        h = co.parse_sysmon_hashes("SHA1=6CBCE4A295C163791B60FC23D285E6D84F28EE4C,MD5=7353F60B1739074EB17C5F4DDDEFE239,"
                                   "SHA256=DE96A6E69944335375DC1AC238336066889D9FFC7D73628EF4FE1B1B160AB32C,IMPHASH=741776AACCFC5B71FF59832DCDCACE0F")
        self.assertEqual(set(h), {"MD5", "SHA-1", "SHA-256"})
        self.assertEqual(h["MD5"], "7353f60b1739074eb17c5f4dddefe239")

    def test_92213_dropped_exe(self):
        ex = co.extract(load("sysmon_92213_dropped_exe.json"), cfg())
        self.assertIn("T1105", ex.techniques)
        self.assertEqual(ex.techniques["T1105"]["name"], "Ingress Tool Transfer")
        self.assertIn("splunkd.exe", [f["name"] for f in ex.files])

    def test_powershell_url_and_ip(self):
        ex = co.extract(load("sysmon_powershell_encoded.json"), cfg())
        self.assertEqual(ex.ips.get("10.8.0.4"), "remote")
        self.assertIn("http://10.8.0.4:8888", ex.urls)
        self.assertIn("T1059.001", ex.techniques)
        self.assertIn("T1027", ex.techniques)

    def test_caldera_powershell_download_url(self):
        # alerte réelle du manager (champs Windows avec \\ et \" comme Wazuh les produit)
        b = co.build_bundle(load("caldera/win_powershell_download.json"), cfg())
        patterns = [i["pattern"] for i in by_type(b, "indicator")]
        self.assertIn("[url:value = 'http://10.8.0.4:8000/testfile.sh']", patterns)
        self.assertIn("[ipv4-addr:value = '10.8.0.4']", patterns)
        self.assertFalse(any("file:hashes" in p for p in patterns), patterns)  # powershell.exe de System32

    def test_caldera_linux_curl_url(self):
        ex = co.extract(load("caldera/lin_curl_download.json"), cfg())
        self.assertEqual(ex.urls.get("http://10.8.0.4:8000/testfile.sh"), "remote")
        self.assertEqual(ex.ips.get("10.8.0.4"), "remote")
        self.assertIn("T1105", ex.techniques)

    def test_caldera_lsass_incident(self):
        b = co.build_bundle(load("caldera/win_lsass_comsvcs.json"), cfg())
        self.assertTrue(by_type(b, "incident"))
        self.assertIn("T1003.001", [a.get("x_mitre_id") or a["external_references"][0]["external_id"] for a in by_type(b, "attack-pattern")])

    def test_legit_powershell_not_indicator(self):
        b = co.build_bundle(load("sysmon_powershell_encoded.json"), cfg())
        patterns = [i["pattern"] for i in by_type(b, "indicator")]
        self.assertFalse(any("file:hashes" in p for p in patterns), patterns)
        self.assertTrue(by_type(b, "file"))  # mais l'observable existe

    def test_sysmon_c2(self):
        ex = co.extract(load("sysmon_c2_connection.json"), cfg())
        self.assertEqual(ex.ips, {"10.8.0.4": "remote"})  # 10.8.0.5 = l'agent lui-même, ignoré

    def test_suricata(self):
        b = co.build_bundle(load("suricata_nmap_scan.json"), cfg())
        self.assertEqual([i["pattern"] for i in by_type(b, "indicator")], ["[ipv4-addr:value = '10.8.0.4']"])
        self.assertEqual(by_type(b, "attack-pattern")[0]["x_mitre_id"], "T1046")

    def test_cowrie_download(self):
        b = co.build_bundle(load("cowrie_file_download.json"), cfg())
        patterns = sorted(i["pattern"] for i in by_type(b, "indicator"))
        self.assertIn("[file:hashes.'SHA-256' = '9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08']", patterns)
        self.assertIn("[url:value = 'http://10.8.0.4:8000/xmrig.sh']", patterns)
        self.assertIn("[ipv4-addr:value = '10.8.0.4']", patterns)

    def test_cowrie_login(self):
        ex = co.extract(load("cowrie_login_success.json"), cfg())
        self.assertEqual(ex.users, {"root"})
        self.assertEqual(set(ex.techniques), {"T1110.001", "T1078"})

    def test_ignore_private(self):
        ex = co.extract(load("cowrie_login_success.json"), cfg(include_private_ips=False))
        self.assertEqual(ex.ips, {})

    def test_incident_threshold(self):
        a = load("suricata_nmap_scan.json")
        self.assertTrue(by_type(co.build_bundle(a, cfg(incident_min_level=10)), "incident"))
        self.assertFalse(by_type(co.build_bundle(a, cfg(incident_min_level=11)), "incident"))

    def test_stable_ids(self):
        a = load("cowrie_file_download.json")
        ids1 = sorted(o["id"] for o in co.build_bundle(a, cfg())["objects"])
        ids2 = sorted(o["id"] for o in co.build_bundle(a, cfg())["objects"])
        self.assertEqual(ids1, ids2)  # renvoyer 2x la même alerte = pas de doublon dans OpenCTI


class TestBundles(unittest.TestCase):
    def test_all_samples_valid(self):
        try:
            import stix2
        except ImportError:
            stix2 = None
        for path in sorted(glob.glob(os.path.join(SAMPLES, "*.json"))):
            b = co.build_bundle(json.load(open(path, encoding="utf-8")), cfg())
            ids = {o["id"] for o in b["objects"]}
            for o in b["objects"]:  # toutes les références pointent vers un objet du bundle
                for k in ("source_ref", "target_ref", "sighting_of_ref", "created_by_ref"):
                    if k in o:
                        self.assertIn(o[k], ids, (path, k))
            if stix2:
                stix2.parse(json.dumps(b), allow_custom=True)


class TestPushAndSpool(unittest.TestCase):
    """Simule pycti pour tester l'envoi et la file d'attente sans serveur."""

    def setUp(self):
        self.sent = []
        self.fail = False
        test = self

        class FakeStix2:
            def import_bundle_from_json(self, data, update=False):
                if test.fail:
                    raise ConnectionError("OpenCTI injoignable")
                test.sent.append(json.loads(data))

        class FakeClient:
            def __init__(self, url, token, log_level=None, ssl_verify=False):
                test.client_args = (url, token)
                self.stix2 = FakeStix2()

        self.old = sys.modules.get("pycti")
        fake = types.ModuleType("pycti")
        fake.OpenCTIApiClient = FakeClient
        sys.modules["pycti"] = fake
        self.tmp = tempfile.mkdtemp()

    def tearDown(self):
        if self.old is not None:
            sys.modules["pycti"] = self.old
        else:
            del sys.modules["pycti"]

    def test_push_then_spool_then_flush(self):
        c = cfg(url="http://10.8.0.2:8080", token="abc", spool_dir=self.tmp)
        a = load("cowrie_file_download.json")
        self.assertTrue(co.process_alert(a, c))
        self.assertEqual(self.client_args, ("http://10.8.0.2:8080", "abc"))
        self.assertEqual(len(self.sent), 1)
        self.fail = True
        self.assertFalse(co.process_alert(a, c))
        self.assertEqual(len(os.listdir(self.tmp)), 1)
        self.fail = False
        self.assertEqual(co.flush_spool(c), 0)
        self.assertEqual(os.listdir(self.tmp), [])
        self.assertEqual(len(self.sent), 2)

    def test_wazuh_mode_args(self):
        # integratord : custom-opencti <alert_file> <api_key> <hook_url>
        c_path = os.path.join(self.tmp, "x.ini")
        open(c_path, "w").write("[integration]\nspool_dir=%s\nlog_file=%s/log\n" % (self.tmp, self.tmp))
        os.environ["WAZUH_OPENCTI_CONFIG"] = c_path
        try:
            rc = co.main(["custom-opencti", os.path.join(SAMPLES, "suricata_nmap_scan.json"),
                          "TOKEN123", "http://10.8.0.2:8080"])
        finally:
            del os.environ["WAZUH_OPENCTI_CONFIG"]
        self.assertEqual(rc, 0)
        self.assertEqual(self.client_args, ("http://10.8.0.2:8080", "TOKEN123"))
        self.assertEqual(len(self.sent), 1)


class TestReport(unittest.TestCase):
    def report(self, b):
        r = by_type(b, "report")
        self.assertEqual(len(r), 1)
        return r[0]

    def test_report_content(self):
        b = co.build_bundle(load("cowrie_file_download.json"), cfg())
        r = self.report(b)
        self.assertEqual(r["labels"], ["wazuh-confirmed", "opencti_ioc"])
        self.assertEqual(r["report_types"], ["threat-report"])
        self.assertEqual(r["object_marking_refs"], [co.TLP["amber"][0]])
        self.assertEqual(r["published"], "2026-12-15T22:45:00.000Z")
        ids = {o["id"] for o in b["objects"]}
        self.assertTrue(set(r["object_refs"]) <= ids)
        types = {i.split("--")[0] for i in r["object_refs"]}
        self.assertTrue({"ipv4-addr", "url", "file", "indicator", "incident", "attack-pattern", "relationship"} <= types)

    def test_same_window_same_report(self):
        # cowrie_file_download 22:52:33, cowrie_login_success 22:50:02 => même quart d'heure (22:45)
        a1, a2 = load("cowrie_file_download.json"), load("cowrie_login_success.json")
        r1 = self.report(co.build_bundle(a1, cfg()))
        self.assertEqual(r1["published"], "2026-12-15T22:45:00.000Z")
        self.assertIn("22:45 UTC", r1["name"])
        self.assertEqual(r1["id"], self.report(co.build_bundle(a2, cfg()))["id"])
        a2["timestamp"] = "2026-12-15T23:00:00.000+0000"  # quart d'heure suivant
        self.assertNotEqual(r1["id"], self.report(co.build_bundle(a2, cfg()))["id"])

    def test_window_minutes_and_hour(self):
        a = load("cowrie_file_download.json")
        self.assertEqual(self.report(co.build_bundle(a, cfg(report_window="30")))["published"], "2026-12-15T22:30:00.000Z")
        self.assertEqual(self.report(co.build_bundle(a, cfg(report_window="hour")))["published"], "2026-12-15T22:00:00.000Z")
        self.assertEqual(self.report(co.build_bundle(a, cfg(report_window="n'importe")))["published"], "2026-12-15T22:45:00.000Z")

    def test_window_alert_and_day(self):
        a = load("cowrie_file_download.json")
        self.assertIn("[1734303153.305001]", self.report(co.build_bundle(a, cfg(report_window="alert")))["name"])
        self.assertEqual(self.report(co.build_bundle(a, cfg(report_window="day")))["published"], "2026-12-15T00:00:00.000Z")

    def test_no_report_option(self):
        self.assertFalse(by_type(co.build_bundle(load("cowrie_file_download.json"), cfg(create_report=False)), "report"))

    def test_low_level_alert_linked_to_agent(self):
        a = load("sysmon_powershell_encoded.json")
        a["rule"]["level"] = 5  # pas d'incident
        b = co.build_bundle(a, cfg())
        self.assertFalse(by_type(b, "incident"))
        agent = [o["id"] for o in by_type(b, "identity") if o["identity_class"] == "system"][0]
        rels = [r for r in by_type(b, "relationship") if r["relationship_type"] == "related-to" and r["target_ref"] == agent]
        self.assertEqual(len(rels), len([o for o in b["objects"] if o["type"] in ("ipv4-addr", "url", "file", "user-account")]))


if __name__ == "__main__":
    unittest.main(verbosity=1)
