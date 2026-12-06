import copy
import unittest

from helpers import TempRepo, load_records
import capture_harness as harness
import promote_captures as promo
from harness_matrix import BY_ID, MATRIX


def fresh_records():
    """The shipped dataset minus the harness-owned records, so promotion starts from nothing."""
    return [r for r in load_records() if not r["id"].startswith(("stack-", "sdk-"))]


def summary(**kw):
    base = {"ja4": "t13d1812h1_85036bcba153_d41ae481755e", "ja3_hash": "x", "http2_fingerprint": None,
            "http_version": "1.1", "alpn": "http/1.1", "user_agent": "OpenAI/Python 3.60.0",
            "accept": "application/json", "header_order": ["host", "user-agent", "x-stainless-lang"],
            "pseudo_header_order": None, "seen_on": "2026-11-29"}
    base.update(kw)
    return base


def entry(cid, version="3.60.0", **kw):
    s = summary(**kw)
    return {"id": cid, "name": BY_ID[cid]["name"], "status": "captured", "version": version,
            "runtime": "Python 3.11.0", "requests": 3, "stable": True, "summary": s, "variants": []}


def manifest(*entries):
    return {"run_date": "2026-11-29", "target": "https://example.test/api/v1/fingerprint",
            "requests_per_client": 3, "clients": list(entries)}


class Matrix(unittest.TestCase):
    def test_ids_unique_and_well_formed(self):
        ids = [c["id"] for c in MATRIX]
        self.assertEqual(len(ids), len(set(ids)))
        for c in MATRIX:
            self.assertIn(c["category"], ("automation-stack", "framework-identity"))
            self.assertRegex(c["id"], r"^(stack|sdk)-[a-z0-9-]+$")


class Summarize(unittest.TestCase):
    DOC = {
        "request": {"httpVersion": "2.0", "receivedAt": "2026-11-29T01:00:00.000Z"},
        "derived": [{"id": "derived.ja4", "value": "t13d4907h2_a_b"}, {"id": "derived.ja3_hash", "value": "abc"}],
        "server": {
            "network": [{"id": "network.client_ip", "status": "observed", "raw": "203.0.113.5"}],
            "tls": [{"id": "tls.alpn_negotiated", "status": "observed", "raw": "h2"}],
            "http": [{"id": "http.headers.user_agent", "status": "observed", "raw": "curl/8.7.1"},
                     {"id": "http.headers.accept", "status": "observed", "raw": "*/*"}],
            "http2": [{"id": "http2.fingerprint_partial", "status": "observed", "raw": "1:4096|?|m,s,a,p"},
                      {"id": "http2.header_order", "status": "observed", "raw": ["user-agent", "accept"]},
                      {"id": "http2.pseudo_header_order", "status": "observed", "raw": [":method"], "normalized": "m,s,a,p"}],
        },
    }

    def test_extracts_the_dataset_fields(self):
        s = harness.summarize(self.DOC)
        self.assertEqual((s["ja4"], s["alpn"], s["user_agent"], s["seen_on"]), ("t13d4907h2_a_b", "h2", "curl/8.7.1", "2026-11-29"))
        self.assertEqual(s["http2_fingerprint"], "1:4096|?|m,s,a,p")
        self.assertEqual(s["pseudo_header_order"], "m,s,a,p")

    def test_never_carries_network_identifiers(self):
        self.assertNotIn("203.0.113.5", str(harness.summarize(self.DOC)))

    def test_unobserved_signals_are_ignored(self):
        doc = copy.deepcopy(self.DOC)
        doc["server"]["http"][0]["status"] = "unavailable"
        self.assertIsNone(harness.summarize(doc)["user_agent"])


class Promote(unittest.TestCase):
    def test_creates_an_observed_record_that_validates(self):
        with TempRepo() as repo:
            records = [r for r in repo.records() if not r["id"].startswith(("stack-", "sdk-"))]
            created, updated, refused = promo.promote(records, manifest(entry("sdk-openai-python")))
            self.assertEqual((created, updated, refused), (["sdk-openai-python"], [], []))
            rec = next(r for r in records if r["id"] == "sdk-openai-python")
            self.assertEqual(rec["verification"]["tier"], "observed")
            self.assertEqual(rec["identity"]["tls"]["observations"][0]["client_version"], "3.60.0")
            self.assertEqual(rec["identity"]["headers"]["distinctive_headers"], ["x-stainless-lang"])
            ok, out = __import__("import_plzbot").validates(repo.root, records)
            self.assertTrue(ok, out)

    def test_refuses_a_ua_that_contradicts_the_matrix(self):
        records = fresh_records()
        _, _, refused = promo.promote(records, manifest(entry("sdk-openai-python", user_agent="python-requests/2.0.0")))
        self.assertEqual(refused[0][0], "sdk-openai-python")
        self.assertIn("does not match", refused[0][1])

    def test_refuses_a_capture_without_a_version(self):
        records = fresh_records()
        e = entry("sdk-openai-python")
        e["version"] = None
        _, _, refused = promo.promote(records, manifest(e))
        self.assertIn("no client version", refused[0][1])

    def test_client_that_sends_no_ua_must_send_none(self):
        records = fresh_records()
        ok = entry("stack-node-https", version="v25.2.1", user_agent=None)
        created, _, refused = promo.promote(records, manifest(ok))
        self.assertEqual((created, refused), (["stack-node-https"], []))
        records2 = fresh_records()
        _, _, refused2 = promo.promote(records2, manifest(entry("stack-node-https", version="v25", user_agent="node")))
        self.assertIn("expected no User-Agent", refused2[0][1])

    FIREFOX_UA = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:153.0) Gecko/20100101 Firefox/153.0"

    def test_stock_ua_browser_claims_no_pattern_and_keeps_the_ua_as_a_note(self):
        with TempRepo() as repo:
            records = [r for r in repo.records() if not r["id"].startswith(("stack-", "sdk-"))]
            e = entry("stack-playwright-firefox", version="153.0", user_agent=self.FIREFOX_UA)
            created, _, refused = promo.promote(records, manifest(e))
            self.assertEqual((created, refused), (["stack-playwright-firefox"], []))
            rec = next(r for r in records if r["id"] == "stack-playwright-firefox")
            self.assertEqual(rec["identity"]["user_agents"], [])
            self.assertEqual(rec["identity"]["tls"]["observations"][0]["user_agent"], self.FIREFOX_UA)
            self.assertIn("claims no User-Agent pattern", rec["verification"]["spoofing_notes"])
            ok, out = __import__("import_plzbot").validates(repo.root, records)
            self.assertTrue(ok, out)

    def test_stock_ua_browser_must_send_a_ua(self):
        records = fresh_records()
        _, _, refused = promo.promote(records, manifest(entry("stack-playwright-webkit", version="26.5", user_agent=None)))
        self.assertIn("expected a stock browser User-Agent", refused[0][1])

    def test_only_stock_ua_clients_record_the_ua_in_observations(self):
        records = fresh_records()
        promo.promote(records, manifest(entry("sdk-openai-python")))
        rec = next(r for r in records if r["id"] == "sdk-openai-python")
        self.assertNotIn("user_agent", rec["identity"]["tls"]["observations"][0])

    def test_wire_identical_clients_are_flagged_as_twins(self):
        records = fresh_records()
        promo.promote(records, manifest(entry("sdk-openai-python"), entry("sdk-langchain-python", version="1.8.5")))
        lc = next(r for r in records if r["id"] == "sdk-langchain-python")
        self.assertIn("sdk-openai-python", lc["verification"]["spoofing_notes"])
        self.assertIn("Wire-identical", lc["verification"]["spoofing_notes"])

    def test_alternate_ja4_is_kept_and_majority_wins(self):
        e = entry("stack-node-fetch", version="7.16.0", user_agent="node")
        a = summary(user_agent="node", ja4="t13d5212h1_x_y")
        b = summary(user_agent="node", ja4="t13d5213h1_x_z")
        e["variants"], e["stable"] = [a, b, a], False
        records = fresh_records()
        promo.promote(records, manifest(e))
        obs = next(r for r in records if r["id"] == "stack-node-fetch")["identity"]["tls"]["observations"][0]
        self.assertEqual(obs["ja4"], "t13d5212h1_x_y")
        self.assertEqual(obs["alternate_ja4"], ["t13d5213h1_x_z"])

    def test_rerun_with_new_version_adds_an_observation_and_keeps_history(self):
        records = fresh_records()
        promo.promote(records, manifest(entry("sdk-openai-python", version="3.60.0")))
        promo.promote(records, manifest(entry("sdk-openai-python", version="3.61.0", user_agent="OpenAI/Python 3.61.0")))
        rec = next(r for r in records if r["id"] == "sdk-openai-python")
        self.assertEqual([o["client_version"] for o in rec["identity"]["tls"]["observations"]], ["3.60.0", "3.61.0"])
        self.assertEqual(len(rec["identity"]["user_agents"]), 2)

    def test_skipped_and_failed_clients_create_nothing(self):
        records = fresh_records()
        n = len(records)
        promo.promote(records, manifest({"id": "stack-curl", "status": "skipped", "reason": "x"},
                                        {"id": "sdk-openai-node", "status": "failed", "reason": "y"}))
        self.assertEqual(len(records), n)


if __name__ == "__main__":
    unittest.main()
