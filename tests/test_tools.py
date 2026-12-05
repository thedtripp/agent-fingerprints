import json
import unittest

from helpers import ROOT, load_records, record  # noqa: F401
import build_agentdex as dex
import build_preview
import import_census as census
import snapshot_feeds as snap


class Snapshots(unittest.TestCase):
    def test_prefixes_of_reads_v4_and_v6(self):
        body = json.dumps({"prefixes": [{"ipv4Prefix": "1.2.3.0/24"}, {"ipv6Prefix": "2001:db8::/32"}]})
        self.assertEqual(snap.prefixes_of(body), {"1.2.3.0/24", "2001:db8::/32"})

    def test_prefixes_of_reads_ip_prefix_key(self):
        body = json.dumps({"prefixes": [{"ip_prefix": "3.82.67.224/32"}]})
        self.assertEqual(snap.prefixes_of(body), {"3.82.67.224/32"})

    def test_prefixes_of_extracts_json_embedded_in_html(self):
        inner = json.dumps({"prefixes": [{"ipv4Prefix": "3.81.245.78/32"}]})
        body = f"<html><body><pre><code>{inner}</code></pre></body></html>"
        self.assertEqual(snap.prefixes_of(body), {"3.81.245.78/32"})
        self.assertEqual(snap.stored_body(body).decode(), inner)

    RIPESTAT = {
        "data_call_name": "announced-prefixes", "status": "ok", "query_id": "changes-every-call",
        "time": "2026-12-05T01:26:42.503590",
        "data": {"resource": "32934", "latest_time": "2026-12-04T16:00:00",
                 "query_starttime": "2026-11-20T16:00:00", "query_endtime": "2026-12-04T16:00:00",
                 "prefixes": [{"prefix": "2a03:2880:f262::/48", "timelines": []},
                              {"prefix": "157.240.0.0/17", "timelines": []},
                              {"prefix": "31.13.24.0/21", "timelines": []},
                              {"prefix": "31.13.24.0/21", "timelines": []}]},
    }

    def test_prefixes_of_reads_ripestat_announced_prefixes(self):
        body = json.dumps(self.RIPESTAT).encode()
        self.assertEqual(snap.prefixes_of(body), {"2a03:2880:f262::/48", "157.240.0.0/17", "31.13.24.0/21"})

    def test_ripestat_snapshot_is_stable_and_in_vendor_feed_shape(self):
        stored = snap.stored_body(json.dumps(self.RIPESTAT).encode())
        doc = json.loads(stored)
        # Sorted v4 then v6, deduplicated, under the keys every consumer reads.
        self.assertEqual(doc["prefixes"], [{"ipv4Prefix": "31.13.24.0/21"}, {"ipv4Prefix": "157.240.0.0/17"},
                                           {"ipv6Prefix": "2a03:2880:f262::/48"}])
        self.assertEqual((doc["creationTime"], doc["resource"]), ("2026-12-04T16:00:00", "32934"))
        self.assertNotIn("changes-every-call", stored.decode())
        # A stored snapshot re-reads to the same prefix set, so refreshes only report real drift.
        self.assertEqual(snap.prefixes_of(stored), snap.prefixes_of(json.dumps(self.RIPESTAT)))
        # Per-query metadata does not change the stored bytes.
        again = dict(self.RIPESTAT, query_id="another", time="2026-12-06T00:00:00")
        self.assertEqual(snap.stored_body(json.dumps(again).encode()), stored)

    def test_bad_ripestat_responses_are_errors(self):
        for change in ({"status": "error"}, {"data": {"prefixes": []}},
                       {"data": {"prefixes": [{"prefix": "31.13.24.1/21"}]}},
                       {"data": {"prefixes": [{"prefix": "not-a-cidr"}]}}):
            with self.assertRaises(ValueError):
                snap.prefixes_of(json.dumps(dict(self.RIPESTAT, **change)))

    SAIL = """schema        = "draft-kelley-webbotauth-sail-00"
modified      = 2026-11-14T02:20:00Z
expires_after = 3600  # seconds

[[prefix_sets]]
name          = "browsers"
exclusive     = true
ipv4_prefixes = ["34.31.25.14", "34.31.25.14", "10.1.0.0/16"]
ipv6_prefixes = ["2001:db8::1"]

[[prefix_sets]]
name          = "fetchers"
ipv4_prefixes = ["192.0.2.0/24"]
ipv6_prefixes = []

[[services]]
name        = "Claude-Agent"
exhaustive  = true
prefix_sets = ["browsers"]
"""

    def test_sail_single_service_needs_no_name(self):
        expected = {"10.1.0.0/16", "34.31.25.14/32", "2001:db8::1/128"}
        self.assertEqual(snap.prefixes_of(self.SAIL.encode()), expected)
        self.assertEqual(snap.prefixes_of(self.SAIL.encode(), "Claude-Agent"), expected)

    def test_sail_snapshot_is_stable_and_in_vendor_feed_shape(self):
        stored = snap.stored_body(self.SAIL.encode(), "Claude-Agent")
        doc = json.loads(stored)
        # Bare addresses become host CIDRs; sorted v4 then v6, deduplicated.
        self.assertEqual(doc["prefixes"], [{"ipv4Prefix": "10.1.0.0/16"}, {"ipv4Prefix": "34.31.25.14/32"},
                                           {"ipv6Prefix": "2001:db8::1/128"}])
        self.assertEqual((doc["service"], doc["creationTime"], doc["exhaustive"]),
                         ("Claude-Agent", "2026-11-14T02:20:00+00:00", True))
        # The stored snapshot re-reads (as JSON) to the same prefix set.
        self.assertEqual(snap.prefixes_of(stored), snap.prefixes_of(self.SAIL))
        # Comments and the order of addresses do not change the stored bytes.
        reordered = self.SAIL.replace('["34.31.25.14", "34.31.25.14", "10.1.0.0/16"]',
                                      '["10.1.0.0/16", "34.31.25.14"]  # reordered')
        self.assertEqual(snap.stored_body(reordered, "Claude-Agent"), stored)

    def test_sail_reads_only_the_named_service(self):
        two = self.SAIL + '\n[[services]]\nname = "Other"\nprefix_sets = ["fetchers"]\n'
        self.assertEqual(snap.prefixes_of(two, "Other"), {"192.0.2.0/24"})
        self.assertNotIn("192.0.2.0/24", snap.prefixes_of(two, "Claude-Agent"))
        with self.assertRaises(ValueError):
            snap.prefixes_of(two)  # two services and no name: ambiguous

    def test_bad_sail_files_are_errors(self):
        for body, service in ((self.SAIL, "Nope"),
                              (self.SAIL.replace('prefix_sets = ["browsers"]', 'prefix_sets = ["gone"]'), None),
                              (self.SAIL.replace('"34.31.25.14", "34.31.25.14"', '"34.31.25.1/24"'), None),
                              (self.SAIL.replace('"34.31.25.14", "34.31.25.14"', '"not-an-ip"'), None)):
            with self.assertRaises(ValueError):
                snap.prefixes_of(body, service)

    def test_toml_that_is_not_sail_is_not_a_feed(self):
        with self.assertRaises(ValueError):
            snap.prefixes_of('schema = "something-else"\nprefixes = []\n')

    def test_empty_or_wrong_shape_feeds_are_errors(self):
        for body in ('{"prefixes": []}', "{}", "[]"):
            with self.assertRaises(ValueError):
                snap.prefixes_of(body)
        with self.assertRaises(ValueError):
            snap.prefixes_of("not json")


class Census(unittest.TestCase):
    def test_function_normalization(self):
        self.assertEqual(census.normalize_function("AI Assistants"), ("AI Assistants", None))
        self.assertEqual(census.normalize_function("AI data scraper"), ("AI Data Scrapers", None))
        self.assertEqual(census.normalize_function("Collects data for AI search")[0], "AI Search Crawlers")
        self.assertEqual(census.normalize_function("Hunyuan is a training crawler")[0], "AI Data Scrapers")
        self.assertEqual(census.normalize_function("Live chat support and lead generation")[0], "AI Assistants")
        self.assertEqual(census.normalize_function("zzz")[0], "Other")

    def test_build_skips_policy_tokens_and_keeps_retired(self):
        up = {"__usage_ai-training": {"function": "x"},
              "GPTBot": {"operator": "[OpenAI](https://openai.com)", "function": "AI Data Scrapers"},
              "Mystery": {"operator": "Unclear at this time.", "function": "AI Agents"}}
        prev = [{"token": "OldBot", "operator": None, "function": "AI Agents"}]
        by = {e["token"]: e for e in census.build(up, prev, "2026-11-28")}
        self.assertNotIn("__usage_ai-training", by)
        self.assertEqual(by["GPTBot"]["operator"], "OpenAI")
        self.assertIsNone(by["Mystery"]["operator"])
        self.assertTrue(by["OldBot"]["retired_upstream"])

    def test_shipped_census_has_attribution_and_no_policy_tokens(self):
        doc = json.loads((ROOT / "data" / "census.json").read_text())
        self.assertIn("MIT License", doc["notice"])
        self.assertTrue(all(not e["token"].startswith("__") for e in doc["entries"]))


class Agentdex(unittest.TestCase):
    def test_complete_record_is_caught(self):
        self.assertTrue(dex.is_complete(record("openai-gptbot")))

    def test_record_without_a_verification_path_is_not_caught(self):
        rec = record("mistral-mistralai-training")
        self.assertFalse(dex.is_complete(rec))
        self.assertIn("verify", " ".join(dex.missing_for_completeness(rec)))

    def test_control_token_needs_only_source_and_tier(self):
        self.assertTrue(dex.is_complete(record("apple-applebot-extended")))

    def test_unverified_tier_blocks_caught(self):
        rec = record("openai-gptbot")
        rec["verification"]["tier"] = "unverified"
        self.assertFalse(dex.is_complete(rec))

    def test_states(self):
        entries = [{"token": "GPTBot", "function": "A"}, {"token": "MistralAI-Training", "function": "A"},
                   {"token": "Bytespider", "function": "B"}, {"token": "NeverHeardOf", "function": "B"}]
        sightings = {"entries": {"Bytespider": {"count": 3, "first_seen": "2026-11-01", "last_seen": "2026-11-20"}}}
        rows = {r["entry"]["token"]: r["state"] for r in dex.classify(entries, load_records(), sightings)}
        self.assertEqual(rows, {"GPTBot": "caught", "MistralAI-Training": "seen",
                                "Bytespider": "seen", "NeverHeardOf": "known"})

    def test_summary_counts(self):
        rows = [{"entry": {"function": "A"}, "state": "caught"}, {"entry": {"function": "A"}, "state": "known"},
                {"entry": {"function": "B"}, "state": "seen"}]
        total, counts, by_fn = dex.summarize(rows)
        self.assertEqual((total, counts["caught"], by_fn["A"]), (3, 1, {"total": 2, "caught": 1}))


class Pages(unittest.TestCase):
    def test_every_record_renders_in_the_preview(self):
        for rec in load_records():
            html = build_preview.render_detail(rec)
            self.assertIn(rec["id"], html)

    def test_preview_escapes_record_text(self):
        rec = record("openai-gptbot")
        rec["purpose"] = "<script>alert(1)</script>"
        self.assertNotIn("<script>alert(1)</script>", build_preview.render_detail(rec))

    def test_agentdex_page_escapes_and_renders(self):
        rows = dex.classify([{"token": "<b>x</b>", "function": "<i>", "operator": "o"}], [], {})
        page = dex.render(rows, 0, 0)
        self.assertNotIn("<b>x</b>", page)
        self.assertIn("of 1 caught", page)


if __name__ == "__main__":
    unittest.main()
