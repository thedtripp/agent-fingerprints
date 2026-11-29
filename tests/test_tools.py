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
