import io
import json
import unittest
from contextlib import redirect_stdout
from unittest import mock

from helpers import ROOT, TempRepo, load_records, record  # noqa: F401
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

    def test_empty_or_wrong_shape_feeds_are_errors(self):
        for body in ('{"prefixes": []}', "{}", "[]"):
            with self.assertRaises(ValueError):
                snap.prefixes_of(body)
        with self.assertRaises(ValueError):
            snap.prefixes_of("not json")


class PrefixDrop(unittest.TestCase):
    def test_prefix_drop_threshold(self):
        before = {f"10.0.{i}.0/24" for i in range(8)}
        self.assertIsNone(snap.prefix_drop(None, before, 0.25))  # new feed
        self.assertIsNone(snap.prefix_drop(before, before | {"10.1.0.0/24"}, 0.25))
        self.assertIsNone(snap.prefix_drop(before, set(sorted(before)[2:]), 0.25))  # lost 2 of 8
        self.assertIn("lost 3 of 8 prefixes (38%)", snap.prefix_drop(before, set(sorted(before)[3:]), 0.25))
        self.assertIn("lost 8 of 8", snap.prefix_drop(before, set(), 1.0))  # empty always fails
        self.assertIsNone(snap.prefix_drop(before, {"10.9.9.0/24"}, 1.0))  # override

    def run_refresh(self, gptbot_feed, *argv):
        """Run snapshot_feeds.main() on a copy of the dataset with every feed served
        from its current snapshot, except openai-gptbot's, which serves gptbot_feed."""
        repo = TempRepo().__enter__()
        self.addCleanup(repo.__exit__)
        records = repo.records()
        urls = {}
        for rec in records:
            ip = (rec.get("identity") or {}).get("ip_ranges") or {}
            if ip.get("feed_url"):
                urls.setdefault(ip["feed_url"], (repo.root / ip["snapshot_file"]).read_bytes())
        gpt = next(r for r in records if r["id"] == "openai-gptbot")["identity"]["ip_ranges"]
        urls[gpt["feed_url"]] = json.dumps(gptbot_feed).encode()
        out = io.StringIO()
        with mock.patch.multiple(snap, ROOT=repo.root, DATA_PATH=repo.root / "data" / "agents.json",
                                 SNAP_DIR=repo.root / "data" / "ip-snapshots", fetch=urls.__getitem__), \
                mock.patch("sys.argv", ["snapshot_feeds.py", "--date", "2099-01-01", *argv]), \
                redirect_stdout(out):
            code = snap.main()
        after = {r["id"]: r for r in repo.records()}
        return code, out.getvalue(), gpt, after

    def test_large_drop_fails_and_keeps_the_snapshot(self):
        code, out, gpt, after = self.run_refresh({"prefixes": [{"ipv4Prefix": "192.0.2.0/24"}]})
        self.assertEqual(code, 1)
        self.assertIn("openai-gptbot: PREFIX DROP (lost", out)
        ip = after["openai-gptbot"]["identity"]["ip_ranges"]
        self.assertEqual((ip["snapshot_file"], ip["checked_on"]), (gpt["snapshot_file"], gpt["checked_on"]))
        # Other feeds were still re-confirmed.
        self.assertEqual(after["google-googlebot"]["identity"]["ip_ranges"]["checked_on"], "2099-01-01")

    def test_max_drop_override_writes_the_new_snapshot(self):
        code, out, _, after = self.run_refresh({"prefixes": [{"ipv4Prefix": "192.0.2.0/24"}]}, "--max-drop", "1")
        self.assertEqual(code, 0, out)
        ip = after["openai-gptbot"]["identity"]["ip_ranges"]
        self.assertEqual(ip["snapshot_file"], "data/ip-snapshots/openai-gptbot-2099-01-01.json")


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
