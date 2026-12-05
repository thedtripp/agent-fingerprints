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

    def test_empty_or_wrong_shape_feeds_are_errors(self):
        for body in ('{"prefixes": []}', "{}", "[]"):
            with self.assertRaises(ValueError):
                snap.prefixes_of(body)
        with self.assertRaises(ValueError):
            snap.prefixes_of("not json")


class FeedHistory(unittest.TestCase):
    """snapshot_feeds.py keeps every snapshot and records when each was confirmed."""

    def run_refresh(self, root, bodies, date):
        from unittest import mock
        with mock.patch.multiple(snap, ROOT=root, DATA_PATH=root / "data" / "agents.json",
                                 SNAP_DIR=root / "data" / "ip-snapshots",
                                 HISTORY_PATH=root / "data" / "ip-history.json",
                                 fetch=lambda url: bodies(url)), \
                mock.patch("sys.argv", ["snapshot_feeds.py", "--date", date]), \
                mock.patch("builtins.print"):
            self.assertEqual(snap.main(), 0)
        return json.loads((root / "data" / "ip-history.json").read_text())

    def test_refresh_confirms_unchanged_and_appends_changed(self):
        from helpers import TempRepo
        with TempRepo() as repo:
            snapdir = repo.root / "data" / "ip-snapshots"
            current = {r["id"]: r["identity"]["ip_ranges"]["snapshot_file"] for r in repo.records()
                       if ((r.get("identity") or {}).get("ip_ranges") or {}).get("snapshot_file")}
            changed = "openai-gptbot"
            gptbot_url = next(r for r in repo.records() if r["id"] == changed)["identity"]["ip_ranges"]["feed_url"]
            new_body = json.dumps({"prefixes": [{"ipv4Prefix": "192.0.2.0/24"}]}).encode()
            by_url = {}
            for r in repo.records():
                ip = (r.get("identity") or {}).get("ip_ranges") or {}
                if ip.get("feed_url"):
                    by_url.setdefault(ip["feed_url"], (repo.root / ip["snapshot_file"]).read_bytes())

            def bodies(url):
                return new_body if url == gptbot_url else by_url[url]

            hist = self.run_refresh(repo.root, bodies, "2026-12-11")
            g = hist["feeds"][changed]
            self.assertEqual([e["file"] for e in g], [current[changed], "data/ip-snapshots/openai-gptbot-2026-12-11.json"])
            self.assertEqual(g[-1]["confirmed"], ["2026-12-11"])
            self.assertEqual(g[0]["confirmed"][-1], "2026-12-04")
            self.assertTrue((repo.root / current[changed]).exists(), "the old snapshot must be kept")
            c = hist["feeds"]["anthropic-claudebot"]
            self.assertEqual(len(c), 1)
            self.assertEqual(c[0]["confirmed"][-1], "2026-12-11")

            # A second run the same day changes nothing; the tree still validates.
            again = self.run_refresh(repo.root, bodies, "2026-12-11")
            self.assertEqual(again, hist)
            import validate
            failures, _, _ = validate.check(repo.root)
            self.assertEqual(failures, [])

    def test_note_history_rules(self):
        h = {"feeds": {}}
        self.assertTrue(snap.note_history(h, "x", "data/ip-snapshots/x-2026-11-28.json", "2026-12-04", False))
        self.assertEqual(h["feeds"]["x"], [{"file": "data/ip-snapshots/x-2026-11-28.json",
                                             "first_seen": "2026-11-28", "confirmed": ["2026-11-28", "2026-12-04"]}])
        self.assertFalse(snap.note_history(h, "x", "data/ip-snapshots/x-2026-11-28.json", "2026-12-04", False))
        self.assertTrue(snap.note_history(h, "x", "data/ip-snapshots/x-2026-12-11.json", "2026-12-11", True))
        # Rewritten the same day with other prefixes: only that observation counts.
        h["feeds"]["x"][-1]["confirmed"].append("2026-12-12")
        self.assertTrue(snap.note_history(h, "x", "data/ip-snapshots/x-2026-12-11.json", "2026-12-11", True))
        self.assertEqual(h["feeds"]["x"][-1]["confirmed"], ["2026-12-11"])
        self.assertEqual(len(h["feeds"]["x"]), 2)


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
