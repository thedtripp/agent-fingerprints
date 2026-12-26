import re
import unittest

from helpers import TempRepo, dump, load_records, record, ROOT  # noqa: F401  (helpers sets sys.path)
import validate


class ShippedDataset(unittest.TestCase):
    def test_dataset_passes(self):
        failures, _, count = validate.check(ROOT)
        self.assertEqual(failures, [])
        self.assertGreater(count, 0)


class ReportOrder(unittest.TestCase):
    def test_every_rule_about_one_record_in_order(self):
        with TempRepo() as repo:
            records = repo.records()
            bad = next(r for r in records if r["id"] == "openai-gptbot")
            bad["last_verified"] = "2026-13-45"
            bad["sources"] = []
            bad["identity"]["user_agents"] = [
                {"pattern": "(", "samples": ["x"]},
                {"pattern": "Zed(?=/)", "samples": []},
                {"pattern": "Zed/\\d", "samples": ["zed"],
                 "excludes": [{"pattern": ")"}, {"pattern": "(?=z)zed"}]},
            ]
            bad["identity"]["ip_ranges"] = {"feed_url": "https://example.com/feed.json"}
            bad["identity"]["tls"] = {"capture_status": "captured"}
            bad["verification"] = {"tier": "vendor-verified", "methods": []}
            repo.write(records + [bad])
            failures, _, _ = validate.check(repo.root)

        mine = [f.removeprefix("openai-gptbot: ") for f in failures if f.startswith("openai-gptbot: ")]
        rules = [f for f in mine if not f.startswith("schema error at ")]
        once = [
            "no sources",
            "pattern does not compile: '('",
            "pattern 'Zed(?=/)' does not compile in RE2",
            "pattern 'Zed(?=/)' has no samples",
            "pattern 'Zed/\\\\d' does not match its sample 'zed'",
            "exclude pattern does not compile: ')'",
            "exclude pattern '(?=z)zed' does not compile in RE2",
            "exclude pattern '(?=z)zed' matches the record's own sample 'zed'",
            "has a feed_url but no snapshot_file",
            "vendor-verified but verification.methods is empty",
            "tls.capture_status is captured but no JA4",
        ]
        expected = once + ["duplicate id"] + once
        self.assertEqual(len(rules), len(expected), rules)
        for got, want in zip(rules, expected):
            self.assertTrue(got.startswith(want), f"{got!r} should start with {want!r}")
        # Schema errors come before the other rules.
        self.assertTrue(mine[0].startswith("schema error at "))
        self.assertEqual([f for f in mine[:mine.index("no sources")] if not f.startswith("schema error at ")], [])


class Failures(unittest.TestCase):
    def check(self, mutate):
        with TempRepo() as repo:
            records = repo.records()
            mutate(records)
            repo.write(records)
            failures, _, _ = validate.check(repo.root)
            return "\n".join(failures)

    def test_duplicate_id(self):
        out = self.check(lambda rs: rs.append(dict(rs[0])))
        self.assertIn("duplicate id", out)

    def test_empty_samples_are_rejected(self):
        def mutate(rs):
            next(r for r in rs if r["id"] == "openai-gptbot")["identity"]["user_agents"][0]["samples"] = []
        self.assertIn("no samples", self.check(mutate))

    def test_pattern_must_match_its_sample(self):
        def mutate(rs):
            next(r for r in rs if r["id"] == "openai-gptbot")["identity"]["user_agents"][0]["samples"] = ["curl/8.0.0"]
        self.assertIn("does not match its sample", self.check(mutate))

    def excluding(self, pattern, rid="meta-facebookexternalhit"):
        def mutate(rs):
            ua = next(r for r in rs if r["id"] == rid)["identity"]["user_agents"][0]
            ua["excludes"] = [{"pattern": pattern, "reason": "test", "source": "observed"}]
        return self.check(mutate)

    def test_valid_exclude_passes(self):
        self.assertEqual(self.excluding("Facebot Twitterbot"), "")

    def test_exclude_must_compile(self):
        self.assertIn("exclude pattern does not compile", self.excluding("Facebot ("))

    def test_exclude_must_be_re2_compatible(self):
        for pattern in ("facebookexternalhit(?=.*Twitterbot)", "(?<!meta)Facebot", "(Facebot) \\1"):
            self.assertIn("does not compile in RE2", self.excluding(pattern), pattern)

    def test_pattern_must_be_re2_compatible(self):
        # All of these compile in Python and match GPTBot's samples; Go rejects them.
        def with_pattern(pattern):
            def mutate(rs):
                next(r for r in rs if r["id"] == "openai-gptbot")["identity"]["user_agents"][0]["pattern"] = pattern
            return self.check(mutate)
        for pattern in ("GPTBot(?=/\\d)", "(?<!x)GPTBot/\\d", "GPTBot/\\d++", "(?x)GPTBot/\\d"):
            out = with_pattern(pattern)
            self.assertIn(f"openai-gptbot: pattern {pattern!r} does not compile in RE2", out)
            self.assertNotIn("does not match its sample", out)

    def test_exclude_must_not_match_own_samples(self):
        # Applied case-insensitively, so "FACEBOOKEXTERNALHIT" excludes the record's own sample.
        out = self.excluding("FACEBOOKEXTERNALHIT/1\\.1$")
        self.assertIn("matches the record's own sample 'facebookexternalhit/1.1'", out)

    def sample_on(self, rid, sample):
        def mutate(rs):
            next(r for r in rs if r["id"] == rid)["identity"]["user_agents"][0]["samples"].append(sample)
        return self.check(mutate)

    def test_sample_claimed_by_another_record(self):
        # A ClaudeBot sample that also names GPTBot would be ambiguous in the API.
        out = self.sample_on("anthropic-claudebot", "Mozilla/5.0 (compatible; ClaudeBot/1.0; GPTBot/1.2)")
        self.assertIn("is also claimed by openai-gptbot", out)

    def test_bare_token_counts_as_a_claim(self):
        # The API matches "GPTBot/\d..." by its bare token too, as a whole word.
        out = self.sample_on("anthropic-claudebot", "Mozilla/5.0 (compatible; ClaudeBot/1.0; GPTBot)")
        self.assertIn("is also claimed by openai-gptbot", out)
        self.assertEqual(self.sample_on("anthropic-claudebot", "Mozilla/5.0 (compatible; ClaudeBot/1.0; GPTBotX)"), "")

    def test_overlapping_patterns_are_caught(self):
        # Without its suffix, AdsBot-Google's pattern would also claim AdsBot-Google-Mobile.
        def mutate(rs):
            next(r for r in rs if r["id"] == "google-adsbot")["identity"]["user_agents"][0]["pattern"] = "AdsBot-Google"
        self.assertIn("google-adsbot-mobile: sample", self.check(mutate))

    def test_shared_pattern_is_one_claim(self):
        # The OpenAI SDK and the frameworks built on it share one documented
        # pattern; the API treats a match as one claim, so it is not a collision.
        self.assertEqual(validate.check_ua_overlap([r for r in load_records() if r["id"] in (
            "sdk-openai-python", "sdk-langchain-python", "sdk-llamaindex-python")]), [])

    def test_exclude_is_not_a_claim(self):
        # iMessage previews carry facebookexternalhit but are excluded from Meta's record.
        recs = [r for r in load_records() if r["id"] == "meta-facebookexternalhit"]
        found = validate.claims(validate.ua_matchers(recs), "Mozilla/5.0 Safari facebookexternalhit/1.1 Facebot Twitterbot/1.0")
        self.assertEqual(found, {})

    def test_exclude_needs_reason_and_source(self):
        def mutate(rs):
            ua = next(r for r in rs if r["id"] == "meta-facebookexternalhit")["identity"]["user_agents"][0]
            ua["excludes"] = [{"pattern": "Facebot Twitterbot"}]
        self.assertIn("schema error at identity.user_agents.0.excludes.0", self.check(mutate))

    def test_shipped_imessage_exclude(self):
        # The iMessage link-preview UA matches FacebookExternalHit's pattern and is excluded.
        imessage = ("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_11_1) AppleWebKit/601.2.4 (KHTML, like Gecko) "
                    "Version/9.0.1 Safari/601.2.4 facebookexternalhit/1.1 Facebot Twitterbot/1.0")
        ua = record("meta-facebookexternalhit")["identity"]["user_agents"][0]
        self.assertTrue(re.search(ua["pattern"], imessage, re.IGNORECASE))
        self.assertTrue(any(re.search(ex["pattern"], imessage, re.IGNORECASE) for ex in ua["excludes"]))

    def test_non_re2(self):
        for pattern in ("Facebot Twitterbot", "\\(?=x", "[(?=]x", "a\\\\1", "(?P<n>a)(?i:b)"):
            self.assertIsNone(validate.non_re2(pattern), pattern)
        for pattern in ("a(?!b)", "(?P<n>a)(?P=n)", "(a)\\1", "a\\Z", "a{1001}"):
            self.assertTrue(validate.non_re2(pattern), pattern)

    def test_missing_snapshot_file(self):
        def mutate(rs):
            next(r for r in rs if r["id"] == "openai-gptbot")["identity"]["ip_ranges"]["snapshot_file"] = "data/ip-snapshots/nope.json"
        self.assertIn("missing or holds no CIDR prefixes", self.check(mutate))

    def test_feed_without_snapshot(self):
        def mutate(rs):
            next(r for r in rs if r["id"] == "openai-gptbot")["identity"]["ip_ranges"]["snapshot_file"] = None
        self.assertIn("no snapshot_file", self.check(mutate))

    def test_aws_style_ip_prefix_snapshots_are_accepted(self):
        # Amazon's searchbot feed uses "ip_prefix" rather than "ipv4Prefix".
        with TempRepo() as repo:
            snap = repo.root / "data" / "ip-snapshots" / "openai-gptbot-2026-11-28.json"
            snap.write_text('{"prefixes": [{"ip_prefix": "3.82.67.224/32"}]}')
            failures, _, _ = validate.check(repo.root)
            self.assertEqual(failures, [])
            snap.write_text('{"prefixes": [{"something_else": "3.82.67.224/32"}]}')
            failures, _, _ = validate.check(repo.root)
            self.assertTrue(any("holds no CIDR prefixes" in f for f in failures))

    def test_vendor_verified_needs_a_method(self):
        def mutate(rs):
            next(r for r in rs if r["id"] == "openai-gptbot")["verification"]["methods"] = []
        self.assertIn("methods is empty", self.check(mutate))

    def test_ja4_requires_captured_status(self):
        def mutate(rs):
            tls = next(r for r in rs if r["id"] == "stack-curl")["identity"]["tls"]
            tls["capture_status"] = "not-captured"
        self.assertIn("has a JA4 but", self.check(mutate))

    def test_captured_requires_a_fingerprint(self):
        def mutate(rs):
            tls = next(r for r in rs if r["id"] == "openai-gptbot")["identity"]["tls"]
            tls["capture_status"] = "captured"
            tls["ja4"] = tls["http2_fingerprint"] = None
        self.assertIn("captured but no JA4", self.check(mutate))

    def test_noncanonical_format_is_rejected(self):
        with TempRepo() as repo:
            (repo.root / "data" / "agents.json").write_text(dump(repo.records()).replace("\n", "\n\n", 1))
            failures, _, _ = validate.check(repo.root)
            self.assertTrue(any("canonical format" in f for f in failures))

    def test_schema_violation_is_reported(self):
        def mutate(rs):
            rs[0]["category"] = "not-a-category"
        self.assertIn("schema error at category", self.check(mutate))

    def test_impossible_dates_are_rejected(self):
        def find(rs, rid):
            return next(r for r in rs if r["id"] == rid)

        def discrepancy(rs, d):
            find(rs, "openai-gptbot")["declared_vs_observed"] = {"discrepancies": [{"date": d, "summary": "test"}]}

        def capture(rs, d):
            find(rs, "openai-gptbot")["identity"]["tls"]["captured_on"] = d

        fields = {
            "last_verified": lambda rs, d: find(rs, "openai-gptbot").update(last_verified=d),
            "first_seen": lambda rs, d: find(rs, "openai-gptbot").update(first_seen=d),
            "identity.user_agents.0.last_verified":
                lambda rs, d: find(rs, "openai-gptbot")["identity"]["user_agents"][0].update(last_verified=d),
            "identity.ip_ranges.checked_on":
                lambda rs, d: find(rs, "openai-gptbot")["identity"]["ip_ranges"].update(checked_on=d),
            "identity.tls.captured_on": capture,
            "declared_vs_observed.discrepancies.0.date": discrepancy,
        }
        for path, put in fields.items():
            for bad in ("2026-13-45", "2026-02-29", "20261205", "soon"):
                with self.subTest(path=path, date=bad):
                    self.assertIn(f"openai-gptbot: schema error at {path}:", self.check(lambda rs: put(rs, bad)))


if __name__ == "__main__":
    unittest.main()


class FeedHistory(unittest.TestCase):
    """data/ip-history.json must agree with agents.json and the snapshot files."""

    def check(self, mutate_history, mutate_records=None):
        import json
        with TempRepo() as repo:
            path = repo.root / "data" / "ip-history.json"
            doc = json.loads(path.read_text())
            mutate_history(doc)
            path.write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n")
            if mutate_records:
                records = repo.records()
                mutate_records(records)
                repo.write(records)
            failures, _, _ = validate.check(repo.root)
            return "\n".join(failures)

    def test_shipped_history_keeps_chatgpt_user_change(self):
        import json
        doc = json.loads((ROOT / "data" / "ip-history.json").read_text())
        files = [e["file"] for e in doc["feeds"]["openai-chatgpt-user"]]
        # Only the first two: the list grows whenever the feed changes, and the
        # refresh workflow runs these tests on the refreshed data.
        self.assertEqual(files[:2], ["data/ip-snapshots/openai-chatgpt-user-2026-11-28.json",
                                     "data/ip-snapshots/openai-chatgpt-user-2026-12-04.json"])

    def test_missing_history_for_a_feed(self):
        self.assertIn("has a snapshot_file but no history",
                      self.check(lambda d: d["feeds"].pop("openai-gptbot")))

    def test_last_entry_must_be_the_current_snapshot(self):
        self.assertIn("but snapshot_file is",
                      self.check(lambda d: d["feeds"]["openai-chatgpt-user"].pop()))

    def test_last_confirmation_must_be_checked_on(self):
        def mutate(d):
            d["feeds"]["openai-gptbot"][-1]["confirmed"].pop()
        self.assertIn("but checked_on is", self.check(mutate))

    def test_deleted_snapshot_file_is_reported(self):
        def mutate(d):
            d["feeds"]["openai-gptbot"].insert(0, {"file": "data/ip-snapshots/openai-gptbot-2026-11-01.json",
                                                   "first_seen": "2026-11-01", "confirmed": ["2026-11-01"]})
        self.assertIn("is missing or holds no CIDR prefixes", self.check(mutate))

    def test_first_seen_is_the_file_date_and_earliest_confirmation(self):
        def mutate(d):
            d["feeds"]["openai-gptbot"][0]["first_seen"] = "2026-11-27"
        out = self.check(mutate)
        self.assertIn("is not the date in", out)
        self.assertIn("earliest confirmation is not first_seen", out)

    def test_overlapping_entries_are_rejected(self):
        def mutate(d):
            d["feeds"]["openai-chatgpt-user"][0]["confirmed"].append("2026-12-05")
        self.assertIn("not after the previous snapshot's last confirmation", self.check(mutate))

    def test_unknown_record_is_rejected(self):
        def mutate(d):
            d["feeds"]["nobody"] = d["feeds"]["openai-gptbot"]
        self.assertIn("nobody is not a record", self.check(mutate))
