import unittest

from helpers import TempRepo, dump, ROOT  # noqa: F401  (helpers sets sys.path)
import validate


class ShippedDataset(unittest.TestCase):
    def test_dataset_passes(self):
        failures, _, count = validate.check(ROOT)
        self.assertEqual(failures, [])
        self.assertGreater(count, 0)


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


if __name__ == "__main__":
    unittest.main()
