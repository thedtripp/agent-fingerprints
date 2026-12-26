import io


import ipaddress
import datetime
import json
import unittest
from contextlib import redirect_stdout
from unittest import mock

from helpers import ROOT, TempRepo, load_records, record  # noqa: F401
import build_agentdex as dex
import build_preview
import carry_refresh
import import_census as census
import snapshot_feeds as snap
import stale_report


class Snapshots(unittest.TestCase):
    def test_prefixes_of_reads_v4_and_v6(self):
        body = json.dumps({"prefixes": [{"ipv4Prefix": "1.2.3.0/24"}, {"ipv6Prefix": "2001:db8::/32"}]})
        self.assertEqual(snap.prefixes_of(body), {"1.2.3.0/24", "2001:db8::/32"})

    def test_prefixes_of_reads_ip_prefix_key(self):
        body = json.dumps({"prefixes": [{"ip_prefix": "3.82.67.224/32"}]})
        self.assertEqual(snap.prefixes_of(body), {"3.82.67.224/32"})

    def test_prefixes_of_reads_aws_ipv6_prefix_key(self):
        # AWS-style feeds list IPv6 ranges under "ipv6_prefix".
        body = json.dumps({"prefixes": [{"ip_prefix": "3.82.67.224/32"}, {"ipv6_prefix": "2600:1f18::/36"}]})
        self.assertEqual(snap.prefixes_of(body), {"3.82.67.224/32", "2600:1f18::/36"})
        self.assertEqual(snap.prefixes_of(json.dumps({"prefixes": [{"ipv6_prefix": "2600:1f18::/36"}]})),
                         {"2600:1f18::/36"})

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

    def test_ripestat_low_visibility_exclusion_is_an_error(self):
        # Without min_peers_seeing=1, RIPEstat drops routes fewer than 10 RIS peers see and says so.
        partial = dict(self.RIPESTAT, messages=[[
            "info", "Results exclude routes with very low visibility (less than 10 RIS full-feed peers seeing)."]])
        with self.assertRaisesRegex(ValueError, "partial.*min_peers_seeing=1"):
            snap.prefixes_of(json.dumps(partial))
        # Other notices do not block a snapshot.
        noted = dict(self.RIPESTAT, messages=[["info", "Some other notice."]])
        self.assertEqual(len(snap.prefixes_of(json.dumps(noted))), 3)

    def test_meta_feeds_ask_ripestat_for_every_route(self):
        for rec in load_records():
            url = ((rec.get("identity") or {}).get("ip_ranges") or {}).get("feed_url") or ""
            if "stat.ripe.net" in url:
                self.assertIn("min_peers_seeing=1", url, rec["id"])

    # Prefixes must be globally reachable unicast space, so these tests use
    # real-looking public addresses rather than documentation prefixes.
    SAIL = """schema        = "draft-kelley-webbotauth-sail-00"
modified      = 2026-11-14T02:20:00Z
expires_after = 3600  # seconds

[[prefix_sets]]
name          = "browsers"
exclusive     = true
ipv4_prefixes = ["34.31.25.14", "34.31.25.14", "8.8.0.0/16"]
ipv6_prefixes = ["2600:1900::1"]

[[prefix_sets]]
name          = "fetchers"
ipv4_prefixes = ["9.9.9.0/24"]
ipv6_prefixes = []

[[services]]
name        = "Claude-Agent"
exhaustive  = true
prefix_sets = ["browsers"]
"""

    def test_sail_single_service_needs_no_name(self):
        expected = {"8.8.0.0/16", "34.31.25.14/32", "2600:1900::1/128"}
        self.assertEqual(snap.prefixes_of(self.SAIL.encode()), expected)
        self.assertEqual(snap.prefixes_of(self.SAIL.encode(), "Claude-Agent"), expected)

    def test_sail_snapshot_is_stable_and_in_vendor_feed_shape(self):
        stored = snap.stored_body(self.SAIL.encode(), "Claude-Agent")
        doc = json.loads(stored)
        # Bare addresses become host CIDRs; sorted v4 then v6, deduplicated.
        self.assertEqual(doc["prefixes"], [{"ipv4Prefix": "8.8.0.0/16"}, {"ipv4Prefix": "34.31.25.14/32"},
                                           {"ipv6Prefix": "2600:1900::1/128"}])
        self.assertEqual((doc["service"], doc["creationTime"], doc["exhaustive"]),
                         ("Claude-Agent", "2026-11-14T02:20:00+00:00", True))
        # The stored snapshot re-reads (as JSON) to the same prefix set.
        self.assertEqual(snap.prefixes_of(stored), snap.prefixes_of(self.SAIL))
        # Comments and the order of addresses do not change the stored bytes.
        reordered = self.SAIL.replace('["34.31.25.14", "34.31.25.14", "8.8.0.0/16"]',
                                      '["8.8.0.0/16", "34.31.25.14"]  # reordered')
        self.assertEqual(snap.stored_body(reordered, "Claude-Agent"), stored)

    def test_sail_reads_only_the_named_service_case_insensitively(self):
        two = self.SAIL + '\n[[services]]\nname = "Other"\nprefix_sets = ["FETCHERS"]\n'
        self.assertEqual(snap.prefixes_of(two, "other"), {"9.9.9.0/24"})
        self.assertNotIn("9.9.9.0/24", snap.prefixes_of(two, "claude-agent"))
        self.assertEqual(json.loads(snap.stored_body(two, "claude-agent"))["service"], "Claude-Agent")
        with self.assertRaises(ValueError):
            snap.prefixes_of(two)  # two services and no name: ambiguous

    def test_sail_service_prefixes_listed_directly(self):
        direct = self.SAIL + '\n[[services]]\nname = "News"\nipv4_prefixes = ["1.1.1.7", "1.1.1.8"]\n'
        self.assertEqual(snap.prefixes_of(direct, "News"), {"1.1.1.7/32", "1.1.1.8/32"})

    def test_sail_more_specific_prefix_governs(self):
        # 8.8.8.0/24 is carved out of Claude-Agent's 8.8.0.0/16 for another service,
        # and 8.8.4.0/24 for none (an unreferenced exclusive set).
        carved = self.SAIL + (
            '\n[[prefix_sets]]\nname = "parked"\nexclusive = true\nipv4_prefixes = ["8.8.4.0/24"]\n'
            '\n[[services]]\nname = "Other"\nipv4_prefixes = ["8.8.8.0/24"]\n')
        got = {ipaddress.ip_network(p) for p in snap.prefixes_of(carved, "Claude-Agent")}
        v4 = [n for n in got if n.version == 4]
        self.assertTrue(any(ipaddress.ip_address("8.8.1.1") in n for n in v4))
        for addr in ("8.8.8.8", "8.8.4.4"):
            self.assertFalse(any(ipaddress.ip_address(addr) in n for n in v4), addr)
        self.assertEqual(sum(n.num_addresses for n in v4), 65536 - 512 + 1)
        self.assertEqual(snap.prefixes_of(carved, "Other"), {"8.8.8.0/24"})

    def test_sail_host_bits_are_cleared(self):
        self.assertIn("34.31.25.0/24",
                      snap.prefixes_of(self.SAIL.replace('"34.31.25.14", "34.31.25.14"', '"34.31.25.14/24"')))

    def test_invalid_sail_documents_are_errors(self):
        bad = [
            (self.SAIL, "Nope"),                                                     # unknown service
            (self.SAIL.replace('prefix_sets = ["browsers"]', 'prefix_sets = ["gone"]'), None),  # dangling reference
            (self.SAIL.replace('"34.31.25.14", "34.31.25.14"', '"not-an-ip"'), None),
            (self.SAIL.replace('"34.31.25.14", "34.31.25.14"', '"34.31.25.1-34.31.25.9"'), None),  # range form
            (self.SAIL.replace('"34.31.25.14", "34.31.25.14"', '"2600:1900::2"'), None),  # wrong family
            (self.SAIL.replace('"34.31.25.14", "34.31.25.14"', '"10.0.0.1"'), None),       # private
            (self.SAIL.replace('"34.31.25.14", "34.31.25.14"', '"192.0.2.1"'), None),      # documentation
            (self.SAIL.replace('"34.31.25.14", "34.31.25.14"', '"224.0.0.1"'), None),      # multicast
            (self.SAIL.replace('"2600:1900::1"', '"2002:c000:204::1"'), None),             # 6to4
            (self.SAIL.replace("expires_after = 3600  # seconds", ""), None),              # no expiry
            (self.SAIL.replace("expires_after = 3600  # seconds", "expires = 2026-11-01T00:00:00Z"), None),
            (self.SAIL.replace("modified      = 2026-11-14T02:20:00Z", ""), None),
            (self.SAIL.replace('name        = "Claude-Agent"', 'name        = "Claude Agent"'), None),  # not a token
            (self.SAIL + '\n[[prefix_sets]]\nname = "BROWSERS"\n', None),                  # duplicate set name
            (self.SAIL + '\n[[services]]\nname = "claude-agent"\n', "Claude-Agent"),       # duplicate service
            (self.SAIL + "# " + "x" * 524288 + "\n", None),                                  # over 512 KiB
        ]
        for body, service in bad:
            with self.assertRaises(ValueError):
                snap.prefixes_of(body, service)
        # An unused prefix is still validated.
        with self.assertRaises(ValueError):
            snap.prefixes_of(self.SAIL.replace('"9.9.9.0/24"', '"10.9.9.0/24"'), "Claude-Agent")

    def test_sail_expires_alone_is_enough(self):
        ok = self.SAIL.replace("expires_after = 3600  # seconds", "expires = 2026-12-14T02:20:00Z")
        self.assertIn("34.31.25.14/32", snap.prefixes_of(ok))

    def test_toml_that_is_not_sail_is_not_a_feed(self):
        with self.assertRaises(ValueError):
            snap.prefixes_of('schema = "something-else"\nprefixes = []\n')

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

    def run_refresh(self, gptbot_feed, *argv, break_old=None):
        """Run snapshot_feeds.main() on a copy of the dataset with every feed served
        from its current snapshot, except openai-gptbot's, which serves gptbot_feed. break_old(path) can damage
        openai-gptbot's current snapshot first."""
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
        if break_old:
            break_old(repo.root / gpt["snapshot_file"])
        out = io.StringIO()
        with mock.patch.multiple(snap, ROOT=repo.root, DATA_PATH=repo.root / "data" / "agents.json",
                                 SNAP_DIR=repo.root / "data" / "ip-snapshots",
                                 HISTORY_PATH=repo.root / "data" / "ip-history.json", fetch=urls.__getitem__), \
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

    def test_an_unreadable_old_snapshot_fails_the_feed(self):
        feed = {"prefixes": [{"ipv4Prefix": "192.0.2.0/24"}]}
        for name, break_old in [("missing", lambda p: p.unlink()),
                                ("not JSON", lambda p: p.write_text("{")),
                                ("empty", lambda p: p.write_text('{"prefixes": []}'))]:
            with self.subTest(name):
                code, out, gpt, after = self.run_refresh(feed, break_old=break_old)
                self.assertEqual(code, 1)
                self.assertIn("openai-gptbot: OLD SNAPSHOT UNREADABLE (cannot compare with", out)
                ip = after["openai-gptbot"]["identity"]["ip_ranges"]
                self.assertEqual((ip["snapshot_file"], ip["checked_on"]), (gpt["snapshot_file"], gpt["checked_on"]))
                self.assertEqual(after["google-googlebot"]["identity"]["ip_ranges"]["checked_on"], "2099-01-01")

    def test_max_drop_override_replaces_an_unreadable_old_snapshot(self):
        code, out, _, after = self.run_refresh({"prefixes": [{"ipv4Prefix": "192.0.2.0/24"}]}, "--max-drop", "1",
                                               break_old=lambda p: p.write_text("{"))
        self.assertEqual(code, 0, out)
        ip = after["openai-gptbot"]["identity"]["ip_ranges"]
        self.assertEqual(ip["snapshot_file"], "data/ip-snapshots/openai-gptbot-2099-01-01.json")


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

    def test_an_unmerged_refresh_is_carried_over(self):
        import validate
        rid = "openai-gptbot"

        def feeds(repo, extra):
            """Serve every feed as in the repo, GPTBot's with one more prefix."""
            by_url = {}
            for r in repo.records():
                ip = (r.get("identity") or {}).get("ip_ranges") or {}
                if ip.get("feed_url"):
                    by_url.setdefault(ip["feed_url"], (repo.root / ip["snapshot_file"]).read_bytes())
                if r["id"] == rid:
                    url = ip["feed_url"]
            doc = json.loads(by_url[url])
            doc["prefixes"].append({"ipv4Prefix": extra})
            return {**by_url, url: json.dumps(doc).encode()}.__getitem__

        def history(repo):
            return json.loads((repo.root / "data" / "ip-history.json").read_text())["feeds"]

        with TempRepo() as pending, TempRepo() as main:
            before = history(main)
            latest = max(d for entries in before.values() for e in entries for d in e["confirmed"])
            days = [(datetime.date.fromisoformat(latest) + datetime.timedelta(days=n)).isoformat() for n in (1, 2)]
            self.run_refresh(pending.root, feeds(pending, "192.0.2.0/25"), days[0])

            # A record edited on main meanwhile keeps the edit.
            records = main.records()
            next(r for r in records if r["id"] == rid)["purpose"] = "edited on main"
            main.write(records)
            self.assertEqual(carry_refresh.carry(main.root, pending.root)[1], [])
            self.assertEqual(next(r for r in main.records() if r["id"] == rid)["purpose"], "edited on main")
            self.assertEqual(validate.check(main.root)[0], [])

            # The next day's run adds to the carried day instead of replacing it.
            self.run_refresh(main.root, feeds(main, "192.0.2.128/25"), days[1])
            self.assertEqual([(e["first_seen"], e["confirmed"]) for e in history(main)[rid]],
                             [(e["first_seen"], e["confirmed"]) for e in before[rid]] + [(d, [d]) for d in days])
            self.assertEqual(history(main)["anthropic-claudebot"][-1]["confirmed"][-2:], days)
            self.assertEqual(validate.check(main.root)[0], [])

            # Once main holds the pending history, there is nothing to carry.
            self.assertEqual(carry_refresh.carry(main.root, pending.root)[0], [])

    def carry_gptbot(self, main_days, pending_days, repair=None):
        """Carry GPTBot's pending history into main's and return the outcome.

        Each argument maps days after the shared history to the feed that day:
        "" for the shared snapshot's prefixes, else a prefix added to them.
        repair edits the shared snapshot's text on main. Returns main's new
        entries as {day: days confirmed}, the problems, and main's files.
        """
        import validate
        rid = "openai-gptbot"
        with TempRepo() as main, TempRepo() as pending:
            start = json.loads((main.root / "data" / "ip-history.json").read_text())["feeds"][rid]
            shared = start[-1]["file"]
            base = datetime.date.fromisoformat(start[-1]["confirmed"][-1])
            original = (main.root / shared).read_bytes()
            for repo, observed in ((main, main_days), (pending, pending_days)):
                for n, extra in observed.items():
                    records = repo.records()
                    ip = next(r for r in records if r["id"] == rid)["identity"]["ip_ranges"]
                    doc = json.loads(original)
                    if extra:
                        doc["prefixes"].append({"ipv4Prefix": extra})
                    current = snap.prefixes_of((repo.root / ip["snapshot_file"]).read_bytes())
                    day, changed = (base + datetime.timedelta(days=n)).isoformat(), snap.prefixes_of(json.dumps(doc)) != current
                    if changed:
                        ip["snapshot_file"] = f"data/ip-snapshots/{rid}-{day}.json"
                        (repo.root / ip["snapshot_file"]).write_text(json.dumps(doc))
                    ip["checked_on"] = day
                    history = snap.load_history(repo.root / "data" / "ip-history.json")
                    snap.note_history(history, rid, ip["snapshot_file"], day, changed)
                    (repo.root / "data" / "ip-history.json").write_text(snap.dump_history(history))
                    repo.write(records)
            if repair:
                (main.root / shared).write_text(repair(original.decode()))
            state = {f: f.read_bytes() for f in (main.root / "data").rglob("*") if f.is_file()}
            _, problems = carry_refresh.carry(main.root, pending.root)
            if problems:
                self.assertEqual({f: f.read_bytes() for f in state}, state, "a conflict must change nothing")
            self.assertEqual(validate.check(main.root)[0], [])
            entries = json.loads((main.root / "data" / "ip-history.json").read_text())["feeds"][rid]
            number = lambda d: (datetime.date.fromisoformat(d) - base).days
            new = {number(e["first_seen"]): [number(d) for d in e["confirmed"]] for e in entries[len(start):]}
            tail = [number(d) for d in entries[len(start) - 1]["confirmed"] if number(d) > 0]
            return tail, new, problems, (main.root / shared).read_text()

    def test_histories_that_both_moved_on_are_merged(self):
        a, b = "192.0.2.0/25", "192.0.2.128/25"
        for name, main_days, pending_days, tail, new in [
                ("unchanged in both", {1: ""}, {2: "", 3: ""}, [1, 2, 3], {}),
                ("both saw the same change", {1: a}, {2: a, 3: a}, [], {1: [1], 2: [2, 3]}),
                ("pending saw it first", {2: a}, {1: a, 3: a}, [], {1: [1], 2: [2, 3]}),
                ("different changes", {1: a}, {2: b}, [], {1: [1], 2: [2]}),
                ("changed and back", {2: a}, {1: "", 3: ""}, [1], {2: [2], 3: [3]}),
                ("same day, same prefixes", {1: a}, {1: a, 2: a}, [], {1: [1, 2]})]:
            with self.subTest(name):
                self.assertEqual(self.carry_gptbot(main_days, pending_days)[:3], (tail, new, []))

    def test_conflicting_histories_change_nothing(self):
        a, b = "192.0.2.0/25", "192.0.2.128/25"
        for name, main_days, pending_days in [
                ("one day, one file, two lists", {1: a}, {1: b, 2: b}),
                ("one day, two files, two lists", {2: a}, {1: b, 2: b, 3: b})]:
            with self.subTest(name):
                problems = self.carry_gptbot(main_days, pending_days)[2]
                self.assertEqual(len(problems), 1)
                self.assertIn("openai-gptbot: CONFLICT", problems[0])

    def test_a_snapshot_repaired_on_main_is_kept(self):
        reformat = lambda text: json.dumps(json.loads(text)) + "\n\n"
        for pending_days in ({1: ""}, {1: "192.0.2.0/25"}):
            _, _, problems, text = self.carry_gptbot({}, pending_days, reformat)
            self.assertEqual(problems, [])
            self.assertTrue(text.endswith("\n\n"), "main's repair was undone")
        # Days confirmed against prefixes that main has since corrected can't be claimed for the correction.
        def correct(text):
            doc = json.loads(text)
            return json.dumps({**doc, "prefixes": doc["prefixes"][1:]})
        self.assertIn("CONFLICT", self.carry_gptbot({}, {1: ""}, correct)[2][0])

    def test_a_feed_changed_on_main_is_a_conflict(self):
        with TempRepo() as main, TempRepo() as pending:
            history = snap.load_history(pending.root / "data" / "ip-history.json")
            history["feeds"]["openai-gptbot"][-1]["confirmed"].append("2099-01-01")
            (pending.root / "data" / "ip-history.json").write_text(snap.dump_history(history))
            records = main.records()
            next(r for r in records if r["id"] == "openai-gptbot")["identity"]["ip_ranges"]["feed_url"] = "https://example.com/new.json"
            main.write(records)
            self.assertEqual(carry_refresh.carry(main.root, pending.root),
                             ([], ["openai-gptbot: CONFLICT (the record's feed has changed)"]))

    def test_refresh_confirms_unchanged_and_appends_changed(self):
        from helpers import TempRepo
        with TempRepo() as repo:
            snapdir = repo.root / "data" / "ip-snapshots"
            current = {r["id"]: r["identity"]["ip_ranges"]["snapshot_file"] for r in repo.records()
                       if ((r.get("identity") or {}).get("ip_ranges") or {}).get("snapshot_file")}
            changed = "openai-gptbot"
            gptbot_url = next(r for r in repo.records() if r["id"] == changed)["identity"]["ip_ranges"]["feed_url"]
            by_url = {}
            for r in repo.records():
                ip = (r.get("identity") or {}).get("ip_ranges") or {}
                if ip.get("feed_url"):
                    by_url.setdefault(ip["feed_url"], (repo.root / ip["snapshot_file"]).read_bytes())
            # The feed gains a prefix (losing most of them would trip the drop guard).
            grown = json.loads(by_url[gptbot_url])
            grown["prefixes"].append({"ipv4Prefix": "192.0.2.0/24"})
            new_body = json.dumps(grown).encode()

            def bodies(url):
                return new_body if url == gptbot_url else by_url[url]

            # Expectations come from the copied dataset, not from fixed dates,
            # because the real history grows every time the feeds are refreshed
            # (the refresh workflow runs these tests after confirming them).
            before = json.loads((repo.root / "data" / "ip-history.json").read_text())["feeds"]
            latest = max(d for entries in before.values() for e in entries for d in e["confirmed"])
            run = (datetime.date.fromisoformat(latest) + datetime.timedelta(days=7)).isoformat()

            hist = self.run_refresh(repo.root, bodies, run)
            g = hist["feeds"][changed]
            self.assertEqual([e["file"] for e in g],
                             [e["file"] for e in before[changed]] + [f"data/ip-snapshots/openai-gptbot-{run}.json"])
            self.assertEqual(g[-1]["confirmed"], [run])
            self.assertEqual(g[:-1], before[changed], "earlier entries must not change")
            self.assertTrue((repo.root / current[changed]).exists(), "the old snapshot must be kept")
            c = hist["feeds"]["anthropic-claudebot"]
            self.assertEqual(len(c), len(before["anthropic-claudebot"]))
            self.assertEqual(c[-1]["confirmed"][-1], run)

            # A second run the same day changes nothing; the tree still validates.
            again = self.run_refresh(repo.root, bodies, run)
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

    def test_census_token_with_a_version_matches_its_record(self):
        matched = dex.match_records([{"token": "MistralAI-User/1.0"}], load_records())
        self.assertEqual(matched["MistralAI-User/1.0"]["id"], "mistral-mistralai-user")

    def test_census_aliases_match_their_records(self):
        entries = [{"token": "Google-NotebookLM"}, {"token": "CloudVertexBot"}]
        matched = dex.match_records(entries, load_records())
        self.assertEqual(matched["Google-NotebookLM"]["id"], "google-gemininotebook")
        self.assertEqual(matched["CloudVertexBot"]["id"], "google-cloudvertexbot")

    def test_every_census_alias_names_a_record(self):
        ids = {r["id"] for r in load_records()}
        for token, rec_id in dex.CENSUS_ALIASES.items():
            self.assertIn(rec_id, ids, token)

    def test_a_version_alone_does_not_make_a_match(self):
        recs = [{"id": "x-a", "name": "Agent"}]
        self.assertIsNone(dex.match_records([{"token": "Agent2/1.0"}], recs)["Agent2/1.0"])
        self.assertEqual(dex.match_records([{"token": "Agent/2.0"}], recs)["Agent/2.0"]["id"], "x-a")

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

    def test_preview_lists_user_agent_exclusions(self):
        rec = record("meta-facebookexternalhit")
        rec["identity"]["user_agents"][0]["excludes"] = [
            {"pattern": "Facebot <Twitterbot>", "reason": "iMessage & co.", "source": "observed"}]
        html = build_preview.render_detail(rec)
        self.assertIn("Not this agent: <code>Facebot &lt;Twitterbot&gt;</code>", html)
        self.assertIn("iMessage &amp; co.", html)

    def test_agentdex_page_escapes_and_renders(self):
        rows = dex.classify([{"token": "<b>x</b>", "function": "<i>", "operator": "o"}], [], {})
        page = dex.render(rows, 0, 0)
        self.assertNotIn("<b>x</b>", page)
        self.assertIn("of 1 caught", page)


class StaleReport(unittest.TestCase):
    TODAY = datetime.date(2027, 3, 1)

    def records(self, *dates):
        return [{"id": f"r{n}", "last_verified": d} for n, d in enumerate(dates)]

    def test_stale_on_the_same_day_the_validator_warns(self):
        import validate
        for verified in ("2026-11-30", "2026-12-01"):
            rec = record("openai-gptbot")
            rec["last_verified"] = verified
            with TempRepo() as repo:
                repo.write([rec])
                _, warnings, _ = validate.check(repo.root, today=self.TODAY)
            stale, _ = stale_report.due_records([rec], self.TODAY)
            self.assertEqual(bool(stale), bool(warnings), verified)

    def test_splits_stale_due_soon_and_fine(self):
        recs = self.records("2026-11-28", "2026-12-15", "2027-02-01")
        stale, due = stale_report.due_records(recs, self.TODAY)
        self.assertEqual(stale, [(datetime.date(2027, 2, 27), "r0")])
        self.assertEqual(due, [(datetime.date(2027, 3, 16), "r1")])

    def test_report_groups_by_date_and_says_who_may_move_last_verified(self):
        recs = self.records("2026-11-28", "2026-11-28")
        body = stale_report.report(*stale_report.due_records(recs, self.TODAY), self.TODAY)
        self.assertIn("- stale from 2027-02-27: `r0`, `r1`", body)
        self.assertIn("Nothing automated changes `last_verified`", body)

    def test_nothing_due(self):
        body = stale_report.report([], [], self.TODAY)
        self.assertIn("Nothing is stale or due soon.", body)
        self.assertNotIn("###", body)


if __name__ == "__main__":
    unittest.main()
