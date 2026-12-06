import copy
import json
import unittest

from helpers import TempRepo, load_records as load_dataset
import import_plzbot as imp


def load_records():
    """The real dataset, with GPTBot reset to never captured.

    These tests feed synthetic GPTBot captures and check what the importer
    makes of them, so they need GPTBot as it was before any real plzbot import:
    no TLS capture and only its declared user agent.
    """
    records = load_dataset()
    gpt = next(r for r in records if r["id"] == "openai-gptbot")
    gpt["identity"]["tls"] = {"capture_status": "not-captured", "http2_fingerprint": None,
                              "ja4": None, "ja4h": None}
    gpt["identity"]["user_agents"] = [u for u in gpt["identity"]["user_agents"]
                                      if u["source"] != imp.PLZBOT_SOURCE]
    return records


GPTBOT_IP = "132.196.86.77"  # inside 132.196.86.0/24 in GPTBot's published feed


def item(**kw):
    base = {"id": "11111111-1111-1111-1111-111111111111", "seen_at": "2026-11-20T10:00:00Z",
            "kind": "api_get", "ip": GPTBOT_IP, "hostname": "crawl-77.example.net", "host": "plzbot.me",
            "ja4": None, "ua": None, "agent": None}
    base.update(kw)
    return base


GPTBOT_UA = "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko); compatible; GPTBot/1.9; +https://openai.com/gptbot"  # not the declared sample


def run(records, items, **kw):
    extracted = [e for e in (imp.extract(i) for i in items) if e]
    stats, cands = imp.merge(records, extracted, **kw)
    return stats, cands, extracted


class Matching(unittest.TestCase):
    def test_ua_match_merges_tls_and_adds_observed_entry(self):
        records = load_records()
        stats, _, _ = run(records, [item(ua=GPTBOT_UA, ja4="t13d1516h2_aaaaaaaaaaaa_bbbbbbbbbbbb")])
        gpt = next(r for r in records if r["id"] == "openai-gptbot")
        self.assertEqual(gpt["identity"]["tls"]["ja4"], "t13d1516h2_aaaaaaaaaaaa_bbbbbbbbbbbb")
        self.assertEqual(gpt["identity"]["tls"]["capture_status"], "captured")
        self.assertEqual(stats["ua_entries_added"], 1)
        self.assertEqual(len(gpt["identity"]["user_agents"]), 2)  # declared entry kept, observed added

    def test_declared_entries_are_never_modified(self):
        before = next(r for r in load_records() if r["id"] == "openai-gptbot")["identity"]["user_agents"][0]
        records = load_records()
        run(records, [item(ua=GPTBOT_UA, ja4="t13d1516h2_aaaaaaaaaaaa_bbbbbbbbbbbb")])
        after = next(r for r in records if r["id"] == "openai-gptbot")["identity"]["user_agents"][0]
        self.assertEqual(before, after)

    def test_unmatched_goes_to_candidates_once(self):
        records = load_records()
        items = [item(ua="SomethingNew/1.0", ja4="t13d1111h2_x_y")] * 2
        stats, cands, _ = run(records, items)
        self.assertEqual(stats["unmatched"], 2)
        self.assertEqual(len(cands), 1)

    def test_harness_records_are_never_overwritten_by_visitor_traffic(self):
        records = load_records()
        curl = next(r for r in records if r["id"] == "stack-curl")
        before = copy.deepcopy(curl)
        stats, cands, _ = run(records, [item(ua="curl/7.0.0", ja4="t13d9999h2_other_other")])
        self.assertEqual(curl, before)
        self.assertEqual(stats["harness_owned"], 1)
        self.assertEqual(cands, [])


H2 = "1:4096;2:0;3:1024|?|1:?:?:16|a,p,m,s"


def doc_h2(value):
    return {"derived": [{"id": "derived.http2_fingerprint", "value": value}]}


class TlsHistory(unittest.TestCase):
    OLD = "t13d1712h2_5b57614c22b0_d5fe2c511efa"
    NEW = "t13d1712h2_5b57614c22b0_ef7df7f74e48"

    def visits(self):
        return [item(ua=GPTBOT_UA, ja4=self.OLD, seen_at="2026-11-16T10:00:00Z"),
                item(ua=GPTBOT_UA, ja4=self.NEW, seen_at="2026-11-28T10:00:00Z")]

    def gptbot_tls(self, records):
        return next(r for r in records if r["id"] == "openai-gptbot")["identity"]["tls"]

    def test_newest_capture_wins_and_the_older_one_is_kept(self):
        records = load_records()
        stats, _, _ = run(records, self.visits())
        tls = self.gptbot_tls(records)
        self.assertEqual((tls["ja4"], tls["captured_on"]), (self.NEW, "2026-11-28"))
        self.assertEqual([(o["ja4"], o["captured_on"]) for o in tls["other_captures"]],
                         [(self.OLD, "2026-11-16")])
        self.assertEqual(stats["tls_kept"], 1)

    def test_export_order_does_not_decide_which_is_most_recent(self):
        forward, backward = load_records(), load_records()
        run(forward, self.visits())
        run(backward, list(reversed(self.visits())))
        self.assertEqual(self.gptbot_tls(forward), self.gptbot_tls(backward))

    def test_a_capture_older_than_the_current_one_is_kept_not_promoted(self):
        records = load_records()
        run(records, [self.visits()[1]])
        run(records, [self.visits()[0]])
        tls = self.gptbot_tls(records)
        self.assertEqual(tls["ja4"], self.NEW)
        self.assertEqual([o["ja4"] for o in tls["other_captures"]], [self.OLD])

    def test_reimporting_the_same_export_changes_nothing(self):
        records = load_records()
        run(records, self.visits())
        after_first = copy.deepcopy(records)
        stats, _, _ = run(records, self.visits())
        self.assertEqual(records, after_first)
        self.assertEqual((stats["tls_merged"], stats["tls_kept"]), (0, 0))

    def test_a_list_row_and_its_detail_doc_complete_one_capture(self):
        records = load_records()
        row = item(ua=GPTBOT_UA, ja4=self.NEW, seen_at="2026-11-28T10:00:00Z")
        detail = item(ua=GPTBOT_UA, ja4=self.NEW, seen_at="2026-11-28T10:00:00Z", doc=doc_h2(H2))
        run(records, [row, detail])
        tls = self.gptbot_tls(records)
        self.assertEqual((tls["ja4"], tls["http2_fingerprint"]), (self.NEW, H2))
        self.assertNotIn("other_captures", tls)

    def test_same_ja4_with_a_different_http2_fingerprint_is_a_new_capture(self):
        records = load_records()
        run(records, [item(ua=GPTBOT_UA, ja4=self.NEW, doc=doc_h2(H2), seen_at="2026-11-16T10:00:00Z")])
        run(records, [item(ua=GPTBOT_UA, ja4=self.NEW, doc=doc_h2("1:65535"), seen_at="2026-11-28T10:00:00Z")])
        tls = self.gptbot_tls(records)
        self.assertEqual(tls["http2_fingerprint"], "1:65535")
        self.assertEqual([o["http2_fingerprint"] for o in tls["other_captures"]], [H2])

    def test_merged_history_passes_the_dataset_validator(self):
        records = load_records()
        run(records, self.visits())
        with TempRepo() as repo:
            ok, output = imp.validates(repo.root, records)
        self.assertTrue(ok, output)


class Privacy(unittest.TestCase):
    def test_ip_and_hostname_never_reach_the_dataset(self):
        records = load_records()
        run(records, [item(ua=GPTBOT_UA, ja4="t13d1516h2_aaaaaaaaaaaa_bbbbbbbbbbbb")])
        blob = json.dumps(records)
        self.assertNotIn(GPTBOT_IP, blob)
        self.assertNotIn("crawl-77.example.net", blob)

    def test_detail_doc_ip_fields_are_not_read(self):
        doc = {"request": {"receivedAt": "2026-11-20T10:00:00Z"},
               "server": {"network": [{"id": "network.client_ip", "raw": "198.51.100.9"}],
                          "http": [{"id": "http.headers.user_agent", "raw": GPTBOT_UA}]},
               "derived": [{"id": "derived.ja4", "value": "t13d1516h2_aaaaaaaaaaaa_bbbbbbbbbbbb"}]}
        e = imp.extract({"doc": doc, "hostname": "h.example"})
        self.assertNotIn("198.51.100.9", json.dumps(e))
        self.assertNotIn("h.example", json.dumps(e))

    def test_unverified_address_is_not_written_to_candidates(self):
        records = load_records()
        _, cands, _ = run(records, [item(ua=GPTBOT_UA, ja4="t13d1516h2_aaaaaaaaaaaa_bbbbbbbbbbbb", ip="203.0.113.77")])
        self.assertNotIn("203.0.113.77", json.dumps(cands) + json.dumps(records))


class ClaimVerification(unittest.TestCase):
    """A user-agent match on a vendor-checked record is credited only from the vendor's addresses."""

    CC_UA = "Claude-User (claude-code/2.1.325; +https://support.anthropic.com/)"

    def test_capture_from_outside_the_feed_is_not_credited(self):
        records = load_records()
        before = copy.deepcopy(next(r for r in records if r["id"] == "openai-gptbot"))
        stats, cands, _ = run(records, [item(ua=GPTBOT_UA, ja4="t13d1516h2_aaaaaaaaaaaa_bbbbbbbbbbbb", ip="203.0.113.77")])
        self.assertEqual(next(r for r in records if r["id"] == "openai-gptbot"), before)
        self.assertEqual(stats["unverified"], 1)
        self.assertEqual(stats["tls_merged"], 0)
        self.assertIn("openai-gptbot", cands[0]["reason"])

    def test_capture_from_inside_the_feed_is_credited(self):
        records = load_records()
        stats, _, _ = run(records, [item(ua=GPTBOT_UA, ja4="t13d1516h2_aaaaaaaaaaaa_bbbbbbbbbbbb", ip=GPTBOT_IP)])
        self.assertEqual(stats["unverified"], 0)
        self.assertEqual(stats["tls_merged"], 1)

    def test_missing_or_malformed_address_is_not_credited(self):
        for ip in (None, "", "not-an-ip"):
            records = load_records()
            stats, _, _ = run(records, [item(ua=GPTBOT_UA, ja4="t13d1516h2_aaaaaaaaaaaa_bbbbbbbbbbbb", ip=ip)])
            self.assertEqual(stats["unverified"], 1, ip)

    def test_claude_code_from_a_home_network_never_touches_claude_user(self):
        # The 2026-11-16 plzbot visit that gave Claude-User a laptop's JA4 (fixed 2026-12-06).
        records = load_records()
        before = copy.deepcopy(next(r for r in records if r["id"] == "anthropic-claude-user"))
        run(records, [item(ua=self.CC_UA, agent="Claude-User", ja4="t13d181000_5d04281c6031_25d8bb11352d",
                           ip="203.0.113.35", seen_at="2026-11-16T22:44:00Z")])
        self.assertEqual(next(r for r in records if r["id"] == "anthropic-claude-user"), before)


class Mcp(unittest.TestCase):
    CAPS = {"roots": {"listChanged": True}, "sampling": {}, "elicitation": {}}

    def doc_item(self, name="shiny-client", version="1.2.3", caps=None, bridge=None, ja4="t13d1516h2_cccccccccccc_dddddddddddd"):
        """A detail doc shaped like plzbot 1.1.0's collectMcpHandshake output (server.mcp[])."""
        caps = self.CAPS if caps is None else caps
        keys = sorted(k for k in caps if k != "experimental") + sorted(f"experimental.{k}" for k in caps.get("experimental", {}))

        def obs(obs_id, raw, normalized=None, status="observed"):
            return {"id": obs_id, "category": "mcp", "source": "server", "status": status,
                    "raw": raw, "normalized": raw if normalized is None else normalized}
        mcp = [obs("mcp.client_info.name", name), obs("mcp.client_info.version", version),
               obs("mcp.protocol_version", "2025-06-18"),
               obs("mcp.capabilities", {"protocolVersion": "2025-06-18", "capabilities": caps,
                                        "clientInfo": {"name": name, "version": version}}, keys),
               obs("mcp.transport", "streamable-http")]
        if bridge:
            mcp.append(obs("mcp.bridge", bridge))
        return {"id": "22222222-2222-2222-2222-222222222222", "seen_at": "2026-11-21T09:00:00Z", "kind": "mcp",
                "doc": {"server": {"mcp": mcp}, "derived": [{"id": "derived.ja4", "value": ja4}]}}

    def test_capability_fingerprint_is_canonical(self):
        self.assertEqual(imp.capability_fingerprint(self.CAPS), "elicitation;roots{listChanged};sampling")
        self.assertEqual(imp.capability_fingerprint({"sampling": {}, "roots": {"listChanged": True}}),
                         imp.capability_fingerprint({"roots": {"listChanged": True}, "sampling": {}}))
        self.assertIsNone(imp.capability_fingerprint({}))

    def test_unknown_client_is_a_candidate_not_a_record(self):
        records = load_records()
        n = len(records)
        stats, cands, _ = run(records, [self.doc_item()])
        self.assertEqual(len(records), n)
        self.assertEqual(cands[0]["mcp_client"]["name"], "shiny-client")

    def test_create_flag_makes_an_observed_mcp_client_record(self):
        records = load_records()
        stats, _, _ = run(records, [self.doc_item()], create_mcp=True)
        rec = next(r for r in records if r["id"] == "mcp-shiny-client")
        self.assertEqual(rec["category"], "mcp-client")
        self.assertEqual(rec["verification"]["tier"], "observed")
        self.assertEqual(rec["identity"]["mcp"]["client_info_names"], ["shiny-client"])
        self.assertEqual(rec["identity"]["mcp"]["client_info_versions_observed"], ["1.2.3"])
        self.assertEqual(rec["identity"]["mcp"]["capability_fingerprint"], "elicitation;roots{listChanged};sampling")
        self.assertEqual(rec["identity"]["tls"]["ja4"], "t13d1516h2_cccccccccccc_dddddddddddd")
        self.assertEqual(stats["mcp_created"], 1)

    def test_known_client_gains_versions_without_duplicates(self):
        records = load_records()
        run(records, [self.doc_item(version="1.2.3")], create_mcp=True)
        run(records, [self.doc_item(version="1.3.0"), self.doc_item(version="1.3.0")])
        mcp = next(r for r in records if r["id"] == "mcp-shiny-client")["identity"]["mcp"]
        self.assertEqual(mcp["client_info_versions_observed"], ["1.2.3", "1.3.0"])
        self.assertEqual(mcp["client_info_names"], ["shiny-client"])

    def test_created_records_pass_validation(self):
        with TempRepo() as repo:
            records = repo.records()
            run(records, [self.doc_item()], create_mcp=True)
            ok, out = imp.validates(repo.root, records)
            self.assertTrue(ok, out)

    def test_experimental_capabilities_are_expanded_like_plzbot(self):
        caps = {"experimental": {"zeta": {}, "alpha": {}}, "sampling": {}}
        self.assertEqual(imp.capability_fingerprint(caps), "experimental.alpha;experimental.zeta;sampling")

    def test_normalized_key_list_is_accepted_when_raw_is_missing(self):
        item = self.doc_item()
        for o in item["doc"]["server"]["mcp"]:
            if o["id"] == "mcp.capabilities":
                o["raw"] = None
        self.assertEqual(imp.extract(item)["mcp"]["capabilities"], ["elicitation", "roots", "sampling"])
        self.assertEqual(imp.capability_fingerprint(["sampling", "roots"]), "roots;sampling")

    def test_bridged_handshake_adds_claims_but_never_the_bridges_tls(self):
        records = load_records()
        run(records, [self.doc_item(ja4="t13d1516h2_clientaaaaaa_clientbbbbbb")], create_mcp=True)
        stats, _, _ = run(records, [self.doc_item(version="9.9", bridge="mcp-remote", ja4="t13d5212h1_bridgeaaaaaa_bridgebbbbbb")])
        rec = next(r for r in records if r["id"] == "mcp-shiny-client")
        self.assertEqual(rec["identity"]["tls"]["ja4"], "t13d1516h2_clientaaaaaa_clientbbbbbb")
        self.assertIn("9.9", rec["identity"]["mcp"]["client_info_versions_observed"])
        self.assertEqual(stats["mcp_bridged"], 1)

    def test_bridged_new_client_gets_no_tls_from_the_bridge(self):
        records = load_records()
        run(records, [self.doc_item(name="via-bridge", bridge="mcp-remote")], create_mcp=True)
        rec = next(r for r in records if r["id"] == "mcp-via-bridge")
        self.assertIsNone(rec["identity"]["tls"]["ja4"])
        self.assertEqual(rec["identity"]["tls"]["capture_status"], "not-captured")

    def test_unavailable_or_missing_name_is_not_an_mcp_client(self):
        item = self.doc_item()
        item["doc"]["server"]["mcp"][0]["status"] = "unavailable"
        self.assertIsNone(imp.extract(item)["mcp"])
        self.assertIsNone(imp.extract({"doc": {"server": {"mcp": []}, "derived": [{"id": "derived.ja4", "value": "t13d_x_y"}]}})["mcp"])

    def test_old_derived_attribute_format_is_not_read(self):
        item = {"doc": {"derived": [{"id": "derived.mcp_client", "value": {"name": "ghost"}}]}}
        self.assertIsNone(imp.extract(item))

    def test_hostile_claims_are_capped(self):
        caps = {f"cap{i}": {"flag": True, "x" * 300: True} for i in range(200)}
        item = self.doc_item(name="n" * 500, caps=caps)
        claims = imp.extract(item)["mcp"]
        self.assertEqual(len(claims["name"]), 100)
        fp = imp.capability_fingerprint(claims["capabilities"])
        self.assertLessEqual(len(fp.split(";")), 50)
        self.assertNotIn("x" * 101, fp)


class Sightings(unittest.TestCase):
    TOKENS = ["GPTBot", "Bytespider", "Applebot", "Applebot-Extended"]

    def test_longest_token_wins(self):
        self.assertEqual(imp.census_token_in("Mozilla/5.0 (Applebot-Extended/1.0)", self.TOKENS), "Applebot-Extended")
        self.assertIsNone(imp.census_token_in("curl/8.0", self.TOKENS))
        self.assertIsNone(imp.census_token_in(None, self.TOKENS))

    def test_reimporting_the_same_export_does_not_double_count(self):
        ext = [imp.extract(item(ua="Mozilla/5.0 Bytespider; spider-feedback@bytedance.com"))]
        s = {}
        self.assertEqual(imp.record_sightings(s, self.TOKENS, ext), 1)
        self.assertEqual(imp.record_sightings(s, self.TOKENS, ext), 0)
        self.assertEqual(s["entries"]["Bytespider"]["count"], 1)
        self.assertEqual(s["entries"]["Bytespider"]["last_seen"], "2026-11-20")

    def test_sightings_hold_no_ip_or_hostname(self):
        ext = [imp.extract(item(ua="Mozilla/5.0 Bytespider"))]
        s = {}
        imp.record_sightings(s, self.TOKENS, ext)
        blob = json.dumps(s)
        self.assertNotIn("203.0.113.77", blob)
        self.assertNotIn("crawl-77", blob)


if __name__ == "__main__":
    unittest.main()
