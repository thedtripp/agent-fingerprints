# Contributing

Corrections and new records are welcome. This page explains what evidence a change needs, how to make it, and how to check it before you open a pull request.

## The bar is sources

Every fact in a record must be citable. Downstream services use this dataset to decide whether a request really comes from the agent it claims to be. A wrong IP feed or a too-broad user-agent pattern can get a genuine crawler blocked, or let an impostor through.

| What you are adding | Evidence it needs |
| --- | --- |
| A user agent (`identity.user_agents`) | The operator's own documentation of the string, linked in `source`, with at least one real sample. |
| An IP feed (`identity.ip_ranges.feed_url`) | A machine-readable list of ranges the operator publishes for this agent. A blog post listing addresses, or ranges collected from your own logs, is not a feed. |
| Reverse-DNS rules (`identity.rdns.suffixes`) | The operator's documentation saying that a reverse lookup ending in that domain identifies the agent. |
| Web Bot Auth (`identity.web_bot_auth`) | The operator's documentation, or its live key directory. |
| Observed data (TLS fingerprints, headers, MCP handshakes) | A capture: a plzbot export (`tools/import_plzbot.py`) or the capture harness (`tools/capture_harness.py`). Say how and when it was captured. |
| A verification tier | Follows from the evidence above. `vendor-verified` needs a check the operator publishes. |

If an agent can't be sourced yet, it stays in the census (`data/census.json`) until it can. Claude-SearchBot, for example, is documented but has no published user-agent string, so it waits there.

Two records from the initial release, ClaudeBot and Claude-User, predate this rule: Anthropic names both bots but publishes neither full user-agent string. Their `source` says so in place of a link. Don't add new records this way; if you find a source for either string, please send it.

**Never submit raw visitor IP addresses or hostnames.** Submit fingerprints and counts only. The import tools never read them, and a pull request that contains them will be closed.

## Setup

Python 3.11 or later:

```sh
git clone https://github.com/thedtripp/agent-fingerprints.git
cd agent-fingerprints
pip install -r requirements.txt
python3 tools/validate.py
python3 -m unittest discover -s tests
```

Both commands should pass on a fresh clone.

## Adding or correcting a record

1. **Find the record, or start from a similar one.** Records live in `data/agents.json`, a single JSON array. Copy a record of the same kind:
   - GPTBot (`openai-gptbot`): a crawler with an IP feed.
   - Applebot (`apple-applebot`): a feed plus reverse DNS.
   - YandexBot (`yandex-yandexbot`): reverse DNS only.
   - ChatGPT Agent (`openai-chatgpt-agent`): Web Bot Auth.

   `schema/agent.schema.json` describes every field.
2. **Fill in the identity.**
   - **ID:** lowercase `operator-agent`, unique, and never changed once published.
   - **User-agent patterns:** case-insensitive regular expressions in RE2 syntax (no lookarounds or backreferences). Keep them as narrow as the documentation allows. A pattern must match every sample in its own entry, and must not match a sample that belongs to another record. If a different client reuses the token (for example, iMessage link previews carry `facebookexternalhit`), add an `excludes` pattern rather than widening the claim.
   - **Sources:** list every page you relied on in `sources`, and in each user agent's `source`.
   - **`verification_use`:** write one sentence that says exactly what passing the check proves.
3. **Dates.**
   - `first_seen` is the date the record was added.
   - Set `last_verified` (on the record and on each user agent) only when a person has re-read the vendor's documentation.
   - Never edit `checked_on` by hand: `snapshot_feeds.py` sets it.
4. **IP feeds.**
   - Set `feed_url`. Leave the snapshot and history to the tool:

     ```sh
     python3 tools/snapshot_feeds.py
     ```

     It fetches every feed, writes `data/ip-snapshots/<id>-<date>.json` for yours, points `snapshot_file` at that file, and records it in `data/ip-history.json`. Older snapshot files are never deleted.
   - If the feed covers more than this agent, say so in `verification.attribution`. Use `operator-network` for the operator's whole network, and `operator-customer` for infrastructure that sends requests on customers' behalf.
5. **Disagreements.** If what you observed contradicts what the vendor documents, record it in `declared_vs_observed.discrepancies`. Do not change the declared data to match the observation.
6. **Write the file in canonical format.** Use 2-space indentation, sorted keys and a trailing newline, so diffs stay minimal:

   ```sh
   python3 -c "import json; p='data/agents.json'; d=json.load(open(p)); open(p,'w').write(json.dumps(d, indent=2, sort_keys=True) + '\n')"
   ```

7. **Regenerate the pages.** CI fails if `docs/` is out of date:

   ```sh
   python3 tools/build_preview.py
   python3 tools/build_agentdex.py
   ```

8. **Check everything:**

   ```sh
   python3 tools/validate.py
   python3 -m unittest discover -s tests
   ```

   The validator checks:
   - the schema and the canonical format;
   - that every date is a real calendar date;
   - that every pattern compiles in RE2 and matches its samples, and no exclusion matches them;
   - that no sample is claimed by two records;
   - that every feed has a snapshot on disk and agrees with the feed history;
   - that each tier is backed by a method;
   - that the TLS capture status agrees with the data.

   Its messages say what to fix.
9. **Update the README's Coverage section** if the counts changed.

## The pull request

- Make one change per pull request: one new agent, or one correction.
- In the description, link the sources and say what you checked. If you dropped something because it could not be sourced, say that as well.
- CI runs the validator, the tests, and the check that `docs/` is up to date. It must be green before merge.
- Maintainers merge. Nothing reaches `main` without review.

## Feed refreshes

You don't need to refresh feeds by hand. Every day the `Refresh IP feeds` workflow adds any feed changes to one open pull request (see the README, "Feed refresh"). If you notice that a feed has moved or disappeared, open an issue or a pull request that changes `feed_url`, and link the vendor's announcement.

## Code changes to the tools

Tools are in `tools/` and tests in `tests/`, using the standard library `unittest`. A change to a tool comes with a test, and a change to the validator with a test that the bad case now fails. Keep the dataset's file formats stable: other projects read them.

## License

By contributing, you agree that your contribution is licensed under the MIT License (see [LICENSE](LICENSE)).
