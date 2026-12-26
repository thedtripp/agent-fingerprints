<h1 align="center"><img src="docs/brand/readme-banner.svg" alt="Agent Fingerprints" width="560"></h1>

<div align="center">

[![Agents caught](docs/badge-caught.svg)](https://www.ddtripp.com/agent-fingerprints/agentdex.html)
[![CI](https://github.com/thedtripp/agent-fingerprints/actions/workflows/ci.yml/badge.svg)](https://github.com/thedtripp/agent-fingerprints/actions/workflows/ci.yml)
[![Records](docs/badge-records.svg)](https://www.ddtripp.com/agent-fingerprints/dataset.html)
[![License](docs/badge-license.svg)](LICENSE)

**[Website](https://www.ddtripp.com/agent-fingerprints/) · [Browse the dataset](https://www.ddtripp.com/agent-fingerprints/dataset.html) · [Agentdex](https://www.ddtripp.com/agent-fingerprints/agentdex.html) · [See what your own client reveals](https://www.ddtripp.com/plzbot.me/)**

</div>

An open dataset of fingerprints for AI agent traffic. One record per agent, joining the public signals that identify it: user-agent patterns, published IP ranges and rDNS rules, header behavior, TLS (JA4) and HTTP/2 fingerprints, and Web Bot Auth signing. Not every record has every signal: most vendor records have no TLS fingerprint yet (see [Coverage](#coverage)), and the schema has a section for MCP client identity that no record fills in yet.

## Why this exists

When an AI agent calls your API, fetches your site, or connects to your MCP server, it makes claims about who it is. A user-agent string, an MCP `clientInfo` name, a signature header. Every one of those claims is cheap to fake, and until now there has been no single place to check them against: the user agents live in one vendor doc, the IP ranges in a JSON file on another site, the TLS fingerprints nowhere at all.

This dataset puts the signals for each agent in one record, with a source for every claim, so a claim can be checked instead of trusted.

## What it is useful for

- **Identifying traffic.** You run an API, a website, or an MCP server and want to know which agents are actually hitting it, in live traffic or in stored logs.
- **Catching impersonators.** A request that claims to be ChatGPT-User but arrives from outside OpenAI's published IP ranges is very likely not ChatGPT-User. That is strong evidence, not certainty: a published list can lag behind the vendor's network. A TLS fingerprint that does not match only makes the claim doubtful, because agents change TLS stacks (ChatGPT-User's own record holds two JA4s).
- **Access decisions.** Verified agents get one policy, unverified claimants get another, unknowns get a third. The verification tier on each record tells you how strong the evidence behind it is.
- **Measurement and research.** How many distinct agents are active, how their stacks change over time, and how often observed traffic disagrees with what operators declare.

## How a record is organized

Each record separates two kinds of identity, and never merges them:

- **Declared**: what the operator publishes. Documented user agents, official IP feeds, signing keys.
- **Observed**: what has actually been measured on the wire. Captured user agents, TLS and HTTP/2 fingerprints.

Every record carries a verification tier: `vendor-verified` (the vendor publishes a way to check, such as an IP feed or signing keys), `documented` (documented identity, no check published), `observed` (measured, not vendor-documented), `unverified` (third-party lists only), or `disputed` (vendor statements and observations conflict). Where declared and observed identity disagree, the record says so in its `declared_vs_observed` section instead of papering over it. Some checks prove less than the agent's identity, and `verification.attribution` says so: `operator-network` means the list covers the operator's whole network (Meta's crawlers are checked against every route Meta announces), and `operator-customer` means the operator sends these requests on its customers' behalf (Google's APIs-Google, AppEngine-Google, Apps Script and Cloud Tasks fetchers), so a pass shows the request came through the operator's service for some customer, not which one. Absent means the check identifies the agent or a family of the operator's agents.

## How to use it

`data/agents.json` is the dataset. Take it and match locally; there is nothing to sign up for.

A typical check against one incoming request:

1. Match the user agent against the records' `user_agents` patterns (case-insensitively). A match names a candidate agent, nothing more. User agents are trivially spoofed. If the user agent also matches one of that entry's `excludes` patterns, it is not that agent: for example, Apple's iMessage link previews carry Meta's `facebookexternalhit` token but come from users' own devices.
2. If the record has an IP feed, check the source IP against the current feed. Inside the feed, the claim is verified. Outside it, the claim is unverified and probably false.
3. If the record has a captured JA4, compare it with the connection's TLS fingerprint. A mismatch means the client's stack is not one captured from the agent so far. Treat it as a reason for doubt, not proof: agents change TLS stacks.
4. For MCP connections, the schema has an `mcp` section for the handshake's `clientInfo` name and the client's advertised capabilities, but no record has one yet, so there is nothing to compare against today.

Supporting pieces in this repo:

- `schema/agent.schema.json` is the record format (JSON Schema, draft 2020-12). If you build tooling on the dataset, validate against it.
- `python3 tools/validate.py` checks the dataset itself: schema conformance, canonical file format, that every user-agent pattern matches at least one real sample and no exclusion matches one, that every IP feed has a snapshot on disk, and that TLS capture status agrees with the data. CI runs it, plus `python3 -m unittest discover -s tests`, on every push.
- `data/ip-snapshots/` holds each IP feed verbatim as of a date, so a claim can be checked against the feed as it was. Meta publishes no crawler feed, so its snapshots hold the prefixes Meta's network (AS32934) announces, taken from RIPEstat and stored in the same shape as the vendor feeds. `python3 tools/snapshot_feeds.py` refreshes them and reports drift; it never edits `last_verified`, because a fetched feed is not a human re-reading the vendor's docs. A new file is written only when a feed's prefixes change, and older files are never deleted.
- `data/ip-history.json` is the dated history of every feed: per record, each snapshot file in order, the date its prefixes were first seen, and every date they were confirmed against the live feed (`ip_ranges.checked_on` in `agents.json` is the latest). A consumer judging a request made in the past uses it to find the prefixes that could have been in effect then: between the last confirmation of one snapshot and the first sighting of the next, either may have been live. History starts on 2026-11-28 (2026-12-05 for Meta); the 2026-11-28 to 2026-12-04 entries were reconstructed from this repository's git history. `tools/validate.py` checks that it agrees with `agents.json` and the files on disk.
- `docs/index.html` is the [landing page](https://www.ddtripp.com/agent-fingerprints/). `docs/dataset.html` is the [dataset as a browsable page](https://www.ddtripp.com/agent-fingerprints/dataset.html), an index table plus one card per agent; regenerate it with `python3 tools/build_preview.py`.
- `docs/agentdex.html` is the [coverage dashboard](https://www.ddtripp.com/agent-fingerprints/agentdex.html) (see below). Regenerate it with `python3 tools/build_agentdex.py`.
- `python3 tools/import_plzbot.py <export.json>` merges observed fingerprints captured by a [plzbot.me](https://github.com/thedtripp/plzbot.me) deployment into the dataset (add `--dry-run` to preview the merge). It also reads MCP `initialize` handshakes into a record's `mcp` section (`--create-mcp-clients` adds records for MCP clients not yet in the dataset) and tallies census sightings. A capture is credited to an agent with a published IP feed only when the visit's address is in that feed, so a user agent alone cannot attach a fingerprint to a vendor's record. Visitor addresses are read for that check only; addresses and hostnames are never stored.
- `python3 tools/capture_harness.py` drives a matrix of HTTP clients and AI SDKs (curl, Python requests/httpx/aiohttp, Node fetch/https, Go, Java, Playwright Chromium, Firefox and WebKit, and the OpenAI, Anthropic, LangChain and LlamaIndex SDKs) through a plzbot fingerprint endpoint and writes summaries only. The dataset's own captures go through the maintainer's deployment, `https://plzbot.me.ddtripp.com/api/v1/fingerprint`; contributors should point `--url` at a deployment they run. `python3 tools/promote_captures.py <manifest>` turns a reviewed manifest into `automation-stack` and `framework-identity` records, each pinned to the client version that produced it. Run `--list` for the matrix.

## Agentdex

Crawlers cannot be summoned, only encountered, so the [Agentdex](https://www.ddtripp.com/agent-fingerprints/agentdex.html) (`docs/agentdex.html`) tracks every agent in the census (`data/census.json`, seeded from the MIT-licensed [ai.robots.txt](https://github.com/ai-robots-txt/ai.robots.txt) list; a census entry says an agent is reported to exist, not that anything is known about it) as **known** (in the census, never seen), **seen** (spotted in plzbot captures, or a record exists but is incomplete) or **caught** (a complete, sourced record: a verified tier, a user-agent sample, and a way to verify a claim). It is the dataset's coverage dashboard.

## Coverage

Current release: 110 records from 32 operators. Ninety-three are vendor crawlers, fetchers and robots.txt tokens (OpenAI, Anthropic, Google, Microsoft, Amazon, Perplexity, Common Crawl, Apple, Mistral, DuckDuckGo, Meta, Yandex, Pinterest, Seznam, Baidu, Huawei, You.com, Cloudflare, Naver, Ahrefs, Qwant, Coc Coc, DataForSEO), 60 of them verifiable against a published IP feed with a dated snapshot of it, five (Meta's) against the routes Meta's network announces, which Meta's documentation names as its IP addresses in place of a crawler feed, twenty-one (twelve of Yandex's robots, two of Coc Coc's, DataForSEO's bot, Pinterest, Baidu, Huawei, and Microsoft's AdIdxBot, MicrosoftPreview and BingVideoPreview) by forward-confirmed reverse DNS only, one (You.com's YouBot) by its Web Bot Auth signature or forward-confirmed reverse DNS, and two (OpenAI's ChatGPT Agent and the crawl endpoint of Cloudflare's Browser Run) by a Web Bot Auth signature only. The other seventeen are HTTP clients, headless browsers and AI SDKs measured by the capture harness, with a JA4 and the client version that produced it. Playwright's Firefox and WebKit send the same User-Agent as the ordinary browser, so their records claim no User-Agent pattern; their JA4 shows a request really runs that browser engine, not that it is automated. Nine of the ninety-three vendor records (GPTBot, ChatGPT-User, Googlebot, GoogleOther, AppEngine-Google, Bingbot, Meta-ExternalAgent, Baiduspider, Claude Code) have a captured TLS fingerprint, which only arrives from organic traffic through a plzbot export; for an agent with a published IP feed, a capture is credited only when the request came from an address in it. The other eighty-four are still waiting for one. No record has MCP client identity yet. Two things the harness measured are worth knowing: a JA4 identifies the runtime's TLS stack, not the SDK on top of it (all the Python clients but `requests` share one; Node's `fetch` and both Node SDKs share another), and several SDKs are wire-identical to each other, which each affected record states.

A record only enters the dataset with citable sources; agents nobody can source stay out until someone can. Claude-SearchBot, for example, is documented by Anthropic but without a published user-agent string, so it waits in the census.

## Feed refresh

Every day the `Refresh IP feeds` workflow (`.github/workflows/refresh-feeds.yml`, also runnable by hand from the Actions tab) runs `tools/snapshot_feeds.py`, rebuilds `docs/`, runs `tools/validate.py` and the tests, and opens a pull request on the `feeds/refresh` branch. While that pull request is open, each run adds its day to it, so waiting to merge loses no confirmation or snapshot. It lists which feeds changed their prefixes and which were only re-confirmed (`checked_on` moved). Nothing reaches `main` until a maintainer merges it, and merging also updates the Pages site.

If any feed cannot be fetched or parsed (after two retries), the workflow fails, GitHub emails the repository owner, and no pull request is opened, so a refresh never silently drops a feed. The same happens when a feed loses more than 25% of its snapshot's prefixes, or all of them: a vendor that answers with part of its list must not replace a good snapshot. The failed run names each feed in its error annotations and job summary. Run `python3 tools/snapshot_feeds.py --dry-run` locally to see which feed is failing.

If a vendor really did withdraw that many ranges, check its feed, then run the workflow by hand (Actions > Refresh IP feeds > Run workflow) with **allow_large_drop** ticked. The pull request marks every feed that lost more than 25%. Locally, `python3 tools/snapshot_feeds.py --max-drop 1` does the same. An empty feed fails either way.

Maintainers:

- Merge the refresh pull request when convenient, about once a week: until then, `main` has the older `checked_on` dates. Closing it unmerged discards the days it holds, and the next run starts again from `main`. If its history contradicts `main`'s about a day, the run fails and leaves the branch as it was: merge the pull request, resolving the conflict, or close it. CI does not run on pull requests opened by GitHub Actions, so the workflow runs the same checks itself. To run CI on the pull request anyway, close and reopen it.
- Enable Settings > Actions > General > Workflow permissions > "Allow GitHub Actions to create and approve pull requests". Without it, the workflow cannot open the pull request.
- GitHub disables scheduled workflows in a public repository after 60 days without activity. Merging the refresh pull request counts as activity.

## Stale records

A record is stale once its `last_verified` date is more than 90 days old. Every Monday the `Stale records` workflow (`.github/workflows/stale-records.yml`, also runnable by hand) runs `tools/stale_report.py` and keeps one issue, labelled `stale-records`, listing the records that are stale or will be within 30 days, grouped by the date they go stale. It comments on the issue when more records go stale, and closes it when none are left. The workflow can't write to the repository, so it never changes `last_verified`: a person sets that after re-reading the vendor's documentation. Run `python3 tools/stale_report.py --today YYYY-MM-DD` locally to see what will be due on a given date.

## Contributing

Corrections and new records are welcome. The bar is sources: a vendor page, a published feed, or capture evidence for observed data. Never submit raw visitor IP addresses; fingerprints and counts only. [CONTRIBUTING.md](CONTRIBUTING.md) explains the evidence each field needs, how to add or correct a record step by step, and the checks to run before opening a pull request.

## License

MIT
