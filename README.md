# Agent Fingerprints

An open dataset of fingerprints for AI agent traffic. One record per agent, joining every public signal that identifies it: user-agent patterns, published IP ranges and rDNS rules, header behavior, TLS (JA4) and HTTP/2 fingerprints, Web Bot Auth signing, and MCP client identity.

## Why this exists

When an AI agent calls your API, fetches your site, or connects to your MCP server, it makes claims about who it is. A user-agent string, an MCP `clientInfo` name, a signature header. Every one of those claims is cheap to fake, and until now there has been no single place to check them against: the user agents live in one vendor doc, the IP ranges in a JSON file on another site, the TLS fingerprints nowhere at all.

This dataset puts the signals for each agent in one record, with a source for every claim, so a claim can be checked instead of trusted.

## What it is useful for

- **Identifying traffic.** You run an API, a website, or an MCP server and want to know which agents are actually hitting it, in live traffic or in stored logs.
- **Catching impersonators.** A request that claims to be ChatGPT-User but arrives from outside OpenAI's published IP ranges, or with a TLS fingerprint that does not match, is not ChatGPT-User. The record gives you both halves of that check.
- **Access decisions.** Verified agents get one policy, unverified claimants get another, unknowns get a third. The verification tier on each record tells you how strong the evidence behind it is.
- **Measurement and research.** How many distinct agents are active, how their stacks change over time, and how often observed traffic disagrees with what operators declare.

## How a record is organized

Each record separates two kinds of identity, and never merges them:

- **Declared**: what the operator publishes. Documented user agents, official IP feeds, signing keys.
- **Observed**: what has actually been measured on the wire. Captured user agents, TLS and HTTP/2 fingerprints.

Every record carries a verification tier: `vendor-verified` (the vendor publishes a way to check, such as an IP feed or signing keys), `documented` (documented identity, no check published), `observed` (measured, not vendor-documented), `unverified` (third-party lists only), or `disputed` (vendor statements and observations conflict). Where declared and observed identity disagree, the record says so in its `declared_vs_observed` section instead of papering over it.

## How to use it

`data/agents.json` is the dataset. Take it and match locally; there is nothing to sign up for.

A typical check against one incoming request:

1. Match the user agent against the records' `user_agents` patterns. A match names a candidate agent, nothing more. User agents are trivially spoofed.
2. If the record has an IP feed, check the source IP against the current feed. Inside the feed, the claim is verified. Outside it, the request is a claimant, not the agent.
3. If the record has a captured JA4, compare it with the connection's TLS fingerprint. A mismatch means the client's stack is not the stack the real agent runs on.
4. For MCP connections, compare the handshake's `clientInfo` name and the client's advertised capabilities against the record's `mcp` section.

Supporting pieces in this repo:

- `schema/agent.schema.json` is the record format (JSON Schema, draft 2020-12). If you build tooling on the dataset, validate against it.
- `python3 tools/validate.py` checks the dataset itself: schema conformance, and that every user-agent pattern matches its own samples.
- `docs/preview.html` is the dataset as a browsable page, an index table plus one card per agent. Regenerate it with `python3 tools/build_preview.py`.
- `python3 tools/import_plzbot.py <export.json>` merges observed fingerprints captured by a [plzbot.me](https://github.com/thedtripp/plzbot.me) deployment into the dataset (add `--dry-run` to preview the merge). Visitor IP addresses in an export are never read or stored.

## Coverage

Current release: 21 records across 14 operators (OpenAI, Anthropic, Perplexity, Common Crawl, Apple, Mistral, DuckDuckGo, Google, Microsoft, Amazon, Yandex, Pinterest, Seznam.cz, Qwant), every one verifiable against a vendor-published IP feed or a documented reverse-DNS check today. More operators are added as their records are verified. A record only enters the dataset with citable sources; agents nobody can source stay out until someone can.

## Contributing

Corrections and new records are welcome. The bar is sources: a vendor page, a published feed, or capture evidence for observed data. Never submit raw visitor IP addresses; fingerprints and counts only.

## License

MIT
