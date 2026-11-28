# Agent Fingerprints

An open dataset of fingerprints for AI agent traffic: user-agent patterns, published IP ranges, rDNS rules, TLS (JA4) and HTTP/2 fingerprints, Web Bot Auth signing, and MCP client identity.

Each record keeps declared identity (what the operator publishes) separate from observed identity (what is seen on the wire), with a verification tier and sources for every claim. Records never silently merge the two.

## Coverage

Initial release: OpenAI (GPTBot, ChatGPT-User, OAI-SearchBot) and Anthropic (ClaudeBot, Claude-User). More operators are added as their records are verified.

## Use

- `data/agents.json` is the dataset.
- `schema/agent.schema.json` is the format (JSON Schema, draft 2020-12).
- Validate the data: `python3 tools/validate.py`
- Browse it as a page: `docs/preview.html` (regenerate with `python3 tools/build_preview.py`)
- Import observed captures from a plzbot.me admin export: `python3 tools/import_plzbot.py <export.json>` (add `--dry-run` to preview the merge; visitor IPs in the export are never read or stored)

## License

MIT
