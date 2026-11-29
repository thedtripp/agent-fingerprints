# TODO

- [ ] MCP honeypot (Daniel's original idea, clarified Nov 28, 2026): give
  plzbot an MCP server endpoint (streamable HTTP) so MCP clients connect to
  it and get fingerprinted. Log each initialize handshake (clientInfo name
  and version, advertised capabilities) plus the connection's TLS and header
  signals into plzbot's store; export and import like web captures. The
  server needs at least one genuinely useful free tool, or no client will
  ever connect. Serving dataset lookups over MCP is a separate, later idea
  and is not this item.

- [ ] Agentdex (Daniel's idea, Nov 28, 2026): a Pokedex-style progress page
  for agent collecting. Crawlers cannot be summoned, only encountered, so
  track each census agent as **known** (in the census, never seen),
  **seen** (spotted in plzbot captures or logs), or **caught** (a complete
  verified record in the dataset). Show progress as N of ~230 caught, with
  per-category completion and a recently-seen list fed by admin exports.
  Fun on the surface, and underneath it is the dataset's coverage dashboard.

- [ ] Build the capture harness (`docs/capture-harness-spec.md`): drive the
  client matrix through plzbot.me and import the captured fingerprints.
- [ ] First real plzbot admin export: import observed JA4s (ChatGPT-User is
  already captured) and review the diff.
