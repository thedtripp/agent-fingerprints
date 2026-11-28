# TODO

- [ ] Agentdex (Daniel's idea, Nov 28, 2026): a Pokedex-style progress page
  for agent collecting. Crawlers cannot be summoned, only encountered, so
  track each census agent as **known** (in the census, never seen),
  **seen** (spotted in plzbot captures or logs), or **caught** (a complete
  verified record in the dataset). Show progress as N of ~230 caught, with
  per-category completion and a recently-seen list fed by admin exports.
  Fun on the surface, and underneath it is the dataset's coverage dashboard.

- [ ] Build the capture harness (`docs/capture-harness-spec.md`): drive the
  client matrix through plzbot.me and import the captured fingerprints.
- [ ] Push the 6 staged verified records (PerplexityBot, Perplexity-User,
  CCBot, Applebot, MistralAI-User, DuckAssistBot) as the second dataset drop.
- [ ] Flip this repo public and enable GitHub Pages on `docs/` once Daniel
  approves the contents.
- [ ] First real plzbot admin export: import observed JA4s (ChatGPT-User is
  already captured) and review the diff.
