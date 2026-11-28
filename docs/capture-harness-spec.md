# Capture harness — spec (TODO, not built)

Purpose: drive every client stack we can control through plzbot.me once, so the
dataset gets measured TLS (JA4), HTTP/2, header, and user-agent records for the
stacks agents are actually built on. Crawlers and user-triggered fetchers cannot
be driven this way; they are captured organically and through the admin export.

## How it works

1. A runner walks the client matrix below. Each client makes 3 requests to
   `https://plzbot.me.ddtripp.com/api/v1/fingerprint`. Browser-class clients
   also load the public page once so browser signals are stored.
2. plzbot stores each visit as a fingerprint document (existing behavior).
3. Daniel exports the admin JSON; `tools/import_plzbot.py` merges observed
   signals into matching dataset records. Clients with no record yet land in
   `docs/import-candidates.json` for review; the harness never auto-creates
   dataset records.

## Client matrix (v1)

- Generic HTTP: curl, Python requests, Python httpx, Go stdlib, Node fetch
  (undici), Node https, Java HttpClient.
- SDKs: openai-python, anthropic-python, @openai/node, LangChain (Python),
  LlamaIndex (Python). Where an SDK allows a base URL override, point it at the
  fingerprint endpoint's host and capture the request it makes; where it does
  not, capture its underlying HTTP client instead and say so in the record.
- Browsers: Playwright Chromium, Firefox, WebKit (the plzbot integration tests
  already drive these; reuse that setup).

Pin every client's version in the run manifest. A fingerprint without a client
version is not a usable record.

## Rules

- Output records are category `framework-identity` or `automation-stack`, one
  per distinct wire identity (SDK + runtime), following the dataset spec.
- Observed data only. Nothing from a harness run may overwrite a declared
  field.
- No visitor IPs or hostnames leave plzbot. The importer already enforces
  this; the harness adds nothing that weakens it.
- A run is finished when every matrix client has a stored fingerprint, the
  export has been imported, and `tools/validate.py` passes on the result.

## Out of scope for v1

- MCP clients (they connect to MCP servers, not web pages; separate honeypot).
- Browser agents (ChatGPT agent mode, Claude for Chrome, Browser Use). These
  get driven by hand through real tasks, not by this runner.
- Scheduling. Runs are manual until the matrix is stable.
