"""The capture harness client matrix: what each client is, and how it becomes a record.

Shared by tools/capture_harness.py (which runs the clients) and
tools/promote_captures.py (which turns reviewed captures into records).

Categories (see README):
  automation-stack    generic HTTP clients, CLIs and headless browsers that
                      scripts and agents are built on
  framework-identity  AI SDKs and frameworks whose own headers identify them

Each entry:
  id            record id, a wire identity slug (stack-* or sdk-*)
  name          display name
  category      one of the two above
  operator      (name, url) of whoever maintains the client
  purpose       one sentence for the record
  ua_pattern    token-anchored regex for the User-Agent the client sends by
                default, or None when the client sends no User-Agent (or
                sends a stock one, see stock_ua)
  stock_ua      set when the client sends the same User-Agent as the ordinary
                browser it is built on. Its record claims no UA pattern, since
                any pattern would match every real user of that browser; it is
                identified by its JA4 and HTTP/2 fingerprint, and the observed
                User-Agent is kept as a note
  runner        which snippet drives it (py / node / go / java / curl / browser)
  via           set when the client is captured through its underlying HTTP
                client because the framework cannot be pointed at a fingerprint
                endpoint directly; the record says so
"""

CAT_STACK = "automation-stack"
CAT_SDK = "framework-identity"

MATRIX = [
    # --- generic HTTP clients -------------------------------------------------
    dict(id="stack-curl", name="curl", category=CAT_STACK, runner="curl",
         operator=("curl project", "https://curl.se"),
         purpose="Command-line HTTP client; the default for shell scripts and many agent tool wrappers.",
         ua_pattern=r"curl/\d+\.\d+\.\d+"),
    dict(id="stack-python-requests", name="Python requests", category=CAT_STACK, runner="py",
         operator=("Python Software Foundation", "https://requests.readthedocs.io"),
         purpose="The most common Python HTTP library; the default fetch layer in countless agent tools.",
         ua_pattern=r"python-requests/\d+\.\d+\.\d+"),
    dict(id="stack-python-httpx", name="Python httpx", category=CAT_STACK, runner="py",
         operator=("Encode", "https://www.python-httpx.org"),
         purpose="Modern Python HTTP client and the transport underneath the OpenAI and Anthropic Python SDKs.",
         ua_pattern=r"python-httpx/\d+\.\d+\.\d+"),
    dict(id="stack-python-aiohttp", name="Python aiohttp", category=CAT_STACK, runner="py",
         operator=("aio-libs", "https://docs.aiohttp.org"),
         purpose="Async Python HTTP client used by async agent frameworks and crawlers.",
         ua_pattern=r"aiohttp/\d+\.\d+\.\d+"),
    dict(id="stack-node-fetch", name="Node.js fetch (undici)", category=CAT_STACK, runner="node",
         operator=("Node.js project", "https://nodejs.org"),
         purpose="The global fetch built into Node.js, backed by undici.",
         ua_pattern=r"^node$"),
    dict(id="stack-node-https", name="Node.js https module", category=CAT_STACK, runner="node",
         operator=("Node.js project", "https://nodejs.org"),
         purpose="Node.js's built-in https client. It sends no User-Agent unless the caller sets one.",
         ua_pattern=None),
    dict(id="stack-go-nethttp", name="Go net/http", category=CAT_STACK, runner="go",
         operator=("The Go Authors", "https://go.dev"),
         purpose="Go's standard-library HTTP client; common in crawlers and infrastructure tools.",
         ua_pattern=r"Go-http-client/\d+\.\d+"),
    dict(id="stack-java-httpclient", name="Java HttpClient", category=CAT_STACK, runner="java",
         operator=("OpenJDK", "https://openjdk.org"),
         purpose="The java.net.http client in the JDK; common in enterprise agent backends.",
         ua_pattern=r"Java-http-client/\d+(\.\d+)*"),
    dict(id="stack-playwright-chromium", name="Playwright Chromium (headless)", category=CAT_STACK, runner="browser",
         operator=("Microsoft", "https://playwright.dev"),
         purpose="Headless Chromium driven by Playwright; the engine under many browser agents.",
         ua_pattern=r"HeadlessChrome/\d+"),
    dict(id="stack-playwright-firefox", name="Playwright Firefox (headless)", category=CAT_STACK, runner="browser",
         operator=("Microsoft", "https://playwright.dev"),
         purpose="Headless Firefox driven by Playwright, using Playwright's patched Firefox build.",
         ua_pattern=None, stock_ua=True),
    dict(id="stack-playwright-webkit", name="Playwright WebKit (headless)", category=CAT_STACK, runner="browser",
         operator=("Microsoft", "https://playwright.dev"),
         purpose="Headless WebKit driven by Playwright, using Playwright's own WebKit build.",
         ua_pattern=None, stock_ua=True),
    # --- AI SDKs and frameworks ----------------------------------------------
    dict(id="sdk-openai-python", name="OpenAI Python SDK", category=CAT_SDK, runner="py",
         operator=("OpenAI", "https://openai.com"),
         purpose="Official OpenAI SDK for Python. Identifies itself with its own User-Agent and x-stainless-* headers.",
         ua_pattern=r"OpenAI/Python \d+\.\d+\.\d+"),
    dict(id="sdk-anthropic-python", name="Anthropic Python SDK", category=CAT_SDK, runner="py",
         operator=("Anthropic", "https://www.anthropic.com"),
         purpose="Official Anthropic SDK for Python. Identifies itself with its own User-Agent and x-stainless-* headers.",
         ua_pattern=r"Anthropic/Python \d+\.\d+\.\d+"),
    dict(id="sdk-openai-node", name="OpenAI Node SDK", category=CAT_SDK, runner="node",
         operator=("OpenAI", "https://openai.com"),
         purpose="Official OpenAI SDK for Node.js and TypeScript.",
         ua_pattern=r"OpenAI/JS \d+\.\d+\.\d+"),
    dict(id="sdk-anthropic-node", name="Anthropic TypeScript SDK", category=CAT_SDK, runner="node",
         operator=("Anthropic", "https://www.anthropic.com"),
         purpose="Official Anthropic SDK for Node.js and TypeScript.",
         ua_pattern=r"Anthropic/JS \d+\.\d+\.\d+"),
    dict(id="sdk-langchain-python", name="LangChain (Python, langchain-openai)", category=CAT_SDK, runner="py",
         operator=("LangChain", "https://www.langchain.com"),
         purpose="LangChain's OpenAI integration. Its HTTP traffic is the OpenAI Python SDK's.",
         ua_pattern=r"OpenAI/Python \d+\.\d+\.\d+",
         via="the openai SDK client that langchain-openai builds (root_client), because a chat model cannot be pointed at a fingerprint endpoint"),
    dict(id="sdk-llamaindex-python", name="LlamaIndex (Python, llama-index-llms-openai)", category=CAT_SDK, runner="py",
         operator=("LlamaIndex", "https://www.llamaindex.ai"),
         purpose="LlamaIndex's OpenAI integration. Its HTTP traffic is the OpenAI Python SDK's.",
         ua_pattern=r"OpenAI/Python \d+\.\d+\.\d+",
         via="the openai SDK client that llama-index-llms-openai builds, because an LLM class cannot be pointed at a fingerprint endpoint"),
]

BY_ID = {c["id"]: c for c in MATRIX}
