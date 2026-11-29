#!/usr/bin/env python3
"""Capture-harness driver for Python clients.

Usage: py_client.py CLIENT_ID URL OUTDIR N
Makes N GET requests to URL with the named client's DEFAULT configuration (no
User-Agent or header overrides: the point is to measure what the client sends
by itself) and writes each response body to OUTDIR/<i>.json. Prints one JSON
line on stdout: {"version": ..., "runtime": ...}.
"""
import importlib.metadata as md
import json
import platform
import sys
from pathlib import Path

client_id, url, outdir, n = sys.argv[1], sys.argv[2], Path(sys.argv[3]), int(sys.argv[4])
base = url.rsplit("/fingerprint", 1)[0]  # .../api/v1, the SDK base URL
PLACEHOLDER_KEY = "harness-placeholder-not-a-real-key"


def save(i, body):
    (outdir / f"{i}.json").write_bytes(body if isinstance(body, bytes) else body.encode())


def do_requests():
    import requests
    for i in range(1, n + 1):
        save(i, requests.get(url, timeout=30).content)
    return md.version("requests")


def do_httpx():
    import httpx
    with httpx.Client(timeout=30) as c:
        for i in range(1, n + 1):
            save(i, c.get(url).content)
    return md.version("httpx")


def do_aiohttp():
    import asyncio
    import aiohttp

    async def go():
        async with aiohttp.ClientSession() as s:
            for i in range(1, n + 1):
                async with s.get(url) as r:
                    save(i, await r.read())
    asyncio.run(go())
    return md.version("aiohttp")


def _sdk_get(client, response_cls=None):
    if response_cls is None:
        import httpx
        response_cls = httpx.Response
    for i in range(1, n + 1):
        save(i, client.get("/fingerprint", cast_to=response_cls).content)


def do_openai():
    from openai import OpenAI
    _sdk_get(OpenAI(api_key=PLACEHOLDER_KEY, base_url=base, max_retries=0))
    return md.version("openai")


def do_anthropic():
    from anthropic import Anthropic
    try:  # anthropic 2.x returns raw responses as httpx2.Response
        import httpx2 as response_module
    except ImportError:
        import httpx as response_module
    _sdk_get(Anthropic(api_key=PLACEHOLDER_KEY, base_url=base, max_retries=0), response_module.Response)
    return md.version("anthropic")


def do_langchain():
    from langchain_openai import ChatOpenAI
    llm = ChatOpenAI(model="harness", api_key=PLACEHOLDER_KEY, base_url=base, max_retries=0)
    _sdk_get(llm.root_client)
    return md.version("langchain-openai")


def do_llamaindex():
    from llama_index.llms.openai import OpenAI as LIOpenAI
    llm = LIOpenAI(api_key=PLACEHOLDER_KEY, api_base=base, max_retries=0)
    _sdk_get(llm._get_client())
    return md.version("llama-index-llms-openai")


DRIVERS = {
    "stack-python-requests": do_requests,
    "stack-python-httpx": do_httpx,
    "stack-python-aiohttp": do_aiohttp,
    "sdk-openai-python": do_openai,
    "sdk-anthropic-python": do_anthropic,
    "sdk-langchain-python": do_langchain,
    "sdk-llamaindex-python": do_llamaindex,
}

if __name__ == "__main__":
    version = DRIVERS[client_id]()
    print(json.dumps({"version": version, "runtime": f"Python {platform.python_version()}"}))
