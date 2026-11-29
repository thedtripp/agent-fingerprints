#!/usr/bin/env python3
"""Build data/census.json: the list of AI agents the Agentdex tracks.

The census is the denominator: every agent we know exists, whether or not the
dataset holds a verified record for it yet. It is seeded from the community
list at https://github.com/ai-robots-txt/ai.robots.txt (MIT License, copyright
(c) 2024 ai.robots.txt) and keeps only a token, an operator and a function
for each entry. A census entry is a claim that an agent exists, not evidence;
evidence lives in data/agents.json.

Usage:
  python3 tools/import_census.py [--from FILE_OR_URL] [--date YYYY-MM-DD]
Re-running refreshes the list. Entries are never deleted silently: tokens that
disappeared upstream are kept and marked "retired_upstream": true.
"""

import argparse
import datetime
import json
import re
import sys
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "data" / "census.json"
UPSTREAM = "https://raw.githubusercontent.com/ai-robots-txt/ai.robots.txt/main/robots.json"
NOTICE = ("Seeded from ai-robots-txt/ai.robots.txt, MIT License, Copyright (c) 2024 ai.robots.txt. "
          "A census entry says an agent is reported to exist; it is not evidence about the agent.")
UNKNOWN_OPERATOR = {"", "not applicable", "unclear at this time", "unknown", "n/a", "undocumented"}


def strip_markdown(text):
    return re.sub(r"\[([^\]]+)\]\([^)]*\)", r"\1", text or "").strip().rstrip(".").strip()


STANDARD = ["AI Assistants", "AI Agents", "AI Coding Agents", "AI Search Crawlers",
            "AI Data Scrapers", "AI Data Providers", "Undocumented AI Agents"]
_STANDARD_BY_LOWER = {name.lower(): name for name in STANDARD}


def normalize_function(raw):
    """Map upstream's free-form function text onto a small fixed set of categories.

    Returns (category, original_text_or_None). Anything that is not already a
    standard category is classified by keyword and keeps its original text.
    """
    key = raw.lower().rstrip(".")
    if key in _STANDARD_BY_LOWER:
        return _STANDARD_BY_LOWER[key], None
    if key in ("ai data scraper", "ai data scrapers"):
        return "AI Data Scrapers", None
    if re.search(r"search|answers? to (user )?quer|index", key):
        return "AI Search Crawlers", raw
    if re.search(r"user prompt|user-initiated|takes action|assistant|chat", key):
        return "AI Assistants", raw
    if re.search(r"train|scrap|dataset|collect|crawl|extract|data|corpus|llm|machine learning|sold", key):
        return "AI Data Scrapers", raw
    return "Other", raw


def load(src):
    if re.match(r"https?://", src):
        req = urllib.request.Request(src, headers={"User-Agent": "agent-fingerprints-dataset/1.0 (census import)"})
        return json.loads(urllib.request.urlopen(req, timeout=30).read())
    return json.loads(Path(src).read_text())


def build(upstream, previous, today):
    entries = {}
    for token, info in upstream.items():
        if token.startswith("__") or not isinstance(info, dict):
            continue  # policy tokens, not agents
        operator = strip_markdown(info.get("operator"))
        function, note = normalize_function(strip_markdown(info.get("function")) or "Other")
        entries[token] = {
            "token": token,
            "operator": None if operator.lower() in UNKNOWN_OPERATOR else operator,
            "function": function,
        }
        if note:
            entries[token]["function_note"] = note[:300]
    for old in previous:
        if old["token"] not in entries:
            entries[old["token"]] = {**old, "retired_upstream": True}
    return sorted(entries.values(), key=lambda e: e["token"].lower())


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--from", dest="src", default=UPSTREAM)
    ap.add_argument("--date", default=datetime.date.today().isoformat())
    args = ap.parse_args()
    previous = json.loads(OUT.read_text())["entries"] if OUT.exists() else []
    entries = build(load(args.src), previous, args.date)
    doc = {"notice": NOTICE, "source": args.src, "retrieved": args.date, "entries": entries}
    OUT.write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n")
    print(f"wrote {OUT}: {len(entries)} entries")
    return 0


if __name__ == "__main__":
    sys.exit(main())
