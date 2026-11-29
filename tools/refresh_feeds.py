#!/usr/bin/env python3
"""Refresh vendor IP-feed snapshots and report prefix changes.

For every record in data/agents.json with a non-null
identity.ip_ranges.feed_url, fetch the vendor's published feed, extract
the set of IP prefixes, and compare it with the record's current
snapshot file in data/ip-snapshots/:

  - identical  -> record left alone
  - different  -> a new snapshot data/ip-snapshots/<id>-<today>.json is
                  written, the record's snapshot_file pointer and
                  last_verified move to today, and the added/removed
                  prefixes are reported
  - no feed    -> skipped (the record is verified by reverse DNS only)

Feed shapes handled:
  - JSON feeds in the Google/OpenAI style:
    {"prefixes": [{"ipv4Prefix": ...}, {"ipv6Prefix": ...}], ...}
  - Any other JSON whose values contain CIDR strings or bare IPs
    (flat lists, per-family lists, {"prefix": ...} entries, ...);
    extraction walks the parsed document and collects every string
    that parses as an IP network.
  - HTML pages with the JSON embedded in a <pre><code> block (the
    Amazonbot documentation pages); the block's JSON is extracted and
    treated like a JSON feed, and stored verbatim as the snapshot,
    matching how the existing Amazon snapshots were produced.

For plain JSON feeds the snapshot stores the response body verbatim,
matching the existing snapshots. Prefixes are normalized for comparison
(bare IPs gain /32 or /128; networks are canonicalized via ipaddress),
so purely cosmetic feed changes do not register as diffs.

Only published feed prefixes and dates are ever stored.

Usage:
  python3 tools/refresh_feeds.py [--dry-run] [--repo PATH]

Exit codes: 0 = success, no changes (or changes written cleanly);
2 = dry-run only, changes found; 1 = any fetch/parse failure, or the
updated dataset failed tools/validate.py (in which case agents.json is
not overwritten).
"""

import argparse
import copy
import html
import ipaddress
import json
import re
import subprocess
import sys
import tempfile
import urllib.request
from datetime import date
from pathlib import Path

USER_AGENT = "agent-fingerprints refresh_feeds.py (dataset maintenance)"
FETCH_TIMEOUT = 30  # seconds
MAX_LISTED_DIFF = 25  # per side; longer diffs are reported as counts only


# --------------------------------------------------------------------------
# Prefix extraction
# --------------------------------------------------------------------------

def canonical_prefix(value):
    """Normalize one feed value to a canonical CIDR string, or None.

    Bare IPs become /32 (IPv4) or /128 (IPv6) networks. Values that do
    not parse as an IP network at all return None.
    """
    if not isinstance(value, str):
        return None
    text = value.strip()
    if not text or ("." not in text and ":" not in text):
        return None
    candidate = text
    if "/" not in candidate:
        candidate += "/128" if ":" in candidate else "/32"
    try:
        return str(ipaddress.ip_network(candidate, strict=True))
    except ValueError:
        return None


def prefixes_from_json(data):
    """Collect every IP-network string anywhere in a parsed JSON doc."""
    found = set()
    if isinstance(data, dict):
        for value in data.values():
            found |= prefixes_from_json(value)
    elif isinstance(data, list):
        for value in data:
            found |= prefixes_from_json(value)
    elif isinstance(data, str):
        prefix = canonical_prefix(data)
        if prefix:
            found.add(prefix)
    return found


def extract_feed(body):
    """Extract (prefix_set, snapshot_text) from a fetched feed body.

    Tries a straight JSON parse first; if that fails, treats the body
    as an HTML page and looks for a JSON document embedded in a
    <pre><code> block. Raises ValueError if neither yields prefixes.
    """
    try:
        data = json.loads(body)
    except json.JSONDecodeError:
        data = None
    if data is not None:
        prefixes = prefixes_from_json(data)
        if prefixes:
            return prefixes, body
        raise ValueError("JSON parsed but contains no IP prefixes")

    for block in re.findall(r"<pre><code[^>]*>(.*?)</code></pre>", body,
                            re.DOTALL):
        text = html.unescape(block).strip()
        try:
            data = json.loads(text)
        except json.JSONDecodeError:
            continue
        prefixes = prefixes_from_json(data)
        if prefixes:
            return prefixes, text + "\n"
    raise ValueError("no parseable JSON feed found in body")


def snapshot_prefixes(path):
    """Prefix set of an existing snapshot file (same extraction rules)."""
    prefixes, _ = extract_feed(path.read_text())
    return prefixes


# --------------------------------------------------------------------------
# Fetching
# --------------------------------------------------------------------------

def fetch(url, cache):
    """GET a feed body as text, memoized per URL (feeds can be shared
    by several records, e.g. Google's common-crawlers.json)."""
    if url not in cache:
        request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
        with urllib.request.urlopen(request, timeout=FETCH_TIMEOUT) as response:
            cache[url] = response.read().decode("utf-8", errors="replace")
    return cache[url]


# --------------------------------------------------------------------------
# Validation gate (same discipline as import_plzbot.py)
# --------------------------------------------------------------------------

def validates(repo_root, records):
    """Run the repo's own validate.py against a temp copy of the layout."""
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        (tmp / "schema").mkdir()
        (tmp / "data").mkdir()
        (tmp / "tools").mkdir()
        (tmp / "schema" / "agent.schema.json").write_text(
            (repo_root / "schema" / "agent.schema.json").read_text())
        (tmp / "tools" / "validate.py").write_text(
            (repo_root / "tools" / "validate.py").read_text())
        (tmp / "data" / "agents.json").write_text(
            json.dumps(records, separators=(",", ":"), sort_keys=True))
        proc = subprocess.run(
            [sys.executable, str(tmp / "tools" / "validate.py")],
            capture_output=True, text=True)
        return proc.returncode == 0, proc.stdout + proc.stderr


def write_dataset(data_path, records):
    """Write agents.json in its on-disk format (compact, sorted keys)."""
    data_path.write_text(json.dumps(records, separators=(",", ":"),
                                    sort_keys=True))


# --------------------------------------------------------------------------

def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dry-run", action="store_true",
                        help="fetch and diff; write nothing")
    parser.add_argument("--repo", default=str(Path(__file__).resolve().parent.parent),
                        help="dataset repo root (default: this repo)")
    args = parser.parse_args()

    repo = Path(args.repo)
    data_path = repo / "data" / "agents.json"
    today = date.today().isoformat()

    records = json.loads(data_path.read_text())
    updated = copy.deepcopy(records)
    updated_by_id = {r["id"]: r for r in updated}

    results = []       # (record_id, status, detail)
    new_snapshots = []  # (path, text) to write if validation passes
    failures = 0
    changes = 0
    fetch_cache = {}

    for record in records:
        rid = record["id"]
        ip_ranges = (record.get("identity") or {}).get("ip_ranges") or {}
        feed_url = ip_ranges.get("feed_url")
        if not feed_url:
            results.append((rid, "skipped", "no feed; rDNS-only verification"))
            continue

        try:
            body = fetch(feed_url, fetch_cache)
            fetched, snapshot_text = extract_feed(body)
        except Exception as exc:
            failures += 1
            results.append((rid, "FAILED", f"fetch/parse: {exc}"))
            continue

        snapshot_rel = ip_ranges.get("snapshot_file")
        if snapshot_rel:
            snapshot_path = repo / snapshot_rel
            if not snapshot_path.exists():
                failures += 1
                results.append((rid, "FAILED",
                                f"snapshot file missing: {snapshot_rel}"))
                continue
            try:
                current = snapshot_prefixes(snapshot_path)
            except Exception as exc:
                failures += 1
                results.append((rid, "FAILED", f"snapshot parse: {exc}"))
                continue
        else:
            current = set()

        added = fetched - current
        removed = current - fetched
        if not added and not removed:
            results.append((rid, "unchanged", f"{len(fetched)} prefixes"))
            continue

        changes += 1
        new_rel = f"data/ip-snapshots/{rid}-{today}.json"
        detail = (f"+{len(added)} -{len(removed)} prefixes "
                  f"({len(fetched)} total) -> {new_rel}")
        results.append((rid, "changed", detail, sorted(added), sorted(removed)))
        new_snapshots.append((repo / new_rel, snapshot_text))
        target = updated_by_id[rid]
        target_ip = (target.get("identity") or {}).setdefault("ip_ranges", {})
        target_ip["snapshot_file"] = new_rel
        target["last_verified"] = today

    # Report
    print(f"feed refresh {today}{' (dry-run)' if args.dry_run else ''}: "
          f"{len(records)} records")
    for result in results:
        rid, status, detail = result[0], result[1], result[2]
        print(f"  {rid}: {status} ({detail})")
        if status == "changed":
            for label, diff in (("added", result[3]), ("removed", result[4])):
                if not diff:
                    continue
                if len(diff) <= MAX_LISTED_DIFF:
                    for prefix in diff:
                        print(f"    {label}: {prefix}")
                else:
                    print(f"    {label}: {len(diff)} prefixes (not listed)")

    if failures:
        print(f"failures: {failures} record(s) left untouched")

    if args.dry_run:
        print("dry-run: nothing written")
        if failures:
            return 1
        return 2 if changes else 0

    if changes:
        ok, output = validates(repo, updated)
        if not ok:
            print("updated data FAILED validation; agents.json not overwritten")
            print(output)
            return 1
        for path, text in new_snapshots:
            path.write_text(text)
        write_dataset(data_path, updated)
        print(f"wrote {len(new_snapshots)} new snapshot(s); "
              f"agents.json updated and validated")
    else:
        print("no changes; nothing written")

    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
