#!/usr/bin/env python3
"""Fetch every record's published IP feed and keep dated snapshots in the repo.

A record's identity.ip_ranges.feed_url is the vendor's live feed. The snapshot
is the verbatim feed body as of a date, so a claim can be checked against the
feed as it was when the record was verified, and so feed drift is visible.

For each record with a feed_url this tool:
  1. downloads the feed (shared feeds are downloaded once),
  2. checks it parses as JSON (plain, embedded in an HTML page, or a RIPEstat
     announced-prefixes response) and contains CIDR prefixes,
  3. compares its prefix set with the record's current snapshot_file,
  4. when the prefixes differ (or the snapshot is missing), writes
     data/ip-snapshots/<record-id>-<date>.json and points snapshot_file at it,
  5. records the date in ip_ranges.checked_on, whether or not the feed
     changed. The snapshot file's date says when the prefixes last changed;
     checked_on says when they were last confirmed against the live feed.
     Consumers use checked_on to decide whether a snapshot is fresh enough
     to verify or reject a request.

It never edits last_verified: that field means a human re-checked the
vendor's documentation, and a fetched feed does not prove that.

A feed that loses more than --max-drop (default 25%) of its snapshot's
prefixes is treated as a failure, not drift: a vendor that answers with
part of its list would otherwise replace a good snapshot with a partial
one. Its snapshot and checked_on are left as they were and the run exits
1, printing "<id>: PREFIX DROP (...)". For a genuine large change, re-run
with --max-drop 1 after checking the vendor's feed.

Usage:
  python3 tools/snapshot_feeds.py [--dry-run] [--date YYYY-MM-DD] [--force]
                                  [--max-drop FRACTION]
Exit code 0 on success, 1 if any feed could not be fetched or parsed or
lost more than --max-drop of its prefixes.
"""

import argparse
import datetime
import html
import ipaddress
import json
import re
import sys
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DATA_PATH = ROOT / "data" / "agents.json"
SNAP_DIR = ROOT / "data" / "ip-snapshots"
USER_AGENT = "agent-fingerprints-dataset/1.0 (feed snapshot; +https://github.com/thedtripp/agent-fingerprints)"


def fetch(url):
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(req, timeout=30) as resp:
        return resp.read()


def _ripestat_document(doc):
    """Convert a RIPEstat announced-prefixes response to the snapshot format.

    Some operators (Meta) publish no IP feed of their own and instead point to
    the routes their autonomous system announces. RIPEstat's announced-prefixes
    data call serves those routes over HTTPS as
    {"data_call_name": "announced-prefixes", "data": {"prefixes": [{"prefix": ...}]}}
    wrapped in per-query metadata (query ids, timestamps) that changes on every
    call. The snapshot keeps only what identifies the data (the resource and
    the query window) and the prefixes, sorted and keyed ipv4Prefix /
    ipv6Prefix like the vendor feeds, so every consumer reads it unchanged.

    Returns None when doc is not an announced-prefixes response.
    """
    if not (isinstance(doc, dict) and doc.get("data_call_name") == "announced-prefixes"):
        return None
    if doc.get("status") != "ok":
        raise ValueError(f"RIPEstat status is {doc.get('status')!r}, not 'ok'")
    data = doc.get("data") or {}
    networks = set()
    for item in data.get("prefixes") or []:
        text = item.get("prefix") if isinstance(item, dict) else None
        if not text:
            continue
        try:
            networks.add(ipaddress.ip_network(text, strict=True))
        except ValueError as exc:
            raise ValueError(f"RIPEstat prefix {text!r} is not a CIDR: {exc}") from None
    ordered = sorted(networks, key=lambda n: (n.version, n.network_address, n.prefixlen))
    return {
        "creationTime": data.get("latest_time"),
        "source": "RIPEstat announced-prefixes",
        "resource": data.get("resource"),
        "query_starttime": data.get("query_starttime"),
        "query_endtime": data.get("query_endtime"),
        "prefixes": [{("ipv4Prefix" if n.version == 4 else "ipv6Prefix"): str(n)} for n in ordered],
    }


def _feed_document(body):
    """Parse a feed body as JSON, returning (document, stored text).

    Most feeds are plain JSON. Amazon publishes its lists as JSON embedded
    in <pre><code> blocks inside HTML documentation pages; for those, the
    stored text is the extracted JSON, so a snapshot holds the list itself,
    not the page around it. A RIPEstat announced-prefixes response is
    converted to the vendor-feed shape (see _ripestat_document); the stored
    text is the converted document.
    """
    try:
        doc = json.loads(body)
    except (ValueError, TypeError):
        doc = None
    else:
        converted = _ripestat_document(doc)
        if converted is not None:
            return converted, json.dumps(converted, indent=2) + "\n"
        return doc, None
    text = body.decode("utf-8", "replace") if isinstance(body, bytes) else body
    for block in re.findall(r"<pre[^>]*>\s*<code[^>]*>(.*?)</code>\s*</pre>",
                            text, re.DOTALL | re.IGNORECASE):
        candidate = html.unescape(block).strip()
        try:
            return json.loads(candidate), candidate
        except ValueError:
            continue
    raise ValueError("feed is not JSON and holds no embedded JSON block")


def stored_body(body):
    """Return the bytes to save as the snapshot for a fetched feed body."""
    _, stored = _feed_document(body)
    if stored is not None:
        return stored.encode()
    return body if isinstance(body, bytes) else body.encode()


def prefixes_of(body):
    """Return the set of CIDR strings in a feed body (raises ValueError if none)."""
    doc, _ = _feed_document(body)
    found = set()
    for item in doc.get("prefixes", []) if isinstance(doc, dict) else []:
        for key in ("ipv4Prefix", "ipv6Prefix", "ip_prefix"):
            if isinstance(item, dict) and item.get(key):
                found.add(item[key])
    if not found:
        raise ValueError("feed contains no prefix entries")
    return found


def prefix_drop(previous, current, max_drop):
    """Return a reason when current lost too many of previous's prefixes, else None.

    The share lost is the prefixes in previous that are missing from current,
    so a feed that renumbers most of its ranges also needs a human to look.
    An empty current list always counts as a drop.
    """
    if not previous:
        return None
    lost = len(previous - current)
    share = lost / len(previous)
    if not current or share > max_drop:
        return (f"lost {lost} of {len(previous)} prefixes ({share:.0%}), "
                f"more than the {max_drop:.0%} allowed; snapshot not updated")
    return None


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dry-run", action="store_true", help="report only; write nothing")
    parser.add_argument("--date", default=datetime.date.today().isoformat(),
                        help="snapshot date (default: today)")
    parser.add_argument("--force", action="store_true",
                        help="write a new snapshot even when prefixes are unchanged")
    parser.add_argument("--max-drop", type=float, default=0.25, metavar="FRACTION",
                        help="fail a feed that loses more than this share of its prefixes "
                             "(default 0.25; 1 allows any drop short of an empty feed)")
    args = parser.parse_args()

    records = json.loads(DATA_PATH.read_text())
    cache = {}
    failures = []
    changed_records = False

    for rec in records:
        ip = (rec.get("identity") or {}).get("ip_ranges") or {}
        url = ip.get("feed_url")
        if not url:
            continue
        rid = rec["id"]
        try:
            if url not in cache:
                body = fetch(url)
                cache[url] = (stored_body(body), prefixes_of(body))
            body, current = cache[url]
        except Exception as exc:  # network, JSON, or empty-feed problems
            failures.append(f"{rid}: {url}: {exc}")
            print(f"{rid}: FETCH FAILED ({exc})")
            continue

        old_path = ROOT / ip["snapshot_file"] if ip.get("snapshot_file") else None
        previous = None
        if old_path and old_path.exists():
            try:
                previous = prefixes_of(old_path.read_bytes())
            except Exception:
                previous = None

        drop = prefix_drop(previous, current, args.max_drop)
        if drop:
            failures.append(f"{rid}: {url}: {drop}")
            print(f"{rid}: PREFIX DROP ({drop})")
            continue

        if not args.dry_run and ip.get("checked_on") != args.date:
            ip["checked_on"] = args.date
            changed_records = True

        if previous is not None and previous == current and not args.force:
            print(f"{rid}: unchanged ({len(current)} prefixes)")
            continue

        if previous is None:
            print(f"{rid}: new snapshot ({len(current)} prefixes)")
        else:
            print(f"{rid}: DRIFT +{len(current - previous)} -{len(previous - current)} "
                  f"({len(current)} prefixes now)")

        if args.dry_run:
            continue
        rel = f"data/ip-snapshots/{rid}-{args.date}.json"
        SNAP_DIR.mkdir(parents=True, exist_ok=True)
        (ROOT / rel).write_bytes(body)
        if ip.get("snapshot_file") != rel:
            ip["snapshot_file"] = rel
            changed_records = True

    if changed_records:
        DATA_PATH.write_text(json.dumps(records, indent=2, sort_keys=True) + "\n")
        print("agents.json snapshot pointers and checked_on dates updated")

    if failures:
        print(f"{len(failures)} feed(s) failed (could not be fetched or parsed, or lost too many prefixes)")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
