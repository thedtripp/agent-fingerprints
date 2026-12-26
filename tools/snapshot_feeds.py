#!/usr/bin/env python3
"""Fetch every record's published IP feed and keep dated snapshots in the repo.

A record's identity.ip_ranges.feed_url is the vendor's live feed. The snapshot
is the verbatim feed body as of a date, so a claim can be checked against the
feed as it was when the record was verified, and so feed drift is visible.

For each record with a feed_url this tool:
  1. downloads the feed (shared feeds are downloaded once),
  2. checks it parses as JSON (plain, embedded in an HTML page, or a RIPEstat
     announced-prefixes response) or as a SAIL file (TOML; the record's
     ip_ranges.feed_service names the service to read), and contains CIDR
     prefixes,
  3. compares its prefix set with the record's current snapshot_file,
  4. when the prefixes differ (or the record has no snapshot yet), writes
     data/ip-snapshots/<record-id>-<date>.json and points snapshot_file at it,
  5. records the date in ip_ranges.checked_on, whether or not the feed
     changed. The snapshot file's date says when the prefixes last changed;
     checked_on says when they were last confirmed against the live feed.
     Consumers use checked_on to decide whether a snapshot is fresh enough
     to verify or reject a request.
  6. records the same in data/ip-history.json: per record, every snapshot
     the feed has had (older snapshot files are never deleted), the date it
     was first seen and every date it was confirmed. Consumers judging an
     old request use it to find the prefixes in effect when it was made.

It never edits last_verified: that field means a human re-checked the
vendor's documentation, and a fetched feed does not prove that.

A feed that loses more than --max-drop (default 25%) of its snapshot's
prefixes is treated as a failure, not drift: a vendor that answers with
part of its list would otherwise replace a good snapshot with a partial
one. Its snapshot and checked_on are left as they were and the run exits
1, printing "<id>: PREFIX DROP (...)". For a genuine large change, re-run
with --max-drop 1 after checking the vendor's feed.

A snapshot_file that is missing or can't be read is a failure too, printed as
"<id>: OLD SNAPSHOT UNREADABLE (...)": there is nothing to compare the feed
with. Restore the file from git history, or re-run with --max-drop 1.

Usage:
  python3 tools/snapshot_feeds.py [--dry-run] [--date YYYY-MM-DD] [--force]
                                  [--max-drop FRACTION]
Exit code 0 on success, 1 if any feed could not be fetched or parsed,
lost more than --max-drop of its prefixes, or had an unreadable old snapshot.
"""

import argparse
import datetime
import html
import ipaddress
import json
import re
import sys
import tomllib
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DATA_PATH = ROOT / "data" / "agents.json"
SNAP_DIR = ROOT / "data" / "ip-snapshots"
HISTORY_PATH = ROOT / "data" / "ip-history.json"
HISTORY_ABOUT = ("History of every vendor IP feed snapshot: for each record, each distinct prefix set "
                 "the feed has published, the date it was first seen (the date in the file name), and "
                 "every date it was confirmed against the live feed. Written by tools/snapshot_feeds.py; "
                 "see README.md.")
SNAPSHOT_DATE = re.compile(r"(\d{4}-\d{2}-\d{2})\.json$")
USER_AGENT = "agent-fingerprints-dataset/1.0 (feed snapshot; +https://github.com/thedtripp/agent-fingerprints)"


# RIPEstat's notice that a response leaves out routes with low visibility,
# e.g. "Results exclude routes with very low visibility (less than 10 RIS
# full-feed peers seeing)."
LOW_VISIBILITY = re.compile(r"exclude.*visib", re.IGNORECASE)


def fetch(url):
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(req, timeout=30) as resp:
        return resp.read()


def _ripestat_document(doc):
    """Convert a RIPEstat announced-prefixes response to the snapshot format.

    Some operators (Meta) publish no IP feed of their own and instead point to
    the routes their autonomous system announces. RIPEstat's announced-prefixes
    data call (queried with min_peers_seeing=1, so routes few RIS peers see
    are kept) serves those routes over HTTPS as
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
    # By default RIPEstat leaves out routes fewer than 10 RIS peers see and
    # says so in an info message. The feed URL asks for every route
    # (min_peers_seeing=1); a response that still reports leaving routes out
    # would make a partial snapshot, so it is an error, not a feed.
    for message in doc.get("messages") or []:
        text = " ".join(str(part) for part in message) if isinstance(message, list) else str(message)
        if LOW_VISIBILITY.search(text):
            raise ValueError(f"RIPEstat results are partial: {text!r} "
                             "(add min_peers_seeing=1 to the feed URL)")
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


SAIL_SCHEMA_PREFIX = "draft-kelley-webbotauth-sail"
SAIL_MAX_OCTETS = 524288
SAIL_MAX_EXPIRES_AFTER = 2592000
SAIL_IDENTIFIER = re.compile(r"[!#$%&'*+\-.^_`|~0-9A-Za-z]{1,128}")
# Address space a SAIL prefix must not overlap (draft section 4.4.2) beyond
# what ipaddress reports as not global: transition mechanisms, shared anycast
# and IPv4-embedding IPv6 blocks.
SAIL_FORBIDDEN = [ipaddress.ip_network(n) for n in (
    "192.88.99.0/24", "192.31.196.0/24", "192.175.48.0/24", "192.52.193.0/24",
    "2002::/16", "2001::/32", "64:ff9b::/96", "2001:4:112::/48", "2620:4f:8000::/48",
    "2001:3::/32", "::ffff:0:0/96", "::/96")]


def _sail_prefix(text, version):
    """Parse one SAIL prefix (CIDR or bare address) of the given IP version."""
    if not isinstance(text, str) or "-" in text or "," in text or " " in text.strip():
        raise ValueError(f"SAIL prefix {text!r} is not an address or CIDR")
    try:
        net = ipaddress.ip_network(text, strict=False)  # host bits are cleared, as the draft requires
    except ValueError as exc:
        raise ValueError(f"SAIL prefix {text!r} is not an address or CIDR: {exc}") from None
    if net.version != version:
        raise ValueError(f"SAIL prefix {text!r} is listed under the wrong address family")
    first, last = net.network_address, net.broadcast_address
    if (not first.is_global or not last.is_global or net.is_multicast
            or any(net.overlaps(bad) for bad in SAIL_FORBIDDEN if bad.version == version)):
        raise ValueError(f"SAIL prefix {text!r} is outside globally reachable unicast space")
    return net


def _sail_prefixes(table):
    nets = []
    for key, version in (("ipv4_prefixes", 4), ("ipv6_prefixes", 6)):
        values = table.get(key) or []
        if not isinstance(values, list):
            raise ValueError(f"SAIL {key} is not an array")
        nets.extend(_sail_prefix(v, version) for v in values)
    return nets


def _sail_identifier(value, what):
    if not isinstance(value, str) or not SAIL_IDENTIFIER.fullmatch(value):
        raise ValueError(f"SAIL {what} {value!r} is not a valid identifier")
    return value.lower()  # identifiers compare ASCII-case-insensitively


def _sail_document(text, service=None):
    """Convert a SAIL document to the snapshot format for one of its services.

    SAIL (draft-kelley-webbotauth-sail-00, "Source Address Identity List") is
    a TOML document served at /.well-known/sail; Anthropic serves one at
    https://claude.com/.well-known/sail. It names prefix sets ([[prefix_sets]]
    with ipv4_prefixes / ipv6_prefixes, CIDRs or bare addresses) and services
    ([[services]], each naming the prefix sets it sends from and/or listing
    prefixes directly). One document can describe several services, so the
    record says which one it is about (ip_ranges.feed_service, compared
    case-insensitively like every SAIL identifier); a document with a single
    service needs no name.

    The draft says a consumer must ignore an invalid document in its
    entirety, so any validity problem raises ValueError (the refresh then
    fails loudly instead of acting on part of it): oversize or non-UTF-8 text,
    a missing schema or modified, neither expires nor expires_after, expires
    not after modified, bad or duplicate identifiers, a dangling prefix-set
    reference, or a malformed, wrong-family or non-global prefix (the
    non-global check uses the ipaddress module's view of the IANA
    special-purpose registries plus the blocks the draft names).

    The service's prefixes are resolved as the draft's section 4.4.3 says: an
    address belongs to the service only if the service is among the services
    of the longest listed prefix containing it, so a more specific prefix
    carved out of the service's range for another service (or for no
    service) is removed. The snapshot keeps the document's schema, its
    modification time, the service's canonical name, its exhaustive flag,
    the named prefix sets it references, and the resolved prefixes as CIDRs,
    collapsed, sorted and keyed ipv4Prefix / ipv6Prefix like the vendor
    feeds, so every consumer reads it unchanged.

    Returns None when text is not a SAIL document.
    """
    raw = text.encode("utf-8", "surrogatepass") if isinstance(text, str) else text
    if isinstance(text, bytes):
        try:
            text = text.decode("utf-8")
        except UnicodeDecodeError:
            return None
    try:
        doc = tomllib.loads(text)
    except (tomllib.TOMLDecodeError, TypeError):
        return None
    schema = doc.get("schema")
    if not (isinstance(schema, str) and schema.startswith(SAIL_SCHEMA_PREFIX)):
        return None
    if len(raw) > SAIL_MAX_OCTETS:
        raise ValueError(f"SAIL document is larger than {SAIL_MAX_OCTETS} octets")
    modified = doc.get("modified")
    if not isinstance(modified, datetime.datetime) or modified.tzinfo is None:
        raise ValueError("SAIL document has no modified offset date-time")
    expires, expires_after = doc.get("expires"), doc.get("expires_after")
    if expires is None and expires_after is None:
        raise ValueError("SAIL document has neither expires nor expires_after")
    if expires is not None:
        if not isinstance(expires, datetime.datetime) or expires.tzinfo is None:
            raise ValueError("SAIL expires is not an offset date-time")
        if expires <= modified:
            raise ValueError("SAIL expires is not later than modified")
    if expires_after is not None and (isinstance(expires_after, bool) or not isinstance(expires_after, int)
                                      or expires_after < 0):
        raise ValueError("SAIL expires_after is not a non-negative integer")

    sets = {}
    for entry in doc.get("prefix_sets") or []:
        key = _sail_identifier(entry.get("name"), "prefix set name")
        if key in sets:
            raise ValueError(f"SAIL prefix set name {entry.get('name')!r} is duplicated")
        sets[key] = entry
    services = {}
    for entry in doc.get("services") or []:
        key = _sail_identifier(entry.get("name"), "service name")
        if key in services:
            raise ValueError(f"SAIL service name {entry.get('name')!r} is duplicated")
        services[key] = entry

    # Resolve every prefix to the set of services that send from it (4.4.3).
    resolved = {}
    referenced = set()
    for skey, entry in services.items():
        for ref in entry.get("prefix_sets") or []:
            rkey = _sail_identifier(ref, "prefix set reference")
            if rkey not in sets:
                raise ValueError(f"SAIL service {entry['name']!r} names a missing prefix set {ref!r}")
            referenced.add(rkey)
            for net in _sail_prefixes(sets[rkey]):
                resolved.setdefault(net, set()).add(skey)
        for net in _sail_prefixes(entry):
            resolved.setdefault(net, set()).add(skey)
    for rkey, entry in sets.items():
        prefixes = _sail_prefixes(entry)  # every prefix is validated, used or not
        if rkey not in referenced and entry.get("exclusive"):
            for net in prefixes:
                resolved.setdefault(net, set())

    if service is None:
        if len(services) != 1:
            raise ValueError(f"SAIL document lists {len(services)} services; the record must name one "
                             "in ip_ranges.feed_service")
        skey = next(iter(services))
    else:
        skey = service.lower()
        if skey not in services:
            raise ValueError(f"SAIL document has no service {service!r} "
                             f"(it has {sorted(s['name'] for s in services.values())})")
    entry = services[skey]

    mine = []
    for net, owners in resolved.items():
        if skey not in owners:
            continue
        pieces = [net]
        for other, other_owners in resolved.items():
            if skey in other_owners or other.version != net.version or other.prefixlen <= net.prefixlen:
                continue
            next_pieces = []
            for piece in pieces:
                if other.subnet_of(piece):
                    next_pieces.extend(piece.address_exclude(other))
                else:
                    next_pieces.append(piece)
            pieces = next_pieces
        mine.extend(pieces)
    ordered = []
    for version in (4, 6):
        ordered.extend(sorted(ipaddress.collapse_addresses(n for n in mine if n.version == version)))
    return {
        "creationTime": modified.isoformat(),
        "source": "SAIL",
        "schema": schema,
        "service": entry["name"],
        "exhaustive": entry.get("exhaustive"),
        "prefix_sets": list(entry.get("prefix_sets") or []),
        "prefixes": [{("ipv4Prefix" if n.version == 4 else "ipv6Prefix"): str(n)} for n in ordered],
    }


def _feed_document(body, service=None):
    """Parse a feed body as JSON, returning (document, stored text).

    Most feeds are plain JSON. Amazon publishes its lists as JSON embedded
    in <pre><code> blocks inside HTML documentation pages; for those, the
    stored text is the extracted JSON, so a snapshot holds the list itself,
    not the page around it. A RIPEstat announced-prefixes response and a SAIL
    file are converted to the vendor-feed shape (see _ripestat_document and
    _sail_document); the stored text is the converted document. service
    selects the service of a SAIL file and is ignored for every other format.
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
    converted = _sail_document(text, service)
    if converted is not None:
        return converted, json.dumps(converted, indent=2) + "\n"
    for block in re.findall(r"<pre[^>]*>\s*<code[^>]*>(.*?)</code>\s*</pre>",
                            text, re.DOTALL | re.IGNORECASE):
        candidate = html.unescape(block).strip()
        try:
            return json.loads(candidate), candidate
        except ValueError:
            continue
    raise ValueError("feed is not JSON and holds no embedded JSON block")


def stored_body(body, service=None):
    """Return the bytes to save as the snapshot for a fetched feed body."""
    _, stored = _feed_document(body, service)
    if stored is not None:
        return stored.encode()
    return body if isinstance(body, bytes) else body.encode()


def prefixes_of(body, service=None):
    """Return the set of CIDR strings in a feed body (raises ValueError if none)."""
    doc, _ = _feed_document(body, service)
    found = set()
    for item in doc.get("prefixes", []) if isinstance(doc, dict) else []:
        # Google-style (ipv4Prefix/ipv6Prefix) and AWS-style (ip_prefix/ipv6_prefix)
        # keys: the same set tools/validate.py and the API read.
        for key in ("ipv4Prefix", "ipv6Prefix", "ip_prefix", "ipv6_prefix"):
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


def load_history(path=HISTORY_PATH):
    if path.exists():
        return json.loads(path.read_text())
    return {"about": HISTORY_ABOUT, "feeds": {}}


def dump_history(history):
    return json.dumps(history, indent=2, sort_keys=True) + "\n"


def note_history(history, rid, rel, date, new_snapshot):
    """Record in history that record rid's feed was seen on date as snapshot rel.

    new_snapshot says rel was (re)written today because the prefixes changed
    or no snapshot existed. Otherwise rel is the unchanged current snapshot
    and date is one more confirmation of it. Entries are never removed, so
    the history keeps every prefix set the feed has had. Returns True if the
    history changed.
    """
    entries = history.setdefault("feeds", {}).setdefault(rid, [])
    last = entries[-1] if entries else None
    if last is not None and last["file"] == rel:
        if new_snapshot and last["first_seen"] == date:
            # Rewritten on the day it was first seen: the file now holds the
            # newer prefixes, observed only today.
            if last["confirmed"] == [date]:
                return False
            last["confirmed"] = [date]
            return True
        if date in last["confirmed"]:
            return False
        last["confirmed"] = sorted(set(last["confirmed"]) | {date})
        return True
    if new_snapshot:
        entries.append({"file": rel, "first_seen": date, "confirmed": [date]})
        return True
    # An unchanged snapshot the history does not know yet (history started
    # after it): its file name is the date it was first seen.
    m = SNAPSHOT_DATE.search(rel)
    first = m.group(1) if m else date
    entries.append({"file": rel, "first_seen": first, "confirmed": sorted({first, date})})
    return True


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
    history = load_history(HISTORY_PATH)
    changed_history = False
    cache = {}
    failures = []
    changed_records = False

    for rec in records:
        ip = (rec.get("identity") or {}).get("ip_ranges") or {}
        url = ip.get("feed_url")
        if not url:
            continue
        rid = rec["id"]
        service = ip.get("feed_service")
        try:
            if url not in cache:
                cache[url] = fetch(url)
            raw = cache[url]
            body, current = stored_body(raw, service), prefixes_of(raw, service)
        except Exception as exc:  # network, JSON, or empty-feed problems
            failures.append(f"{rid}: {url}: {exc}")
            print(f"{rid}: FETCH FAILED ({exc})")
            continue

        old_path = ROOT / ip["snapshot_file"] if ip.get("snapshot_file") else None
        previous = None
        unreadable = None
        if old_path:
            try:
                previous = prefixes_of(old_path.read_bytes())
            except Exception as exc:  # missing, not JSON, or empty
                unreadable = (f"cannot compare with {ip['snapshot_file']} ({type(exc).__name__}); "
                              "snapshot not updated")

        # Only allowing any drop (--max-drop 1) skips the comparison.
        drop = prefix_drop(previous, current, args.max_drop)
        if unreadable and args.max_drop < 1:
            drop = unreadable
        if drop:
            failures.append(f"{rid}: {url}: {drop}")
            print(f"{rid}: {'OLD SNAPSHOT UNREADABLE' if previous is None else 'PREFIX DROP'} ({drop})")
            continue

        if not args.dry_run and ip.get("checked_on") != args.date:
            ip["checked_on"] = args.date
            changed_records = True

        if previous is not None and previous == current and not args.force:
            print(f"{rid}: unchanged ({len(current)} prefixes)")
            if not args.dry_run:
                changed_history |= note_history(history, rid, ip["snapshot_file"], args.date, False)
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
        changed_history |= note_history(history, rid, rel, args.date, True)
        if ip.get("snapshot_file") != rel:
            ip["snapshot_file"] = rel
            changed_records = True

    if changed_records:
        DATA_PATH.write_text(json.dumps(records, indent=2, sort_keys=True) + "\n")
        print("agents.json snapshot pointers and checked_on dates updated")
    if changed_history:
        HISTORY_PATH.write_text(dump_history(history))
        print("ip-history.json updated")

    if failures:
        print(f"{len(failures)} feed(s) failed (could not be fetched or parsed, lost too many prefixes, or had an unreadable old snapshot)")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
