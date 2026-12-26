#!/usr/bin/env python3
"""Carry the feed history of an unmerged refresh into this checkout.

The refresh workflow starts every run from main. Without this step, a day
recorded in a refresh pull request that is not merged yet would be lost when
the next run replaces it. PENDING is a checkout of that pull request's branch.

Only feed history is carried: the entries of data/ip-history.json, their
snapshot files, and the snapshot_file and checked_on of data/agents.json. A
feed is carried only when its pending history continues the one here (nothing
removed or rewritten) and the record still names the same feed. Any other
feed is reported as "<id>: NOT CARRIED (...)" and keeps what is here.

Usage:
  python3 tools/carry_refresh.py PENDING
"""

import json
import shutil
import sys
from pathlib import Path

import snapshot_feeds as snap


def continues(old, new):
    """Return True when history new holds everything in history old."""
    return len(new) >= len(old) and all(
        a["file"] == b["file"] and a["first_seen"] == b["first_seen"]
        and set(a["confirmed"]) <= set(b["confirmed"])
        for a, b in zip(old, new))


def ip_ranges(record):
    return (record.get("identity") or {}).get("ip_ranges") or {}


def carry(root, pending):
    """Carry pending's feed history into root; return (carried ids, problems)."""
    agents, history_path = root / "data" / "agents.json", root / "data" / "ip-history.json"
    records, history = json.loads(agents.read_text()), snap.load_history(history_path)
    theirs = {r["id"]: ip_ranges(r) for r in json.loads((pending / "data" / "agents.json").read_text())}
    their_feeds = snap.load_history(pending / "data" / "ip-history.json")["feeds"]
    by_id = {r["id"]: ip_ranges(r) for r in records}
    carried, problems = [], []
    for rid, entries in sorted(their_feeds.items()):
        mine = history["feeds"].get(rid, [])
        if continues(entries, mine):
            continue  # already merged
        ip, other = by_id.get(rid, {}), theirs.get(rid, {})
        if any(ip.get(k) != other.get(k) for k in ("feed_url", "feed_service")):
            problems.append(f"{rid}: NOT CARRIED (the record's feed has changed)")
            continue
        if not continues(mine, entries):
            problems.append(f"{rid}: NOT CARRIED (its history here has moved on separately)")
            continue
        for entry in entries:
            shutil.copyfile(pending / entry["file"], root / entry["file"])
        history["feeds"][rid] = entries
        ip["snapshot_file"], ip["checked_on"] = other["snapshot_file"], other["checked_on"]
        carried.append(rid)
    if carried:
        agents.write_text(json.dumps(records, indent=2, sort_keys=True) + "\n")
        history_path.write_text(snap.dump_history(history))
    return carried, problems


def main():
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    carried, problems = carry(snap.ROOT, Path(sys.argv[1]))
    for problem in problems:
        print(problem)
    print(f"carried the pending history of {len(carried)} feed(s)")


if __name__ == "__main__":
    main()
