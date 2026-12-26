#!/usr/bin/env python3
"""Carry the feed history of an unmerged refresh into this checkout.

The refresh workflow starts every run from main. Without this step, a day
recorded in a refresh pull request that is not merged yet would be lost when
the next run replaces it. PENDING is a checkout of that pull request's branch.

Only feed history is carried: data/ip-history.json, new snapshot files, and
the snapshot_file and checked_on of data/agents.json. The two histories are
merged day by day, and snapshot files already here are never rewritten. When
they contradict each other about a day, or the record now names another feed,
"<id>: CONFLICT (...)" is printed, nothing is written and the exit code is 1.

Usage:
  python3 tools/carry_refresh.py PENDING
"""

import json
import shutil
import sys
from pathlib import Path

import snapshot_feeds as snap


def merge(rid, mine, theirs, root, pending):
    """Merge two histories of feed rid, one entry per run of equal days.

    Returns (entries, files to copy as {name: source}), or None when theirs
    adds no day. Raises ValueError when they contradict each other.
    """
    here = {day: e["file"] for e in mine for day in e["confirmed"]}
    there = {day: e["file"] for e in theirs for day in e["confirmed"]}
    if there.keys() <= here.keys():
        return None

    def same(a, b):
        return a == b or snap.prefixes_of(a.read_bytes()) == snap.prefixes_of(b.read_bytes())

    known = {e["file"] for e in mine}
    for day, file in sorted(there.items()):
        if here.get(day) == file:
            continue  # main's copy counts, so a repair made there is kept
        ours = here.get(day) or (file if file in known else None)
        if ours and not same(root / ours, pending / file):
            raise ValueError(f"main and the pending refresh hold different prefixes for {day}")

    source = {day: (root if file in known else pending) / file for day, file in there.items()}
    source.update({day: root / file for day, file in here.items()})
    starts = {e["first_seen"] for e in mine + theirs}
    entries, copies = [], {}
    for day in sorted(source):
        if entries and day not in starts and same(source[day], previous):
            entries[-1]["confirmed"].append(day)
        else:
            rel = f"data/ip-snapshots/{rid}-{day}.json"
            entries.append({"file": rel, "first_seen": day, "confirmed": [day]})
            if rel not in known:
                copies[rel] = source[day]
        previous = source[day]
    return entries, copies


def ip_ranges(record):
    return (record.get("identity") or {}).get("ip_ranges") or {}


def carry(root, pending):
    """Carry pending's feed history into root; return (carried ids, problems)."""
    agents, history_path = root / "data" / "agents.json", root / "data" / "ip-history.json"
    records, history = json.loads(agents.read_text()), snap.load_history(history_path)
    theirs = {r["id"]: ip_ranges(r) for r in json.loads((pending / "data" / "agents.json").read_text())}
    their_feeds = snap.load_history(pending / "data" / "ip-history.json")["feeds"]
    by_id = {r["id"]: ip_ranges(r) for r in records}
    carried, problems, copies = [], [], {}
    for rid, entries in sorted(their_feeds.items()):
        ip, other = by_id.get(rid, {}), theirs.get(rid, {})
        try:
            merged = merge(rid, history["feeds"].get(rid, []), entries, root, pending)
            if merged is None:
                continue  # already here
            if any(ip.get(k) != other.get(k) for k in ("feed_url", "feed_service")):
                raise ValueError("the record's feed has changed")
        except (OSError, ValueError) as exc:
            problems.append(f"{rid}: CONFLICT ({exc})")
            continue
        history["feeds"][rid] = merged[0]
        copies.update(merged[1])
        ip["snapshot_file"], ip["checked_on"] = merged[0][-1]["file"], merged[0][-1]["confirmed"][-1]
        carried.append(rid)
    if problems:
        return [], problems
    if carried:
        for rel, source in copies.items():
            shutil.copyfile(source, root / rel)
        agents.write_text(json.dumps(records, indent=2, sort_keys=True) + "\n")
        history_path.write_text(snap.dump_history(history))
    return carried, problems


def main():
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    carried, problems = carry(snap.ROOT, Path(sys.argv[1]))
    for problem in problems:
        print(problem)
    if problems:
        sys.exit(1)
    print(f"carried the pending history of {len(carried)} feed(s)")


if __name__ == "__main__":
    main()
