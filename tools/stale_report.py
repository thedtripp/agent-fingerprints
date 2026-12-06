#!/usr/bin/env python3
"""Report records that are due for a person to re-verify.

A record goes stale when its last_verified date is more than STALE_DAYS
(validate.py) days old. This lists the records that are already stale and
the ones that will be within --due-within days, grouped by the date they go
stale, as a Markdown report. .github/workflows/stale-records.yml runs it
weekly and keeps one GitHub issue up to date with the result.

It only reads the dataset. last_verified records that a person re-read the
vendor's documentation, so nothing automated may move it: re-verify the
record, then edit the date by hand.

Usage: python3 tools/stale_report.py [--root PATH] [--today YYYY-MM-DD]
                                     [--due-within DAYS] [--output FILE]
                                     [--github-output FILE]
"""

import argparse
import datetime
import json
import sys
from pathlib import Path

from validate import STALE_DAYS

DUE_WITHIN = 30


def due_records(records, today, due_within=DUE_WITHIN):
    """Return (stale, due_soon): lists of (stale_on, id) sorted by date.

    stale_on is the first day the validator calls the record stale.
    """
    stale, due_soon = [], []
    horizon = today + datetime.timedelta(days=due_within)
    for record in records:
        try:
            verified = datetime.date.fromisoformat(record.get("last_verified", ""))
        except ValueError:
            continue  # a malformed date is already a schema error
        stale_on = verified + datetime.timedelta(days=STALE_DAYS + 1)
        if stale_on <= today:
            stale.append((stale_on, record["id"]))
        elif stale_on <= horizon:
            due_soon.append((stale_on, record["id"]))
    return sorted(stale), sorted(due_soon)


def by_date(entries):
    groups = {}
    for day, rid in entries:
        groups.setdefault(day, []).append(rid)
    return groups


def report(stale, due_soon, today, due_within=DUE_WITHIN):
    lines = [f"Records whose `last_verified` is more than {STALE_DAYS} days old, or will be "
             f"within {due_within} days. Checked {today.isoformat()} by "
             "`.github/workflows/stale-records.yml`.", ""]
    if not stale and not due_soon:
        lines += ["Nothing is stale or due soon.", ""]
    for title, entries in (("Stale", stale), (f"Due within {due_within} days", due_soon)):
        if not entries:
            continue
        lines += [f"### {title} ({len(entries)})", ""]
        for day, ids in by_date(entries).items():
            lines.append(f"- stale from {day.isoformat()}: " + ", ".join(f"`{i}`" for i in ids))
        lines.append("")
    lines += [
        "To clear a record: re-read the vendor's documentation and the sources it cites, "
        "correct anything that changed, then set `last_verified` (on the record and on each "
        "user agent you re-checked) to the day you did it. Nothing automated changes "
        "`last_verified`: a refreshed IP feed is not a person re-reading the docs.",
        "",
        "Feed drift is reported separately, by the weekly pull request from "
        "`.github/workflows/refresh-feeds.yml`.",
    ]
    return "\n".join(lines) + "\n"


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--root", default=str(Path(__file__).resolve().parent.parent))
    parser.add_argument("--today", type=datetime.date.fromisoformat, default=datetime.date.today())
    parser.add_argument("--due-within", type=int, default=DUE_WITHIN)
    parser.add_argument("--output", help="write the Markdown report here (default: stdout)")
    parser.add_argument("--github-output", help="append stale=N and due_soon=N to this file")
    args = parser.parse_args()

    records = json.loads((Path(args.root) / "data" / "agents.json").read_text())
    stale, due_soon = due_records(records, args.today, args.due_within)
    body = report(stale, due_soon, args.today, args.due_within)
    if args.output:
        Path(args.output).write_text(body)
        print(f"stale: {len(stale)}  due within {args.due_within} days: {len(due_soon)}")
    else:
        sys.stdout.write(body)
    if args.github_output:
        with open(args.github_output, "a") as fh:
            fh.write(f"stale={len(stale)}\ndue_soon={len(due_soon)}\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
