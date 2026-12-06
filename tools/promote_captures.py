#!/usr/bin/env python3
"""Turn a capture-harness manifest into dataset records.

Reads the manifest written by tools/capture_harness.py and creates or updates
one record per matrix client in data/agents.json:

  - new wire identity  -> a new record (category automation-stack or
                          framework-identity, tier "observed")
  - existing record    -> its observed TLS layer and observations are updated;
                          nothing declared is ever overwritten

Guardrails:
  - A client whose observed User-Agent does not match its matrix ua_pattern is
    refused and reported, never written. A stock_ua client (one that sends its
    browser's ordinary User-Agent) claims no pattern; its User-Agent is kept
    in the observation instead.
  - A capture without a client version is refused (a fingerprint without a
    version is not a usable record).
  - Clients that are wire-identical to another captured client (same UA
    family, JA4 and HTTP/2 fingerprint) say so in spoofing_notes, because a
    match cannot tell them apart.
  - The merged dataset must pass tools/validate.py or nothing is written.

Usage:
  python3 tools/promote_captures.py MANIFEST.json [--dry-run] [--repo PATH]
"""

import argparse
import collections
import copy
import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import validate  # noqa: E402
from harness_matrix import BY_ID  # noqa: E402

COMMON_HEADERS = {
    "host", "user-agent", "accept", "accept-encoding", "accept-language", "connection",
    "content-length", "content-type", "authorization", "cache-control", "pragma",
    "upgrade-insecure-requests", "priority", "referer", "origin", "cookie",
}


def _norm_ua(ua):
    return re.sub(r"\d+(\.\d+)*", "#", ua) if ua else None


def canonical(entry):
    """(canonical summary, alternate JA4s) from a manifest client entry."""
    sums = entry.get("variants") or [entry["summary"]]
    counts = collections.Counter(s["ja4"] for s in sums)
    best = max(counts, key=lambda k: (counts[k], -[s["ja4"] for s in sums].index(k)))
    summary = next(s for s in sums if s["ja4"] == best)
    return summary, sorted(j for j in counts if j != best and j)


def wire_key(entry):
    s, _ = canonical(entry)
    return (_norm_ua(s["user_agent"]), s["ja4"], s["http2_fingerprint"])


def build_record(client, entry, run_date, twins):
    s, alt_ja4 = canonical(entry)
    observed_on = s.get("seen_on") or run_date
    headers = [h for h in (s.get("header_order") or []) if isinstance(h, str)]
    distinctive = [h for h in headers if h.lower() not in COMMON_HEADERS and not h.lower().startswith("sec-")
                   and not h.startswith(":")]
    source = f"plzbot.me capture harness run {run_date} (observed)"
    obs = {
        "client_version": entry["version"], "runtime": entry.get("runtime"),
        "ja4": s["ja4"], "alternate_ja4": alt_ja4, "http2_fingerprint": s["http2_fingerprint"],
        "http_version": s["http_version"], "alpn": s["alpn"], "captured_on": observed_on,
    }
    if client.get("stock_ua"):
        obs["user_agent"] = s["user_agent"]
        spoof = ("It sends the stock User-Agent of the browser it is built on, so this record claims no "
                 "User-Agent pattern: one would match every real user of that browser. The observed "
                 "User-Agent is kept in tls.observations. The JA4 and HTTP/2 fingerprint identify the "
                 "browser engine's network stack, which the stock browser of the same version most likely "
                 "shares (not measured here), so they show that a request claiming this browser really runs "
                 "its engine, not that it is automated.")
    else:
        spoof = ("A User-Agent match is a claim. The JA4 identifies the TLS stack of the runtime, "
                 "not the SDK, so use it to catch clients that claim a different stack.")
    if twins:
        spoof += " Wire-identical to " + ", ".join(sorted(twins)) + " in this capture: the UA family, JA4 and HTTP/2 fingerprint match, so they cannot be told apart by these signals."
    purpose = client["purpose"]
    if client.get("via"):
        purpose += f" Captured via {client['via']}."
    return {
        "category": client["category"],
        "declared_vs_observed": {"discrepancies": []},
        "first_seen": observed_on,
        "id": client["id"],
        "identity": {
            "headers": {
                "accept": s.get("accept"),
                "distinctive_headers": distinctive,
                "header_order_notes": "Observed order: " + ", ".join(headers) if headers else None,
            },
            "ip_ranges": None,
            "mcp": None,
            "rdns": None,
            "tls": {
                "capture_status": "captured", "ja4": s["ja4"], "ja4h": None,
                "http2_fingerprint": s["http2_fingerprint"], "observations": [obs],
            },
            "user_agents": ([{"last_verified": observed_on, "pattern": client["ua_pattern"],
                              "samples": [s["user_agent"]], "source": source}]
                            if client["ua_pattern"] else []),
            "web_bot_auth": {"key_directory": None, "signature_agent": None, "signs_requests": False},
        },
        "last_verified": observed_on,
        "name": client["name"],
        "operator": {"name": client["operator"][0], "url": client["operator"][1]},
        "purpose": purpose,
        "status": "active",
        "sources": [source, client["operator"][1]],
        "verification": {"methods": ["tls-capture"], "spoofing_notes": spoof, "tier": "observed"},
    }


def update_record(rec, new):
    """Fold a freshly built record's observed layer into an existing record."""
    tls, ntls = rec["identity"].setdefault("tls", {}), new["identity"]["tls"]
    for key in ("ja4", "http2_fingerprint", "capture_status"):
        tls[key] = ntls[key]
    existing = tls.setdefault("observations", [])
    for o in ntls["observations"]:
        key = (o["client_version"], o["runtime"])
        existing[:] = [e for e in existing if (e["client_version"], e["runtime"]) != key] + [o]
    for ua in new["identity"]["user_agents"]:
        if not any(ua["samples"][0] in (e.get("samples") or []) for e in rec["identity"].get("user_agents", [])):
            rec["identity"].setdefault("user_agents", []).append(ua)
    rec["verification"]["spoofing_notes"] = new["verification"]["spoofing_notes"]
    rec["last_verified"] = new["last_verified"]
    for src in new["sources"]:
        if src not in rec["sources"]:
            rec["sources"].append(src)


def promote(records, manifest):
    """Merge manifest into records in place. Returns (created, updated, refused)."""
    run_date = manifest["run_date"]
    by_id = {r["id"]: r for r in records}
    captured = [c for c in manifest["clients"] if c.get("status") == "captured"]
    groups = collections.defaultdict(list)
    for c in captured:
        groups[wire_key(c)].append(c["id"])
    created, updated, refused = [], [], []
    for entry in captured:
        client = BY_ID.get(entry["id"])
        if not client:
            refused.append((entry["id"], "not in the harness matrix"))
            continue
        if not entry.get("version"):
            refused.append((entry["id"], "no client version"))
            continue
        s, _ = canonical(entry)
        pat = client["ua_pattern"]
        if pat and not (s["user_agent"] and re.search(pat, s["user_agent"])):
            refused.append((entry["id"], f"observed UA {s['user_agent']!r} does not match {pat!r}"))
            continue
        if client.get("stock_ua"):
            if not s["user_agent"]:
                refused.append((entry["id"], "expected a stock browser User-Agent, saw none"))
                continue
        elif not pat and s["user_agent"]:
            refused.append((entry["id"], f"expected no User-Agent, saw {s['user_agent']!r}"))
            continue
        twins = [i for i in groups[wire_key(entry)] if i != entry["id"]]
        new = build_record(client, entry, run_date, twins)
        if entry["id"] in by_id:
            update_record(by_id[entry["id"]], new)
            updated.append(entry["id"])
        else:
            records.append(new)
            by_id[entry["id"]] = new
            created.append(entry["id"])
    return created, updated, refused


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("manifest")
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--repo", default=str(Path(__file__).resolve().parent.parent))
    args = ap.parse_args()

    repo = Path(args.repo)
    data_path = repo / "data" / "agents.json"
    records = json.loads(data_path.read_text())
    before = copy.deepcopy(records)
    created, updated, refused = promote(records, json.loads(Path(args.manifest).read_text()))
    print(f"created: {len(created)}  updated: {len(updated)}  refused: {len(refused)}")
    for rid in created:
        print(f"  + {rid}")
    for rid in updated:
        print(f"  ~ {rid}")
    for rid, why in refused:
        print(f"  ! {rid}: {why}")
    if records == before:
        print("dataset unchanged")
        return 0
    if args.dry_run:
        print("dry-run: nothing written")
        return 0

    data_path.write_text(json.dumps(records, indent=2, sort_keys=True) + "\n")
    failures, _, _ = validate.check(repo)
    if failures:
        data_path.write_text(json.dumps(before, indent=2, sort_keys=True) + "\n")
        print("merged data FAILED validation; agents.json restored")
        for f in failures:
            print("  -", f)
        return 1
    print("agents.json updated and validated")
    return 0 if not refused else 1


if __name__ == "__main__":
    sys.exit(main())
