#!/usr/bin/env python3
"""Import observed fingerprints from a plzbot.me admin export into the dataset.

Source shapes (from thedtripp/plzbot.me, src/server/admin.ts):

  List endpoint  GET /api/v1/admin/fingerprints
    { "rows": [ { "id", "seen_at", "kind", "ip", "hostname", "host",
                  "ja4", "ua", "agent", "agent_category", "rules" } ],
      "hasMore": bool }
    `agent` is plzbot's self-identified signature name (the `value.name` of
    the doc's `derived.client_signature` attribute); may be null.

  Detail endpoint  GET /api/v1/admin/fingerprint?id=<uuid>
    { "id", "seen_at", "kind", "ip", "hostname", "host", "target",
      "fingerprint", "visits_with_this_fingerprint", "doc": <Fingerprint> }
    where doc.derived[] holds { id: "derived.ja4", value: "<ja4 string>" }
    and doc.server.http[] holds the "http.headers.user_agent" observation.

An export file may be a bare array, a list-endpoint object, or such an
object/array with detail docs appended (under "details" or in the array).

Merging is OBSERVED data only: declared user_agents entries are never
modified. A matched fingerprint contributes its JA4 / HTTP/2 fingerprint
to identity.tls, and its user-agent string as a NEW user_agents entry
reusing the matched declared pattern, sourced to the plzbot export.
IP addresses and hostnames from the export are never written anywhere.

Usage:
  python3 tools/import_plzbot.py EXPORT.json [--dry-run] [--repo PATH]

Exit code 0 on success (including "nothing to change"), 1 on failure.
If the merged dataset would fail tools/validate.py, nothing is written.
"""

import argparse
import copy
import json
import re
import subprocess
import sys
import tempfile
from pathlib import Path

PLZBOT_SOURCE = "plzbot.me admin export"
DEFAULT_DATE = "2026-11-28"  # fallback capture date if a record has none


# --------------------------------------------------------------------------
# Export loading / normalization
# --------------------------------------------------------------------------

def collect_items(payload):
    """Flatten any accepted export shape into a list of raw items."""
    items = []
    if isinstance(payload, list):
        items.extend(x for x in payload if isinstance(x, dict))
    elif isinstance(payload, dict):
        if "doc" in payload or "ua" in payload or "ja4" in payload:
            items.append(payload)
        for key in ("rows", "fingerprints", "details", "detail", "items", "data"):
            value = payload.get(key)
            if isinstance(value, list):
                items.extend(x for x in value if isinstance(x, dict))
            elif isinstance(value, dict):
                items.append(value)
    return items


def _obs_value(observations, obs_id):
    for obs in observations or []:
        if isinstance(obs, dict) and obs.get("id") == obs_id:
            for field in ("raw", "normalized"):
                value = obs.get(field)
                if isinstance(value, str) and value:
                    return value
    return None


def _derived_value(doc, pred):
    for attr in doc.get("derived") or []:
        if isinstance(attr, dict) and pred(attr.get("id") or ""):
            value = attr.get("value")
            if isinstance(value, str) and value:
                return value
    return None


def _http2_fingerprint(doc):
    """Best available HTTP/2 fingerprint string from a Fingerprint doc."""
    value = _derived_value(doc, lambda i: "http2" in i)
    if value:
        return value
    http2_obs = (doc.get("server") or {}).get("http2") or []
    for obs in http2_obs:
        if isinstance(obs, dict) and "fingerprint" in (obs.get("id") or ""):
            for field in ("normalized", "raw"):
                v = obs.get(field)
                if isinstance(v, str) and v:
                    return v
    for obs in http2_obs:
        if isinstance(obs, dict) and "settings" in (obs.get("id") or ""):
            v = obs.get("normalized")
            if isinstance(v, str) and v:
                return v
            raw = obs.get("raw")
            if isinstance(raw, list):  # [[id, value], ...] SETTINGS pairs
                try:
                    return ";".join(f"{int(k)}:{int(val)}" for k, val in raw)
                except (TypeError, ValueError):
                    return None
            if isinstance(raw, dict):
                return ";".join(f"{k}:{val}" for k, val in raw.items())
    return None


def extract(item):
    """Pull the fields we import out of one raw export item.

    Deliberately never reads ip / hostname / host / target.
    Returns None if the item carries nothing importable.
    """
    doc = item.get("doc") if isinstance(item.get("doc"), dict) else {}

    ua = item.get("ua")
    if not (isinstance(ua, str) and ua):
        ua = _obs_value((doc.get("server") or {}).get("http"),
                        "http.headers.user_agent")

    agent = item.get("agent")
    if not (isinstance(agent, str) and agent):
        agent = None
        for attr in doc.get("derived") or []:
            if isinstance(attr, dict) and attr.get("id") == "derived.client_signature":
                value = attr.get("value")
                if isinstance(value, dict) and isinstance(value.get("name"), str):
                    agent = value["name"]

    ja4 = item.get("ja4")
    if not (isinstance(ja4, str) and ja4):
        ja4 = _derived_value(doc, lambda i: i == "derived.ja4")

    http2 = _http2_fingerprint(doc) if doc else None

    stamp = item.get("seen_at")
    if not (isinstance(stamp, str) and stamp):
        stamp = (doc.get("request") or {}).get("receivedAt") or doc.get("generatedAt")
    date = stamp[:10] if isinstance(stamp, str) and len(stamp) >= 10 else DEFAULT_DATE

    if not (ua or agent or ja4):
        return None
    return {"ua": ua, "agent": agent, "ja4": ja4, "http2": http2, "date": date}


# --------------------------------------------------------------------------
# Matching
# --------------------------------------------------------------------------

def _norm(name):
    return re.sub(r"[^a-z0-9]", "", (name or "").lower())


def match_by_name(agent_name, records):
    if not agent_name:
        return None
    target = _norm(agent_name)
    for record in records:
        if target in (_norm(record.get("name")), _norm(record.get("id", "").split("-")[-1])):
            return record
    return None


def match_by_pattern(ua, records):
    """Return (record, declared_entry) for the first pattern matching ua."""
    if not ua:
        return None, None
    for record in records:
        identity = record.get("identity") or {}
        for entry in identity.get("user_agents") or []:
            pattern = entry.get("pattern")
            if not pattern:
                continue
            try:
                if re.search(pattern, ua):
                    return record, entry
            except re.error:
                continue
    return None, None


# --------------------------------------------------------------------------
# Merge
# --------------------------------------------------------------------------

def merge(records, extracted):
    """Merge extracted fingerprints into records (mutated in place).

    Returns (stats, candidates). Never touches declared entries.
    """
    stats = {"read": len(extracted), "matched": 0, "tls_merged": 0,
             "ua_entries_added": 0, "unmatched": 0}
    candidates = []
    seen_candidates = set()

    for fp in extracted:
        record = match_by_name(fp["agent"], records)
        declared_entry = None
        if fp["ua"]:
            pat_record, pat_entry = match_by_pattern(fp["ua"], records)
            if record is None:
                record, declared_entry = pat_record, pat_entry
            elif pat_record is record:
                declared_entry = pat_entry

        if record is None:
            stats["unmatched"] += 1
            key = (fp["ja4"], fp["ua"])
            if key not in seen_candidates:
                seen_candidates.add(key)
                candidates.append({
                    "ja4": fp["ja4"],
                    "user_agent": fp["ua"],
                    "reason": "no plzbot agent-name or user-agent pattern match",
                })
            continue

        stats["matched"] += 1
        identity = record.setdefault("identity", {})

        # --- TLS layer (observed) ---
        tls = identity.get("tls")
        if not isinstance(tls, dict):
            tls = {"ja4": None, "ja4h": None, "http2_fingerprint": None,
                   "capture_status": "not-captured"}
            identity["tls"] = tls
        tls_changed = False
        if fp["ja4"] and tls.get("ja4") != fp["ja4"]:
            tls["ja4"] = fp["ja4"]
            tls_changed = True
        if fp["http2"] and tls.get("http2_fingerprint") != fp["http2"]:
            tls["http2_fingerprint"] = fp["http2"]
            tls_changed = True
        if tls_changed:
            tls["capture_status"] = "captured"
            stats["tls_merged"] += 1

        # --- Observed user-agent entry (new entry; declared ones untouched) ---
        if fp["ua"] and declared_entry is not None:
            entries = identity.setdefault("user_agents", [])
            already = any(fp["ua"] in (e.get("samples") or []) for e in entries)
            if not already:
                entries.append({
                    "pattern": declared_entry["pattern"],
                    "samples": [fp["ua"]],
                    "source": PLZBOT_SOURCE,
                    "last_verified": fp["date"],
                })
                stats["ua_entries_added"] += 1

        # --- Provenance ---
        sources = record.setdefault("sources", [])
        if PLZBOT_SOURCE not in sources:
            sources.append(PLZBOT_SOURCE)

    return stats, candidates


# --------------------------------------------------------------------------
# Validation gate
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
            json.dumps(records, indent=2, sort_keys=True) + "\n")
        proc = subprocess.run(
            [sys.executable, str(tmp / "tools" / "validate.py")],
            capture_output=True, text=True)
        return proc.returncode == 0, proc.stdout + proc.stderr


# --------------------------------------------------------------------------

def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("export", help="plzbot admin export JSON file")
    parser.add_argument("--dry-run", action="store_true",
                        help="report what would change; write nothing")
    parser.add_argument("--repo", default=str(Path(__file__).resolve().parent.parent),
                        help="dataset repo root (default: this repo)")
    args = parser.parse_args()

    repo = Path(args.repo)
    data_path = repo / "data" / "agents.json"
    candidates_path = repo / "docs" / "import-candidates.json"

    payload = json.loads(Path(args.export).read_text())
    extracted = [e for e in (extract(x) for x in collect_items(payload)) if e]

    records = json.loads(data_path.read_text())
    merged = copy.deepcopy(records)
    stats, candidates = merge(merged, extracted)

    changed = merged != records
    print(f"fingerprints read: {stats['read']}")
    print(f"matched: {stats['matched']}  unmatched: {stats['unmatched']}")
    print(f"tls merges: {stats['tls_merged']}  observed UA entries added: "
          f"{stats['ua_entries_added']}")
    print(f"dataset changed: {changed}")

    if args.dry_run:
        print("dry-run: nothing written")
        return 0

    if changed:
        ok, output = validates(repo, merged)
        if not ok:
            print("merged data FAILED validation; agents.json not overwritten")
            print(output)
            return 1
        data_path.write_text(json.dumps(merged, indent=2, sort_keys=True) + "\n")
        print("agents.json updated and validated")

    if candidates:
        existing = []
        if candidates_path.exists():
            try:
                existing = json.loads(candidates_path.read_text())
            except json.JSONDecodeError:
                existing = []
        seen = {(c.get("ja4"), c.get("user_agent")) for c in existing}
        fresh = [c for c in candidates
                 if (c["ja4"], c["user_agent"]) not in seen]
        if fresh:
            candidates_path.write_text(
                json.dumps(existing + fresh, indent=2, sort_keys=True) + "\n")
            print(f"import-candidates.json: {len(fresh)} new unmatched fingerprint(s)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
