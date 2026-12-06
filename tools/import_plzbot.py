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

MCP handshakes: plzbot's /mcp endpoint stores each `initialize` request with
a `server.mcp[]` observation group (plzbot schema 1.1.0): mcp.client_info.name,
.version, .title, mcp.protocol_version, mcp.capabilities (raw = the verbatim
params, normalized = sorted capability keys), mcp.transport and, when known,
mcp.bridge. These are the client's own claims, kept separate from measured
signals in plzbot, and they go into the matching record's identity.mcp with a
capability fingerprint (sorted capability names plus their true flags, e.g.
"elicitation;roots{listChanged};sampling"). A handshake that arrives through a
bridge (mcp.bridge set, e.g. mcp-remote) still contributes the client's claims,
but its JA4 and user agent describe the bridge, so they are never merged.
List-endpoint rows carry no doc, so MCP data needs the detail documents.

Merging is OBSERVED data only: declared user_agents entries are never
modified. A matched fingerprint contributes its JA4 / HTTP/2 fingerprint
to identity.tls (the most recent capture goes in tls.ja4; any other JA4 the
same agent presented is kept in tls.other_captures, never overwritten), and its user-agent string as a NEW user_agents entry
reusing the matched declared pattern, sourced to the plzbot export.

A claim is checked before it is credited. When the matched record is verified
by the operator's IP feed or reverse DNS, a visit is merged only if its source
address is inside one of that record's feed snapshots; otherwise the visit is
left out (and listed in docs/import-candidates.json without its address),
because a user agent alone is self-declared. Example: Claude Code's WebFetch
sends a Claude-User user agent from the user's own machine, and crediting that
capture once gave Claude-User a laptop's TLS fingerprint. Records verified by
reverse DNS only cannot be checked offline, so they take no plzbot captures.
The address is read for this check only. IP addresses and hostnames from the
export are never written anywhere.

Usage:
  python3 tools/import_plzbot.py EXPORT.json [--dry-run] [--repo PATH]
                                 [--create-mcp-clients]

  --create-mcp-clients  also create a new `mcp-client` record (tier observed)
                        for each MCP client name no record knows yet. Without
                        it, unknown MCP clients only land in
                        docs/import-candidates.json for review.

Exit code 0 on success (including "nothing to change"), 1 on failure.
If the merged dataset would fail tools/validate.py, nothing is written.
"""

import argparse
import copy
import datetime
import ipaddress
import json
import re
import shutil
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import validate  # noqa: E402

PLZBOT_SOURCE = "plzbot.me admin export"
REPO_ROOT = Path(__file__).resolve().parent.parent
# Verification methods that make a user-agent match only a claim to be checked.
VENDOR_METHODS = {"ip-feed", "rdns"}
MCP_SOURCE = "plzbot.me admin export (MCP handshake)"
DEFAULT_DATE = datetime.date.today().isoformat()  # fallback capture date if a record has none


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

    Never reads hostname / host / target. The source address is kept only to
    check the claim against the matched record's IP feed (see merge); it is
    never written anywhere.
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

    mcp = _mcp_claims(doc)

    stamp = item.get("seen_at")
    if not (isinstance(stamp, str) and stamp):
        stamp = (doc.get("request") or {}).get("receivedAt") or doc.get("generatedAt")
    date = stamp[:10] if isinstance(stamp, str) and len(stamp) >= 10 else DEFAULT_DATE

    if not (ua or agent or ja4 or mcp):
        return None
    visit_id = item.get("id") if isinstance(item.get("id"), str) else None
    ip = item.get("ip") if isinstance(item.get("ip"), str) else None
    return {"ua": ua, "agent": agent, "ja4": ja4, "http2": http2, "date": date, "mcp": mcp,
            "visit_id": visit_id, "ip": ip}


MAX_MCP_PARTS = 50
MAX_MCP_TEXT = 100


def _short(value, limit=MAX_MCP_TEXT):
    return value[:limit] if isinstance(value, str) and value else None


def _mcp_claims(doc):
    """The client's declared MCP identity from a doc's server.mcp[] group, or None.

    Everything here is client-chosen text that plzbot stores verbatim, so
    strings are capped and only capability names and true flags survive.
    """
    obs = {o.get("id"): o for o in (doc.get("server") or {}).get("mcp") or []
           if isinstance(o, dict) and o.get("status") == "observed"}

    def text(obs_id):
        o = obs.get(obs_id)
        return _short(o.get("raw")) if o else None

    name = text("mcp.client_info.name")
    if not name:
        return None
    caps = None
    cap_obs = obs.get("mcp.capabilities")
    if cap_obs:
        raw = cap_obs.get("raw")
        raw_caps = raw.get("capabilities") if isinstance(raw, dict) else None
        if isinstance(raw_caps, dict):
            caps = raw_caps
        elif isinstance(cap_obs.get("normalized"), list):
            caps = cap_obs["normalized"]
    return {"name": name, "version": text("mcp.client_info.version"), "title": text("mcp.client_info.title"),
            "capabilities": caps, "transport": text("mcp.transport") or "streamable-http",
            "bridge": text("mcp.bridge")}


def capability_fingerprint(caps):
    """Canonical string for an MCP capabilities value, or None when empty.

    From the raw capabilities object: sorted capability names, each followed
    by its sorted true flags in braces, with `experimental` expanded to
    experimental.<key> as plzbot does. {"roots": {"listChanged": true},
    "sampling": {}} becomes "roots{listChanged};sampling". A list of already
    normalized capability keys (plzbot's normalized form) is joined as is.
    """
    if isinstance(caps, list):
        keys = sorted(_short(k) for k in caps if _short(k))[:MAX_MCP_PARTS]
        return ";".join(keys) or None
    if not isinstance(caps, dict) or not caps:
        return None
    parts = []
    for name in caps:
        value = caps[name]
        if name == "experimental" and isinstance(value, dict):
            parts.extend(f"experimental.{_short(k)}" for k in value if _short(k))
            continue
        flags = sorted(_short(k) for k, v in value.items() if v is True and _short(k)) if isinstance(value, dict) else []
        if _short(name):
            parts.append(_short(name) + ("{" + ",".join(flags) + "}" if flags else ""))
    return ";".join(sorted(parts)[:MAX_MCP_PARTS]) or None


def slug(text):
    return re.sub(r"-+", "-", re.sub(r"[^a-z0-9]+", "-", (text or "").lower())).strip("-")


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


def match_by_mcp_name(name, records):
    target = (name or "").strip().lower()
    for record in records:
        mcp = (record.get("identity") or {}).get("mcp")
        if isinstance(mcp, dict) and target in [n.lower() for n in mcp.get("client_info_names") or []]:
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

HARNESS_CATEGORIES = ("automation-stack", "framework-identity")


def new_mcp_record(mcp, fp, records):
    """A minimal observed record for an MCP client no record knows yet."""
    base = f"mcp-{slug(mcp['name'])}" or "mcp-client"
    taken = {r["id"] for r in records}
    rid, n = base, 2
    while rid in taken:
        rid, n = f"{base}-{n}", n + 1
    return {
        "category": "mcp-client",
        "declared_vs_observed": {"discrepancies": []},
        "first_seen": fp["date"],
        "id": rid,
        "identity": {
            "headers": None, "ip_ranges": None, "rdns": None,
            "mcp": {"capability_fingerprint": None, "client_info_names": [],
                    "client_info_versions_observed": [], "transports": []},
            "tls": {"ja4": None, "ja4h": None, "http2_fingerprint": None,
                    "capture_status": "not-captured"},
            "user_agents": [],
            "web_bot_auth": None,
        },
        "last_verified": fp["date"],
        "name": mcp.get("title") or mcp["name"],
        "operator": {"name": "Unknown", "url": None},
        "purpose": (f"MCP client that names itself {mcp['name']!r} in the initialize handshake. "
                    "The operator has not been researched yet; the name is the client's own claim."),
        "sources": [MCP_SOURCE],
        "status": "active",
        "verification": {"methods": ["mcp-handshake"], "tier": "observed",
                         "spoofing_notes": "clientInfo.name is chosen by the client and can be copied; compare the capability fingerprint and TLS fingerprint too."},
    }


def merge_mcp(record, mcp, stats):
    """Fold a handshake into record.identity.mcp. Observed claims only."""
    identity = record.setdefault("identity", {})
    block = identity.get("mcp")
    if not isinstance(block, dict):
        block = {"capability_fingerprint": None, "client_info_names": [],
                 "client_info_versions_observed": [], "transports": []}
        identity["mcp"] = block
    before = copy.deepcopy(block)
    if mcp["name"] not in block.setdefault("client_info_names", []):
        block["client_info_names"].append(mcp["name"])
    version = mcp.get("version")
    if version and version not in block.setdefault("client_info_versions_observed", []):
        block["client_info_versions_observed"].append(version)
    cap = capability_fingerprint(mcp.get("capabilities"))
    if cap:
        block["capability_fingerprint"] = cap
    transport = mcp.get("transport") or "streamable-http"
    if transport not in block.setdefault("transports", []):
        block["transports"].append(transport)
    if block != before:
        stats["mcp_merged"] += 1
    sources = record.setdefault("sources", [])
    if MCP_SOURCE not in sources:
        sources.append(MCP_SOURCE)


def _remember_capture(others, ja4, http2, captured_on):
    """Keep a capture in tls.other_captures, merging with an entry for the same fingerprint."""
    if not (ja4 or http2):
        return False
    for entry in others:
        same_ja4 = entry.get("ja4") == ja4
        h2_ok = http2 is None or entry.get("http2_fingerprint") in (None, http2)
        if same_ja4 and h2_ok:
            changed = False
            if http2 and not entry.get("http2_fingerprint"):
                entry["http2_fingerprint"] = http2
                changed = True
            if captured_on and (not entry.get("captured_on") or captured_on > entry["captured_on"]):
                entry["captured_on"] = captured_on
                changed = True
            return changed
    others.append({"ja4": ja4, "http2_fingerprint": http2, "captured_on": captured_on})
    return True


def merge_tls(tls, ja4, http2, date):
    """Merge one observed (JA4, HTTP/2) capture into a record's tls object.

    tls.ja4 / tls.http2_fingerprint / tls.captured_on hold the MOST RECENT
    capture. A different fingerprint never overwrites history: an older one is
    kept in tls.other_captures, and when a newer one takes over the top-level
    slot the capture it replaces moves to other_captures. Partial information
    (a list row with a JA4 but no HTTP/2 fingerprint, or the detail document
    that completes it) fills gaps instead of counting as a conflict. Returns
    (changed, kept) where kept is True if other_captures gained an entry.
    Call with captures in ascending date order. A record imported before
    captured_on existed has no date for its top-level capture, so the first
    differing capture is treated as newer; after that the date is recorded.
    """
    if not (ja4 or http2):
        return False, False
    before = copy.deepcopy(tls)
    cur_ja4, cur_h2, cur_date = tls.get("ja4"), tls.get("http2_fingerprint"), tls.get("captured_on")
    empty = cur_ja4 is None and cur_h2 is None
    compatible = empty or ((ja4 is None or cur_ja4 is None or ja4 == cur_ja4)
                           and (http2 is None or cur_h2 is None or http2 == cur_h2))
    kept = False
    if compatible:
        if ja4 and not cur_ja4:
            tls["ja4"] = ja4
        if http2 and not cur_h2:
            tls["http2_fingerprint"] = http2
        if cur_date is None or date > cur_date:
            tls["captured_on"] = date
    else:
        others = tls.setdefault("other_captures", [])
        if cur_date is None or date >= cur_date:
            kept = _remember_capture(others, cur_ja4, cur_h2, cur_date)
            tls["ja4"], tls["http2_fingerprint"], tls["captured_on"] = ja4, http2, date
            others[:] = [o for o in others
                         if not (o.get("ja4") == ja4 and o.get("http2_fingerprint") in (None, http2))]
        else:
            kept = _remember_capture(others, ja4, http2, date)
        others.sort(key=lambda o: (o.get("captured_on") or "", o.get("ja4") or ""), reverse=True)
    if not tls.get("other_captures"):
        tls.pop("other_captures", None)
    changed = tls != before
    if changed:
        tls["capture_status"] = "captured"
    return changed, kept


class FeedIndex:
    """The prefixes of every stored snapshot of each record's IP feed."""

    def __init__(self, repo=REPO_ROOT):
        self.repo = Path(repo)
        self._networks = {}
        self._history = None

    def _feed_files(self, record):
        if self._history is None:
            path = self.repo / "data" / "ip-history.json"
            self._history = json.loads(path.read_text()).get("feeds", {}) if path.exists() else {}
        files = {entry["file"] for entry in self._history.get(record["id"], []) if entry.get("file")}
        current = ((record.get("identity") or {}).get("ip_ranges") or {}).get("snapshot_file")
        if current:
            files.add(current)
        return sorted(files)

    def networks(self, record):
        rid = record["id"]
        if rid not in self._networks:
            nets = []
            for rel in self._feed_files(record):
                try:
                    doc = json.loads((self.repo / rel).read_text())
                except (OSError, json.JSONDecodeError):
                    continue
                for entry in doc.get("prefixes", []) if isinstance(doc, dict) else []:
                    for key in validate.PREFIX_KEYS:
                        value = entry.get(key) if isinstance(entry, dict) else None
                        if value:
                            try:
                                nets.append(ipaddress.ip_network(value, strict=False))
                            except ValueError:
                                pass
            self._networks[rid] = nets
        return self._networks[rid]


def needs_verification(record):
    """True if the operator publishes a check, so a user-agent match is only a claim."""
    methods = set((record.get("verification") or {}).get("methods") or [])
    return bool(methods & VENDOR_METHODS)


def address_verifies(record, ip, feeds):
    """True if ip is inside any stored snapshot of the record's IP feed."""
    try:
        addr = ipaddress.ip_address(ip or "")
    except ValueError:
        return False
    return any(addr in net for net in feeds.networks(record))


def merge(records, extracted, create_mcp=False, feeds=None):
    """Merge extracted fingerprints into records (mutated in place).

    Returns (stats, candidates). Never touches declared entries. Records in
    HARNESS_CATEGORIES are owned by tools/capture_harness.py and are never
    changed here: arbitrary visitor traffic that happens to look like curl or
    Node says nothing about the versioned captures those records hold.
    """
    feeds = feeds if feeds is not None else FeedIndex()
    stats = {"read": len(extracted), "matched": 0, "tls_merged": 0,
             "ua_entries_added": 0, "unmatched": 0, "harness_owned": 0, "unverified": 0,
             "mcp_merged": 0, "mcp_created": 0, "mcp_bridged": 0, "tls_kept": 0}
    candidates = []
    seen_candidates = set()

    for fp in sorted(extracted, key=lambda f: f["date"]):
        mcp = fp.get("mcp")
        record = match_by_mcp_name(mcp["name"], records) if mcp else None
        if record is None:
            record = match_by_name(fp["agent"], records)
        declared_entry = None
        if fp["ua"]:
            pat_record, pat_entry = match_by_pattern(fp["ua"], records)
            if record is None:
                record, declared_entry = pat_record, pat_entry
            elif pat_record is record:
                declared_entry = pat_entry

        if record is not None and record.get("category") in HARNESS_CATEGORIES:
            stats["harness_owned"] += 1
            continue

        if record is not None and needs_verification(record) and not address_verifies(record, fp.get("ip"), feeds):
            stats["unverified"] += 1
            key = (fp["ja4"], fp["ua"], record["id"])
            if key not in seen_candidates:
                seen_candidates.add(key)
                candidates.append({
                    "ja4": fp["ja4"],
                    "user_agent": fp["ua"],
                    "reason": f"claims {record['id']}, but the source address is not in its published "
                              "IP feed (or it has no feed to check offline): not credited",
                })
            continue

        if record is None and mcp and create_mcp:
            record = new_mcp_record(mcp, fp, records)
            records.append(record)
            stats["mcp_created"] += 1

        if record is None:
            stats["unmatched"] += 1
            key = (fp["ja4"], fp["ua"], (mcp or {}).get("name"))
            if key not in seen_candidates:
                seen_candidates.add(key)
                cand = {
                    "ja4": fp["ja4"],
                    "user_agent": fp["ua"],
                    "reason": "no plzbot agent-name or user-agent pattern match",
                }
                if mcp:
                    cand["mcp_client"] = {
                        "name": mcp["name"], "version": mcp.get("version"),
                        "capability_fingerprint": capability_fingerprint(mcp.get("capabilities")),
                    }
                    cand["reason"] = "MCP client not in the dataset (use --create-mcp-clients)"
                candidates.append(cand)
            continue

        stats["matched"] += 1
        identity = record.setdefault("identity", {})
        if mcp:
            merge_mcp(record, mcp, stats)
            if mcp.get("bridge"):
                # The JA4 and user agent are the bridge's (e.g. mcp-remote), not the client's.
                stats["mcp_bridged"] += 1
                continue

        # --- TLS layer (observed) ---
        tls = identity.get("tls")
        if not isinstance(tls, dict):
            tls = {"ja4": None, "ja4h": None, "http2_fingerprint": None,
                   "capture_status": "not-captured"}
            identity["tls"] = tls
        tls_changed, kept = merge_tls(tls, fp["ja4"], fp["http2"], fp["date"])
        if tls_changed:
            stats["tls_merged"] += 1
        if kept:
            stats["tls_kept"] += 1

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
# Sightings (feeds the Agentdex "seen" state)
# --------------------------------------------------------------------------

MAX_VISIT_IDS = 5000


def census_token_in(ua, tokens):
    """The longest census token that occurs in a user-agent string, or None."""
    if not ua:
        return None
    low = ua.lower()
    best = None
    for token in tokens:
        if len(token) >= 4 and token.lower() in low and (best is None or len(token) > len(best)):
            best = token
    return best


def record_sightings(sightings, tokens, extracted):
    """Tally census tokens seen in exported user agents. Returns the number of new sightings.

    Stores only counts, dates and visit UUIDs (so re-importing an overlapping
    export does not double count). Never stores an IP address or hostname.
    """
    entries = sightings.setdefault("entries", {})
    new = 0
    for fp in extracted:
        token = census_token_in(fp["ua"], tokens)
        if not token:
            continue
        e = entries.setdefault(token, {"count": 0, "first_seen": fp["date"], "last_seen": fp["date"], "visit_ids": []})
        if fp["visit_id"] and fp["visit_id"] in e["visit_ids"]:
            continue
        e["count"] += 1
        e["first_seen"] = min(e["first_seen"], fp["date"])
        e["last_seen"] = max(e["last_seen"], fp["date"])
        if fp["visit_id"]:
            e["visit_ids"] = (e["visit_ids"] + [fp["visit_id"]])[-MAX_VISIT_IDS:]
        new += 1
    return new


# --------------------------------------------------------------------------
# Validation gate
# --------------------------------------------------------------------------

def validates(repo_root, records):
    """Run the repo's validator on a temp copy of schema/ and data/ holding the merged records."""
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        shutil.copytree(repo_root / "schema", tmp / "schema")
        shutil.copytree(repo_root / "data", tmp / "data")  # snapshots must resolve
        (tmp / "data" / "agents.json").write_text(
            json.dumps(records, indent=2, sort_keys=True) + "\n")
        failures, _, _ = validate.check(tmp)
        return not failures, "\n".join(f"  - {f}" for f in failures)


# --------------------------------------------------------------------------

def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("export", help="plzbot admin export JSON file")
    parser.add_argument("--dry-run", action="store_true",
                        help="report what would change; write nothing")
    parser.add_argument("--repo", default=str(Path(__file__).resolve().parent.parent),
                        help="dataset repo root (default: this repo)")
    parser.add_argument("--create-mcp-clients", action="store_true",
                        help="create an mcp-client record for each unknown MCP client name")
    args = parser.parse_args()

    repo = Path(args.repo)
    data_path = repo / "data" / "agents.json"
    candidates_path = repo / "docs" / "import-candidates.json"

    payload = json.loads(Path(args.export).read_text())
    extracted = [e for e in (extract(x) for x in collect_items(payload)) if e]

    records = json.loads(data_path.read_text())
    merged = copy.deepcopy(records)
    stats, candidates = merge(merged, extracted, create_mcp=args.create_mcp_clients,
                              feeds=FeedIndex(repo))

    census_path = repo / "data" / "census.json"
    sightings_path = repo / "data" / "sightings.json"
    tokens = ([e["token"] for e in json.loads(census_path.read_text())["entries"]]
              if census_path.exists() else [])
    sightings = json.loads(sightings_path.read_text()) if sightings_path.exists() else {}
    sightings_before = copy.deepcopy(sightings)
    new_sightings = record_sightings(sightings, tokens, extracted)

    changed = merged != records
    print(f"census sightings added: {new_sightings}")
    print(f"fingerprints read: {stats['read']}")
    print(f"matched: {stats['matched']}  unmatched: {stats['unmatched']}  "
          f"left to the harness: {stats['harness_owned']}  "
          f"not credited (address failed the claimed agent's feed): {stats['unverified']}")
    print(f"tls merges: {stats['tls_merged']}  other JA4 captures kept: {stats['tls_kept']}  "
          f"observed UA entries added: {stats['ua_entries_added']}")
    print(f"mcp handshakes merged: {stats['mcp_merged']}  mcp clients created: "
          f"{stats['mcp_created']}  via a bridge (TLS not merged): {stats['mcp_bridged']}")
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

    if sightings != sightings_before:
        sightings_path.write_text(json.dumps(sightings, indent=2, sort_keys=True) + "\n")
        print("sightings.json updated")

    if candidates:
        existing = []
        if candidates_path.exists():
            try:
                existing = json.loads(candidates_path.read_text())
            except json.JSONDecodeError:
                existing = []
        def ckey(c):
            return (c.get("ja4"), c.get("user_agent"), (c.get("mcp_client") or {}).get("name"))
        seen = {ckey(c) for c in existing}
        fresh = [c for c in candidates if ckey(c) not in seen]
        if fresh:
            candidates_path.write_text(
                json.dumps(existing + fresh, indent=2, sort_keys=True) + "\n")
            print(f"import-candidates.json: {len(fresh)} new unmatched fingerprint(s)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
