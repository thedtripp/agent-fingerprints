#!/usr/bin/env python3
"""Validate data/agents.json against schema/agent.schema.json.

Failing checks (exit code 1):
  1. The schema is itself a valid JSON Schema (draft 2020-12).
  2. data/agents.json is a JSON array in canonical format
     (json.dumps(indent=2, sort_keys=True) plus a trailing newline), so every
     tool that rewrites it produces minimal diffs.
  3. Every record validates against the schema, and every date in it is a real
     calendar date.
  4. Record ids are unique and every record has at least one source.
  5. Every user_agents pattern compiles, in Python and in RE2 (which has no
     lookarounds or backreferences; the Go API needs RE2 syntax), matches each
     of its own samples, and has at least one sample (an empty list would make
     the check vacuous). Every user_agents[].excludes pattern compiles in both
     too, and matches none of the record's own samples (case-insensitively, as
     it is applied).
  6. A record with ip_ranges.feed_url has a snapshot_file that exists, parses,
     and holds at least one CIDR prefix.
  7. A vendor-verified record names at least one verification method.
  8. tls.capture_status is "captured" only when a JA4 or HTTP/2 fingerprint
     is present, and a record with a JA4 says "captured".
  9. data/ip-history.json is canonical and consistent: every record with a
     snapshot_file has a history whose last entry is that file, last
     confirmed on checked_on; every entry's file exists and holds prefixes,
     first_seen is the date in its file name and its earliest confirmation,
     and entries are in date order without overlapping.
 10. No user-agent sample names two agents. Each sample is matched against
     every record the way the Go API matches a request (check_ua_overlap):
     if two or more records claim it and they share no pattern or sample
     that matched, the API would call such a request ambiguous and decide
     nothing, so the records collide.

Warnings (printed, never fail): records not re-verified in STALE_DAYS days.

Usage: python3 tools/validate.py [--root PATH]
"""

import argparse
import datetime
import json
import re
import sys
from pathlib import Path

import re2
from jsonschema import Draft202012Validator, FormatChecker

STALE_DAYS = 90
PREFIX_KEYS = ("ipv4Prefix", "ipv6Prefix", "ip_prefix", "ipv6_prefix")

_RE2_OPTIONS = re2.Options()
_RE2_OPTIONS.log_errors = False  # reported as failures, not on stderr


def non_re2(pattern):
    """Return RE2's reason for rejecting pattern, or None if it compiles.

    The Go API compiles patterns with Go's regexp package, which takes RE2's
    syntax, so a pattern only Python accepts would stop the API from starting.
    """
    try:
        re2.compile(pattern, _RE2_OPTIONS)
    except re2.error as exc:
        reason = exc.args[0] if exc.args else exc
        return reason.decode("utf-8", "replace") if isinstance(reason, bytes) else str(reason)
    return None


def has_prefixes(path):
    try:
        doc = json.loads(path.read_text())
    except (OSError, json.JSONDecodeError):
        return False
    prefixes = doc.get("prefixes") if isinstance(doc, dict) else None
    # Same keys tools/snapshot_feeds.py accepts: Google-style and AWS-style (Amazon) feeds.
    return bool(prefixes) and any(
        isinstance(p, dict) and any(p.get(k) for k in PREFIX_KEYS) for p in prefixes
    )


def check_patterns(rid, user_agents):
    """User-agent patterns compile and match their own samples (rule 5)."""
    failures = []
    for ua in user_agents:
        pattern = ua.get("pattern", "")
        try:
            compiled = re.compile(pattern)
        except re.error as exc:
            failures.append(f"{rid}: pattern does not compile: {pattern!r} ({exc})")
            continue
        reason = non_re2(pattern)
        if reason:
            failures.append(f"{rid}: pattern {pattern!r} does not compile in RE2 "
                            f"(the Go API's regex engine): {reason}")
        if not ua.get("samples"):
            failures.append(f"{rid}: pattern {pattern!r} has no samples to test it against")
        for sample in ua.get("samples") or []:
            if not compiled.search(sample):
                failures.append(f"{rid}: pattern {pattern!r} does not match its sample {sample!r}")
    return failures


def check_excludes(rid, user_agents):
    """Exclude patterns compile and match none of the record's samples (rule 5)."""
    failures = []
    own_samples = [s for ua in user_agents for s in ua.get("samples") or []]
    for ua in user_agents:
        for exclude in ua.get("excludes") or []:
            pattern = exclude.get("pattern", "") if isinstance(exclude, dict) else ""
            try:
                compiled = re.compile(pattern, re.IGNORECASE)
            except re.error as exc:
                failures.append(f"{rid}: exclude pattern does not compile: {pattern!r} ({exc})")
                continue
            reason = non_re2(pattern)
            if reason:
                failures.append(f"{rid}: exclude pattern {pattern!r} does not compile in RE2 "
                                f"(the Go API's regex engine): {reason}")
            for sample in own_samples:
                if compiled.search(sample):
                    failures.append(f"{rid}: exclude pattern {pattern!r} matches the record's own "
                                    f"sample {sample!r}")
    return failures


def check_ip_ranges(rid, identity, root):
    """A published feed has a usable snapshot (rule 6)."""
    failures = []
    ip = identity.get("ip_ranges") or {}
    if ip.get("feed_url"):
        snap = ip.get("snapshot_file")
        if not snap:
            failures.append(f"{rid}: has a feed_url but no snapshot_file")
        elif not has_prefixes(root / snap):
            failures.append(f"{rid}: snapshot_file {snap} is missing or holds no CIDR prefixes")
    return failures


def check_verification(rid, record):
    """A vendor-verified record names a method (rule 7)."""
    failures = []
    ver = record.get("verification") or {}
    if ver.get("tier") == "vendor-verified" and not ver.get("methods"):
        failures.append(f"{rid}: vendor-verified but verification.methods is empty")
    return failures


def check_tls(rid, identity):
    """The capture status agrees with the fingerprints (rule 8)."""
    failures = []
    tls = identity.get("tls") or {}
    has_capture = bool(tls.get("ja4") or tls.get("http2_fingerprint"))
    if tls.get("capture_status") == "captured" and not has_capture:
        failures.append(f"{rid}: tls.capture_status is captured but no JA4 or HTTP/2 fingerprint")
    if tls.get("ja4") and tls.get("capture_status") != "captured":
        failures.append(f"{rid}: has a JA4 but tls.capture_status is not captured")
    return failures


def check_record(record, validator, root):
    """Every rule that looks at one record on its own."""
    rid = record.get("id", "<missing id>")
    failures = []
    for err in sorted(validator.iter_errors(record), key=lambda e: list(e.path)):
        path = ".".join(str(p) for p in err.path) or "<root>"
        failures.append(f"{rid}: schema error at {path}: {err.message}")
    if not record.get("sources"):
        failures.append(f"{rid}: no sources")
    identity = record.get("identity") or {}
    user_agents = identity.get("user_agents") or []
    failures += check_patterns(rid, user_agents)
    failures += check_excludes(rid, user_agents)
    failures += check_ip_ranges(rid, identity, root)
    failures += check_verification(rid, record)
    failures += check_tls(rid, identity)
    return failures


def check(root: Path, today=None):
    """Return (failures, warnings, record_count) for the dataset under root."""
    schema = json.loads((root / "schema" / "agent.schema.json").read_text())
    raw = (root / "data" / "agents.json").read_text()
    failures, warnings = [], []

    try:
        Draft202012Validator.check_schema(schema)
    except Exception as exc:  # jsonschema.SchemaError
        return [f"schema invalid: {exc}"], warnings, 0

    records = json.loads(raw)
    if not isinstance(records, list):
        return ["data: agents.json is not a JSON array"], warnings, 0

    if raw != json.dumps(records, indent=2, sort_keys=True) + "\n":
        failures.append("data/agents.json is not in canonical format "
                        "(rewrite with json.dumps(indent=2, sort_keys=True) + newline)")

    # Formats are only annotations unless a checker is passed. "date" rejects
    # dates that have the right shape but do not exist, such as 2026-13-45.
    validator = Draft202012Validator(schema, format_checker=FormatChecker(formats=["date"]))
    today = today or datetime.date.today()
    seen_ids = set()

    for record in records:
        rid = record.get("id", "<missing id>")

        if rid in seen_ids:
            failures.append(f"{rid}: duplicate id")
        seen_ids.add(rid)

        failures += check_record(record, validator, root)

        try:
            age = (today - datetime.date.fromisoformat(record.get("last_verified", ""))).days
            if age > STALE_DAYS:
                warnings.append(f"{rid}: last verified {age} days ago")
        except ValueError:
            pass  # already a schema error: the "date" format check above rejects it

    failures.extend(check_history(root, records))
    failures.extend(check_ua_overlap(records))
    return failures, warnings, len(records)


# The Go API (data.go) also matches a pattern shaped "Token/\d..." by its bare
# product token, without a version ("GPTBot;"), case-sensitively and only as
# a whole token. These mirror tokenRe and bareTokenRe there.
_TOKEN_PATTERN = re.compile(r"^([A-Za-z][A-Za-z0-9-]*)/\\d")


def _bare_token(token):
    return re.compile(r"(^|[ (;,])" + re.escape(token) + r"($|[ ;),/])")


def ua_matchers(records):
    """Per record: (id, [(key, matcher)], [exclude regexes]), as the API builds them."""
    out = []
    for record in records:
        identity = record.get("identity") or {}
        rules, excludes = [], []
        for ua in identity.get("user_agents") or []:
            pattern = ua.get("pattern", "")
            try:
                compiled = re.compile(pattern, re.IGNORECASE)
            except re.error:
                continue  # reported by the pattern check
            token = _TOKEN_PATTERN.match(pattern)
            bare = _bare_token(token.group(1)) if token else None
            rules.append((pattern, lambda s, c=compiled, b=bare: bool(c.search(s) or (b and b.search(s)))))
            for sample in ua.get("samples") or []:
                rules.append(("sample:" + sample, lambda s, x=sample: s == x))
            for exclude in ua.get("excludes") or []:
                try:
                    excludes.append(re.compile(exclude.get("pattern", ""), re.IGNORECASE))
                except (re.error, AttributeError):
                    pass  # reported by the exclude check
        out.append((record.get("id", "<missing id>"), rules, excludes))
    return out


def claims(matchers, ua):
    """Return {record id: set of keys that matched} for a user agent."""
    found = {}
    for rid, rules, excludes in matchers:
        if any(x.search(ua) for x in excludes):
            continue
        keys = {key for key, match in rules if match(ua)}
        if keys:
            found[rid] = keys
    return found


def check_ua_overlap(records):
    """Report samples that two or more records claim with no shared key."""
    matchers = ua_matchers(records)
    failures, seen = [], set()
    for record in records:
        rid = record.get("id", "<missing id>")
        for ua in (record.get("identity") or {}).get("user_agents") or []:
            for sample in ua.get("samples") or []:
                if sample in seen:
                    continue
                seen.add(sample)
                found = claims(matchers, sample)
                if len(found) > 1 and not set.intersection(*found.values()):
                    others = ", ".join(sorted(r for r in found if r != rid))
                    failures.append(f"{rid}: sample {sample!r} is also claimed by {others}; "
                                    "the API would treat it as naming several agents")
    return failures


DATE_IN_NAME = re.compile(r"(\d{4}-\d{2}-\d{2})\.json$")


def _is_date(value):
    try:
        datetime.date.fromisoformat(value)
        return isinstance(value, str) and len(value) == 10
    except (TypeError, ValueError):
        return False


def check_history(root, records):
    """Check data/ip-history.json against agents.json and the snapshot files."""
    path = root / "data" / "ip-history.json"
    if not path.exists():
        return ["data/ip-history.json is missing"]
    raw = path.read_text()
    try:
        doc = json.loads(raw)
    except json.JSONDecodeError as exc:
        return [f"data/ip-history.json does not parse: {exc}"]
    failures = []
    if raw != json.dumps(doc, indent=2, sort_keys=True) + "\n":
        failures.append("data/ip-history.json is not in canonical format "
                        "(rewrite with json.dumps(indent=2, sort_keys=True) + newline)")
    feeds = doc.get("feeds") if isinstance(doc, dict) else None
    if not isinstance(feeds, dict):
        return failures + ["data/ip-history.json has no feeds object"]

    by_id = {r.get("id"): r for r in records}
    for rid, entries in feeds.items():
        if rid not in by_id:
            failures.append(f"ip-history: {rid} is not a record in agents.json")
            continue
        if not isinstance(entries, list) or not entries:
            failures.append(f"ip-history: {rid} has no snapshots")
            continue
        prev_last = None
        seen_files = set()
        for e in entries:
            f = e.get("file") if isinstance(e, dict) else None
            first = e.get("first_seen") if isinstance(e, dict) else None
            conf = e.get("confirmed") if isinstance(e, dict) else None
            if not f or not _is_date(first) or not isinstance(conf, list) or not conf \
                    or not all(_is_date(d) for d in conf):
                failures.append(f"ip-history: {rid}: malformed entry {e!r}")
                continue
            if f in seen_files:
                failures.append(f"ip-history: {rid}: {f} is listed twice")
            seen_files.add(f)
            if not has_prefixes(root / f):
                failures.append(f"ip-history: {rid}: {f} is missing or holds no CIDR prefixes")
            m = DATE_IN_NAME.search(f)
            if not m or m.group(1) != first:
                failures.append(f"ip-history: {rid}: first_seen {first} is not the date in {f}")
            if conf != sorted(set(conf)):
                failures.append(f"ip-history: {rid}: {f}: confirmed dates are not sorted and unique")
            if conf[0] != first:
                failures.append(f"ip-history: {rid}: {f}: the earliest confirmation is not first_seen")
            if prev_last is not None and first <= prev_last:
                failures.append(f"ip-history: {rid}: {f} was first seen on {first}, "
                                f"not after the previous snapshot's last confirmation {prev_last}")
            prev_last = max(conf)

    for r in records:
        ip = (r.get("identity") or {}).get("ip_ranges") or {}
        snap = ip.get("snapshot_file")
        if not ip.get("feed_url") or not snap:
            continue
        rid = r["id"]
        entries = feeds.get(rid)
        if not isinstance(entries, list) or not entries or not isinstance(entries[-1], dict):
            failures.append(f"ip-history: {rid} has a snapshot_file but no history")
            continue
        last = entries[-1]
        if last.get("file") != snap:
            failures.append(f"ip-history: {rid}: the last snapshot is {last.get('file')}, "
                            f"but snapshot_file is {snap}")
        conf = last.get("confirmed") or []
        if ip.get("checked_on") and (not conf or conf[-1] != ip["checked_on"]):
            failures.append(f"ip-history: {rid}: last confirmed {conf[-1] if conf else None}, "
                            f"but checked_on is {ip['checked_on']}")
    return failures


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", default=str(Path(__file__).resolve().parent.parent))
    args = parser.parse_args()

    failures, warnings, count = check(Path(args.root))
    print(f"records: {count}")
    for w in warnings:
        print(f"  warning: {w}")
    if failures:
        print(f"FAIL ({len(failures)} problem(s)):")
        for failure in failures:
            print(f"  - {failure}")
        return 1
    print("validation: PASS (schema, canonical format, records, UA patterns, UA overlap, snapshots, feed history, tiers, TLS status)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
