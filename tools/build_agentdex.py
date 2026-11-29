#!/usr/bin/env python3
"""Generate docs/agentdex.html: the dataset's coverage dashboard, as a collection page.

Crawlers cannot be summoned, only encountered. So each agent in the census
(data/census.json) carries the highest of three nested tiers it has reached:

  known   in the census (every agent in the census is known)
  seen    spotted in plzbot captures (data/sightings.json), or the dataset has
          a record for it that is not complete yet
  caught  the dataset holds a complete record (see is_complete below)

The tiers nest: a caught agent has also been seen, and a seen or caught agent
is also known. The page counters follow the nesting: known counts every
agent in the census, seen counts seen and caught agents, and caught counts
only complete records. Each card still shows the single highest tier.

A record is complete when it has a source, a tier that is not unverified or
disputed, at least one user-agent sample, and at least one way to verify a
claim (a published IP feed with a snapshot, rDNS suffixes, Web Bot Auth, or a
captured TLS fingerprint). Control-token records never send traffic, so a
source and a tier are enough.

Records the census does not list (the harness's HTTP clients and SDKs) are not
counted in the progress figure; the page reports them separately.

Usage: python3 tools/build_agentdex.py   (writes docs/agentdex.html and docs/badge-caught.svg)
"""

import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from build_preview import CSS, LOGO_FILES, esc, humanize, logo_html  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "docs" / "agentdex.html"
BADGE = ROOT / "docs" / "badge-caught.svg"
RECENT = 10


def norm(text):
    return re.sub(r"[^a-z0-9]", "", (text or "").lower())


def match_records(census, records):
    """Map census token -> record, by name or robots control token."""
    index = {}
    for rec in records:
        keys = {norm(rec.get("name"))}
        token = (rec.get("robots") or {}).get("control_token")
        if token:
            keys.add(norm(token))
        for k in keys:
            index.setdefault(k, rec)
    return {e["token"]: index.get(norm(e["token"])) for e in census}


def missing_for_completeness(rec):
    """What a record still lacks to be 'caught'. Empty list means complete."""
    missing = []
    tier = (rec.get("verification") or {}).get("tier")
    if not rec.get("sources"):
        missing.append("a source")
    if tier in (None, "unverified", "disputed"):
        missing.append("a verified tier")
    if rec.get("category") == "control-token":
        return missing
    ident = rec.get("identity") or {}
    uas = ident.get("user_agents") or []
    if not any(u.get("samples") for u in uas):
        missing.append("a user-agent sample")
    ip = ident.get("ip_ranges") or {}
    tls = ident.get("tls") or {}
    verifiable = (
        (ip.get("feed_url") and ip.get("snapshot_file"))
        or (ident.get("rdns") or {}).get("suffixes")
        or (ident.get("web_bot_auth") or {}).get("signs_requests")
        or tls.get("ja4")
    )
    if not verifiable:
        missing.append("any way to verify a claim (IP feed, rDNS, Web Bot Auth or TLS)")
    return missing


def is_complete(rec):
    return not missing_for_completeness(rec)


def classify(census, records, sightings):
    """Return a list of dicts: census entry + state, record, missing, sighting."""
    matched = match_records(census, records)
    seen = (sightings or {}).get("entries", {})
    rows = []
    for entry in census:
        rec = matched[entry["token"]]
        sight = seen.get(entry["token"])
        if rec is not None and is_complete(rec):
            state, missing = "caught", []
        elif rec is not None:
            state, missing = "seen", missing_for_completeness(rec)
        elif sight:
            state, missing = "seen", ["a dataset record"]
        else:
            state, missing = "known", ["a dataset record"]
        rows.append({"entry": entry, "state": state, "record": rec, "missing": missing,
                     "sighting": sight})
    return rows


def summarize(rows):
    total = len(rows)
    counts = {s: sum(1 for r in rows if r["state"] == s) for s in ("caught", "seen", "known")}
    by_fn = {}
    for r in rows:
        fn = r["entry"]["function"]
        d = by_fn.setdefault(fn, {"total": 0, "caught": 0})
        d["total"] += 1
        d["caught"] += r["state"] == "caught"
    return total, counts, by_fn


def operator_name(row):
    """A short, clean operator name for the card, or "" when it is unknown.

    The census operator field is scraped text: some entries are a sentence or a
    URL. Keep the part before the first comma, and treat anything still long or
    URL-like as unknown, so the label and the logo always agree.
    """
    op = row["entry"].get("operator")
    if not op and row["record"] is not None:
        op = (row["record"].get("operator") or {}).get("name")
    op = (op or "").split(",")[0].strip()
    first = re.match(r"[A-Za-z0-9.]+", op)
    if first and first.group(0).lower() in LOGO_FILES:
        return first.group(0)  # "Google that retrieves web content..." -> "Google"
    if op.lower().startswith("http") or len(op) > 30:
        return ""
    return op


def render_logo(row):
    return logo_html(operator_name(row))


EXTRA_CSS = """
.pill{display:inline-block;border-radius:999px;padding:1px 10px;font-size:12px;font-weight:600}
.st-caught{background:var(--badge-vv-bg);color:var(--badge-vv-fg)}
.st-seen{background:var(--badge-obs-bg);color:var(--badge-obs-fg)}
.st-known{background:var(--badge-unv-bg);color:var(--badge-unv-fg)}
.bar{height:10px;background:var(--surface);border:1px solid var(--border);border-radius:999px;overflow:hidden}
.bar>span{display:block;height:100%;background:var(--accent)}
.hero{margin:22px 0 8px}
.hero .big{font-size:34px;font-weight:700;letter-spacing:-.01em}
.hero .big small{font-size:16px;font-weight:500;color:var(--muted)}
.fn-row{display:grid;grid-template-columns:200px 1fr 70px;gap:12px;align-items:center;margin:8px 0;font-size:14px}
.fn-row .n{color:var(--muted);text-align:right}
.cards{display:grid;grid-template-columns:repeat(auto-fill,minmax(250px,1fr));gap:12px;margin-top:12px}
.card{border:1px solid var(--border);border-radius:10px;padding:12px 14px;background:var(--bg)}
.card.is-caught{background:var(--surface)}
.card.is-known .tok{color:var(--muted)}
.card .tok{font-weight:700;font-size:15px;word-break:break-all}
.card .meta{color:var(--muted);font-size:13px;margin:2px 0 0}
.ident{margin-bottom:6px}
.ident>div{min-width:0}
.card.is-known .logo:not(.mono):not(.unknown){opacity:.55}
.card .need{color:var(--muted);font-size:12.5px;margin-top:8px}
.recent li{margin:4px 0}
nav.top{margin:0 0 10px;font-size:14px}
@media (max-width:760px){.fn-row{grid-template-columns:1fr 60px}.fn-row .bar{grid-column:1/3}}
"""

JS = """
(function () {
  var cards = Array.prototype.slice.call(document.querySelectorAll(".card"));
  var q = document.getElementById("q"), st = document.getElementById("st"), none = document.getElementById("none");
  function apply() {
    var text = q.value.trim().toLowerCase(), s = st.value, shown = 0;
    cards.forEach(function (c) {
      var ok = (!text || c.getAttribute("data-s").indexOf(text) !== -1) && (!s || c.getAttribute("data-state") === s);
      c.hidden = !ok; if (ok) shown++;
    });
    none.hidden = shown !== 0;
  }
  q.addEventListener("input", apply); st.addEventListener("change", apply);
})();
"""


def render_card(row):
    e, state, rec = row["entry"], row["state"], row["record"]
    op = operator_name(row)
    search = " ".join([e["token"], op, e["function"], state]).lower()
    head = f'<span class="tok">{esc(e["token"])}</span>'
    if rec is not None:
        head = f'<a class="tok" href="dataset.html#{esc(rec["id"])}">{esc(e["token"])}</a>'
    bits = [esc(op or "Operator unknown"), esc(e["function"])]
    sight = row["sighting"]
    extra = ""
    if sight:
        extra += f'<div class="need">Seen {sight["count"]}× in plzbot captures, last {esc(sight["last_seen"])}.</div>'
    if row["missing"] and state != "known":
        extra += f'<div class="need">Still needs: {esc("; ".join(row["missing"]))}.</div>'
    return (
        f'<div class="card is-{state}" data-state="{state}" data-s="{esc(search)}">'
        f'<div class="ident">{render_logo(row)}<div>{head}<div class="meta">{" · ".join(bits)}</div></div></div>'
        f'<span class="pill st-{state}">{humanize(state)}</span>{extra}</div>'
    )


def render(rows, total_records, outside):
    total, counts, by_fn = summarize(rows)
    pct = (100 * counts["caught"] / total) if total else 0
    fn_rows = "".join(
        f'<div class="fn-row"><span>{esc(fn)}</span>'
        f'<div class="bar"><span style="width:{(100 * d["caught"] / d["total"]) if d["total"] else 0:.1f}%"></span></div>'
        f'<span class="n">{d["caught"]} / {d["total"]}</span></div>'
        for fn, d in sorted(by_fn.items(), key=lambda kv: (-kv[1]["total"], kv[0]))
    )
    sighted = sorted((r for r in rows if r["sighting"]), key=lambda r: r["sighting"]["last_seen"], reverse=True)[:RECENT]
    if sighted:
        recent = '<ul class="plain recent">' + "".join(
            f'<li><strong>{esc(r["entry"]["token"])}</strong> '
            f'<span class="muted">last seen {esc(r["sighting"]["last_seen"])}, '
            f'{r["sighting"]["count"]} sighting(s) &middot; {humanize(r["state"])}</span></li>'
            for r in sighted) + "</ul>"
    else:
        recent = '<p class="muted">Nothing yet. Sightings appear after a plzbot admin export is imported (<code>tools/import_plzbot.py</code>).</p>'
    order = {"caught": 0, "seen": 1, "known": 2}
    cards = "".join(render_card(r) for r in sorted(rows, key=lambda r: (order[r["state"]], r["entry"]["token"].lower())))
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Agentdex — Agent Fingerprints</title>
<meta property="og:type" content="website">
<meta property="og:site_name" content="Agent Fingerprints">
<meta property="og:url" content="https://www.ddtripp.com/agent-fingerprints/agentdex.html">
<meta property="og:title" content="Agentdex — Agent Fingerprints">
<meta property="og:description" content="Coverage dashboard for AI agent fingerprints: which agents are known, seen in captures, or caught with a complete, sourced record.">
<meta property="og:image" content="https://www.ddtripp.com/agent-fingerprints/og-image.jpg">
<meta property="og:image:width" content="1200">
<meta property="og:image:height" content="630">
<meta property="og:image:alt" content="A glass disc etched with a glowing amber fingerprint that dissolves into a network of connected nodes">
<meta name="twitter:card" content="summary_large_image">
<meta name="twitter:title" content="Agentdex — Agent Fingerprints">
<meta name="twitter:description" content="Coverage dashboard for AI agent fingerprints: which agents are known, seen in captures, or caught with a complete, sourced record.">
<meta name="twitter:image" content="https://www.ddtripp.com/agent-fingerprints/og-image.jpg">
<style>{CSS}{EXTRA_CSS}</style></head><body>
<div class="wrap">
<nav class="top"><a href="dataset.html">&larr; Dataset</a></nav>
<header class="page">
<h1>Agentdex</h1>
<p class="tagline">Crawlers can't be summoned, only encountered. Every agent in the census is <strong>known</strong>.
<strong>Seen</strong> means it has shown up in captures or has a partial record, and <strong>caught</strong> means the
dataset holds a complete, sourced record for it. Caught counts as seen, and both count as known.</p>
<div class="hero"><div class="big">{counts["caught"]} <small>of {total} caught</small></div>
<div class="bar" style="margin-top:8px"><span style="width:{pct:.1f}%"></span></div>
<p class="muted" style="margin:8px 0 0"><span class="pill st-caught">Caught {counts["caught"]}</span>
<span class="pill st-seen">Seen {counts["seen"] + counts["caught"]}</span> <span class="pill st-known">Known {total}</span></p></div>
</header>

<section class="block"><h3>Completion by kind of agent</h3>{fn_rows}</section>
<section class="block"><h3>Recently seen</h3>{recent}</section>

<section class="block"><h3>All agents</h3>
<div class="toolbar"><input type="search" id="q" placeholder="Search by name, operator, or kind" aria-label="Search agents">
<select id="st" aria-label="Filter by state"><option value="">All states</option><option value="caught">Caught</option>
<option value="seen">Seen</option><option value="known">Known</option></select></div>
<p class="legend"><strong>Seen</strong> means spotted in plzbot captures, or the dataset has a record that is not complete yet
(the card says what is missing). <strong>Known</strong> means it is in the census and nothing more.</p>
<div class="cards">{cards}</div>
<div class="no-results" id="none" hidden>No agents match.</div></section>

<footer class="page">The census ({total} agents) is seeded from the MIT-licensed
<a href="https://github.com/ai-robots-txt/ai.robots.txt">ai.robots.txt</a> list; a census entry says an agent is reported to exist and is not
evidence about it. {outside} of the dataset's {total_records} records are not in the census (the harness's HTTP clients and AI SDKs) and are not counted above.
Logos are monochrome marks from <a href="https://simpleicons.org">Simple Icons</a> (CC0), shown only to identify each operator; the marks belong to their owners. Generated from <code>data/census.json</code>, <code>data/agents.json</code> and <code>data/sightings.json</code> by <code>tools/build_agentdex.py</code>.</footer>
</div>
<script>{JS}</script>
</body></html>"""


def render_badge(caught, total):
    """A flat, shields-style SVG for the README: how many census agents are caught.

    Built locally so the README depends on no badge service, and regenerated with
    the page, so CI's stale-docs check keeps it current.
    """
    label, message = "agents caught", f"{caught} / {total}"
    lw, mw = 14 + round(len(label) * 6.1), 14 + round(len(message) * 6.9)
    w = lw + mw
    text = f"{label}: {message}"
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{w}" height="20" role="img" aria-label="{esc(text)}">'
        f"<title>{esc(text)}</title>"
        '<linearGradient id="s" x2="0" y2="100%"><stop offset="0" stop-color="#bbb" stop-opacity=".1"/>'
        '<stop offset="1" stop-opacity=".1"/></linearGradient>'
        f'<clipPath id="r"><rect width="{w}" height="20" rx="3" fill="#fff"/></clipPath>'
        f'<g clip-path="url(#r)"><rect width="{lw}" height="20" fill="#555"/>'
        f'<rect x="{lw}" width="{mw}" height="20" fill="#2da44e"/><rect width="{w}" height="20" fill="url(#s)"/></g>'
        '<g fill="#fff" text-anchor="middle" font-family="Verdana,Geneva,DejaVu Sans,sans-serif" font-size="11">'
        f'<text x="{lw / 2:.1f}" y="14">{esc(label)}</text>'
        f'<text x="{lw + mw / 2:.1f}" y="14">{esc(message)}</text></g></svg>\n'
    )


def main():
    census = json.loads((ROOT / "data" / "census.json").read_text())["entries"]
    records = json.loads((ROOT / "data" / "agents.json").read_text())
    sp = ROOT / "data" / "sightings.json"
    sightings = json.loads(sp.read_text()) if sp.exists() else {}
    rows = classify(census, records, sightings)
    matched_ids = {r["record"]["id"] for r in rows if r["record"]}
    outside = sum(1 for rec in records if rec["id"] not in matched_ids)
    OUT.write_text(render(rows, len(records), outside), encoding="utf-8")
    _, counts, _ = summarize(rows)
    BADGE.write_text(render_badge(counts["caught"], len(rows)), encoding="utf-8")
    print(f"wrote {OUT}: {counts['caught']} caught, {counts['seen'] + counts['caught']} seen, {len(rows)} known of {len(rows)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
