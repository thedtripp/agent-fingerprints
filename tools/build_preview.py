#!/usr/bin/env python3
"""Generate a static HTML preview of the Agent Fingerprints dataset.

Reads data/agents.json and writes docs/preview.html: a summary header, a
signal-coverage index table (one row per agent), and one detail card per
agent. No external dependencies; the output is a single self-contained file.
"""
import html
import json
import pathlib

ROOT = pathlib.Path(__file__).resolve().parent.parent
DATA = ROOT / "data" / "agents.json"
OUT = ROOT / "docs" / "preview.html"

TIER_COLORS = {
    "vendor-verified": "#1a7f37",
    "documented": "#0969da",
    "observed": "#bf8700",
    "unverified": "#6e7781",
    "disputed": "#cf222e",
}


def esc(x):
    return html.escape(str(x)) if x is not None else ""


def dot(present, partial=False):
    if present:
        return '<span class="dot full" title="present">&#9679;</span>'
    if partial:
        return '<span class="dot part" title="partial">&#9684;</span>'
    return '<span class="dot none" title="absent">&#9675;</span>'


def signals(rec):
    ident = rec.get("identity") or {}
    ua = bool(ident.get("user_agents"))
    ip = bool((ident.get("ip_ranges") or {}).get("feed_url"))
    rdns_obj = ident.get("rdns") or {}
    rdns = bool(rdns_obj.get("suffixes")) if isinstance(rdns_obj, dict) else bool(rdns_obj)
    tls_obj = ident.get("tls") or {}
    tls = bool(tls_obj.get("ja4")), tls_obj.get("capture_status") not in (None, "not-captured")
    wba = bool((ident.get("web_bot_auth") or {}).get("signs_requests"))
    mcp = ident.get("mcp") is not None
    return ua, ip, rdns, tls, wba, mcp


def main():
    records = json.loads(DATA.read_text(encoding="utf-8"))
    tiers = {}
    for r in records:
        t = (r.get("verification") or {}).get("tier", "unverified")
        tiers[t] = tiers.get(t, 0) + 1

    rows = []
    cards = []
    for r in records:
        ident = r.get("identity") or {}
        tier = (r.get("verification") or {}).get("tier", "unverified")
        color = TIER_COLORS.get(tier, "#6e7781")
        ua, ip, rdns, (tls_ja4, tls_partial), wba, mcp = signals(r)
        rows.append(
            "<tr>"
            f'<td><a href="#{esc(r["id"])}"><strong>{esc(r["name"])}</strong></a></td>'
            f"<td>{esc((r.get('operator') or {}).get('name'))}</td>"
            f"<td>{esc(r.get('category'))}</td>"
            f'<td><span class="badge" style="background:{color}">{esc(tier)}</span></td>'
            f"<td class='c'>{dot(ua)}</td><td class='c'>{dot(ip)}</td>"
            f"<td class='c'>{dot(rdns)}</td><td class='c'>{dot(tls_ja4, tls_partial)}</td>"
            f"<td class='c'>{dot(wba)}</td><td class='c'>{dot(mcp)}</td>"
            "</tr>"
        )

        ua_entries = ident.get("user_agents") or []
        ua_html = ""
        for e in ua_entries:
            samples = e.get("samples") or []
            sample_html = ""
            if samples:
                sample_html = f'<div class="sample">{esc(samples[0])}</div>'
            ua_html += (
                f'<div class="ua"><code>{esc(e.get("pattern"))}</code>{sample_html}'
                f'<div class="src">source: <a href="{esc(e.get("source"))}">{esc(e.get("source"))}</a>'
                f" &middot; verified {esc(e.get('last_verified'))}</div></div>"
            )
        if not ua_html:
            ua_html = '<div class="ua">No user-agent data recorded.</div>'

        ip_obj = ident.get("ip_ranges") or {}
        ip_html = (
            f'IP feed: <a href="{esc(ip_obj.get("feed_url"))}">{esc(ip_obj.get("feed_url"))}</a>'
            if ip_obj.get("feed_url")
            else "IP feed: none published"
        )
        ver = r.get("verification") or {}
        methods = ", ".join(ver.get("methods") or [])
        discrep = (r.get("declared_vs_observed") or {}).get("discrepancies") or []
        cards.append(
            f'<section class="card" id="{esc(r["id"])}">'
            f"<h3>{esc(r['name'])} "
            f'<span class="badge" style="background:{color}">{esc(tier)}</span></h3>'
            f'<p class="meta">{esc((r.get("operator") or {}).get("name"))} &middot; '
            f"{esc(r.get('category'))} &middot; status {esc(r.get('status'))} &middot; "
            f"last verified {esc(r.get('last_verified'))}</p>"
            f"<p>{esc(r.get('purpose'))}</p>"
            f"<h4>Declared identity</h4>{ua_html}"
            f'<p class="ip">{ip_html}</p>'
            f"<h4>Verification</h4>"
            f"<p>Methods: {esc(methods) or 'none'}<br>"
            f"Spoofing notes: {esc(ver.get('spoofing_notes')) or 'none'}<br>"
            f"Declared vs observed discrepancies: {len(discrep)} recorded</p>"
            "</section>"
        )

    tier_summary = " &middot; ".join(
        f'<span class="badge" style="background:{TIER_COLORS.get(t, "#6e7781")}">{esc(t)}: {n}</span>'
        for t, n in sorted(tiers.items())
    )
    page = f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<title>Agent Fingerprints — dataset preview</title>
<style>
body {{ font-family: Georgia, 'Times New Roman', serif; color: #1a1a1a; line-height: 1.55; max-width: 880px; margin: 24px auto; padding: 0 16px; }}
h1 {{ font-size: 26px; border-bottom: 2px solid #333; padding-bottom: 8px; }}
table {{ border-collapse: collapse; width: 100%; margin: 16px 0; font-size: 14px; }}
th, td {{ border-bottom: 1px solid #ddd; padding: 6px 8px; text-align: left; }}
td.c {{ text-align: center; }}
.badge {{ color: #fff; border-radius: 10px; padding: 1px 8px; font-size: 12px; white-space: nowrap; }}
.dot.full {{ color: #1a7f37; }} .dot.part {{ color: #bf8700; }} .dot.none {{ color: #bbb; }}
.card {{ border: 1px solid #ddd; border-radius: 8px; padding: 14px 18px; margin: 14px 0; }}
.card h3 {{ margin: 0 0 4px; }} .card h4 {{ margin: 14px 0 4px; font-size: 14px; text-transform: uppercase; letter-spacing: .04em; color: #555; }}
.meta {{ color: #555; font-size: 13px; margin: 0 0 8px; }}
code {{ font-family: 'SF Mono', Consolas, Menlo, monospace; font-size: 13px; background: #f4f4f4; padding: 1px 4px; border-radius: 3px; }}
.sample {{ font-family: 'SF Mono', Consolas, Menlo, monospace; font-size: 12px; color: #444; word-break: break-all; margin-top: 4px; }}
.src {{ font-size: 12px; color: #666; margin-top: 2px; }}
.legend {{ font-size: 13px; color: #555; }}
</style></head><body>
<h1>Agent Fingerprints</h1>
<p>{len(records)} agent records &middot; {tier_summary}</p>
<p class="legend">Index: one row per agent. Dots show which identity signals the dataset holds:
&#9679; present, &#9684; partial, &#9675; absent. Click a name for the full record card.</p>
<table><thead><tr><th>Agent</th><th>Operator</th><th>Category</th><th>Tier</th>
<th>UA</th><th>IP</th><th>rDNS</th><th>TLS</th><th>Web Bot Auth</th><th>MCP</th></tr></thead>
<tbody>{''.join(rows)}</tbody></table>
{''.join(cards)}
</body></html>"""
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(page, encoding="utf-8")
    print(f"wrote {OUT} ({OUT.stat().st_size} bytes, {len(records)} records)")


if __name__ == "__main__":
    main()
